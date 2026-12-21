//! Ganchos de comportamento (N5): pontos em que um humano põe a regra interna do dispositivo.
//!
//! O simulador segue a especificação (N0–N4) e, onde um [`Hooks`] está instalado, consulta o gancho antes de responder,
//! ao receber uma escrita, ao gerar uma mensagem espontânea e ao abrir e fechar a sessão. A implementação padrão
//! ([`NoHooks`]) não muda nada. Uma resposta que um gancho alterou sai com o nível `behavior` e o motivo `hook: ...`
//! no log.
//!
//! Os ganchos são síncronos e rápidos: rodam no laço da sessão, então um gancho lento atrasa a sessão (e, em UDP, os
//! demais peers). Estado próprio do gancho fica atrás de `Mutex` ou átomos, porque a mesma instância atende todas as
//! sessões.

use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use camazotz_spec::MessageType;

use crate::plan::Plan;

/// Quem chama o gancho: a sessão e a mensagem em questão.
#[derive(Clone, Copy)]
pub struct Call<'a> {
    plan: &'a Plan,
    /// Número da sessão, a partir de 1 (o mesmo que o log registra).
    pub session: u64,
    /// Instância que atende, a partir de 1, com `--instances`; `None` num simulador de um dispositivo só. Cada
    /// instância numera as próprias sessões, então o par (instância, sessão) é o que identifica uma sessão.
    pub instance: Option<usize>,
    /// `id` do tipo da mensagem (o pedido, ou a mensagem espontânea).
    pub message_type: &'a str,
    /// Estado da conversa, quando a especificação tem máquina de estados.
    pub conversation_state: Option<&'a str>,
    /// O pedido recebido; vazio numa mensagem espontânea.
    pub request: &'a [u8],
    /// A resposta já montada pelo simulador, antes do gancho; vazia em `on_write`.
    pub draft: &'a [u8],
}

impl fmt::Debug for Call<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Call")
            .field("session", &self.session)
            .field("instance", &self.instance)
            .field("message_type", &self.message_type)
            .field("conversation_state", &self.conversation_state)
            .finish_non_exhaustive()
    }
}

impl<'a> Call<'a> {
    pub(crate) fn new(
        plan: &'a Plan,
        (instance, session): (Option<usize>, u64),
        message_type: &'a str,
        conversation_state: Option<&'a str>,
        request: &'a [u8],
        draft: &'a [u8],
    ) -> Self {
        Self {
            plan,
            session,
            instance,
            message_type,
            conversation_state,
            request,
            draft,
        }
    }

    /// `id` do tipo do pedido recebido. Em [`Hooks::before_respond`], `message_type` é o tipo da resposta, e uma
    /// resposta pode atender vários pedidos. `None` numa mensagem espontânea e num pedido que a especificação não
    /// reconhece.
    pub fn request_type(&self) -> Option<&'a str> {
        if self.request.is_empty() {
            return None;
        }
        self.plan.request_type_of(self.request)
    }

    /// Bytes do campo `name` do pedido, pela especificação do tipo do pedido.
    pub fn request_field(&self, name: &str) -> Option<&'a [u8]> {
        let request_type = self.request_type()?;
        field_bytes(
            self.plan.spec().messages.iter().find(|m| m.id == request_type)?,
            self.request,
            name,
        )
    }

    /// Bytes do campo `name` da resposta montada pelo simulador (antes do gancho).
    pub fn draft_field(&self, name: &str) -> Option<&'a [u8]> {
        field_bytes(
            self.plan.spec().messages.iter().find(|m| m.id == self.message_type)?,
            self.draft,
            name,
        )
    }
}

fn field_bytes<'a>(message: &MessageType, bytes: &'a [u8], name: &str) -> Option<&'a [u8]> {
    let layout = message.resolved_layout(bytes)?;
    let field = layout.fields.iter().find(|field| field.name == name)?;
    bytes.get(field.offset..field.offset.checked_add(field.width)?)
}

/// O que o gancho quer mudar na resposta. Sem nenhuma chamada, a resposta sai como o simulador a montou.
///
/// Campo e caminho JSON são trocados na resposta já montada; depois disso o simulador refaz tamanho e checksum. Os
/// campos que o próprio simulador deriva (contador, eco, horário) já estão no rascunho: o gancho os vê e pode trocá-los.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReplyEdit {
    pub(crate) fields: Vec<(String, Vec<u8>)>,
    pub(crate) json: Vec<(String, String)>,
    pub(crate) replacement: Option<Vec<u8>>,
    pub(crate) suppressed: bool,
    pub(crate) delay: Option<Duration>,
    pub(crate) stream: StreamCommand,
    pub(crate) upgrade: Option<ConnectionUpgrade>,
}

impl ReplyEdit {
    /// Troca o campo `name` por `value`, que tem de ter a largura do campo na resposta.
    pub fn set_field(&mut self, name: impl Into<String>, value: impl Into<Vec<u8>>) -> &mut Self {
        self.fields.push((name.into(), value.into()));
        self
    }

    /// Troca o escalar do caminho JSON `path` (como na especificação, ex.: `$.data.temp`) pelo literal JSON `literal`
    /// (`42`, `"ok"`, `true`). O tamanho e o checksum acompanham a nova largura.
    pub fn set_json(&mut self, path: impl Into<String>, literal: impl Into<String>) -> &mut Self {
        self.json.push((path.into(), literal.into()));
        self
    }

    /// Substitui a resposta inteira. O gancho responde por tamanho, contador e checksum: nada é refeito.
    pub fn replace_all(&mut self, bytes: impl Into<Vec<u8>>) -> &mut Self {
        self.replacement = Some(bytes.into());
        self
    }

    /// Não envia a mensagem (resposta ou espontânea). O pedido continua registrado no log.
    pub fn suppress(&mut self) -> &mut Self {
        self.suppressed = true;
        self
    }

    /// Espera `delay` antes de enviar a resposta, no lugar do tempo de resposta do modelo de tempo (é assim que um
    /// pedido de espera longa, o long-poll, segura a resposta). Só vale para resposta a pedido; numa mensagem
    /// espontânea é ignorado. A espera é da sessão: as outras sessões seguem atendidas.
    pub fn delay(&mut self, delay: Duration) -> &mut Self {
        self.delay = Some(delay);
        self
    }

    /// Começa a mandar `stream` nesta conexão logo depois da resposta (mesmo suprimida), no lugar do fluxo que já
    /// corria. Só vale para resposta a pedido numa sessão TCP; numa mensagem espontânea ou em UDP é ignorado.
    pub fn start_stream(&mut self, stream: DeviceStream) -> &mut Self {
        self.stream = StreamCommand::Start(stream);
        self
    }

    /// Para o fluxo da sessão depois da resposta (o fim do fluxo, como num `TEARDOWN`).
    pub fn stop_stream(&mut self) -> &mut Self {
        self.stream = StreamCommand::Stop;
        self
    }

    /// Troca o protocolo da conexão depois da resposta (mesmo suprimida): os bytes seguintes do peer deixam de ser
    /// enquadrados pela especificação e vão para `upgrade`. Só vale para resposta a pedido numa sessão TCP.
    pub fn upgrade_connection(&mut self, upgrade: ConnectionUpgrade) -> &mut Self {
        self.upgrade = Some(upgrade);
        self
    }
}

/// Resposta que um gancho monta para um pedido que a especificação não sabe responder ([`Hooks::answer_unknown`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookReply {
    /// Nome do tipo da resposta no log; não precisa existir na especificação.
    pub message_type: String,
    /// A resposta inteira: o gancho responde por tamanho, contador e checksum.
    pub bytes: Vec<u8>,
    /// Espera antes de enviar; `None` responde na hora.
    pub delay: Option<Duration>,
    /// O que fazer com o fluxo da sessão depois da resposta ([`HookReply::with_stream`]).
    pub stream: StreamCommand,
    /// Troca de protocolo depois da resposta ([`HookReply::upgrading`]); `None` mantém o enquadramento da especificação.
    pub upgrade: Option<ConnectionUpgrade>,
}

impl HookReply {
    /// Resposta imediata.
    pub fn new(message_type: impl Into<String>, bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            message_type: message_type.into(),
            bytes: bytes.into(),
            delay: None,
            stream: StreamCommand::Keep,
            upgrade: None,
        }
    }

    /// A mesma resposta, enviada depois de `delay` (long-poll).
    pub fn after(mut self, delay: Duration) -> Self {
        self.delay = Some(delay);
        self
    }

    /// A mesma resposta, e depois dela o fluxo `stream` passa a sair na conexão (como [`ReplyEdit::start_stream`]).
    pub fn with_stream(mut self, stream: DeviceStream) -> Self {
        self.stream = StreamCommand::Start(stream);
        self
    }

    /// A mesma resposta, e depois dela o fluxo da sessão para (como [`ReplyEdit::stop_stream`]).
    pub fn stopping_stream(mut self) -> Self {
        self.stream = StreamCommand::Stop;
        self
    }

    /// A mesma resposta, e depois dela a conexão troca de protocolo (como [`ReplyEdit::upgrade_connection`]).
    pub fn upgrading(mut self, upgrade: ConnectionUpgrade) -> Self {
        self.upgrade = Some(upgrade);
        self
    }
}

/// O que uma conexão trocada responde aos bytes que chegaram: bytes a mandar (vazio, nada) e se a conexão fecha
/// depois deles.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpgradeReply {
    /// Bytes que saem inteiros, como estão.
    pub bytes: Vec<u8>,
    /// Fecha a conexão depois de mandar `bytes`.
    pub close: bool,
}

impl UpgradeReply {
    /// Nada a mandar; a conexão segue.
    pub fn nothing() -> Self {
        Self::default()
    }

    /// Manda `bytes`; a conexão segue.
    pub fn send(bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            bytes: bytes.into(),
            close: false,
        }
    }

    /// Manda `bytes` (pode ser vazio) e fecha a conexão.
    pub fn close(bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            bytes: bytes.into(),
            close: true,
        }
    }
}

/// O outro lado de uma conexão que trocou de protocolo (o `101 Switching Protocols` do HTTP, um `STARTTLS` sem TLS,
/// um modo binário depois de um comando de texto): recebe os bytes crus do peer, sem o enquadramento da
/// especificação, e decide o que responder.
///
/// `on_bytes` roda no laço da sessão: tem de ser rápido.
pub trait UpgradedConnection: Send {
    /// Chamado a cada leitura com os bytes do peer ainda não consumidos. Tira de `input` o que tratou (por exemplo
    /// com `drain`) e deixa o resto, uma mensagem incompleta, para a próxima leitura; o que sobrar além do teto de
    /// mensagem da sessão a encerra com erro.
    fn on_bytes(&mut self, input: &mut Vec<u8>) -> UpgradeReply;
}

/// Uma troca de protocolo pronta para valer, com o nome que o log usa para ela. Clonar compartilha o mesmo tratador:
/// só a primeira sessão que a recebe o usa.
#[derive(Clone)]
pub struct ConnectionUpgrade {
    name: String,
    handler: Arc<Mutex<Option<Box<dyn UpgradedConnection>>>>,
}

impl ConnectionUpgrade {
    /// `name` aparece no log quando a troca vale e quando a conexão trocada termina.
    pub fn new(name: impl Into<String>, handler: impl UpgradedConnection + 'static) -> Self {
        Self {
            name: name.into(),
            handler: Arc::new(Mutex::new(Some(Box::new(handler)))),
        }
    }

    /// Nome da troca.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Tira o tratador para a sessão que vai usá-lo; `None` se outra já o tirou.
    pub(crate) fn take(&self) -> Option<Box<dyn UpgradedConnection>> {
        self.handler
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }
}

impl fmt::Debug for ConnectionUpgrade {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionUpgrade")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl PartialEq for ConnectionUpgrade {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name && Arc::ptr_eq(&self.handler, &other.handler)
    }
}

impl Eq for ConnectionUpgrade {}

/// Um pedaço de um fluxo do dispositivo: quanto esperar depois do pedaço anterior (ou, no primeiro, depois da
/// resposta que abriu o fluxo) e os bytes, que saem inteiros, como estão.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamItem {
    /// Espera antes deste pedaço.
    pub wait: Duration,
    /// O pedaço, já com o enquadramento do protocolo.
    pub bytes: Vec<u8>,
}

impl StreamItem {
    /// Pedaço que sai `wait` depois do anterior.
    pub fn new(wait: Duration, bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            wait,
            bytes: bytes.into(),
        }
    }
}

/// Fonte de um fluxo que o dispositivo manda por conta própria (mídia, telemetria contínua), entremeado às respostas
/// da mesma conexão. A sessão pede o próximo pedaço quando o anterior saiu; `None` encerra o fluxo.
///
/// `next_item` roda no laço da sessão: tem de ser rápido (os pedaços já prontos ou baratos de montar).
pub trait StreamSource: Send {
    /// O próximo pedaço; `None` encerra o fluxo.
    fn next_item(&mut self) -> Option<StreamItem>;
}

/// Um fluxo pronto para começar, com o nome que os contadores de `--stats` usam para ele. Clonar compartilha a mesma
/// fonte: só a primeira sessão que o recebe o manda.
#[derive(Clone)]
pub struct DeviceStream {
    name: String,
    source: Arc<Mutex<Option<Box<dyn StreamSource>>>>,
}

impl DeviceStream {
    /// `name` aparece no log quando o fluxo começa e termina, e em `streamed_by_type` dos contadores.
    pub fn new(name: impl Into<String>, source: impl StreamSource + 'static) -> Self {
        Self {
            name: name.into(),
            source: Arc::new(Mutex::new(Some(Box::new(source)))),
        }
    }

    /// Nome do fluxo.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Tira a fonte para a sessão que vai mandá-la; `None` se outra já a tirou.
    pub(crate) fn take(&self) -> Option<Box<dyn StreamSource>> {
        self.source
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }
}

impl fmt::Debug for DeviceStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceStream")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl PartialEq for DeviceStream {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name && Arc::ptr_eq(&self.source, &other.source)
    }
}

impl Eq for DeviceStream {}

/// O que uma resposta faz com o fluxo da sessão.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum StreamCommand {
    /// Nada muda (o padrão).
    #[default]
    Keep,
    /// Começa este fluxo, no lugar do que corria.
    Start(DeviceStream),
    /// Para o fluxo que corria.
    Stop,
}

/// Decisão do gancho sobre uma escrita.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteDecision {
    /// A escrita segue o caminho normal (guarda os valores e responde).
    Accept,
    /// A escrita é recusada: nada é guardado e o estado da sessão não anda.
    Reject(Rejection),
}

/// Recusa de uma escrita: o motivo vai para o log; a resposta, quando há, é a que o gancho monta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection {
    pub reason: String,
    /// Tipo (`id`) e bytes da resposta de recusa; `None` não responde nada.
    pub reply: Option<(String, Vec<u8>)>,
}

impl Rejection {
    /// Recusa sem resposta.
    pub fn silent(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            reply: None,
        }
    }

    /// Recusa que responde com a mensagem `message_type` montada pelo gancho.
    pub fn with_reply(reason: impl Into<String>, message_type: impl Into<String>, bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            reason: reason.into(),
            reply: Some((message_type.into(), bytes.into())),
        }
    }
}

/// Abertura de sessão.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionOpened {
    pub session: u64,
}

/// Fim de sessão, com o que o simulador contou nela.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionClosed<'a> {
    pub session: u64,
    pub unknown_requests: u64,
    pub sent_unprompted: u64,
    pub conversation_state: Option<&'a str>,
}

/// Pontos de extensão do N5. Todo método tem implementação padrão que não muda o comportamento N0–N4.
pub trait Hooks: Send + Sync {
    /// A sessão abriu (conexão aceita ou discada; em UDP, o primeiro datagrama do peer).
    fn session_opened(&self, _opened: SessionOpened) {}

    /// A sessão fechou.
    fn session_closed(&self, _closed: SessionClosed<'_>) {}

    /// Uma escrita (tipo que a spec liga a um armazenamento) chegou; chamado antes de guardar e de responder.
    fn on_write(&self, _call: &Call<'_>) -> WriteDecision {
        WriteDecision::Accept
    }

    /// Antes de enviar a resposta a um pedido: `call.draft` é o que o simulador montou.
    fn before_respond(&self, _call: &Call<'_>, _edit: &mut ReplyEdit) {}

    /// Antes de enviar uma mensagem espontânea (iniciativa gravada, ritmo ou script de eventos).
    fn on_spontaneous(&self, _call: &Call<'_>, _edit: &mut ReplyEdit) {}

    /// Um pedido ficou sem resposta: a especificação não reconhece o tipo, ou reconhece e a gravação não tem troca
    /// que sirva. `call.message_type` é o tipo do pedido (vazio quando desconhecido) e `call.draft` vem vazio. `Some`
    /// responde com o que o gancho montou, no nível `behavior`; `None` mantém o silêncio. Não é chamado para pedido
    /// recusado (prova errada, política `strict`, escrita recusada por `on_write`).
    fn answer_unknown(&self, _call: &Call<'_>) -> Option<HookReply> {
        None
    }
}

/// Sem ganchos: o simulador se comporta como nos níveis N0–N4.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoHooks;

impl Hooks for NoHooks {}
