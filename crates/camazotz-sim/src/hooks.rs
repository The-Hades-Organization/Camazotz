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
    let layout = message.resolved(bytes)?;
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
}

impl HookReply {
    /// Resposta imediata.
    pub fn new(message_type: impl Into<String>, bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            message_type: message_type.into(),
            bytes: bytes.into(),
            delay: None,
        }
    }

    /// A mesma resposta, enviada depois de `delay` (long-poll).
    pub fn after(mut self, delay: Duration) -> Self {
        self.delay = Some(delay);
        self
    }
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
