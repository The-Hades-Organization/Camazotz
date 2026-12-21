//! Plano de resposta: a especificação mais a gravação, reduzidos ao que o simulador precisa para responder.
//!
//! O plano só vale se reproduzir as próprias gravações (`docs/fidelity.md`). Ao carregar, ele repete a conversa
//! gravada contra si mesmo; o tipo de resposta que não sai idêntico perde os campos dinâmicos e passa a ser repetido
//! como gravado, com o motivo `plan_did_not_reproduce`.

use std::borrow::Cow;
use std::collections::{BTreeSet, VecDeque};
use std::fmt;
use std::ops::Range;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use camazotz_spec::{
    Direction, FallbackReason, FidelityLevel, FieldRule, InitiativeBasis, MessageRole, MessageType, NodeClass,
    ResponseFidelity, SemanticClass, SessionOrigin, Spec, StreamFraming, StructureShape,
};

use crate::checksum;
use crate::data_plan::DataPlan;
use crate::dynamic::{
    Context, Rule, RuleError, WidthChange, apply_rules, assemble, derive_rules, relocate_measured, timestamp_places,
    without_dynamic_and,
};
use crate::error::SimError;
use crate::framing::{Delimiters, header_block_frame};
use crate::identity::{Identity, IdentityPrep, IdentitySwap};
use crate::json_body::{JsonBodyPlan, Patched, shift_rules};
use crate::matcher::{
    carries_second_level_block, classify_in, classify_reply, flagged_opcode, header_shape, is_answered, signature_len,
};
use crate::proof::Proof;
use crate::recording::{RecordedMessage, Recording};
use crate::selector::{
    LOOSE, NEAREST, PROOF_REFUSED, SELECTOR, SELECTOR_NEAREST, SIMILAR, SelectorPlans, SelectorValues, TokenBag, Turns,
    bag_similarity, field_spans, shared_spans, shared_tokens,
};
use crate::session_id::{Sequence, SessionIdGenerator, default_generator, is_assigned};
use crate::state::{Cursor, DeviationKind, StatePolicy, Step};
use crate::store::{DeviceStore, Values};
use crate::timing::TimingPlan;
use crate::tlv_body::{ParsedRequest, RequestKey, TlvPlan};
use crate::wire::{NumberFormat, Place};

/// Parecença mínima (fração dos tokens do maior pedido em comum) para responder com a troca mais próxima.
const MIN_SIMILARITY: f32 = 0.6;

/// Quantos pedidos gravados precisam abrir com o byte de preenchimento para ele valer como tal.
const MIN_PADDED_REQUESTS: usize = 2;

/// Como o tipo se enquadra em um fluxo de bytes (TCP).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FrameRule {
    /// Um campo de tamanho diz quanto falta: total = valor + `delta`.
    SizePrefixed { place: Place, delta: i64 },
    /// Todas as mensagens gravadas do tipo têm o mesmo tamanho.
    Fixed(usize),
    /// Marcador de início e de fim: a mensagem vai do primeiro até o primeiro marcador de fim.
    Delimited(Delimiters),
    /// Bloco de cabeçalhos e corpo de tamanho declarado, conforme `Spec::framing` (nome do cabeçalho de tamanho na spec).
    HeaderBlock,
    /// Byte de status e dados de 7 bits, conforme `Spec::framing`.
    StatusByte,
    /// Sem regra: o que chegou até agora é uma mensagem só.
    Unframed,
}

/// O que o simulador faz com as respostas de um tipo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Aplica as regras dos campos dinâmicos.
    Dynamic,
    /// Repete como gravado, com o motivo quando há.
    Verbatim(Option<FallbackReason>),
}

#[derive(Debug, Clone)]
struct TypePlan {
    rules: Vec<Rule>,
    /// Campos dinâmicos dentro do corpo JSON, quando o tipo tem um.
    json: Option<JsonBodyPlan>,
    /// Folhas dinâmicas dentro de uma estrutura TLV, quando o tipo tem uma.
    tlv: Option<TlvPlan>,
    /// Chave do pedido sem as folhas TLV que as respostas ecoam, quando o tipo tem uma.
    request_key: Option<RequestKey>,
    frame: FrameRule,
    /// Regra de reserva quando `frame` não devolve cada pedido gravado inteiro.
    frame_fallback: FrameRule,
    mode: Mode,
}

/// Fonte do horário que as regras de timestamp escrevem; injetada para o teste não depender do relógio.
pub type PlanClock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

#[derive(Clone)]
struct Now(PlanClock);

#[derive(Clone)]
struct SessionIds(SessionIdGenerator);

/// Plano compartilhado entre as instâncias de uma frota que todas leem a cada resposta. Alinhado a 128 bytes, ocupa
/// linhas de cache só suas: sem isso, um dado vizinho escrito por uma instância invalida a linha nos outros núcleos a
/// cada escrita (medido: 500 instâncias sob consulta gastavam 7 vezes mais CPU).
#[derive(Debug)]
#[repr(align(128))]
struct CacheAligned<T>(T);

impl<T> std::ops::Deref for CacheAligned<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl fmt::Debug for SessionIds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionIds(..)")
    }
}

impl fmt::Debug for Now {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Now(..)")
    }
}

/// Um pedido gravado e a resposta que o dispositivo deu.
#[derive(Debug, Clone)]
struct Exchange {
    /// Estado da máquina em que a gravação recebeu o pedido (o mesmo ponto da conversa), quando a spec tem `states`.
    state: Option<String>,
    request_type: usize,
    request: Vec<u8>,
    response_type: usize,
    response: Vec<u8>,
    /// Valores dos campos seletores do pedido gravado; `None` quando o tipo não tem seletor.
    selector: Option<SelectorValues>,
    /// A resposta é a recusa que o dispositivo deu a uma prova de senha que não confere.
    refusal: bool,
    /// O pedido sem o que muda sozinho, como `content_candidates` o compara; calculado na primeira busca e dividido por
    /// todas as sessões, para a busca não decodificar a gravação inteira a cada pedido.
    content_key: OnceLock<Option<Vec<u8>>>,
    /// O mesmo para o último recurso antes do replay, que também deixa o corpo de fora.
    header_key: OnceLock<Option<Vec<u8>>>,
    /// Os blocos que a resposta gravada copia do pedido e o conteúdo do pedido sem eles; `None` quando a resposta não
    /// copia nada.
    copying_key: OnceLock<Option<(Vec<String>, Vec<u8>)>>,
    /// Os trechos dos campos do pedido que a escolha entre pedidos de mesmo cabeçalho compara.
    request_spans: OnceLock<Option<Vec<Option<Range<usize>>>>>,
    /// Os tokens do pedido, contados para a busca do pedido mais parecido.
    request_tokens: OnceLock<TokenBag>,
}

/// A troca escolhida para um pedido e por que a escolha saiu assim.
struct Found<'a> {
    exchange: Option<&'a Exchange>,
    /// A escolha pelo estado decidiu entre respostas diferentes.
    dependent: bool,
    /// `selector` ou `selector_nearest` quando o seletor decidiu; `None` no critério anterior.
    selection: Option<&'static str>,
}

/// Mensagem que o dispositivo manda por iniciativa própria, no ponto da conversa em que a gravação a mostra.
#[derive(Debug, Clone)]
pub(crate) struct Initiated {
    pub(crate) message_type: usize,
    pub(crate) bytes: Vec<u8>,
    /// Quantos pedidos a gravação tinha recebido quando a mensagem saiu; ela só sai depois do mesmo número de pedidos.
    pub(crate) after_requests: usize,
    /// Tempo gravado entre a mensagem anterior da conversa e esta.
    pub(crate) delay: Duration,
    pub(crate) basis: InitiativeBasis,
}

/// Mensagem enviada sem pedido, com o motivo que o log registra.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unprompted {
    pub response: Response,
    pub basis: InitiativeBasis,
}

/// Resultado de procurar o fim de uma mensagem no início de um buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frame {
    /// Faltam bytes para saber ou para completar a mensagem.
    Incomplete,
    /// A mensagem ocupa os primeiros `n` bytes (sempre `n > 0`).
    Complete(usize),
    /// Nenhum tipo conhecido reconhece o início do buffer.
    Unrecognized,
}

/// Uma resposta pronta para enviar, com o nível que a produziu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub type_id: String,
    pub bytes: Vec<u8>,
    pub fidelity: ResponseFidelity,
    /// Por que a resposta saiu reescrita com largura diferente da gravada (campo, largura gravada e nova); o log
    /// registra.
    pub rewrite_reason: Option<String>,
    /// Por que a troca gravada foi escolhida pelo seletor do pedido (`selector`, `selector_nearest`); o log registra.
    pub selection: Option<&'static str>,
    /// Estado antes e depois desta resposta, quando a spec tem máquina de estados.
    pub state_step: Option<StateStep>,
}

/// Estado da máquina antes e depois de uma mensagem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateStep {
    pub before: String,
    pub after: String,
}

/// O que a máquina de estados disse sobre um pedido.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateTrace {
    /// Estado em que o pedido chegou.
    pub before: String,
    /// Estado depois do pedido (igual a `before` quando o pedido não era esperado).
    pub after: String,
    /// Estado depois da resposta; igual a `after` quando não houve resposta ou a máquina não tem a transição dela.
    pub after_response: String,
    /// Por que o pedido não era esperado, quando não era.
    pub deviation: Option<DeviationKind>,
    /// Havia gravações candidatas com respostas diferentes e a escolha foi pelo estado.
    pub state_dependent: bool,
    /// A política `strict` recusou o pedido: não houve resposta.
    pub refused: bool,
}

/// O que o simulador decidiu para uma mensagem recebida.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// Tipo de pedido casado, quando houve.
    pub request_type: Option<String>,
    /// `None` quando não há resposta gravada para o pedido: o simulador não inventa uma, e o log registra
    /// `unknown_request`.
    pub response: Option<Response>,
    /// Posição na máquina de estados; `None` sem máquina, quando o pedido não casou com tipo nenhum ou quando a prova
    /// de senha falhou.
    pub trace: Option<StateTrace>,
}

/// Estado de uma sessão: quantas mensagens de cada tipo já saíram, para os contadores.
#[derive(Debug, Clone)]
pub struct SessionState {
    emitted: Vec<u64>,
    /// Índices de `Plan::initiated` que ainda não saíram, na ordem gravada.
    pending: VecDeque<usize>,
    requests_received: usize,
    /// Instante a partir do qual o atraso gravado da próxima mensagem espontânea conta.
    armed_at: Option<Instant>,
    unknown_requests: u64,
    sent_unprompted: u64,
    /// Id de sessão da conexão: o que o cliente mandou, ou o que o simulador atribuiu.
    session_id: Option<Vec<u8>>,
    /// Posição na máquina de estados da spec; `None` quando a spec não tem máquina.
    cursor: Option<Cursor>,
    /// Vez de cada seletor entre as gravações de mesmo valor, para alternar a resposta.
    selector_turns: Turns,
}

impl SessionState {
    /// Estado corrente da conversa, quando a spec tem máquina de estados.
    pub fn conversation_state(&self) -> Option<&str> {
        self.cursor.as_ref().map(Cursor::current)
    }

    /// Pedidos que a máquina de estados não esperava nesta sessão.
    pub fn state_deviations(&self) -> u64 {
        self.cursor.as_ref().map_or(0, Cursor::deviations)
    }

    /// Pedidos que o simulador não soube responder nesta sessão (sem gravação correspondente).
    pub fn unknown_requests(&self) -> u64 {
        self.unknown_requests
    }

    /// Mensagens enviadas por iniciativa própria nesta sessão.
    pub fn sent_unprompted(&self) -> u64 {
        self.sent_unprompted
    }

    /// Um gancho respondeu o pedido que o plano não soube responder: ele deixa de contar como sem resposta.
    pub(crate) fn answered_by_hook(&mut self) {
        self.unknown_requests = self.unknown_requests.saturating_sub(1);
    }
}

#[derive(Debug, Clone)]
pub struct Plan {
    // Spec, tipos, trocas e os planos derivados deles não mudam depois do build: as instâncias de uma frota os
    // compartilham, e clonar o plano para cada instância só copia ponteiros.
    spec: Arc<Spec>,
    types: Arc<Vec<TypePlan>>,
    exchanges: Arc<Vec<Exchange>>,
    initiated: Arc<Vec<Initiated>>,
    now: Now,
    session_ids: SessionIds,
    assigned_sessions: Arc<Sequence>,
    state_policy: StatePolicy,
    /// Pedido de tipo conhecido sem troca parecida o bastante recebe a do tipo mais parecida (`--loose-match`).
    loose_match: bool,
    timing: Arc<CacheAligned<TimingPlan>>,
    /// Ligações escrita -> leitura da spec; `None` quando o simulador não guarda estado.
    data: Option<Arc<CacheAligned<DataPlan>>>,
    store: Arc<DeviceStore>,
    selectors: Arc<CacheAligned<SelectorPlans>>,
    /// Valores que as leituras gravadas mostram: o último de cada chave semeia o estado do dispositivo e o primeiro
    /// é o ponto de partida da conferência da reprodução.
    initial_last: Arc<Values>,
    initial_first: Arc<Values>,
    /// Identidade fictícia que substitui serial e MAC gravados nas respostas.
    identity: Option<Arc<IdentitySwap>>,
    /// O que a troca de identidade lê da gravação, montado na primeira instância e dividido com as outras.
    identity_prep: Arc<OnceLock<IdentityPrep>>,
    /// Primeiro byte de cada tipo de pedido, quando todos têm um; serve para achar o próximo início de mensagem.
    request_starts: Option<Vec<u8>>,
    /// Byte de preenchimento que o cliente de um fluxo de texto por linha deixa depois do fim de linha; na gravação
    /// enquadrada ele abre a mensagem seguinte, e o simulador alinha o pedido recebido a esse formato.
    line_padding: Option<u8>,
    /// Conferência da prova de senha dos pedidos; `None` sem a senha do operador.
    proof: Option<Proof>,
}

impl Plan {
    /// Monta e confere o plano. Falha quando a especificação não valida ou a gravação não tem o que repetir.
    pub fn build(spec: Spec, recording: &Recording) -> Result<Self, SimError> {
        spec.validate()?;
        let mut classified: Vec<Option<usize>> = recording
            .messages()
            .iter()
            .map(|message| classify_in(&spec, message.direction, &message.bytes))
            .collect();
        classify_unsigned_replies(&spec, recording.messages(), &mut classified);

        let mut samples: Vec<Vec<&[u8]>> = vec![Vec::new(); spec.messages.len()];
        for (message, kind) in recording.messages().iter().zip(&classified) {
            if let Some(index) = kind {
                samples[*index].push(&message.bytes);
            }
        }

        let request_header_block = spec.framing.as_ref().is_some_and(|framing| framing.to_device.is_some());
        let (request_length_header, request_transfer_header) =
            header_names(spec.framing.as_ref().and_then(|framing| framing.to_device.as_ref()));
        let types: Vec<TypePlan> = spec
            .messages
            .iter()
            .zip(&samples)
            .map(|(message, samples)| {
                // Regra de eco lê o layout de um pedido; uma resposta de vários tipos de pedido não tem um só layout para
                // isso e fica com os bytes gravados nesses campos.
                let request = message
                    .responds_to
                    .as_deref()
                    .filter(|_| message.responds_to_also.is_empty())
                    .and_then(|target| spec.messages.iter().find(|candidate| candidate.id == target));
                let rules = derive_rules(message, samples, request);
                let (mut frame, frame_fallback) = derive_frame(&rules, samples);
                // Só o tipo cujas amostras são blocos de cabeçalhos inteiros troca a regra; outro formato no mesmo
                // fluxo (um quadro binário, por exemplo) segue pela regra derivada dos próprios exemplos.
                if request_header_block
                    && message.direction == Direction::ClientToDevice
                    && !samples.is_empty()
                    && samples.iter().all(|sample| {
                        header_block_frame(sample, request_length_header, request_transfer_header)
                            == Frame::Complete(sample.len())
                    })
                {
                    frame = FrameRule::HeaderBlock;
                }
                if message.direction == Direction::ClientToDevice
                    && spec.framing.as_ref().is_some_and(|framing| {
                        matches!(framing.to_device, Some(camazotz_spec::StreamFraming::StatusByte(_)))
                    })
                {
                    frame = FrameRule::StatusByte;
                }
                let mode = match message.fidelity {
                    Some(fidelity) if fidelity.level == FidelityLevel::Replay => {
                        Mode::Verbatim(fidelity.fallback_reason)
                    }
                    _ => Mode::Dynamic,
                };
                let json = spec
                    .bodies
                    .iter()
                    .find(|body| body.message == message.id)
                    .and_then(|body| {
                        let parent_body = request
                            .and_then(|parent| spec.bodies.iter().find(|candidate| candidate.message == parent.id));
                        JsonBodyPlan::build(body, message, samples, request.zip(parent_body))
                    });
                let tlv = spec
                    .structures
                    .iter()
                    .find(|structure| structure.message == message.id)
                    .and_then(|structure| {
                        // O eco de nó vale para vários pedidos: o caminho acha a folha em cada um.
                        let parents: Option<Vec<_>> = message
                            .request_ids()
                            .map(|target| {
                                let parent = spec.messages.iter().find(|candidate| candidate.id == target)?;
                                let found = spec.structures.iter().find(|candidate| candidate.message == target)?;
                                Some((parent, found))
                            })
                            .collect();
                        TlvPlan::build(structure, message, samples, &parents.unwrap_or_default())
                    });
                let request_key = spec
                    .structures
                    .iter()
                    .find(|structure| structure.message == message.id)
                    .and_then(|structure| {
                        let answers = spec.structures.iter().filter(|candidate| {
                            spec.messages
                                .iter()
                                .find(|ty| ty.id == candidate.message)
                                .is_some_and(|ty| ty.request_ids().any(|target| target == message.id))
                        });
                        RequestKey::build(structure, message, answers)
                    });
                TypePlan {
                    rules,
                    json,
                    tlv,
                    request_key,
                    frame,
                    frame_fallback,
                    mode,
                }
            })
            .collect();

        let states = recorded_states(&spec, &classified);
        let selectors = SelectorPlans::build(&spec);
        let (mut exchanges, initiated) = pair_up(&spec, &types, recording, &classified, &states);
        for exchange in &mut exchanges {
            let ty = &spec.messages[exchange.request_type];
            exchange.selector = selectors.values(exchange.request_type, ty, &exchange.request);
        }
        if exchanges.is_empty() && initiated.is_empty() {
            return Err(SimError::NothingToReplay);
        }
        let timing = TimingPlan::build(&spec, &initiated);
        let data = DataPlan::build(&spec);
        let (initial_first, initial_last) = data
            .as_ref()
            .map(|data| recorded_values(data, recording, &classified))
            .unwrap_or_default();
        let store = DeviceStore::in_memory();
        store.seed(&initial_last)?;
        let mut plan = Self {
            spec: spec.into(),
            types: types.into(),
            exchanges: exchanges.into(),
            initiated: initiated.into(),
            timing: Arc::new(CacheAligned(timing)),
            now: Now(Arc::new(SystemTime::now)),
            session_ids: SessionIds(default_generator()),
            assigned_sessions: Arc::default(),
            state_policy: StatePolicy::default(),
            loose_match: false,
            data: data.map(|data| Arc::new(CacheAligned(data))),
            store: Arc::new(store),
            selectors: Arc::new(CacheAligned(selectors)),
            initial_first: initial_first.into(),
            initial_last: initial_last.into(),
            identity: None,
            identity_prep: Arc::default(),
            request_starts: None,
            line_padding: None,
            proof: None,
        };
        plan.check_framing();
        plan.request_starts = plan.leading_bytes();
        plan.line_padding = derive_line_padding(&plan.spec, recording, &classified);
        plan.check_reproduction();
        Ok(plan)
    }

    /// Troca a fonte de horário dos timestamps (por padrão, o relógio do sistema).
    pub fn with_clock(mut self, clock: PlanClock) -> Self {
        self.now = Now(clock);
        self
    }

    /// Troca o gerador dos ids de sessão que o dispositivo atribui (por padrão, determinístico pela sequência).
    pub fn with_session_ids(mut self, generator: SessionIdGenerator) -> Self {
        self.session_ids = SessionIds(generator);
        self
    }

    /// Política para pedido que a máquina de estados não espera (por padrão, `lenient`).
    pub fn with_state_policy(mut self, policy: StatePolicy) -> Self {
        self.state_policy = policy;
        self
    }

    pub fn state_policy(&self) -> StatePolicy {
        self.state_policy
    }

    /// Casamento frouxo (por padrão, desligado): um pedido de tipo reconhecido que não se parece o bastante com nenhum
    /// pedido gravado do tipo recebe a resposta da troca mais parecida dele, com o motivo `loose` no log, em vez de
    /// ficar sem resposta. Serve a um cliente diferente do gravado; a prova de senha continua valendo.
    pub fn with_loose_match(mut self, loose: bool) -> Self {
        self.loose_match = loose;
        self
    }

    /// Troca o armazenamento do estado do dispositivo (por padrão, em memória). Semeia as chaves que faltam com os
    /// últimos valores gravados; o que o armazenamento já tem, inclusive editado à mão, é mantido.
    pub fn with_store(mut self, store: Arc<DeviceStore>) -> Result<Self, SimError> {
        store.seed(&self.initial_last)?;
        self.store = store;
        Ok(self)
    }

    /// Passa a responder com `identity` no lugar do serial e do MAC gravados (campos marcados `sensitive` e as mesmas
    /// ocorrências no resto da mensagem). Recusa a identidade que aparece na captura, a menos que `allow_captured`.
    /// O plano devolvido tem a própria numeração de sessões atribuídas: instâncias não dividem estado.
    pub fn with_identity(mut self, identity: &Identity, allow_captured: bool) -> Result<Self, SimError> {
        let prep = self
            .identity_prep
            .get_or_init(|| IdentityPrep::build(&self.spec, self.recorded_messages()));
        let swap = IdentitySwap::build(&self.spec, prep, || self.recorded_messages(), identity, allow_captured)?;
        self.identity = Some(Arc::new(swap));
        self.assigned_sessions = Arc::default();
        Ok(self)
    }

    /// Passa a conferir a prova de senha de cada pedido com `password`: a que confere recebe a resposta da operação, a
    /// que não confere recebe a recusa gravada. Falha quando nenhum pedido gravado prova essa senha, para o simulador
    /// não seguir aceitando qualquer uma.
    pub fn with_password(mut self, password: &[u8]) -> Result<Self, SimError> {
        let requests: Vec<&[u8]> = self
            .exchanges
            .iter()
            .map(|exchange| exchange.request.as_slice())
            .collect();
        let proof = Proof::learn(&requests, password).ok_or(SimError::NoPasswordProof)?;
        let wrong = proof.wrong_proofs(&requests);
        // Recusa é a resposta que quem errou a senha recebeu e quem confere não: sucesso de outro usuário ou de pedido
        // sem prova nunca vira recusa.
        let outcome = |exchange: &Exchange| {
            let first_line = exchange
                .response
                .split(|&byte| byte == b'\n')
                .next()
                .unwrap_or_default();
            (exchange.response_type, first_line.to_vec())
        };
        let accepted: BTreeSet<(usize, Vec<u8>)> = self
            .exchanges
            .iter()
            .filter(|exchange| proof.verdict(&exchange.request) == Some(true))
            .map(outcome)
            .collect();
        for (exchange, wrong) in Arc::make_mut(&mut self.exchanges).iter_mut().zip(wrong) {
            exchange.refusal = wrong && !accepted.contains(&outcome(exchange));
        }
        self.proof = Some(proof);
        Ok(self)
    }

    /// A gravação tem uma recusa para dar a quem erra a senha.
    pub fn has_recorded_refusal(&self) -> bool {
        self.exchanges.iter().any(|exchange| exchange.refusal)
    }

    /// Mensagens da gravação que o plano guarda (índice do tipo, bytes).
    fn recorded_messages(&self) -> impl Iterator<Item = (usize, &[u8])> {
        let exchanged = self.exchanges.iter().flat_map(|exchange| {
            [
                (exchange.request_type, exchange.request.as_slice()),
                (exchange.response_type, exchange.response.as_slice()),
            ]
        });
        let initiated = self
            .initiated
            .iter()
            .map(|sent| (sent.message_type, sent.bytes.as_slice()));
        exchanged.chain(initiated)
    }

    /// Avisos da montagem do plano que não impedem a simulação: ligações de dados que o simulador descarta.
    pub fn warnings(&self) -> Vec<String> {
        DataPlan::dropped_tlv_links(&self.spec)
    }

    /// Ids dos tipos de resposta que não reproduziram as próprias gravações, em ordem.
    pub fn unreproduced_types(&self) -> Vec<&str> {
        self.types
            .iter()
            .zip(&self.spec.messages)
            .filter(|(plan, _)| plan.mode == Mode::Verbatim(Some(FallbackReason::PlanDidNotReproduce)))
            .map(|(_, message)| message.id.as_str())
            .collect()
    }

    pub fn spec(&self) -> &Spec {
        &self.spec
    }

    pub(crate) fn timing(&self) -> &TimingPlan {
        &self.timing
    }

    /// `id` do tipo de pedido que `request` casa, sem mexer em sessão nenhuma (o mesmo critério de `respond`).
    pub(crate) fn request_type_of(&self, request: &[u8]) -> Option<&str> {
        classify_in(&self.spec, Direction::ClientToDevice, request)
            .filter(|&index| self.spec.messages[index].role == MessageRole::Request)
            .map(|index| self.spec.messages[index].id.as_str())
    }

    /// O tipo de pedido é uma escrita que a spec liga a um armazenamento (N3).
    pub(crate) fn writes_data(&self, id: &str) -> bool {
        let (Some(data), Some(kind)) = (self.data.as_ref(), self.kind_of(id)) else {
            return false;
        };
        data.writes(kind)
    }

    /// Refaz tamanho e checksum de uma resposta que um gancho editou. Contador, eco e horário ficam como o gancho
    /// os deixou: refazê-los desfaria a edição.
    pub(crate) fn refresh_edited(&self, id: &str, bytes: &mut [u8], request: Option<&[u8]>) -> Result<(), RuleError> {
        let kind = self.kind_of(id).ok_or(RuleError)?;
        let rules = self.rules_for(kind, bytes, bytes, request).ok_or(RuleError)?;
        let numeric: Vec<Rule> = rules
            .into_iter()
            .filter(|rule| matches!(rule, Rule::Size { .. } | Rule::Checksum { .. }))
            .collect();
        let context = Context {
            emitted: 0,
            request,
            session_id: None,
            now: (self.now.0)(),
        };
        apply_rules(&numeric, bytes, &context)
    }

    /// Índice do tipo de mensagem com esse `id`.
    pub(crate) fn kind_of(&self, id: &str) -> Option<usize> {
        self.spec.messages.iter().position(|message| message.id == id)
    }

    /// Uma mensagem gravada do tipo: a primeira espontânea ou, na falta, a primeira resposta.
    pub(crate) fn sample_of(&self, kind: usize) -> Option<&[u8]> {
        self.initiated
            .iter()
            .find(|item| item.message_type == kind)
            .map(|item| item.bytes.as_slice())
            .or_else(|| {
                self.exchanges
                    .iter()
                    .find(|exchange| exchange.response_type == kind)
                    .map(|exchange| exchange.response.as_slice())
            })
    }

    /// Como `new_session`, sem as mensagens espontâneas que o ritmo medido (periódicas) passa a conduzir.
    pub(crate) fn new_session_scheduled(&self) -> SessionState {
        let mut state = self.new_session();
        state
            .pending
            .retain(|index| !self.timing.is_periodic(self.initiated[*index].message_type));
        state
    }

    /// Mensagem sem pedido, fora da lista gravada (ritmo medido ou script de eventos).
    pub(crate) fn spontaneous(
        &self,
        state: &mut SessionState,
        kind: usize,
        bytes: &[u8],
        shift: Option<(usize, isize)>,
    ) -> Response {
        state.sent_unprompted += 1;
        self.render_shifted(state, kind, bytes, None, None, shift)
    }

    pub fn new_session(&self) -> SessionState {
        SessionState {
            emitted: vec![0; self.types.len()],
            pending: (0..self.initiated.len()).collect(),
            requests_received: 0,
            armed_at: None,
            unknown_requests: 0,
            sent_unprompted: 0,
            session_id: None,
            cursor: self.spec.states.as_ref().map(Cursor::new),
            selector_turns: Turns::default(),
        }
    }

    /// Começa a contar o ritmo gravado: chamar quando a conexão está de pé (disca ou aceita).
    pub fn begin(&self, state: &mut SessionState, now: Instant) {
        state.armed_at = Some(now);
    }

    /// Registra que um pedido chegou: libera as mensagens espontâneas gravadas depois dele.
    pub fn note_request(&self, state: &mut SessionState, now: Instant) {
        state.requests_received += 1;
        if self
            .head(state)
            .is_some_and(|head| head.after_requests == state.requests_received)
        {
            state.armed_at = Some(now);
        }
    }

    fn head(&self, state: &SessionState) -> Option<&Initiated> {
        state.pending.front().map(|index| &self.initiated[*index])
    }

    /// Quando a próxima mensagem espontânea fica devida; `None` se não há mais nenhuma ou ela espera um pedido.
    pub fn next_initiative_at(&self, state: &SessionState) -> Option<Instant> {
        let head = self.head(state)?;
        if head.after_requests > state.requests_received {
            return None;
        }
        state.armed_at.map(|armed| armed + head.delay)
    }

    /// As mensagens espontâneas já devidas em `now`, na ordem gravada. O ritmo seguinte conta a partir do instante
    /// em que cada uma estava devida, para uma mensagem periódica não derivar com o tempo de envio.
    pub fn due_initiatives(&self, state: &mut SessionState, now: Instant) -> Vec<Unprompted> {
        let mut due = Vec::new();
        while let Some(at) = self.next_initiative_at(state)
            && at <= now
            && let Some(index) = state.pending.pop_front()
        {
            let item = &self.initiated[index];
            state.armed_at = Some(at);
            state.sent_unprompted += 1;
            self.advance_on(state, &self.spec.messages[item.message_type].id);
            due.push(Unprompted {
                response: self.render(state, item.message_type, &item.bytes, None),
                basis: item.basis,
            });
        }
        due
    }

    /// Casa a mensagem recebida com um tipo e um pedido gravado e produz a resposta gravada correspondente.
    pub fn respond(&self, state: &mut SessionState, request: &[u8]) -> Reply {
        self.respond_checked(state, request, true)
    }

    /// `enforce` liga a consulta à máquina (desvio, recusa e avanço); desligado, só a escolha da gravação pelo estado
    /// da sessão vale. A autoconferência do plano usa o desligado para repetir a gravação inteira.
    fn respond_checked(&self, state: &mut SessionState, request: &[u8], enforce: bool) -> Reply {
        // Um buffer só de preenchimento não é pedido: o espaço que sobra entre duas linhas não conta como desconhecido.
        if self.is_only_padding(request) {
            return Reply {
                request_type: None,
                response: None,
                trace: None,
            };
        }
        let proof_failed = self.proof_fails(request);
        let aligned = self.align_padding(request);
        let request = aligned.as_ref();
        let kind = classify_in(&self.spec, Direction::ClientToDevice, request)
            .filter(|&index| self.spec.messages[index].role == MessageRole::Request);
        let request_type = kind.map(|index| self.spec.messages[index].id.clone());
        // A prova vem antes de qualquer efeito: o pedido recusado não chega à máquina, ao id de sessão nem aos dados.
        if let Some(index) = kind.filter(|_| proof_failed) {
            return Reply {
                request_type,
                response: self.refuse(state, index, request),
                trace: None,
            };
        }
        // Sessão que terminou e pedido que abre outra: o cursor recomeça antes de o estado ser lido.
        if let (Some(index), Some(machine), Some(cursor)) = (kind, self.spec.states.as_ref(), state.cursor.as_mut()) {
            cursor.restart_if_ended(machine, &self.spec.messages[index].id);
        }
        let before = state.conversation_state().map(str::to_owned);
        let mut trace = kind
            .filter(|_| enforce)
            .and_then(|index| self.consult(state, &self.spec.messages[index].id));
        if trace.as_ref().is_some_and(|trace| trace.refused) {
            return Reply {
                request_type,
                response: None,
                trace,
            };
        }
        // Pedido cujo valor de opcode inteiro não recebe resposta na referência (QoS 0): avança a máquina e cala.
        if kind.is_some_and(|index| !is_answered(&self.spec.messages[index], request)) {
            return Reply {
                request_type,
                response: None,
                trace,
            };
        }
        if let Some(index) = kind {
            self.adopt_session_id(state, index, request);
        }
        let Found {
            exchange,
            dependent,
            selection,
        } = match kind {
            Some(index) => self.find_exchange(index, request, before.as_deref(), state),
            None => Found {
                exchange: None,
                dependent: false,
                selection: None,
            },
        };
        if exchange.is_none() {
            state.unknown_requests += 1;
        }
        // Armazenamento: a escrita atualiza antes de a resposta ser montada; a leitura consulta na montagem.
        let mut response = exchange.map(|exchange| {
            let write_failure = kind.and_then(|index| self.store_write(index, request));
            let mut response = self.render_shifted(
                state,
                exchange.response_type,
                &exchange.response,
                Some(request),
                Some(&exchange.request),
                None,
            );
            if write_failure.is_some() {
                response.rewrite_reason = write_failure;
            }
            response.selection = selection;
            response
        });
        if let (Some(response), Some(trace)) = (response.as_mut(), trace.as_mut()) {
            trace.state_dependent = dependent;
            // A resposta escolhida pelo estado é N2; a que caiu para replay por falha do plano mantém o motivo.
            if dependent && response.fidelity.fallback_reason.is_none() {
                response.fidelity = ResponseFidelity::at(FidelityLevel::ConversationState);
            }
            self.advance_on(state, &response.type_id);
            let after_response = state.conversation_state().unwrap_or_default().to_owned();
            response.state_step = Some(StateStep {
                before: trace.after.clone(),
                after: after_response.clone(),
            });
            trace.after_response = after_response;
        }
        Reply {
            request_type,
            response,
            trace,
        }
    }

    /// O pedido traz o campo da prova de senha e ela não confere.
    pub(crate) fn proof_fails(&self, request: &[u8]) -> bool {
        self.proof
            .as_ref()
            .is_some_and(|proof| proof.verdict(&self.align_padding(request)) == Some(false))
    }

    /// A recusa gravada para um pedido de prova errada, sem andar a sessão: ela é montada numa cópia, de que só volta
    /// a contagem de mensagens enviadas.
    fn refuse(&self, state: &mut SessionState, kind: usize, request: &[u8]) -> Option<Response> {
        if !is_answered(&self.spec.messages[kind], request) {
            return None;
        }
        let Some(exchange) = self.refusal_for(kind) else {
            state.unknown_requests += 1;
            return None;
        };
        let mut scratch = state.clone();
        let mut response = self.render_shifted(
            &mut scratch,
            exchange.response_type,
            &exchange.response,
            Some(request),
            Some(&exchange.request),
            None,
        );
        state.emitted = scratch.emitted;
        response.selection = Some(PROOF_REFUSED);
        Some(response)
    }

    /// Oferece o tipo do pedido à máquina: anda quando a transição existe, registra o desvio quando não. Em `strict`
    /// o desvio recusa o pedido. `None` quando a spec não tem máquina.
    fn consult(&self, state: &mut SessionState, message_type: &str) -> Option<StateTrace> {
        let machine = self.spec.states.as_ref()?;
        let cursor = state.cursor.as_mut()?;
        let before = cursor.current().to_owned();
        let mut trace = StateTrace {
            after: before.clone(),
            after_response: before.clone(),
            before,
            deviation: None,
            state_dependent: false,
            refused: false,
        };
        match cursor.check(machine, message_type) {
            Step::Valid { .. } => {
                cursor.advance(machine, message_type);
                trace.after = cursor.current().to_owned();
                trace.after_response = trace.after.clone();
            }
            Step::Deviation(kind) => {
                cursor.record_deviation();
                trace.deviation = Some(kind);
                trace.refused = self.state_policy == StatePolicy::Strict;
            }
        }
        Some(trace)
    }

    /// Anda a sessão pela transição de uma mensagem do dispositivo, quando a máquina a tem no estado corrente.
    fn advance_on(&self, state: &mut SessionState, message_type: &str) {
        if let (Some(machine), Some(cursor)) = (self.spec.states.as_ref(), state.cursor.as_mut()) {
            cursor.advance(machine, message_type);
        }
    }

    /// Guarda os valores que o pedido de escrita traz; devolve o motivo para o log quando o armazenamento falha.
    fn store_write(&self, kind: usize, request: &[u8]) -> Option<String> {
        let data = self.data.as_ref().filter(|data| data.writes(kind))?;
        let values = data.written(kind, request);
        if values.is_empty() {
            return None;
        }
        self.store
            .put(values)
            .err()
            .map(|err| format!("state store not updated: {err}"))
    }

    /// Guarda o id de sessão que o pedido traz: o do cliente vale sempre; o atribuído pelo dispositivo só quando a
    /// conexão ainda não tem um (o cliente o repete depois).
    fn adopt_session_id(&self, state: &mut SessionState, kind: usize, request: &[u8]) {
        let Some(layout) = self.spec.messages[kind].resolved_layout(request) else {
            return;
        };
        for field in &layout.fields {
            let Some(FieldRule::SessionId(rule)) = field.rule else {
                continue;
            };
            let Some(bytes) = request.get(field.offset..field.offset + field.width) else {
                continue;
            };
            let replaces = rule.origin == SessionOrigin::Client || state.session_id.is_none();
            if replaces && is_assigned(bytes) {
                state.session_id = Some(bytes.to_vec());
            }
        }
    }

    /// Dá à conexão um id novo quando é o dispositivo quem atribui e ainda não há um.
    fn assign_session_id(&self, state: &mut SessionState, rules: &[Rule]) {
        if state.session_id.is_some() {
            return;
        }
        let width = rules.iter().find_map(|rule| match *rule {
            Rule::SessionId {
                target,
                origin: SessionOrigin::Device,
                ..
            } => Some(target.width),
            _ => None,
        });
        if let Some(width) = width {
            state.session_id = Some((self.session_ids.0)(self.assigned_sessions.next(), width));
        }
    }

    /// Procura o fim da próxima mensagem de pedido no início de `buffer`.
    pub fn next_frame(&self, buffer: &[u8]) -> Frame {
        self.frame_of(buffer).1
    }

    /// A gravação que responde ao pedido. Com seletores no tipo, só as trocas de mesmo valor de seletor concorrem
    /// (mesmo que o campo seja ecoado ou dinâmico); dentro delas vale o critério de conteúdo, depois a troca mais
    /// parecida e, entre gravações equivalentes, o rodízio por sessão. Sem seletor, ou sem troca de mesmo valor, vale
    /// o critério de conteúdo e depois o estado da conversa sobre todas as trocas do tipo.
    fn find_exchange(&self, kind: usize, request: &[u8], state: Option<&str>, session: &mut SessionState) -> Found<'_> {
        // Os bits de flag que a máscara do opcode deixa de fora mudam o que o dispositivo responde (a confirmação que só
        // um nível de entrega pede): havendo gravação com o mesmo byte inteiro, só ela concorre.
        let ty = &self.spec.messages[kind];
        let flags = flagged_opcode(ty, request);
        let mut of_kind: Vec<&Exchange> = self
            .exchanges
            .iter()
            .filter(|exchange| exchange.request_type == kind)
            .collect();
        if of_kind
            .iter()
            .any(|exchange| flagged_opcode(ty, &exchange.request) == flags)
        {
            of_kind.retain(|exchange| flagged_opcode(ty, &exchange.request) == flags);
        }
        // Prova errada nem chega aqui (`refuse`).
        if self.proof.as_ref().and_then(|proof| proof.verdict(request)) == Some(true) {
            of_kind.retain(|exchange| !exchange.refusal);
        }
        let selected = self
            .selectors
            .values(kind, &self.spec.messages[kind], request)
            .and_then(|values| {
                let group: Vec<&Exchange> = of_kind
                    .iter()
                    .copied()
                    .filter(|exchange| exchange.selector.as_ref() == Some(&values))
                    .collect();
                (!group.is_empty()).then_some((values, group))
            });
        let Some((values, group)) = selected else {
            let candidates = self.content_candidates(kind, request, of_kind.iter().copied());
            let (exchange, dependent) = prefer_state(&candidates, state);
            if exchange.is_some() {
                return Found {
                    exchange,
                    dependent,
                    selection: None,
                };
            }
            // Último recurso antes do replay: sem seletor (cada valor visto uma vez não o sustenta) e sem conteúdo
            // igual, a troca do tipo que mais divide tokens com o pedido, o que inclui o caminho do recurso.
            let echoed = self.echoed_request_fields(&ty.id);
            let body_field = self
                .spec
                .bodies
                .iter()
                .find(|body| body.message == ty.id)
                .map(|body| body.field);
            // Só o corpo e o que muda sozinho ficam de fora: um campo de cabeçalho diferente (endereço, parâmetro)
            // continua distinguindo o pedido, e o pedido segue sem resposta como antes.
            let comparable = |bytes: &[u8]| {
                if let Some(content) = self.tlv_request_content(kind, bytes, &echoed, &[]) {
                    return content;
                }
                let layout = ty.resolved_layout(bytes)?;
                let body = body_field.and_then(|field| ty.field_span(bytes, field)).into_iter();
                let written = self
                    .data
                    .as_ref()
                    .map_or_else(Vec::new, |data| data.write_spans(kind, bytes));
                Some(without_dynamic_and(
                    &layout,
                    bytes,
                    &echoed,
                    &body.chain(written).collect::<Vec<_>>(),
                ))
            };
            let wanted = comparable(request);
            let request_spans = field_spans(ty, request);
            let same_header: Vec<(usize, &Exchange)> = of_kind
                .iter()
                .filter(|exchange| {
                    wanted.is_some() && *exchange.header_key.get_or_init(|| comparable(&exchange.request)) == wanted
                })
                .map(|exchange| {
                    let recorded = exchange
                        .request_spans
                        .get_or_init(|| field_spans(ty, &exchange.request));
                    let score = match (&request_spans, recorded) {
                        (Some(left), Some(right)) => shared_spans(request, left, &exchange.request, right),
                        _ => 0,
                    };
                    (score, *exchange)
                })
                .collect();
            let overlap = same_header.iter().map(|(score, _)| *score).max().unwrap_or(0);
            let closest: Vec<&Exchange> = same_header
                .into_iter()
                .filter(|(score, _)| *score == overlap)
                .map(|(_, exchange)| exchange)
                .collect();
            if closest.is_empty() {
                // Escrita com valor novo: a resposta gravada copia o bloco escrito, que por isso não distingue o
                // pedido; o simulador o troca pelo do pedido atual.
                let copying = self.copying_candidates(kind, request, &of_kind);
                if !copying.is_empty() {
                    let (pool, dependent) = state_pool(&copying, state);
                    let turn = session.selector_turns.next(kind, &Vec::new(), pool.len());
                    return Found {
                        exchange: pool.get(turn).copied(),
                        dependent,
                        selection: Some(NEAREST),
                    };
                }
                // Nenhuma troca com o cabeçalho igual: o pedido pode só diferir em valores que mudam sozinhos dentro
                // do corpo (nonce, resumo, horário). A troca de conteúdo mais parecido responde, se parecer o bastante.
                // Só tipos de texto: os tokens da parecença são separadores de texto, e num pedido binário ou TLV
                // eles casariam por acaso.
                let mut label = SIMILAR;
                let mut similar = if self.is_text_request(kind, request, &of_kind) {
                    most_similar(&of_kind, request, MIN_SIMILARITY)
                } else {
                    Vec::new()
                };
                // Casamento frouxo: o tipo já foi reconhecido, então a troca mais parecida dele responde, por pouco
                // que se pareça (um cliente diferente do gravado muda cabeçalhos, prefixos e ordem).
                if similar.is_empty() && self.loose_match {
                    similar = most_similar(&of_kind, request, 0.0);
                    label = LOOSE;
                }
                let (pool, dependent) = state_pool(&similar, state);
                // Sem candidata o rodízio não anda: o contador é do tipo e também serve ao caminho `nearest`.
                let turn = if pool.is_empty() {
                    0
                } else {
                    session.selector_turns.next(kind, &Vec::new(), pool.len())
                };
                return Found {
                    exchange: pool.get(turn).copied(),
                    dependent,
                    selection: (!pool.is_empty()).then_some(label),
                };
            }
            let (pool, dependent) = state_pool(&closest, state);
            let turn = session.selector_turns.next(kind, &Vec::new(), pool.len());
            return Found {
                exchange: pool.get(turn).copied(),
                dependent,
                selection: Some(NEAREST),
            };
        };
        let mut candidates = self.content_candidates(kind, request, group.iter().copied());
        let mut selection = SELECTOR;
        if candidates.is_empty() {
            candidates = self.nearest(kind, request, &group);
            selection = SELECTOR_NEAREST;
        }
        let (pool, dependent) = state_pool(&candidates, state);
        let turn = session.selector_turns.next(kind, &values, pool.len());
        Found {
            exchange: pool.get(turn).copied(),
            dependent,
            selection: Some(selection),
        }
    }

    /// A recusa gravada: a do próprio tipo de pedido ou, sem ela, a de outro, porque a recusa é da credencial e não da
    /// operação. `None` quando a gravação não tem recusa: o simulador não inventa uma.
    fn refusal_for(&self, kind: usize) -> Option<&Exchange> {
        let refusals = || self.exchanges.iter().filter(|exchange| exchange.refusal);
        refusals()
            .find(|exchange| exchange.request_type == kind)
            .or_else(|| refusals().next())
    }

    /// O pedido sem o que as respostas ecoam, para um tipo com estrutura TLV: os campos antes da estrutura (sem o que
    /// muda sozinho) e a árvore com as folhas ecoadas vazias. `None` quando o tipo não tem essa chave; `Some(None)`
    /// quando o pedido não fecha como a estrutura.
    fn tlv_request_content(
        &self,
        kind: usize,
        bytes: &[u8],
        echoed: &[usize],
        blank: &[String],
    ) -> Option<Option<Vec<u8>>> {
        let key = self.types[kind].request_key.as_ref()?;
        let content = || {
            let mut out = self.tlv_request_head(kind, key, bytes, echoed)?;
            out.extend(key.neutral(bytes, blank)?);
            Some(out)
        };
        Some(content())
    }

    /// Os campos antes da estrutura TLV, sem o que muda sozinho: a parte de [`Plan::tlv_request_content`] que não
    /// depende dos blocos deixados vazios.
    fn tlv_request_head(&self, kind: usize, key: &RequestKey, bytes: &[u8], echoed: &[usize]) -> Option<Vec<u8>> {
        let prefix = bytes.get(..key.offset())?;
        let mut head = self.spec.messages[kind].clone();
        head.fields.retain(|field| field.offset + field.width <= key.offset());
        let layout = head.resolved_layout(prefix)?;
        Some(without_dynamic_and(&layout, prefix, echoed, &[]))
    }

    /// As trocas do tipo cuja resposta copiou um bloco do próprio pedido e cujo pedido, sem esse bloco, tem o
    /// conteúdo de `request`.
    fn copying_candidates<'a>(&self, kind: usize, request: &[u8], of_kind: &[&'a Exchange]) -> Vec<&'a Exchange> {
        let echoed = self.echoed_request_fields(&self.spec.messages[kind].id);
        // O conteúdo do pedido recebido depende só dos blocos deixados de fora, que se repetem de troca para troca.
        let mut wanted: Vec<(&[String], Option<Vec<u8>>)> = Vec::new();
        // O pedido recebido é lido uma vez; cada conjunto de blocos copiados só o recodifica.
        let request_key = self.types[kind].request_key.as_ref();
        let mut parsed: Option<Option<(Vec<u8>, ParsedRequest)>> = None;
        of_kind
            .iter()
            .copied()
            .filter(|exchange| {
                let key = exchange.copying_key.get_or_init(|| {
                    let plan = self.types[exchange.response_type].tlv.as_ref()?;
                    let copied = plan.copied_blocks(&exchange.request, &exchange.response);
                    if copied.is_empty() {
                        return None;
                    }
                    let recorded = self
                        .tlv_request_content(kind, &exchange.request, &echoed, &copied)
                        .flatten()?;
                    Some((copied, recorded))
                });
                let Some((copied, recorded)) = key else {
                    return false;
                };
                let position = wanted.iter().position(|(blank, _)| *blank == copied.as_slice());
                let position = position.unwrap_or_else(|| {
                    let content = request_key.and_then(|key| {
                        let (head, tree) = parsed
                            .get_or_insert_with(|| {
                                Some((self.tlv_request_head(kind, key, request, &echoed)?, key.parse(request)?))
                            })
                            .as_ref()?;
                        let neutral = key.neutral_parsed(tree, copied)?;
                        Some([head.as_slice(), &neutral].concat())
                    });
                    wanted.push((copied, content));
                    wanted.len() - 1
                });
                wanted[position].1.as_ref() == Some(recorded)
            })
            .collect()
    }

    /// Entre `pool`, as trocas do pedido de mesmo conteúdo: os bytes iguais ou, sem eles, os campos que não mudam
    /// sozinhos (nem o eco, nem o que o pedido escreve no estado) iguais.
    fn content_candidates<'a>(
        &self,
        kind: usize,
        request: &[u8],
        pool: impl Iterator<Item = &'a Exchange> + Clone,
    ) -> Vec<&'a Exchange> {
        let exact: Vec<&Exchange> = pool.clone().filter(|exchange| exchange.request == request).collect();
        if !exact.is_empty() {
            return exact;
        }
        let ty = &self.spec.messages[kind];
        let echoed = self.echoed_request_fields(&ty.id);
        // Os valores que o pedido escreve no estado mudam de uma escrita para outra: não distinguem o pedido.
        let comparable = |layout: &MessageType, bytes: &[u8]| {
            let written = self
                .data
                .as_ref()
                .map_or_else(Vec::new, |data| data.write_spans(kind, bytes));
            without_dynamic_and(layout, bytes, &echoed, &written)
        };
        let tlv = self.types[kind].request_key.is_some();
        let key = |bytes: &[u8]| {
            if tlv {
                self.tlv_request_content(kind, bytes, &echoed, &[]).flatten()
            } else {
                ty.resolved_layout(bytes).map(|layout| comparable(&layout, bytes))
            }
        };
        let Some(wanted) = key(request) else {
            return Vec::new();
        };
        pool.filter(|exchange| {
            exchange.request_type == kind
                && exchange
                    .content_key
                    .get_or_init(|| key(&exchange.request))
                    .as_ref()
                    .is_some_and(|recorded| *recorded == wanted)
        })
        .collect()
    }

    /// As trocas de `group` que dividem mais tokens com o pedido: o pedido traz parâmetros que a gravação não viu.
    fn nearest<'a>(&self, kind: usize, request: &[u8], group: &[&'a Exchange]) -> Vec<&'a Exchange> {
        let ty = &self.spec.messages[kind];
        let scored: Vec<(usize, &Exchange)> = group
            .iter()
            .map(|exchange| (shared_tokens(ty, request, &exchange.request), *exchange))
            .collect();
        let best = scored.iter().map(|(score, _)| *score).max().unwrap_or(0);
        scored
            .into_iter()
            .filter(|(score, _)| *score == best)
            .map(|(_, exchange)| exchange)
            .collect()
    }

    /// O tipo de pedido tem campo que alguma resposta ecoa (id do pedido): só nele um pedido idêntico em seguida é
    /// retransmissão.
    pub(crate) fn request_has_echo(&self, request_id: &str) -> bool {
        !self.echoed_request_fields(request_id).is_empty() || self.echoes_request_node(request_id)
    }

    /// A resposta gravada do tipo devolve, em um bloco TLV, o id que `request` mandou.
    pub(crate) fn echoes_request_block(&self, response_kind: usize, request: &[u8], response: &[u8]) -> bool {
        self.types[response_kind]
            .tlv
            .as_ref()
            .is_some_and(|plan| plan.echoes_request(request, response) == Some(true))
    }

    /// Alguma resposta ao pedido copia um nó da estrutura dele.
    fn echoes_request_node(&self, request_id: &str) -> bool {
        self.spec
            .structures
            .iter()
            .filter(|structure| {
                self.spec
                    .messages
                    .iter()
                    .any(|message| message.id == structure.message && message.answers(request_id))
            })
            .any(|structure| match &structure.shape {
                StructureShape::Tlv { nodes, .. } => nodes.iter().any(|node| {
                    matches!(
                        node.class,
                        Some(NodeClass::Echo {
                            request_path: Some(_),
                            ..
                        })
                    )
                }),
                StructureShape::Records { .. } => false,
            })
    }

    /// O pedido é de um tipo de texto: sem opcode, sem estrutura TLV, e o pedido e os gravados do tipo só têm bytes
    /// imprimíveis (mais tabulação e fim de linha).
    fn is_text_request(&self, kind: usize, request: &[u8], of_kind: &[&Exchange]) -> bool {
        let ty = &self.spec.messages[kind];
        let printable = |bytes: &[u8]| {
            bytes
                .iter()
                .all(|byte| matches!(byte, b'\t' | b'\r' | b'\n' | 0x20..=0x7e))
        };
        ty.opcode.is_none()
            && self.types[kind].request_key.is_none()
            && printable(request)
            && of_kind.iter().all(|exchange| printable(&exchange.request))
    }

    /// Índices dos campos do pedido `request_id` que alguma resposta ecoa.
    fn echoed_request_fields(&self, request_id: &str) -> Vec<usize> {
        self.spec
            .messages
            .iter()
            .filter(|message| message.answers(request_id))
            .flat_map(|message| &message.fields)
            .filter_map(|field| match field.rule {
                Some(FieldRule::Echo(echo)) => Some(echo.request_field),
                _ => None,
            })
            .collect()
    }

    /// As regras do tipo com os trechos refeitos para a mensagem gravada e o pedido respondido, quando algum dos dois
    /// tem campo de largura variável; `None` se o layout não comporta as regras.
    fn rules_for(&self, kind: usize, recorded: &[u8], original: &[u8], request: Option<&[u8]>) -> Option<Vec<Rule>> {
        let ty = &self.spec.messages[kind];
        let parent = answered_request(&self.spec, ty, request);
        let variable = ty.has_variable_fields() || parent.is_some_and(|parent| parent.has_variable_fields());
        if !variable {
            return Some(self.types[kind].rules.clone());
        }
        let layout = ty.resolved_layout(recorded)?;
        // O pedido só precisa se resolver até o último campo ecoado: a cauda dele não precisa caber.
        let echoed = self.types[kind].rules.iter().filter_map(|rule| match rule {
            Rule::Echo { source_field, .. } => Some(source_field + 1),
            _ => None,
        });
        let count = echoed.max().unwrap_or(0);
        let request_layout = parent
            .zip(request)
            .and_then(|(parent, bytes)| parent.resolved_until(bytes, count));
        // O tamanho gravado é lido da mensagem antes da troca de identidade: uma largura nova entra no tamanho emitido.
        let before = ty.resolved_layout(original);
        relocate_measured(
            &self.types[kind].rules,
            &layout,
            request_layout.as_ref(),
            recorded,
            before.as_deref().map(|before| (before, original)),
        )
    }

    fn render(&self, state: &mut SessionState, kind: usize, recorded: &[u8], request: Option<&[u8]>) -> Response {
        self.render_shifted(state, kind, recorded, request, None, None)
    }

    /// `recorded_request`: o pedido gravado que `recorded` respondeu.
    /// `shift`: (fim do trecho, delta) quando `recorded` já traz o corpo reescrito com outra largura.
    fn render_shifted(
        &self,
        state: &mut SessionState,
        kind: usize,
        recorded: &[u8],
        request: Option<&[u8]>,
        recorded_request: Option<&[u8]>,
        shift: Option<(usize, isize)>,
    ) -> Response {
        // A identidade troca a mensagem gravada antes de tudo: corpo, eco, tamanho e checksum partem do valor novo.
        let original = recorded;
        let swapped = self.identity.as_ref().map(|swap| swap.apply(kind, recorded));
        let recorded = swapped.as_deref().unwrap_or(recorded);
        let emitted = state.emitted[kind];
        state.emitted[kind] = emitted.saturating_add(1);
        let plan = &self.types[kind];
        let verbatim = |fidelity| (recorded.to_vec(), fidelity, None);
        let (bytes, fidelity, rewrite_reason) = match plan.mode {
            Mode::Verbatim(reason) => {
                verbatim(reason.map_or(ResponseFidelity::at(FidelityLevel::Replay), ResponseFidelity::fallback))
            }
            Mode::Dynamic
                if plan.rules.is_empty() && plan.json.is_none() && plan.tlv.is_none() && !self.reads_state(kind) =>
            {
                verbatim(ResponseFidelity::at(FidelityLevel::Replay))
            }
            Mode::Dynamic => {
                let (patch, store_note) = if shift.is_some() {
                    (None, None)
                } else {
                    self.stored_patch(kind, recorded)
                };
                let base: &[u8] = patch.as_ref().map_or(recorded, |patch| &patch.bytes);
                // Os trechos que o valor guardado (ou o deslocamento do evento) moveu valem antes do corpo JSON.
                let rules = self
                    .rules_for(kind, recorded, original, request)
                    .and_then(|rules| match (&patch, shift) {
                        (Some(patch), _) => shift_rules(&rules, patch.boundary, patch.delta).ok(),
                        (None, Some((boundary, delta))) => shift_rules(&rules, boundary, delta).ok(),
                        (None, None) => Some(rules),
                    });
                if let Some(rules) = &rules {
                    self.assign_session_id(state, rules);
                }
                let context = Context {
                    emitted,
                    request,
                    session_id: state.session_id.as_deref(),
                    now: (self.now.0)(),
                };
                let applied = rules.ok_or(RuleError).and_then(|rules| {
                    // Ordem: corpo JSON regenerado, depois campos dinâmicos/eco/tamanho/CRC (assemble).
                    match (&plan.json, &plan.tlv) {
                        (Some(json), _) => {
                            let patched = json.apply(base, request, emitted, context.now)?;
                            let rules = shift_rules(&rules, patched.boundary, patched.delta)?;
                            assemble(&rules, &self.spec.messages[kind], &patched.bytes, &context)
                        }
                        (None, Some(tlv)) => {
                            let patched = tlv.apply(base, request, recorded_request, emitted)?;
                            let rules = shift_rules(&rules, patched.boundary, patched.delta)?;
                            assemble(&rules, &self.spec.messages[kind], &patched.bytes, &context)
                        }
                        (None, None) => assemble(&rules, &self.spec.messages[kind], base, &context),
                    }
                });
                match applied {
                    Ok(assembled) => {
                        let reason = self.describe_rewrites(kind, &assembled.rewrites).or(store_note);
                        let level = if patch.is_some() {
                            FidelityLevel::StatefulData
                        } else {
                            FidelityLevel::DynamicFields
                        };
                        (assembled.bytes, ResponseFidelity::at(level), reason)
                    }
                    Err(RuleError) => verbatim(ResponseFidelity::fallback(FallbackReason::PlanDidNotReproduce)),
                }
            }
        };
        Response {
            type_id: self.spec.messages[kind].id.clone(),
            bytes,
            fidelity,
            rewrite_reason,
            selection: None,
            state_step: None,
        }
    }

    fn reads_state(&self, kind: usize) -> bool {
        self.data.as_ref().is_some_and(|data| data.reads(kind))
    }

    /// A mensagem gravada com os valores guardados no lugar dos gravados, e o motivo para o log quando o
    /// armazenamento não pôde ser lido (a resposta segue com os valores gravados).
    fn stored_patch(&self, kind: usize, recorded: &[u8]) -> (Option<Patched>, Option<String>) {
        let Some(data) = self.data.as_ref().filter(|data| data.reads(kind)) else {
            return (None, None);
        };
        match self.store.load() {
            Ok(stored) => (data.patched(kind, recorded, &stored), None),
            Err(err) => (
                None,
                Some(format!("state store unreadable, recorded values used: {err}")),
            ),
        }
    }

    /// O motivo que o log registra quando algum campo saiu com largura diferente da gravada.
    fn describe_rewrites(&self, kind: usize, rewrites: &[WidthChange]) -> Option<String> {
        if rewrites.is_empty() {
            return None;
        }
        let fields = &self.spec.messages[kind].fields;
        let parts: Vec<String> = rewrites
            .iter()
            .map(|change| {
                let name = fields.get(change.field).map_or("?", |field| field.name.as_str());
                format!(
                    "{} {name} rewritten with {} bytes (recorded {})",
                    change.kind.as_str(),
                    change.rewritten,
                    change.recorded
                )
            })
            .collect();
        Some(parts.join("; "))
    }

    /// Tipo casado e enquadramento do início do buffer, já com o preenchimento de linha alinhado.
    fn frame_of(&self, buffer: &[u8]) -> (Option<usize>, Frame) {
        let Some(pad) = self.line_padding else {
            return self.frame_of_aligned(buffer);
        };
        if self.is_only_padding(buffer) {
            return (None, Frame::Incomplete);
        }
        // Pedido que chega sem o espaço que a gravação põe na frente: o enquadramento vale para o buffer com ele, e o
        // espaço acrescentado não conta no tamanho devolvido.
        if buffer.first().is_some_and(|first| *first != pad) && !self.is_request(buffer) {
            let prefixed = [&[pad][..], buffer].concat();
            let (kind, frame) = self.frame_of_aligned(&prefixed);
            if kind.is_some() {
                let frame = match frame {
                    Frame::Complete(length) => Frame::Complete(length.saturating_sub(1).max(1)),
                    other => other,
                };
                return (kind, frame);
            }
        }
        self.frame_of_aligned(buffer)
    }

    fn is_request(&self, bytes: &[u8]) -> bool {
        classify_in(&self.spec, Direction::ClientToDevice, bytes)
            .is_some_and(|index| self.spec.messages[index].role == MessageRole::Request)
    }

    fn is_only_padding(&self, bytes: &[u8]) -> bool {
        self.line_padding
            .is_some_and(|pad| !bytes.is_empty() && bytes.iter().all(|byte| *byte == pad))
    }

    /// O pedido no formato gravado: sem o espaço da mensagem seguinte no fim e com o que abre a linha na frente. Fica
    /// como veio quando nenhuma das formas é um pedido conhecido.
    fn align_padding<'a>(&self, request: &'a [u8]) -> Cow<'a, [u8]> {
        let Some(pad) = self.line_padding else {
            return Cow::Borrowed(request);
        };
        let trimmed = match request {
            [.., b'\n', last] if *last == pad => &request[..request.len() - 1],
            _ => request,
        };
        if self.is_request(trimmed) {
            return Cow::Borrowed(trimmed);
        }
        let prefixed = [&[pad][..], trimmed].concat();
        if self.is_request(&prefixed) {
            return Cow::Owned(prefixed);
        }
        Cow::Borrowed(request)
    }

    fn frame_of_aligned(&self, buffer: &[u8]) -> (Option<usize>, Frame) {
        if buffer.is_empty() {
            return (None, Frame::Incomplete);
        }
        let matched = classify_in(&self.spec, Direction::ClientToDevice, buffer)
            .filter(|&index| self.spec.messages[index].role == MessageRole::Request);
        if let Some(kind) = matched {
            return (Some(kind), self.frame_by_rule(self.types[kind].frame, buffer));
        }
        // Com bloco de cabeçalhos declarado, um pedido de tipo desconhecido ainda tem fim: sai inteiro do buffer.
        if self.frames_requests_by_header_block() {
            let frame = self.frame_by_rule(FrameRule::HeaderBlock, buffer);
            if frame != Frame::Unrecognized {
                return (None, frame);
            }
        }
        // Um byte que não abre nenhum pedido não vai ser completado por bytes que ainda cheguem.
        if self
            .request_starts
            .as_ref()
            .is_some_and(|starts| !starts.contains(&buffer[0]))
        {
            return (None, Frame::Unrecognized);
        }
        // Ainda podem vir bytes que completem a assinatura de algum tipo de pedido.
        let longest = self
            .spec
            .messages
            .iter()
            .filter(|message| message.direction == Direction::ClientToDevice && message.role == MessageRole::Request)
            .map(signature_len)
            .max()
            .unwrap_or(0);
        let frame = if buffer.len() < longest {
            Frame::Incomplete
        } else {
            Frame::Unrecognized
        };
        (None, frame)
    }

    fn frame_by_rule(&self, rule: FrameRule, buffer: &[u8]) -> Frame {
        match rule {
            FrameRule::Unframed => Frame::Complete(buffer.len()),
            FrameRule::Delimited(delimiters) => delimiters.frame(buffer),
            FrameRule::HeaderBlock => {
                let (length_header, transfer_header) = header_names(
                    self.spec
                        .framing
                        .as_ref()
                        .and_then(|framing| framing.to_device.as_ref()),
                );
                header_block_frame(buffer, length_header, transfer_header)
            }
            FrameRule::StatusByte => match self
                .spec
                .framing
                .as_ref()
                .and_then(|framing| framing.to_device.as_ref())
            {
                Some(StreamFraming::StatusByte(rules)) => crate::framing::status_byte_frame(buffer, rules),
                _ => Frame::Unrecognized,
            },
            FrameRule::Fixed(len) if buffer.len() >= len => Frame::Complete(len),
            FrameRule::Fixed(_) => Frame::Incomplete,
            FrameRule::SizePrefixed { place, delta } => {
                let Some(value) = place.read(buffer) else {
                    return if place.end().is_some_and(|end| buffer.len() < end) {
                        Frame::Incomplete
                    } else {
                        Frame::Unrecognized
                    };
                };
                let total = i64::try_from(value)
                    .ok()
                    .and_then(|value| value.checked_add(delta))
                    .and_then(|total| usize::try_from(total).ok());
                match total {
                    Some(total) if total > 0 && place.end().is_some_and(|end| total >= end) => {
                        if buffer.len() >= total {
                            Frame::Complete(total)
                        } else {
                            Frame::Incomplete
                        }
                    }
                    _ => Frame::Unrecognized,
                }
            }
        }
    }

    /// A spec declara o enquadramento por bloco de cabeçalhos para os pedidos.
    fn frames_requests_by_header_block(&self) -> bool {
        self.spec
            .framing
            .as_ref()
            .is_some_and(|framing| framing.to_device.is_some())
    }

    /// Tipo cujo enquadramento não devolve cada pedido gravado inteiro cai para "sem regra".
    fn check_framing(&mut self) {
        let broken: BTreeSet<usize> = self
            .exchanges
            .iter()
            .filter(|exchange| {
                self.frame_of(&exchange.request)
                    != (Some(exchange.request_type), Frame::Complete(exchange.request.len()))
            })
            .map(|exchange| exchange.request_type)
            .collect();
        for kind in broken {
            Arc::make_mut(&mut self.types)[kind].frame = self.types[kind].frame_fallback;
        }
    }

    /// Primeiro byte de cada tipo de pedido de cliente para dispositivo; `None` se algum tipo não tem como ser
    /// reconhecido pelo primeiro byte.
    fn leading_bytes(&self) -> Option<Vec<u8>> {
        let mut starts = Vec::new();
        for (index, message) in self.spec.messages.iter().enumerate() {
            if message.direction != Direction::ClientToDevice || message.role != MessageRole::Request {
                continue;
            }
            let from_constant = message.fields.iter().find_map(|field| match &field.semantics {
                SemanticClass::Constant { value } if field.offset == 0 => value.first().copied(),
                _ => None,
            });
            let start = match self.types[index].frame {
                FrameRule::Delimited(delimiters) => Some(delimiters.start),
                _ => from_constant,
            }?;
            starts.push(start);
        }
        (!starts.is_empty()).then_some(starts)
    }

    /// Quantos bytes do início de `buffer` descartar quando nenhum tipo o reconhece: até o próximo byte que abre um
    /// pedido, para a mensagem seguinte não se perder junto; sem ele, o buffer inteiro.
    pub fn unrecognized_length(&self, buffer: &[u8]) -> usize {
        let Some(starts) = &self.request_starts else {
            return buffer.len();
        };
        buffer
            .iter()
            .skip(1)
            .position(|byte| starts.contains(byte))
            .map_or(buffer.len(), |at| at + 1)
    }

    /// A resposta gerada iguala a gravada, salvo nos timestamps (o relógio muda) e nos ids de sessão (o simulador
    /// atribui o seu); como o checksum cobre esses bytes, ele é conferido pela regra em vez de comparado.
    fn reproduces(&self, kind: usize, generated: &[u8], recorded: &[u8]) -> bool {
        match &self.types[kind].json {
            // Os caminhos dinâmicos do corpo JSON mudam de valor e de largura: compara sem eles. O checksum, porém,
            // cobre os bytes de verdade, então é conferido sobre a mensagem gerada inteira, não sobre a neutralizada.
            Some(json) => {
                // Os trechos que variam de propósito (timestamp, id de sessão, checksum) saem da comparação antes de
                // neutralizar o corpo: depois dela o layout fixo da gravada já não aponta para os mesmos bytes.
                let blank = |bytes: &[u8]| self.blanked(kind, recorded, bytes);
                json.neutralize(&blank(generated)) == json.neutralize(&blank(recorded))
                    && self.checksums_hold(kind, generated, recorded)
            }
            // Folhas TLV que ecoam ou contam mudam de valor e de largura: compara sem elas (o resto igual, byte a byte).
            None if self.types[kind].tlv.is_some() => {
                let tlv = self.types[kind].tlv.as_ref().expect("conferido acima");
                match (tlv.masked(generated), tlv.masked(recorded)) {
                    (Some(a), Some(b)) => a == b,
                    _ => self.reproduces_flat(kind, generated, recorded),
                }
            }
            None => self.reproduces_flat(kind, generated, recorded),
        }
    }

    /// `bytes` com zero nos trechos que o simulador reescreve a cada resposta, achados no layout da gravada.
    fn blanked(&self, kind: usize, recorded: &[u8], bytes: &[u8]) -> Vec<u8> {
        let mut blanked = bytes.to_vec();
        let Some(layout) = self.spec.messages[kind].resolved_layout(recorded) else {
            return blanked;
        };
        let mut places = timestamp_places(&layout);
        for field in &layout.fields {
            if matches!(field.semantics, SemanticClass::SessionId | SemanticClass::Checksum) {
                places.push(crate::dynamic::place_of(field, None));
            }
        }
        for place in places {
            if let Some(span) = place.end().and_then(|end| blanked.get_mut(place.offset..end)) {
                span.fill(0);
            }
        }
        blanked
    }

    /// Todo checksum da mensagem gerada confere com a regra dele, nos trechos que a gravada resolve.
    fn checksums_hold(&self, kind: usize, generated: &[u8], recorded: &[u8]) -> bool {
        let Some(layout) = self.spec.messages[kind].resolved_layout(recorded) else {
            return true;
        };
        layout.fields.iter().all(|field| match (&field.semantics, field.rule) {
            (SemanticClass::Checksum, Some(FieldRule::Checksum(rule))) => {
                let span = crate::dynamic::Span {
                    offset: field.offset,
                    width: field.width,
                };
                checksum::is_valid(rule, span, generated)
            }
            _ => true,
        })
    }

    fn reproduces_flat(&self, kind: usize, generated: &[u8], recorded: &[u8]) -> bool {
        let Some(layout) = self.spec.messages[kind].resolved_layout(recorded) else {
            return generated == recorded;
        };
        let mut tolerated = timestamp_places(&layout);
        let mut checksums = Vec::new();
        for field in &layout.fields {
            match (&field.semantics, field.rule) {
                (SemanticClass::SessionId, _) => tolerated.push(crate::dynamic::place_of(field, None)),
                (SemanticClass::Checksum, Some(FieldRule::Checksum(rule))) => {
                    tolerated.push(crate::dynamic::place_of(field, None));
                    checksums.push((
                        rule,
                        crate::dynamic::Span {
                            offset: field.offset,
                            width: field.width,
                        },
                    ));
                }
                _ => {}
            }
        }
        generated.len() == recorded.len()
            && generated.iter().zip(recorded).enumerate().all(|(index, (a, b))| {
                a == b
                    || tolerated
                        .iter()
                        .any(|place| place.end().is_some_and(|end| (place.offset..end).contains(&index)))
            })
            && checksums
                .iter()
                .all(|&(rule, target)| checksum::is_valid(rule, target, generated))
    }

    /// Repete a conversa gravada contra o plano e rebaixa a replay o tipo de resposta que sai diferente.
    fn check_reproduction(&mut self) {
        // Conferência com estado novo: parte dos primeiros valores gravados e acompanha as escritas da conversa.
        let fresh = DeviceStore::in_memory();
        let seeded = fresh.seed(&self.initial_first).is_ok();
        let original = std::mem::replace(&mut self.store, Arc::new(fresh));
        let mut state = self.new_session();
        let mut failing = BTreeSet::new();
        if !seeded {
            failing.extend((0..self.types.len()).filter(|&kind| self.reads_state(kind)));
        }
        for item in self.initiated.iter() {
            let rendered = self.render(&mut state, item.message_type, &item.bytes, None);
            if !self.reproduces(item.message_type, &rendered.bytes, &item.bytes) {
                failing.insert(item.message_type);
            }
        }
        for exchange in self.exchanges.iter() {
            // A gravação pode juntar várias sessões: cada pedido volta ao estado em que foi gravado, sem recusa.
            state.cursor = self
                .spec
                .states
                .as_ref()
                .zip(exchange.state.as_deref())
                .map(|(machine, id)| Cursor::at(machine, id));
            let reply = self.respond_checked(&mut state, &exchange.request, false);
            if reply
                .response
                .is_none_or(|response| !self.reproduces(exchange.response_type, &response.bytes, &exchange.response))
            {
                failing.insert(exchange.response_type);
            }
        }
        self.store = original;
        for kind in failing {
            if self.types[kind].mode == Mode::Dynamic {
                Arc::make_mut(&mut self.types)[kind].mode = Mode::Verbatim(Some(FallbackReason::PlanDidNotReproduce));
            }
        }
    }
}

/// Os primeiros e os últimos valores que as leituras gravadas mostram, por chave.
fn recorded_values(data: &DataPlan, recording: &Recording, classified: &[Option<usize>]) -> (Values, Values) {
    let (mut first, mut last) = (Values::new(), Values::new());
    for (message, kind) in recording.messages().iter().zip(classified) {
        let Some(kind) = kind.filter(|&kind| data.reads(kind)) else {
            continue;
        };
        for (key, value) in data.shown(kind, &message.bytes) {
            first.entry(key.clone()).or_insert_with(|| value.clone());
            last.insert(key, value);
        }
    }
    (first, last)
}

/// A regra de enquadramento do tipo e a de reserva, usada quando a primeira não devolve cada gravado inteiro.
fn derive_frame(rules: &[Rule], samples: &[&[u8]]) -> (FrameRule, FrameRule) {
    let delimited = Delimiters::derive(samples).map(FrameRule::Delimited);
    let fallback = delimited.unwrap_or(FrameRule::Unframed);
    if let Some(Rule::Size { place, .. }) = rules.iter().find(|rule| matches!(rule, Rule::Size { .. }))
        && let Some((first, value)) = samples.first().and_then(|first| Some((first, place.read(first)?)))
        && let Ok(delta) = i64::try_from(first.len()).and_then(|total| Ok(total - i64::try_from(value)?))
    {
        // Tamanho em texto fica em posição que acompanha a largura dos campos antes dele: com marcadores, eles mandam.
        if place.format == NumberFormat::AsciiDecimal
            && let Some(rule) = delimited
        {
            return (rule, fallback);
        }
        return (FrameRule::SizePrefixed { place: *place, delta }, fallback);
    }
    // Marcadores de controle (SOH/EOT e afins) mostram texto delimitado: o tamanho das amostras é acaso, e um pedido
    // maior que a gravação seria cortado no tamanho dela.
    let variable = variable_length_markers(samples);
    let primary = match (delimited, samples.split_first()) {
        (Some(rule @ FrameRule::Delimited(markers)), _) if markers.is_control_pair() => rule,
        // Comandos curtos de tamanho variável entre os mesmos marcadores: sem eles, vários comandos chegados juntos
        // no mesmo buffer virariam uma mensagem só.
        _ if variable.is_some() => variable.map_or(fallback, FrameRule::Delimited),
        (_, Some((first, rest))) if rest.iter().all(|sample| sample.len() == first.len()) => {
            FrameRule::Fixed(first.len())
        }
        _ => fallback,
    };
    (primary, fallback)
}

/// Espaço (ou tabulação) que abre a maior parte dos pedidos gravados de um fluxo de texto por linha: todos os pedidos
/// acabam em `\n` e mais da metade começa com o byte, o que mostra um preenchimento que o cliente manda depois do fim de
/// linha e não parte da mensagem. Protocolo binário ou de pedido que não termina em linha fica de fora.
fn derive_line_padding(spec: &Spec, recording: &Recording, classified: &[Option<usize>]) -> Option<u8> {
    let requests: Vec<&[u8]> = recording
        .messages()
        .iter()
        .zip(classified)
        .filter(|(message, kind)| {
            message.direction == Direction::ClientToDevice
                && kind.is_some_and(|index| spec.messages[index].role == MessageRole::Request)
        })
        .map(|(message, _)| message.bytes.as_slice())
        .collect();
    if requests.iter().any(|request| request.last() != Some(&b'\n')) {
        return None;
    }
    b" \t".iter().copied().find(|pad| {
        let padded = requests.iter().filter(|request| request.first() == Some(pad)).count();
        padded >= MIN_PADDED_REQUESTS && padded * 2 > requests.len()
    })
}

/// As trocas de `of_kind` cujo pedido mais se parece com `request`, com a parecença de pelo menos `min`; vazio quando
/// nenhuma chega lá.
fn most_similar<'a>(of_kind: &[&'a Exchange], request: &[u8], min: f32) -> Vec<&'a Exchange> {
    let wanted = TokenBag::of(request);
    let scored: Vec<(f32, &Exchange)> = of_kind
        .iter()
        .map(|exchange| {
            let recorded = exchange.request_tokens.get_or_init(|| TokenBag::of(&exchange.request));
            (bag_similarity(request, &wanted, &exchange.request, recorded), *exchange)
        })
        .collect();
    let best = scored.iter().map(|(score, _)| *score).fold(0.0_f32, f32::max);
    if best < min {
        return Vec::new();
    }
    scored
        .into_iter()
        .filter(|(score, _)| (*score - best).abs() < f32::EPSILON)
        .map(|(_, exchange)| exchange)
        .collect()
}

/// Marcadores de início e de fim de mensagens curtas e de tamanhos diferentes: todas as amostras abrem com o mesmo byte,
/// fecham com o mesmo (outro) byte e nenhum dos dois aparece no meio. Com tamanhos iguais o `Fixed` já separa; o
/// tamanho variável sem campo de tamanho é o que só os marcadores resolvem.
fn variable_length_markers(samples: &[&[u8]]) -> Option<Delimiters> {
    let first = samples.first()?;
    let markers = Delimiters {
        start: *first.first()?,
        end: *first.last()?,
    };
    let varies = samples.iter().any(|sample| sample.len() != first.len());
    let fits = |sample: &&[u8]| match sample {
        [start, interior @ .., end] => {
            *start == markers.start
                && *end == markers.end
                && !interior.contains(&markers.start)
                && !interior.contains(&markers.end)
        }
        _ => false,
    };
    (markers.start != markers.end && varies && samples.iter().all(fits)).then_some(markers)
}

/// Entre as candidatas, a do mesmo estado da conversa, e se essa escolha decidiu entre respostas diferentes.
fn prefer_state<'a>(candidates: &[&'a Exchange], state: Option<&str>) -> (Option<&'a Exchange>, bool) {
    let same_state: Vec<&Exchange> = candidates
        .iter()
        .copied()
        .filter(|exchange| state.is_some() && exchange.state.as_deref() == state)
        .collect();
    let preferred = fullest(same_state).first().copied();
    let dependent = preferred.is_some_and(|chosen| candidates.iter().any(|other| other.response != chosen.response));
    (
        preferred.or_else(|| fullest(candidates.to_vec()).first().copied()),
        dependent,
    )
}

/// As candidatas do mesmo estado da conversa (todas, quando nenhuma é do estado) e se o estado separou respostas
/// diferentes.
fn state_pool<'a>(candidates: &[&'a Exchange], state: Option<&str>) -> (Vec<&'a Exchange>, bool) {
    let same_state: Vec<&Exchange> = state
        .map(|state| {
            candidates
                .iter()
                .copied()
                .filter(|exchange| exchange.state.as_deref() == Some(state))
                .collect()
        })
        .unwrap_or_default();
    if same_state.is_empty() {
        return (fullest(candidates.to_vec()), false);
    }
    let dependent = candidates
        .iter()
        .any(|other| same_state.iter().any(|chosen| other.response != chosen.response));
    (fullest(same_state), dependent)
}

/// Desempate entre candidatas que o conteúdo e o estado não separaram: sai a resposta cujos cabeçalhos são parte
/// estrita dos de outra do mesmo tipo e com a mesma linha inicial (mesmo status). O cliente que depende do cabeçalho a
/// mais não pode recebê-lo só às vezes. A ordem gravada das que ficam se mantém.
fn fullest(pool: Vec<&Exchange>) -> Vec<&Exchange> {
    if pool.len() < 2 {
        return pool;
    }
    let shapes: Vec<_> = pool.iter().map(|exchange| header_shape(&exchange.response)).collect();
    // Poucas formas distintas, muitas trocas: cada candidata é comparada só com as formas.
    let distinct: BTreeSet<_> = pool
        .iter()
        .zip(&shapes)
        .filter_map(|(exchange, shape)| Some((exchange.response_type, shape.as_ref()?)))
        .collect();
    pool.into_iter()
        .zip(&shapes)
        .filter(|(exchange, shape)| {
            !shape.as_ref().is_some_and(|shape| {
                distinct.iter().any(|(response_type, other)| {
                    *response_type == exchange.response_type
                        && other.start_line == shape.start_line
                        && other.names.len() > shape.names.len()
                        && shape.names.is_subset(&other.names)
                })
            })
        })
        .map(|(exchange, _)| exchange)
        .collect()
}

/// Campo que a resposta ecoa do pedido e que não se repete entre os pedidos gravados (o id de transação): ele
/// pareia a resposta com o pedido certo mesmo fora de ordem.
struct Correlation {
    request_field: usize,
    response_field: usize,
}

/// O tipo de pedido que a resposta `ty` está respondendo: o único, ou, quando ela responde a vários, o que classifica os
/// bytes do pedido (sem eles, ou se nenhum deles serve, o principal).
pub(crate) fn answered_request<'a>(
    spec: &'a Spec,
    ty: &MessageType,
    request: Option<&[u8]>,
) -> Option<&'a MessageType> {
    let classified = request
        .and_then(|bytes| classify_in(spec, Direction::ClientToDevice, bytes))
        .map(|index| &spec.messages[index])
        .filter(|candidate| ty.answers(&candidate.id));
    classified.or_else(|| {
        let target = ty.responds_to.as_deref()?;
        spec.messages.iter().find(|candidate| candidate.id == target)
    })
}

fn field_bytes<'a>(ty: &MessageType, bytes: &'a [u8], field: usize) -> Option<&'a [u8]> {
    ty.field_span(bytes, field).and_then(|span| bytes.get(span))
}

/// O campo de correlação do tipo de resposta `kind`; `None` quando ele não ecoa campo nenhum que seja único por pedido.
fn correlation(
    spec: &Spec,
    messages: &[RecordedMessage],
    classified: &[Option<usize>],
    kind: usize,
) -> Option<Correlation> {
    let response = &spec.messages[kind];
    if response.role != MessageRole::Response || response.initiative.is_some() {
        return None;
    }
    let request_kinds: Vec<usize> = response
        .request_ids()
        .filter_map(|target| spec.messages.iter().position(|candidate| candidate.id == target))
        .collect();
    if request_kinds.is_empty() {
        return None;
    }
    response.fields.iter().enumerate().find_map(|(response_field, field)| {
        let Some(FieldRule::Echo(echo)) = field.rule else {
            return None;
        };
        let mut seen = BTreeSet::new();
        let mut count = 0usize;
        for (message, class) in messages.iter().zip(classified) {
            let Some(request_kind) = class.filter(|class| request_kinds.contains(class)) else {
                continue;
            };
            if message.direction != Direction::ClientToDevice {
                continue;
            }
            seen.insert(field_bytes(
                &spec.messages[request_kind],
                &message.bytes,
                echo.request_field,
            )?);
            count += 1;
        }
        (count >= 2 && seen.len() == count).then_some(Correlation {
            request_field: echo.request_field,
            response_field,
        })
    })
}

/// Dá tipo às respostas sem assinatura: a mensagem do dispositivo que não casa com tipo nenhum, ou que casa com um que
/// não responde a nenhum pedido pendente ou não traz o bloco de segundo nível dele (a tag externa comum, que virou
/// opcode de um tipo só), vira o tipo sem assinatura que responde ao pedido pendente e confere pela estrutura.
pub(crate) fn classify_unsigned_replies(spec: &Spec, messages: &[RecordedMessage], classified: &mut [Option<usize>]) {
    let mut pending: Vec<usize> = Vec::new();
    for (message, kind) in messages.iter().zip(classified) {
        if message.direction == Direction::ClientToDevice {
            if let Some(request) = *kind
                && spec.messages[request].role == MessageRole::Request
                && is_answered(&spec.messages[request], &message.bytes)
            {
                pending.push(request);
            }
            continue;
        }
        let answered_by = |ty: &MessageType, pending: &[usize]| {
            pending
                .iter()
                .position(|&request| ty.answers(&spec.messages[request].id))
        };
        let fits = kind.is_some_and(|index| {
            let ty = &spec.messages[index];
            ty.initiative.is_some()
                || answered_by(ty, &pending).is_some()
                    && carries_second_level_block(spec, ty, &message.bytes) != Some(false)
        });
        if !fits && let Some(reply) = classify_reply(spec, &pending, &message.bytes) {
            *kind = Some(reply);
        }
        if let Some(position) = kind.and_then(|index| answered_by(&spec.messages[index], &pending)) {
            pending.remove(position);
        }
    }
}

/// Separa a gravação em pares pedido/resposta e nas mensagens que o dispositivo manda por iniciativa. Só os tipos
/// marcados com `initiative` na especificação saem sozinhos; qualquer outra mensagem do dispositivo só existe como
/// resposta. Só a primeira mensagem do dispositivo depois de um pedido conta como resposta, e um tipo de iniciativa
/// nunca é tomado como resposta.
fn pair_up(
    spec: &Spec,
    types: &[TypePlan],
    recording: &Recording,
    classified: &[Option<usize>],
    states: &[Option<String>],
) -> (Vec<Exchange>, Vec<Initiated>) {
    let messages = recording.messages();
    let mut exchanges = Vec::new();
    let mut initiated = Vec::new();
    let mut requests = 0;
    // Pedidos ainda sem resposta, na ordem em que chegaram: o servidor pode mandar vários em rajada antes da primeira
    // resposta, e cada resposta fecha o pedido mais antigo do tipo a que ela responde.
    let mut pending: Vec<(usize, usize)> = Vec::new();
    let previous = previous_in_session(recording);
    let is_reply = |index: usize| {
        messages[index].direction == Direction::DeviceToClient
            && classified[index].is_some_and(|k| {
                spec.messages[k].role == MessageRole::Response && spec.messages[k].initiative.is_none()
            })
    };
    // Só há rajada comprovada quando duas respostas da mesma conexão seguem coladas, sem pedido no meio; sem isso a
    // resposta é a mensagem logo após o pedido, e um pedido sem resposta não pode roubar a resposta de outro.
    let burst = (0..messages.len()).any(|index| is_reply(index) && previous[index].is_some_and(is_reply));
    let correlations: Vec<Option<Correlation>> = (0..spec.messages.len())
        .map(|kind| correlation(spec, messages, classified, kind))
        .collect();
    for (index, (message, kind)) in messages.iter().zip(classified).enumerate() {
        let Some(kind) = *kind else { continue };
        let ty = &spec.messages[kind];
        match (message.direction, ty.role) {
            (Direction::DeviceToClient, MessageRole::Response) if ty.initiative.is_none() => {
                let session = recording.session_of(index);
                let matches = |&(request_index, request_kind): &(usize, usize)| {
                    recording.session_of(request_index) == session
                        && (ty.responds_to.is_none() || ty.answers(&spec.messages[request_kind].id))
                };
                // Resposta que ecoa um id único do pedido fecha o pedido de mesmo id, não o mais antigo.
                let correlated = correlations[kind].as_ref().and_then(|link| {
                    let echoed = field_bytes(ty, &message.bytes, link.response_field)?;
                    pending.iter().position(|entry| {
                        let (request_index, request_kind) = *entry;
                        matches(entry)
                            && field_bytes(
                                &spec.messages[request_kind],
                                &messages[request_index].bytes,
                                link.request_field,
                            ) == Some(echoed)
                    })
                });
                // O mesmo para o id que volta num bloco TLV.
                let correlated = correlated.or_else(|| {
                    let plan = types[kind].tlv.as_ref()?;
                    pending.iter().position(|entry| {
                        matches(entry) && plan.echoes_request(&messages[entry.0].bytes, &message.bytes) == Some(true)
                    })
                });
                // Sem id correspondente (resposta truncada, id desconhecido) vale o pareamento por ordem.
                let position = if correlated.is_some() {
                    correlated
                } else if burst {
                    pending.iter().position(matches)
                } else {
                    // Sem rajada: só vale o pedido imediatamente anterior na conexão; os demais pendentes dela são
                    // descartados.
                    let keep = pending
                        .iter()
                        .copied()
                        .find(|entry| previous[index] == Some(entry.0) && matches(entry));
                    pending.retain(|&(request_index, _)| recording.session_of(request_index) != session);
                    keep.map(|entry| {
                        pending.push(entry);
                        pending.len() - 1
                    })
                };
                if let Some(position) = position {
                    let (request_index, request_kind) = pending.remove(position);
                    exchanges.push(Exchange {
                        state: states.get(request_index).cloned().flatten(),
                        request_type: request_kind,
                        request: messages[request_index].bytes.clone(),
                        response_type: kind,
                        response: message.bytes.clone(),
                        selector: None,
                        refusal: false,
                        content_key: OnceLock::new(),
                        header_key: OnceLock::new(),
                        copying_key: OnceLock::new(),
                        request_spans: OnceLock::new(),
                        request_tokens: OnceLock::new(),
                    });
                }
            }
            (Direction::DeviceToClient, _) => {
                if let Some(initiative) = &ty.initiative {
                    initiated.push(Initiated {
                        message_type: kind,
                        bytes: message.bytes.clone(),
                        after_requests: requests,
                        delay: recording.delay_before(index),
                        basis: initiative.basis,
                    });
                }
            }
            (Direction::ClientToDevice, MessageRole::Request) => {
                requests += 1;
                // Pedido que a referência não responde não fica à espera: levaria a resposta de outro pedido.
                if is_answered(ty, &message.bytes) {
                    pending.push((index, kind));
                }
            }
            _ => {}
        }
    }
    (exchanges, initiated)
}

/// A mensagem anterior de cada mensagem na mesma conexão.
fn previous_in_session(recording: &Recording) -> Vec<Option<usize>> {
    let mut last = std::collections::BTreeMap::new();
    (0..recording.messages().len())
        .map(|index| last.insert(recording.session_of(index), index))
        .collect()
}

/// Estado da máquina antes de cada mensagem da gravação (`None` sem máquina ou sem tipo casado). Mensagem que o estado
/// não aceita mas o inicial aceita é tomada como nova conexão: a gravação pode juntar várias sessões.
fn recorded_states(spec: &Spec, classified: &[Option<usize>]) -> Vec<Option<String>> {
    let Some(machine) = &spec.states else {
        return vec![None; classified.len()];
    };
    let mut current = machine.initial.as_str();
    classified
        .iter()
        .map(|kind| {
            let id = spec.messages[(*kind)?].id.as_str();
            let from = if machine.accepts(current, id) || !machine.accepts(&machine.initial, id) {
                current
            } else {
                machine.initial.as_str()
            };
            current = machine.next(from, id).unwrap_or(from);
            Some(from.to_owned())
        })
        .collect()
}

/// Nomes dos cabeçalhos de tamanho e de transferência, quando o enquadramento do sentido é por bloco de cabeçalhos.
fn header_names(framing: Option<&StreamFraming>) -> (Option<&str>, Option<&str>) {
    match framing {
        Some(
            StreamFraming::HeaderBlock {
                length_header,
                transfer_header,
            }
            | StreamFraming::InterleavedHeaderBlock {
                length_header,
                transfer_header,
                ..
            },
        ) => (length_header.as_deref(), transfer_header.as_deref()),
        Some(StreamFraming::StatusByte(_)) | None => (None, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATUS: &[u8] = &[0xf0, b'S', 0xf7];
    const LEVEL: &[u8] = &[0xf0, b'L', 0x05, 0xf7];
    const READ: &[u8] = &[0xf0, b'R', 0x01, 0x02, 0xf7];

    fn frames(rule: FrameRule, buffer: &[u8]) -> Vec<usize> {
        let FrameRule::Delimited(markers) = rule else {
            return vec![buffer.len()];
        };
        let mut sizes = Vec::new();
        let mut rest = buffer;
        while let Frame::Complete(len) = markers.frame(rest) {
            sizes.push(len);
            rest = &rest[len..];
        }
        sizes
    }

    #[test]
    fn given_short_commands_of_varying_length_when_deriving_the_frame_then_markers_split_a_burst() {
        let (rule, _) = derive_frame(&[], &[STATUS, LEVEL, READ]);
        let burst = [STATUS, LEVEL, READ, STATUS].concat();
        assert_eq!(frames(rule, &burst), vec![3, 4, 5, 3]);
    }

    #[test]
    fn given_commands_of_one_length_when_deriving_the_frame_then_the_fixed_size_is_kept() {
        let (rule, _) = derive_frame(&[], &[LEVEL, LEVEL]);
        assert!(matches!(rule, FrameRule::Fixed(4)));
    }

    #[test]
    fn given_a_marker_inside_a_command_when_deriving_the_frame_then_no_markers_are_used() {
        let with_marker: &[u8] = &[0xf0, 0xf7, 0x01, 0xf7];
        let (rule, _) = derive_frame(&[], &[STATUS, with_marker]);
        assert!(matches!(rule, FrameRule::Unframed));
    }

    fn answered(state: &str, response: &str) -> Exchange {
        Exchange {
            state: Some(state.to_owned()),
            request_type: 0,
            request: Vec::new(),
            response_type: 1,
            response: response.as_bytes().to_vec(),
            selector: None,
            refusal: false,
            content_key: OnceLock::new(),
            header_key: OnceLock::new(),
            copying_key: OnceLock::new(),
            request_spans: OnceLock::new(),
            request_tokens: OnceLock::new(),
        }
    }

    fn kept(exchanges: &[Exchange]) -> Vec<&[u8]> {
        let pool = fullest(exchanges.iter().collect());
        pool.iter().map(|exchange| exchange.response.as_slice()).collect()
    }

    const BARE: &str = "V 200 OK\r\nSeq: 1\r\n\r\n";
    const FULL: &str = "V 200 OK\r\nSeq: 2\r\nInfo: a\r\n\r\n";

    #[test]
    fn given_a_header_superset_with_the_same_status_when_picking_then_only_the_fuller_replies_stay() {
        let other = "V 200 OK\r\nSeq: 3\r\nInfo: b\r\n\r\n";
        let exchanges = [answered("s1", BARE), answered("s1", FULL), answered("s1", other)];
        assert_eq!(kept(&exchanges), [FULL.as_bytes(), other.as_bytes()]);
    }

    #[test]
    fn given_another_status_or_headers_neither_contains_when_picking_then_every_reply_stays() {
        let refused = "V 401 No\r\nSeq: 1\r\nInfo: a\r\n\r\n";
        let sibling = "V 200 OK\r\nSeq: 1\r\nOther: a\r\n\r\n";
        for second in [refused, "binary"] {
            assert_eq!(kept(&[answered("s1", BARE), answered("s1", second)]).len(), 2);
        }
        assert_eq!(kept(&[answered("s1", FULL), answered("s1", sibling)]).len(), 2);
    }

    #[test]
    fn given_the_fuller_reply_only_in_another_state_when_picking_then_the_state_still_decides() {
        let exchanges = [answered("s1", BARE), answered("s2", FULL)];
        let candidates: Vec<&Exchange> = exchanges.iter().collect();
        let (chosen, dependent) = prefer_state(&candidates, Some("s1"));
        assert_eq!(
            chosen.map(|exchange| exchange.response.as_slice()),
            Some(BARE.as_bytes())
        );
        assert!(dependent);
        assert_eq!(state_pool(&candidates, Some("s1")).0.len(), 1);
        assert_eq!(state_pool(&candidates, None).0.len(), 1);
    }
}
