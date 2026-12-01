//! `diff` em modo de escuta: o dispositivo disca para nós. Abrimos duas portas, esperamos um dispositivo em cada uma
//! (A e B), fazemos o papel do servidor enviando aos dois a mesma sequência de pedidos e comparamos as respostas.
//!
//! É modo ativo: envia tráfego a um dispositivo. Só começa com o consentimento explícito de [`ListenConfig`], e o
//! dispositivo é o que se conectou à porta que o chamador declarou.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use camazotz_spec::{DeviceRole, Direction, MessageRole, SemanticClass, Spec, Transport};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::timeout;

use crate::diff::{DiffError, DiffReport, FieldDivergences, collect_replies, compare_peer_replies, percent};
use crate::diff_compare::Comparer;
use crate::diff_link::{Link, LinkError, LinkOptions, Reply};
use crate::diff_rules::match_type;
use crate::dynamic::place_of;
use crate::wire::{NumberFormat, Place};

/// Como o relatório chama o datagrama com que o dispositivo UDP se declara.
const FIRST_DATAGRAM: &str = "first datagram of the device";

/// Passo do id de transação quando a especificação não diz qual é.
const DEFAULT_COUNTER_STEP: u64 = 1;

/// Como escutar os dois dispositivos.
#[derive(Debug, Clone)]
pub struct ListenConfig {
    /// Onde esperar o dispositivo A (a referência).
    pub reference: SocketAddr,
    /// Onde esperar o dispositivo B (o candidato).
    pub candidate: SocketAddr,
    pub options: LinkOptions,
    /// Tempo máximo esperando cada dispositivo discar.
    pub accept_timeout: Duration,
    /// Confirma que o chamador sabe que o modo envia pedidos ao dispositivo.
    pub allow_active: bool,
}

/// As duas portas já abertas; separado de [`ListenedPair::run`] para o chamador poder anunciar onde espera (e usar a
/// porta 0 e descobrir a escolhida).
#[derive(Debug)]
pub struct ListenedPair {
    reference: Listening,
    candidate: Listening,
    config: ListenConfig,
}

/// Porta à espera do dispositivo: em TCP ele conecta; em UDP o primeiro datagrama dele o declara.
#[derive(Debug)]
enum Listening {
    Tcp(TcpListener),
    Udp(UdpSocket),
}

impl Listening {
    async fn bind(transport: Transport, address: SocketAddr) -> Result<Self, DiffError> {
        match transport {
            Transport::Tcp => TcpListener::bind(address).await.map(Self::Tcp),
            Transport::Udp => UdpSocket::bind(address).await.map(Self::Udp),
        }
        .map_err(DiffError::Listen)
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        match self {
            Self::Tcp(listener) => listener.local_addr(),
            Self::Udp(socket) => socket.local_addr(),
        }
    }
}

/// Quem discou em cada porta.
#[derive(Debug, Clone, PartialEq)]
pub struct ListenOutcome {
    pub report: DiffReport,
    pub reference_peer: SocketAddr,
    pub candidate_peer: SocketAddr,
}

/// As respostas coletadas dos dois dispositivos, com os pedidos que de fato foram enviados (ids renovados).
#[derive(Debug, Clone)]
pub struct ListenedReplies {
    pub requests: Vec<Vec<u8>>,
    pub first: Vec<Reply>,
    pub second: Vec<Reply>,
    /// Em UDP, o datagrama com que cada dispositivo se declarou (A, B); ausente em TCP.
    pub first_datagrams: Option<(Vec<u8>, Vec<u8>)>,
    pub reference_peer: SocketAddr,
    pub candidate_peer: SocketAddr,
}

impl ListenConfig {
    /// Abre as duas portas depois de conferir o consentimento. Nada é aberto sem ele.
    pub async fn bind(self, spec: &Spec) -> Result<ListenedPair, DiffError> {
        if !self.allow_active {
            return Err(DiffError::ActiveModeNotAllowed);
        }
        if spec.protocol.device_role != DeviceRole::Client {
            return Err(DiffError::ListenNeedsDialingDevice);
        }
        let transport = spec.protocol.transport;
        let reference = Listening::bind(transport, self.reference).await?;
        let candidate = Listening::bind(transport, self.candidate).await?;
        Ok(ListenedPair {
            reference,
            candidate,
            config: self,
        })
    }
}

impl ListenedPair {
    /// Endereços em que as portas escutam, na ordem (A, B).
    pub fn local_addrs(&self) -> Result<(SocketAddr, SocketAddr), DiffError> {
        let reference = self.reference.local_addr().map_err(DiffError::Listen)?;
        let candidate = self.candidate.local_addr().map_err(DiffError::Listen)?;
        Ok((reference, candidate))
    }

    /// Espera os dois dispositivos, envia a eles os pedidos (com ids de transação novos) e devolve as respostas.
    pub async fn collect(self, spec: &Spec, requests: &[Vec<u8>]) -> Result<ListenedReplies, DiffError> {
        let Self {
            reference,
            candidate,
            config,
        } = self;
        let (reference, candidate) = tokio::join!(accept_link(reference, &config), accept_link(candidate, &config));
        let (reference, reference_peer, reference_datagram) = reference.map_err(DiffError::Reference)?;
        let (candidate, candidate_peer, candidate_datagram) = candidate.map_err(DiffError::Candidate)?;
        let requests = renew_counters(spec, requests);
        let (first, second) = tokio::join!(
            collect_replies(reference, &requests),
            collect_replies(candidate, &requests)
        );
        Ok(ListenedReplies {
            requests,
            first,
            second,
            first_datagrams: reference_datagram.zip(candidate_datagram),
            reference_peer,
            candidate_peer,
        })
    }

    /// Espera os dois dispositivos, envia a eles os pedidos (com ids de transação novos) e compara as respostas.
    pub async fn run(self, spec: &Spec, requests: &[Vec<u8>]) -> Result<ListenOutcome, DiffError> {
        let replies = self.collect(spec, requests).await?;
        let mut report = compare_peer_replies(spec, &replies.requests, &replies.first, &replies.second);
        if let Some((reference, candidate)) = &replies.first_datagrams {
            add_first_datagrams(&mut report, spec, reference, candidate);
        }
        Ok(ListenOutcome {
            report,
            reference_peer: replies.reference_peer,
            candidate_peer: replies.candidate_peer,
        })
    }
}

/// Soma ao relatório a comparação dos datagramas com que os dispositivos se declararam. Entra como uma troca a mais,
/// antes dos pedidos: as divergências dela levam `exchange` 0 e o [`FIRST_DATAGRAM`] no detalhe, e a numeração dos
/// pedidos não muda.
fn add_first_datagrams(report: &mut DiffReport, spec: &Spec, reference: &[u8], candidate: &[u8]) {
    // Nenhum pedido precede o datagrama: o tipo que o explica pode ser qualquer um que o dispositivo envia, e o
    // comparador só casa respostas.
    let mut unprompted = spec.clone();
    for message in &mut unprompted.messages {
        if message.direction == Direction::DeviceToClient {
            message.role = MessageRole::Response;
        }
    }
    let mut comparer = Comparer::new(&unprompted);
    let mut divergences = comparer.compare(0, None, Some(reference), Some(candidate)).divergences;
    for divergence in &mut divergences {
        divergence.detail = Some(match divergence.detail.take() {
            Some(detail) => format!("{FIRST_DATAGRAM}: {detail}"),
            None => FIRST_DATAGRAM.to_string(),
        });
        match report
            .by_field
            .iter_mut()
            .find(|entry| entry.message_type == divergence.message_type && entry.field == divergence.field)
        {
            Some(entry) => entry.count += 1,
            None => report.by_field.push(FieldDivergences {
                message_type: divergence.message_type.clone(),
                field: divergence.field.clone(),
                count: 1,
            }),
        }
    }
    report
        .by_field
        .sort_by(|a, b| (&a.message_type, &a.field).cmp(&(&b.message_type, &b.field)));
    report.total += 1;
    report.equivalent += usize::from(divergences.is_empty());
    report.equivalent_percent = percent(report.equivalent, report.total);
    report.divergences.splice(0..0, divergences);
    for warning in comparer.into_warnings() {
        if !report.warnings.contains(&warning) {
            report.warnings.push(warning);
        }
    }
}

/// A conexão com um dispositivo, o endereço dele e, em UDP, o datagrama que o declarou.
type Accepted = (Link, SocketAddr, Option<Vec<u8>>);

async fn accept_link(listening: Listening, config: &ListenConfig) -> Result<Accepted, LinkError> {
    match listening {
        Listening::Tcp(listener) => {
            let (stream, peer) = timeout(config.accept_timeout, listener.accept())
                .await
                .map_err(|_| LinkError::AcceptTimeout)?
                .map_err(LinkError::Accept)?;
            Ok((Link::from_accepted(stream, config.options.clone())?, peer, None))
        }
        Listening::Udp(socket) => {
            // O primeiro datagrama declara o dispositivo (o endereço de origem). Não responde a pedido nenhum, mas é
            // saída do dispositivo e entra na comparação.
            let mut first = vec![0u8; config.options.max_message_len];
            let (length, peer) = timeout(config.accept_timeout, socket.recv_from(&mut first))
                .await
                .map_err(|_| LinkError::AcceptTimeout)?
                .map_err(LinkError::Accept)?;
            socket.connect(peer).await.map_err(LinkError::Accept)?;
            first.truncate(length);
            Ok((
                Link::from_connected_udp(socket, config.options.clone()),
                peer,
                Some(first),
            ))
        }
    }
}

#[derive(Clone, Copy)]
enum Recorded {
    Nothing,
    /// Cresceu a cada pedido até este valor.
    Rising(u64),
    NotACounter,
}

/// Dá a cada pedido um valor novo nos campos de contador (o id de transação): continua a sequência depois do maior
/// valor gravado, no passo da regra, de modo que o id seja novo e cresça de um pedido para o seguinte. O contador
/// vale para a família de tipos, então a sequência é por posição do campo e não por tipo. Pedido que nenhum tipo
/// explica segue como gravado.
fn renew_counters(spec: &Spec, requests: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let types: Vec<_> = requests
        .iter()
        .map(|request| match_type(spec, Direction::ClientToDevice, Some(MessageRole::Request), request))
        .collect();
    // (deslocamento, largura) -> como o campo se comportou nas gravações; só o que cresce estritamente é contador, e
    // renovar o resto corromperia o pedido.
    let mut highest: HashMap<(usize, usize), Recorded> = HashMap::new();
    for (request, found) in requests.iter().zip(&types) {
        for field in found.iter().flat_map(|found| &found.fields) {
            if field.semantics != SemanticClass::Counter {
                continue;
            }
            let Some(value) = place_of(field, Some(request)).read(request) else {
                continue;
            };
            let seen = highest.entry((field.offset, field.width)).or_insert(Recorded::Nothing);
            *seen = match *seen {
                Recorded::Nothing => Recorded::Rising(value),
                Recorded::Rising(previous) if value > previous => Recorded::Rising(value),
                Recorded::Rising(_) | Recorded::NotACounter => Recorded::NotACounter,
            };
        }
    }
    let mut issued: HashMap<(usize, usize), u64> = HashMap::new();
    let mut renewed = Vec::with_capacity(requests.len());
    for (request, found) in requests.iter().zip(&types) {
        let mut request = request.clone();
        for field in found.iter().flat_map(|found| &found.fields) {
            if field.semantics != SemanticClass::Counter {
                continue;
            }
            let key = (field.offset, field.width);
            let Some(Recorded::Rising(top)) = highest.get(&key) else {
                continue;
            };
            let place = place_of(field, Some(&request));
            let count = issued.entry(key).or_default();
            *count += 1;
            let step = match field.rule {
                Some(camazotz_spec::FieldRule::Counter(rule)) => rule.step.unwrap_or(DEFAULT_COUNTER_STEP),
                _ => DEFAULT_COUNTER_STEP,
            };
            let value = wrap_into(place, top.wrapping_add(step.wrapping_mul(*count)));
            // Valor que não cabe na largura deixa o campo como gravado: o diff segue, só sem id novo.
            place.write(&mut request, value);
        }
        renewed.push(request);
    }
    renewed
}

/// Leva o valor à faixa do campo: em decimal a faixa não é potência de dois, então máscara de bits não serve.
fn wrap_into(place: Place, value: u64) -> u64 {
    match (place.format, place.max_value().checked_add(1)) {
        (NumberFormat::AsciiDecimal, Some(range)) => value % range,
        _ => value & place.max_value(),
    }
}

#[cfg(test)]
mod tests {
    use camazotz_spec::{
        Confidence, CounterRule, Endianness, Field, FieldRule, MessageType, Opcode, Protocol, Spec, Transport,
    };

    use super::*;

    fn counter_field(rule: Option<FieldRule>) -> Field {
        Field {
            name: "id".to_string(),
            offset: 1,
            width: 3,
            endianness: Endianness::Big,
            semantics: SemanticClass::Counter,
            confidence: Confidence::new(1.0).expect("valid confidence"),
            evidence: vec![0],
            rule,
            delimiter: None,
            width_from: None,
        }
    }

    fn spec(rule: Option<FieldRule>) -> Spec {
        let mut spec = Spec::new(Protocol {
            name: "target-01".to_string(),
            transport: Transport::Tcp,
            device_role: DeviceRole::Client,
            port: None,
            decryption: None,
        });
        spec.messages = vec![MessageType {
            id: "ping".to_string(),
            opcode: Some(Opcode {
                offset: 0,
                width: 1,
                endianness: Endianness::Big,
                mask: None,
                value: 0x01,
            }),
            type_key: None,
            direction: Direction::ClientToDevice,
            role: MessageRole::Request,
            responds_to: None,
            responds_to_also: Vec::new(),
            answered_opcodes: Vec::new(),
            fidelity: None,
            segmentation: None,
            initiative: None,
            fields: vec![counter_field(rule)],
        }];
        spec
    }

    #[test]
    fn counters_continue_after_the_highest_recorded_value() {
        let requests = vec![b"\x01007".to_vec(), b"\x01008".to_vec()];
        let renewed = renew_counters(&spec(None), &requests);
        assert_eq!(renewed, vec![b"\x01009".to_vec(), b"\x01010".to_vec()]);
    }

    #[test]
    fn counters_follow_the_step_of_the_rule() {
        let rule = FieldRule::Counter(CounterRule {
            step: Some(2),
            wrap: None,
            shared_across_types: true,
        });
        let renewed = renew_counters(&spec(Some(rule)), &[b"\x01010".to_vec()]);
        assert_eq!(renewed, vec![b"\x01012".to_vec()]);
    }

    #[test]
    fn requests_no_type_explains_stay_as_recorded() {
        let requests = vec![b"\x02007".to_vec()];
        assert_eq!(renew_counters(&spec(None), &requests), requests);
    }

    #[test]
    fn a_counter_field_that_does_not_grow_is_left_alone() {
        let requests = vec![b"\x01007".to_vec(), b"\x01003".to_vec()];
        assert_eq!(renew_counters(&spec(None), &requests), requests);
    }

    #[test]
    fn decimal_counters_wrap_at_their_width() {
        let renewed = renew_counters(&spec(None), &[b"\x01999".to_vec()]);
        assert_eq!(renewed, vec![b"\x01000".to_vec()]);
    }

    #[test]
    fn no_requests_gives_no_requests() {
        assert!(renew_counters(&spec(None), &[]).is_empty());
    }
}
