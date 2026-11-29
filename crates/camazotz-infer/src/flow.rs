//! Fluxos direcionais: os bytes de uma sessão em um sentido, prontos para a análise de enquadramento.

use std::collections::BTreeMap;
use std::ops::Range;

use camazotz_capture::{CaptureError, Content, Direction, Message, SessionId, Transport};

/// Teto padrão de bytes guardados por fluxo; o que passar disso é descartado e o fluxo fica marcado como truncado.
pub const DEFAULT_MAX_FLOW_BYTES: usize = 4 << 20;

/// Os bytes de uma sessão em um sentido.
///
/// Em TCP, `data` é o fluxo contíguo remontado, sem fronteira de mensagem: os segmentos da captura refletem a
/// rede, não o protocolo. Em UDP, `datagrams` guarda a fronteira de cada datagrama dentro de `data`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flow {
    pub session: SessionId,
    pub direction: Direction,
    pub transport: Transport,
    pub data: Vec<u8>,
    /// Fronteiras dos datagramas dentro de `data`; vazio em TCP.
    pub datagrams: Vec<Range<usize>>,
    /// O fluxo TCP tinha um buraco (bytes ausentes da captura): `data` termina antes dele.
    pub ends_at_gap: bool,
    /// Bytes acima do teto foram descartados.
    pub truncated: bool,
}

impl Flow {
    /// Fluxo TCP a partir de bytes já contíguos (útil em testes e para fontes que não passam pela captura).
    pub fn stream(session: SessionId, direction: Direction, data: Vec<u8>) -> Self {
        Self {
            session,
            direction,
            transport: Transport::Tcp,
            data,
            datagrams: Vec::new(),
            ends_at_gap: false,
            truncated: false,
        }
    }

    /// Fluxo UDP a partir dos datagramas, na ordem em que apareceram.
    pub fn datagrams(session: SessionId, direction: Direction, datagrams: &[&[u8]]) -> Self {
        let mut data = Vec::new();
        let mut ranges = Vec::with_capacity(datagrams.len());
        for datagram in datagrams {
            let start = data.len();
            data.extend_from_slice(datagram);
            ranges.push(start..data.len());
        }
        Self {
            session,
            direction,
            transport: Transport::Udp,
            data,
            datagrams: ranges,
            ends_at_gap: false,
            truncated: false,
        }
    }

    /// Agrupa as mensagens da captura em fluxos por sessão e sentido, na ordem em que cada fluxo aparece.
    ///
    /// Em TCP o fluxo vale só até o primeiro buraco: depois dele o alinhamento com as fronteiras de mensagem é
    /// desconhecido, e adivinhá-lo contaminaria a detecção. O primeiro erro de leitura interrompe a coleta.
    pub fn collect(
        messages: impl IntoIterator<Item = Result<Message, CaptureError>>,
        max_bytes_per_flow: usize,
    ) -> Result<Vec<Flow>, CaptureError> {
        let mut order: Vec<(SessionId, Direction)> = Vec::new();
        let mut flows: BTreeMap<(u64, bool), Flow> = BTreeMap::new();
        for message in messages {
            let message = message?;
            let key = (message.session.id.0, message.direction == Direction::FromDevice);
            let flow = flows.entry(key).or_insert_with(|| {
                order.push((message.session.id, message.direction));
                Flow {
                    session: message.session.id,
                    direction: message.direction,
                    transport: message.session.transport,
                    data: Vec::new(),
                    datagrams: Vec::new(),
                    ends_at_gap: false,
                    truncated: false,
                }
            });
            flow.append(&message.content, max_bytes_per_flow);
        }
        Ok(order
            .into_iter()
            .filter_map(|(session, direction)| flows.remove(&(session.0, direction == Direction::FromDevice)))
            .collect())
    }

    fn append(&mut self, content: &Content, max_bytes: usize) {
        if self.ends_at_gap || self.truncated {
            return;
        }
        match content {
            Content::Gap { .. } => self.ends_at_gap = true,
            Content::Data(bytes) => {
                let room = max_bytes.saturating_sub(self.data.len());
                let take = bytes.len().min(room);
                let start = self.data.len();
                self.data.extend_from_slice(&bytes[..take]);
                if self.transport == Transport::Udp && take > 0 {
                    self.datagrams.push(start..self.data.len());
                }
                self.truncated = take < bytes.len();
            }
        }
    }
}
