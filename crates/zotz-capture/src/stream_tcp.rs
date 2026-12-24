//! Remontagem de um fluxo TCP: entrega os bytes de cada sentido em ordem, descarta retransmissão e sinaliza buracos.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use crate::Direction;
use crate::pcap::Timestamp;
use crate::pcap_decode::TcpSegment;
use crate::stream::{Content, Message, SessionInfo, Stats};

/// Os números de sequência têm 32 bits e dão a volta. Internamente trabalhamos em 64 bits, começando acima de 2^32
/// para que "antes do esperado" nunca fique negativo.
const SEQUENCE_ORIGIN: u64 = 1 << 32;

/// Pedaço de carga ainda não entregue.
struct Chunk {
    timestamp: Timestamp,
    data: Vec<u8>,
    /// Bytes que o cabeçalho IP declara e a captura cortou: entram na sequência, mas não têm conteúdo.
    cut_off: u64,
}

impl Chunk {
    fn span(&self) -> u64 {
        self.data.len() as u64 + self.cut_off
    }

    /// Remove os `count` primeiros bytes da sequência do pedaço (parte já entregue por outro segmento).
    fn trim_front(&mut self, count: u64) {
        let from_data = usize::try_from(count).map_or(self.data.len(), |count| count.min(self.data.len()));
        self.data.drain(..from_data);
        self.cut_off -= count - from_data as u64;
    }
}

/// Um sentido do fluxo.
struct Half {
    direction: Direction,
    info: Arc<SessionInfo>,
    /// Próxima posição de sequência esperada. `None` até o primeiro segmento (ou SYN) fixar a base.
    next: Option<u64>,
    /// Segmentos adiantados, por posição inicial.
    pending: BTreeMap<u64, Chunk>,
    pending_bytes: usize,
    finished: bool,
}

impl Half {
    fn new(direction: Direction, info: Arc<SessionInfo>) -> Self {
        Self {
            direction,
            info,
            next: None,
            pending: BTreeMap::new(),
            pending_bytes: 0,
            finished: false,
        }
    }

    fn set_base(&mut self, sequence: u32) {
        self.next.get_or_insert(SEQUENCE_ORIGIN | u64::from(sequence));
    }

    /// Estende um número de 32 bits para a posição de 64 bits mais próxima da esperada.
    fn extend(next: u64, sequence: u32) -> u64 {
        let delta = i64::from(sequence.wrapping_sub(next as u32) as i32);
        next.saturating_add_signed(delta)
    }

    fn emit(&self, timestamp: Timestamp, content: Content, out: &mut VecDeque<Message>) {
        out.push_back(Message {
            timestamp,
            session: Arc::clone(&self.info),
            direction: self.direction,
            content,
        });
    }

    fn deliver(&mut self, chunk: Chunk, out: &mut VecDeque<Message>) {
        let span = chunk.span();
        if !chunk.data.is_empty() {
            self.emit(chunk.timestamp, Content::Data(chunk.data), out);
        }
        if chunk.cut_off > 0 {
            self.emit(
                chunk.timestamp,
                Content::Gap {
                    missing_bytes: chunk.cut_off,
                },
                out,
            );
        }
        self.next = self.next.map(|next| next + span);
    }

    fn accept(
        &mut self,
        segment: &TcpSegment<'_>,
        sequence: u32,
        timestamp: Timestamp,
        max_buffered: usize,
        out: &mut VecDeque<Message>,
        stats: &mut Stats,
    ) {
        let span = segment.payload.len() as u64 + segment.cut_off;
        if span == 0 {
            return;
        }
        let next = *self.next.get_or_insert(SEQUENCE_ORIGIN | u64::from(sequence));
        let mut start = Self::extend(next, sequence);
        if start + span <= next {
            stats.retransmitted_bytes += span;
            return;
        }
        let mut chunk = Chunk {
            timestamp,
            data: segment.payload.to_vec(),
            cut_off: segment.cut_off,
        };
        if start < next {
            // Retransmissão parcial: a parte antiga já foi entregue e vale a primeira versão.
            stats.retransmitted_bytes += next - start;
            chunk.trim_front(next - start);
            start = next;
        }
        if start == next {
            self.deliver(chunk, out);
            self.drain(out, stats);
        } else {
            self.hold(start, chunk, stats);
            // Teto de memória: com o buffer cheio, o buraco à frente é dado como perdido.
            while self.pending_bytes > max_buffered {
                self.skip_hole(out, stats);
            }
        }
    }

    fn hold(&mut self, start: u64, chunk: Chunk, stats: &mut Stats) {
        if let Some(existing) = self.pending.get(&start) {
            if existing.span() >= chunk.span() {
                stats.retransmitted_bytes += chunk.span();
                return;
            }
            self.pending_bytes -= existing.data.len();
        }
        self.pending_bytes += chunk.data.len();
        self.pending.insert(start, chunk);
    }

    /// Entrega o que ficou contíguo com a posição esperada.
    fn drain(&mut self, out: &mut VecDeque<Message>, stats: &mut Stats) {
        while let Some(entry) = self.pending.first_entry() {
            let Some(next) = self.next else { return };
            let start = *entry.key();
            if start > next {
                return;
            }
            let mut chunk = entry.remove();
            self.pending_bytes -= chunk.data.len();
            if start + chunk.span() <= next {
                stats.retransmitted_bytes += chunk.span();
                continue;
            }
            if start < next {
                stats.retransmitted_bytes += next - start;
                chunk.trim_front(next - start);
            }
            self.deliver(chunk, out);
        }
    }

    /// Dá o buraco antes do primeiro segmento adiantado como perdido, sinaliza e segue dali.
    fn skip_hole(&mut self, out: &mut VecDeque<Message>, stats: &mut Stats) {
        let (Some(next), Some((&start, chunk))) = (self.next, self.pending.first_key_value()) else {
            return;
        };
        if start > next {
            self.emit(
                chunk.timestamp,
                Content::Gap {
                    missing_bytes: start - next,
                },
                out,
            );
            self.next = Some(start);
        }
        self.drain(out, stats);
    }

    fn flush(&mut self, out: &mut VecDeque<Message>, stats: &mut Stats) {
        while !self.pending.is_empty() {
            self.skip_hole(out, stats);
        }
    }
}

/// Estado de um fluxo TCP: dois sentidos e o que falta para encerrar.
pub(crate) struct TcpFlow {
    pub(crate) info: Arc<SessionInfo>,
    from_device: Half,
    to_device: Half,
    /// Número de sequência inicial do cliente, quando o SYN foi visto.
    client_isn: Option<u32>,
}

impl TcpFlow {
    pub(crate) fn new(info: Arc<SessionInfo>) -> Self {
        Self {
            from_device: Half::new(Direction::FromDevice, Arc::clone(&info)),
            to_device: Half::new(Direction::ToDevice, Arc::clone(&info)),
            info,
            client_isn: None,
        }
    }

    pub(crate) fn client_isn(&self) -> Option<u32> {
        self.client_isn
    }

    /// Registra que `from_client` é o sentido do cliente para o servidor, para lembrar o SYN inicial.
    pub(crate) fn note_client_syn(&mut self, sequence: u32) {
        self.client_isn = Some(sequence);
    }

    /// Processa um segmento. Devolve `true` quando o fluxo terminou e já foi esvaziado.
    pub(crate) fn push(
        &mut self,
        direction: Direction,
        segment: &TcpSegment<'_>,
        timestamp: Timestamp,
        max_buffered: usize,
        out: &mut VecDeque<Message>,
        stats: &mut Stats,
    ) -> bool {
        let half = match direction {
            Direction::FromDevice => &mut self.from_device,
            Direction::ToDevice => &mut self.to_device,
        };
        // O SYN consome um número de sequência: a carga começa depois dele.
        let payload_sequence = if segment.flags.syn {
            half.set_base(segment.sequence.wrapping_add(1));
            segment.sequence.wrapping_add(1)
        } else {
            segment.sequence
        };
        half.accept(segment, payload_sequence, timestamp, max_buffered, out, stats);
        if segment.flags.fin {
            half.finished = true;
        }
        if segment.flags.rst || (self.from_device.finished && self.to_device.finished) {
            self.flush(out, stats);
            return true;
        }
        false
    }

    pub(crate) fn flush(&mut self, out: &mut VecDeque<Message>, stats: &mut Stats) {
        self.from_device.flush(out, stats);
        self.to_device.flush(out, stats);
    }
}
