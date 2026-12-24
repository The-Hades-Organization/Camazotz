//! Relay UDP: um socket de saída por par, um datagrama por registro.
//!
//! O socket de escuta é um só e fica com o relay. Cada endereço de origem novo ganha uma tarefa própria, com um
//! socket de saída ligado a uma porta efêmera e conectado ao `upstream`: o dispositivo (ou o servidor real) enxerga um
//! par por cliente, e a resposta volta ao cliente certo. A tarefa termina quando o par fica calado por
//! `udp_idle_timeout`; o próximo datagrama do mesmo endereço abre outra sessão, com número novo.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until};

use super::{Clock, DeviceRole, Direction, Entry, MAX_PAYLOAD, Record, RelayConfig, RelayReport, SessionError};

/// Datagramas à espera de uma tarefa de par; acima disso o datagrama é descartado, como a rede faria.
const PEER_QUEUE: usize = 64;
/// Pares distintos lembrados para avisar uma só vez por endereço recusado (limita a memória sob abuso).
const MAX_WARNED: usize = 1024;

/// Datagrama recebido na porta de escuta.
pub(super) struct Datagram {
    pub(super) peer: SocketAddr,
    pub(super) payload: Vec<u8>,
    /// O datagrama passou do limite de [`MAX_PAYLOAD`].
    pub(super) truncated: bool,
}

/// O que o despacho precisa do laço principal do relay.
pub(super) struct Env<'a> {
    pub(super) config: &'a RelayConfig,
    pub(super) clock: &'a Clock,
    pub(super) records: &'a mpsc::Sender<Entry>,
    pub(super) slots: &'a Arc<Semaphore>,
    pub(super) socket: &'a Arc<UdpSocket>,
    pub(super) sessions: &'a mut JoinSet<Result<(), SessionError>>,
    pub(super) report: &'a mut RelayReport,
    pub(super) next_id: &'a mut u64,
}

/// Pares com sessão aberta.
#[derive(Default)]
pub(super) struct Peers {
    open: HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>,
    warned: HashSet<SocketAddr>,
}

impl Peers {
    /// Entrega o datagrama à tarefa do par, abrindo uma sessão se o par é novo (ou expirou).
    pub(super) fn dispatch(&mut self, env: &mut Env<'_>, datagram: Datagram) {
        let Datagram {
            peer,
            payload,
            truncated,
        } = datagram;
        if truncated {
            env.report.sessions_failed += 1;
            env.report.last_failure = Some(SessionError::DatagramTooLarge.to_string());
            return;
        }
        let payload = match self.open.get(&peer) {
            Some(queue) => match queue.try_send(payload) {
                Ok(()) => return,
                // Fila cheia: o datagrama se perde, como numa rede congestionada.
                Err(mpsc::error::TrySendError::Full(_)) => return,
                // A tarefa já terminou (expirou): este datagrama abre a sessão seguinte.
                Err(mpsc::error::TrySendError::Closed(payload)) => payload,
            },
            None => payload,
        };
        // Sessões expiradas saem do mapa aqui: sem isso cada endereço visto deixaria um remetente morto.
        self.open.retain(|_, queue| !queue.is_closed());
        self.open.remove(&peer);
        let Ok(permit) = Arc::clone(env.slots).try_acquire_owned() else {
            env.report.sessions_rejected += 1;
            if self.warned.len() < MAX_WARNED && self.warned.insert(peer) {
                eprintln!("relay: ignored datagram from {peer}: too many sessions");
            }
            return;
        };
        *env.next_id += 1;
        env.report.sessions_accepted += 1;
        let (queue, inbox) = mpsc::channel(PEER_QUEUE);
        self.open.insert(peer, queue);
        let ctx = PeerContext {
            id: *env.next_id,
            role: env.config.role,
            peer,
            upstream: env.config.upstream,
            idle: env.config.udp_idle_timeout,
            clock: Arc::clone(env.clock),
            records: env.records.clone(),
            listen: Arc::clone(env.socket),
        };
        env.sessions.spawn(async move {
            let outcome = run_peer(ctx, payload, inbox).await;
            drop(permit);
            outcome
        });
    }
}

struct PeerContext {
    id: u64,
    role: DeviceRole,
    peer: SocketAddr,
    upstream: SocketAddr,
    idle: Duration,
    clock: Clock,
    records: mpsc::Sender<Entry>,
    listen: Arc<UdpSocket>,
}

impl PeerContext {
    async fn record(&self, direction: Direction, payload: &[u8]) -> Result<(), SessionError> {
        self.records
            .send(Entry::Data(Record {
                session: self.id,
                timestamp_ns: (self.clock)(),
                direction,
                payload: payload.to_vec(),
            }))
            .await
            .map_err(|_| SessionError::RecordingClosed)
    }
}

/// Atende um par até ele ficar calado por `idle`. O fim por inatividade é normal, não falha.
async fn run_peer(ctx: PeerContext, first: Vec<u8>, mut inbox: mpsc::Receiver<Vec<u8>>) -> Result<(), SessionError> {
    // No papel servidor quem escreve na porta de escuta é o cliente legítimo; no papel cliente, o dispositivo.
    let (from_peer, from_upstream) = match ctx.role {
        DeviceRole::Server => (Direction::ToDevice, Direction::FromDevice),
        DeviceRole::Client => (Direction::FromDevice, Direction::ToDevice),
    };
    let bind: SocketAddr = if ctx.upstream.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let out = UdpSocket::bind(bind).await.map_err(SessionError::Io)?;
    out.connect(ctx.upstream).await.map_err(SessionError::Connect)?;

    ctx.record(from_peer, &first).await?;
    out.send(&first).await.map_err(SessionError::Io)?;
    let mut deadline = Instant::now() + ctx.idle;
    let mut buf = vec![0u8; MAX_PAYLOAD + 1];
    let mut open = true;
    loop {
        tokio::select! {
            () = sleep_until(deadline) => {
                // Fecha a fila e esvazia o que chegou no limite: um datagrama aceito por `try_send` não se perde.
                inbox.close();
                open = false;
                let mut late = false;
                while let Ok(datagram) = inbox.try_recv() {
                    ctx.record(from_peer, &datagram).await?;
                    out.send(&datagram).await.map_err(SessionError::Io)?;
                    late = true;
                }
                if !late {
                    return Ok(());
                }
                deadline = Instant::now() + ctx.idle;
            }
            datagram = inbox.recv(), if open => {
                let Some(datagram) = datagram else { return Ok(()) };
                ctx.record(from_peer, &datagram).await?;
                out.send(&datagram).await.map_err(SessionError::Io)?;
                deadline = Instant::now() + ctx.idle;
            }
            received = out.recv(&mut buf) => {
                let len = received.map_err(SessionError::Io)?;
                if len > MAX_PAYLOAD {
                    return Err(SessionError::DatagramTooLarge);
                }
                ctx.record(from_upstream, &buf[..len]).await?;
                ctx.listen.send_to(&buf[..len], ctx.peer).await.map_err(SessionError::Io)?;
                deadline = Instant::now() + ctx.idle;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context(upstream: SocketAddr, listen: Arc<UdpSocket>, records: mpsc::Sender<Entry>) -> PeerContext {
        PeerContext {
            id: 1,
            role: DeviceRole::Server,
            peer: listen.local_addr().expect("local address"),
            upstream,
            idle: Duration::ZERO,
            clock: Arc::new(|| 0),
            records,
            listen,
        }
    }

    #[tokio::test]
    async fn given_a_datagram_queued_at_the_idle_limit_when_the_peer_expires_then_it_is_recorded_and_forwarded() {
        // Com prazo zero o ramo do fim por inatividade e o da fila ficam prontos juntos; qualquer um que ganhe, o
        // segundo datagrama tem de ser gravado e encaminhado.
        for _ in 0..20 {
            let upstream = UdpSocket::bind("127.0.0.1:0").await.expect("bind upstream");
            let listen = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind listener"));
            let (records, mut recorded) = mpsc::channel(8);
            let ctx = context(upstream.local_addr().expect("address"), listen, records);
            let (queue, inbox) = mpsc::channel(PEER_QUEUE);
            queue.try_send(b"second".to_vec()).expect("queue");

            run_peer(ctx, b"first".to_vec(), inbox)
                .await
                .expect("peer ends normally");

            let mut buf = [0u8; 16];
            for expected in [&b"first"[..], &b"second"[..]] {
                let len = upstream.recv(&mut buf).await.expect("forwarded");
                assert_eq!(&buf[..len], expected);
            }
            let mut payloads = Vec::new();
            while let Ok(Entry::Data(record)) = recorded.try_recv() {
                payloads.push(record.payload);
            }
            assert_eq!(payloads, [b"first".to_vec(), b"second".to_vec()]);
        }
    }

    #[test]
    fn given_an_expired_peer_when_another_peer_opens_then_the_dead_sender_leaves_the_map() {
        let dead: SocketAddr = "192.0.2.1:1000".parse().expect("address");
        let live: SocketAddr = "192.0.2.2:1000".parse().expect("address");
        let mut peers = Peers::default();
        let (gone, inbox) = mpsc::channel(1);
        drop(inbox);
        let (kept, _inbox) = mpsc::channel(1);
        peers.open.insert(dead, gone);
        peers.open.insert(live, kept);

        peers.open.retain(|_, queue| !queue.is_closed());

        assert!(!peers.open.contains_key(&dead));
        assert!(peers.open.contains_key(&live));
    }
}
