//! Sessões em `tokio`: o simulador no papel declarado, servidor que escuta ou cliente que disca.
//!
//! Nos dois papéis o simulador faz o papel do dispositivo: recebe os pedidos (`client_to_device`) e manda as respostas
//! gravadas. A abertura gravada (mensagens do dispositivo antes do primeiro pedido) sai assim que a sessão começa.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::timeout;

use camazotz_spec::ResponseFidelity;

use crate::error::SimError;
use crate::log::SessionLog;
use crate::plan::{Frame, Plan, Response, SessionState};

const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_MAX_MESSAGE_BYTES: usize = 64 * 1024;
const DEFAULT_MAX_UDP_PEERS: usize = 1024;
const READ_CHUNK_BYTES: usize = 4096;

/// Limites de uma sessão. Todo I/O que sai do processo tem timeout, e toda entrada tem teto.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// Sessão sem nenhum byte do peer por este tempo termina sem erro.
    pub idle_timeout: Duration,
    pub write_timeout: Duration,
    /// Bytes que o peer pode mandar sem fechar uma mensagem (TCP) ou tamanho de um datagrama (UDP).
    pub max_message_bytes: usize,
    /// Peers UDP distintos que o servidor atende ao mesmo tempo; o excedente é ignorado e registrado.
    pub max_udp_peers: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            write_timeout: DEFAULT_WRITE_TIMEOUT,
            max_message_bytes: DEFAULT_MAX_MESSAGE_BYTES,
            max_udp_peers: DEFAULT_MAX_UDP_PEERS,
        }
    }
}

/// O simulador: um plano de resposta, um log de sessão e os limites. Clonar é barato (compartilha plano e log).
#[derive(Clone)]
pub struct Simulator {
    plan: Arc<Plan>,
    log: Arc<SessionLog>,
    options: Options,
}

impl Simulator {
    pub fn new(plan: Plan, log: SessionLog, options: Options) -> Self {
        Self {
            plan: Arc::new(plan),
            log: Arc::new(log),
            options,
        }
    }

    pub fn plan(&self) -> &Plan {
        &self.plan
    }

    /// Papel servidor em TCP: atende cada conexão numa tarefa própria até `shutdown` resolver. As sessões em curso
    /// são encerradas junto. Erro de uma sessão vai para o log e não derruba as outras.
    pub async fn serve_tcp(&self, listener: TcpListener, shutdown: impl Future<Output = ()>) -> Result<(), SimError> {
        let mut sessions = JoinSet::new();
        let mut next_session = 0u64;
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                () = &mut shutdown => break,
                accepted = listener.accept() => {
                    let (stream, _peer) = accepted?;
                    next_session += 1;
                    let simulator = self.clone();
                    let session = next_session;
                    sessions.spawn(async move { simulator.run_logged(session, stream).await });
                }
                Some(_) = sessions.join_next(), if !sessions.is_empty() => {}
            }
        }
        sessions.shutdown().await;
        Ok(())
    }

    /// Papel cliente em TCP: disca para `address` e roda uma sessão até o peer fechar ou ficar ocioso.
    pub async fn dial_tcp(&self, address: impl ToSocketAddrs) -> Result<(), SimError> {
        let stream = timeout(self.options.write_timeout, TcpStream::connect(address))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timed out"))??;
        self.run_stream(1, stream).await
    }

    /// Papel servidor em UDP: cada peer ganha uma sessão. Não há abertura, porque não há peer a quem mandá-la.
    pub async fn serve_udp(&self, socket: UdpSocket, shutdown: impl Future<Output = ()>) -> Result<(), SimError> {
        let mut peers: HashMap<SocketAddr, (u64, SessionState)> = HashMap::new();
        let mut buffer = vec![0u8; self.options.max_message_bytes];
        let mut next_session = 0u64;
        tokio::pin!(shutdown);
        loop {
            let (length, peer) = tokio::select! {
                () = &mut shutdown => return Ok(()),
                received = socket.recv_from(&mut buffer) => received?,
            };
            if !peers.contains_key(&peer) {
                if peers.len() >= self.options.max_udp_peers {
                    self.log
                        .error(0, &format!("ignored datagram from {peer}: too many peers"))?;
                    continue;
                }
                next_session += 1;
                peers.insert(peer, (next_session, self.plan.new_session()));
            }
            if let Some((session, state)) = peers.get_mut(&peer)
                && let Some(response) = self.answer(*session, state, &buffer[..length])?
            {
                self.log.sent(*session, &response)?;
                self.send_datagram(&socket, Some(peer), &response).await?;
            }
        }
    }

    /// Papel cliente em UDP: `socket` já está conectado ao peer. Manda a abertura e responde até o peer ficar
    /// ocioso.
    pub async fn dial_udp(&self, socket: UdpSocket) -> Result<(), SimError> {
        let session = 1;
        let mut state = self.plan.new_session();
        for response in self.plan.opening(&mut state) {
            self.log.sent(session, &response)?;
            self.send_datagram(&socket, None, &response).await?;
        }
        let mut buffer = vec![0u8; self.options.max_message_bytes];
        loop {
            let Ok(received) = timeout(self.options.idle_timeout, socket.recv(&mut buffer)).await else {
                return Ok(());
            };
            let length = received?;
            if let Some(response) = self.answer(session, &mut state, &buffer[..length])? {
                self.log.sent(session, &response)?;
                self.send_datagram(&socket, None, &response).await?;
            }
        }
    }

    /// Uma sessão sobre qualquer fluxo de bytes. Termina quando o peer fecha, fica ocioso ou falha.
    pub async fn run_stream<S>(&self, session: u64, mut stream: S) -> Result<(), SimError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut state = self.plan.new_session();
        for response in self.plan.opening(&mut state) {
            self.write_stream(&mut stream, session, &response).await?;
        }
        let mut buffer: Vec<u8> = Vec::new();
        let mut chunk = [0u8; READ_CHUNK_BYTES];
        loop {
            let Ok(read) = timeout(self.options.idle_timeout, stream.read(&mut chunk)).await else {
                return Ok(());
            };
            let read = read?;
            if read == 0 {
                if !buffer.is_empty() {
                    self.handle_stream_message(session, &mut state, &mut stream, &buffer)
                        .await?;
                }
                return Ok(());
            }
            buffer.extend_from_slice(&chunk[..read]);
            loop {
                let length = match self.plan.next_frame(&buffer) {
                    Frame::Incomplete => break,
                    Frame::Complete(length) => length,
                    Frame::Unrecognized => buffer.len(),
                };
                let message: Vec<u8> = buffer.drain(..length).collect();
                self.handle_stream_message(session, &mut state, &mut stream, &message)
                    .await?;
            }
            if buffer.len() > self.options.max_message_bytes {
                return Err(SimError::MessageTooLarge {
                    limit: self.options.max_message_bytes,
                });
            }
        }
    }

    /// Roda a sessão e leva a falha dela para o log, porque ninguém a aguarda.
    async fn run_logged<S>(&self, session: u64, mut stream: S)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        // O fluxo só fecha depois do log da falha: quem espera o fechamento já encontra a entrada.
        if let Err(failure) = self.run_stream(session, &mut stream).await
            && let Err(log_failure) = self.log.error(session, &failure.to_string())
        {
            eprintln!("session {session} failed ({failure}) and the session log is unwritable ({log_failure})");
        }
    }

    async fn handle_stream_message<S>(
        &self,
        session: u64,
        state: &mut SessionState,
        stream: &mut S,
        message: &[u8],
    ) -> Result<(), SimError>
    where
        S: AsyncWrite + Unpin,
    {
        if let Some(response) = self.answer(session, state, message)? {
            self.write_stream(stream, session, &response).await?;
        }
        Ok(())
    }

    /// Registra a mensagem recebida e decide a resposta.
    fn answer(&self, session: u64, state: &mut SessionState, message: &[u8]) -> Result<Option<Response>, SimError> {
        let reply = self.plan.respond(state, message);
        let unanswered = reply
            .response
            .is_none()
            .then(|| ResponseFidelity::fallback(camazotz_spec::FallbackReason::UnknownRequest));
        self.log
            .received(session, reply.request_type.as_deref(), message, unanswered)?;
        Ok(reply.response)
    }

    async fn write_stream<S>(&self, stream: &mut S, session: u64, response: &Response) -> Result<(), SimError>
    where
        S: AsyncWrite + Unpin,
    {
        // O log vem antes da escrita: quem lê a resposta já encontra a entrada, e uma escrita que falha deixa o erro
        // logo depois dela.
        self.log.sent(session, response)?;
        timeout(self.options.write_timeout, async {
            stream.write_all(&response.bytes).await?;
            stream.flush().await
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write timed out"))??;
        Ok(())
    }

    /// `peer` é `None` quando o socket já está conectado.
    async fn send_datagram(
        &self,
        socket: &UdpSocket,
        peer: Option<SocketAddr>,
        response: &Response,
    ) -> Result<(), SimError> {
        let write = async {
            match peer {
                Some(peer) => socket.send_to(&response.bytes, peer).await,
                None => socket.send(&response.bytes).await,
            }
        };
        timeout(self.options.write_timeout, write)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "send timed out"))??;
        Ok(())
    }
}
