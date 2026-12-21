//! Uma porta para vários canais: um listener só aceita, espia os primeiros bytes de cada conexão e a entrega ao canal
//! cuja especificação reconhece ali um pedido, com os bytes espiados devolvidos à leitura. Nenhum reconhecendo, vai
//! para o primeiro canal dado em `--listen` com esse endereço.
//!
//! Com `--instances`, cada instância tem a própria porta (a base mais o índice), dividida do mesmo jeito.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout_at};

use super::error::CliError;
use super::serve::{announce, bind_tcp, instance_addresses};
use crate::Simulator;
use crate::plan::Frame;

/// Quanto esperar pelos primeiros bytes antes de entregar a conexão ao primeiro canal (protocolo em que o dispositivo
/// fala primeiro, ou cliente calado).
const PEEK_TIMEOUT: Duration = Duration::from_secs(1);
/// Quanto cada leitura do prefixo pede: um pedido costuma se identificar nas primeiras centenas de bytes.
const PEEK_READ_BYTES: usize = 1024;
/// Bytes espiados no máximo: um pedido que nenhum canal reconhece até aqui vai para o primeiro.
const PEEK_LIMIT: usize = 16 * 1024;
/// Conexões aceitas que esperam o canal pegá-las.
const QUEUE: usize = 64;

/// Uma conexão aceita na porta dividida, com os bytes já espiados na frente da leitura.
pub(super) struct Replayed {
    prefix: Vec<u8>,
    position: usize,
    inner: TcpStream,
}

impl AsyncRead for Replayed {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.position < this.prefix.len() {
            let rest = &this.prefix[this.position..];
            let length = rest.len().min(buf.remaining());
            buf.put_slice(&rest[..length]);
            this.position += length;
            if this.position == this.prefix.len() {
                // Os bytes espiados já foram lidos: a memória volta.
                this.prefix = Vec::new();
                this.position = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Replayed {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Um canal que já está pronto para receber conexões: o simulador que classifica (o da primeira instância) e para
/// onde vai a conexão de cada instância.
struct Member {
    classifier: Simulator,
    senders: Vec<mpsc::Sender<Replayed>>,
}

#[derive(Default)]
struct Members {
    joined: HashMap<&'static str, Member>,
    /// Canais que terminaram (ou falharam antes de entrar): a porta não espera mais por eles.
    left: HashSet<&'static str>,
    /// Instâncias da porta: a do primeiro canal a entrar; os outros têm de ter as mesmas.
    instances: Option<usize>,
}

/// Uma porta dividida: o endereço base, os canais na ordem de `--listen` e quem já entrou.
pub(super) struct SharedPort {
    address: SocketAddr,
    channels: Vec<&'static str>,
    members: Mutex<Members>,
    /// Avisa a cada entrada ou saída de canal.
    changed: watch::Sender<()>,
}

/// O destino de uma conexão: o canal, o simulador que classifica e a fila da instância.
struct Route {
    classifier: Simulator,
    sender: mpsc::Sender<Replayed>,
}

impl SharedPort {
    pub(super) fn new(address: SocketAddr, channels: Vec<&'static str>) -> Arc<Self> {
        Arc::new(Self {
            address,
            channels,
            members: Mutex::new(Members::default()),
            changed: watch::Sender::new(()),
        })
    }

    pub(super) fn address(&self) -> SocketAddr {
        self.address
    }

    /// Os canais da porta, na ordem em que a conexão sem dono os procura.
    #[cfg(test)]
    pub(super) fn channels(&self) -> &[&'static str] {
        &self.channels
    }

    /// O canal `name` entra com `instances` instâncias. O primeiro a entrar abre os listeners e começa a aceitar até
    /// `stop`; cada canal recebe uma fila de conexões por instância.
    pub(super) async fn join(
        self: &Arc<Self>,
        name: &'static str,
        classifier: Simulator,
        instances: usize,
        stop: watch::Receiver<bool>,
    ) -> Result<Vec<mpsc::Receiver<Replayed>>, CliError> {
        let mut members = self.members.lock().await;
        match members.instances {
            Some(count) if count != instances => {
                return Err(CliError::usage(format!(
                    "channel `{name}` has {instances} instance(s) and shares {} with {count}",
                    self.address
                )));
            }
            Some(_) => {}
            None => {
                let mut listeners = Vec::with_capacity(instances);
                for address in instance_addresses(self.address, instances)? {
                    let listener = bind_tcp(address).await?;
                    let label = format!("channels {} on one port", self.channels.join(", "));
                    announce(listener.local_addr(), "tcp", Some(&label))?;
                    listeners.push(listener);
                }
                for (instance, listener) in listeners.into_iter().enumerate() {
                    tokio::spawn(Arc::clone(self).accept(listener, instance, stop.clone()));
                }
                members.instances = Some(instances);
            }
        }
        let (senders, receivers) = (0..instances).map(|_| mpsc::channel(QUEUE)).unzip();
        members.joined.insert(name, Member { classifier, senders });
        drop(members);
        self.changed.send_replace(());
        Ok(receivers)
    }

    /// O canal `name` terminou: as conexões novas não vão mais para ele.
    pub(super) async fn leave(&self, name: &'static str) {
        let mut members = self.members.lock().await;
        members.joined.remove(name);
        members.left.insert(name);
        drop(members);
        self.changed.send_replace(());
    }

    async fn accept(self: Arc<Self>, listener: TcpListener, instance: usize, mut stop: watch::Receiver<bool>) {
        let mut routing = JoinSet::new();
        loop {
            tokio::select! {
                _ = stop.wait_for(|stop| *stop) => break,
                accepted = listener.accept() => match accepted {
                    Ok((stream, _peer)) => {
                        routing.spawn(Arc::clone(&self).route(stream, instance));
                    }
                    Err(err) => eprintln!("shared port {}: accept failed: {err}", self.address),
                },
                Some(_) = routing.join_next(), if !routing.is_empty() => {}
            }
        }
        routing.shutdown().await;
    }

    /// Os destinos da instância, na ordem de `--listen`, quando todo canal da porta já entrou ou saiu.
    async fn routes(&self, instance: usize) -> Vec<Route> {
        let mut changed = self.changed.subscribe();
        loop {
            {
                let members = self.members.lock().await;
                let settled = self
                    .channels
                    .iter()
                    .all(|name| members.joined.contains_key(name) || members.left.contains(name));
                if settled {
                    return self
                        .channels
                        .iter()
                        .filter_map(|name| members.joined.get(name))
                        .filter_map(|member| {
                            Some(Route {
                                classifier: member.classifier.clone(),
                                sender: member.senders.get(instance)?.clone(),
                            })
                        })
                        .collect();
                }
            }
            if changed.changed().await.is_err() {
                return Vec::new();
            }
        }
    }

    async fn route(self: Arc<Self>, mut stream: TcpStream, instance: usize) {
        let routes = self.routes(instance).await;
        let Some(first) = routes.first() else { return };
        let mut prefix = Vec::new();
        let deadline = Instant::now() + PEEK_TIMEOUT;
        let chosen = loop {
            if let Some(route) = routes.iter().find(|route| recognizes(&route.classifier, &prefix)) {
                break route;
            }
            // Nenhum canal ganha com mais bytes: o que chegou já fecha (ou nunca fecha) uma mensagem em todos.
            let more_helps = routes
                .iter()
                .any(|route| matches!(route.classifier.plan().next_frame(&prefix), Frame::Incomplete));
            if (!prefix.is_empty() && !more_helps) || prefix.len() >= PEEK_LIMIT {
                break first;
            }
            // Lido direto no prefixo: a tarefa de cada conexão que chega não carrega um bloco fixo de leitura.
            prefix.reserve(PEEK_READ_BYTES);
            match timeout_at(deadline, stream.read_buf(&mut prefix)).await {
                Ok(Ok(0)) if prefix.is_empty() => return,
                Ok(Ok(read)) if read > 0 => {}
                Ok(Err(_)) => return,
                // Fim da espera, ou o peer parou de mandar: o primeiro canal fica com a conexão.
                _ => break first,
            }
        };
        let connection = Replayed {
            prefix,
            position: 0,
            inner: stream,
        };
        // Canal parado: a conexão fecha.
        let _ = chosen.sender.send(connection).await;
    }
}

/// A especificação do canal reconhece um pedido no começo de `prefix`.
fn recognizes(classifier: &Simulator, prefix: &[u8]) -> bool {
    !prefix.is_empty() && classifier.plan().request_type_of(prefix).is_some()
}
