//! Abre os sockets do papel pedido e entrega ao simulador ou à frota.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use camazotz_spec::Transport;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;

use super::args::SimulateOptions;
use super::error::CliError;
use super::shared::SharedPort;
use crate::{Fleet, SimError, Simulator};

impl From<SimError> for CliError {
    fn from(err: SimError) -> Self {
        Self::failure(err.to_string())
    }
}

/// O canal que este laço serve num executável de vários: o nome, para o anúncio, e o aviso de parada, que o
/// supervisor dá a todos (um canal que ainda está carregando também o vê).
#[derive(Clone)]
pub(super) struct Served {
    pub name: &'static str,
    pub stop: watch::Receiver<bool>,
    /// A porta que este canal divide com outros (o mesmo `--listen`), quando divide.
    pub shared: Option<Arc<SharedPort>>,
}

impl Served {
    fn label(&self) -> String {
        format!("channel {}", self.name)
    }
}

/// A porta dividida do canal, quando ele escuta numa; erro se o transporte não permite dividir.
fn shared_port(served: Option<&Served>, transport: Transport) -> Result<Option<(Arc<SharedPort>, &Served)>, CliError> {
    let Some((port, served)) = served.and_then(|served| Some((Arc::clone(served.shared.as_ref()?), served))) else {
        return Ok(None);
    };
    if transport != Transport::Tcp {
        return Err(CliError::usage(format!(
            "channel `{}`: only TCP channels can share a listen address ({})",
            served.name,
            port.address()
        )));
    }
    Ok(Some((port, served)))
}

pub(super) async fn run_single(
    args: &SimulateOptions,
    transport: Transport,
    simulator: Simulator,
    served: Option<Served>,
) -> Result<(), CliError> {
    if args.listen.is_some()
        && let Some((port, shared)) = shared_port(served.as_ref(), transport)?
    {
        let mut incoming = port
            .join(shared.name, simulator.clone(), 1, shared.stop.clone())
            .await?;
        let incoming = incoming.pop().ok_or_else(|| CliError::failure("no connection queue"))?;
        return Ok(simulator.serve_incoming(incoming, stopped(served)).await?);
    }
    match (args.listen, args.connect, transport) {
        (Some(address), _, Transport::Tcp) => {
            let listener = bind_tcp(address).await?;
            announce(listener.local_addr(), "tcp", label(served.as_ref()).as_deref())?;
            Ok(simulator.serve_tcp(listener, stopped(served)).await?)
        }
        (Some(address), _, Transport::Udp) => {
            let socket = bind_udp(address).await?;
            announce(socket.local_addr(), "udp", label(served.as_ref()).as_deref())?;
            Ok(simulator.serve_udp(socket, stopped(served)).await?)
        }
        (None, Some(address), Transport::Tcp) => Ok(simulator.run_tcp_client(address, stopped(served), None).await?),
        (None, Some(address), Transport::Udp) => Ok(simulator.dial_udp(connected_udp(address).await?).await?),
        (None, None, _) => Err(CliError::usage("pass --listen <ADDR> or --connect <ADDR>")),
    }
}

pub(super) async fn run_fleet(
    args: &SimulateOptions,
    transport: Transport,
    fleet: &Fleet,
    served: Option<Served>,
) -> Result<(), CliError> {
    if args.listen.is_some()
        && let Some((port, shared)) = shared_port(served.as_ref(), transport)?
    {
        let classifier = fleet
            .simulator(0)
            .cloned()
            .ok_or_else(|| CliError::failure("a fleet without instances"))?;
        let incoming = port
            .join(shared.name, classifier, fleet.len(), shared.stop.clone())
            .await?;
        return Ok(fleet.serve_incoming(incoming, stopped(served)).await?);
    }
    match (args.listen, args.connect, transport) {
        (Some(address), _, Transport::Tcp) => {
            let mut listeners = Vec::with_capacity(fleet.len());
            for address in instance_addresses(address, fleet.len())? {
                let listener = bind_tcp(address).await?;
                announce(listener.local_addr(), "tcp", label(served.as_ref()).as_deref())?;
                listeners.push(listener);
            }
            Ok(fleet.serve_tcp(listeners, stopped(served)).await?)
        }
        (Some(address), _, Transport::Udp) => {
            let mut sockets = Vec::with_capacity(fleet.len());
            for address in instance_addresses(address, fleet.len())? {
                let socket = bind_udp(address).await?;
                announce(socket.local_addr(), "udp", label(served.as_ref()).as_deref())?;
                sockets.push(socket);
            }
            Ok(fleet.serve_udp(sockets, stopped(served)).await?)
        }
        (None, Some(address), Transport::Tcp) => Ok(fleet.run_tcp_client(address, stopped(served)).await?),
        (None, Some(address), Transport::Udp) => {
            let mut sockets = Vec::with_capacity(fleet.len());
            for _ in 0..fleet.len() {
                sockets.push(connected_udp(address).await?);
            }
            Ok(fleet.dial_udp(sockets).await?)
        }
        (None, None, _) => Err(CliError::usage("pass --listen <ADDR> or --connect <ADDR>")),
    }
}

/// O endereço de cada instância: a porta base mais o índice (porta 0 fica 0, o sistema escolhe cada uma).
pub(super) fn instance_addresses(base: SocketAddr, count: usize) -> Result<Vec<SocketAddr>, CliError> {
    (0..count)
        .map(|index| {
            let port = u16::try_from(index)
                .ok()
                .and_then(|offset| {
                    if base.port() == 0 {
                        Some(0)
                    } else {
                        base.port().checked_add(offset)
                    }
                })
                .ok_or_else(|| CliError::usage(format!("{count} instances do not fit in the ports from {base} up")))?;
            let mut address = base;
            address.set_port(port);
            Ok(address)
        })
        .collect()
}

pub(super) async fn bind_tcp(address: SocketAddr) -> Result<TcpListener, CliError> {
    TcpListener::bind(address)
        .await
        .map_err(|err| CliError::context(format!("cannot listen on {address}"), err))
}

async fn bind_udp(address: SocketAddr) -> Result<UdpSocket, CliError> {
    UdpSocket::bind(address)
        .await
        .map_err(|err| CliError::context(format!("cannot listen on {address}"), err))
}

/// Socket UDP aberto em qualquer porta local e conectado ao servidor.
async fn connected_udp(address: SocketAddr) -> Result<UdpSocket, CliError> {
    let any: SocketAddr = if address.is_ipv4() {
        ([0, 0, 0, 0], 0).into()
    } else {
        ([0u16; 8], 0).into()
    };
    let socket = UdpSocket::bind(any)
        .await
        .map_err(|err| CliError::context("cannot open a UDP socket", err))?;
    socket
        .connect(address)
        .await
        .map_err(|err| CliError::context(format!("cannot reach {address}"), err))?;
    Ok(socket)
}

fn label(served: Option<&Served>) -> Option<String> {
    served.map(Served::label)
}

/// Anuncia o endereço aberto; `label` diz o canal (ou os canais) que ele serve.
pub(super) fn announce(address: io::Result<SocketAddr>, transport: &str, label: Option<&str>) -> Result<(), CliError> {
    let address = address.map_err(|err| CliError::failure(err.to_string()))?;
    let channel = label.map_or_else(String::new, |label| format!(", {label}"));
    eprintln!("simulator listening on {address} ({transport}{channel}); Ctrl-C to stop");
    Ok(())
}

/// Termina quando é hora de parar: o aviso do supervisor ou, sem ele, o Ctrl-C.
pub(super) async fn stopped(served: Option<Served>) {
    match served {
        // Erro é o supervisor ter sumido, e então também é hora de parar.
        Some(mut served) => {
            served.stop.wait_for(|stop| *stop).await.ok();
        }
        None => ctrl_c().await,
    }
}

pub(super) async fn ctrl_c() {
    if let Err(err) = tokio::signal::ctrl_c().await {
        eprintln!("cannot wait for Ctrl-C ({err}); stopping");
    }
}
