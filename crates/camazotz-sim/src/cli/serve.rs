//! Abre os sockets do papel pedido e entrega ao simulador ou à frota.

use std::io;
use std::net::SocketAddr;

use camazotz_spec::Transport;
use tokio::net::{TcpListener, UdpSocket};

use super::args::SimulateOptions;
use super::error::CliError;
use crate::{Fleet, SimError, Simulator};

impl From<SimError> for CliError {
    fn from(err: SimError) -> Self {
        Self::failure(err.to_string())
    }
}

pub(super) async fn run_single(
    args: &SimulateOptions,
    transport: Transport,
    simulator: Simulator,
    channel: Option<&str>,
) -> Result<(), CliError> {
    match (args.listen, args.connect, transport) {
        (Some(address), _, Transport::Tcp) => {
            let listener = bind_tcp(address).await?;
            announce(listener.local_addr(), "tcp", channel)?;
            Ok(simulator.serve_tcp(listener, ctrl_c()).await?)
        }
        (Some(address), _, Transport::Udp) => {
            let socket = bind_udp(address).await?;
            announce(socket.local_addr(), "udp", channel)?;
            Ok(simulator.serve_udp(socket, ctrl_c()).await?)
        }
        (None, Some(address), Transport::Tcp) => Ok(simulator.run_tcp_client(address, ctrl_c(), None).await?),
        (None, Some(address), Transport::Udp) => Ok(simulator.dial_udp(connected_udp(address).await?).await?),
        (None, None, _) => Err(CliError::usage("pass --listen <ADDR> or --connect <ADDR>")),
    }
}

pub(super) async fn run_fleet(
    args: &SimulateOptions,
    transport: Transport,
    fleet: &Fleet,
    channel: Option<&str>,
) -> Result<(), CliError> {
    match (args.listen, args.connect, transport) {
        (Some(address), _, Transport::Tcp) => {
            let mut listeners = Vec::with_capacity(fleet.len());
            for address in instance_addresses(address, fleet.len())? {
                let listener = bind_tcp(address).await?;
                announce(listener.local_addr(), "tcp", channel)?;
                listeners.push(listener);
            }
            Ok(fleet.serve_tcp(listeners, ctrl_c()).await?)
        }
        (Some(address), _, Transport::Udp) => {
            let mut sockets = Vec::with_capacity(fleet.len());
            for address in instance_addresses(address, fleet.len())? {
                let socket = bind_udp(address).await?;
                announce(socket.local_addr(), "udp", channel)?;
                sockets.push(socket);
            }
            Ok(fleet.serve_udp(sockets, ctrl_c()).await?)
        }
        (None, Some(address), Transport::Tcp) => Ok(fleet.run_tcp_client(address, ctrl_c()).await?),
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
fn instance_addresses(base: SocketAddr, count: usize) -> Result<Vec<SocketAddr>, CliError> {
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

async fn bind_tcp(address: SocketAddr) -> Result<TcpListener, CliError> {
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

fn announce(address: io::Result<SocketAddr>, transport: &str, channel: Option<&str>) -> Result<(), CliError> {
    let address = address.map_err(|err| CliError::failure(err.to_string()))?;
    let channel = channel.map_or_else(String::new, |name| format!(", channel {name}"));
    eprintln!("simulator listening on {address} ({transport}{channel}); Ctrl-C to stop");
    Ok(())
}

async fn ctrl_c() {
    if let Err(err) = tokio::signal::ctrl_c().await {
        eprintln!("cannot wait for Ctrl-C ({err}); stopping");
    }
}
