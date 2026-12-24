//! Filtro por endereço IP, porta e protocolo de transporte.

use std::net::{IpAddr, SocketAddr};

use crate::pcap_decode::Transport;

/// Critérios de seleção de pacotes. Cada critério vazio aceita tudo; critérios diferentes se combinam com E.
/// Dentro de IPs e portas, basta que um valor da lista case com a origem **ou** o destino do pacote.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    ips: Vec<IpAddr>,
    ports: Vec<u16>,
    transport: Option<Transport>,
}

impl Filter {
    /// Filtro que aceita todo pacote.
    pub fn new() -> Self {
        Self::default()
    }

    /// Restringe a pacotes em que `ip` é a origem ou o destino. Chamadas repetidas somam alternativas.
    #[must_use]
    pub fn ip(mut self, ip: IpAddr) -> Self {
        self.ips.push(ip);
        self
    }

    /// Restringe a pacotes em que `port` é a porta de origem ou de destino. Chamadas repetidas somam alternativas.
    #[must_use]
    pub fn port(mut self, port: u16) -> Self {
        self.ports.push(port);
        self
    }

    /// Restringe a um protocolo de transporte.
    #[must_use]
    pub fn transport(mut self, transport: Transport) -> Self {
        self.transport = Some(transport);
        self
    }

    /// Decide se um pacote entre `source` e `destination` passa no filtro.
    pub fn matches(&self, source: SocketAddr, destination: SocketAddr, transport: Transport) -> bool {
        self.transport.is_none_or(|wanted| wanted == transport)
            && (self.ips.is_empty() || self.ips.iter().any(|ip| *ip == source.ip() || *ip == destination.ip()))
            && (self.ports.is_empty()
                || self
                    .ports
                    .iter()
                    .any(|port| *port == source.port() || *port == destination.port()))
    }
}
