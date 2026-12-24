//! Decodificação dos cabeçalhos de enlace, rede (IPv4 e IPv6) e transporte (TCP e UDP) de um quadro capturado.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::pcap::{LinkType, Packet};

/// Protocolo de transporte entendido pelo leitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transport {
    /// TCP (protocolo IP 6).
    Tcp,
    /// UDP (protocolo IP 17).
    Udp,
}

/// Flags do cabeçalho TCP que a remontagem usa.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpFlags {
    pub fin: bool,
    pub syn: bool,
    pub rst: bool,
    pub ack: bool,
}

/// Segmento TCP decodificado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpSegment<'a> {
    /// Número de sequência do primeiro byte de carga (ou do SYN/FIN).
    pub sequence: u32,
    pub flags: TcpFlags,
    /// Carga presente na captura.
    pub payload: &'a [u8],
    /// Bytes de carga que o cabeçalho IP declara mas o arquivo não guardou (limite de captura).
    pub cut_off: u64,
}

/// Camada de transporte decodificada.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layer4<'a> {
    Tcp(TcpSegment<'a>),
    Udp { payload: &'a [u8] },
}

impl Layer4<'_> {
    pub fn transport(&self) -> Transport {
        match self {
            Self::Tcp(_) => Transport::Tcp,
            Self::Udp { .. } => Transport::Udp,
        }
    }
}

/// Pacote com endereços e transporte extraídos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedPacket<'a> {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub layer4: Layer4<'a>,
}

/// Por que um quadro não virou `DecodedPacket`. Entra na contagem de `Stats`, nunca some em silêncio.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skipped {
    /// Enlace, EtherType ou protocolo de rede/transporte que o leitor não entende (ARP, ICMP, SCTP, ...).
    Unsupported,
    /// Fragmento IP: a remontagem de fragmentos não está implementada.
    Fragment,
    /// Cabeçalhos incoerentes ou cortados antes do fim.
    Malformed,
}

const ETHERNET_HEADER_LEN: usize = 14;
const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86DD;
const ETHERTYPE_VLAN: u16 = 0x8100;
const ETHERTYPE_QINQ: u16 = 0x88A8;
const VLAN_TAG_LEN: usize = 4;
/// Quantas etiquetas VLAN empilhadas aceitamos antes de desistir do quadro.
const MAX_VLAN_TAGS: usize = 4;
const LINUX_SLL_HEADER_LEN: usize = 16;
const LINUX_SLL_PROTOCOL_OFFSET: usize = 14;
const LINUX_SLL2_HEADER_LEN: usize = 20;

const IPV4_MIN_HEADER_LEN: usize = 20;
const IPV4_FRAGMENT_MASK: u16 = 0x3FFF;
const IPV6_HEADER_LEN: usize = 40;
const IP_PROTOCOL_TCP: u8 = 6;
const IP_PROTOCOL_UDP: u8 = 17;
const IPV6_HOP_BY_HOP: u8 = 0;
const IPV6_ROUTING: u8 = 43;
const IPV6_FRAGMENT: u8 = 44;
const IPV6_DESTINATION_OPTIONS: u8 = 60;
/// Limite de cabeçalhos de extensão IPv6 encadeados, contra pacotes que formam laço.
const MAX_IPV6_EXTENSIONS: usize = 8;

const TCP_MIN_HEADER_LEN: usize = 20;
const TCP_FLAG_FIN: u8 = 0x01;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_RST: u8 = 0x04;
const TCP_FLAG_ACK: u8 = 0x10;
const UDP_HEADER_LEN: usize = 8;

fn be16(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

fn be32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// Decodifica um quadro até a camada de transporte.
pub fn decode<'a>(packet: &Packet<'a>) -> Result<DecodedPacket<'a>, Skipped> {
    let data = packet.data;
    let (ether_type, network) = match packet.link_type {
        LinkType::Ethernet => strip_ethernet(data)?,
        LinkType::RawIp => (ether_type_of_ip_version(data)?, data),
        LinkType::LinuxSll => strip_linux_sll(data, LINUX_SLL_HEADER_LEN, LINUX_SLL_PROTOCOL_OFFSET)?,
        LinkType::LinuxSll2 => strip_linux_sll(data, LINUX_SLL2_HEADER_LEN, 0)?,
        LinkType::Other(_) => return Err(Skipped::Unsupported),
    };
    match ether_type {
        ETHERTYPE_IPV4 => decode_ipv4(network),
        ETHERTYPE_IPV6 => decode_ipv6(network),
        _ => Err(Skipped::Unsupported),
    }
}

fn strip_ethernet(data: &[u8]) -> Result<(u16, &[u8]), Skipped> {
    if data.len() < ETHERNET_HEADER_LEN {
        return Err(Skipped::Malformed);
    }
    let mut ether_type = be16(&data[12..14]);
    let mut rest = &data[ETHERNET_HEADER_LEN..];
    for _ in 0..MAX_VLAN_TAGS {
        if ether_type != ETHERTYPE_VLAN && ether_type != ETHERTYPE_QINQ {
            break;
        }
        if rest.len() < VLAN_TAG_LEN {
            return Err(Skipped::Malformed);
        }
        ether_type = be16(&rest[2..4]);
        rest = &rest[VLAN_TAG_LEN..];
    }
    Ok((ether_type, rest))
}

/// O protocolo é o campo de 2 bytes em `protocol_offset` (SLL: fim do cabeçalho; SLL2: início).
fn strip_linux_sll(data: &[u8], header_len: usize, protocol_offset: usize) -> Result<(u16, &[u8]), Skipped> {
    if data.len() < header_len {
        return Err(Skipped::Malformed);
    }
    Ok((be16(&data[protocol_offset..protocol_offset + 2]), &data[header_len..]))
}

fn ether_type_of_ip_version(data: &[u8]) -> Result<u16, Skipped> {
    match data.first().map(|byte| byte >> 4) {
        Some(4) => Ok(ETHERTYPE_IPV4),
        Some(6) => Ok(ETHERTYPE_IPV6),
        Some(_) => Err(Skipped::Unsupported),
        None => Err(Skipped::Malformed),
    }
}

fn decode_ipv4(data: &[u8]) -> Result<DecodedPacket<'_>, Skipped> {
    if data.len() < IPV4_MIN_HEADER_LEN || data[0] >> 4 != 4 {
        return Err(Skipped::Malformed);
    }
    let header_len = usize::from(data[0] & 0x0F) * 4;
    let total_len = usize::from(be16(&data[2..4]));
    if header_len < IPV4_MIN_HEADER_LEN || total_len < header_len || data.len() < header_len {
        return Err(Skipped::Malformed);
    }
    if be16(&data[6..8]) & IPV4_FRAGMENT_MASK != 0 {
        return Err(Skipped::Fragment);
    }
    let source = IpAddr::V4(Ipv4Addr::new(data[12], data[13], data[14], data[15]));
    let destination = IpAddr::V4(Ipv4Addr::new(data[16], data[17], data[18], data[19]));
    // O tamanho total do IP descarta o enchimento de Ethernet; o que passa do arquivo é corte de captura.
    let present_end = total_len.min(data.len());
    let transport_cut_off = total_len.saturating_sub(data.len()) as u64;
    decode_layer4(
        data[9],
        &data[header_len..present_end],
        transport_cut_off,
        source,
        destination,
    )
}

fn decode_ipv6(data: &[u8]) -> Result<DecodedPacket<'_>, Skipped> {
    if data.len() < IPV6_HEADER_LEN || data[0] >> 4 != 6 {
        return Err(Skipped::Malformed);
    }
    let payload_len = usize::from(be16(&data[4..6]));
    let source = IpAddr::V6(Ipv6Addr::from(
        <[u8; 16]>::try_from(&data[8..24]).map_err(|_| Skipped::Malformed)?,
    ));
    let destination = IpAddr::V6(Ipv6Addr::from(
        <[u8; 16]>::try_from(&data[24..40]).map_err(|_| Skipped::Malformed)?,
    ));
    let mut next_header = data[6];
    let mut offset = IPV6_HEADER_LEN;
    for _ in 0..MAX_IPV6_EXTENSIONS {
        match next_header {
            IPV6_FRAGMENT => return Err(Skipped::Fragment),
            IPV6_HOP_BY_HOP | IPV6_ROUTING | IPV6_DESTINATION_OPTIONS => {
                let Some(extension) = data.get(offset..offset + 2) else {
                    return Err(Skipped::Malformed);
                };
                next_header = extension[0];
                offset += (usize::from(extension[1]) + 1) * 8;
            }
            _ => break,
        }
    }
    let declared_end = IPV6_HEADER_LEN + payload_len;
    if offset > declared_end {
        return Err(Skipped::Malformed);
    }
    let present_end = declared_end.min(data.len());
    let transport_cut_off = declared_end.saturating_sub(data.len()) as u64;
    let payload = data.get(offset..present_end).ok_or(Skipped::Malformed)?;
    decode_layer4(next_header, payload, transport_cut_off, source, destination)
}

fn decode_layer4(
    protocol: u8,
    data: &[u8],
    cut_off: u64,
    source: IpAddr,
    destination: IpAddr,
) -> Result<DecodedPacket<'_>, Skipped> {
    match protocol {
        IP_PROTOCOL_TCP => {
            if data.len() < TCP_MIN_HEADER_LEN {
                return Err(Skipped::Malformed);
            }
            let header_len = usize::from(data[12] >> 4) * 4;
            if header_len < TCP_MIN_HEADER_LEN || header_len > data.len() {
                return Err(Skipped::Malformed);
            }
            let flags = data[13];
            Ok(DecodedPacket {
                source: SocketAddr::new(source, be16(&data[0..2])),
                destination: SocketAddr::new(destination, be16(&data[2..4])),
                layer4: Layer4::Tcp(TcpSegment {
                    sequence: be32(&data[4..8]),
                    flags: TcpFlags {
                        fin: flags & TCP_FLAG_FIN != 0,
                        syn: flags & TCP_FLAG_SYN != 0,
                        rst: flags & TCP_FLAG_RST != 0,
                        ack: flags & TCP_FLAG_ACK != 0,
                    },
                    payload: &data[header_len..],
                    cut_off,
                }),
            })
        }
        IP_PROTOCOL_UDP => {
            if data.len() < UDP_HEADER_LEN {
                return Err(Skipped::Malformed);
            }
            let declared = usize::from(be16(&data[4..6]));
            if declared < UDP_HEADER_LEN {
                return Err(Skipped::Malformed);
            }
            let end = declared.min(data.len());
            Ok(DecodedPacket {
                source: SocketAddr::new(source, be16(&data[0..2])),
                destination: SocketAddr::new(destination, be16(&data[2..4])),
                layer4: Layer4::Udp {
                    payload: &data[UDP_HEADER_LEN..end],
                },
            })
        }
        _ => Err(Skipped::Unsupported),
    }
}
