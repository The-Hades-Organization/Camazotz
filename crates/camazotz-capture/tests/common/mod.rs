//! Geração de capturas sintéticas para os testes: quadros Ethernet/IP/TCP/UDP e arquivos `pcap` e `pcapng`.
// Cada arquivo de teste usa só parte dos auxiliares; sem isto o compilador acusa o resto como não usado.
#![allow(dead_code)]

use std::net::Ipv6Addr;
use std::path::PathBuf;

use camazotz_capture::{Capture, Content, DeviceRole, Direction, Message, Options};

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const ACK: u8 = 0x10;
pub const PSH_ACK: u8 = 0x18;

pub type V4 = ([u8; 4], u16);

pub const CLIENT: V4 = ([10, 0, 0, 1], 40000);
pub const DEVICE: V4 = ([10, 0, 0, 2], 5000);

fn ipv4_header(source: [u8; 4], destination: [u8; 4], protocol: u8, payload_len: usize) -> Vec<u8> {
    let mut header = vec![0x45, 0, 0, 0];
    header[2..4].copy_from_slice(&((20 + payload_len) as u16).to_be_bytes());
    header.extend_from_slice(&[0, 1, 0, 0, 64, protocol, 0, 0]);
    header.extend_from_slice(&source);
    header.extend_from_slice(&destination);
    header
}

fn ethernet(ether_type: u16, packet: &[u8]) -> Vec<u8> {
    let mut frame = vec![0x02, 0, 0, 0, 0, 0x02, 0x02, 0, 0, 0, 0, 0x01];
    frame.extend_from_slice(&ether_type.to_be_bytes());
    frame.extend_from_slice(packet);
    frame
}

fn tcp_segment(source_port: u16, destination_port: u16, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut tcp = Vec::new();
    tcp.extend_from_slice(&source_port.to_be_bytes());
    tcp.extend_from_slice(&destination_port.to_be_bytes());
    tcp.extend_from_slice(&seq.to_be_bytes());
    tcp.extend_from_slice(&0u32.to_be_bytes());
    tcp.extend_from_slice(&[0x50, flags, 0xFF, 0xFF, 0, 0, 0, 0]);
    tcp.extend_from_slice(payload);
    tcp
}

pub fn tcp_frame(source: V4, destination: V4, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let tcp = tcp_segment(source.1, destination.1, seq, flags, payload);
    let mut packet = ipv4_header(source.0, destination.0, 6, tcp.len());
    packet.extend_from_slice(&tcp);
    ethernet(0x0800, &packet)
}

pub fn udp_frame(source: V4, destination: V4, payload: &[u8]) -> Vec<u8> {
    let mut udp = Vec::new();
    udp.extend_from_slice(&source.1.to_be_bytes());
    udp.extend_from_slice(&destination.1.to_be_bytes());
    udp.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);
    let mut packet = ipv4_header(source.0, destination.0, 17, udp.len());
    packet.extend_from_slice(&udp);
    ethernet(0x0800, &packet)
}

pub fn tcp6_frame(source: ([u8; 16], u16), destination: ([u8; 16], u16), seq: u32, payload: &[u8]) -> Vec<u8> {
    let tcp = tcp_segment(source.1, destination.1, seq, PSH_ACK, payload);
    let mut packet = vec![0x60, 0, 0, 0];
    packet.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
    packet.extend_from_slice(&[6, 64]);
    packet.extend_from_slice(&source.0);
    packet.extend_from_slice(&destination.0);
    packet.extend_from_slice(&tcp);
    ethernet(0x86DD, &packet)
}

pub fn ipv6(last: u8) -> [u8; 16] {
    Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, u16::from(last)).octets()
}

/// Quadro Ethernet com etiqueta VLAN e um datagrama UDP dentro.
pub fn vlan_udp_frame(source: V4, destination: V4, payload: &[u8]) -> Vec<u8> {
    let inner = udp_frame(source, destination, payload);
    let mut frame = inner[..12].to_vec();
    frame.extend_from_slice(&[0x81, 0x00, 0x00, 0x2A]);
    frame.extend_from_slice(&inner[12..]);
    frame
}

pub fn arp_frame() -> Vec<u8> {
    ethernet(0x0806, &[0u8; 28])
}

/// Um registro de captura: instante, quadro e tamanho original no fio (`None` = o do quadro).
pub struct Record {
    pub seconds: u32,
    pub fraction: u32,
    pub frame: Vec<u8>,
    pub original_len: Option<u32>,
}

pub fn record(seconds: u32, fraction: u32, frame: Vec<u8>) -> Record {
    Record {
        seconds,
        fraction,
        frame,
        original_len: None,
    }
}

/// Registro cujo quadro foi cortado para `keep` bytes pelo limite de captura.
pub fn snipped(seconds: u32, fraction: u32, frame: Vec<u8>, keep: usize) -> Record {
    let original_len = frame.len() as u32;
    Record {
        seconds,
        fraction,
        frame: frame[..keep].to_vec(),
        original_len: Some(original_len),
    }
}

fn put32(out: &mut Vec<u8>, value: u32, big: bool) {
    out.extend_from_slice(&if big { value.to_be_bytes() } else { value.to_le_bytes() });
}

fn put16(out: &mut Vec<u8>, value: u16, big: bool) {
    out.extend_from_slice(&if big { value.to_be_bytes() } else { value.to_le_bytes() });
}

/// Arquivo `pcap` clássico, enlace Ethernet.
pub fn pcap_file(big_endian: bool, nanos: bool, records: &[Record]) -> Vec<u8> {
    let mut out = Vec::new();
    put32(&mut out, if nanos { 0xA1B2_3C4D } else { 0xA1B2_C3D4 }, big_endian);
    put16(&mut out, 2, big_endian);
    put16(&mut out, 4, big_endian);
    put32(&mut out, 0, big_endian);
    put32(&mut out, 0, big_endian);
    put32(&mut out, 65535, big_endian);
    put32(&mut out, 1, big_endian);
    for entry in records {
        put32(&mut out, entry.seconds, big_endian);
        put32(&mut out, entry.fraction, big_endian);
        put32(&mut out, entry.frame.len() as u32, big_endian);
        put32(
            &mut out,
            entry.original_len.unwrap_or(entry.frame.len() as u32),
            big_endian,
        );
        out.extend_from_slice(&entry.frame);
    }
    out
}

fn ng_block(block_type: u32, body: &[u8], big: bool) -> Vec<u8> {
    let padded = body.len().div_ceil(4) * 4;
    let total = (12 + padded) as u32;
    let mut out = Vec::new();
    put32(&mut out, block_type, big);
    put32(&mut out, total, big);
    out.extend_from_slice(body);
    out.resize(8 + padded, 0);
    put32(&mut out, total, big);
    out
}

pub fn ng_section_header(big: bool) -> Vec<u8> {
    let mut body = Vec::new();
    put32(&mut body, 0x1A2B_3C4D, big);
    put16(&mut body, 1, big);
    put16(&mut body, 0, big);
    body.extend_from_slice(&u64::MAX.to_le_bytes());
    ng_block(0x0A0D_0D0A, &body, big)
}

/// Bloco de interface com `if_tsresol` opcional.
pub fn ng_interface(big: bool, link_type: u16, tsresol: Option<u8>) -> Vec<u8> {
    let mut body = Vec::new();
    put16(&mut body, link_type, big);
    put16(&mut body, 0, big);
    put32(&mut body, 65535, big);
    if let Some(value) = tsresol {
        put16(&mut body, 9, big);
        put16(&mut body, 1, big);
        body.extend_from_slice(&[value, 0, 0, 0]);
        put16(&mut body, 0, big);
        put16(&mut body, 0, big);
    }
    ng_block(1, &body, big)
}

/// Bloco de pacote com instante em ticks da resolução da interface.
pub fn ng_packet(big: bool, interface: u32, ticks: u64, frame: &[u8], original_len: Option<u32>) -> Vec<u8> {
    let mut body = Vec::new();
    put32(&mut body, interface, big);
    put32(&mut body, (ticks >> 32) as u32, big);
    put32(&mut body, ticks as u32, big);
    put32(&mut body, frame.len() as u32, big);
    put32(&mut body, original_len.unwrap_or(frame.len() as u32), big);
    body.extend_from_slice(frame);
    ng_block(6, &body, big)
}

pub fn ng_simple_packet(big: bool, frame: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    put32(&mut body, frame.len() as u32, big);
    body.extend_from_slice(frame);
    ng_block(3, &body, big)
}

/// Bloco de estatísticas, que o leitor deve pular.
pub fn ng_statistics(big: bool) -> Vec<u8> {
    ng_block(5, &[0u8; 12], big)
}

/// Arquivo temporário removido ao sair de escopo.
pub struct TempCapture {
    pub path: PathBuf,
}

impl TempCapture {
    pub fn new(name: &str, bytes: &[u8]) -> Self {
        let path = std::env::temp_dir().join(format!("camazotz-capture-test-{}-{name}", std::process::id()));
        std::fs::write(&path, bytes).expect("gravar a captura de teste");
        Self { path }
    }

    pub fn open(&self) -> Capture {
        Capture::open(&self.path).expect("abrir a captura de teste")
    }
}

impl Drop for TempCapture {
    fn drop(&mut self) {
        // Remoção de arquivo temporário: se falhar, sobra lixo em /tmp e o teste já terminou.
        std::fs::remove_file(&self.path).ok();
    }
}

/// Lê todas as mensagens de uma captura em memória (via arquivo temporário) com as opções dadas.
pub fn messages_of(name: &str, bytes: &[u8], options: Options) -> Vec<Message> {
    let file = TempCapture::new(name, bytes);
    let capture = file.open();
    capture
        .messages(options)
        .expect("iniciar")
        .collect::<Result<Vec<_>, _>>()
        .expect("ler as mensagens")
}

pub fn server_options() -> Options {
    Options::new(DeviceRole::Server)
}

pub fn data(message: &Message) -> &[u8] {
    match &message.content {
        Content::Data(bytes) => bytes,
        Content::Gap { .. } => panic!("esperava dados, veio buraco: {message:?}"),
    }
}

/// Resumo `(direção, conteúdo)` para comparar sequências inteiras.
pub fn summary(messages: &[Message]) -> Vec<(Direction, Content)> {
    messages
        .iter()
        .map(|message| (message.direction, message.content.clone()))
        .collect()
}

pub fn from_device(bytes: &[u8]) -> (Direction, Content) {
    (Direction::FromDevice, Content::Data(bytes.to_vec()))
}

pub fn to_device(bytes: &[u8]) -> (Direction, Content) {
    (Direction::ToDevice, Content::Data(bytes.to_vec()))
}

pub fn gap_from_device(missing_bytes: u64) -> (Direction, Content) {
    (Direction::FromDevice, Content::Gap { missing_bytes })
}

/// Handshake de três vias entre `CLIENT` e `DEVICE`; o cliente começa em `client_isn` e o dispositivo em `device_isn`.
pub fn handshake(client_isn: u32, device_isn: u32, start: u32) -> Vec<Record> {
    vec![
        record(start, 0, tcp_frame(CLIENT, DEVICE, client_isn, SYN, &[])),
        record(start, 1, tcp_frame(DEVICE, CLIENT, device_isn, SYN | ACK, &[])),
        record(start, 2, tcp_frame(CLIENT, DEVICE, client_isn + 1, ACK, &[])),
    ]
}
