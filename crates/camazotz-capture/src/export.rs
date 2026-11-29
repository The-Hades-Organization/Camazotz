//! Exportação saneada: grava um `pcap` (nanossegundos, little-endian, um tipo de enlace) a partir de uma captura
//! `pcap`/`pcapng` ou de uma gravação `CMZRELAY`, e saneia uma gravação mantendo o formato dela.
//!
//! Uma gravação não tem quadros: a exportação a `pcap` sintetiza TCP sobre Ethernet entre endereços de
//! documentação (RFC 5737), com handshake e segmentos de até [`SYNTHETIC_MSS`] bytes.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;

use crate::mask::Masker;
use crate::pcap::{Capture, LinkType, Timestamp};
use crate::relay::recording::{Entry, Record, RecordingReader, RecordingWriter};
use crate::sanitize::{SanitizeError, SanitizeStats, Sanitized, SanitizedFrame, fix_checksums, sanitize_capture};
use crate::{DeviceRole, Direction};

/// Tamanho máximo de carga de um segmento sintetizado.
pub const SYNTHETIC_MSS: usize = 1460;
const PCAP_MAGIC_NANOS: u32 = 0xA1B2_3C4D;
const PCAP_SNAPLEN: u32 = 262_144;
const RECORDING_MAGIC: &[u8; 8] = b"CMZRELAY";
/// Porta do dispositivo nos quadros sintetizados.
const DEVICE_PORT: u16 = 9000;
const CLIENT_PORT_BASE: u16 = 49_152;
const FLAG_SYN: u8 = 0x02;
const FLAG_SYN_ACK: u8 = 0x12;
const FLAG_ACK: u8 = 0x10;
const FLAG_PSH_ACK: u8 = 0x18;

/// O que o saneamento de uma entrada produziu, sem valores.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ExportSummary {
    pub frames: SanitizeStats,
    /// Registros de uma gravação lidos.
    pub records: u64,
}

/// Escreve quadros num `pcap` clássico em nanossegundos.
pub fn write_pcap(out: &mut impl Write, link_type: LinkType, frames: &[SanitizedFrame]) -> std::io::Result<()> {
    let mut header = Vec::with_capacity(24);
    header.extend_from_slice(&PCAP_MAGIC_NANOS.to_le_bytes());
    header.extend_from_slice(&2u16.to_le_bytes());
    header.extend_from_slice(&4u16.to_le_bytes());
    header.extend_from_slice(&0i32.to_le_bytes());
    header.extend_from_slice(&0u32.to_le_bytes());
    header.extend_from_slice(&PCAP_SNAPLEN.to_le_bytes());
    header.extend_from_slice(&link_type.code().to_le_bytes());
    out.write_all(&header)?;
    for frame in frames {
        let mut record = Vec::with_capacity(16 + frame.data.len());
        record.extend_from_slice(&(frame.timestamp.seconds as u32).to_le_bytes());
        record.extend_from_slice(&frame.timestamp.nanos.to_le_bytes());
        record.extend_from_slice(&(frame.data.len() as u32).to_le_bytes());
        record.extend_from_slice(&frame.original_len.max(frame.data.len() as u32).to_le_bytes());
        record.extend_from_slice(&frame.data);
        out.write_all(&record)?;
    }
    out.flush()
}

fn is_recording(path: &Path) -> std::io::Result<bool> {
    let mut magic = [0u8; 8];
    let mut file = File::open(path)?;
    Ok(file.read_exact(&mut magic).is_ok() && &magic == RECORDING_MAGIC)
}

/// Verdadeiro se `path` começa com a assinatura de uma gravação.
pub fn is_recording_file(path: &Path) -> bool {
    is_recording(path).unwrap_or(false)
}

/// Grava em `output` um `pcap` saneado de `input` (captura ou gravação).
pub fn export_sanitized(input: &Path, output: &Path, masker: &mut Masker) -> Result<ExportSummary, SanitizeError> {
    let (sanitized, records) = if is_recording(input)? {
        let (entries, role) = read_recording(input)?;
        // O `pcap` sintético só carrega tráfego: as marcas de ação ficam de fora.
        let records = entries
            .into_iter()
            .filter_map(|entry| match entry {
                Entry::Data(record) => Some(record),
                Entry::Mark(_) => None,
            })
            .collect();
        let records = mask_records(records, masker);
        let count = records.len() as u64;
        (synthesize(&records, role), count)
    } else {
        (sanitize_capture(&Capture::open(input)?, masker)?, 0)
    };
    let mut out = BufWriter::new(File::create(output)?);
    write_pcap(&mut out, sanitized.link_type, &sanitized.frames)?;
    Ok(ExportSummary {
        frames: sanitized.stats,
        records,
    })
}

/// Saneia uma gravação `CMZRELAY`, mantendo o formato, o tamanho e a ordem dos registros.
pub fn sanitize_recording(input: &Path, output: &Path, masker: &mut Masker) -> Result<ExportSummary, SanitizeError> {
    let (entries, role) = read_recording(input)?;
    let entries = mask_entries(entries, masker);
    let count = entries.iter().filter(|entry| matches!(entry, Entry::Data(_))).count() as u64;
    let mut writer = RecordingWriter::new(BufWriter::new(File::create(output)?), role)?;
    for entry in &entries {
        writer.write_entry(entry)?;
    }
    writer.into_inner().flush()?;
    Ok(ExportSummary {
        frames: SanitizeStats::default(),
        records: count,
    })
}

fn read_recording(path: &Path) -> Result<(Vec<Entry>, DeviceRole), SanitizeError> {
    let mut reader = RecordingReader::new(BufReader::new(File::open(path)?))?;
    let role = reader.role();
    let mut entries = Vec::new();
    while let Some(entry) = reader.next_entry()? {
        entries.push(entry);
    }
    Ok((entries, role))
}

/// Mascara o tráfego e deixa as marcas de ação como estão (são rótulos do operador, não tráfego), na mesma ordem.
fn mask_entries(entries: Vec<Entry>, masker: &mut Masker) -> Vec<Entry> {
    let mut slots: Vec<Option<usize>> = Vec::with_capacity(entries.len());
    let mut records: Vec<Record> = Vec::new();
    let mut marks = Vec::new();
    for entry in entries {
        match entry {
            Entry::Data(record) => {
                slots.push(Some(records.len()));
                records.push(record);
            }
            Entry::Mark(mark) => {
                slots.push(None);
                marks.push(mark);
            }
        }
    }
    let mut records = mask_records(records, masker).into_iter();
    let mut marks = marks.into_iter();
    slots
        .into_iter()
        .filter_map(|slot| match slot {
            Some(_) => records.next().map(Entry::Data),
            None => marks.next().map(Entry::Mark),
        })
        .collect()
}

/// Mascara o fluxo de cada (sessão, direção) inteiro, para um valor cortado entre dois blocos ser pego, e devolve
/// os bytes aos registros com os tamanhos de antes.
fn mask_records(mut records: Vec<Record>, masker: &mut Masker) -> Vec<Record> {
    let mut streams: BTreeMap<(u64, bool), Vec<usize>> = BTreeMap::new();
    for (index, record) in records.iter().enumerate() {
        streams
            .entry((record.session, record.direction == Direction::FromDevice))
            .or_default()
            .push(index);
    }
    for indexes in streams.values() {
        let mut stream: Vec<u8> = indexes
            .iter()
            .flat_map(|i| records[*i].payload.iter().copied())
            .collect();
        masker.mask_in_place(&mut stream);
        let mut at = 0;
        for index in indexes {
            let length = records[*index].payload.len();
            records[*index].payload.copy_from_slice(&stream[at..at + length]);
            at += length;
        }
    }
    records
}

#[derive(Clone, Copy)]
struct Endpoint {
    mac: [u8; 6],
    ip: [u8; 4],
    port: u16,
    sequence: u32,
}

struct Builder {
    frames: Vec<SanitizedFrame>,
    identification: u16,
}

impl Builder {
    fn push(&mut self, timestamp_ns: u64, from: &Endpoint, to: &Endpoint, flags: u8, payload: &[u8]) {
        self.identification = self.identification.wrapping_add(1);
        let data = tcp_frame(from, to, flags, self.identification, payload);
        self.frames.push(SanitizedFrame {
            timestamp: Timestamp {
                seconds: timestamp_ns / 1_000_000_000,
                nanos: (timestamp_ns % 1_000_000_000) as u32,
            },
            original_len: data.len() as u32,
            data,
        });
    }
}

/// TCP sintético sobre Ethernet. O cliente é 192.0.2.1 e o dispositivo 192.0.2.2. O número de confirmação de cada
/// segmento é o `sequence` do outro lado, mantido em `Endpoint`.
fn synthesize(records: &[Record], role: DeviceRole) -> Sanitized {
    let mut builder = Builder {
        frames: Vec::new(),
        identification: 0,
    };
    let mut sessions: BTreeMap<u64, (Endpoint, Endpoint)> = BTreeMap::new();
    for record in records {
        let (client, device) = sessions.entry(record.session).or_insert_with(|| {
            let mut client = Endpoint {
                mac: [2, 0, 0, 0, 0, 1],
                ip: [192, 0, 2, 1],
                port: CLIENT_PORT_BASE.wrapping_add(record.session as u16),
                sequence: 1000,
            };
            let mut device = Endpoint {
                mac: [2, 0, 0, 0, 0, 2],
                ip: [192, 0, 2, 2],
                port: DEVICE_PORT,
                sequence: 5000,
            };
            // Quem abre a conexão: o cliente, ou o dispositivo quando ele disca para o servidor.
            let at = record.timestamp_ns;
            let (opener, answerer) = if role == DeviceRole::Server {
                (&mut client, &mut device)
            } else {
                (&mut device, &mut client)
            };
            builder.push(at, opener, answerer, FLAG_SYN, &[]);
            opener.sequence = opener.sequence.wrapping_add(1);
            builder.push(at, answerer, opener, FLAG_SYN_ACK, &[]);
            answerer.sequence = answerer.sequence.wrapping_add(1);
            builder.push(at, opener, answerer, FLAG_ACK, &[]);
            (client, device)
        });
        let (sender, receiver) = if record.direction == Direction::ToDevice {
            (client, device)
        } else {
            (device, client)
        };
        for chunk in record.payload.chunks(SYNTHETIC_MSS) {
            builder.push(record.timestamp_ns, sender, receiver, FLAG_PSH_ACK, chunk);
            sender.sequence = sender.sequence.wrapping_add(chunk.len() as u32);
        }
    }
    let count = builder.frames.len() as u64;
    Sanitized {
        link_type: LinkType::Ethernet,
        frames: builder.frames,
        stats: SanitizeStats {
            frames_in: count,
            frames_out: count,
            frames_dropped: 0,
        },
    }
}

fn tcp_frame(from: &Endpoint, to: &Endpoint, flags: u8, identification: u16, payload: &[u8]) -> Vec<u8> {
    let mut data = Vec::with_capacity(54 + payload.len());
    data.extend_from_slice(&to.mac);
    data.extend_from_slice(&from.mac);
    data.extend_from_slice(&0x0800u16.to_be_bytes());
    let total = (40 + payload.len()) as u16;
    data.extend_from_slice(&[0x45, 0]);
    data.extend_from_slice(&total.to_be_bytes());
    data.extend_from_slice(&identification.to_be_bytes());
    data.extend_from_slice(&[0x40, 0, 64, 6, 0, 0]);
    data.extend_from_slice(&from.ip);
    data.extend_from_slice(&to.ip);
    data.extend_from_slice(&from.port.to_be_bytes());
    data.extend_from_slice(&to.port.to_be_bytes());
    data.extend_from_slice(&from.sequence.to_be_bytes());
    data.extend_from_slice(&to.sequence.to_be_bytes());
    data.extend_from_slice(&[0x50, flags]);
    data.extend_from_slice(&65535u16.to_be_bytes());
    data.extend_from_slice(&[0, 0, 0, 0]);
    data.extend_from_slice(payload);
    fix_checksums(LinkType::Ethernet, &mut data);
    data
}
