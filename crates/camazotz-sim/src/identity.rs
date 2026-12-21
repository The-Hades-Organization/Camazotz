//! Identidade fictícia do dispositivo simulado: serial e MAC que substituem, nas respostas, os valores da gravação.
//!
//! A troca acontece sobre a mensagem gravada, antes de corpo JSON, eco, tamanho e checksum: os campos marcados
//! `sensitive` (classes serial e MAC) e toda ocorrência literal dos mesmos valores no resto da mensagem (o corpo JSON,
//! por exemplo) viram o valor novo, na mesma forma. A montagem existente recalcula o que depende do tamanho.

use std::borrow::Cow;
use std::fmt;
use std::ops::Range;

use camazotz_spec::{Field, SensitiveKind, SensitiveMark, Spec};
use serde::Deserialize;

/// Valores com menos bytes que isto só são trocados dentro do campo marcado: procurar um valor curto no resto da
/// mensagem estragaria bytes que casam por acaso.
const MIN_SCAN_BYTES: usize = 4;
/// Largura do MAC em bytes.
const MAC_BYTES: usize = 6;
/// Tentativas de sortear um serial diferente do capturado quando o serial é derivado da seed.
const MAX_SERIAL_DRAWS: u64 = 16;
/// Primeiro byte do MAC derivado: administrado localmente e unicast, nunca um fabricante real.
const LOCAL_UNICAST_FIRST_BYTE: u8 = 0x02;

/// A identidade que o simulador apresenta: serial e MAC explícitos, ou derivados de uma seed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    serial: Option<Vec<u8>>,
    mac: Option<[u8; MAC_BYTES]>,
    /// Fonte dos valores que não foram dados: mesma seed e mesmo índice, mesma identidade.
    stream: u64,
}

/// Linha do arquivo de identidade.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityEntry {
    #[serde(default)]
    serial: Option<String>,
    #[serde(default)]
    mac: Option<String>,
}

impl Identity {
    /// Identidade totalmente derivada: a `index`-ésima instância de uma seed.
    pub fn derived(seed: u64, index: usize) -> Self {
        Self {
            serial: None,
            mac: None,
            stream: mix(seed ^ mix(u64::try_from(index).unwrap_or(u64::MAX))),
        }
    }

    /// Serial e/ou MAC dados; o que falta é derivado de `seed` e `index`. O serial é texto; o MAC vem em 12 dígitos
    /// hexadecimais, com ou sem separadores (`:`, `-` ou `.`).
    pub fn explicit(serial: Option<&str>, mac: Option<&str>, seed: u64, index: usize) -> Result<Self, IdentityError> {
        let serial = serial
            .map(|text| {
                if text.is_empty() {
                    Err(IdentityError::EmptySerial)
                } else {
                    Ok(text.as_bytes().to_vec())
                }
            })
            .transpose()?;
        let mac = mac
            .map(|text| parse_mac(text.as_bytes()).ok_or_else(|| IdentityError::InvalidMac(text.to_owned())))
            .transpose()?;
        Ok(Self {
            serial,
            mac,
            ..Self::derived(seed, index)
        })
    }

    /// Lê um arquivo de identidade: um objeto `{"serial": ..., "mac": ...}` ou uma lista deles (uma por instância).
    /// Campo ausente é derivado de `seed` e da posição na lista.
    pub fn from_json(text: &str, seed: u64) -> Result<Vec<Self>, IdentityError> {
        let value: serde_json::Value =
            serde_json::from_str(text).map_err(|err| IdentityError::InvalidFile(err.to_string()))?;
        let entries: Vec<IdentityEntry> = match value {
            serde_json::Value::Array(_) => serde_json::from_value(value),
            single => serde_json::from_value(single).map(|entry| vec![entry]),
        }
        .map_err(|err| IdentityError::InvalidFile(err.to_string()))?;
        if entries.is_empty() {
            return Err(IdentityError::InvalidFile("the identity list is empty".to_owned()));
        }
        entries
            .iter()
            .enumerate()
            .map(|(index, entry)| Self::explicit(entry.serial.as_deref(), entry.mac.as_deref(), seed, index))
            .collect()
    }

    /// O serial dado, quando houve; derivado, ele depende do valor gravado que substitui.
    pub fn serial(&self) -> Option<&[u8]> {
        self.serial.as_deref()
    }

    /// O MAC dado ou derivado.
    pub fn mac(&self) -> [u8; MAC_BYTES] {
        self.mac.unwrap_or_else(|| derived_mac(self.stream, 0))
    }

    /// Identificadores desta identidade que aparecem em `captured`, para a recusa de iniciar.
    fn clashes(&self, captured: &Captured) -> Option<SensitiveKind> {
        if let Some(serial) = &self.serial
            && captured.serials.contains(serial)
        {
            return Some(SensitiveKind::Serial);
        }
        if let Some(mac) = &self.mac
            && captured.macs.contains(mac)
        {
            return Some(SensitiveKind::Mac);
        }
        None
    }
}

/// Falha ao ler ou aplicar uma identidade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityError {
    EmptySerial,
    InvalidMac(String),
    InvalidFile(String),
    /// A identidade configurada é um identificador visto na captura e `allow_captured` não foi dado.
    CapturedIdentity(SensitiveKind),
    /// O valor novo tem outra largura que o gravado num campo de largura fixa, ou o valor gravado aparece fora dos
    /// campos marcados: trocar mudaria o layout ou deixaria o valor gravado escapar.
    WidthMismatch {
        kind: SensitiveKind,
        recorded: usize,
        configured: usize,
    },
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptySerial => write!(f, "the serial is empty"),
            Self::InvalidMac(text) => write!(f, "`{text}` is not a MAC address (expected 12 hexadecimal digits)"),
            Self::InvalidFile(reason) => write!(f, "invalid identity file: {reason}"),
            Self::CapturedIdentity(kind) => write!(
                f,
                "the configured {} is an identifier seen in the capture; pass --allow-captured-identity to serve it \
                 anyway",
                kind.as_str()
            ),
            Self::WidthMismatch {
                kind,
                recorded,
                configured,
            } => write!(
                f,
                "the configured {} has {configured} bytes but the recording has {recorded}; it can only change width \
                 in a delimited field with no other occurrence in the messages",
                kind.as_str()
            ),
        }
    }
}

impl std::error::Error for IdentityError {}

/// Valores de serial e MAC que a gravação mostra nos campos marcados.
#[derive(Debug, Default)]
struct Captured {
    serials: Vec<Vec<u8>>,
    macs: Vec<[u8; MAC_BYTES]>,
}

/// Forma de um MAC gravado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MacShape {
    /// Seis bytes.
    Raw,
    /// Dígitos hexadecimais em texto, com o separador e a caixa da gravação.
    Text { separator: Option<u8>, upper: bool },
}

/// Campo marcado de um tipo: índice do campo e classe.
#[derive(Debug, Clone)]
struct Marked {
    field: usize,
    kind: SensitiveKind,
    /// A marca, quando é de uma folha da estrutura do campo e não do campo todo.
    leaf: Option<SensitiveMark>,
}

/// A troca pronta para aplicar: identidade, campos marcados por tipo e ocorrências literais.
#[derive(Debug, Clone)]
pub(crate) struct IdentitySwap {
    identity: Identity,
    spec: std::sync::Arc<Spec>,
    marked: std::sync::Arc<Vec<Vec<Marked>>>,
    /// Pares (gravado, novo) de valores com bytes suficientes para procurar no resto da mensagem.
    literals: Vec<Literal>,
}

/// Valor gravado e o que o substitui, com a classe para a mensagem de erro.
type Literal = (SensitiveKind, Vec<u8>, Vec<u8>);

/// O que a troca lê da gravação e não depende da identidade: montado uma vez por plano e dividido pelas instâncias,
/// para que cada uma não decodifique a gravação inteira de novo ao subir.
#[derive(Debug)]
pub(crate) struct IdentityPrep {
    marked: std::sync::Arc<Vec<Vec<Marked>>>,
    captured: Captured,
    /// Cada valor marcado distinto da gravação (tipo, índice da marca no tipo, valor), na ordem em que aparece.
    occurrences: Vec<(usize, usize, Vec<u8>)>,
}

impl IdentityPrep {
    pub(crate) fn build<'a>(spec: &std::sync::Arc<Spec>, recorded: impl Iterator<Item = (usize, &'a [u8])>) -> Self {
        let probe = IdentitySwap {
            identity: Identity {
                serial: None,
                mac: None,
                stream: 0,
            },
            spec: std::sync::Arc::clone(spec),
            marked: std::sync::Arc::new(marked_fields(spec)),
            literals: Vec::new(),
        };
        let recorded: Vec<(usize, &[u8])> = recorded.collect();
        let captured = probe.capture(&recorded);
        let mut seen = std::collections::HashSet::new();
        let mut occurrences = Vec::new();
        for (kind, message) in &recorded {
            for (mark, current) in probe.marked_values(*kind, message) {
                let index = probe.marked[*kind]
                    .iter()
                    .position(|known| std::ptr::eq(known, mark))
                    .unwrap_or_default();
                if seen.insert((*kind, index, current)) {
                    occurrences.push((*kind, index, current.to_vec()));
                }
            }
        }
        Self {
            marked: probe.marked,
            captured,
            occurrences,
        }
    }
}

impl IdentitySwap {
    /// Prepara a troca sobre a gravação já lida em `prep`. Recusa a identidade configurada que aparece na captura, a
    /// menos que `allow_captured`. `recorded` (índice do tipo, bytes) só é percorrida quando um valor muda de largura.
    pub(crate) fn build<'a, I: Iterator<Item = (usize, &'a [u8])>>(
        spec: &std::sync::Arc<Spec>,
        prep: &IdentityPrep,
        recorded: impl FnOnce() -> I,
        identity: &Identity,
        allow_captured: bool,
    ) -> Result<Self, IdentityError> {
        let mut swap = Self {
            identity: identity.clone(),
            spec: std::sync::Arc::clone(spec),
            marked: std::sync::Arc::clone(&prep.marked),
            literals: Vec::new(),
        };
        if !allow_captured && let Some(kind) = identity.clashes(&prep.captured) {
            return Err(IdentityError::CapturedIdentity(kind));
        }
        swap.literals = swap.literal_pairs(&prep.captured);
        // Só um valor literal de largura nova pode sobrar na mensagem trocada: sem ele, a conferência das larguras
        // sobre os valores distintos dá o mesmo que a passada pela gravação inteira.
        if swap.literals.iter().any(|(_, from, to)| from.len() != to.len()) {
            let recorded: Vec<(usize, &[u8])> = recorded().collect();
            swap.check_layout(&recorded)?;
        } else {
            swap.check_widths(prep)?;
        }
        Ok(swap)
    }

    fn check_widths(&self, prep: &IdentityPrep) -> Result<(), IdentityError> {
        for (kind, index, current) in &prep.occurrences {
            let mark = &self.marked[*kind][*index];
            self.check_width(*kind, mark, current)?;
        }
        Ok(())
    }

    fn check_width(&self, kind: usize, mark: &Marked, current: &[u8]) -> Result<(), IdentityError> {
        let Some(new) = self.new_value(mark.kind, current) else {
            return Ok(());
        };
        let delimited = mark.leaf.is_none() && self.spec.messages[kind].fields[mark.field].delimiter.is_some();
        if new.len() != current.len() && !delimited {
            return Err(IdentityError::WidthMismatch {
                kind: mark.kind,
                recorded: current.len(),
                configured: new.len(),
            });
        }
        Ok(())
    }

    /// A mensagem do tipo `kind` com a identidade trocada. Sem campo marcado nem ocorrência, é a própria mensagem.
    pub(crate) fn apply<'a>(&self, kind: usize, message: &'a [u8]) -> Cow<'a, [u8]> {
        let mut bytes = Cow::Borrowed(message);
        if let Some(marks) = self.marked.get(kind).filter(|marks| !marks.is_empty())
            && let Some(layout) = self.spec.messages[kind].resolved_layout(message)
        {
            let mut spans: Vec<(usize, usize, Vec<u8>)> = marks
                .iter()
                .flat_map(|mark| {
                    let field = layout.fields.get(mark.field);
                    let found = field.map_or_else(Vec::new, |field| self.spans(kind, mark, field, message));
                    found.into_iter().filter_map(|span| {
                        let current = &message[span.clone()];
                        let new = self.new_value(mark.kind, current)?;
                        // Folha não muda de largura: o comprimento dos blocos não é recodificado aqui.
                        let fits = mark.leaf.is_none() || new.len() == current.len();
                        (fits && new != current).then(|| (span.start, span.len(), new))
                    })
                })
                .collect();
            // Do fim para o começo: uma troca de outra largura não desloca as que ainda faltam.
            spans.sort_by_key(|span| std::cmp::Reverse(span.0));
            if !spans.is_empty() {
                let owned = bytes.to_mut();
                for (offset, width, new) in spans {
                    owned.splice(offset..offset + width, new);
                }
            }
        }
        for (_, from, to) in self.literals.iter().filter(|(_, from, to)| from.len() == to.len()) {
            if contains(&bytes, from) {
                bytes = Cow::Owned(replace_all(&bytes, from, to));
            }
        }
        bytes
    }

    /// O valor novo para o `current` gravado, na mesma forma; `None` quando a forma não é reconhecida.
    fn new_value(&self, kind: SensitiveKind, current: &[u8]) -> Option<Vec<u8>> {
        match kind {
            SensitiveKind::Serial => Some(self.new_serial(current)),
            SensitiveKind::Mac => {
                let shape = mac_shape(current)?;
                Some(format_mac(self.identity.mac(), shape))
            }
            SensitiveKind::Credential | SensitiveKind::Ip | SensitiveKind::Custom => None,
        }
    }

    fn new_serial(&self, current: &[u8]) -> Vec<u8> {
        if let Some(serial) = &self.identity.serial {
            return serial.clone();
        }
        let mut draw = shape_serial(current, self.identity.stream, 0);
        for nonce in 1..MAX_SERIAL_DRAWS {
            if draw != current {
                break;
            }
            draw = shape_serial(current, self.identity.stream, nonce);
        }
        draw
    }

    fn capture(&self, recorded: &[(usize, &[u8])]) -> Captured {
        let mut captured = Captured::default();
        for (kind, message) in recorded {
            for (mark, current) in self.marked_values(*kind, message) {
                match mark.kind {
                    SensitiveKind::Serial => push_unique(&mut captured.serials, current.to_vec()),
                    SensitiveKind::Mac => {
                        if let Some(mac) = mac_value(current) {
                            push_unique(&mut captured.macs, mac);
                        }
                    }
                    SensitiveKind::Credential | SensitiveKind::Ip | SensitiveKind::Custom => {}
                }
            }
        }
        captured
    }

    /// Campos marcados da mensagem com o valor que cada um tem nela.
    fn marked_values<'a, 'm>(&'a self, kind: usize, message: &'m [u8]) -> Vec<(&'a Marked, &'m [u8])> {
        let Some(marks) = self.marked.get(kind).filter(|marks| !marks.is_empty()) else {
            return Vec::new();
        };
        let Some(layout) = self.spec.messages[kind].resolved_layout(message) else {
            return Vec::new();
        };
        marks
            .iter()
            .flat_map(|mark| {
                let field = layout.fields.get(mark.field);
                let spans = field.map_or_else(Vec::new, |field| self.spans(kind, mark, field, message));
                spans.into_iter().map(move |span| (mark, &message[span]))
            })
            .collect()
    }

    /// Onde os valores marcados estão na mensagem: o campo todo, ou cada ocorrência da folha na estrutura dele.
    fn spans(&self, kind: usize, mark: &Marked, field: &Field, message: &[u8]) -> Vec<Range<usize>> {
        let Some(leaf) = &mark.leaf else {
            let end = field
                .offset
                .checked_add(field.width)
                .filter(|end| *end <= message.len());
            return end.map(|end| field.offset..end).into_iter().collect();
        };
        let id = &self.spec.messages[kind].id;
        let structure = self
            .spec
            .structures
            .iter()
            .find(|found| &found.message == id && found.field == mark.field);
        let (Some(structure), Some(region)) = (structure, message.get(field.offset..)) else {
            return Vec::new();
        };
        leaf.leaf_spans(structure, region)
            .into_iter()
            .flat_map(|found| found.values)
            .map(|span| field.offset + span.start..field.offset + span.end)
            .collect()
    }

    /// Pares (gravado, novo) de cada valor capturado, com as variantes de formato do MAC.
    fn literal_pairs(&self, captured: &Captured) -> Vec<Literal> {
        let mut pairs: Vec<Literal> = Vec::new();
        for serial in &captured.serials {
            pairs.push((SensitiveKind::Serial, serial.clone(), self.new_serial(serial)));
        }
        let new_mac = self.identity.mac();
        for mac in &captured.macs {
            let shapes = [
                MacShape::Raw,
                MacShape::Text {
                    separator: None,
                    upper: false,
                },
                MacShape::Text {
                    separator: None,
                    upper: true,
                },
                MacShape::Text {
                    separator: Some(b':'),
                    upper: false,
                },
                MacShape::Text {
                    separator: Some(b':'),
                    upper: true,
                },
                MacShape::Text {
                    separator: Some(b'-'),
                    upper: false,
                },
                MacShape::Text {
                    separator: Some(b'-'),
                    upper: true,
                },
            ];
            for shape in shapes {
                pairs.push((SensitiveKind::Mac, format_mac(*mac, shape), format_mac(new_mac, shape)));
            }
        }
        pairs.retain(|(_, from, to)| from != to && from.len() >= MIN_SCAN_BYTES);
        pairs.dedup();
        pairs
    }

    /// Confere, sobre a própria gravação, que a troca não muda o layout de campo fixo e não deixa valor gravado para
    /// trás.
    fn check_layout(&self, recorded: &[(usize, &[u8])]) -> Result<(), IdentityError> {
        for (kind, message) in recorded {
            for (mark, current) in self.marked_values(*kind, message) {
                self.check_width(*kind, mark, current)?;
            }
            let swapped = self.apply(*kind, message);
            if let Some(leak) = self.leaked(&swapped) {
                return Err(leak);
            }
        }
        Ok(())
    }

    /// Primeiro valor gravado que sobrou na mensagem já trocada: largura nova que a troca literal não faz, com o valor
    /// gravado fora dos campos marcados.
    fn leaked(&self, swapped: &[u8]) -> Option<IdentityError> {
        self.literals
            .iter()
            .find(|(_, from, to)| from.len() != to.len() && contains(swapped, from))
            .map(|(kind, from, to)| IdentityError::WidthMismatch {
                kind: *kind,
                recorded: from.len(),
                configured: to.len(),
            })
    }
}

/// Campos marcados como serial ou MAC, por índice de tipo.
fn marked_fields(spec: &Spec) -> Vec<Vec<Marked>> {
    spec.messages
        .iter()
        .map(|message| {
            spec.sensitive
                .iter()
                .filter(|mark| {
                    mark.message == message.id && matches!(mark.kind, SensitiveKind::Serial | SensitiveKind::Mac)
                })
                .filter_map(|mark| {
                    let field = message.fields.iter().position(|field| field.name == mark.field)?;
                    Some(Marked {
                        field,
                        kind: mark.kind,
                        leaf: mark.path.is_some().then(|| mark.clone()),
                    })
                })
                .collect()
        })
        .collect()
}

fn push_unique<T: PartialEq>(values: &mut Vec<T>, value: T) {
    if !values.contains(&value) {
        values.push(value);
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|window| window == needle)
}

/// Troca toda ocorrência (sem sobreposição) de `from` por `to`.
fn replace_all(bytes: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at..].starts_with(from) {
            out.extend_from_slice(to);
            at += from.len();
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    out
}

/// Os 6 bytes de um MAC em texto (12 dígitos hexadecimais, separadores `:`, `-` ou `.` ignorados).
fn parse_mac(text: &[u8]) -> Option<[u8; MAC_BYTES]> {
    let digits: Vec<u8> = text
        .iter()
        .copied()
        .filter(|byte| !matches!(byte, b':' | b'-' | b'.'))
        .collect();
    if digits.len() != MAC_BYTES * 2 {
        return None;
    }
    let mut mac = [0u8; MAC_BYTES];
    for (slot, pair) in mac.iter_mut().zip(digits.chunks(2)) {
        let high = hex_digit(pair[0])?;
        let low = hex_digit(pair[1])?;
        *slot = high << 4 | low;
    }
    Some(mac)
}

fn hex_digit(byte: u8) -> Option<u8> {
    char::from(byte).to_digit(16).and_then(|digit| u8::try_from(digit).ok())
}

/// A forma em que o MAC gravado aparece; `None` se não parece MAC.
fn mac_shape(current: &[u8]) -> Option<MacShape> {
    if current.len() == MAC_BYTES {
        return Some(MacShape::Raw);
    }
    let mac = parse_mac(current)?;
    let separator = match current.len() {
        12 => None,
        17 => Some(current[2]),
        _ => return None,
    };
    let canonical = format_mac(
        mac,
        MacShape::Text {
            separator,
            upper: false,
        },
    );
    (canonical.eq_ignore_ascii_case(current)).then_some(MacShape::Text {
        separator,
        upper: current.iter().any(u8::is_ascii_uppercase),
    })
}

fn mac_value(current: &[u8]) -> Option<[u8; MAC_BYTES]> {
    match mac_shape(current)? {
        MacShape::Raw => current.try_into().ok(),
        MacShape::Text { .. } => parse_mac(current),
    }
}

fn format_mac(mac: [u8; MAC_BYTES], shape: MacShape) -> Vec<u8> {
    match shape {
        MacShape::Raw => mac.to_vec(),
        MacShape::Text { separator, upper } => {
            let mut text = Vec::new();
            for (index, byte) in mac.iter().enumerate() {
                if let (Some(separator), true) = (separator, index > 0) {
                    text.push(separator);
                }
                let digits = if upper {
                    format!("{byte:02X}")
                } else {
                    format!("{byte:02x}")
                };
                text.extend_from_slice(digits.as_bytes());
            }
            text
        }
    }
}

/// MAC derivado: administrado localmente, unicast, com o restante vindo da seed. `nonce` escolhe outro valor.
fn derived_mac(stream: u64, nonce: u64) -> [u8; MAC_BYTES] {
    let mixed = mix(stream ^ mix(nonce.wrapping_add(1))).to_be_bytes();
    let mut mac = [0u8; MAC_BYTES];
    mac[0] = LOCAL_UNICAST_FIRST_BYTE;
    mac[1..].copy_from_slice(&mixed[..MAC_BYTES - 1]);
    mac
}

/// Serial na forma do gravado: dígito vira dígito, letra vira letra da mesma caixa, pontuação fica.
fn shape_serial(current: &[u8], stream: u64, nonce: u64) -> Vec<u8> {
    let mut state = stream ^ mix(nonce.wrapping_add(1)) ^ fingerprint(current);
    current
        .iter()
        .map(|byte| {
            state = mix(state);
            let draw = state;
            let pick = |count: u64| u8::try_from(draw % count).unwrap_or(0);
            match byte {
                b'0'..=b'9' => b'0' + pick(10),
                b'A'..=b'Z' => b'A' + pick(26),
                b'a'..=b'z' => b'a' + pick(26),
                other if other.is_ascii_graphic() => *other,
                _ => draw.to_be_bytes()[0],
            }
        })
        .collect()
}

fn fingerprint(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xCBF2_9CE4_8422_2325, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01B3)
    })
}

/// splitmix64: mistura sem relógio nem acaso, para a identidade ser repetível.
fn mix(value: u64) -> u64 {
    let mut mixed = value.wrapping_add(0x9E37_79B9_7F4A_7C15);
    mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    mixed ^ (mixed >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_text_and_raw_forms_round_trip() {
        let mac = [0x02, 0xAB, 0xCD, 0x01, 0x23, 0x45];
        for shape in [
            MacShape::Raw,
            MacShape::Text {
                separator: None,
                upper: true,
            },
            MacShape::Text {
                separator: Some(b':'),
                upper: false,
            },
            MacShape::Text {
                separator: Some(b'-'),
                upper: true,
            },
        ] {
            let text = format_mac(mac, shape);
            assert_eq!(mac_shape(&text), Some(shape));
            assert_eq!(mac_value(&text), Some(mac));
        }
    }

    #[test]
    fn text_that_is_not_a_mac_has_no_shape() {
        assert_eq!(mac_shape(b"hello world!"), None);
        assert_eq!(mac_shape(b"aa:bb:cc:dd:ee"), None);
        assert_eq!(mac_shape(b"aa:bb-cc:dd:ee:ff"), None);
    }

    #[test]
    fn derived_serial_keeps_the_shape_of_the_recorded_one() {
        let shaped = shape_serial(b"SN-0042-ab", 7, 0);
        assert_eq!(shaped.len(), 10);
        assert!(shaped[..2].iter().all(u8::is_ascii_uppercase));
        assert_eq!(shaped[2], b'-');
        assert!(shaped[3..7].iter().all(|byte| *byte == b'-' || byte.is_ascii_digit()));
        assert!(shaped[8..].iter().all(u8::is_ascii_lowercase));
    }

    #[test]
    fn derived_identity_is_repeatable_and_differs_between_instances() {
        let (first, again, second) = (
            Identity::derived(1, 0),
            Identity::derived(1, 0),
            Identity::derived(1, 1),
        );
        assert_eq!(first.mac(), again.mac());
        assert_ne!(first.mac(), second.mac());
        assert_eq!(first.mac()[0], LOCAL_UNICAST_FIRST_BYTE);
    }

    #[test]
    fn explicit_mac_accepts_separators_and_rejects_the_rest() {
        let identity = Identity::explicit(None, Some("02-00-5E-10-00-01"), 0, 0).unwrap();
        assert_eq!(identity.mac(), [0x02, 0x00, 0x5E, 0x10, 0x00, 0x01]);
        assert_eq!(
            Identity::explicit(None, Some("not a mac"), 0, 0),
            Err(IdentityError::InvalidMac("not a mac".to_owned()))
        );
        assert_eq!(
            Identity::explicit(Some(""), None, 0, 0),
            Err(IdentityError::EmptySerial)
        );
    }

    #[test]
    fn identity_file_takes_one_object_or_a_list() {
        let one = Identity::from_json(r#"{"serial": "ZZ0001", "mac": "02:00:00:00:00:01"}"#, 0).unwrap();
        assert_eq!(one.len(), 1);
        let many = Identity::from_json(r#"[{"serial": "ZZ0001"}, {"mac": "02:00:00:00:00:02"}]"#, 0).unwrap();
        assert_eq!(many.len(), 2);
        assert_eq!(many[0].serial(), Some(&b"ZZ0001"[..]));
        assert!(Identity::from_json("[]", 0).is_err());
        assert!(Identity::from_json(r#"{"serail": "x"}"#, 0).is_err());
    }

    #[test]
    fn replace_all_swaps_every_non_overlapping_occurrence() {
        assert_eq!(replace_all(b"xABCDyABCDz", b"ABCD", b"1234"), b"x1234y1234z");
        assert_eq!(replace_all(b"AAAA", b"AAA", b"b"), b"bA");
    }
}
