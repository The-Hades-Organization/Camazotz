//! O mascarador: troca cada valor sensível por um valor fictício **consistente** (o mesmo original vira sempre o
//! mesmo fictício dentro de uma execução, e dois originais diferentes não colidem), com a mesma forma e a mesma
//! largura. A largura intacta mantém campos de tamanho e enquadramento válidos.
//!
//! O mascarador nunca devolve nem registra o valor original: o relatório traz só classe e contagem.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::hash::{BuildHasher, Hasher, RandomState};

pub use camazotz_spec::SensitiveKind;

use crate::mask_detect::{Span, find_sensitive};
use crate::mask_json::find_json_values;
use crate::mask_rules::MaskRules;

/// Valores literais menores que isto não viram regra de busca: casariam em qualquer lugar.
pub const MIN_LITERAL_LEN: usize = 3;
/// Tentativas de achar um fictício diferente do original e livre de colisão antes de aceitar o último.
const MAX_ATTEMPTS: u64 = 16;
const MAC_LEN: usize = 6;
const IPV4_LEN: usize = 4;
const IPV6_LEN: usize = 16;
/// Bit do primeiro octeto de um MAC que marca endereço administrado localmente.
const MAC_LOCAL_BIT: u8 = 0x02;
/// Bit do primeiro octeto de um MAC que marca multicast (fica limpo: o fictício é unicast).
const MAC_MULTICAST_BIT: u8 = 0x01;

/// Quantas vezes e quantos valores distintos de uma classe foram mascarados.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KindCount {
    pub occurrences: u64,
    pub distinct: u64,
}

/// O que foi mascarado, por classe. Nunca guarda valores.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MaskReport {
    pub by_kind: BTreeMap<SensitiveKind, KindCount>,
}

impl MaskReport {
    /// Total de trocas feitas.
    pub fn total(&self) -> u64 {
        self.by_kind.values().map(|count| count.occurrences).sum()
    }

    /// Uma linha por classe: `credential: 4 occurrence(s), 2 distinct value(s)`.
    pub fn render(&self) -> String {
        if self.by_kind.is_empty() {
            return "Masked nothing: no sensitive value was found.\n".to_string();
        }
        let mut out = String::from("Masked values by class:\n");
        for (kind, count) in &self.by_kind {
            let _ = writeln!(
                out,
                "  {}: {} occurrence(s), {} distinct value(s)",
                kind.as_str(),
                count.occurrences,
                count.distinct
            );
        }
        out
    }
}

struct Entry {
    fictitious: Vec<u8>,
    kind: SensitiveKind,
}

/// Gerador pseudoaleatório determinístico (splitmix64): a mesma semente e o mesmo original dão o mesmo fictício.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, limit: u64) -> u64 {
        self.next() % limit
    }

    fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[0]
    }
}

/// Resumo de 64 bits do original (FNV-1a), só para variar a semente por valor.
fn digest(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xCBF2_9CE4_8422_2325, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01B3)
    })
}

/// Semente de uma execução quando o usuário não dá uma: aleatória, para o mapeamento não ser reproduzível por quem
/// só conhece a ferramenta.
pub fn random_seed() -> u64 {
    RandomState::new().build_hasher().finish()
}

/// Aplica as regras e guarda o mapeamento original → fictício da execução.
pub struct Masker {
    rules: MaskRules,
    seed: u64,
    literals: Vec<(Vec<u8>, SensitiveKind)>,
    forward: HashMap<Vec<u8>, Entry>,
    taken: HashMap<Vec<u8>, Vec<u8>>,
    occurrences: BTreeMap<SensitiveKind, u64>,
}

impl Masker {
    pub fn new(rules: MaskRules, seed: u64) -> Self {
        Self {
            rules,
            seed,
            literals: Vec::new(),
            forward: HashMap::new(),
            taken: HashMap::new(),
            occurrences: BTreeMap::new(),
        }
    }

    /// Passa a mascarar toda ocorrência de `value` como `kind`. Devolve `false` (e ignora) se o valor é curto demais.
    pub fn add_literal(&mut self, kind: SensitiveKind, value: &[u8]) -> bool {
        if value.len() < MIN_LITERAL_LEN {
            return false;
        }
        if !self.literals.iter().any(|(known, _)| known == value) {
            self.literals.push((value.to_vec(), kind));
        }
        true
    }

    /// Mascara no lugar os valores sensíveis de `data`, sem mudar o tamanho.
    pub fn mask_in_place(&mut self, data: &mut [u8]) {
        for span in self.spans(data) {
            self.replace(data, span.start, span.end, span.kind);
        }
    }

    /// Mascara `data` inteiro como um valor de `kind` (campos marcados da especificação).
    pub fn mask_whole(&mut self, data: &mut [u8], kind: SensitiveKind) {
        if !data.is_empty() {
            self.replace(data, 0, data.len(), kind);
        }
    }

    /// Cópia mascarada de um texto (relatórios e outros arquivos de texto). Se a troca deixar bytes que não são UTF-8
    /// válido (byte alto de um valor binário), eles viram `U+FFFD`.
    pub fn mask_text(&mut self, text: &str) -> String {
        let mut bytes = text.as_bytes().to_vec();
        self.mask_in_place(&mut bytes);
        String::from_utf8_lossy(&bytes).into_owned()
    }

    pub fn report(&self) -> MaskReport {
        let mut report = MaskReport::default();
        for (kind, occurrences) in &self.occurrences {
            report.by_kind.insert(
                *kind,
                KindCount {
                    occurrences: *occurrences,
                    distinct: 0,
                },
            );
        }
        for entry in self.forward.values() {
            if let Some(count) = report.by_kind.get_mut(&entry.kind) {
                count.distinct += 1;
            }
        }
        report
    }

    fn spans(&self, data: &[u8]) -> Vec<Span> {
        let mut spans = if self.rules.builtin {
            find_sensitive(data)
        } else {
            Vec::new()
        };
        for (start, end) in find_json_values(data, &self.rules.json_paths) {
            spans.push(Span {
                start,
                end,
                kind: SensitiveKind::Custom,
            });
        }
        for regex in &self.rules.regexes {
            for captures in regex.captures_iter(data) {
                let found = captures.get(1).or_else(|| captures.get(0));
                if let Some(found) = found.filter(|found| !found.is_empty()) {
                    spans.push(Span {
                        start: found.start(),
                        end: found.end(),
                        kind: SensitiveKind::Custom,
                    });
                }
            }
        }
        for (literal, kind) in &self.literals {
            let mut from = 0;
            while let Some(offset) = find_subslice(&data[from..], literal) {
                let start = from + offset;
                spans.push(Span {
                    start,
                    end: start + literal.len(),
                    kind: *kind,
                });
                from = start + literal.len();
            }
        }
        merge(spans)
    }

    fn replace(&mut self, data: &mut [u8], start: usize, end: usize, kind: SensitiveKind) {
        let replacement = self.fictitious(kind, &data[start..end]);
        data[start..end].copy_from_slice(&replacement);
        *self.occurrences.entry(kind).or_insert(0) += 1;
    }

    fn fictitious(&mut self, kind: SensitiveKind, original: &[u8]) -> Vec<u8> {
        if let Some(entry) = self.forward.get(original) {
            return entry.fictitious.clone();
        }
        let mut candidate = original.to_vec();
        for attempt in 0..MAX_ATTEMPTS {
            let mut rng =
                Rng(self.seed ^ digest(original).rotate_left(17) ^ attempt.wrapping_mul(0xA24B_AED4_963E_E407));
            candidate = invent(kind, original, &mut rng);
            let free = self.taken.get(&candidate).is_none_or(|owner| owner == original);
            if candidate != original && free {
                break;
            }
        }
        self.taken.insert(candidate.clone(), original.to_vec());
        self.forward.insert(
            original.to_vec(),
            Entry {
                fictitious: candidate.clone(),
                kind,
            },
        );
        candidate
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

/// Junta trechos sobrepostos de regras diferentes: o que começa antes vence; no mesmo início, o mais longo.
fn merge(mut spans: Vec<Span>) -> Vec<Span> {
    spans.sort_by_key(|span| (span.start, std::cmp::Reverse(span.end)));
    let mut kept: Vec<Span> = Vec::with_capacity(spans.len());
    for span in spans {
        match kept.last() {
            Some(last) if span.start < last.end => {}
            _ => kept.push(span),
        }
    }
    kept
}

/// Inventa um valor com a forma do original.
fn invent(kind: SensitiveKind, original: &[u8], rng: &mut Rng) -> Vec<u8> {
    match kind {
        SensitiveKind::Mac if is_text_mac(original) => invent_text_mac(original, rng),
        SensitiveKind::Mac if original.len() == MAC_LEN => invent_binary_mac(rng),
        SensitiveKind::Ip if is_text_ipv4(original) => invent_text_ipv4(original, rng),
        SensitiveKind::Ip if original.len() == IPV4_LEN || original.len() == IPV6_LEN => {
            (0..original.len()).map(|_| rng.byte()).collect()
        }
        _ => invent_by_class(original, rng),
    }
}

/// Dígito vira dígito, minúscula vira minúscula, maiúscula vira maiúscula; pontuação e a letra depois de uma barra
/// invertida (escape) ficam; byte alto vira outro byte alto.
fn invent_by_class(original: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut out = Vec::with_capacity(original.len());
    let mut escaped = false;
    for byte in original {
        let mapped = if escaped {
            *byte
        } else if byte.is_ascii_digit() {
            b'0' + rng.below(10) as u8
        } else if byte.is_ascii_lowercase() {
            b'a' + rng.below(26) as u8
        } else if byte.is_ascii_uppercase() {
            b'A' + rng.below(26) as u8
        } else if *byte >= 0x80 {
            0x80 + rng.below(0x80) as u8
        } else {
            *byte
        };
        escaped = !escaped && *byte == b'\\';
        out.push(mapped);
    }
    out
}

fn is_text_mac(bytes: &[u8]) -> bool {
    bytes.len() == MAC_LEN * 3 - 1
        && bytes.iter().enumerate().all(|(index, byte)| {
            if index % 3 == 2 {
                *byte == b':' || *byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

fn local_unicast(first_octet: u8) -> u8 {
    (first_octet | MAC_LOCAL_BIT) & !MAC_MULTICAST_BIT
}

fn invent_text_mac(original: &[u8], rng: &mut Rng) -> Vec<u8> {
    let upper = original.iter().any(u8::is_ascii_uppercase);
    let digits: &[u8; 16] = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut octets: Vec<u8> = (0..MAC_LEN).map(|_| rng.byte()).collect();
    octets[0] = local_unicast(octets[0]);
    let mut out = original.to_vec();
    for (group, octet) in octets.iter().enumerate() {
        out[group * 3] = digits[usize::from(octet >> 4)];
        out[group * 3 + 1] = digits[usize::from(octet & 0x0F)];
    }
    out
}

fn invent_binary_mac(rng: &mut Rng) -> Vec<u8> {
    let mut octets: Vec<u8> = (0..MAC_LEN).map(|_| rng.byte()).collect();
    octets[0] = local_unicast(octets[0]);
    octets
}

fn is_text_ipv4(bytes: &[u8]) -> bool {
    let octets: Vec<&[u8]> = bytes.split(|byte| *byte == b'.').collect();
    octets.len() == IPV4_LEN
        && octets
            .iter()
            .all(|octet| (1..=3).contains(&octet.len()) && octet.iter().all(u8::is_ascii_digit))
}

/// Cada octeto fica com o mesmo número de dígitos (1 dígito: 1 a 9; 2: 10 a 99; 3: 100 a 255).
fn invent_text_ipv4(original: &[u8], rng: &mut Rng) -> Vec<u8> {
    let parts: Vec<String> = original
        .split(|byte| *byte == b'.')
        .map(|octet| {
            let value = match octet.len() {
                1 => 1 + rng.below(9),
                2 => 10 + rng.below(90),
                _ => 100 + rng.below(156),
            };
            value.to_string()
        })
        .collect();
    parts.join(".").into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn masker() -> Masker {
        Masker::new(MaskRules::builtin(), 7)
    }

    fn masked(masker: &mut Masker, text: &str) -> String {
        let mut bytes = text.as_bytes().to_vec();
        masker.mask_in_place(&mut bytes);
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn same_original_gets_the_same_fictitious_and_the_width_holds() {
        let mut masker = masker();
        let first = masked(&mut masker, "user=alice&x=1");
        let second = masked(&mut masker, "login user=alice");
        assert_eq!(first.len(), "user=alice&x=1".len());
        let value = &first[5..10];
        assert_ne!(value, "alice");
        assert!(second.ends_with(value), "{second} should end with {value}");
        assert!(first.starts_with("user=") && first.ends_with("&x=1"));
    }

    #[test]
    fn different_originals_do_not_collide() {
        let mut masker = masker();
        let a = masked(&mut masker, "token=aaaaaaaa");
        let b = masked(&mut masker, "token=aaaaaaab");
        assert_ne!(a, b);
    }

    #[test]
    fn mac_keeps_its_shape_and_becomes_locally_administered() {
        let mut masker = masker();
        let out = masked(&mut masker, "mac 00:1A:2B:3C:4D:5E ok");
        let mac = &out[4..21];
        assert!(is_text_mac(mac.as_bytes()), "{mac}");
        assert_ne!(mac, "00:1A:2B:3C:4D:5E");
        assert_eq!(u8::from_str_radix(&mac[0..2], 16).unwrap() & 0x03, 0x02);
        assert!(
            mac.chars()
                .filter(char::is_ascii_alphabetic)
                .all(|c| c.is_ascii_uppercase())
        );
    }

    #[test]
    fn ipv4_keeps_digit_counts_per_octet() {
        let mut masker = masker();
        let out = masked(&mut masker, "ip 192.0.2.7!");
        let ip = &out[3..12];
        assert!(is_text_ipv4(ip.as_bytes()), "{ip}");
        let widths: Vec<usize> = ip.split('.').map(str::len).collect();
        assert_eq!(widths, [3, 1, 1, 1]);
        assert!(ip.split('.').all(|octet| octet.parse::<u32>().unwrap() <= 255));
    }

    #[test]
    fn same_seed_same_mapping_different_seed_different_mapping() {
        let run = |seed| {
            let mut masker = Masker::new(MaskRules::builtin(), seed);
            masked(&mut masker, "password=correcthorse")
        };
        assert_eq!(run(1), run(1));
        assert_ne!(run(1), run(2));
    }

    #[test]
    fn report_counts_occurrences_and_distinct_values_without_values() {
        let mut masker = masker();
        masked(&mut masker, "user=alice user=alice user=bob");
        let report = masker.report();
        let credential = report.by_kind[&SensitiveKind::Credential];
        assert_eq!((credential.occurrences, credential.distinct), (3, 2));
        let text = report.render();
        assert!(text.contains("credential: 3 occurrence(s), 2 distinct value(s)"));
        assert!(!text.contains("alice"));
    }

    #[test]
    fn literal_values_are_masked_everywhere_and_short_ones_are_refused() {
        let mut masker = masker();
        assert!(masker.add_literal(SensitiveKind::Serial, b"ZX9-0042"));
        assert!(!masker.add_literal(SensitiveKind::Serial, b"ab"));
        let out = masked(&mut masker, "id ZX9-0042 and again ZX9-0042");
        assert!(!out.contains("ZX9-0042"));
        assert_eq!(out[3..11], out[22..30]);
    }

    #[test]
    fn manual_regex_masks_its_group_only() {
        let mut rules = MaskRules::manual_only();
        rules.add_file("re:(?-u)SN-([0-9]{4})").unwrap();
        let mut masker = Masker::new(rules, 3);
        let out = masked(&mut masker, "SN-1234");
        assert!(out.starts_with("SN-") && out != "SN-1234");
        assert_eq!(out.len(), 7);
    }

    #[test]
    fn manual_json_path_masks_the_leaf() {
        let mut rules = MaskRules::manual_only();
        rules.add_file("$.dev.name").unwrap();
        let mut masker = Masker::new(rules, 3);
        let text = r#"{"dev": {"name": "boiler-7"}}"#;
        let out = masked(&mut masker, text);
        assert!(!out.contains("boiler"));
        assert!(out.contains('-'));
        assert_eq!(out.len(), text.len());
    }

    #[test]
    fn json_escape_letters_survive() {
        let mut rules = MaskRules::manual_only();
        rules.add_file("$.k").unwrap();
        let mut masker = Masker::new(rules, 3);
        let out = masked(&mut masker, r#"{"k": "ab\ncd"}"#);
        assert!(out.contains(r"\n"), "{out}");
    }

    #[test]
    fn text_without_sensitive_values_is_untouched() {
        let mut masker = masker();
        assert_eq!(
            masked(&mut masker, "status ok temperature 21"),
            "status ok temperature 21"
        );
        assert_eq!(masker.report().total(), 0);
    }
}
