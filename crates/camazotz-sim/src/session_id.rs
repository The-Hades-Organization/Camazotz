//! Identificador de sessão por conexão: o que o cliente mandou, ou um valor novo no formato observado quando é o
//! dispositivo quem atribui.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// Gera o id de `width` bytes para a `sequence`-ésima sessão atribuída; injetável para o teste ser determinístico.
pub type SessionIdGenerator = Arc<dyn Fn(u64, usize) -> Vec<u8> + Send + Sync>;

/// Gerador padrão: mistura da sequência (splitmix64), sem depender de relógio nem de acaso, nunca todo zero.
pub(crate) fn default_generator() -> SessionIdGenerator {
    Arc::new(|sequence, width| {
        let mut mixed = sequence.wrapping_add(0x9E37_79B9_7F4A_7C15);
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        mixed ^= mixed >> 31;
        let mut bytes: Vec<u8> = mixed.to_be_bytes().iter().copied().cycle().take(width).collect();
        if bytes.iter().all(|byte| *byte == 0) {
            if let Some(last) = bytes.last_mut() {
                *last = 1;
            }
        }
        bytes
    })
}

/// Numera as sessões que o dispositivo atribui, para o gerador produzir ids distintos entre conexões.
#[derive(Debug, Default)]
pub(crate) struct Sequence(AtomicU64);

impl Sequence {
    pub(crate) fn next(&self) -> u64 {
        self.0.fetch_add(1, Ordering::Relaxed)
    }
}

/// O id que o pedido traz serve para a sessão: um valor todo zero é "ainda sem sessão".
pub(crate) fn is_assigned(bytes: &[u8]) -> bool {
    bytes.iter().any(|byte| *byte != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_ids_differ_between_sequences_and_keep_the_width() {
        let generate = default_generator();
        let (first, second) = (generate(0, 4), generate(1, 4));
        assert_eq!((first.len(), second.len()), (4, 4));
        assert_ne!(first, second);
    }

    #[test]
    fn generated_id_is_never_all_zero_and_is_repeatable() {
        let generate = default_generator();
        assert!((0..64).all(|sequence| is_assigned(&generate(sequence, 2))));
        assert_eq!(generate(7, 8), generate(7, 8));
    }

    #[test]
    fn all_zero_bytes_are_not_an_assigned_id() {
        assert!(!is_assigned(&[0, 0]));
        assert!(is_assigned(&[0, 1]));
    }
}
