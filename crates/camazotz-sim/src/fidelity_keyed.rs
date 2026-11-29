//! Métrica `request_keyed`: o simulador responde ao pedido certo? Os pedidos gravados são reapresentados em ordem
//! embaralhada (semente fixa) e cada resposta do simulador é comparada com a resposta gravada para aquele mesmo pedido.
//! Quem escolhe a resposta pela ordem da conversa e não pelo conteúdo do pedido acerta na ordem gravada e erra aqui.

use std::collections::BTreeMap;

use crate::diff_compare::Comparer;
use crate::fidelity::{KeyedType, RequestKeyed, Score, UNMATCHED_TYPE};
use crate::fidelity_measure::{Exchange, MeasureOptions};
use crate::fidelity_rhythm::Driver;
use crate::plan::Plan;

/// Gerador de números pseudoaleatórios (splitmix64): curto, determinístico e sem dependência.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// A ordem em que as trocas são reapresentadas: Fisher-Yates com a semente. Mais de uma troca nunca fica na ordem
/// gravada, para a medida sempre exercitar a troca de ordem.
fn shuffled_order(count: usize, seed: u64) -> Vec<usize> {
    let mut order: Vec<usize> = (0..count).collect();
    let mut random = SplitMix64(seed);
    for position in (1..count).rev() {
        let other = (random.next() % (position as u64 + 1)) as usize;
        order.swap(position, other);
    }
    if count > 1 && order.iter().enumerate().all(|(position, index)| position == *index) {
        order.reverse();
    }
    order
}

/// Pontua, por tipo de pedido e no total, as respostas do simulador na ordem embaralhada. Trocas sem resposta gravada
/// não entram. `None` quando nenhuma troca tem resposta gravada.
pub(crate) fn measure_request_keyed(
    plan: &Plan,
    exchanges: &[Exchange],
    options: MeasureOptions,
) -> Option<RequestKeyed> {
    let answered = exchanges.iter().filter(|exchange| exchange.response.is_some()).count();
    if answered == 0 {
        return None;
    }
    let spec = plan.spec();
    let mut comparer = Comparer::new(spec).skipping_timestamps();
    let mut driver = Driver::new(plan, options);
    let mut by_type: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    // Os instantes seguem em ordem crescente (o relógio virtual só avança); cada pedido embaralhado leva o instante
    // da posição em que foi reapresentado.
    for (position, index) in shuffled_order(exchanges.len(), options.shuffle_seed)
        .into_iter()
        .enumerate()
    {
        let exchange = &exchanges[index];
        let reply = driver.request(exchanges[position].at, &exchange.request);
        let Some(recorded) = exchange.response.as_deref() else {
            continue;
        };
        let simulated = reply.response.as_ref().map(|response| response.bytes.as_slice());
        let comparison = comparer.compare(index, Some(&exchange.request), Some(recorded), simulated);
        let right = simulated == Some(recorded) || (simulated.is_some() && comparison.divergences.is_empty());
        let name = reply.request_type.unwrap_or_else(|| UNMATCHED_TYPE.to_string());
        let (applicable, passed) = by_type.entry(name).or_default();
        *applicable += 1;
        *passed += usize::from(right);
    }
    let applicable = by_type.values().map(|(applicable, _)| applicable).sum();
    let passed = by_type.values().map(|(_, passed)| passed).sum();
    Some(RequestKeyed {
        seed: options.shuffle_seed,
        total: Score::of(applicable, passed),
        by_type: by_type
            .into_iter()
            .map(|(message_type, (applicable, passed))| KeyedType {
                message_type,
                score: Score::of(applicable, passed),
            })
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_the_same_seed_when_shuffling_then_the_order_repeats() {
        assert_eq!(shuffled_order(20, 7), shuffled_order(20, 7));
    }

    #[test]
    fn given_many_exchanges_when_shuffling_then_every_one_appears_once_and_the_order_changes() {
        let order = shuffled_order(20, 7);
        let mut sorted = order.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, (0..20).collect::<Vec<_>>());
        assert_ne!(order, (0..20).collect::<Vec<_>>());
    }

    #[test]
    fn given_zero_or_one_exchange_when_shuffling_then_the_order_is_trivial() {
        assert!(shuffled_order(0, 1).is_empty());
        assert_eq!(shuffled_order(1, 1), vec![0]);
    }

    #[test]
    fn given_two_exchanges_when_shuffling_then_they_always_swap() {
        assert_eq!(shuffled_order(2, 123), vec![1, 0]);
    }
}
