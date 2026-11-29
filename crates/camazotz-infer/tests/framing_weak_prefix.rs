//! Fluxo de comandos curtos sem campo de tamanho (byte de comando com o bit alto ligado, dados de 7 bits): um
//! prefixo de tamanho que "fecha" por acaso em poucas mensagens não pode virar o enquadramento.

use camazotz_infer::{Framing, MIN_CONFIDENCE, detect_stream_framing};

/// Gerador congruencial simples: o teste não depende de acaso fora do controle.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 33) as usize
    }
}

/// (byte de comando, bytes de dados, faixa dos dados) de cada tipo de comando.
type Table = [(u8, usize, usize)];

fn stream(rng: &mut Lcg, commands: usize, table: &Table) -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..commands {
        let (command, data, range) = table[rng.next() % table.len()];
        out.push(command);
        out.extend((0..data).map(|_| (rng.next() % range) as u8));
    }
    out
}

fn weak_prefix_streams(table: &Table, seed: u64, flows: usize, commands: usize) -> Vec<Vec<u8>> {
    let mut rng = Lcg(seed);
    // O primeiro sorteio de cada grupo é descartado: é o que o gerador de procura usava para o número de tipos.
    for _ in 0..3 {
        rng.next();
    }
    (0..flows).map(|_| stream(&mut rng, commands, table)).collect()
}

fn framing_of(streams: &[Vec<u8>]) -> camazotz_infer::Decision {
    let refs: Vec<&[u8]> = streams.iter().map(Vec::as_slice).collect();
    detect_stream_framing(&refs)
}

#[test]
fn given_short_commands_without_a_length_field_when_detecting_then_no_length_prefix_is_offered() {
    let table: [(u8, usize, usize); 3] = [(134, 2, 128), (150, 0, 4), (173, 1, 4)];
    for seed in 0..40 {
        let decision = framing_of(&weak_prefix_streams(&table, seed, 2, 95));
        let offered = matches!(decision.framing, Framing::LengthPrefix(_)) && decision.confidence >= MIN_CONFIDENCE;
        assert!(!offered, "seed {seed}: {decision:?}");
    }
}

#[test]
fn given_a_longer_stream_of_short_commands_when_detecting_then_no_length_prefix_is_offered() {
    let table: [(u8, usize, usize); 4] = [(137, 0, 4), (152, 2, 128), (163, 0, 4), (183, 1, 8)];
    for seed in 0..40 {
        let decision = framing_of(&weak_prefix_streams(&table, seed, 3, 150));
        let offered = matches!(decision.framing, Framing::LengthPrefix(_)) && decision.confidence >= MIN_CONFIDENCE;
        assert!(!offered, "seed {seed}: {decision:?}");
    }
}
