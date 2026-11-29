//! Captura curta de um protocolo com prefixo de tamanho de 1 byte, tipo em 2 valores e um contador rotativo no
//! cabeçalho: poucas mensagens bastam para a leitura fechar o fluxo inteiro sem sobra, e a nota não pode cair pela metade
//! só porque o byte mais estável do cabeçalho repete poucas vezes.

use camazotz_infer::{Framing, MIN_CONFIDENCE, detect_stream_framing};

/// Mensagem `[tamanho][tipo][contador][dados...]`; o tamanho conta a mensagem inteira.
fn frame(kind: u8, counter: u8, data: &[u8]) -> Vec<u8> {
    let mut message = vec![(data.len() + 3) as u8, kind, counter];
    message.extend_from_slice(data);
    message
}

fn short_stream(messages: usize) -> Vec<u8> {
    (0..messages)
        .flat_map(|index| {
            let data: Vec<u8> = (0..4 + 3 * (index % 4))
                .map(|i| (index * 37 + i * 11) as u8 % 90 + 7)
                .collect();
            frame(0xA1 + (index % 2) as u8, 10 + 7 * index as u8, &data)
        })
        .collect()
}

#[test]
fn given_a_short_capture_that_closes_cleanly_when_detecting_then_the_length_prefix_is_offered() {
    for messages in 5..=8 {
        let stream = short_stream(messages);
        let decision = detect_stream_framing(&[stream.as_slice()]);
        assert!(
            matches!(decision.framing, Framing::LengthPrefix(_)) && decision.confidence >= MIN_CONFIDENCE,
            "{messages} messages: {decision:?}"
        );
    }
}
