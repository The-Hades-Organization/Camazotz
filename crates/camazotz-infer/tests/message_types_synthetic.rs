//! Etapa de tipos contra dados sintéticos gerados aqui: com opcode, sem opcode, com ruído e com os dois pareamentos.

use camazotz_capture::{Direction, SessionId};
use camazotz_infer::{Endianness, Flow, InferredType, PairingMethod, TypeAnalysis, analyze, infer_types};
use camazotz_spec::MessageRole;

/// Gerador xorshift: bytes pseudoaleatórios reproduzíveis, sem dependência.
fn noise(seed: u64, length: usize) -> Vec<u8> {
    // splitmix64: sementes vizinhas dão bytes sem relação entre si (um xorshift de semente pequena repete os
    // primeiros bytes e criaria "estrutura" onde o teste quer ruído).
    let mut state = seed;
    (0..length)
        .map(|_| {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut mixed = state;
            mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            (mixed ^ (mixed >> 31)) as u8
        })
        .collect()
}

/// Mensagem: contador, opcode e corpo aleatório cujo tamanho depende do opcode.
fn message(counter: u8, opcode: u8, seed: u64) -> Vec<u8> {
    let body = match opcode {
        0x01 => 6,
        0x02 => 10,
        _ => 3,
    };
    let mut data = vec![counter, opcode];
    data.extend(noise(seed, body));
    data
}

fn opcode_cycle(index: usize) -> u8 {
    [0x01, 0x02, 0x07][index % 3]
}

fn analyse(flows: &[Flow]) -> TypeAnalysis {
    infer_types(flows, &analyze(flows))
}

fn requests_only(datagrams: &[Vec<u8>]) -> Vec<Flow> {
    let refs: Vec<&[u8]> = datagrams.iter().map(Vec::as_slice).collect();
    vec![Flow::datagrams(SessionId(0), Direction::ToDevice, &refs)]
}

fn type_with_opcode(analysis: &TypeAnalysis, value: u64) -> &InferredType {
    analysis
        .types
        .iter()
        .find(|kind| kind.opcode.is_some_and(|opcode| opcode.value == value))
        .unwrap_or_else(|| panic!("no type with opcode {value:#x}: {:?}", analysis.types))
}

#[test]
fn given_messages_with_an_opcode_when_inferring_then_one_type_per_value_is_found_with_message_indices() {
    let datagrams: Vec<Vec<u8>> = (0..60)
        .map(|i| message(i as u8, opcode_cycle(i), i as u64 + 1))
        .collect();
    let analysis = analyse(&requests_only(&datagrams));

    let decision = &analysis.opcodes[0];
    assert_eq!((decision.field.offset, decision.field.width), (1, 1));
    assert_eq!(decision.field.endianness, Endianness::Big);
    assert_eq!(decision.field.mask, None);
    assert!(decision.confidence > 0.6, "{decision:?}");
    assert!(!decision.evidence.is_empty());

    assert_eq!(analysis.types.len(), 3);
    for value in [0x01u64, 0x02, 0x07] {
        let kind = type_with_opcode(&analysis, value);
        let expected: Vec<usize> = (0..60).filter(|i| u64::from(opcode_cycle(*i)) == value).collect();
        assert_eq!(kind.messages, expected);
        assert_eq!(kind.direction, Direction::ToDevice);
        assert_eq!(kind.role, MessageRole::Request);
        assert!(kind.confidence > 0.6, "{kind:?}");
    }
    assert!(analysis.unassigned.is_empty());
}

#[test]
fn given_an_opcode_in_the_high_nibble_when_inferring_then_the_mask_ignores_the_flag_bits() {
    // Tipo no nibble alto; o nibble baixo é flag que varia dentro do tipo.
    let datagrams: Vec<Vec<u8>> = (0..60)
        .map(|i| {
            let kind = [0x10u8, 0x30, 0x80][i % 3];
            let flags = (noise(i as u64 + 3, 1)[0]) & 0x0F;
            let length = [4, 9, 2][i % 3];
            let mut data = vec![kind | flags];
            data.extend(noise(i as u64 + 11, length));
            data
        })
        .collect();
    let analysis = analyse(&requests_only(&datagrams));

    let decision = &analysis.opcodes[0];
    assert_eq!((decision.field.offset, decision.field.width), (0, 1));
    assert_eq!(decision.field.mask, Some(0xF0));
    let values: Vec<u64> = analysis
        .types
        .iter()
        .filter_map(|kind| kind.opcode)
        .map(|o| o.value)
        .collect();
    assert_eq!(values, vec![0x10, 0x30, 0x80]);
}

#[test]
fn given_messages_without_an_opcode_when_inferring_then_a_single_type_without_opcode_is_reported() {
    // Cabeçalho fixo, contador e corpo de tamanho fixo: nada separa as mensagens em tipos.
    let datagrams: Vec<Vec<u8>> = (0..40)
        .map(|i| {
            let mut data = vec![0xCA, 0xFE, 0x01, i as u8];
            data.extend(noise(i as u64 + 5, 8));
            data
        })
        .collect();
    let analysis = analyse(&requests_only(&datagrams));

    assert!(analysis.opcodes.is_empty());
    assert_eq!(analysis.types.len(), 1);
    let kind = &analysis.types[0];
    assert_eq!(kind.opcode, None);
    assert_eq!(kind.messages.len(), 40);
    assert!(
        kind.evidence
            .iter()
            .any(|line| line.contains("no byte position separates"))
    );
    assert!(analysis.unassigned.is_empty());
}

#[test]
fn given_a_few_garbage_messages_when_inferring_then_they_stay_unassigned_and_the_types_survive() {
    let garbage = [7usize, 31, 52];
    let datagrams: Vec<Vec<u8>> = (0..60)
        .map(|i| {
            if let Some(position) = garbage.iter().position(|g| *g == i) {
                // Opcode único (0xE0, 0xE1, 0xE2) e tamanho fora do padrão.
                let mut data = vec![i as u8, 0xE0 + position as u8];
                data.extend(noise(900 + i as u64, 17 + position));
                data
            } else {
                message(i as u8, opcode_cycle(i), i as u64 + 1)
            }
        })
        .collect();
    let analysis = analyse(&requests_only(&datagrams));

    assert_eq!(analysis.types.len(), 3);
    assert_eq!(analysis.unassigned, garbage.to_vec());
    for kind in &analysis.types {
        assert!(kind.messages.iter().all(|index| !garbage.contains(index)));
    }
}

#[test]
fn given_no_opcode_and_a_few_garbage_messages_when_clustering_then_the_garbage_is_left_unassigned() {
    let garbage = [4usize, 25];
    let datagrams: Vec<Vec<u8>> = (0..40)
        .map(|i| {
            if garbage.contains(&i) {
                noise(500 + i as u64, 9)
            } else {
                let mut data = vec![0xCA, 0xFE, 0x01, i as u8];
                data.extend(noise(i as u64 + 5, 8));
                data
            }
        })
        .collect();
    let analysis = analyse(&requests_only(&datagrams));

    assert_eq!(analysis.types.len(), 1);
    assert_eq!(analysis.unassigned, garbage.to_vec());
}

#[test]
fn given_too_few_messages_when_inferring_then_no_opcode_is_claimed() {
    let datagrams: Vec<Vec<u8>> = (0..4)
        .map(|i| message(i as u8, opcode_cycle(i), i as u64 + 1))
        .collect();
    let analysis = analyse(&requests_only(&datagrams));

    assert!(analysis.opcodes.is_empty());
    assert!(!analysis.types.is_empty());
}

#[test]
fn given_no_flows_when_inferring_then_the_analysis_is_empty() {
    let analysis = infer_types(&[], &[]);

    assert!(analysis.types.is_empty());
    assert_eq!(analysis.request_direction, None);
    assert_eq!(analysis.pairing, None);
}

/// Pedidos e respostas que não repetem nenhum byte: o opcode da resposta é o do pedido com o bit alto ligado.
fn order_only_session() -> Vec<Flow> {
    let requests: Vec<Vec<u8>> = (0..45)
        .map(|i| {
            let opcode = opcode_cycle(i);
            let mut data = vec![opcode];
            data.extend(noise(i as u64 + 1, if opcode == 0x01 { 5 } else { 9 }));
            data
        })
        .collect();
    let responses: Vec<Vec<u8>> = (0..45)
        .map(|i| {
            let opcode = opcode_cycle(i);
            let mut data = vec![opcode | 0x80];
            data.extend(noise(i as u64 + 400, if opcode == 0x01 { 2 } else { 6 }));
            data
        })
        .collect();
    let request_refs: Vec<&[u8]> = requests.iter().map(Vec::as_slice).collect();
    let response_refs: Vec<&[u8]> = responses.iter().map(Vec::as_slice).collect();
    vec![
        Flow::datagrams(SessionId(0), Direction::ToDevice, &request_refs),
        Flow::datagrams(SessionId(0), Direction::FromDevice, &response_refs),
    ]
}

#[test]
fn given_responses_that_echo_nothing_when_pairing_then_the_order_is_used_with_a_capped_confidence() {
    let analysis = analyse(&order_only_session());

    let pairing = analysis.pairing.as_ref().expect("pairing");
    assert_eq!(pairing.method, PairingMethod::Order);
    assert!(pairing.confidence <= 0.6, "{pairing:?}");
    assert_eq!(analysis.request_direction, Some(Direction::ToDevice));
    for request_value in [0x01u64, 0x02, 0x07] {
        let request = type_with_opcode(&analysis, request_value);
        let response = type_with_opcode(&analysis, request_value | 0x80);
        assert_eq!(request.role, MessageRole::Request);
        assert_eq!(response.role, MessageRole::Response);
        assert_eq!(response.direction, Direction::FromDevice);
        let link = response.responds_to.as_ref().expect("responds_to");
        assert_eq!(link.request_type, request.id);
        assert!(link.confidence > 0.0 && link.confidence <= pairing.confidence);
        assert_eq!(link.pairs.len(), response.messages.len());
    }
}

#[test]
fn given_misaligned_counts_when_pairing_by_order_then_the_confidence_drops() {
    let aligned = analyse(&order_only_session()).pairing.expect("pairing").confidence;
    let mut flows = order_only_session();
    // Descarta a última resposta de cada tipo de uma sessão inteira: sobram pedidos sem resposta.
    flows[1] = {
        let kept: Vec<&[u8]> = flows[1]
            .datagrams
            .iter()
            .take(30)
            .map(|range| &flows[1].data[range.clone()])
            .collect();
        Flow::datagrams(SessionId(0), Direction::FromDevice, &kept)
    };
    let analysis = analyse(&flows);

    let pairing = analysis.pairing.expect("pairing");
    assert!(pairing.confidence < aligned, "{} vs {aligned}", pairing.confidence);
    assert!(pairing.evidence.iter().any(|line| line.contains("counts differ")));
}

#[test]
fn given_an_echoed_identifier_when_responses_arrive_out_of_order_then_pairs_follow_the_identifier() {
    // Pedido: id (2 bytes, único), opcode, corpo. Resposta: o mesmo id, opcode com o bit alto, corpo.
    let request = |id: u16, opcode: u8| {
        let mut data = id.to_be_bytes().to_vec();
        data.push(opcode);
        data.extend(noise(u64::from(id) + 1, if opcode == 0x01 { 4 } else { 8 }));
        data
    };
    let response = |id: u16, opcode: u8| {
        let mut data = id.to_be_bytes().to_vec();
        data.push(opcode | 0x80);
        data.extend(noise(u64::from(id) + 700, if opcode == 0x01 { 1 } else { 5 }));
        data
    };
    let ids: Vec<u16> = (0..45).map(|i| 1000 + i * 7).collect();
    let requests: Vec<Vec<u8>> = ids
        .iter()
        .enumerate()
        .map(|(i, id)| request(*id, opcode_cycle(i)))
        .collect();
    // As respostas voltam em ordem inversa: a ordem sozinha ligaria tudo errado.
    let responses: Vec<Vec<u8>> = ids
        .iter()
        .enumerate()
        .rev()
        .map(|(i, id)| response(*id, opcode_cycle(i)))
        .collect();
    let request_refs: Vec<&[u8]> = requests.iter().map(Vec::as_slice).collect();
    let response_refs: Vec<&[u8]> = responses.iter().map(Vec::as_slice).collect();
    let flows = vec![
        Flow::datagrams(SessionId(0), Direction::ToDevice, &request_refs),
        Flow::datagrams(SessionId(0), Direction::FromDevice, &response_refs),
    ];
    let analysis = analyse(&flows);

    let pairing = analysis.pairing.as_ref().expect("pairing");
    assert_eq!(pairing.method, PairingMethod::Echo { offset: 0, width: 2 });
    assert!(pairing.confidence > 0.8, "{pairing:?}");
    for request_value in [0x01u64, 0x02, 0x07] {
        let request_type = type_with_opcode(&analysis, request_value);
        let response_type = type_with_opcode(&analysis, request_value | 0x80);
        let link = response_type.responds_to.as_ref().expect("responds_to");
        assert_eq!(link.request_type, request_type.id);
        assert!(link.confidence > 0.8, "{link:?}");
        for (request_index, response_index) in &link.pairs {
            assert_eq!(analysis.messages[*request_index].direction, Direction::ToDevice);
            assert_eq!(analysis.messages[*response_index].direction, Direction::FromDevice);
            assert!(request_type.messages.contains(request_index));
            assert!(response_type.messages.contains(response_index));
        }
    }
}

#[test]
fn given_the_device_speaking_first_when_inferring_then_its_direction_carries_the_requests() {
    let first: Vec<Vec<u8>> = (0..24)
        .map(|i| message(i as u8, opcode_cycle(i), i as u64 + 1))
        .collect();
    let second: Vec<Vec<u8>> = (0..24)
        .map(|i| message(i as u8, opcode_cycle(i) | 0x40, i as u64 + 90))
        .collect();
    let first_refs: Vec<&[u8]> = first.iter().map(Vec::as_slice).collect();
    let second_refs: Vec<&[u8]> = second.iter().map(Vec::as_slice).collect();
    let flows = vec![
        Flow::datagrams(SessionId(0), Direction::FromDevice, &first_refs),
        Flow::datagrams(SessionId(0), Direction::ToDevice, &second_refs),
    ];
    let analysis = analyse(&flows);

    assert_eq!(analysis.request_direction, Some(Direction::FromDevice));
    for kind in &analysis.types {
        let expected = if kind.direction == Direction::FromDevice {
            MessageRole::Request
        } else {
            MessageRole::Response
        };
        assert_eq!(kind.role, expected, "{}", kind.id);
    }
}

#[test]
fn given_inferred_types_when_mapping_to_the_spec_then_direction_role_opcode_and_link_carry_over() {
    let analysis = analyse(&order_only_session());
    let message_types = analysis.to_message_types();

    assert_eq!(message_types.len(), analysis.types.len());
    for (kind, mapped) in analysis.types.iter().zip(&message_types) {
        assert_eq!(mapped.id, kind.id);
        assert_eq!(mapped.role, kind.role);
        assert!(mapped.fields.is_empty());
        let opcode = mapped.opcode.expect("opcode");
        assert_eq!(opcode.value, kind.opcode.expect("opcode").value);
        assert_eq!((opcode.offset, opcode.width), (0, 1));
        assert_eq!(
            mapped.responds_to,
            kind.responds_to.as_ref().map(|link| link.request_type.clone())
        );
        let expected = match kind.direction {
            Direction::ToDevice => camazotz_spec::Direction::ClientToDevice,
            Direction::FromDevice => camazotz_spec::Direction::DeviceToClient,
        };
        assert_eq!(mapped.direction, expected);
    }
}

fn greeting_session(device_extra: usize) -> Vec<Flow> {
    let requests: Vec<Vec<u8>> = (0..12)
        .map(|i| message(i as u8, opcode_cycle(i), i as u64 + 1))
        .collect();
    let mut replies: Vec<Vec<u8>> = vec![message(0, 0x7E, 0)];
    replies.extend((0..12).map(|i| message(i as u8, opcode_cycle(i) | 0x40, i as u64 + 90)));
    replies.extend((0..device_extra).map(|i| message(i as u8, 0x7E, i as u64)));
    let requests: Vec<&[u8]> = requests.iter().map(Vec::as_slice).collect();
    let replies: Vec<&[u8]> = replies.iter().map(Vec::as_slice).collect();
    vec![
        Flow::datagrams(SessionId(0), Direction::FromDevice, &replies),
        Flow::datagrams(SessionId(0), Direction::ToDevice, &requests),
    ]
}

#[test]
fn given_a_device_greeting_before_the_client_when_inferring_then_the_client_direction_carries_the_requests() {
    let analysis = analyse(&greeting_session(0));
    assert_eq!(analysis.request_direction, Some(Direction::ToDevice));
}

#[test]
fn given_a_greeting_and_spontaneous_reports_when_inferring_then_the_client_direction_carries_the_requests() {
    let analysis = analyse(&greeting_session(8));
    assert_eq!(analysis.request_direction, Some(Direction::ToDevice));
}

#[test]
fn given_a_device_that_opens_and_alternates_with_the_client_when_inferring_then_the_device_direction_carries_the_requests()
 {
    // Dispositivo e cliente com o mesmo número de mensagens, dispositivo primeiro: não é saudação, é quem pergunta.
    let device: Vec<Vec<u8>> = (0..12)
        .map(|i| message(i as u8, opcode_cycle(i), i as u64 + 1))
        .collect();
    let client: Vec<Vec<u8>> = (0..12)
        .map(|i| message(i as u8, opcode_cycle(i) | 0x40, i as u64 + 90))
        .collect();
    let device: Vec<&[u8]> = device.iter().map(Vec::as_slice).collect();
    let client: Vec<&[u8]> = client.iter().map(Vec::as_slice).collect();
    let flows = vec![
        Flow::datagrams(SessionId(0), Direction::FromDevice, &device),
        Flow::datagrams(SessionId(0), Direction::ToDevice, &client),
    ];
    assert_eq!(analyse(&flows).request_direction, Some(Direction::FromDevice));
}
