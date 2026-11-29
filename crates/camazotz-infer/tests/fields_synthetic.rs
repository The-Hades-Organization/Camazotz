//! Etapa de campos contra mensagens sintéticas geradas aqui: tamanho fixo, tamanho variável, largura ambígua e os
//! casos em que ela não deve inventar estrutura.

use camazotz_capture::{Direction, SessionId, Transport};
use camazotz_infer::{
    Endianness, FieldLength, Flow, FlowAnalysis, InferredType, MessageRef, TypeAnalysis, TypeFields, analyze,
    infer_fields,
};
use camazotz_spec::{MessageRole, SemanticClass};

/// Gerador xorshift: bytes pseudoaleatórios reproduzíveis, sem dependência.
fn noise(seed: u64) -> impl FnMut() -> u8 {
    let mut state = seed | 1;
    move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 24) as u8
    }
}

/// Um fluxo UDP com uma mensagem por datagrama.
fn datagram_flow(messages: &[Vec<u8>]) -> Flow {
    let mut data = Vec::new();
    let mut datagrams = Vec::new();
    for message in messages {
        datagrams.push(data.len()..data.len() + message.len());
        data.extend_from_slice(message);
    }
    Flow {
        session: SessionId(0),
        direction: Direction::ToDevice,
        transport: Transport::Udp,
        data,
        datagrams,
        ends_at_gap: false,
        truncated: false,
    }
}

/// Todas as mensagens do fluxo como um único tipo, sem opcode: isola a etapa de campos das anteriores.
fn single_type(flows: &[Flow], analyses: &[FlowAnalysis]) -> TypeAnalysis {
    let mut result = TypeAnalysis::default();
    for (index, (flow, analysis)) in flows.iter().zip(analyses).enumerate() {
        for range in &analysis.messages {
            result.messages.push(MessageRef {
                flow: index,
                range: range.clone(),
                session: flow.session,
                direction: flow.direction,
            });
        }
    }
    result.types.push(InferredType {
        id: "to_device.t01".to_string(),
        direction: Direction::ToDevice,
        role: MessageRole::Request,
        opcode: None,
        type_key: None,
        responds_to: None,
        messages: (0..result.messages.len()).collect(),
        confidence: 1.0,
        evidence: Vec::new(),
    });
    result
}

fn fields_of(flows: &[Flow]) -> TypeFields {
    let analyses = analyze(flows);
    let types = single_type(flows, &analyses);
    let mut analysis = infer_fields(flows, &analyses, &types);
    assert_eq!(analysis.types.len(), 1);
    analysis.types.remove(0)
}

fn layout(fields: &TypeFields) -> Vec<(usize, usize)> {
    fields.fields.iter().map(|field| (field.offset, field.width)).collect()
}

#[test]
fn given_fixed_size_messages_when_inferring_then_widths_and_byte_orders_follow_the_value_behaviour() {
    let mut next = noise(5);
    let messages: Vec<Vec<u8>> = (0..40u16)
        .map(|index| {
            let mut message = (index * 7 + 1000).to_be_bytes().to_vec();
            message.push(0x7E);
            // Little-endian: o byte baixo varia muito, o alto fica entre 0 e 3.
            let value = u16::from(next()) | (u16::from(next() % 4) << 8);
            message.extend_from_slice(&value.to_le_bytes());
            message.push(0xFF);
            message
        })
        .collect();
    let fields = fields_of(&[datagram_flow(&messages)]);

    assert!(!fields.aligned, "mensagens do mesmo tamanho dispensam o alinhamento");
    assert_eq!(layout(&fields), vec![(0, 2), (2, 1), (3, 2), (5, 1)]);
    assert_eq!(fields.fields[0].endianness, Endianness::Big);
    assert_eq!(fields.fields[2].endianness, Endianness::Little);
    for field in &fields.fields {
        assert!(field.confidence > 0.5, "{field:?}");
        assert!(!field.evidence.is_empty());
        assert!(!field.messages.is_empty());
    }
}

#[test]
fn given_leading_zero_bytes_next_to_a_variable_byte_when_inferring_then_they_join_the_number() {
    let mut next = noise(9);
    let messages: Vec<Vec<u8>> = (0..30).map(|_| vec![0, 0, 0, 1 + next() % 200, 0x42]).collect();
    let fields = fields_of(&[datagram_flow(&messages)]);

    // Os três zeros constantes: dois são um campo constante e o terceiro é o byte alto do número de 2 bytes.
    assert_eq!(layout(&fields), vec![(0, 2), (2, 2), (4, 1)]);
    assert_eq!(fields.fields[1].endianness, Endianness::Big);
    assert!(
        fields.fields[1]
            .evidence
            .iter()
            .any(|line| line.contains("same values")),
        "{:?}",
        fields.fields[1].evidence
    );
}

#[test]
fn given_a_two_byte_field_whose_bytes_vary_alike_when_inferring_then_the_order_is_flagged_as_ambiguous() {
    let mut next = noise(21);
    let messages: Vec<Vec<u8>> = (0..60).map(|_| vec![next(), next(), 0x55]).collect();
    let fields = fields_of(&[datagram_flow(&messages)]);

    assert_eq!(layout(&fields), vec![(0, 2), (2, 1)]);
    let number = &fields.fields[0];
    assert_eq!(number.endianness, Endianness::Big);
    assert!(
        number.evidence.iter().any(|line| line.contains("ambiguous")),
        "{number:?}"
    );
    assert!(number.confidence < fields.fields[1].confidence, "{number:?}");
}

#[test]
fn given_a_payload_of_varying_length_when_inferring_then_it_is_one_variable_field_between_fixed_ones() {
    let mut next = noise(3);
    let messages: Vec<Vec<u8>> = (0..30usize)
        .map(|index| {
            let mut message = vec![b'A', b'B', 0x01];
            message.extend((0..index % 13).map(|_| b'a' + next() % 26));
            message.extend_from_slice(b"ZZ");
            message
        })
        .collect();
    let fields = fields_of(&[datagram_flow(&messages)]);

    assert!(fields.aligned);
    // "AB" e o byte de tipo são constantes vizinhas: um campo só.
    assert_eq!(fields.fields.len(), 3, "{:?}", layout(&fields));
    assert_eq!(layout(&fields)[0], (0, 3));
    let payload = &fields.fields[1];
    assert_eq!(payload.offset, 3);
    assert_eq!(payload.length, FieldLength::Variable { delimited_by: None });
    // O último campo (o fecho "ZZ") começa onde cada mensagem termina menos 2 bytes.
    for (index, message) in messages.iter().enumerate() {
        let starts = fields.starts(index).expect("mensagem analisada");
        assert_eq!(starts[1], 3, "mensagem {index}");
        assert_eq!(starts[2], message.len() - 2, "mensagem {index}");
    }
}

#[test]
fn given_a_length_prefixed_stream_when_inferring_then_the_variable_tail_is_delimited_by_the_length_field() {
    let mut next = noise(11);
    let mut data = Vec::new();
    for index in 0..40usize {
        let payload: Vec<u8> = (0..index % 11).map(|_| next()).collect();
        data.push((1 + payload.len()) as u8);
        data.push(0x01);
        data.extend(payload);
    }
    let flows = [Flow::stream(SessionId(0), Direction::ToDevice, data)];
    let fields = fields_of(&flows);

    assert_eq!(layout(&fields)[0], (0, 1));
    let tail = fields.fields.last().expect("campos");
    assert_eq!(
        tail.length,
        FieldLength::Variable {
            delimited_by: Some(0..1)
        },
        "{fields:?}"
    );
}

#[test]
fn given_a_single_message_when_inferring_then_there_is_one_field_with_low_confidence() {
    let fields = fields_of(&[datagram_flow(&[vec![1, 2, 3, 4]])]);

    assert_eq!(layout(&fields), vec![(0, 4)]);
    assert!(fields.fields[0].confidence < 0.5, "{:?}", fields.fields[0]);
    assert!(
        fields.fields[0]
            .evidence
            .iter()
            .any(|line| line.contains("single message"))
    );
}

#[test]
fn given_inferred_fields_when_mapping_to_the_spec_then_every_field_is_unknown_and_valid() {
    let messages: Vec<Vec<u8>> = (0..20u8).map(|index| vec![index, 0x10, 0x20]).collect();
    let flows = [datagram_flow(&messages)];
    let analyses = analyze(&flows);
    let types = single_type(&flows, &analyses);
    let analysis = infer_fields(&flows, &analyses, &types);
    let message_types = analysis.to_message_types(&types);

    assert_eq!(message_types.len(), 1);
    let fields = &message_types[0].fields;
    assert_eq!(fields.len(), analysis.types[0].fields.len());
    for field in fields {
        assert_eq!(field.semantics, SemanticClass::Unknown);
        assert!(field.width >= 1);
        assert!((0.0..=1.0).contains(&field.confidence.get()));
    }
}

#[test]
fn given_a_type_without_messages_between_two_others_when_inferring_then_the_result_keeps_the_type_order() {
    let flows = [datagram_flow(&[vec![1, 2, 3, 4], vec![1, 2, 3, 5]])];
    let analyses = analyze(&flows);
    let mut types = single_type(&flows, &analyses);
    let mut empty = types.types[0].clone();
    empty.id = "to_device.t02".to_string();
    empty.messages.clear();
    let mut last = types.types[0].clone();
    last.id = "to_device.t03".to_string();
    types.types.push(empty);
    types.types.push(last);

    let analysis = infer_fields(&flows, &analyses, &types);

    let ids: Vec<&str> = analysis.types.iter().map(|kind| kind.type_id.as_str()).collect();
    assert_eq!(ids, ["to_device.t01", "to_device.t02", "to_device.t03"]);
    assert!(analysis.types[1].fields.is_empty());
}

#[test]
fn given_long_messages_of_the_same_size_when_inferring_then_no_truncation_warning_is_raised() {
    let mut next = noise(7);
    let messages: Vec<Vec<u8>> = (0..8).map(|_| (0..300).map(|_| next()).collect()).collect();
    let flows = [datagram_flow(&messages)];
    let analyses = analyze(&flows);
    let types = single_type(&flows, &analyses);

    let analysis = infer_fields(&flows, &analyses, &types);

    assert!(
        analysis
            .warnings
            .iter()
            .all(|warning| !warning.contains("were not analysed")),
        "{:?}",
        analysis.warnings
    );
}
