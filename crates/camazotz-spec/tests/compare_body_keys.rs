//! `compare` com o elemento do corpo na identidade dos tipos que dividem o caminho.

use camazotz_spec::{
    BodyKey, ChangeKind, Comparison, Confidence, DeviceRole, Direction, Endianness, Field, MessageRole, MessageType,
    Protocol, SemanticClass, Spec, Transport, TypeKey, compare,
};

fn field(offset: usize, width: usize) -> Field {
    Field {
        name: format!("f{offset}"),
        offset,
        width,
        endianness: Endianness::Big,
        semantics: SemanticClass::Unknown,
        confidence: Confidence::new(0.9).expect("confidence in range"),
        evidence: (0..8).collect(),
        rule: None,
        delimiter: None,
        width_from: None,
    }
}

fn request(id: &str, width: usize) -> MessageType {
    MessageType {
        id: id.to_owned(),
        opcode: None,
        type_key: Some(TypeKey {
            index: 1,
            separator: b' ',
            value: "/svc".to_owned(),
        }),
        direction: Direction::ClientToDevice,
        role: MessageRole::Request,
        responds_to: None,
        responds_to_also: Vec::new(),
        answered_opcodes: Vec::new(),
        fidelity: None,
        initiative: None,
        segmentation: None,
        fields: vec![field(0, width)],
    }
}

/// Um tipo de pedido no caminho `/svc` por operação: o elemento (ou nenhum) e a largura do único campo.
fn spec(operations: &[(Option<&str>, usize)]) -> Spec {
    let mut spec = Spec::new(Protocol {
        name: "demo".to_owned(),
        transport: Transport::Tcp,
        device_role: DeviceRole::Server,
        port: None,
        decryption: None,
    });
    for (position, (element, width)) in operations.iter().enumerate() {
        let id = format!("t{position}");
        spec.messages.push(request(&id, *width));
        if let Some(element) = element {
            spec.body_keys.push(BodyKey {
                message: id,
                element: (*element).to_owned(),
            });
        }
    }
    spec
}

fn compared(old: &[(Option<&str>, usize)], new: &[(Option<&str>, usize)]) -> Comparison {
    compare(&spec(old), &spec(new)).expect("same transport")
}

fn listed(comparison: &Comparison) -> Vec<(ChangeKind, String, bool)> {
    comparison
        .changes
        .iter()
        .map(|change| {
            let key = change.type_ref.as_ref().map_or_else(String::new, |ty| ty.key.clone());
            (change.kind, key, change.breaking)
        })
        .collect()
}

#[test]
fn given_an_operation_replaced_on_a_shared_path_when_compared_then_one_is_removed_and_one_added() {
    let comparison = compared(
        &[(Some("A"), 1), (Some("B"), 2), (Some("C"), 4)],
        &[(Some("A"), 1), (Some("B"), 2), (Some("D"), 4)],
    );
    assert_eq!(
        listed(&comparison),
        [
            (ChangeKind::TypeRemoved, "key=/svc+body=C".to_owned(), true),
            (ChangeKind::TypeAdded, "key=/svc+body=D".to_owned(), false),
        ]
    );
}

#[test]
fn given_the_same_element_with_a_changed_field_when_compared_then_it_is_a_field_change() {
    // O layout novo de A é igual ao antigo de B: só o elemento diz quem é quem.
    let comparison = compared(&[(Some("A"), 1), (Some("B"), 2)], &[(Some("B"), 2), (Some("A"), 2)]);
    assert_eq!(
        listed(&comparison),
        [(ChangeKind::FieldWidthChanged, "key=/svc+body=A".to_owned(), true)]
    );
}

#[test]
fn given_specs_without_body_keys_when_compared_then_types_of_a_path_pair_by_layout() {
    let comparison = compared(&[(None, 1), (None, 2)], &[(None, 2), (None, 1)]);
    assert_eq!(listed(&comparison), []);
}

#[test]
fn given_a_second_operation_on_a_path_that_had_one_when_compared_then_nothing_is_removed() {
    let comparison = compared(&[(None, 1)], &[(Some("A"), 1), (Some("D"), 4)]);
    assert_eq!(
        listed(&comparison),
        [(ChangeKind::TypeAdded, "key=/svc+body=D".to_owned(), false)]
    );
}

#[test]
fn given_one_operation_left_on_a_path_when_compared_then_only_the_other_is_removed() {
    let comparison = compared(&[(Some("A"), 1), (Some("C"), 4)], &[(None, 1)]);
    assert_eq!(
        listed(&comparison),
        [(ChangeKind::TypeRemoved, "key=/svc+body=C".to_owned(), true)]
    );
}
