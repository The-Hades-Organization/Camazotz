use super::*;
use crate::field::{Confidence, Endianness, SemanticClass};
use crate::framing::StreamFramings;
use crate::message::{Direction, MessageRole, MessageType, Opcode};
use crate::protocol::{DeviceRole, Protocol, Transport};
use crate::states::{State, StateMachine, Transition};

fn protocol(transport: Transport) -> Protocol {
    Protocol {
        name: "demo".to_string(),
        transport,
        device_role: DeviceRole::Server,
        port: None,
        decryption: None,
    }
}

fn field_with(offset: usize, width: usize, semantics: SemanticClass) -> Field {
    Field {
        name: format!("f{offset}"),
        offset,
        width,
        endianness: Endianness::Big,
        semantics,
        confidence: Confidence::new(0.9).unwrap(),
        evidence: (0..8).collect(),
        rule: None,
        delimiter: None,
        width_from: None,
    }
}

fn unknown(offset: usize, width: usize) -> Field {
    field_with(offset, width, SemanticClass::Unknown)
}

fn enumeration(offset: usize, values: &[u64]) -> Field {
    field_with(
        offset,
        1,
        SemanticClass::Enumeration {
            values: values.to_vec(),
        },
    )
}

fn opcode_type(id: &str, role: MessageRole, value: u64, fields: Vec<Field>) -> MessageType {
    let direction = match role {
        MessageRole::Request => Direction::ClientToDevice,
        MessageRole::Response => Direction::DeviceToClient,
    };
    MessageType {
        id: id.to_string(),
        opcode: Some(Opcode {
            offset: 0,
            width: 1,
            endianness: Endianness::Big,
            mask: None,
            value,
        }),
        type_key: None,
        direction,
        role,
        responds_to: None,
        responds_to_also: Vec::new(),
        answered_opcodes: Vec::new(),
        fidelity: None,
        initiative: None,
        segmentation: None,
        fields,
    }
}

fn request(id: &str, value: u64, fields: Vec<Field>) -> MessageType {
    opcode_type(id, MessageRole::Request, value, fields)
}

fn response(id: &str, value: u64, answers: &str, fields: Vec<Field>) -> MessageType {
    let mut ty = opcode_type(id, MessageRole::Response, value, fields);
    ty.responds_to = Some(answers.to_string());
    ty
}

fn layout_type(id: &str, fields: Vec<Field>) -> MessageType {
    let mut ty = request(id, 0, fields);
    ty.opcode = None;
    ty
}

fn spec_of(messages: Vec<MessageType>) -> Spec {
    let mut spec = Spec::new(protocol(Transport::Tcp));
    spec.messages = messages;
    spec
}

fn changes_of(old: Vec<MessageType>, new: Vec<MessageType>) -> Vec<Change> {
    compare(&spec_of(old), &spec_of(new)).unwrap().changes
}

fn kinds(changes: &[Change]) -> Vec<ChangeKind> {
    changes.iter().map(|change| change.kind).collect()
}

fn one_request(fields: Vec<Field>) -> Vec<MessageType> {
    vec![request("a", 3, fields)]
}

fn only_change(old: Vec<Field>, new: Vec<Field>) -> Change {
    let changes = changes_of(one_request(old), one_request(new));
    assert_eq!(changes.len(), 1, "expected one change, got {changes:?}");
    changes.into_iter().next().unwrap()
}

#[test]
fn given_type_only_in_new_when_compared_then_type_added_not_breaking() {
    let changes = changes_of(vec![], vec![request("a", 5, vec![])]);
    assert_eq!(kinds(&changes), [ChangeKind::TypeAdded]);
    assert!(!changes[0].breaking);
    assert_eq!(
        changes[0].type_ref.as_ref().unwrap().to_string(),
        "client_to_device request op=0x05"
    );
}

#[test]
fn given_request_type_missing_in_new_when_compared_then_removal_is_breaking() {
    let changes = changes_of(vec![request("a", 2, vec![])], vec![]);
    assert_eq!(kinds(&changes), [ChangeKind::TypeRemoved]);
    assert!(changes[0].breaking);
}

#[test]
fn given_response_type_missing_in_new_when_compared_then_removal_is_not_breaking() {
    let old = vec![request("a", 2, vec![]), response("b", 0x82, "a", vec![])];
    let new = vec![request("a", 2, vec![])];
    let changes = changes_of(old, new);
    assert_eq!(kinds(&changes), [ChangeKind::TypeRemoved]);
    assert!(!changes[0].breaking);
}

#[test]
fn given_response_answering_another_request_when_compared_then_responds_to_changed() {
    let old = vec![
        request("a", 1, vec![]),
        request("b", 2, vec![]),
        response("r", 0x81, "a", vec![]),
    ];
    let new = vec![
        request("a", 1, vec![]),
        request("b", 2, vec![]),
        response("r", 0x81, "b", vec![]),
    ];
    let changes = changes_of(old, new);
    assert_eq!(kinds(&changes), [ChangeKind::RespondsToChanged]);
    assert!(changes[0].breaking);
}

#[test]
fn given_field_only_in_new_when_compared_then_field_added() {
    let change = only_change(
        vec![unknown(1, 2)],
        vec![unknown(1, 2), field_with(3, 1, SemanticClass::Counter)],
    );
    assert_eq!(change.kind, ChangeKind::FieldAdded);
    assert!(change.breaking);
}

#[test]
fn given_field_only_in_old_when_compared_then_field_removed() {
    let change = only_change(
        vec![unknown(1, 2), field_with(3, 1, SemanticClass::Counter)],
        vec![unknown(1, 2)],
    );
    assert_eq!(change.kind, ChangeKind::FieldRemoved);
    assert!(change.breaking);
}

#[test]
fn given_same_class_at_another_offset_when_compared_then_field_moved() {
    let change = only_change(vec![unknown(6, 2)], vec![unknown(8, 2)]);
    assert_eq!(change.kind, ChangeKind::FieldMoved);
    assert_eq!(change.what, "moved to 8");
    assert!(change.breaking);
}

#[test]
fn given_field_wider_in_new_when_compared_then_width_changed() {
    let change = only_change(vec![unknown(4, 2)], vec![unknown(4, 4)]);
    assert_eq!(change.kind, ChangeKind::FieldWidthChanged);
    assert_eq!(change.what, "width 2 -> 4");
    assert!(change.breaking);
}

#[test]
fn given_other_byte_order_when_compared_then_endianness_changed() {
    let mut little = unknown(4, 2);
    little.endianness = Endianness::Little;
    let change = only_change(vec![unknown(4, 2)], vec![little]);
    assert_eq!(change.kind, ChangeKind::FieldEndiannessChanged);
    assert!(change.breaking);
}

#[test]
fn given_other_semantic_class_when_compared_then_class_changed_and_breaking() {
    let change = only_change(
        vec![field_with(4, 2, SemanticClass::Counter)],
        vec![field_with(4, 2, SemanticClass::Timestamp)],
    );
    assert_eq!(change.kind, ChangeKind::FieldClassChanged);
    assert!(change.breaking);
}

#[test]
fn given_class_change_from_unknown_when_compared_then_not_breaking() {
    let change = only_change(vec![unknown(4, 2)], vec![field_with(4, 2, SemanticClass::Counter)]);
    assert_eq!(change.kind, ChangeKind::FieldClassChanged);
    assert!(!change.breaking);
}

#[test]
fn given_other_rule_when_compared_then_rule_changed() {
    use crate::field::{FieldRule, SizeRule, SizeSpan};
    let sized = |scale: u64| {
        let mut field = field_with(1, 2, SemanticClass::Size);
        field.rule = Some(FieldRule::Size(SizeRule {
            span: SizeSpan::WholeMessage,
            scale,
            delta: 0,
        }));
        field
    };
    let change = only_change(vec![sized(1)], vec![sized(2)]);
    assert_eq!(change.kind, ChangeKind::FieldRuleChanged);
    assert!(change.breaking);
}

#[test]
fn given_other_constant_when_compared_then_constant_changed() {
    let constant = |byte: u8| field_with(1, 1, SemanticClass::Constant { value: vec![byte] });
    let change = only_change(vec![constant(0x01)], vec![constant(0x02)]);
    assert_eq!(change.kind, ChangeKind::ConstantChanged);
    assert!(change.breaking);
}

#[test]
fn given_enumeration_with_more_values_when_compared_then_values_added_not_breaking() {
    let change = only_change(vec![enumeration(2, &[0, 1])], vec![enumeration(2, &[0, 1, 7])]);
    assert_eq!(change.kind, ChangeKind::EnumValuesAdded);
    assert_eq!(change.what, "enumeration values added 0x07");
    assert!(!change.breaking);
}

#[test]
fn given_enumeration_with_fewer_values_when_compared_then_values_removed_breaking() {
    let change = only_change(vec![enumeration(2, &[0, 1, 7])], vec![enumeration(2, &[0, 1])]);
    assert_eq!(change.kind, ChangeKind::EnumValuesRemoved);
    assert!(change.breaking);
    assert!(!change.uncertain);
}

#[test]
fn given_layouts_below_the_threshold_when_compared_then_types_stay_unmatched() {
    let old = vec![layout_type("t1", vec![unknown(0, 2), unknown(2, 2), unknown(4, 2)])];
    let new = vec![layout_type("t9", vec![unknown(0, 2), unknown(8, 4), unknown(12, 4)])];
    let changes = changes_of(old, new);
    assert_eq!(kinds(&changes), [ChangeKind::TypeRemoved, ChangeKind::TypeAdded]);
}

#[test]
fn given_layouts_at_or_above_the_threshold_when_compared_then_types_match_under_the_old_key() {
    let old = vec![layout_type("t1", vec![unknown(0, 2), unknown(2, 2)])];
    let new = vec![layout_type("t9", vec![unknown(0, 2), unknown(2, 2), unknown(4, 2)])];
    let changes = changes_of(old, new);
    assert_eq!(kinds(&changes), [ChangeKind::FieldAdded]);
    assert_eq!(changes[0].type_ref.as_ref().unwrap().key, "layout=t1");
}

#[test]
fn given_low_confidence_field_when_it_changes_then_it_is_uncertain_and_not_breaking() {
    let mut weak = unknown(4, 4);
    weak.confidence = Confidence::new(0.3).unwrap();
    let comparison = compare(
        &spec_of(one_request(vec![unknown(4, 2)])),
        &spec_of(one_request(vec![weak])),
    )
    .unwrap();
    let change = &comparison.changes[0];
    assert!(change.uncertain);
    assert!(!change.breaking);
    assert_eq!((comparison.summary.breaking, comparison.summary.uncertain), (0, 1));
}

#[test]
fn given_enumeration_seen_in_few_messages_when_values_change_then_it_is_uncertain() {
    let mut thin = enumeration(2, &[0, 1]);
    thin.evidence = vec![0, 1];
    let change = only_change(vec![enumeration(2, &[0, 1, 7])], vec![thin]);
    assert_eq!(change.kind, ChangeKind::EnumValuesRemoved);
    assert!(change.uncertain);
    assert!(!change.breaking);
}

fn conversation(first: &str, second: &str, ids: &[&str]) -> StateMachine {
    let transition = |from: &str, to: &str, message_type: &str| Transition {
        from: from.to_string(),
        to: to.to_string(),
        message_type: message_type.to_string(),
        direction: Direction::ClientToDevice,
        count: 1,
        evidence: vec![0],
        tags: Vec::new(),
    };
    let state = |id: &str| State {
        id: id.to_string(),
        tags: Vec::new(),
        ends: 0,
    };
    let mut transitions = vec![transition("s0", "s1", first)];
    if !second.is_empty() {
        transitions.push(transition("s1", "s2", second));
    }
    StateMachine {
        initial: "s0".to_string(),
        k: 2,
        sessions: 3,
        confidence: Confidence::new(0.9).unwrap(),
        states: ids.iter().map(|id| state(id)).collect(),
        transitions,
        notes: Vec::new(),
    }
}

fn two_request_spec(machine: StateMachine) -> Spec {
    let mut spec = spec_of(vec![request("a", 1, vec![]), request("b", 5, vec![])]);
    spec.states = Some(machine);
    spec
}

#[test]
fn given_edge_only_in_new_when_compared_then_transition_added_not_breaking() {
    let old = two_request_spec(conversation("a", "", &["s0", "s1"]));
    let new = two_request_spec(conversation("a", "b", &["s0", "s1", "s2"]));
    let comparison = compare(&old, &new).unwrap();
    let added: Vec<_> = comparison
        .changes
        .iter()
        .filter(|c| c.kind == ChangeKind::TransitionAdded)
        .collect();
    assert_eq!(added.len(), 1, "{:?}", comparison.changes);
    assert!(added.iter().all(|change| !change.breaking));
    assert_eq!(comparison.summary.transitions_added, 1);
}

#[test]
fn given_edge_only_in_old_when_compared_then_transition_removed_breaking() {
    let old = two_request_spec(conversation("a", "b", &["s0", "s1", "s2"]));
    let new = two_request_spec(conversation("a", "", &["s0", "s1"]));
    let comparison = compare(&old, &new).unwrap();
    assert!(
        comparison
            .changes
            .iter()
            .any(|c| c.kind == ChangeKind::TransitionRemoved && c.breaking)
    );
}

#[test]
fn given_different_state_ids_when_edges_equal_then_no_transition_change() {
    let old = two_request_spec(conversation("a", "b", &["s0", "s1", "s2"]));
    let mut renamed = conversation("a", "b", &["s0", "s1", "s2"]);
    for transition in &mut renamed.transitions {
        transition.evidence = vec![9];
    }
    let comparison = compare(&old, &two_request_spec(renamed)).unwrap();
    assert!(comparison.is_empty());
}

#[test]
fn given_a_spec_when_compared_with_itself_then_nothing_changes() {
    let spec = two_request_spec(conversation("a", "b", &["s0", "s1", "s2"]));
    let comparison = compare(&spec, &spec).unwrap();
    assert!(comparison.is_empty());
    assert_eq!(comparison.summary, Summary::default());
}

#[test]
fn given_two_transports_when_compared_then_error_names_both() {
    let tcp = Spec::new(protocol(Transport::Tcp));
    let udp = Spec::new(protocol(Transport::Udp));
    let error = compare(&tcp, &udp).unwrap_err();
    assert_eq!(error.to_string(), "cannot compare a tcp and a udp specification");
}

#[test]
fn given_swapped_inputs_when_compared_then_added_and_removed_trade_places() {
    let old = vec![
        request("a", 2, vec![]),
        request("c", 3, vec![unknown(1, 2), enumeration(3, &[0, 1])]),
    ];
    let new = vec![
        request("c", 3, vec![unknown(1, 4), enumeration(3, &[0, 1, 2])]),
        request("d", 5, vec![]),
    ];
    let forward = changes_of(old.clone(), new.clone());
    let backward = changes_of(new, old);
    let mut mirrored: Vec<_> = forward
        .iter()
        .map(|change| Comparison::mirrored_kind(change.kind))
        .collect();
    let mut found: Vec<_> = backward.iter().map(|change| change.kind).collect();
    mirrored.sort_by_key(|kind| kind.as_str());
    found.sort_by_key(|kind| kind.as_str());
    assert_eq!(mirrored, found);
}

#[test]
fn given_breaking_block_and_plain_block_when_ordered_then_breaking_block_comes_first_and_transitions_last() {
    let old = vec![
        request("a", 1, vec![enumeration(2, &[0])]),
        request("b", 2, vec![unknown(1, 2)]),
    ];
    let new = vec![
        request("a", 1, vec![enumeration(2, &[0, 1])]),
        request("b", 2, vec![unknown(1, 4)]),
    ];
    let changes = changes_of(old, new);
    assert_eq!(changes[0].type_ref.as_ref().unwrap().key, "op=0x02");
    assert_eq!(changes[1].type_ref.as_ref().unwrap().key, "op=0x01");
}

#[test]
fn given_a_change_when_serialized_then_json_uses_the_documented_keys() {
    let change = only_change(vec![unknown(4, 2)], vec![unknown(4, 4)]);
    let value = serde_json::to_value(&change).unwrap();
    assert_eq!(value["change"], "field_width_changed");
    assert_eq!(value["type"], "client_to_device request op=0x03");
    assert_eq!(value["old"], json!({ "offset": 4, "width": 2 }));
    assert_eq!(value["new"], json!({ "offset": 4, "width": 4 }));
    assert_eq!(
        (value["breaking"].clone(), value["uncertain"].clone()),
        (json!(true), json!(false))
    );
}

#[test]
fn given_an_added_layout_type_with_the_id_of_a_matched_old_one_when_compared_then_it_keeps_its_own_key() {
    // O novo `t1` casa com o antigo `t0` e herda a chave `layout=t0`; o novo `t0` não casa e não pode usar a mesma.
    let old = vec![
        layout_type("t0", vec![unknown(0, 2), unknown(2, 2)]),
        layout_type("t1", vec![unknown(20, 4), unknown(24, 4)]),
    ];
    let new = vec![
        layout_type("t0", vec![unknown(40, 1)]),
        layout_type("t1", vec![unknown(0, 2), unknown(2, 2), unknown(4, 2)]),
    ];
    let changes = changes_of(old, new);
    let added = changes
        .iter()
        .find(|change| change.kind == ChangeKind::TypeAdded)
        .unwrap();
    assert_eq!(added.type_ref.as_ref().unwrap().key, "layout=new:t0");
    let matched = changes
        .iter()
        .find(|change| change.kind == ChangeKind::FieldAdded)
        .unwrap();
    assert_eq!(matched.type_ref.as_ref().unwrap().key, "layout=t0");
}

#[test]
fn given_a_structure_only_in_the_new_version_when_compared_then_the_field_rule_changed() {
    let fields = || vec![unknown(0, 4)];
    let old = spec_of(one_request(fields()));
    let mut new = spec_of(one_request(fields()));
    new.structures.push(crate::structure::Structure {
        message: "a".to_string(),
        field: 0,
        shape: crate::structure::StructureShape::Records {
            count_field: None,
            record: vec![unknown(0, 2)],
        },
    });
    let changes = compare(&old, &new).unwrap().changes;
    assert_eq!(kinds(&changes), [ChangeKind::FieldRuleChanged]);
    assert!(changes[0].breaking);
}

fn tlv_keyed(id: &str, path: &str, value: Option<&str>) -> Spec {
    let mut spec = spec_of(vec![layout_type(id, vec![unknown(0, 4)])]);
    spec.tlv_keys.push(crate::tlv_key::TlvTypeKey {
        message: id.to_string(),
        path: path.to_string(),
        value: value.map(str::to_string),
    });
    spec
}

#[test]
fn given_the_same_second_level_key_when_compared_then_nothing_changes() {
    let old = tlv_keyed("a", "/30/a0", None);
    let new = tlv_keyed("b", "/30/a0", None);
    assert!(compare(&old, &new).unwrap().changes.is_empty());
}

#[test]
fn given_a_changed_second_level_tag_when_compared_then_the_request_type_is_breaking() {
    let old = tlv_keyed("a", "/30/a0", None);
    let new = tlv_keyed("a", "/30/a1", None);
    let comparison = compare(&old, &new).unwrap();
    assert!(comparison.summary.breaking > 0, "{:?}", comparison.changes);
    assert!(kinds(&comparison.changes).contains(&ChangeKind::TypeRemoved));
}

#[test]
fn given_a_changed_second_level_value_when_compared_then_the_request_type_is_breaking() {
    let old = tlv_keyed("a", "/30/a0", Some("01"));
    let new = tlv_keyed("a", "/30/a0", Some("02"));
    assert!(compare(&old, &new).unwrap().summary.breaking > 0);
}

/// Um campo de tamanho em `source` e um texto de largura tirada dele, depois de dois campos de tamanho possíveis.
fn width_from_request(source: usize) -> Vec<MessageType> {
    let mut text = unknown(4, 3);
    text.width_from = Some(source);
    one_request(vec![unknown(0, 2), unknown(2, 2), text])
}

#[test]
fn given_a_width_taken_from_another_field_when_compared_then_the_width_source_changed() {
    let changes = changes_of(width_from_request(0), width_from_request(1));
    assert_eq!(kinds(&changes), [ChangeKind::FieldWidthSourceChanged]);
    assert!(changes[0].breaking);
    assert_eq!(changes[0].old, json!({ "offset": 4, "width_source_offset": 0 }));
    assert_eq!(changes[0].new, json!({ "offset": 4, "width_source_offset": 2 }));
    assert_eq!(changes[0].what, "width source field at 0 -> field at 2");
}

#[test]
fn given_the_same_width_source_at_another_index_when_compared_then_no_width_source_change() {
    let old = width_from_request(0);
    let mut new = width_from_request(0);
    // Um campo a mais antes da origem desloca o índice dela, não o campo.
    new[0].fields.insert(0, unknown(10, 1));
    new[0].fields[3].width_from = Some(1);
    assert_eq!(kinds(&changes_of(old, new)), [ChangeKind::FieldAdded]);
    assert!(changes_of(width_from_request(0), width_from_request(0)).is_empty());
}

fn marked(paths: &[Option<&str>]) -> Spec {
    let mut spec = spec_of(one_request(vec![unknown(0, 8)]));
    let field = spec.messages[0].fields[0].name.clone();
    for path in paths {
        spec.sensitive.push(crate::sensitive::SensitiveMark {
            message: "a".to_string(),
            field: field.clone(),
            kind: crate::sensitive::SensitiveKind::Credential,
            path: path.map(str::to_string),
        });
    }
    spec
}

#[test]
fn given_a_sensitive_mark_on_another_path_when_compared_then_the_sensitive_path_changed() {
    let comparison = compare(&marked(&[Some("/30/a0")]), &marked(&[Some("/30/a1")])).unwrap();
    assert_eq!(kinds(&comparison.changes), [ChangeKind::SensitivePathChanged]);
    assert!(comparison.changes[0].breaking);
    assert_eq!(comparison.changes[0].old, json!({ "offset": 0, "paths": ["/30/a0"] }));
    assert_eq!(comparison.changes[0].new, json!({ "offset": 0, "paths": ["/30/a1"] }));
    let widened = compare(&marked(&[Some("/30/a0")]), &marked(&[None])).unwrap();
    assert_eq!(widened.changes[0].what, "sensitive path /30/a0 -> whole field");
}

#[test]
fn given_the_same_sensitive_paths_in_another_order_when_compared_then_nothing_changes() {
    let old = marked(&[Some("/30/a0"), Some("/30/a1[]")]);
    let new = marked(&[Some("/30/a1"), Some("/30/a0")]);
    assert!(compare(&old, &new).unwrap().changes.is_empty());
}

#[test]
fn given_a_sensitive_mark_removed_when_compared_then_it_is_breaking() {
    let comparison = compare(&marked(&[None]), &marked(&[])).unwrap();
    assert_eq!(kinds(&comparison.changes), [ChangeKind::SensitiveMarkRemoved]);
    assert!(comparison.changes[0].breaking);
    assert_eq!(comparison.changes[0].old, json!({ "offset": 0, "paths": [null] }));
    assert_eq!(comparison.changes[0].new, Value::Null);
    assert_eq!(comparison.changes[0].what, "sensitive mark removed (whole field)");
}

#[test]
fn given_a_sensitive_mark_added_when_compared_then_it_is_not_breaking() {
    let comparison = compare(&marked(&[]), &marked(&[Some("/30/a0")])).unwrap();
    assert_eq!(kinds(&comparison.changes), [ChangeKind::SensitiveMarkAdded]);
    assert!(!comparison.changes[0].breaking);
    assert_eq!(comparison.changes[0].old, Value::Null);
    assert_eq!(comparison.changes[0].new, json!({ "offset": 0, "paths": ["/30/a0"] }));
    assert_eq!(comparison.changes[0].what, "sensitive mark added (/30/a0)");
}

#[test]
fn given_another_sensitive_kind_when_compared_then_it_is_breaking() {
    let old = marked(&[Some("/30/a0")]);
    let mut new = marked(&[Some("/30/a0")]);
    new.sensitive[0].kind = crate::sensitive::SensitiveKind::Serial;
    let comparison = compare(&old, &new).unwrap();
    assert_eq!(kinds(&comparison.changes), [ChangeKind::SensitiveKindChanged]);
    assert!(comparison.changes[0].breaking);
    assert_eq!(
        comparison.changes[0].new,
        json!({ "offset": 0, "path": "/30/a0", "kinds": ["serial"] })
    );
    assert_eq!(
        comparison.changes[0].what,
        "sensitive kind credential -> serial at /30/a0"
    );
    new.sensitive[0].path = Some("/30/a1".to_string());
    assert_eq!(
        kinds(&compare(&old, &new).unwrap().changes),
        [ChangeKind::SensitiveKindChanged, ChangeKind::SensitivePathChanged]
    );
}

#[test]
fn given_a_low_confidence_field_when_its_mark_is_removed_then_the_change_is_uncertain() {
    let mut new = marked(&[]);
    new.messages[0].fields[0].confidence = Confidence::new(0.4).unwrap();
    let changes = compare(&marked(&[None]), &new).unwrap().changes;
    assert!(changes[0].uncertain && !changes[0].breaking, "{changes:?}");
}

#[test]
fn given_another_delimiter_at_the_same_offset_and_width_when_compared_then_it_is_breaking() {
    let delimited = |delimiter: Option<u8>| {
        let mut field = unknown(0, 4);
        field.delimiter = delimiter;
        vec![field]
    };
    let change = only_change(delimited(Some(0x00)), delimited(Some(0x0a)));
    assert_eq!(change.kind, ChangeKind::FieldDelimiterChanged);
    assert!(change.breaking);
    assert_eq!(change.old, json!({ "offset": 0, "delimiter": "0x00" }));
    assert_eq!(change.new, json!({ "offset": 0, "delimiter": "0x0a" }));
    assert_eq!(change.what, "delimiter 0x00 -> 0x0a");
    let dropped = only_change(delimited(Some(0x00)), delimited(None));
    assert_eq!(dropped.what, "delimiter 0x00 -> none");
}

fn framed(to_device: Option<StreamFraming>) -> Spec {
    let mut spec = spec_of(one_request(vec![unknown(0, 4)]));
    spec.framing = Some(StreamFramings {
        to_device,
        from_device: None,
    });
    spec
}

fn header_block(name: &str) -> Option<StreamFraming> {
    // Pela forma do arquivo, para o teste não depender dos outros parâmetros da variante.
    Some(serde_json::from_value(json!({ "kind": "header_block", "length_header": name })).unwrap())
}

#[test]
fn given_another_stream_framing_when_compared_then_framing_changed_and_no_type_counted() {
    let status = Some(StreamFraming::StatusByte(Default::default()));
    let comparison = compare(&framed(header_block("Content-Length")), &framed(status)).unwrap();
    assert_eq!(kinds(&comparison.changes), [ChangeKind::FramingChanged]);
    assert!(comparison.changes[0].breaking);
    assert_eq!(comparison.changes[0].what, "header_block -> status_byte");
    assert_eq!(comparison.summary.types_changed, 0);
    assert_eq!(comparison.summary.breaking, 1);
    let removed = compare(&framed(header_block("Content-Length")), &framed(None)).unwrap();
    assert_eq!(
        removed.changes[0].new,
        json!({ "direction": "to_device", "framing": null })
    );
}

#[test]
fn given_the_same_framing_when_compared_then_nothing_changes() {
    let old = framed(header_block("Content-Length"));
    let new = framed(header_block("content-length"));
    assert!(compare(&old, &new).unwrap().changes.is_empty());
    // Objeto vazio e ausência dizem o mesmo.
    let none = spec_of(one_request(vec![unknown(0, 4)]));
    assert!(compare(&framed(None), &none).unwrap().changes.is_empty());
}

#[test]
fn given_a_transfer_header_differing_only_in_case_when_compared_then_nothing_changes() {
    let with = |name: &str| {
        framed(Some(StreamFraming::HeaderBlock {
            length_header: None,
            transfer_header: Some(name.to_string()),
        }))
    };
    let (old, new) = (with("Transfer-Encoding"), with("transfer-encoding"));
    assert!(compare(&old, &new).unwrap().changes.is_empty());
    let other = compare(&old, &with("Transfer-Coding")).unwrap();
    assert_eq!(kinds(&other.changes), [ChangeKind::FramingChanged]);
}
