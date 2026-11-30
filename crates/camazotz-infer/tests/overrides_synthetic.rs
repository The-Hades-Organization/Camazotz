//! Ajustes do humano sobre uma inferência sintética (valores fictícios): aplicação, reanálise idempotente e órfãos.

use camazotz_capture::{Direction, SessionId};
use camazotz_infer::{Flow, infer_spec, with_overrides};
use camazotz_spec::{DeviceRole, Override, OverrideAction, OverrideTarget, Protocol, SemanticClass, Spec, Transport};

fn protocol() -> Protocol {
    Protocol {
        name: "synthetic-overrides".to_owned(),
        transport: Transport::Udp,
        device_role: DeviceRole::Server,
        port: None,
        decryption: None,
    }
}

/// Pedidos binários de largura fixa: opcode, contador de dois bytes, quatro bytes de carga que variam.
fn infer() -> Spec {
    let requests: Vec<Vec<u8>> = (0u8..24)
        .map(|n| {
            vec![
                0x10,
                0x00,
                n,
                n.wrapping_mul(37),
                n.wrapping_mul(11) ^ 0x5a,
                0xa5 ^ n,
                n % 3,
            ]
        })
        .collect();
    let slices: Vec<&[u8]> = requests.iter().map(Vec::as_slice).collect();
    let flows = [Flow::datagrams(SessionId(0), Direction::ToDevice, &slices)];
    infer_spec(protocol(), &flows).expect("especificação válida")
}

fn first_type_and_field(spec: &Spec) -> (String, usize, String) {
    let ty = spec
        .messages
        .iter()
        .find(|m| m.fields.len() >= 3)
        .expect("tipo com campos");
    let field = &ty.fields[1];
    (ty.id.clone(), field.offset, field.name.clone())
}

fn rename(message: &str, offset: usize, name: &str) -> Override {
    Override {
        message: message.to_owned(),
        target: OverrideTarget::Offset { offset },
        action: OverrideAction::Rename { name: name.to_owned() },
    }
}

#[test]
fn given_a_rename_by_offset_when_applied_then_the_field_has_the_new_name_and_the_override_is_kept() {
    let spec = infer();
    let (id, offset, _) = first_type_and_field(&spec);
    let (out, warnings) = with_overrides(spec, &[rename(&id, offset, "payload_a")]).expect("válido");
    assert!(warnings.is_empty(), "{warnings:?}");
    let ty = out.messages.iter().find(|m| m.id == id).expect("tipo");
    assert!(ty.fields.iter().any(|f| f.offset == offset && f.name == "payload_a"));
    assert_eq!(out.overrides.len(), 1);
}

#[test]
fn given_a_set_class_when_applied_then_the_class_changes() {
    let spec = infer();
    let (id, offset, _) = first_type_and_field(&spec);
    let entry = Override {
        message: id.clone(),
        target: OverrideTarget::Offset { offset },
        action: OverrideAction::SetClass {
            semantics: SemanticClass::Unknown,
            rule: None,
        },
    };
    let (out, warnings) = with_overrides(spec, &[entry]).expect("válido");
    assert!(warnings.is_empty(), "{warnings:?}");
    let ty = out.messages.iter().find(|m| m.id == id).unwrap();
    let field = ty.fields.iter().find(|f| f.offset == offset).unwrap();
    assert!(matches!(field.semantics, SemanticClass::Unknown));
}

#[test]
fn given_a_split_then_a_merge_when_applied_then_the_layout_returns_to_the_original() {
    let spec = infer();
    let (id, _, _) = first_type_and_field(&spec);
    let layout = |s: &Spec| -> Vec<(usize, usize)> {
        s.messages
            .iter()
            .find(|m| m.id == id)
            .unwrap()
            .fields
            .iter()
            .map(|f| (f.offset, f.width))
            .collect()
    };
    let before = layout(&spec);
    let Some(offset) = spec
        .messages
        .iter()
        .find(|m| m.id == id)
        .unwrap()
        .fields
        .iter()
        .find(|f| f.width >= 2)
        .map(|f| f.offset)
    else {
        return;
    };
    let target = || OverrideTarget::Offset { offset };
    let split = Override {
        message: id.clone(),
        target: target(),
        action: OverrideAction::Split { at: 1 },
    };
    let merge = Override {
        message: id.clone(),
        target: target(),
        action: OverrideAction::Merge,
    };
    let (out, warnings) = with_overrides(spec, &[split, merge]).expect("válido");
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(before, layout(&out));
}

#[test]
fn given_an_orphan_override_when_applied_then_it_warns_and_stays_in_the_list() {
    let (out, warnings) = with_overrides(infer(), &[rename("no-such-type", 0, "x")]).expect("válido");
    assert_eq!(warnings.len(), 1);
    assert_eq!(out.overrides.len(), 1);
}

#[test]
fn given_overrides_when_reanalysed_through_json_then_the_result_is_identical() {
    let spec = infer();
    let (id, offset, _) = first_type_and_field(&spec);
    let list = [rename(&id, offset, "payload_a")];
    let (first, _) = with_overrides(spec, &list).expect("válido");
    let text = first.to_json().expect("json");
    let reloaded = Spec::from_json(&text).expect("lido");
    assert_eq!(reloaded.overrides, first.overrides);
    let (again, warnings) = with_overrides(infer(), &reloaded.overrides).expect("válido");
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(again.to_json().expect("json"), text);
}
