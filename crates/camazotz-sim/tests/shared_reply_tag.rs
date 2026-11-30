//! Protocolos sintéticos em que o primeiro byte não diz tudo: respostas de tipos diferentes abrem com a mesma tag, e os
//! bits de flag do pedido mudam o que o dispositivo responde.

use camazotz_sim::{Plan, RecordedMessage, Recording};
use camazotz_spec::{DeviceRole, Direction, Endianness, MessageRole, MessageType, Opcode, Protocol, Spec, Transport};

const COMMON_TAG: u8 = 0x30;

fn opcode(mask: Option<u64>, value: u8) -> Option<Opcode> {
    Some(Opcode {
        offset: 0,
        width: 1,
        endianness: Endianness::Big,
        mask,
        value: value.into(),
    })
}

fn message(id: &str, direction: Direction, opcode: Option<Opcode>, responds_to: Option<&str>) -> MessageType {
    MessageType {
        id: id.to_owned(),
        opcode,
        type_key: None,
        direction,
        role: match direction {
            Direction::ClientToDevice => MessageRole::Request,
            Direction::DeviceToClient => MessageRole::Response,
        },
        responds_to: responds_to.map(str::to_owned),
        responds_to_also: Vec::new(),
        answered_opcodes: Vec::new(),
        fidelity: None,
        segmentation: None,
        initiative: None,
        fields: Vec::new(),
    }
}

fn plan(messages: Vec<MessageType>, exchanges: &[(&[u8], &[u8])]) -> Plan {
    let mut spec = Spec::new(Protocol {
        name: "target-01".to_owned(),
        transport: Transport::Udp,
        device_role: DeviceRole::Server,
        port: None,
        decryption: None,
    });
    spec.messages = messages;
    let recorded = exchanges
        .iter()
        .flat_map(|(request, response)| {
            [
                (Direction::ClientToDevice, request),
                (Direction::DeviceToClient, response),
            ]
        })
        .map(|(direction, bytes)| RecordedMessage {
            direction,
            bytes: bytes.to_vec(),
        })
        .collect();
    Plan::build(spec, &Recording::new(recorded).unwrap()).unwrap()
}

fn answer(plan: &Plan, request: &[u8]) -> Option<Vec<u8>> {
    let mut session = plan.new_session();
    plan.respond(&mut session, request)
        .response
        .map(|response| response.bytes)
}

#[test]
fn given_replies_sharing_the_first_byte_when_only_one_type_owns_it_then_every_request_is_answered() {
    use Direction::{ClientToDevice, DeviceToClient};

    let plan = plan(
        vec![
            message("get", ClientToDevice, opcode(None, 0x01), None),
            message("set", ClientToDevice, opcode(None, 0x02), None),
            message("get-reply", DeviceToClient, opcode(None, COMMON_TAG), Some("get")),
            message("set-reply", DeviceToClient, None, Some("set")),
        ],
        &[(&[0x01], &[COMMON_TAG, 0x0a]), (&[0x02], &[COMMON_TAG, 0x0b])],
    );

    assert_eq!(answer(&plan, &[0x01]), Some(vec![COMMON_TAG, 0x0a]));
    assert_eq!(answer(&plan, &[0x02]), Some(vec![COMMON_TAG, 0x0b]));
}

#[test]
fn given_flag_bits_the_opcode_mask_ignores_when_answering_then_only_exchanges_with_the_same_byte_compete() {
    use Direction::{ClientToDevice, DeviceToClient};

    let plan = plan(
        vec![
            message("publish", ClientToDevice, opcode(Some(0xf0), 0x30), None),
            message("ack", DeviceToClient, opcode(None, 0x40), Some("publish")),
            message("forwarded", DeviceToClient, opcode(None, 0x31), Some("publish")),
        ],
        &[
            (&[0x30, 0x07], &[0x31, 0x07]),
            (&[0x32, 0x07], &[0x40, 0x07]),
            (&[0x30, 0x07], &[0x31, 0x07]),
        ],
    );

    let mut session = plan.new_session();
    for _ in 0..3 {
        let reply = plan.respond(&mut session, &[0x32, 0x07]).response.expect("answered");
        assert_eq!(reply.type_id, "ack");
    }
}
