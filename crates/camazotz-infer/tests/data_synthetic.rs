//! Ligação escrita→leitura sobre protocolos sintéticos (valores fictícios): JSON `set`/`get` e registrador binário.

use camazotz_capture::Direction;
use camazotz_capture::SessionId;
use camazotz_infer::{Flow, infer_spec};
use camazotz_spec::{DataTarget, DeviceRole, Protocol, Spec, Transport};

fn protocol() -> Protocol {
    Protocol {
        name: "synthetic-rw".to_owned(),
        transport: Transport::Udp,
        device_role: DeviceRole::Server,
        port: None,
        decryption: None,
    }
}

/// Alterna leitura e escrita; cada pedido tem a sua resposta, na mesma ordem nos dois sentidos.
fn infer(requests: &[Vec<u8>], responses: &[Vec<u8>]) -> Spec {
    let to_device: Vec<&[u8]> = requests.iter().map(Vec::as_slice).collect();
    let from_device: Vec<&[u8]> = responses.iter().map(Vec::as_slice).collect();
    let flows = [
        Flow::datagrams(SessionId(0), Direction::ToDevice, &to_device),
        Flow::datagrams(SessionId(0), Direction::FromDevice, &from_device),
    ];
    infer_spec(protocol(), &flows).expect("especificação válida")
}

fn json_exchanges(values: &[u32]) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let (mut requests, mut responses) = (Vec::new(), Vec::new());
    for value in values {
        requests.push(format!(r#"set {{"setpoint":{value}}}"#).into_bytes());
        responses.push(b"ack".to_vec());
        requests.push(b"get".to_vec());
        responses.push(format!(r#"val {{"setpoint":{value},"unit":"C"}}"#).into_bytes());
    }
    (requests, responses)
}

fn register_exchanges(values: &[u16]) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let (mut requests, mut responses) = (Vec::new(), Vec::new());
    for value in values {
        let [high, low] = value.to_be_bytes();
        requests.push(vec![0x06, 0x00, 0x01, high, low]);
        responses.push(vec![0x06, 0x00, 0x01, high, low]);
        requests.push(vec![0x03, 0x00, 0x01]);
        responses.push(vec![0x03, 0x02, high, low]);
    }
    (requests, responses)
}

#[test]
fn given_a_json_set_then_get_when_inferring_then_the_setpoint_path_is_linked_to_the_read() {
    let (requests, responses) = json_exchanges(&[21, 22, 30, 18, 25]);
    let spec = infer(&requests, &responses);
    let data = spec.data.expect("seção data");
    assert!(
        data.links.iter().any(
            |link| matches!(&link.write.target, DataTarget::Json { path } if path.ends_with("setpoint"))
                && matches!(&link.read.target, DataTarget::Json { path } if path.ends_with("setpoint"))
        ),
        "ligações: {:?} corpos: {:?} tipos: {:?}",
        data.links,
        spec.bodies,
        spec.messages.iter().map(|m| (&m.id, m.role)).collect::<Vec<_>>()
    );
}

#[test]
fn given_a_register_write_then_read_when_inferring_then_the_value_field_is_linked_to_the_read_field() {
    let (requests, responses) = register_exchanges(&[1200, 1350, 900, 4100, 77]);
    let spec = infer(&requests, &responses);
    let data = spec.data.expect("seção data");
    assert!(
        data.links
            .iter()
            .any(|link| matches!(link.write.target, DataTarget::Field { .. })
                && matches!(link.read.target, DataTarget::Field { .. })),
        "ligações: {:?}",
        data.links
    );
}

#[test]
fn given_reads_that_never_change_when_inferring_then_no_data_section_is_produced() {
    let (mut requests, mut responses) = (Vec::new(), Vec::new());
    for _ in 0..6 {
        requests.push(b"get".to_vec());
        responses.push(br#"val {"setpoint":20,"unit":"C"}"#.to_vec());
    }
    let spec = infer(&requests, &responses);
    assert!(spec.data.is_none_or(|data| data.links.is_empty()));
}
