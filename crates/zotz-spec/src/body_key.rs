//! Subchave de tipo pelo corpo XML: pedidos que dividem a chave textual (o mesmo caminho) e se distinguem pela
//! operação que o corpo carrega. A inferência e o casamento leem o elemento com a mesma função.

use serde::{Deserialize, Serialize};

use crate::{MessageType, Spec, SpecError};

/// Quanto do corpo é percorrido à procura do elemento (a mensagem vem de fora).
const MAX_SCAN: usize = 64 * 1024;

/// Maior nome de elemento que serve de chave.
const MAX_NAME: usize = 64;

/// O elemento do corpo que separa um tipo dos outros de mesma chave textual.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BodyKey {
    /// `id` do tipo de pedido.
    pub message: String,
    /// Nome local (sem prefixo de espaço de nomes) do elemento.
    pub element: String,
}

/// Uma abertura ou um fechamento de elemento.
struct Tag<'a> {
    local: &'a str,
    closing: bool,
    empty: bool,
}

/// A próxima marca de elemento a partir de `*at`, pulando declarações, comentários e texto. `None` no fim ou numa marca
/// que não fecha.
fn next_tag<'a>(body: &'a [u8], at: &mut usize) -> Option<Tag<'a>> {
    loop {
        let start = *at + body.get(*at..)?.iter().position(|byte| *byte == b'<')?;
        let rest = &body[start + 1..];
        if rest.starts_with(b"!--") {
            *at = start + 4 + rest[3..].windows(3).position(|part| part == b"-->")? + 3;
            continue;
        }
        // `>` dentro de um valor entre aspas não fecha a marca.
        let mut quote = None;
        let end = rest.iter().position(|byte| match quote {
            Some(open) => {
                if *byte == open {
                    quote = None;
                }
                false
            }
            None if matches!(byte, b'"' | b'\'') => {
                quote = Some(*byte);
                false
            }
            None => *byte == b'>',
        })?;
        *at = start + end + 2;
        let inside = &rest[..end];
        if matches!(inside.first(), Some(b'?' | b'!')) {
            continue;
        }
        let closing = inside.first() == Some(&b'/');
        let name = inside[usize::from(closing)..]
            .split(|byte| byte.is_ascii_whitespace() || *byte == b'/')
            .next()?;
        let local = name.rsplit(|byte| *byte == b':').next()?;
        let named = !local.is_empty()
            && local.len() <= MAX_NAME
            && local
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'));
        if !named {
            return None;
        }
        return Some(Tag {
            local: std::str::from_utf8(local).ok()?,
            closing,
            empty: inside.last() == Some(&b'/'),
        });
    }
}

/// O elemento que diz a operação num corpo XML depois de um bloco de cabeçalhos: o primeiro filho de `Body` quando a
/// raiz é um envelope (`Envelope`), a própria raiz nos outros casos. `None` sem bloco de cabeçalhos, sem corpo XML ou
/// com o `Body` vazio.
pub fn first_body_element(message: &[u8]) -> Option<&str> {
    let blank = message.windows(4).position(|part| part == b"\r\n\r\n")?;
    let body = message[blank + 4..].trim_ascii_start();
    let body = &body[..body.len().min(MAX_SCAN)];
    if body.first() != Some(&b'<') {
        return None;
    }
    let mut at = 0;
    let root = next_tag(body, &mut at)?;
    if root.local != "Envelope" {
        return (!root.closing).then_some(root.local);
    }
    loop {
        let tag = next_tag(body, &mut at)?;
        if tag.local == "Body" && !tag.closing {
            if tag.empty {
                return None;
            }
            let child = next_tag(body, &mut at)?;
            return (!child.closing).then_some(child.local);
        }
    }
}

impl Spec {
    /// A subchave do tipo na posição `kind`, se ele tem uma.
    pub fn body_key_of(&self, kind: usize) -> Option<&BodyKey> {
        let id = &self.messages.get(kind)?.id;
        self.body_keys.iter().find(|key| &key.message == id)
    }
}

pub(crate) fn validate(keys: &[BodyKey], messages: &[MessageType]) -> Result<(), SpecError> {
    let invalid = |reason: String| SpecError::Invalid(reason);
    let mut seen: Vec<&str> = Vec::new();
    for key in keys {
        let id = key.message.as_str();
        let Some(message) = messages.iter().find(|candidate| candidate.id == id) else {
            return Err(invalid(format!("body key names unknown message type `{id}`")));
        };
        if message.type_key.is_none() {
            return Err(invalid(format!("body key of `{id}` needs a type key")));
        }
        if key.element.is_empty() {
            return Err(invalid(format!("body key of `{id}` has no element")));
        }
        if seen.contains(&id) {
            return Err(invalid(format!("message type `{id}` has more than one body key")));
        }
        seen.push(id);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DeviceRole, Protocol, Transport};

    fn request(body: &str) -> Vec<u8> {
        format!("POST /svc HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
    }

    #[test]
    fn given_an_envelope_when_reading_the_element_then_it_is_the_first_child_of_the_body() {
        let message = request(
            "<?xml version=\"1.0\"?><s:Envelope a=\">\"><s:Header><t:Id/></s:Header><!-- <x/> --><s:Body>\n <m:GetClock/></s:Body></s:Envelope>",
        );
        assert_eq!(first_body_element(&message), Some("GetClock"));
    }

    #[test]
    fn given_plain_xml_when_reading_the_element_then_it_is_the_root() {
        assert_eq!(first_body_element(&request("<query id=\"1\"></query>")), Some("query"));
    }

    #[test]
    fn given_no_operation_element_when_reading_then_there_is_none() {
        for body in [
            "",
            "{}",
            "<",
            "<!--",
            "<Envelope><Body/></Envelope>",
            "<Envelope><Body></Body></Envelope>",
        ] {
            assert_eq!(first_body_element(&request(body)), None, "{body}");
        }
        assert_eq!(first_body_element(b"<query/>"), None);
    }

    #[test]
    fn given_a_spec_without_body_keys_when_loaded_then_it_serializes_the_same() {
        let spec = Spec::new(Protocol {
            name: "target-01".to_owned(),
            transport: Transport::Tcp,
            device_role: DeviceRole::Server,
            port: None,
            decryption: None,
        });
        let text = spec.to_json().expect("serialize");
        assert!(!text.contains("body_keys"));
        let loaded = Spec::from_json(&text).expect("load");
        assert_eq!(loaded.to_json().expect("serialize again"), text);
    }

    #[test]
    fn given_a_key_for_an_unknown_type_when_validating_then_it_is_refused() {
        let key = BodyKey {
            message: "nope".to_owned(),
            element: "A".to_owned(),
        };
        assert!(validate(&[key], &[]).is_err());
    }
}
