//! Mensagens de evidência gravadas: a conversa que o simulador repete.

use camazotz_spec::Direction;
use serde::Deserialize;

use crate::error::SimError;
use crate::hex;

/// Uma mensagem já separada (enquadrada) da conversa gravada.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedMessage {
    /// Sentido em relação ao dispositivo, como na especificação.
    pub direction: Direction,
    pub bytes: Vec<u8>,
}

/// A conversa gravada de uma sessão, na ordem em que aconteceu.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Recording {
    messages: Vec<RecordedMessage>,
}

#[derive(Deserialize)]
struct Line {
    direction: Direction,
    hex: String,
}

impl Recording {
    /// Rejeita mensagem vazia: não há o que casar nem repetir.
    pub fn new(messages: Vec<RecordedMessage>) -> Result<Self, SimError> {
        if let Some(index) = messages.iter().position(|message| message.bytes.is_empty()) {
            return Err(SimError::InvalidRecording(format!("message {index} is empty")));
        }
        Ok(Self { messages })
    }

    /// Lê uma linha JSON por mensagem: `{"direction": "client_to_device", "hex": "0a0b"}`. Linhas em branco são
    /// ignoradas.
    pub fn from_json_lines(text: &str) -> Result<Self, SimError> {
        let mut messages = Vec::new();
        for (index, line) in text.lines().enumerate().filter(|(_, line)| !line.trim().is_empty()) {
            let number = index + 1;
            let parsed: Line = serde_json::from_str(line)
                .map_err(|err| SimError::InvalidRecording(format!("line {number}: {err}")))?;
            let bytes = hex::decode(&parsed.hex)
                .map_err(|reason| SimError::InvalidRecording(format!("line {number}: {reason}")))?;
            messages.push(RecordedMessage {
                direction: parsed.direction,
                bytes,
            });
        }
        Self::new(messages)
    }

    pub fn messages(&self) -> &[RecordedMessage] {
        &self.messages
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_json_lines_and_skips_blank_lines() {
        let text = "{\"direction\":\"client_to_device\",\"hex\":\"0102\"}\n\n{\"direction\":\"device_to_client\",\"hex\":\"ff\"}\n";
        let recording = Recording::from_json_lines(text).unwrap();
        assert_eq!(recording.messages().len(), 2);
        assert_eq!(recording.messages()[0].bytes, vec![1, 2]);
        assert_eq!(recording.messages()[1].direction, Direction::DeviceToClient);
    }

    #[test]
    fn names_the_line_of_a_bad_record() {
        let err = Recording::from_json_lines("{\"direction\":\"client_to_device\",\"hex\":\"0g\"}").unwrap_err();
        assert!(matches!(err, SimError::InvalidRecording(reason) if reason.starts_with("line 1")));
    }

    #[test]
    fn rejects_an_unknown_direction() {
        assert!(Recording::from_json_lines("{\"direction\":\"sideways\",\"hex\":\"00\"}").is_err());
    }

    #[test]
    fn rejects_an_empty_message() {
        let err = Recording::new(vec![RecordedMessage {
            direction: Direction::ClientToDevice,
            bytes: Vec::new(),
        }])
        .unwrap_err();
        assert!(matches!(err, SimError::InvalidRecording(_)));
    }
}
