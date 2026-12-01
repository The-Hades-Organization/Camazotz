//! Mensagens de evidência gravadas: a conversa que o simulador repete.

use std::time::Duration;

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
    /// Tempo entre cada mensagem e a anterior (a primeira, desde o início da sessão); vazio quando a gravação não
    /// tem horários.
    delays: Vec<Duration>,
    /// Conexão de cada mensagem; vazio quando a gravação é de uma conexão só ou não as distingue.
    sessions: Vec<u64>,
}

#[derive(Deserialize)]
struct Line {
    direction: Direction,
    hex: String,
    /// Milissegundos desde a mensagem anterior; opcional.
    #[serde(default)]
    delay_ms: Option<u64>,
    /// Conexão da mensagem; opcional.
    #[serde(default)]
    session: Option<u64>,
}

impl Recording {
    /// Rejeita mensagem vazia: não há o que casar nem repetir.
    pub fn new(messages: Vec<RecordedMessage>) -> Result<Self, SimError> {
        if let Some(index) = messages.iter().position(|message| message.bytes.is_empty()) {
            return Err(SimError::InvalidRecording(format!("message {index} is empty")));
        }
        Ok(Self {
            messages,
            delays: Vec::new(),
            sessions: Vec::new(),
        })
    }

    /// Anexa o ritmo gravado: `delays[i]` é o tempo entre a mensagem `i` e a anterior. Tamanho diferente do da
    /// conversa é erro.
    pub fn with_delays(mut self, delays: Vec<Duration>) -> Result<Self, SimError> {
        if delays.len() != self.messages.len() {
            return Err(SimError::InvalidRecording(format!(
                "{} delays for {} messages",
                delays.len(),
                self.messages.len()
            )));
        }
        self.delays = delays;
        Ok(self)
    }

    /// Anexa a conexão de cada mensagem: com conexões simultâneas a ordem de chegada intercala as conversas, e a
    /// resposta só pode ser do pedido da própria conexão. Tamanho diferente do da conversa é erro.
    pub fn with_sessions(mut self, sessions: Vec<u64>) -> Result<Self, SimError> {
        if sessions.len() != self.messages.len() {
            return Err(SimError::InvalidRecording(format!(
                "{} sessions for {} messages",
                sessions.len(),
                self.messages.len()
            )));
        }
        self.sessions = sessions;
        Ok(self)
    }

    /// Conexão da mensagem `index`; sem conexões anexadas, todas são da mesma.
    pub fn session_of(&self, index: usize) -> u64 {
        self.sessions.get(index).copied().unwrap_or_default()
    }

    /// A mesma conversa sem o ritmo gravado.
    pub(crate) fn without_delays(mut self) -> Self {
        self.delays.clear();
        self
    }

    /// Tempo entre a mensagem `index` e a anterior; zero quando a gravação não tem horários.
    pub fn delay_before(&self, index: usize) -> Duration {
        self.delays.get(index).copied().unwrap_or(Duration::ZERO)
    }

    /// Lê uma linha JSON por mensagem: `{"direction": "client_to_device", "hex": "0a0b"}`, com `delay_ms` e `session`
    /// (conexão) opcionais. Linhas em branco são ignoradas.
    pub fn from_json_lines(text: &str) -> Result<Self, SimError> {
        let mut messages = Vec::new();
        let mut delays = Vec::new();
        let mut sessions = Vec::new();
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
            delays.push(Duration::from_millis(parsed.delay_ms.unwrap_or(0)));
            sessions.push(parsed.session.unwrap_or_default());
        }
        let mut recording = Self::new(messages)?;
        // Sem nenhum `session` a conversa é de uma conexão só.
        if sessions.iter().any(|session| *session != 0) {
            recording = recording.with_sessions(sessions)?;
        }
        // Sem nenhum `delay_ms` a gravação não tem ritmo: os atrasos ficam vazios em vez de zeros.
        if delays.iter().all(Duration::is_zero) {
            return Ok(recording);
        }
        recording.with_delays(delays)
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
    fn reads_the_optional_delay_of_each_line() {
        let text = "{\"direction\":\"device_to_client\",\"hex\":\"01\",\"delay_ms\":250}\n{\"direction\":\"client_to_device\",\"hex\":\"02\"}";
        let recording = Recording::from_json_lines(text).unwrap();
        assert_eq!(recording.delay_before(0), Duration::from_millis(250));
        assert_eq!(recording.delay_before(1), Duration::ZERO);
    }

    #[test]
    fn a_recording_without_delays_has_none() {
        let recording = Recording::from_json_lines("{\"direction\":\"client_to_device\",\"hex\":\"01\"}").unwrap();
        assert_eq!(recording.delay_before(0), Duration::ZERO);
    }

    #[test]
    fn rejects_a_delay_list_of_the_wrong_size() {
        let recording = Recording::from_json_lines("{\"direction\":\"client_to_device\",\"hex\":\"01\"}").unwrap();
        assert!(recording.with_delays(vec![]).is_err());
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
