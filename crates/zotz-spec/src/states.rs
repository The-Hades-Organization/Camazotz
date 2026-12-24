//! Máquina de estados da conversa: estados, transições rotuladas pelo tipo de mensagem e a consulta que o simulador
//! usa para seguir a conversa.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::error::SpecError;
use crate::field::Confidence;
use crate::message::{Direction, MessageType};

/// Papel de um estado na conversa.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StateTag {
    /// Estado de dentro do aperto de mão: de onde sai uma transição do prefixo comum das sessões.
    Handshake,
    /// Estado que pertence a um laço estável (keepalive, polling).
    Loop,
    /// Alguma sessão terminou neste estado.
    End,
}

/// Papel de uma transição na conversa.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransitionTag {
    /// Faz parte do prefixo comum das sessões, antes de o laço estável começar.
    Handshake,
    /// Fica dentro de um laço estável.
    Loop,
    /// É a mensagem de autenticação: ocorre uma vez por sessão e precede toda mensagem do laço.
    Authentication,
    /// Leva a um estado sem saída em que as sessões terminam.
    Closing,
}

/// Um estado da conversa. Os nomes são estáveis: `s0` é o inicial e os demais seguem a ordem de uma busca em largura
/// a partir dele, com as transições na ordem em que apareceram na captura.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    pub id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<StateTag>,
    /// Quantas sessões terminaram neste estado.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub ends: u64,
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

/// Uma transição: no estado `from`, a mensagem do tipo `message_type` leva a `to`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transition {
    pub from: String,
    pub to: String,
    /// `id` do tipo de mensagem que rotula a transição.
    pub message_type: String,
    /// Sentido do tipo; repete o do tipo de mensagem para o diagrama ser lido sem consultar a lista.
    pub direction: Direction,
    /// Quantas vezes a captura percorreu a transição.
    pub count: u64,
    /// Índices das primeiras mensagens da captura que percorreram a transição (mesma numeração de
    /// `Field::evidence`); `count` diz o total.
    pub evidence: Vec<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<TransitionTag>,
}

/// O autômato da conversa, inferido por k-tails sobre as sessões da captura.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StateMachine {
    /// `id` do estado em que toda sessão começa.
    pub initial: String,
    /// Comprimento das caudas comparadas ao fundir estados.
    pub k: usize,
    /// Sessões que sustentam o autômato.
    pub sessions: usize,
    /// Confiança no autômato inteiro: cresce com o número de sessões e cai quando a ordem entre os sentidos não veio
    /// da captura.
    pub confidence: Confidence,
    pub states: Vec<State>,
    pub transitions: Vec<Transition>,
    /// Ressalvas da inferência (poucas sessões, ordem reconstruída, sessão cortada).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl StateMachine {
    /// Próximo estado quando o tipo `message_type` chega em `state`; `None` se a conversa não tem essa transição.
    /// O autômato é determinístico: há no máximo uma transição por estado e tipo.
    pub fn next(&self, state: &str, message_type: &str) -> Option<&str> {
        self.transitions
            .iter()
            .find(|transition| transition.from == state && transition.message_type == message_type)
            .map(|transition| transition.to.as_str())
    }

    /// A mensagem do tipo `message_type` é válida em `state`.
    pub fn accepts(&self, state: &str, message_type: &str) -> bool {
        self.next(state, message_type).is_some()
    }

    /// Tipos de mensagem que a conversa admite em `state`, na ordem das transições.
    pub fn allowed(&self, state: &str) -> impl Iterator<Item = &str> {
        self.transitions
            .iter()
            .filter(move |transition| transition.from == state)
            .map(|transition| transition.message_type.as_str())
    }

    /// Confere o autômato contra os tipos da especificação: estados únicos, estado inicial e extremos das transições
    /// existentes, tipos citados existentes e com o sentido declarado, e no máximo uma transição por estado e tipo.
    pub(crate) fn validate(&self, messages: &[MessageType]) -> Result<(), SpecError> {
        let invalid = |reason: String| SpecError::Invalid(reason);
        let mut states = HashSet::new();
        for state in &self.states {
            if !states.insert(state.id.as_str()) {
                return Err(invalid(format!("duplicate state id `{}`", state.id)));
            }
        }
        if !states.contains(self.initial.as_str()) {
            return Err(invalid(format!("initial state `{}` does not exist", self.initial)));
        }
        let mut seen = HashSet::new();
        for transition in &self.transitions {
            for end in [&transition.from, &transition.to] {
                if !states.contains(end.as_str()) {
                    return Err(invalid(format!("transition refers to unknown state `{end}`")));
                }
            }
            let Some(message) = messages.iter().find(|message| message.id == transition.message_type) else {
                return Err(invalid(format!(
                    "transition `{}` -> `{}` uses unknown message type `{}`",
                    transition.from, transition.to, transition.message_type
                )));
            };
            if message.direction != transition.direction {
                return Err(invalid(format!(
                    "transition `{}` -> `{}` declares a direction that `{}` does not have",
                    transition.from, transition.to, transition.message_type
                )));
            }
            if !seen.insert((transition.from.as_str(), transition.message_type.as_str())) {
                return Err(invalid(format!(
                    "state `{}` has two transitions for message type `{}`",
                    transition.from, transition.message_type
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn machine() -> StateMachine {
        StateMachine {
            initial: "s0".into(),
            k: 2,
            sessions: 2,
            confidence: Confidence::new(0.5).expect("confiança"),
            states: vec![
                State {
                    id: "s0".into(),
                    tags: vec![],
                    ends: 0,
                },
                State {
                    id: "s1".into(),
                    tags: vec![StateTag::End],
                    ends: 2,
                },
            ],
            transitions: vec![Transition {
                from: "s0".into(),
                to: "s1".into(),
                message_type: "ping".into(),
                direction: Direction::ClientToDevice,
                count: 2,
                evidence: vec![0, 1],
                tags: vec![],
            }],
            notes: vec![],
        }
    }

    #[test]
    fn given_a_state_and_a_known_type_when_asking_for_the_next_state_then_it_is_the_target() {
        assert_eq!(machine().next("s0", "ping"), Some("s1"));
    }

    #[test]
    fn given_a_type_the_state_does_not_take_when_asking_then_there_is_no_transition() {
        let machine = machine();
        assert_eq!(machine.next("s1", "ping"), None);
        assert!(!machine.accepts("s0", "pong"));
        assert!(machine.accepts("s0", "ping"));
    }

    #[test]
    fn given_a_state_when_listing_the_allowed_types_then_only_its_own_transitions_come_back() {
        let machine = machine();
        assert_eq!(machine.allowed("s0").collect::<Vec<_>>(), vec!["ping"]);
        assert_eq!(machine.allowed("s1").count(), 0);
    }
}
