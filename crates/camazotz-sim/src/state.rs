//! Política do simulador diante de um pedido que a máquina de estados não espera, e o cursor que anda pela máquina.

use std::fmt;
use std::str::FromStr;

use camazotz_spec::{StateMachine, StateTag, TransitionTag};

/// O que fazer com um pedido de tipo não esperado no estado corrente.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StatePolicy {
    /// Não responde e registra o desvio; o laço só abre depois do aperto de mão e da autenticação.
    Strict,
    /// Responde por replay, registra o desvio e segue (padrão).
    #[default]
    Lenient,
}

impl StatePolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Lenient => "lenient",
        }
    }
}

impl FromStr for StatePolicy {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "strict" => Ok(Self::Strict),
            "lenient" => Ok(Self::Lenient),
            other => Err(format!(
                "unknown state policy `{other}` (expected `strict` or `lenient`)"
            )),
        }
    }
}

impl fmt::Display for StatePolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Por que um pedido não é esperado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviationKind {
    /// A máquina não tem transição deste tipo no estado corrente.
    UnexpectedType,
    /// O tipo é do laço, mas o aperto de mão ou a autenticação ainda não terminaram.
    SetupIncomplete,
}

impl DeviationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnexpectedType => "unexpected_type",
            Self::SetupIncomplete => "setup_incomplete",
        }
    }
}

/// Resultado de oferecer um pedido ao cursor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// A transição existe: o cursor ainda não andou (anda quando a resposta sai, ou em `advance`).
    Valid {
        to: String,
    },
    Deviation(DeviationKind),
}

/// Posição de uma sessão na máquina de estados.
#[derive(Debug, Clone)]
pub struct Cursor {
    current: String,
    authenticated: bool,
    deviations: u64,
}

impl Cursor {
    pub fn new(machine: &StateMachine) -> Self {
        Self {
            current: machine.initial.clone(),
            authenticated: false,
            deviations: 0,
        }
    }

    /// Cursor posto em `state`, para repetir a gravação a partir de um ponto dela.
    pub fn at(machine: &StateMachine, state: &str) -> Self {
        Self {
            current: state.to_owned(),
            ..Self::new(machine)
        }
    }

    pub fn current(&self) -> &str {
        &self.current
    }

    pub fn deviations(&self) -> u64 {
        self.deviations
    }

    /// Pedido que o estado corrente não aceita, mas que abre a conversa, depois de uma sessão que terminou: é uma nova
    /// sessão na mesma conexão (UDP sem conexão, gravação que junta várias sessões), e o cursor volta ao início.
    pub fn restart_if_ended(&mut self, machine: &StateMachine, message_type: &str) {
        let ended = machine
            .states
            .iter()
            .any(|state| state.id == self.current && state.tags.contains(&StateTag::End));
        if ended && !machine.accepts(&self.current, message_type) && machine.accepts(&machine.initial, message_type) {
            self.current.clone_from(&machine.initial);
        }
    }

    /// Confere se o tipo `message_type` é aceito agora, sem andar.
    pub fn check(&self, machine: &StateMachine, message_type: &str) -> Step {
        let Some(transition) = machine
            .transitions
            .iter()
            .find(|t| t.from == self.current && t.message_type == message_type)
        else {
            return Step::Deviation(DeviationKind::UnexpectedType);
        };
        if self.setup_incomplete(machine) && transition.tags.contains(&TransitionTag::Loop) {
            return Step::Deviation(DeviationKind::SetupIncomplete);
        }
        Step::Valid {
            to: transition.to.clone(),
        }
    }

    /// Anda pela transição do tipo, se ela existe; devolve se andou.
    pub fn advance(&mut self, machine: &StateMachine, message_type: &str) -> bool {
        let Some(transition) = machine
            .transitions
            .iter()
            .find(|t| t.from == self.current && t.message_type == message_type)
        else {
            return false;
        };
        if transition.tags.contains(&TransitionTag::Authentication) {
            self.authenticated = true;
        }
        self.current = transition.to.clone();
        true
    }

    pub fn record_deviation(&mut self) {
        self.deviations += 1;
    }

    /// O laço só abre fora de estado de aperto de mão e, se a máquina tem autenticação, depois dela.
    fn setup_incomplete(&self, machine: &StateMachine) -> bool {
        let in_handshake = machine
            .states
            .iter()
            .any(|state| state.id == self.current && state.tags.contains(&StateTag::Handshake));
        let needs_auth = machine
            .transitions
            .iter()
            .any(|t| t.tags.contains(&TransitionTag::Authentication));
        in_handshake || (needs_auth && !self.authenticated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn machine(json: &str) -> StateMachine {
        serde_json::from_str(json).expect("state machine fixture")
    }

    const ONE_SHOT: &str = r#"{"initial":"s0","k":2,"sessions":2,"confidence":1.0,
        "states":[{"id":"s0"},{"id":"s1"},{"id":"s2","tags":["end"]}],
        "transitions":[
          {"from":"s0","to":"s1","message_type":"req","direction":"client_to_device","count":2,"evidence":[]},
          {"from":"s1","to":"s2","message_type":"resp","direction":"device_to_client","count":2,"evidence":[]}]}"#;

    #[test]
    fn given_an_ended_session_when_the_opening_request_arrives_then_the_cursor_restarts() {
        let machine = machine(ONE_SHOT);
        let mut cursor = Cursor::at(&machine, "s2");
        cursor.restart_if_ended(&machine, "req");
        assert_eq!(cursor.current(), "s0");
        assert!(matches!(cursor.check(&machine, "req"), Step::Valid { .. }));
    }

    #[test]
    fn given_a_session_still_open_when_an_opening_request_arrives_then_it_stays_a_deviation() {
        let machine = machine(ONE_SHOT);
        let mut cursor = Cursor::at(&machine, "s1");
        cursor.restart_if_ended(&machine, "req");
        assert_eq!(cursor.current(), "s1");
        assert_eq!(
            cursor.check(&machine, "req"),
            Step::Deviation(DeviationKind::UnexpectedType)
        );
    }

    #[test]
    fn parses_the_two_policies_and_rejects_others() {
        assert_eq!("strict".parse(), Ok(StatePolicy::Strict));
        assert_eq!("lenient".parse(), Ok(StatePolicy::Lenient));
        assert!("loose".parse::<StatePolicy>().is_err());
        assert_eq!(StatePolicy::default(), StatePolicy::Lenient);
    }
}
