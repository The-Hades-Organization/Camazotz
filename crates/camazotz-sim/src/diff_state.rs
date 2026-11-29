//! Divergência de estado no `diff`: cada alvo anda pela máquina de estados da especificação conforme aceita ou recusa
//! os pedidos, e o relato diz onde um aceitou e o outro não, ou onde os dois deixaram de estar no mesmo estado.

use camazotz_spec::{Direction, MessageRole, Spec, StateMachine};
use serde::Serialize;

use crate::diff::reply_bytes;
use crate::diff_link::Reply;
use crate::diff_rules::match_type;
use crate::state::Cursor;

/// O que um alvo fez com o pedido.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Respondeu.
    Accepted,
    /// Ficou em silêncio ou fechou a conexão.
    Refused,
}

/// Um pedido que os dois alvos trataram de forma diferente do ponto de vista da conversa.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StateDivergence {
    /// Posição do pedido na sequência, a partir de 0.
    pub exchange: usize,
    pub message_type: String,
    /// Estado da máquina em que cada alvo estava quando o pedido chegou.
    pub reference_state: String,
    pub candidate_state: String,
    pub reference: Verdict,
    pub candidate: Verdict,
    /// A máquina da especificação admite o tipo no estado da referência.
    pub expected_by_machine: bool,
}

struct Side {
    cursor: Cursor,
}

impl Side {
    /// Anda pelo pedido e pela resposta quando houve resposta; devolve o estado em que o pedido chegou.
    fn observe(&mut self, spec: &Spec, machine: &StateMachine, request_type: &str, reply: Option<&[u8]>) -> String {
        let before = self.cursor.current().to_owned();
        if let Some(reply) = reply {
            self.cursor.advance(machine, request_type);
            if let Some(response) = match_type(spec, Direction::DeviceToClient, Some(MessageRole::Response), reply) {
                self.cursor.advance(machine, &response.id);
            }
        }
        before
    }
}

fn verdict(reply: Option<&[u8]>) -> Verdict {
    if reply.is_some() {
        Verdict::Accepted
    } else {
        Verdict::Refused
    }
}

/// Compara o caminho dos dois alvos pela máquina de estados. Vazio sem máquina na especificação.
pub(crate) fn compare_states(
    spec: &Spec,
    requests: &[Vec<u8>],
    reference: &[Reply],
    candidate: &[Reply],
) -> Vec<StateDivergence> {
    let Some(machine) = &spec.states else {
        return Vec::new();
    };
    let mut sides = [
        Side {
            cursor: Cursor::new(machine),
        },
        Side {
            cursor: Cursor::new(machine),
        },
    ];
    let mut divergences = Vec::new();
    for (exchange, request) in requests.iter().enumerate() {
        let Some(request_type) = match_type(spec, Direction::ClientToDevice, Some(MessageRole::Request), request)
        else {
            continue;
        };
        let replies = [reference.get(exchange), candidate.get(exchange)].map(|reply| reply.and_then(reply_bytes));
        let reference_state = sides[0].observe(spec, machine, &request_type.id, replies[0]);
        let candidate_state = sides[1].observe(spec, machine, &request_type.id, replies[1]);
        if verdict(replies[0]) != verdict(replies[1]) || reference_state != candidate_state {
            divergences.push(StateDivergence {
                exchange,
                message_type: request_type.id.clone(),
                expected_by_machine: machine.accepts(&reference_state, &request_type.id),
                reference_state,
                candidate_state,
                reference: verdict(replies[0]),
                candidate: verdict(replies[1]),
            });
        }
    }
    divergences
}
