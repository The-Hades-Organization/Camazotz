//! Teste de aceitação: um script de cliente (pedidos e respostas esperadas) contra um alvo, medindo se a sessão
//! completa. A resposta esperada é comparada como no `diff`, com os campos dinâmicos checados pela regra.

use camazotz_spec::{DeviceRole, Spec};
use serde::{Deserialize, Serialize};

use crate::diff::{DiffError, percent, reply_bytes};
use crate::diff_compare::{Comparer, Divergence, DivergenceKind, Warning};
use crate::diff_link::{Link, LinkOptions, Reply, Target};
use crate::diff_rules::RESPONSE_FIELD;

/// O que o script espera do alvo depois de um pedido.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Expectation {
    /// Uma resposta equivalente a estes bytes.
    Response(Vec<u8>),
    /// Nenhuma resposta dentro do timeout.
    Silence,
}

/// Um passo do script do cliente legítimo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptStep {
    pub request: Vec<u8>,
    pub expect: Expectation,
}

/// Passo que não deu o esperado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StepFailure {
    pub step: usize,
    pub divergences: Vec<Divergence>,
}

/// Resultado do teste de aceitação, serializável em JSON.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AcceptanceReport {
    /// Passos do script.
    pub steps: usize,
    /// Passos que deram o esperado.
    pub passed: usize,
    pub passed_percent: Option<f64>,
    /// A sessão completa: todos os passos deram o esperado (e o script não é vazio).
    pub completed: bool,
    pub first_failure: Option<usize>,
    pub failures: Vec<StepFailure>,
    pub warnings: Vec<Warning>,
}

impl AcceptanceReport {
    pub fn to_json(&self) -> Result<String, DiffError> {
        serde_json::to_string_pretty(self).map_err(DiffError::Serialize)
    }
}

/// Avalia as respostas coletadas contra o script. `replies` pode ser mais curta que o script (a conexão caiu antes);
/// os passos sem resposta contam como falha.
pub fn evaluate_script(spec: &Spec, script: &[ScriptStep], replies: &[Reply]) -> AcceptanceReport {
    let mut comparer = Comparer::new(spec);
    let mut failures = Vec::new();
    for (step, entry) in script.iter().enumerate() {
        let divergences = match replies.get(step) {
            None => vec![missing(step, "step not run: the connection ended earlier")],
            Some(Reply::Closed) => vec![missing(step, "connection closed or broken")],
            Some(reply) => {
                let expected = match &entry.expect {
                    Expectation::Response(bytes) => Some(bytes.as_slice()),
                    Expectation::Silence => None,
                };
                comparer
                    .compare(step, Some(&entry.request), expected, reply_bytes(reply))
                    .divergences
            }
        };
        if !divergences.is_empty() {
            failures.push(StepFailure { step, divergences });
        }
    }
    let steps = script.len();
    let passed = steps - failures.len();
    AcceptanceReport {
        steps,
        passed,
        passed_percent: percent(passed, steps),
        completed: steps > 0 && failures.is_empty(),
        first_failure: failures.first().map(|failure| failure.step),
        failures,
        warnings: comparer.into_warnings(),
    }
}

fn missing(step: usize, detail: &str) -> Divergence {
    Divergence {
        exchange: step,
        message_type: None,
        field: RESPONSE_FIELD.to_string(),
        kind: DivergenceKind::Missing,
        reference: None,
        candidate: None,
        detail: Some(detail.to_string()),
    }
}

/// Executa o script contra o alvo, numa conexão só, e avalia.
pub async fn run_acceptance(
    spec: &Spec,
    script: &[ScriptStep],
    target: Target,
    options: LinkOptions,
) -> Result<AcceptanceReport, DiffError> {
    if spec.protocol.device_role != DeviceRole::Server {
        return Err(DiffError::UnsupportedDeviceRole);
    }
    let mut link = Link::connect(target, options).await.map_err(DiffError::Candidate)?;
    let mut replies = Vec::with_capacity(script.len());
    for step in script {
        let reply = link.exchange(&step.request).await;
        let ended = reply == Reply::Closed;
        replies.push(reply);
        if ended {
            break;
        }
    }
    Ok(evaluate_script(spec, script, &replies))
}
