//! `diff`: envia a mesma sequência de pedidos a dois alvos e compara as respostas campo a campo segundo a
//! especificação. Só fala com os alvos que o chamador declara em [`DiffConfig`].

use std::collections::BTreeMap;

use camazotz_spec::{DeviceRole, Spec};
use serde::Serialize;

use crate::diff_compare::{Comparer, Divergence, Warning};
use crate::diff_link::{Link, LinkError, LinkOptions, Reply, Target};
use crate::diff_state::{StateDivergence, compare_states};

/// Os dois lados da comparação e como falar com eles.
#[derive(Debug, Clone)]
pub struct DiffConfig {
    /// O lado de referência: o dispositivo real, ou o simulador quando a referência é o que se mede.
    pub reference: Target,
    pub candidate: Target,
    pub options: LinkOptions,
}

#[derive(Debug)]
pub enum DiffError {
    /// `run_diff` só age como cliente do alvo; dispositivo que disca para fora usa o modo de escuta.
    UnsupportedDeviceRole,
    /// O modo de escuta envia tráfego a um dispositivo: sem o consentimento explícito do chamador, não começa.
    ActiveModeNotAllowed,
    /// O modo de escuta serve a dispositivo que disca para o servidor; este não disca.
    ListenNeedsDialingDevice,
    /// O modo de escuta só existe onde há conexão a aceitar.
    ListenNeedsTcp,
    /// Não deu para abrir uma das portas de escuta.
    Listen(std::io::Error),
    Reference(LinkError),
    Candidate(LinkError),
    Serialize(serde_json::Error),
}

impl std::fmt::Display for DiffError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedDeviceRole => {
                write!(
                    f,
                    "this mode supports only devices that accept connections (server role); \
                     use --listen-a/--listen-b for a device that dials the server"
                )
            }
            Self::ActiveModeNotAllowed => write!(
                f,
                "listen mode sends crafted requests to the devices that dial in: pass --allow-active to confirm"
            ),
            Self::ListenNeedsDialingDevice => write!(
                f,
                "listen mode is for devices that dial the server (client role); this device accepts connections"
            ),
            Self::ListenNeedsTcp => write!(f, "listen mode supports only TCP"),
            Self::Listen(error) => write!(f, "could not listen: {error}"),
            Self::Reference(error) => write!(f, "reference target: {error}"),
            Self::Candidate(error) => write!(f, "candidate target: {error}"),
            Self::Serialize(error) => write!(f, "could not serialize the report: {error}"),
        }
    }
}

impl std::error::Error for DiffError {}

/// Quantas vezes um campo divergiu, para ler o relatório por campo e não por pedido.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FieldDivergences {
    pub message_type: Option<String>,
    pub field: String,
    pub count: usize,
}

/// Resultado do `diff`, serializável em JSON.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DiffReport {
    /// Pedidos enviados.
    pub total: usize,
    /// Pedidos cuja resposta é equivalente nos dois lados.
    pub equivalent: usize,
    /// Porcentagem de respostas equivalentes; ausente quando não houve pedido.
    pub equivalent_percent: Option<f64>,
    pub divergences: Vec<Divergence>,
    pub by_field: Vec<FieldDivergences>,
    pub warnings: Vec<Warning>,
    /// Pedidos que um alvo aceitou e o outro recusou, ou em que os dois já estavam em estados diferentes da máquina
    /// da especificação. Vazio quando ela não tem `states`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub state_divergences: Vec<StateDivergence>,
}

impl DiffReport {
    pub fn to_json(&self) -> Result<String, DiffError> {
        serde_json::to_string_pretty(self).map_err(DiffError::Serialize)
    }
}

/// Porcentagem de `part` em `total`; `None` quando não há o que medir.
pub(crate) fn percent(part: usize, total: usize) -> Option<f64> {
    (total > 0).then(|| part as f64 * 100.0 / total as f64)
}

pub(crate) fn reply_bytes(reply: &Reply) -> Option<&[u8]> {
    match reply {
        Reply::Message(bytes) => Some(bytes),
        Reply::Silent | Reply::Closed => None,
    }
}

/// Compara duas sequências de respostas já coletadas (uma por pedido). Pura: é o que o teste exercita sem rede. Sem os
/// pedidos, o eco é conferido por igualdade com a referência; use [`compare_replies_to`] quando os tiver.
pub fn compare_replies(spec: &Spec, reference: &[Reply], candidate: &[Reply]) -> DiffReport {
    compare_replies_to(spec, &[], reference, candidate)
}

/// Como [`compare_replies`], com os pedidos que geraram as respostas: o eco do candidato tem que repetir o campo do
/// pedido da mesma posição. `requests` pode ser mais curta que as respostas.
pub fn compare_replies_to(spec: &Spec, requests: &[Vec<u8>], reference: &[Reply], candidate: &[Reply]) -> DiffReport {
    compare_with(spec, Comparer::new(spec), requests, reference, candidate)
}

/// Como [`compare_replies_to`], para dois dispositivos sob teste: o eco dos dois lados é conferido contra o pedido,
/// não só o do candidato.
pub fn compare_peer_replies(spec: &Spec, requests: &[Vec<u8>], first: &[Reply], second: &[Reply]) -> DiffReport {
    compare_with(
        spec,
        Comparer::new(spec).checking_reference_echo(),
        requests,
        first,
        second,
    )
}

fn compare_with(
    spec: &Spec,
    mut comparer: Comparer<'_>,
    requests: &[Vec<u8>],
    reference: &[Reply],
    candidate: &[Reply],
) -> DiffReport {
    let total = reference.len().max(candidate.len());
    let mut divergences = Vec::new();
    let mut equivalent = 0;
    for exchange in 0..total {
        let comparison = comparer.compare(
            exchange,
            requests.get(exchange).map(Vec::as_slice),
            reference.get(exchange).and_then(reply_bytes),
            candidate.get(exchange).and_then(reply_bytes),
        );
        if comparison.divergences.is_empty() {
            equivalent += 1;
        }
        divergences.extend(comparison.divergences);
    }
    let mut counts: BTreeMap<(Option<String>, String), usize> = BTreeMap::new();
    for divergence in &divergences {
        *counts
            .entry((divergence.message_type.clone(), divergence.field.clone()))
            .or_default() += 1;
    }
    let by_field = counts
        .into_iter()
        .map(|((message_type, field), count)| FieldDivergences {
            message_type,
            field,
            count,
        })
        .collect();
    DiffReport {
        total,
        equivalent,
        equivalent_percent: percent(equivalent, total),
        divergences,
        by_field,
        warnings: comparer.into_warnings(),
        state_divergences: compare_states(spec, requests, reference, candidate),
    }
}

pub(crate) async fn collect_replies(mut link: Link, requests: &[Vec<u8>]) -> Vec<Reply> {
    let mut replies = Vec::with_capacity(requests.len());
    for request in requests {
        replies.push(link.exchange(request).await);
    }
    replies
}

/// Envia `requests`, na ordem, aos dois alvos ao mesmo tempo (uma conexão por alvo) e compara as respostas.
pub async fn run_diff(spec: &Spec, requests: &[Vec<u8>], config: &DiffConfig) -> Result<DiffReport, DiffError> {
    if spec.protocol.device_role != DeviceRole::Server {
        return Err(DiffError::UnsupportedDeviceRole);
    }
    let (reference, candidate) = tokio::join!(
        Link::connect(config.reference, config.options.clone()),
        Link::connect(config.candidate, config.options.clone()),
    );
    let reference = reference.map_err(DiffError::Reference)?;
    let candidate = candidate.map_err(DiffError::Candidate)?;
    let (reference, candidate) = tokio::join!(
        collect_replies(reference, requests),
        collect_replies(candidate, requests),
    );
    Ok(compare_replies_to(spec, requests, &reference, &candidate))
}
