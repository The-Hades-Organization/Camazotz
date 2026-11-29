//! Etapa de mensagens: para cada fluxo, o enquadramento, as mensagens, texto ou binário e os trechos de entropia
//! alta. O enquadramento é decidido por grupo (transporte e sentido), porque é uma propriedade do protocolo, e
//! várias conexões dão mais evidência que uma.

use std::collections::BTreeMap;
use std::ops::Range;

use camazotz_capture::{Direction, SessionId, Transport};

use crate::content::{Classification, classify};
use crate::entropy::{EntropySpan, find_high_entropy};
use crate::flow::Flow;
use crate::framing::{Decision, Framing, detect_stream_framing, split};

/// O que a etapa concluiu sobre um fluxo. Todas as faixas são relativas a `Flow::data`.
#[derive(Debug, Clone, PartialEq)]
pub struct FlowAnalysis {
    pub session: SessionId,
    pub direction: Direction,
    /// Decisão do grupo do fluxo, repetida em cada fluxo dele.
    pub framing: Decision,
    pub messages: Vec<Range<usize>>,
    /// Bytes no fim que não fecham uma mensagem.
    pub remainder: Range<usize>,
    pub content: Classification,
    pub high_entropy: Vec<EntropySpan>,
    pub warnings: Vec<String>,
}

fn datagram_decision(flows: &[&Flow]) -> Decision {
    let datagrams: usize = flows.iter().map(|flow| flow.datagrams.len()).sum();
    Decision {
        framing: Framing::Datagram,
        confidence: 1.0,
        evidence: vec![format!("UDP: each of the {datagrams} datagram(s) is one message")],
    }
}

/// Analisa os fluxos, na mesma ordem em que chegam.
pub fn analyze(flows: &[Flow]) -> Vec<FlowAnalysis> {
    let mut groups: BTreeMap<(bool, bool), Vec<usize>> = BTreeMap::new();
    for (index, flow) in flows.iter().enumerate() {
        let key = (
            flow.transport == Transport::Udp,
            flow.direction == Direction::FromDevice,
        );
        groups.entry(key).or_default().push(index);
    }
    let mut decisions: Vec<Option<Decision>> = vec![None; flows.len()];
    for ((is_udp, _), indexes) in &groups {
        let members: Vec<&Flow> = indexes.iter().map(|index| &flows[*index]).collect();
        let decision = if *is_udp {
            datagram_decision(&members)
        } else {
            let streams: Vec<&[u8]> = members.iter().map(|flow| flow.data.as_slice()).collect();
            detect_stream_framing(&streams)
        };
        for index in indexes {
            decisions[*index] = Some(decision.clone());
        }
    }
    flows
        .iter()
        .zip(decisions)
        .map(|(flow, decision)| analyze_flow(flow, decision.unwrap_or_else(|| Decision::none(Vec::new()))))
        .collect()
}

fn analyze_flow(flow: &Flow, framing: Decision) -> FlowAnalysis {
    let (messages, remainder) = if flow.transport == Transport::Udp {
        (flow.datagrams.clone(), flow.data.len()..flow.data.len())
    } else {
        let parts = split(&framing.framing, &flow.data);
        (parts.messages, parts.remainder)
    };
    let units = if messages.is_empty() {
        std::iter::once(0..flow.data.len()).collect()
    } else {
        messages.clone()
    };
    let high_entropy = find_high_entropy(&flow.data, &units);
    let mut warnings = Vec::new();
    if framing.framing == Framing::None && flow.transport == Transport::Tcp {
        warnings.push("no framing detected: the flow is left as one unseparated block".to_string());
    }
    if flow.ends_at_gap {
        warnings.push("the flow has missing bytes; only what comes before the first gap was analysed".to_string());
    }
    if flow.truncated {
        warnings.push("the flow was cut at the size limit; only the first bytes were analysed".to_string());
    }
    for span in &high_entropy {
        warnings.push(format!(
            "bytes {}..{} have {:.2} bits of entropy per byte: likely encrypted or compressed",
            span.range.start, span.range.end, span.bits_per_byte
        ));
    }
    FlowAnalysis {
        session: flow.session,
        direction: flow.direction,
        framing,
        messages,
        remainder,
        content: classify(&flow.data),
        high_entropy,
        warnings,
    }
}
