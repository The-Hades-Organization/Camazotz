//! `camazotz infer`: da captura à especificação em JSON.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use camazotz_capture::{DeviceRole as CaptureRole, Direction, Transport as CaptureTransport};
use camazotz_infer::{
    OverrideWarning, Segmenter, StatesOptions, TypeAnalysis, class_name, detect_fields, infer_fields_with, infer_types,
};
use camazotz_spec::{DeviceRole, MessageRole, Override, Protocol, SemanticClass, Spec, Transport};
use clap::{Args, ValueEnum};

use crate::dataset::Dataset;
use crate::describe;
use crate::error::CliError;
use crate::profile::{Profile, TargetArgs};

/// Nome do protocolo quando nem `--name` nem o manifesto dão um.
const DEFAULT_PROTOCOL_NAME: &str = "unnamed";

/// Como os tipos binários são divididos em campos (`--segmenter`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SegmenterArg {
    /// Alinhamento e segmentação por congruência de bits, com as fronteiras em disputa no relatório (opt-in).
    Consensus,
    /// Só o alinhamento (a especificação de antes do consenso; padrão).
    Alignment,
    /// Só a segmentação por congruência de bits; os campos conhecidos continuam como estão.
    Delta,
}

impl From<SegmenterArg> for Segmenter {
    fn from(arg: SegmenterArg) -> Self {
        match arg {
            SegmenterArg::Consensus => Segmenter::Consensus,
            SegmenterArg::Alignment => Segmenter::Alignment,
            SegmenterArg::Delta => Segmenter::Delta,
        }
    }
}

#[derive(Debug, Args)]
pub struct InferArgs {
    /// Capture to read (`pcap` or `pcapng`), or a relay recording.
    pub capture: PathBuf,
    #[command(flatten)]
    pub target: TargetArgs,
    /// Neutral name for the protocol in the specification (default: the manifest id).
    #[arg(long)]
    pub name: Option<String>,
    /// Window of the k-tails merge that builds the conversation state machine (1 to 4; default 2).
    #[arg(long, value_name = "K")]
    pub states_k: Option<usize>,
    /// Use only the traffic recorded under this action (`camazotz mark "<action>"` while `relay` records). Needs a
    /// relay recording.
    #[arg(long, value_name = "ACTION")]
    pub label: Option<String>,
    /// Manual adjustments to reapply over the fresh inference (default: those already in the `--output` file).
    #[arg(long, value_name = "FILE")]
    pub overrides: Option<PathBuf>,
    /// How binary types are split into fields.
    #[arg(long, value_enum, default_value_t = SegmenterArg::Alignment)]
    pub segmenter: SegmenterArg,
    /// Where to write the specification (JSON).
    #[arg(short, long, value_name = "FILE")]
    pub output: PathBuf,
}

/// O que a inferência produz antes dos ajustes do humano: a especificação e a análise de tipos que a sustenta.
pub struct Inferred {
    pub spec: Spec,
    pub types: TypeAnalysis,
}

/// Opções da inferência que não dependem de ajustes do humano nem de arquivo de saída.
pub struct InferOptions<'a> {
    pub name: Option<&'a str>,
    pub states_k: Option<usize>,
    pub segmenter: Segmenter,
}

impl Default for InferOptions<'_> {
    fn default() -> Self {
        Self {
            name: None,
            states_k: None,
            segmenter: Segmenter::Alignment,
        }
    }
}

/// Infere a especificação de um conjunto de dados já carregado, sem rótulos nem ajustes. É o miolo de `infer` e o que
/// `compare` chama para ler uma captura.
pub fn infer_spec(dataset: &Dataset, profile: &Profile, options: &InferOptions<'_>) -> Result<Inferred, CliError> {
    let types = infer_types(&dataset.flows, &dataset.analyses);
    let fields = infer_fields_with(&dataset.flows, &dataset.analyses, &types, options.segmenter);
    let detections = detect_fields(&dataset.flows, &types, &fields);
    let transport = match profile.transport.or_else(|| dataset.transport()) {
        Some(CaptureTransport::Udp) => Transport::Udp,
        Some(CaptureTransport::Tcp) | None => Transport::Tcp,
    };
    let protocol = Protocol {
        name: options
            .name
            .map(str::to_string)
            .or(profile.name.clone())
            .unwrap_or_else(|| DEFAULT_PROTOCOL_NAME.to_string()),
        transport,
        device_role: match dataset.role {
            CaptureRole::Server => DeviceRole::Server,
            CaptureRole::Client => DeviceRole::Client,
        },
        port: profile.port.or(dataset.service_port),
        decryption: dataset.decryption.clone(),
    };
    let states_options = match options.states_k {
        Some(k) => StatesOptions::new(k).map_err(|err| CliError::failure(format!("--states-k: {err}")))?,
        None => StatesOptions::default(),
    };
    // Ordem real de chegada quando a captura a dá; senão o infer reconstrói por alternância.
    let arrival = (!dataset.arrival_order.is_empty()).then_some(dataset.arrival_order.as_slice());
    let states = camazotz_infer::infer_states(&types, arrival, states_options);
    let evidence = camazotz_infer::InitiativeEvidence {
        arrival,
        times_ns: &dataset.flow_times_ns,
    };
    let spec = camazotz_infer::build_spec_with_evidence(protocol, &types, &fields, &detections, states, evidence)
        .and_then(|spec| camazotz_infer::with_json_bodies(spec, &dataset.flows, &types, &fields))
        .and_then(|spec| camazotz_infer::with_structures(spec, &dataset.flows, &types))
        .and_then(|spec| camazotz_infer::with_tlv_keys(spec, &dataset.flows, &types))
        .and_then(|spec| camazotz_infer::with_timing(spec, &types, &dataset.flow_times_ns, &[]))
        .and_then(|spec| camazotz_infer::with_answered_opcodes(spec, &dataset.flows, &types, arrival))
        .and_then(|spec| camazotz_infer::with_data(spec, &dataset.flows, &types, arrival))
        .and_then(|spec| camazotz_infer::with_selectors(spec, &dataset.flows, &types))
        .and_then(|spec| {
            let framing = |direction| dataset.framing(direction).map(|decision| &decision.framing);
            camazotz_infer::with_framing(
                spec,
                framing(camazotz_capture::Direction::ToDevice),
                framing(camazotz_capture::Direction::FromDevice),
            )
        })
        .map_err(|err| CliError::context("the inferred specification is not valid", err))?;
    Ok(Inferred { spec, types })
}

pub fn run(args: &InferArgs) -> Result<(), CliError> {
    let profile = args.target.resolve(CaptureRole::Server)?;
    let dataset = Dataset::load_labelled(&args.capture, &profile, args.label.as_deref())?;
    let options = InferOptions {
        name: args.name.as_deref(),
        states_k: args.states_k,
        segmenter: args.segmenter.into(),
    };
    let Inferred { spec, types } = infer_spec(&dataset, &profile, &options)?;
    // Ajustes do humano entram antes de marcar o que é sensível, para valer sobre a inferência já montada.
    let overrides = load_overrides(args)?;
    let (mut spec, override_warnings) = camazotz_infer::with_overrides(spec, &overrides)
        .map_err(|err| CliError::context("the overrides leave the specification invalid", err))?;
    camazotz_infer::mark_sensitive(&mut spec);
    spec.actions = dataset.actions_by_type(&types);
    let json = spec.to_json().map_err(|err| CliError::failure(err.to_string()))?;
    std::fs::write(&args.output, json).map_err(|err| CliError::context(args.output.display(), err))?;

    print!("{}", summary(&spec, &dataset, &types, &args.output, &override_warnings));
    let disputed = spec
        .messages
        .iter()
        .filter(|message| message.segmentation.is_some())
        .count();
    if disputed > 0 {
        eprintln!("segmentation: {disputed} type(s) with disputed boundaries (see the report)");
    }
    check_pairs(&spec, &types)
}

/// O erro de uma captura sem nenhum tipo de pedido; `written` diz se a especificação chegou a ser gravada (`infer`
/// grava, `compare` não tem o que gravar).
pub fn no_request_type_error(written: bool) -> CliError {
    let tail = if written { " (it was still written)" } else { "" };
    CliError::nothing_to_do(format!(
        "no request type was found: no message of the client was paired with a response, so the specification \
         cannot answer anything{tail}; check the framing and the type key of the capture"
    ))
}

/// A captura tem mensagens dos dois lados e a especificação não tem nenhum tipo de pedido.
pub fn lacks_request_type(spec: &Spec, types: &TypeAnalysis) -> bool {
    let has_requests = spec.messages.iter().any(|message| message.role == MessageRole::Request);
    let both_sides = [Direction::ToDevice, Direction::FromDevice]
        .iter()
        .all(|side| types.messages.iter().any(|message| message.direction == *side));
    !has_requests && both_sides
}

/// Há par pedido/resposta quando alguma resposta da especificação montada cita o seu tipo de pedido, venha o vínculo
/// do pareamento por tipos ou do pareamento por vizinhança da montagem.
fn has_paired_response(spec: &Spec) -> bool {
    spec.messages.iter().any(|message| message.responds_to.is_some())
}

/// Avisa em stderr quando nenhum par pedido/resposta foi achado; sem nenhum tipo de pedido num alvo com mensagens dos
/// dois lados, falha com o código `EXIT_NOTHING_TO_DO`.
fn check_pairs(spec: &Spec, types: &TypeAnalysis) -> Result<(), CliError> {
    if lacks_request_type(spec, types) {
        return Err(no_request_type_error(true));
    }
    if !has_paired_response(spec) {
        eprintln!("warning: no request/response pair was found; the simulator would have nothing to answer");
    }
    Ok(())
}

/// Lê a lista de ajustes de `--overrides` ou do `--output` que já existe; sem nenhum dos dois, lista vazia.
fn load_overrides(args: &InferArgs) -> Result<Vec<Override>, CliError> {
    let (path, explicit) = match &args.overrides {
        Some(path) => (path, true),
        None if args.output.exists() => (&args.output, false),
        None => return Ok(Vec::new()),
    };
    let text = std::fs::read_to_string(path).map_err(|err| CliError::context(path.display(), err))?;
    let hint = if explicit {
        ""
    } else {
        " (the existing output is read for its `overrides`; move it away or pass --overrides FILE to ignore it)"
    };
    // Sonda só a seção `overrides`: o resto do arquivo pode ser de outra versão da inferência.
    #[derive(serde::Deserialize)]
    struct Probe {
        #[serde(default)]
        overrides: Vec<Override>,
    }
    serde_json::from_str::<Probe>(&text)
        .map(|probe| probe.overrides)
        .map_err(|err| CliError::failure(format!("{}: not a readable specification: {err}{hint}", path.display())))
}

/// Resumo para o terminal: tipos, campos, confiança e avisos.
fn summary(
    spec: &Spec,
    dataset: &Dataset,
    types: &TypeAnalysis,
    output: &Path,
    override_warnings: &[OverrideWarning],
) -> String {
    let mut out = String::new();
    let protocol = &spec.protocol;
    let port = protocol
        .port
        .map_or_else(|| "unknown port".to_string(), |port| format!("port {port}"));
    let _ = writeln!(
        out,
        "Specification for `{}` ({:?} {port}, device role {:?})",
        protocol.name, protocol.transport, protocol.device_role
    );
    for (label, direction) in [
        ("client to device", camazotz_capture::Direction::ToDevice),
        ("device to client", camazotz_capture::Direction::FromDevice),
    ] {
        if let Some(decision) = dataset.framing(direction) {
            let _ = writeln!(
                out,
                "Framing ({label}): {} (confidence {:.2})",
                describe::framing(&decision.framing),
                decision.confidence
            );
        }
    }
    if !dataset.labels.actions.is_empty() {
        writeln!(out, "Actions: {}", dataset.labels.actions.join(", ")).ok(); // escrever em String não falha
    }
    let requests = spec.messages.iter().filter(|m| m.role == MessageRole::Request).count();
    let _ = writeln!(
        out,
        "Message types: {} ({requests} requests, {} responses)",
        spec.messages.len(),
        spec.messages.len() - requests
    );
    if let Some(data) = &spec.data {
        let _ = writeln!(
            out,
            "Data links: {} ({} read/write types)",
            data.links.len(),
            data.access.len()
        );
    }
    match &spec.states {
        Some(machine) => {
            let _ = writeln!(
                out,
                "States: {} ({} transitions, initial `{}`)",
                machine.states.len(),
                machine.transitions.len(),
                machine.initial
            );
        }
        None => {
            let _ = writeln!(out, "States: none (no session with a known message type)");
        }
    }
    let mut total_fields = 0;
    let mut classified = 0;
    let mut lowest: Option<f64> = None;
    let mut classes: Vec<(&'static str, usize)> = Vec::new();
    for message in &spec.messages {
        let confidences: Vec<f64> = message.fields.iter().map(|field| field.confidence.get()).collect();
        let mean = if confidences.is_empty() {
            0.0
        } else {
            confidences.iter().sum::<f64>() / confidences.len() as f64
        };
        let seen_in = spec
            .actions
            .iter()
            .find(|entry| entry.message == message.id)
            .map_or_else(String::new, |entry| format!(", actions: {}", entry.actions.join(", ")));
        let _ = writeln!(
            out,
            "  {:<24} {} fields, mean confidence {mean:.2}{seen_in}",
            message.id,
            message.fields.len()
        );
        for field in &message.fields {
            total_fields += 1;
            lowest = Some(lowest.map_or(field.confidence.get(), |low| low.min(field.confidence.get())));
            if field.semantics != SemanticClass::Unknown {
                classified += 1;
            }
            let name = class_name(&field.semantics);
            match classes.iter_mut().find(|(known, _)| *known == name) {
                Some((_, count)) => *count += 1,
                None => classes.push((name, 1)),
            }
        }
    }
    let by_class: Vec<String> = classes.iter().map(|(name, count)| format!("{name} {count}")).collect();
    let _ = writeln!(
        out,
        "Fields: {total_fields} ({classified} classified; {}); lowest confidence {}",
        by_class.join(", "),
        lowest.map_or_else(|| "n/a".to_string(), |low| format!("{low:.2}"))
    );
    let mut warnings: Vec<&str> = types.warnings.iter().map(String::as_str).collect();
    for analysis in &dataset.analyses {
        warnings.extend(analysis.warnings.iter().map(String::as_str));
    }
    warnings.dedup();
    let entropy = dataset
        .analyses
        .iter()
        .map(|analysis| analysis.high_entropy.len())
        .sum::<usize>();
    let _ = writeln!(out, "Warnings: {} ({entropy} high-entropy span(s))", warnings.len());
    for warning in warnings {
        let _ = writeln!(out, "  - {warning}");
    }
    if !spec.overrides.is_empty() {
        let not_matched = override_warnings.len();
        let _ = writeln!(
            out,
            "Overrides: {} applied, {not_matched} not matched",
            spec.overrides.len() - not_matched
        );
        for warning in override_warnings {
            let _ = writeln!(out, "  - {warning}");
        }
    }
    let _ = writeln!(out, "Wrote {}", output.display());
    out
}

#[cfg(test)]
mod tests {
    use camazotz_capture::SessionId;
    use camazotz_infer::MessageRef;
    use camazotz_spec::{Direction as SpecDirection, MessageType};

    use super::*;
    use crate::error::EXIT_NOTHING_TO_DO;

    fn message_type(id: &str, role: MessageRole) -> MessageType {
        MessageType {
            id: id.to_string(),
            opcode: None,
            type_key: None,
            direction: match role {
                MessageRole::Request => SpecDirection::ClientToDevice,
                _ => SpecDirection::DeviceToClient,
            },
            role,
            responds_to: None,
            responds_to_also: Vec::new(),
            answered_opcodes: Vec::new(),
            fidelity: None,
            segmentation: None,
            initiative: None,
            fields: Vec::new(),
        }
    }

    fn spec_with(types: Vec<MessageType>) -> Spec {
        let protocol = Protocol {
            name: "synthetic".to_string(),
            transport: Transport::Tcp,
            device_role: DeviceRole::Server,
            port: None,
            decryption: None,
        };
        let mut spec = Spec::new(protocol);
        spec.messages = types;
        spec
    }

    fn analysis(directions: &[Direction]) -> TypeAnalysis {
        TypeAnalysis {
            messages: directions
                .iter()
                .map(|direction| MessageRef {
                    flow: 0,
                    range: 0..1,
                    session: SessionId(0),
                    direction: *direction,
                })
                .collect(),
            ..TypeAnalysis::default()
        }
    }

    #[test]
    fn given_both_sides_and_no_request_type_then_infer_fails_with_the_documented_code() {
        let spec = spec_with(vec![message_type("from_device.t01", MessageRole::Response)]);
        let types = analysis(&[Direction::ToDevice, Direction::FromDevice]);
        let err = check_pairs(&spec, &types).expect_err("sem tipo de pedido");
        assert_eq!(err.code(), EXIT_NOTHING_TO_DO);
    }

    #[test]
    fn given_a_capture_with_only_the_device_side_then_no_request_type_is_not_an_error() {
        let spec = spec_with(vec![message_type("from_device.t01", MessageRole::Response)]);
        let types = analysis(&[Direction::FromDevice, Direction::FromDevice]);
        assert!(check_pairs(&spec, &types).is_ok());
    }

    #[test]
    fn given_a_response_linked_in_the_built_spec_then_a_pair_exists() {
        let mut response = message_type("from_device.t01", MessageRole::Response);
        response.responds_to = Some("to_device.t01".to_string());
        let spec = spec_with(vec![message_type("to_device.t01", MessageRole::Request), response]);
        assert!(has_paired_response(&spec));
    }

    #[test]
    fn given_no_response_linked_in_the_built_spec_then_no_pair_exists() {
        let spec = spec_with(vec![
            message_type("to_device.t01", MessageRole::Request),
            message_type("from_device.t01", MessageRole::Response),
        ]);
        assert!(!has_paired_response(&spec));
    }

    #[test]
    fn given_a_request_type_then_infer_succeeds() {
        let spec = spec_with(vec![
            message_type("to_device.t01", MessageRole::Request),
            message_type("from_device.t01", MessageRole::Response),
        ]);
        let types = analysis(&[Direction::ToDevice, Direction::FromDevice]);
        assert!(check_pairs(&spec, &types).is_ok());
    }
}
