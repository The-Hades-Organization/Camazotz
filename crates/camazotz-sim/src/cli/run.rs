//! Do plano ao simulador no ar.

use std::fs::File;
use std::io::{self, Write};
use std::sync::Arc;
use std::time::Duration;

use camazotz_spec::Spec;

use super::args::SimulateOptions;
use super::error::CliError;
use super::identities::{Identities, identities};
use super::serve::{Served, run_fleet, run_single};
use super::source::{Source, Sources};
use crate::{
    DEFAULT_DEVICE, DeviceStore, EventScript, Fleet, FleetConfig, Hooks, Options, Plan, SessionLog, SimError, Simulator,
};

/// Monta o simulador a partir das fontes e das opções e roda como servidor (`--listen`) ou cliente (`--connect`) até
/// o fim: Ctrl-C no servidor; no cliente, também o fim da conexão com `--no-reconnect`. `hooks` instala o
/// comportamento próprio do dispositivo. Avisos, sementes e endereços vão para o stderr; o log de sessão, sem `--log`,
/// para o stdout. Precisa de um runtime do tokio com rede, tempo e sinais.
///
/// Com `--instances`, o mesmo `hooks` atende todas as instâncias e cada uma numera as próprias sessões a partir de 1:
/// o número de sessão sozinho não identifica o dispositivo.
pub async fn run(sources: &Sources, args: &SimulateOptions, hooks: Option<Arc<dyn Hooks>>) -> Result<(), CliError> {
    run_labeled(sources, args, hooks, None).await
}

/// Como [`run`]; `served` diz de que canal se trata e quando parar, num executável de vários.
pub(super) async fn run_labeled(
    sources: &Sources,
    args: &SimulateOptions,
    hooks: Option<Arc<dyn Hooks>>,
    served: Option<Served>,
) -> Result<(), CliError> {
    if args.listen.is_none() && args.connect.is_none() {
        return Err(CliError::usage("pass --listen <ADDR> or --connect <ADDR>"));
    }
    let spec = sources.spec.spec()?;
    refuse_silent_spec(&spec)?;
    if spec.protocol.decryption.is_some() {
        eprintln!("note: the specification comes from decrypted traffic; the simulator serves plaintext");
    }
    let role = match spec.protocol.device_role {
        camazotz_spec::DeviceRole::Server => camazotz_capture::DeviceRole::Server,
        camazotz_spec::DeviceRole::Client => camazotz_capture::DeviceRole::Client,
    };
    // O manifesto só serve para ler uma captura. Com a gravação embutida ele não é consultado: um de vários canais
    // exigiria um `--channel` sem efeito.
    let manifest = if matches!(sources.recording, Source::Embedded(_)) {
        args.target.refuse_capture_flags()?;
        None
    } else {
        sources.manifest
    };
    let profile = args.target.resolve_with(manifest, role)?;
    let recording = args
        .timing
        .shape(sources.recording.recording(&profile)?)
        .map_err(|err| CliError::failure(err.to_string()))?;
    let transport = spec.protocol.transport;
    let mut plan = Plan::build(spec, &recording)
        .map_err(|err| CliError::failure(err.to_string()))?
        .with_state_policy(args.state_policy)
        .with_loose_match(args.loose_match);
    let identities = identities(args)?;
    if let (Some(dir), false) = (&args.state_dir, matches!(identities, Identities::Many(_))) {
        let store = DeviceStore::in_dir(dir, DEFAULT_DEVICE).map_err(|err| CliError::failure(err.to_string()))?;
        plan = plan
            .with_store(Arc::new(store))
            .map_err(|err| CliError::failure(err.to_string()))?;
    }
    if let Some(path) = &args.password_file {
        let text = std::fs::read_to_string(path).map_err(|err| CliError::context(path.display(), err))?;
        let password = text.lines().next().filter(|line| !line.is_empty());
        let password =
            password.ok_or_else(|| CliError::usage(format!("{}: the first line is empty", path.display())))?;
        plan = plan
            .with_password(password.as_bytes())
            .map_err(|err| CliError::failure(err.to_string()))?;
        if !plan.has_recorded_refusal() {
            eprintln!("warning: the recording has no refused request: a wrong password gets no response");
        }
    }
    for warning in plan.warnings() {
        eprintln!("warning: {warning}");
    }
    let unreproduced = plan.unreproduced_types();
    if !unreproduced.is_empty() {
        eprintln!(
            "note: {} response type(s) fall back to replay because the plan did not reproduce them: {}",
            unreproduced.len(),
            unreproduced.join(", ")
        );
    }
    let writer: Box<dyn Write + Send> = match &args.log {
        Some(path) => Box::new(File::create(path).map_err(|err| CliError::context(path.display(), err))?),
        None => Box::new(io::stdout()),
    };
    let log = SessionLog::with_system_clock(writer).with_detail(args.log_detail);
    // Os contadores saem pelo mesmo log até o simulador parar (a tarefa morre com o guarda).
    let _stats = args
        .stats
        .map(|seconds| StatsTask::start(log.handle(), Duration::from_secs(seconds)));
    let allow = args.allow_captured_identity;
    let options = Options {
        timing: args.timing,
        seed: args.seed,
        reconnect: !args.no_reconnect,
        udp_idle_timeout: std::time::Duration::from_millis(args.target.udp_idle_ms),
        udp_retransmit: args.udp_retransmit_ms.map(std::time::Duration::from_millis),
        ..Options::default()
    };
    let events = match &args.events {
        Some(path) => Some(EventScript::load(path).map_err(|err| CliError::context(path.display(), err))?),
        None => None,
    };
    match identities {
        Identities::Recorded => {
            run_single(
                args,
                transport,
                single(plan, log, options, events.as_ref(), hooks)?,
                served,
            )
            .await
        }
        Identities::One(identity) => {
            let plan = plan
                .with_identity(&identity, allow)
                .map_err(|err| CliError::failure(err.to_string()))?;
            run_single(
                args,
                transport,
                single(plan, log, options, events.as_ref(), hooks)?,
                served,
            )
            .await
        }
        Identities::Many(identities) => {
            let config = FleetConfig {
                identities,
                allow_captured_identity: allow,
                options,
                events,
            };
            // Cada instância tem o próprio armazenamento (data-rw) e a própria sessão/estado (sim-state).
            let dir = args.state_dir.clone();
            let mut fleet = Fleet::with_setup(&plan, &log, config, |info, plan| {
                own_store(plan, dir.as_deref(), info.number)
            })
            .map_err(|err| CliError::failure(err.to_string()))?;
            if let Some(hooks) = hooks {
                fleet = fleet.with_hooks(hooks);
            }
            for index in 0..fleet.len() {
                if let Some(simulator) = fleet.simulator(index) {
                    eprintln!("seed: {} (instance {})", simulator.seed(), index + 1);
                }
            }
            run_fleet(args, transport, &fleet, served).await
        }
    }
}

/// Um simulador só, com o script de eventos quando há.
fn single(
    plan: Plan,
    log: SessionLog,
    options: Options,
    events: Option<&EventScript>,
    hooks: Option<Arc<dyn Hooks>>,
) -> Result<Simulator, CliError> {
    let mut simulator = Simulator::new(plan, log, options);
    if let Some(hooks) = hooks {
        simulator = simulator.with_hooks(hooks);
    }
    if let Some(script) = events {
        simulator = simulator
            .with_events(script)
            .map_err(|err| CliError::failure(err.to_string()))?;
    }
    eprintln!("seed: {}", simulator.seed());
    Ok(simulator)
}

/// Armazenamento próprio da instância: um arquivo por instância em `--state-dir`, ou memória própria.
fn own_store(plan: Plan, dir: Option<&std::path::Path>, number: usize) -> Result<Plan, SimError> {
    let store = match dir {
        Some(dir) => DeviceStore::in_dir(dir, &format!("instance-{number}"))?,
        None => DeviceStore::in_memory(),
    };
    plan.with_store(Arc::new(store))
}

/// Uma especificação sem tipo de pedido e sem iniciativa do dispositivo deixaria o simulador mudo (ou, pior, a falar
/// o que não deve): recusa subir em vez de aceitar a conexão e não responder.
fn refuse_silent_spec(spec: &Spec) -> Result<(), CliError> {
    let has_requests = spec
        .messages
        .iter()
        .any(|message| message.role == camazotz_spec::MessageRole::Request);
    let has_initiative = spec.messages.iter().any(|message| message.initiative.is_some());
    if has_requests || has_initiative {
        return Ok(());
    }
    Err(CliError::failure(
        "the specification has no request type and no device initiative: the simulator would have nothing to send; \
         re-run `camazotz infer` on a capture where requests and responses pair up",
    ))
}

#[cfg(test)]
mod silent_spec_tests {
    use camazotz_spec::{
        DeviceRole, Direction, Initiative, InitiativeBasis, MessageRole, MessageType, Protocol, Spec, Transport,
    };

    use super::refuse_silent_spec;

    fn response(initiative: Option<Initiative>) -> MessageType {
        MessageType {
            id: "from_device.t01".to_string(),
            opcode: None,
            type_key: None,
            direction: Direction::DeviceToClient,
            role: MessageRole::Response,
            responds_to: None,
            responds_to_also: Vec::new(),
            answered_opcodes: Vec::new(),
            fidelity: None,
            initiative,
            fields: Vec::new(),
            segmentation: None,
        }
    }

    fn spec_with(message: MessageType) -> Spec {
        let mut spec = Spec::new(Protocol {
            name: "synthetic".to_string(),
            transport: Transport::Tcp,
            device_role: DeviceRole::Server,
            port: None,
            decryption: None,
        });
        spec.messages.push(message);
        spec
    }

    #[test]
    fn given_no_request_and_no_initiative_then_simulate_refuses_with_a_clear_message() {
        let err = refuse_silent_spec(&spec_with(response(None))).expect_err("especificação muda");
        assert!(err.to_string().contains("no request type and no device initiative"));
    }

    #[test]
    fn given_a_device_initiative_without_requests_then_simulate_starts() {
        let initiative = Initiative {
            basis: InitiativeBasis::UnsolicitedRepeated,
            evidence: Vec::new(),
        };
        assert!(refuse_silent_spec(&spec_with(response(Some(initiative)))).is_ok());
    }
}

#[cfg(test)]
mod embedded_sources_tests {
    use std::time::Duration;

    use clap::Parser;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::run;
    use crate::cli::{SimulateOptions, Source, Sources};

    /// Protocolo sintético: `[op:1][corpo:1]`; a resposta tem o bit 0x80.
    const SPEC: &str = r#"{
        "schema_version": 1,
        "protocol": {"name": "target-01", "transport": "tcp", "device_role": "server"},
        "messages": [
            {"id": "ping-request", "opcode": {"offset": 0, "width": 1, "endianness": "big", "value": 1},
             "direction": "client_to_device", "role": "request", "fields": []},
            {"id": "ping-response", "opcode": {"offset": 0, "width": 1, "endianness": "big", "value": 129},
             "direction": "device_to_client", "role": "response", "responds_to": "ping-request", "fields": []}
        ]
    }"#;

    const RECORDING: &str = "{\"direction\":\"client_to_device\",\"hex\":\"01aa\"}\n\
                             {\"direction\":\"device_to_client\",\"hex\":\"81bb\"}\n";

    #[derive(Parser)]
    struct Args {
        #[command(flatten)]
        options: SimulateOptions,
    }

    #[tokio::test]
    async fn given_embedded_sources_when_running_then_the_recorded_response_is_replayed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("porta livre");
        let address = listener.local_addr().expect("endereço").to_string();
        let args = Args::try_parse_from([
            "device",
            "--connect",
            &address,
            "--no-reconnect",
            "--timing",
            "none",
            "--allow-captured-identity",
        ])
        .expect("opções sem --spec nem --recording");
        let sources = Sources {
            spec: Source::Embedded(SPEC),
            recording: Source::Embedded(RECORDING),
            manifest: None,
        };
        let client = async {
            let (mut stream, _) = listener.accept().await.expect("o simulador disca");
            stream.write_all(&[0x01, 0xaa]).await.expect("pedido enviado");
            let mut response = [0u8; 2];
            stream.read_exact(&mut response).await.expect("resposta recebida");
            response
        };

        let both = async { tokio::join!(run(&sources, &args.options, None), client) };
        let (ran, response) = tokio::time::timeout(Duration::from_secs(10), both)
            .await
            .expect("o simulador encerra quando a conexão fecha");

        ran.expect("execução sem erro");
        assert_eq!(response, [0x81, 0xbb]);
    }

    #[tokio::test]
    async fn given_an_embedded_recording_when_a_capture_flag_is_given_then_it_is_a_usage_error() {
        let args = Args::try_parse_from(["device", "--connect", "127.0.0.1:9", "--filter", "port=9999"])
            .expect("opções válidas para o clap");
        let sources = Sources {
            spec: Source::Embedded(SPEC),
            recording: Source::Embedded(RECORDING),
            manifest: None,
        };

        let err = run(&sources, &args.options, None).await.expect_err("flag sem efeito");

        assert_eq!(err.code(), crate::cli::error::EXIT_USAGE);
    }
}

#[cfg(test)]
mod built_in_manifest_tests {
    use clap::Parser;

    use super::run;
    use crate::cli::{SimulateOptions, Source, Sources};

    const MANIFEST: &str = "id = \"target-01\"\n\
        [[channel]]\nname = \"bus\"\nrole = \"server\"\ntransport = \"tcp\"\nport = 7600\nexpected_level = \"N1\"\n\
        [[channel]]\nname = \"mgmt\"\nrole = \"server\"\ntransport = \"udp\"\nport = 7601\nexpected_level = \"N1\"\n";

    const SPEC: &str = r#"{
        "schema_version": 1,
        "protocol": {"name": "target-01", "transport": "tcp", "device_role": "server"},
        "messages": [
            {"id": "ping-request", "opcode": {"offset": 0, "width": 1, "endianness": "big", "value": 1},
             "direction": "client_to_device", "role": "request", "fields": []},
            {"id": "ping-response", "opcode": {"offset": 0, "width": 1, "endianness": "big", "value": 129},
             "direction": "device_to_client", "role": "response", "responds_to": "ping-request", "fields": []}
        ]
    }"#;

    #[derive(Parser)]
    #[command(mut_arg("channel", |arg| arg.requires(clap::builder::Resettable::Reset)))]
    struct Args {
        #[command(flatten)]
        options: SimulateOptions,
    }

    fn sources() -> Sources {
        Sources {
            spec: Source::Embedded(SPEC),
            recording: Source::Embedded(
                "{\"direction\":\"client_to_device\",\"hex\":\"01\"}\n\
                 {\"direction\":\"device_to_client\",\"hex\":\"81\"}\n",
            ),
            manifest: Some(MANIFEST),
        }
    }

    #[tokio::test]
    async fn given_a_built_in_recording_when_the_manifest_has_two_channels_then_no_channel_is_needed() {
        // Porta já ocupada: a execução passa pela resolução das fontes e para no `bind`.
        let taken = std::net::TcpListener::bind("127.0.0.1:0").expect("porta livre");
        let address = taken.local_addr().expect("endereço").to_string();
        let args = Args::try_parse_from(["device", "--listen", &address]).expect("opções válidas");

        let err = run(&sources(), &args.options, None).await.expect_err("porta ocupada");

        assert!(err.to_string().starts_with("cannot listen on"), "{err}");
    }

    #[tokio::test]
    async fn given_a_built_in_recording_when_channel_is_given_then_it_is_a_usage_error() {
        let args = Args::try_parse_from(["device", "--listen", "127.0.0.1:0", "--channel", "mgmt"])
            .expect("--channel sem --manifest");

        let err = run(&sources(), &args.options, None)
            .await
            .expect_err("canal sem efeito");

        assert_eq!(err.code(), crate::cli::error::EXIT_USAGE);
    }
}

/// A tarefa que escreve a entrada `stats` a cada janela; para quando sai de escopo.
struct StatsTask(tokio::task::JoinHandle<()>);

impl StatsTask {
    fn start(log: SessionLog, every: Duration) -> Self {
        Self(tokio::spawn(async move {
            let mut ticks = tokio::time::interval(every);
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // O primeiro tique é imediato: a primeira janela começa nele.
            ticks.tick().await;
            let mut since = tokio::time::Instant::now();
            loop {
                ticks.tick().await;
                let now = tokio::time::Instant::now();
                if let Err(failure) = log.stats(now - since) {
                    eprintln!("stats: the session log is unwritable ({failure})");
                    return;
                }
                since = now;
            }
        }))
    }
}

impl Drop for StatsTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}
