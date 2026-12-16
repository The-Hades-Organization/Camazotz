//! Vários canais num executável só: cada um com a spec, a gravação e os ganchos embutidos, rodando pelo mesmo [`run`]
//! do `simulate`. As opções são as de [`SimulateOptions`]; só as de [`PER_CHANNEL`] passam a aceitar `<canal>=<valor>`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsString;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use camazotz_spec::Transport;
use clap::{ArgAction, ArgGroup, ArgMatches, Command, CommandFactory, FromArgMatches, Parser};
use tokio::sync::watch;
use tokio::task::JoinSet;

use super::args::SimulateOptions;
use super::error::{CliError, EXIT_USAGE};
use super::manifest::Manifest;
use super::run::run_labeled;
use super::serve::{Served, ctrl_c, stopped};
use super::shared::SharedPort;
use super::source::{Source, Sources};
use crate::Hooks;

/// Um canal embutido no executável.
pub struct BuiltInChannel {
    /// Nome do canal no manifesto.
    pub name: &'static str,
    /// Especificação do canal, em JSON.
    pub spec: &'static str,
    /// Gravação do canal, em JSON lines.
    pub recording: &'static str,
    /// Comportamento próprio do dispositivo neste canal.
    pub hooks: Option<Arc<dyn Hooks>>,
}

/// As opções que valem por canal: id no clap e nome do valor no `--help`.
const PER_CHANNEL: [(&str, &str); 6] = [
    ("listen", "[CHANNEL=]ADDR"),
    ("connect", "[CHANNEL=]ADDR"),
    ("log", "[CHANNEL=]FILE"),
    ("events", "[CHANNEL=]FILE"),
    ("password_file", "[CHANNEL=]FILE"),
    ("state_dir", "[CHANNEL=]DIR"),
];

// O `about` é dado em tempo de execução, com o nome do executável.
#[derive(Debug, Parser)]
#[command(about = None, long_about = None)]
#[command(mut_arg("channel", |arg| arg.requires(clap::builder::Resettable::Reset)))]
struct Cli {
    /// Specification (JSON) to use instead of the built-in one; needs --channel.
    #[arg(long, value_name = "FILE")]
    spec: Option<PathBuf>,
    /// Conversation to replay instead of the built-in one (a capture, a relay recording, or JSON lines); needs
    /// --channel.
    #[arg(long, value_name = "FILE")]
    recording: Option<PathBuf>,
    #[command(flatten)]
    options: SimulateOptions,
}

/// A linha de comando já separada entre o que vale para todos e o que vale por canal.
struct Parsed {
    cli: Cli,
    /// Valores brutos de cada opção de [`PER_CHANNEL`], na ordem dada.
    per_channel: HashMap<&'static str, Vec<String>>,
}

/// Um canal pronto para rodar.
struct Planned {
    name: &'static str,
    sources: Sources,
    options: SimulateOptions,
    hooks: Option<Arc<dyn Hooks>>,
    /// A porta que o canal divide com outros que escutam no mesmo endereço.
    shared: Option<Arc<SharedPort>>,
}

// O grupo `mode` é redeclarado para `--listen` de um canal conviver com `--connect` de outro; a exclusão por canal é
// conferida no plano.
fn command(name: &'static str) -> Command {
    let mut command = Cli::command()
        .name(name)
        .about(format!(
            "Simulated device `{name}`: every channel of the target, each with its specification and recording built in"
        ))
        .group(ArgGroup::new("mode").multiple(true))
        .mut_arg("channel", |arg| {
            arg.help("Serve only this channel").long_help(None::<&str>)
        });
    for (id, value_name) in PER_CHANNEL {
        command = command.mut_arg(id, |arg| {
            arg.action(ArgAction::Append)
                .value_name(value_name)
                .value_parser(clap::value_parser!(String))
        });
    }
    command
}

fn parse<I, T>(name: &'static str, argv: I) -> Result<Parsed, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let mut matches: ArgMatches = command(name).try_get_matches_from(argv)?;
    // Retiradas antes da leitura do derive, que então as vê ausentes.
    let per_channel = PER_CHANNEL
        .iter()
        .map(|&(id, _)| {
            let values = matches.remove_many::<String>(id);
            (id, values.map(Iterator::collect).unwrap_or_default())
        })
        .collect();
    let cli = Cli::from_arg_matches_mut(&mut matches)?;
    Ok(Parsed { cli, per_channel })
}

/// `<canal>=<valor>` quando o que vem antes do `=` tem forma de nome de canal; um caminho com `=` se escreve `./a=b`.
fn split_channel(value: &str) -> (Option<&str>, &str) {
    match value.split_once('=') {
        Some((name, rest))
            if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') =>
        {
            (Some(name), rest)
        }
        _ => (None, value),
    }
}

/// Os valores de uma opção por canal: o de cada canal e o dado sem canal.
struct Assigned {
    by_channel: BTreeMap<String, String>,
    plain: Option<String>,
}

fn assign(flag: &str, values: &[String], served: &[&str]) -> Result<Assigned, CliError> {
    let mut assigned = Assigned {
        by_channel: BTreeMap::new(),
        plain: None,
    };
    for value in values {
        let repeated = match split_channel(value) {
            (Some(name), rest) => {
                if !served.contains(&name) {
                    return Err(CliError::usage(format!(
                        "{flag} {value}: no channel `{name}` is being served (channels: {})",
                        served.join(", ")
                    )));
                }
                assigned.by_channel.insert(name.to_owned(), rest.to_owned()).is_some()
            }
            (None, rest) => assigned.plain.replace(rest.to_owned()).is_some(),
        };
        if repeated {
            return Err(twice(flag));
        }
    }
    Ok(assigned)
}

/// Uma opção que não tem sentido igual para todos os canais exige o nome do canal quando há vários.
fn only_by_channel(flag: &str, values: &[String], served: &[&str]) -> Result<BTreeMap<String, String>, CliError> {
    let mut assigned = assign(flag, values, served)?;
    match (assigned.plain, served) {
        (None, _) => Ok(assigned.by_channel),
        // Com um canal só, o valor sem nome é dele.
        (Some(plain), [only]) => match assigned.by_channel.insert((*only).to_owned(), plain) {
            Some(_) => Err(twice(flag)),
            None => Ok(assigned.by_channel),
        },
        (Some(plain), _) => Err(CliError::usage(format!(
            "{flag} {plain}: with several channels write {flag} <channel>={plain} (channels: {})",
            served.join(", ")
        ))),
    }
}

fn twice(flag: &str) -> CliError {
    CliError::usage(format!("{flag} is given twice for the same channel"))
}

fn address(flag: &str, text: &str) -> Result<SocketAddr, CliError> {
    text.parse()
        .map_err(|err| CliError::usage(format!("{flag} {text}: {err}")))
}

/// Dois canais no mesmo arquivo ou diretório se sobrescreveriam em silêncio.
fn refuse_shared<'a>(flag: &str, paths: impl Iterator<Item = &'a PathBuf>) -> Result<(), CliError> {
    let mut seen = HashSet::new();
    for path in paths {
        // `out` e `./out` são o mesmo arquivo.
        let full =
            std::path::absolute(path).map_err(|err| CliError::usage(format!("{flag} {}: {err}", path.display())))?;
        if !seen.insert(full) {
            return Err(CliError::usage(format!(
                "{flag} {}: two channels cannot share it",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Os canais a servir, cada um com as próprias fontes e opções.
fn plan(manifest: &'static str, channels: Vec<BuiltInChannel>, parsed: Parsed) -> Result<Vec<Planned>, CliError> {
    let Parsed { cli, per_channel } = parsed;
    let names: Vec<&'static str> = channels.iter().map(|channel| channel.name).collect();
    let mut options = cli.options;
    let wanted = options.target.channel.clone();
    if let Some(name) = &wanted
        && !names.contains(&name.as_str())
    {
        return Err(CliError::usage(format!(
            "no built-in channel `{name}` (channels: {})",
            names.join(", ")
        )));
    }
    if wanted.is_none() && (cli.spec.is_some() || cli.recording.is_some()) {
        return Err(CliError::usage(format!(
            "--spec and --recording replace the source of one channel: pass --channel (channels: {})",
            names.join(", ")
        )));
    }
    // Com a gravação embutida, `--channel` só escolhe o canal; com um arquivo, também diz como lê-lo.
    let from_file = cli.recording.is_some();
    if !from_file {
        options.target.channel = None;
        options.target.refuse_capture_flags()?;
    }
    let served: Vec<BuiltInChannel> = channels
        .into_iter()
        .filter(|channel| wanted.as_deref().is_none_or(|name| name == channel.name))
        .collect();
    let served_names: Vec<&str> = served.iter().map(|channel| channel.name).collect();
    let values = |id: &str| per_channel.get(id).map_or(&[][..], Vec::as_slice);
    let mut listen = only_by_channel("--listen", values("listen"), &served_names)?;
    let mut connect = only_by_channel("--connect", values("connect"), &served_names)?;
    let mut log = only_by_channel("--log", values("log"), &served_names)?;
    let mut events = only_by_channel("--events", values("events"), &served_names)?;
    let mut password = only_by_channel("--password-file", values("password_file"), &served_names)?;
    let mut state = assign("--state-dir", values("state_dir"), &served_names)?;
    let built_in = Manifest::parse(manifest).map_err(|err| CliError::context("built-in manifest", err))?;

    let mut planned = Vec::with_capacity(served.len());
    for channel in served {
        let name = channel.name;
        let mut options = options.clone();
        options.listen = listen.remove(name).map(|v| address("--listen", &v)).transpose()?;
        options.connect = connect.remove(name).map(|v| address("--connect", &v)).transpose()?;
        if options.listen.is_some() && options.connect.is_some() {
            return Err(CliError::usage(format!(
                "channel `{name}`: --listen and --connect cannot be used together"
            )));
        }
        // Com `--recording FILE` o executável segue o `simulate`: o endereço é obrigatório.
        if options.listen.is_none() && options.connect.is_none() && !from_file {
            let port = built_in
                .channels
                .iter()
                .find(|declared| declared.name == name)
                .map(|declared| declared.port)
                .ok_or_else(|| CliError::failure(format!("the built-in manifest has no channel `{name}`")))?;
            options.listen = Some(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
        }
        options.log = log.remove(name).map(PathBuf::from);
        options.events = events.remove(name).map(PathBuf::from);
        options.password_file = password.remove(name).map(PathBuf::from);
        // Um diretório sem canal ganha uma pasta por canal, mesmo com `--channel`: o arquivo do dispositivo tem o mesmo
        // nome em todos, e o estado não pode mudar de lugar conforme quantos canais estão no ar.
        options.state_dir = match (state.by_channel.remove(name), &state.plain) {
            (Some(dir), _) => Some(PathBuf::from(dir)),
            (None, Some(common)) => Some(PathBuf::from(common).join(name)),
            (None, None) => None,
        };
        planned.push(Planned {
            name,
            sources: Sources {
                spec: cli.spec.clone().map_or(Source::Embedded(channel.spec), Source::File),
                recording: cli
                    .recording
                    .clone()
                    .map_or(Source::Embedded(channel.recording), Source::File),
                manifest: Some(manifest),
            },
            options,
            hooks: channel.hooks,
            shared: None,
        });
    }
    share_ports(&mut planned, values("listen"));
    refuse_shared("--log", planned.iter().filter_map(|c| c.options.log.as_ref()))?;
    refuse_shared(
        "--state-dir",
        planned.iter().filter_map(|c| c.options.state_dir.as_ref()),
    )?;
    Ok(planned)
}

/// Canais com o mesmo endereço de escuta dividem a porta. A ordem é a de `--listen` (o primeiro recebe a conexão que
/// nenhum reconhece); um canal na porta do manifesto vem depois dos dados por `--listen`.
fn share_ports(planned: &mut [Planned], given: &[String]) {
    let mut order: Vec<&str> = given.iter().filter_map(|value| split_channel(value).0).collect();
    order.extend(planned.iter().map(|channel| channel.name));
    let rank = |name: &str| order.iter().position(|given| *given == name).unwrap_or(usize::MAX);
    let mut by_address: BTreeMap<SocketAddr, Vec<&'static str>> = BTreeMap::new();
    for channel in planned.iter() {
        // Porta 0 é "qualquer porta livre": cada canal ganha a sua, nada se divide.
        if let Some(address) = channel.options.listen.filter(|address| address.port() != 0) {
            by_address.entry(address).or_default().push(channel.name);
        }
    }
    for (address, mut names) in by_address {
        if names.len() < 2 {
            continue;
        }
        names.sort_by_key(|name| rank(name));
        let port = SharedPort::new(address, names.clone());
        for channel in planned.iter_mut().filter(|channel| names.contains(&channel.name)) {
            channel.shared = Some(Arc::clone(&port));
        }
    }
}

/// Um canal até o fim.
async fn serve(channel: Planned, stop: watch::Receiver<bool>) -> Result<(), CliError> {
    let name = channel.name;
    let shared = channel.shared.clone();
    let ended = serve_channel(channel, stop).await;
    // A porta dividida deixa de esperar por este canal (inclusive o que falhou antes de entrar).
    if let Some(port) = shared {
        port.leave(name).await;
    }
    ended
}

async fn serve_channel(channel: Planned, stop: watch::Receiver<bool>) -> Result<(), CliError> {
    // O cliente UDP não tem aviso de parada no laço dele.
    let udp_client =
        channel.options.connect.is_some() && channel.sources.spec.spec()?.protocol.transport == Transport::Udp;
    let served = Served {
        name: channel.name,
        stop,
        shared: channel.shared,
    };
    let running = run_labeled(&channel.sources, &channel.options, channel.hooks, Some(served.clone()));
    if !udp_client {
        return running.await;
    }
    tokio::select! {
        ended = running => ended,
        () = stopped(Some(served)) => Ok(()),
    }
}

/// Roda todos até o fim; a falha de um não para os outros, e o Ctrl-C para todos. Devolve as falhas, na ordem dos
/// canais.
async fn supervise(planned: Vec<Planned>) -> Vec<(&'static str, CliError)> {
    let mut tasks = JoinSet::new();
    let mut running = HashMap::new();
    let (stop, stopping) = watch::channel(false);
    for (index, channel) in planned.into_iter().enumerate() {
        let name = channel.name;
        let task = tasks.spawn(serve(channel, stopping.clone()));
        running.insert(task.id(), (index, name));
    }
    let mut failures = Vec::new();
    let interrupt = ctrl_c();
    tokio::pin!(interrupt);
    let mut interrupted = false;
    loop {
        let joined = tokio::select! {
            joined = tasks.join_next_with_id() => joined,
            () = &mut interrupt, if !interrupted => {
                interrupted = true;
                stop.send_replace(true);
                continue;
            }
        };
        let Some(joined) = joined else { break };
        let (id, outcome) = match joined {
            Ok((id, outcome)) => (id, outcome),
            // Um pânico fica contido no canal em que aconteceu.
            Err(err) => (err.id(), Err(CliError::failure(err.to_string()))),
        };
        let Some((index, name)) = running.remove(&id) else {
            continue;
        };
        if let Err(err) = outcome {
            if !tasks.is_empty() {
                eprintln!("channel `{name}` stopped: {err}; the other channels keep running");
            }
            failures.push((index, name, err));
        }
    }
    failures.sort_by_key(|(index, ..)| *index);
    failures.into_iter().map(|(_, name, err)| (name, err)).collect()
}

/// A execução do executável de vários canais: lê `argv`, serve os canais embutidos (ou o de `--channel`) e devolve o
/// código de saída. Sem `--listen`/`--connect`, cada canal escuta em `127.0.0.1` na porta dele no manifesto. Precisa de
/// um runtime do tokio com rede, tempo e sinais.
pub async fn run_channels<I, T>(
    name: &'static str,
    manifest: &'static str,
    channels: Vec<BuiltInChannel>,
    argv: I,
) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let parsed = match parse(name, argv) {
        Ok(parsed) => parsed,
        Err(err) => {
            // `--help` e `--version` chegam por aqui, com código 0.
            let code = u8::try_from(err.exit_code()).unwrap_or(EXIT_USAGE);
            return match err.print() {
                Ok(()) => ExitCode::from(code),
                Err(_) => ExitCode::FAILURE,
            };
        }
    };
    let planned = match plan(manifest, channels, parsed) {
        Ok(planned) => planned,
        Err(err) => {
            eprintln!("error: {err}");
            return err.exit_code();
        }
    };
    let failures = supervise(planned).await;
    for (channel, err) in &failures {
        eprintln!("error: channel `{channel}`: {err}");
    }
    match failures.first() {
        None => ExitCode::SUCCESS,
        // Só erro de uso quando todas as falhas o são.
        Some((_, first)) if failures.iter().all(|(_, err)| err.code() == EXIT_USAGE) => first.exit_code(),
        Some(_) => ExitCode::FAILURE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MANIFEST: &str = "id = \"target-01\"\n\
        [[channel]]\nname = \"bus\"\nrole = \"server\"\ntransport = \"tcp\"\nport = 7600\nexpected_level = \"N1\"\n\
        [[channel]]\nname = \"mgmt\"\nrole = \"server\"\ntransport = \"udp\"\nport = 7601\nexpected_level = \"N1\"\n";

    fn planned(args: &[&str]) -> Result<Vec<Planned>, CliError> {
        let channel = |name| BuiltInChannel {
            name,
            spec: "{}",
            recording: "",
            hooks: None,
        };
        let argv = std::iter::once("device").chain(args.iter().copied());
        let parsed = parse("device", argv).expect("opções válidas para o clap");
        plan(MANIFEST, vec![channel("bus"), channel("mgmt")], parsed)
    }

    fn refused(args: &[&str]) -> String {
        match planned(args) {
            Ok(_) => panic!("{args:?} foi aceito"),
            Err(err) => {
                assert_eq!(err.code(), EXIT_USAGE, "{err}");
                err.to_string()
            }
        }
    }

    fn listens(channels: &[Planned]) -> Vec<(&str, Option<String>)> {
        channels
            .iter()
            .map(|c| (c.name, c.options.listen.map(|a| a.to_string())))
            .collect()
    }

    #[test]
    fn given_no_address_when_planning_then_each_channel_listens_on_its_manifest_port() {
        let channels = planned(&[]).expect("plano");
        assert_eq!(
            listens(&channels),
            [
                ("bus", Some("127.0.0.1:7600".to_owned())),
                ("mgmt", Some("127.0.0.1:7601".to_owned()))
            ]
        );
    }

    #[test]
    fn given_listen_for_one_channel_when_planning_then_only_that_one_moves() {
        let channels = planned(&["--listen", "mgmt=127.0.0.1:0"]).expect("plano");
        assert_eq!(channels[0].options.listen.map(|a| a.port()), Some(7600));
        assert_eq!(channels[1].options.listen.map(|a| a.port()), Some(0));
    }

    #[test]
    fn given_channel_when_planning_then_only_it_is_served_and_plain_values_are_its_own() {
        let channels = planned(&["--channel", "mgmt", "--listen", "127.0.0.1:0", "--log", "m.jsonl"]).expect("plano");
        assert_eq!(listens(&channels), [("mgmt", Some("127.0.0.1:0".to_owned()))]);
        assert_eq!(channels[0].options.log, Some(PathBuf::from("m.jsonl")));
        assert_eq!(channels[0].options.target.channel, None);
    }

    #[test]
    fn given_a_common_state_dir_when_serving_one_channel_then_it_keeps_the_folder_it_has_with_all() {
        let channels = planned(&["--channel", "mgmt", "--state-dir", "state"]).expect("plano");
        assert_eq!(channels[0].options.state_dir, Some(PathBuf::from("state/mgmt")));
        let own = planned(&["--channel", "mgmt", "--state-dir", "mgmt=own"]).expect("plano");
        assert_eq!(own[0].options.state_dir, Some(PathBuf::from("own")));
    }

    #[test]
    fn given_per_channel_files_when_planning_then_each_channel_gets_its_own() {
        let channels =
            planned(&["--log", "bus=b.jsonl", "--log", "mgmt=m.jsonl", "--state-dir", "state"]).expect("plano");
        let got: Vec<_> = channels
            .iter()
            .map(|c| (c.options.log.clone(), c.options.state_dir.clone()))
            .collect();
        assert_eq!(
            got,
            [
                (Some(PathBuf::from("b.jsonl")), Some(PathBuf::from("state/bus"))),
                (Some(PathBuf::from("m.jsonl")), Some(PathBuf::from("state/mgmt")))
            ]
        );
    }

    #[test]
    fn given_listen_and_connect_on_different_channels_when_planning_then_both_apply() {
        let channels = planned(&["--connect", "bus=127.0.0.1:9", "--listen", "mgmt=127.0.0.1:0"]).expect("plano");
        assert!(channels[0].options.listen.is_none() && channels[0].options.connect.is_some());
        assert!(channels[1].options.connect.is_none() && channels[1].options.listen.is_some());
    }

    #[test]
    fn given_an_ambiguous_or_clashing_value_when_planning_then_it_is_a_usage_error() {
        assert!(refused(&["--log", "x.jsonl"]).contains("<channel>="));
        assert!(refused(&["--log", "other=x.jsonl"]).contains("no channel `other`"));
        assert!(refused(&["--log", "bus=x", "--log", "mgmt=./x"]).contains("cannot share"));
        assert!(refused(&["--channel", "bus", "--log", "bus=x", "--log", "y"]).contains("twice"));
        assert!(refused(&["--log", "bus=x", "--log", "bus=y"]).contains("twice"));
        assert!(refused(&["--channel", "other"]).contains("channels: bus, mgmt"));
        assert!(refused(&["--filter", "port=1"]).contains("--filter"));
        assert!(refused(&["--recording", "x.pcap"]).contains("--channel"));
        assert!(refused(&["--channel", "bus", "--log", "mgmt=x"]).contains("no channel `mgmt`"));
    }

    #[test]
    fn given_a_recording_file_when_planning_then_the_channel_reads_it_and_no_address_is_assumed() {
        let channels = planned(&["--channel", "bus", "--recording", "x.pcap"]).expect("plano");
        assert_eq!(channels[0].options.target.channel.as_deref(), Some("bus"));
        assert_eq!(listens(&channels), [("bus", None)]);
        assert_eq!(channels[0].sources.recording, Source::File(PathBuf::from("x.pcap")));
    }

    #[test]
    fn given_two_channels_on_one_address_when_planning_then_they_share_it_in_listen_order() {
        let channels = planned(&["--listen", "mgmt=127.0.0.1:7700", "--listen", "bus=127.0.0.1:7700"]).expect("plano");
        let port = channels[0].shared.as_ref().expect("porta dividida");
        assert!(Arc::ptr_eq(port, channels[1].shared.as_ref().expect("a mesma porta")));
        assert_eq!(port.channels(), ["mgmt", "bus"]);
        let apart = planned(&["--listen", "mgmt=127.0.0.1:7700"]).expect("plano");
        assert!(apart.iter().all(|channel| channel.shared.is_none()));
        let any = planned(&["--listen", "mgmt=127.0.0.1:0", "--listen", "bus=127.0.0.1:0"]).expect("plano");
        assert!(any.iter().all(|channel| channel.shared.is_none()));
    }

    mod shared_port {
        use std::time::Duration;

        use camazotz_spec::{
            Confidence, DeviceRole, Direction, Endianness, Field, MessageRole, MessageType, Protocol, SemanticClass,
            Spec, Transport,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;
        use tokio::time::timeout;

        use super::super::*;

        const WAIT: Duration = Duration::from_secs(5);

        fn constant(name: &str, offset: usize, bytes: &[u8]) -> Field {
            Field {
                name: name.to_owned(),
                offset,
                width: bytes.len(),
                endianness: Endianness::Big,
                semantics: SemanticClass::Constant { value: bytes.to_vec() },
                confidence: Confidence::new(1.0).unwrap(),
                evidence: Vec::new(),
                rule: None,
                delimiter: None,
                width_from: None,
            }
        }

        fn message(id: &str, role: MessageRole, responds_to: Option<&str>, bytes: &[u8]) -> MessageType {
            MessageType {
                id: id.to_owned(),
                opcode: None,
                direction: match role {
                    MessageRole::Request => Direction::ClientToDevice,
                    _ => Direction::DeviceToClient,
                },
                role,
                responds_to: responds_to.map(str::to_owned),
                responds_to_also: Vec::new(),
                answered_opcodes: Vec::new(),
                type_key: None,
                fidelity: None,
                segmentation: None,
                initiative: None,
                fields: vec![constant("op", 0, &bytes[..1]), constant("arg", 1, &bytes[1..])],
            }
        }

        /// Canal sintético: o pedido `request` (2 bytes) recebe `response`.
        fn channel(name: &'static str, request: &[u8], response: &[u8]) -> BuiltInChannel {
            let mut spec = Spec::new(Protocol {
                name: "target-01".to_owned(),
                transport: Transport::Tcp,
                device_role: DeviceRole::Server,
                port: None,
                decryption: None,
            });
            spec.messages = vec![
                message("ask", MessageRole::Request, None, request),
                message("answer", MessageRole::Response, Some("ask"), response),
            ];
            let hex = |bytes: &[u8]| bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
            let recording = format!(
                "{{\"direction\":\"client_to_device\",\"hex\":\"{}\"}}\n\
                 {{\"direction\":\"device_to_client\",\"hex\":\"{}\"}}\n",
                hex(request),
                hex(response)
            );
            BuiltInChannel {
                name,
                spec: Box::leak(serde_json::to_string(&spec).unwrap().into_boxed_str()),
                recording: Box::leak(recording.into_boxed_str()),
                hooks: None,
            }
        }

        /// Duas portas livres seguidas: a base e a da segunda instância.
        fn free_ports() -> u16 {
            for _ in 0..50 {
                let first = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let port = first.local_addr().unwrap().port();
                if port < u16::MAX && std::net::TcpListener::bind(("127.0.0.1", port + 1)).is_ok() {
                    return port;
                }
            }
            panic!("no two free ports in a row");
        }

        async fn connect(port: u16) -> TcpStream {
            for _ in 0..100 {
                if let Ok(stream) = TcpStream::connect(("127.0.0.1", port)).await {
                    return stream;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            panic!("nothing listens on {port}");
        }

        async fn ask(port: u16, request: &[u8]) -> Vec<u8> {
            let mut stream = connect(port).await;
            stream.write_all(request).await.unwrap();
            let mut reply = [0u8; 2];
            timeout(WAIT, stream.read_exact(&mut reply)).await.unwrap().unwrap();
            reply.to_vec()
        }

        #[tokio::test]
        async fn given_two_channels_on_one_port_when_clients_connect_then_each_reaches_its_channel() {
            let port = free_ports();
            let dir = std::env::temp_dir().join(format!("camazotz-shared-port-{port}"));
            std::fs::create_dir_all(&dir).unwrap();
            let log_b = dir.join("b.jsonl");
            let address = format!("127.0.0.1:{port}");
            let argv = vec![
                "device".to_owned(),
                "--listen".to_owned(),
                format!("b={address}"),
                "--listen".to_owned(),
                format!("a={address}"),
                "--log".to_owned(),
                format!("a={}", dir.join("a.jsonl").display()),
                "--log".to_owned(),
                format!("b={}", log_b.display()),
                "--instances".to_owned(),
                "2".to_owned(),
            ];
            let manifest = "id = \"target-01\"\n\
                [[channel]]\nname = \"a\"\nrole = \"server\"\ntransport = \"tcp\"\nport = 7600\nexpected_level = \"N1\"\n\
                [[channel]]\nname = \"b\"\nrole = \"server\"\ntransport = \"tcp\"\nport = 7601\nexpected_level = \"N1\"\n";
            let channels = vec![channel("a", b"A1", b"a!"), channel("b", b"B1", b"b!")];
            let running = tokio::spawn(run_channels("device", manifest, channels, argv));
            // Cada instância tem a própria porta, dividida pelos dois canais.
            for instance_port in [port, port + 1] {
                assert_eq!(ask(instance_port, b"A1").await, b"a!");
                assert_eq!(ask(instance_port, b"B1").await, b"b!");
            }
            // O que nenhum canal reconhece vai para o primeiro dado em `--listen` (b).
            let mut stranger = connect(port).await;
            stranger.write_all(b"Z9").await.unwrap();
            tokio::time::sleep(Duration::from_millis(300)).await;
            drop(stranger);
            tokio::time::sleep(Duration::from_millis(100)).await;
            let log = std::fs::read_to_string(&log_b).unwrap();
            assert!(log.contains("\"hex\":\"5a39\""), "{log}");
            running.abort();
            std::fs::remove_dir_all(&dir).ok();
        }
    }
}
