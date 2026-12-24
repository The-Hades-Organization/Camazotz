//! As portas da máquina diante de um plano: quais endereços outro programa já ocupa, se o plano entra na faixa de
//! portas efêmeras do sistema e um primeiro endereço com a frota inteira livre.
//!
//! Uma porta conta como ocupada quando abrir um socket TCP ou UDP nela falha com "endereço em uso"; o socket fecha
//! na hora. Outros erros (IP que não é desta máquina, porta privilegiada) não contam: quem decide é o simulador.

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};

use serde::Serialize;

use crate::catalog::Version;
use crate::error::SimsError;
use crate::run::{self, ChannelPlan, RunConfig, RunStatus};

/// Quantos endereços ocupados a resposta lista; o total vem à parte.
const SHOWN: usize = 20;

/// Acima de tantos endereços no plano, só os primeiros são testados.
const PROBE_LIMIT: u32 = 70_000;

/// A primeira porta que a sugestão considera: abaixo dela ficam os serviços do sistema.
const FIRST_FREE_PORT: u16 = 1024;

/// O passo dos começos redondos que a sugestão prefere.
const ROUND: usize = 1000;

/// Quantos IPs seguintes a sugestão tenta quando a frota não cabe num IP só.
const NEXT_IPS: u32 = 64;

/// Como o plano está diante das portas da máquina.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Availability {
    /// Os primeiros endereços do plano que outro programa já ocupa.
    pub in_use: Vec<SocketAddr>,
    /// Quantos endereços do plano estão ocupados, ao todo.
    pub in_use_count: u32,
    /// A faixa de portas efêmeras do sistema (primeira, última), quando o plano entra nela: conexões de saída podem
    /// tomar portas dessa faixa a qualquer momento.
    pub ephemeral: Option<(u16, u16)>,
    /// Um primeiro endereço com a frota inteira livre, fora da faixa efêmera quando possível; só quando o plano tem
    /// endereço ocupado, conflito com outra frota ou entra na faixa efêmera.
    pub suggestion: Option<SocketAddr>,
}

impl Availability {
    /// Nenhum endereço ocupado.
    pub fn clear(&self) -> bool {
        self.in_use_count == 0
    }

    /// A frase que explica os endereços ocupados e o que fazer, para uma mensagem de erro.
    pub fn explain(&self) -> String {
        let first = self.in_use.first().map(ToString::to_string).unwrap_or_default();
        let fix = match self.suggestion {
            Some(listen) => format!("the whole fleet fits from {listen}: use --listen {listen}"),
            None => "choose another first address or fewer instances".to_owned(),
        };
        format!(
            "{} address(es) of this plan are already in use by other programs on this machine (first: {first}); {fix}",
            self.in_use_count
        )
    }
}

/// Os endereços do plano ocupados por outros programas, a faixa efêmera e, havendo problema, uma sugestão.
pub fn availability(version: &Version, config: &RunConfig, running: &[RunStatus]) -> Result<Availability, SimsError> {
    let planned = run::plan(version, config)?;
    let (in_use, in_use_count) = taken(&planned);
    let range = ephemeral_range();
    let ephemeral = range.filter(|range| enters(&planned, *range));
    let troubled = in_use_count > 0 || ephemeral.is_some() || !run::conflicts(&planned, running).is_empty();
    let suggestion = if troubled {
        suggest(version, config, running, range)
    } else {
        None
    };
    Ok(Availability {
        in_use,
        in_use_count,
        ephemeral,
        suggestion,
    })
}

/// Os primeiros endereços ocupados do plano e quantos são ao todo.
pub fn taken(planned: &[ChannelPlan]) -> (Vec<SocketAddr>, u32) {
    let mut shown = Vec::new();
    let mut count = 0;
    // Canais que dividem as portas repetem o endereço: cada um conta uma vez.
    let unique: std::collections::BTreeSet<SocketAddr> = addresses(planned).take(PROBE_LIMIT as usize).collect();
    for address in unique {
        if busy(address) {
            count += 1;
            if shown.len() < SHOWN {
                shown.push(address);
            }
        }
    }
    (shown, count)
}

/// Um endereço já está em uso por outro programa.
pub fn busy(address: SocketAddr) -> bool {
    let in_use = |result: std::io::Result<()>| matches!(result, Err(err) if err.kind() == ErrorKind::AddrInUse);
    in_use(TcpListener::bind(address).map(drop)) || in_use(UdpSocket::bind(address).map(drop))
}

/// A faixa de portas que o sistema dá às conexões de saída, quando dá para saber.
pub fn ephemeral_range() -> Option<(u16, u16)> {
    let text = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range").ok()?;
    let mut parts = text.split_whitespace().map(|part| part.parse::<u16>().ok());
    Some((parts.next()??, parts.next()??))
}

fn addresses(planned: &[ChannelPlan]) -> impl Iterator<Item = SocketAddr> + '_ {
    planned
        .iter()
        .flat_map(|channel| &channel.segments)
        .filter(|segment| segment.first.port() != 0)
        .flat_map(|segment| {
            let first = u32::from(segment.first.port());
            (first..first + segment.count).map(move |port| SocketAddr::new(segment.first.ip(), port as u16))
        })
}

fn enters(planned: &[ChannelPlan], (low, high): (u16, u16)) -> bool {
    planned
        .iter()
        .flat_map(|channel| &channel.segments)
        .filter(|segment| segment.first.port() != 0)
        .any(|segment| {
            let first = u32::from(segment.first.port());
            let last = first + segment.count.saturating_sub(1);
            first <= u32::from(high) && u32::from(low) <= last
        })
}

/// Um primeiro endereço em que a frota inteira cabe livre: no mesmo IP, a primeira janela de portas livres a partir
/// da porta pedida (fora da faixa efêmera, se possível); se a frota não cabe num IP só, os IPs seguintes.
fn suggest(
    version: &Version,
    config: &RunConfig,
    running: &[RunStatus],
    ephemeral: Option<(u16, u16)>,
) -> Option<SocketAddr> {
    let fits = |listen: SocketAddr| {
        let mut candidate = config.clone();
        candidate.listen = listen;
        let Ok(planned) = run::plan(version, &candidate) else {
            return false;
        };
        run::conflicts(&planned, running).is_empty() && taken(&planned).1 == 0
    };
    if config.listen.port() == 0 {
        return None;
    }
    let span = span(version, config);
    if span <= u32::from(u16::MAX - FIRST_FREE_PORT) {
        let free = free_ports(config.listen.ip(), running);
        let start = config.listen.port();
        let windows = [
            (start, ephemeral),
            (FIRST_FREE_PORT, ephemeral),
            (start, None),
            (FIRST_FREE_PORT, None),
        ];
        for (from, avoid) in windows {
            if let Some(port) = round_window(&free, from, span, avoid).or_else(|| window(&free, from, span, avoid)) {
                let listen = SocketAddr::new(config.listen.ip(), port);
                if fits(listen) {
                    return Some(listen);
                }
            }
        }
    }
    (1..=NEXT_IPS)
        .filter_map(|step| next_ip(config.listen.ip(), step))
        .map(|ip| SocketAddr::new(ip, config.listen.port()))
        .find(|listen| fits(*listen))
}

/// Quantas portas seguidas a frota ocupa no primeiro IP.
fn span(version: &Version, config: &RunConfig) -> u32 {
    let channels = match config.channel_ports {
        run::ChannelPorts::Shared => 1,
        run::ChannelPorts::Separate => version.channels.len().max(1) as u32,
    };
    config.instances.saturating_mul(channels)
}

/// As portas livres de `ip`: nem outro programa nem uma frota em curso nelas.
fn free_ports(ip: IpAddr, running: &[RunStatus]) -> Vec<bool> {
    let mut free = vec![false; usize::from(u16::MAX) + 1];
    for port in FIRST_FREE_PORT..=u16::MAX {
        free[usize::from(port)] = !busy(SocketAddr::new(ip, port));
    }
    for segment in running
        .iter()
        .filter(|status| status.alive)
        .flat_map(|status| &status.record.plan)
        .flat_map(|channel| &channel.segments)
        .filter(|segment| segment.first.ip() == ip || segment.first.ip().is_unspecified() || ip.is_unspecified())
    {
        let first = usize::from(segment.first.port());
        let last = (first + segment.count as usize).min(free.len());
        free[first..last].iter_mut().for_each(|port| *port = false);
    }
    free
}

/// A primeira porta, a partir de `from`, que abre `span` portas livres seguidas sem tocar a faixa `avoid`.
fn window(free: &[bool], from: u16, span: u32, avoid: Option<(u16, u16)>) -> Option<u16> {
    let span = span as usize;
    let mut run = 0;
    for (port, open) in free.iter().enumerate().skip(usize::from(from)) {
        let avoided = avoid.is_some_and(|(low, high)| (usize::from(low)..=usize::from(high)).contains(&port));
        if *open && !avoided {
            run += 1;
            if run == span {
                return u16::try_from(port + 1 - span).ok();
            }
        } else {
            run = 0;
        }
    }
    None
}

/// Como `window`, mas só começos redondos (múltiplos de `ROUND`), mais fáceis de ler e de lembrar.
fn round_window(free: &[bool], from: u16, span: u32, avoid: Option<(u16, u16)>) -> Option<u16> {
    let first = usize::from(from).div_ceil(ROUND) * ROUND;
    (first..free.len()).step_by(ROUND).find_map(|start| {
        let end = start.checked_add(span as usize)?;
        let range = free.get(start..end)?;
        let avoided = avoid.is_some_and(|(low, high)| start <= usize::from(high) && usize::from(low) < end);
        (!avoided && range.iter().all(|open| *open))
            .then(|| u16::try_from(start).ok())
            .flatten()
    })
}

fn next_ip(ip: IpAddr, step: u32) -> Option<IpAddr> {
    match ip {
        IpAddr::V4(v4) if !v4.is_unspecified() => u32::from(v4)
            .checked_add(step)
            .map(|next| IpAddr::V4(Ipv4Addr::from(next))),
        IpAddr::V6(v6) if !v6.is_unspecified() => u128::from(v6)
            .checked_add(u128::from(step))
            .map(|next| IpAddr::V6(Ipv6Addr::from(next))),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};

    use super::*;
    use crate::run::PlannedSegment;

    fn plan_from(listen: SocketAddr, count: u32) -> Vec<ChannelPlan> {
        vec![ChannelPlan {
            channel: None,
            base: listen,
            segments: vec![PlannedSegment { first: listen, count }],
        }]
    }

    /// Com esta variável, `hold_a_port` ocupa uma porta; sem ela, não faz nada.
    const HOLD_ENV: &str = "ZOTZ_TEST_HOLD_PORT";
    const HELD: &str = "holding ";

    /// O outro programa de `given_a_port_held_by_another_program...`, que roda este teste num processo à parte: ocupa
    /// uma porta, diz qual é e a solta quando a entrada padrão fecha.
    #[test]
    fn hold_a_port() {
        if std::env::var_os(HOLD_ENV).is_none() {
            return;
        }
        let holder = TcpListener::bind("127.0.0.1:0").expect("bind");
        println!("{HELD}{}", holder.local_addr().expect("address"));
        std::io::copy(&mut std::io::stdin(), &mut std::io::sink()).expect("wait for the end of the input");
    }

    /// A porta fica com outro processo, e não com um socket deste: um processo que outro teste crie na mesma hora herda
    /// uma cópia dos sockets daqui até o `exec`, e a porta continuaria ocupada por um instante depois de solta.
    #[test]
    fn given_a_port_held_by_another_program_when_probing_then_it_is_reported_as_in_use() {
        let mut holder = Command::new(std::env::current_exe().expect("this test binary"))
            .args(["--exact", "ports::tests::hold_a_port", "--nocapture"])
            .env(HOLD_ENV, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start the other program");
        let mut lines = BufReader::new(holder.stdout.take().expect("piped output")).lines();
        let held: SocketAddr = lines
            .by_ref()
            .map(|line| line.expect("readable output"))
            .find_map(|line| Some(line.split_once(HELD)?.1.to_owned()))
            .expect("the other program says which port it holds")
            .parse()
            .expect("address");
        let (shown, count) = taken(&plan_from(held, 1));
        assert_eq!((shown, count), (vec![held], 1));
        drop(holder.stdin.take());
        lines.for_each(drop);
        assert!(holder.wait().expect("the other program ends").success());
        assert_eq!(taken(&plan_from(held, 1)).1, 0);
    }

    #[test]
    fn given_free_and_busy_ports_when_looking_for_a_window_then_the_first_long_enough_run_wins() {
        let mut free = vec![true; 100];
        free[12] = false;
        assert_eq!(window(&free, 10, 5, None), Some(13));
        assert_eq!(window(&free, 10, 2, None), Some(10));
        assert_eq!(window(&free, 10, 5, Some((13, 20))), Some(21));
        assert_eq!(window(&free, 90, 20, None), None);
    }

    #[test]
    fn given_free_ports_when_looking_for_a_round_start_then_it_skips_to_the_next_free_thousand() {
        let mut free = vec![true; 5000];
        free[1500] = false;
        assert_eq!(round_window(&free, 1024, 600, None), Some(2000));
        assert_eq!(round_window(&free, 1024, 600, Some((2000, 2999))), Some(3000));
        assert_eq!(round_window(&free, 1024, 4000, None), None);
    }

    #[test]
    fn given_a_plan_inside_the_ephemeral_range_when_checking_then_it_enters_it() {
        let listen: SocketAddr = "127.0.0.1:41000".parse().expect("address");
        assert!(enters(&plan_from(listen, 10_000), (32768, 60999)));
        let low: SocketAddr = "127.0.0.1:20000".parse().expect("address");
        assert!(!enters(&plan_from(low, 10_000), (32768, 60999)));
    }

    #[test]
    fn given_an_address_when_stepping_then_the_next_ips_follow_and_unspecified_has_none() {
        let ip: IpAddr = "127.0.0.1".parse().expect("ip");
        assert_eq!(next_ip(ip, 2), Some("127.0.0.3".parse().expect("ip")));
        assert_eq!(next_ip("0.0.0.0".parse().expect("ip"), 1), None);
    }
}
