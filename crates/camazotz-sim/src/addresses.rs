//! Onde cada instância de uma frota escuta: a porta base mais o índice e, quando as portas acabam, o próximo IP a
//! partir da mesma porta base.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Um trecho da frota num mesmo IP: `count` instâncias nas portas `first_port..first_port + count`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment {
    pub ip: IpAddr,
    pub first_port: u16,
    pub count: u32,
}

/// Por que a frota não cabe a partir do endereço base.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddressError {
    /// As portas acabam e o endereço base escuta em todas as interfaces, que não têm um "próximo IP".
    Unspecified { base: SocketAddr, count: u32 },
    /// Os IPs acabam antes da última instância.
    Exhausted { base: SocketAddr, count: u32 },
}

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unspecified { base, count } => write!(
                f,
                "{count} instances do not fit in the ports from {base} up; listen on a specific address to continue \
                 on the next one"
            ),
            Self::Exhausted { base, count } => {
                write!(f, "{count} instances do not fit in the addresses from {base} up")
            }
        }
    }
}

impl std::error::Error for AddressError {}

/// O plano de endereços de `count` instâncias a partir de `base`. Porta 0 fica 0 em todas (o sistema escolhe cada
/// uma) e não muda de IP.
pub fn segments(base: SocketAddr, count: u32) -> Result<Vec<Segment>, AddressError> {
    if base.port() == 0 || count == 0 {
        return Ok(vec![Segment {
            ip: base.ip(),
            first_port: base.port(),
            count,
        }]);
    }
    let per_ip = per_ip(base);
    let needed = count.div_ceil(per_ip);
    if needed > 1 && base.ip().is_unspecified() {
        return Err(AddressError::Unspecified { base, count });
    }
    let mut plan = Vec::new();
    let mut left = count;
    for step in 0..needed {
        let ip = next_ip(base.ip(), step).ok_or(AddressError::Exhausted { base, count })?;
        let here = left.min(per_ip);
        plan.push(Segment {
            ip,
            first_port: base.port(),
            count: here,
        });
        left -= here;
    }
    Ok(plan)
}

/// O endereço de cada instância, em ordem.
pub fn instance_addresses(base: SocketAddr, count: u32) -> Result<Vec<SocketAddr>, AddressError> {
    Ok(segments(base, count)?
        .into_iter()
        .flat_map(|segment| {
            (0..segment.count).map(move |offset| {
                let port = if segment.first_port == 0 {
                    0
                } else {
                    // O plano só põe num IP as portas que cabem até 65535.
                    segment.first_port + u16::try_from(offset).unwrap_or(u16::MAX)
                };
                SocketAddr::new(segment.ip, port)
            })
        })
        .collect())
}

/// Quantas instâncias cabem num IP a partir da porta base.
fn per_ip(base: SocketAddr) -> u32 {
    u32::from(u16::MAX) - u32::from(base.port()) + 1
}

fn next_ip(ip: IpAddr, step: u32) -> Option<IpAddr> {
    match ip {
        IpAddr::V4(v4) => u32::from(v4)
            .checked_add(step)
            .map(|next| IpAddr::V4(Ipv4Addr::from(next))),
        IpAddr::V6(v6) => u128::from(v6)
            .checked_add(u128::from(step))
            .map(|next| IpAddr::V6(Ipv6Addr::from(next))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn given_a_fleet_that_fits_the_ports_when_planning_then_it_stays_on_one_ip() {
        let plan = segments(address("127.0.0.1:65000"), 536).unwrap();
        assert_eq!(
            plan,
            [Segment {
                ip: "127.0.0.1".parse().unwrap(),
                first_port: 65000,
                count: 536
            }]
        );
    }

    #[test]
    fn given_more_instances_than_ports_when_planning_then_the_rest_moves_to_the_next_ip_from_the_same_port() {
        let addresses = instance_addresses(address("127.0.0.1:65530"), 14).unwrap();
        assert_eq!(addresses[5], address("127.0.0.1:65535"));
        assert_eq!(addresses[6], address("127.0.0.2:65530"));
        assert_eq!(addresses[13], address("127.0.0.3:65531"));
        let plan = segments(address("127.0.0.1:65530"), 14).unwrap();
        assert_eq!(plan.iter().map(|segment| segment.count).collect::<Vec<_>>(), [6, 6, 2]);
    }

    #[test]
    fn given_a_fleet_larger_than_one_ip_when_listening_on_every_interface_then_it_is_refused() {
        let refused = segments(address("0.0.0.0:65535"), 2).unwrap_err();
        assert!(matches!(refused, AddressError::Unspecified { .. }));
        assert!(segments(address("0.0.0.0:65535"), 1).is_ok());
    }

    #[test]
    fn given_the_last_ip_when_the_ports_run_out_then_it_is_refused() {
        let refused = segments(address("255.255.255.255:65535"), 2).unwrap_err();
        assert!(matches!(refused, AddressError::Exhausted { .. }));
    }

    #[test]
    fn given_port_zero_when_planning_then_every_instance_lets_the_system_pick() {
        let addresses = instance_addresses(address("127.0.0.1:0"), 70_000).unwrap();
        assert_eq!(addresses.len(), 70_000);
        assert!(addresses.iter().all(|address| *address == self::address("127.0.0.1:0")));
    }

    #[test]
    fn given_ipv6_when_the_ports_run_out_then_the_next_address_follows() {
        let addresses = instance_addresses(address("[::1]:65535"), 2).unwrap();
        assert_eq!(addresses[1], address("[::2]:65535"));
    }
}
