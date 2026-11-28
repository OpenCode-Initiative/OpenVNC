//! Filtro de rede do central (`allowed_networks`): faixas CIDR IPv4 e IPv6
//! conferidas no accept, antes do TLS.

use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{bail, Result};

/// Faixa CIDR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

/// IPv4 mapeado em IPv6 (`::ffff:a.b.c.d`) vira IPv4.
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

impl Cidr {
    /// Interpreta `10.0.0.0/8`, `fd00::/8` ou um IP sozinho (/32 ou /128).
    pub fn parse(s: &str) -> Result<Self> {
        let s = s.trim();
        let (a, p) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let Ok(addr) = a.parse::<IpAddr>() else {
            bail!("allowed_networks: endereco invalido: {s}");
        };
        let addr = canonical(addr);
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match p {
            None => max,
            Some(p) => match p.parse::<u8>() {
                Ok(n) if n <= max && !p.starts_with('+') => n,
                _ => bail!("allowed_networks: prefixo invalido: {s}"),
            },
        };
        let c = Cidr { addr, prefix };
        // bits de host ligados indicam erro de digitacao (ex.: 10.0.0.1/8)
        if !c.contains(addr) || c.network() != addr {
            bail!("allowed_networks: {s} tem bits de host (use o endereco da rede)");
        }
        Ok(c)
    }

    fn mask(&self) -> u128 {
        let bits = if self.addr.is_ipv4() { 32 } else { 128 };
        if self.prefix == 0 {
            0
        } else {
            (u128::MAX << (bits - self.prefix as u32)) & (u128::MAX >> (128 - bits))
        }
    }

    fn network(&self) -> IpAddr {
        match self.addr {
            IpAddr::V4(v) => IpAddr::V4((u32::from(v) & self.mask() as u32).into()),
            IpAddr::V6(v) => IpAddr::V6((u128::from(v) & self.mask()).into()),
        }
    }

    /// `ip` esta na faixa?
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, canonical(ip)) {
            (IpAddr::V4(n), IpAddr::V4(i)) => {
                let m = self.mask() as u32;
                u32::from(n) & m == u32::from(i) & m
            }
            (IpAddr::V6(n), IpAddr::V6(i)) => {
                let m = self.mask();
                u128::from(n) & m == u128::from(i) & m
            }
            _ => false,
        }
    }
}

/// Lista de faixas. Vazia: aceita todos.
#[derive(Debug, Clone, Default)]
pub struct Networks(Vec<Cidr>);

impl Networks {
    /// Valida a lista inteira.
    pub fn parse(list: &[String]) -> Result<Self> {
        list.iter()
            .map(|s| Cidr::parse(s))
            .collect::<Result<Vec<_>>>()
            .map(Networks)
    }

    /// IP permitido?
    pub fn allows(&self, ip: IpAddr) -> bool {
        self.0.is_empty() || self.0.iter().any(|c| c.contains(ip))
    }
}

/// Limite de registros de conexoes recusadas (para nao inundar o log).
pub struct DenyLog {
    per_window: u32,
    window: Duration,
    state: Mutex<(Instant, u32, u64)>,
}

/// O que fazer com uma recusa.
#[derive(Debug, PartialEq, Eq)]
pub enum DenyNote {
    /// Registrar normalmente.
    Log,
    /// Registrar o resumo das recusas suprimidas na janela anterior.
    LogWithSuppressed(u64),
    /// Nao registrar (limite da janela atingido).
    Skip,
}

impl DenyLog {
    /// `per_window` registros a cada `window`.
    pub fn new(per_window: u32, window: Duration) -> Self {
        Self {
            per_window,
            window,
            state: Mutex::new((Instant::now(), 0, 0)),
        }
    }

    /// Conta uma recusa.
    pub fn note(&self) -> DenyNote {
        self.note_at(Instant::now())
    }

    fn note_at(&self, now: Instant) -> DenyNote {
        let mut g = self.state.lock().unwrap();
        let (start, count, suppressed) = &mut *g;
        if now.duration_since(*start) >= self.window {
            let s = *suppressed;
            *start = now;
            *count = 1;
            *suppressed = 0;
            return if s > 0 {
                DenyNote::LogWithSuppressed(s)
            } else {
                DenyNote::Log
            };
        }
        if *count < self.per_window {
            *count += 1;
            DenyNote::Log
        } else {
            *suppressed += 1;
            DenyNote::Skip
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn cidr_ipv4_e_ipv6() {
        let n = Networks::parse(&[
            "10.0.0.0/8".into(),
            "192.168.1.7".into(),
            "fd00::/8".into(),
            "0.0.0.0/0".into(),
        ])
        .unwrap();
        assert!(n.allows(ip("1.2.3.4")));
        let n = Networks::parse(&["10.0.0.0/8".into(), "fd00::/8".into(), "192.168.1.7".into()])
            .unwrap();
        assert!(n.allows(ip("10.255.1.2")));
        assert!(n.allows(ip("::ffff:10.1.2.3")));
        assert!(n.allows(ip("fd12::1")));
        assert!(n.allows(ip("192.168.1.7")));
        assert!(!n.allows(ip("192.168.1.8")));
        assert!(!n.allows(ip("11.0.0.1")));
        assert!(!n.allows(ip("fe80::1")));
        assert!(!n.allows(ip("::1")));
        assert!(Networks::default().allows(ip("8.8.8.8")));
        let all6 = Networks::parse(&["::/0".into()]).unwrap();
        assert!(all6.allows(ip("2001:db8::1")) && !all6.allows(ip("1.1.1.1")));
    }

    #[test]
    fn cidr_invalido_e_recusado() {
        for s in [
            "10.0.0.0/33",
            "10.0.0.1/8",
            "abc",
            "10.0.0.0/",
            "10.0.0.0/+8",
            "fd00::/129",
            "",
        ] {
            assert!(Cidr::parse(s).is_err(), "{s}");
        }
        assert!(Cidr::parse("::ffff:10.0.0.0/8").is_ok());
    }

    #[test]
    fn limite_do_log() {
        let d = DenyLog::new(2, Duration::from_secs(60));
        let t = Instant::now();
        assert_eq!(d.note_at(t), DenyNote::Log);
        assert_eq!(d.note_at(t), DenyNote::Log);
        assert_eq!(d.note_at(t), DenyNote::Skip);
        assert_eq!(d.note_at(t), DenyNote::Skip);
        assert_eq!(
            d.note_at(t + Duration::from_secs(61)),
            DenyNote::LogWithSuppressed(2)
        );
    }
}
