//! Checks SSH, TLS and IPsec servers against the NSA advisory "Immediate Actions to
//! Push Toward Post-Quantum" (PP-26-4956, December 2026).

mod advice;
mod cert;
mod client;
mod ike;
mod login;
mod net;
mod policy;
mod report;
mod ssh;
#[cfg(test)]
mod tests;
mod tls;

use net::Limits;
use policy::{Report, Status};
use report::Refused;
use std::collections::HashSet;
use std::io::{IsTerminal, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::process::exit;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The same link is in USAGE.
const ADVISORY: &str = "https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF";

const USAGE: &str = "usage: kexcheck [flags] target...

Checks whether SSH, TLS and IPsec servers follow the NSA cybersecurity advisory
\"Immediate Actions to Push Toward Post-Quantum\" (PP-26-4956, December 2026):
https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF

A target is host, host:port, or scheme://host[:port] with scheme ssh, tls,
https, smtp, imap, pop3, ftp (these four switch to TLS after connecting) or ike
(an IPsec VPN with IKEv2). A bare host is scanned as SSH on 22 and TLS on 443.

A network such as 192.168.1.0/24, ssh://192.168.1.0/24 or
tls://192.168.1.0:8443/24 gives one line for each server that answers.
Networks can have up to 4096 addresses (/20).

With -login, write ssh://user@host if the user name differs from yours. It runs
\"uname\" and \"ssh -Q\" there, changes nothing, and ssh itself asks for any
password.

exit status: 0 nothing failed, 1 a recommendation is not met, 2 a scan error

  -f file        read targets from file, one per line (- for stdin)
  -full          print the full report of every server in a network
  -json          print JSON, with every algorithm found (an inventory)
  -login         also log in to SSH servers with your own ssh, to list what they
                 support
  -timeout time  time limit for each connection, like 8s or 500ms (default 8s,
                 and 3.5s for an address of a network to accept one)
";

/// The time an address of a network has to accept a connection. The system
/// asks again after 1 and, at the latest, 3 seconds, so two lost packets are
/// fine, and a sleeping computer has time to wake up.
const SWEEP: Duration = Duration::from_millis(3500);

/// The time between two new addresses. Routers drop packets when hundreds of
/// unknown addresses come at once, and servers would then be missed.
const PACE: Duration = Duration::from_millis(3);

#[derive(Clone, Debug, PartialEq)]
pub struct Target {
    pub scheme: &'static str,
    pub host: String,
    pub port: u16,
    /// The user gave a bare host, not this port.
    pub guessed: bool,
    /// For `-login`; empty when not given.
    pub user: String,
    /// One address of a network, which may well be unused.
    pub range: bool,
}

impl Target {
    /// Turns one argument into the endpoints to scan.
    pub fn parse(arg: &str) -> Result<Vec<Target>, String> {
        let (scheme, rest) = match arg.split_once("://") {
            Some((s, r)) => (Some(s), r),
            None => (None, arg),
        };
        let (rest, path) = rest.split_once('/').unwrap_or((rest, ""));
        // user@host, as typed for ssh
        let (user, rest) = rest.rsplit_once('@').unwrap_or(("", rest));
        let (host, port) = if let Some(r) = rest.strip_prefix('[') {
            let (h, tail) = r.split_once(']').ok_or(format!("{arg:?}: missing ]"))?;
            match tail.strip_prefix(':') {
                None if !tail.is_empty() => return Err(format!("{arg:?}: bad address")),
                p => (h, p),
            }
        } else if rest.parse::<Ipv6Addr>().is_ok() {
            (rest, None)
        } else {
            rest.split_once(':').map_or((rest, None), |(h, p)| (h, Some(p)))
        };
        if host.is_empty() {
            return Err(format!("{arg:?}: no host"));
        }
        let port = match port {
            Some(p) => Some(p.parse::<u16>().map_err(|_| format!("{arg:?}: bad port"))?),
            None => None,
        };
        let guessed = scheme.is_none() && port.is_none();
        let new = |scheme, default| Target {
            scheme,
            host: host.to_string(),
            port: port.unwrap_or(default),
            guessed,
            user: user.to_string(),
            range: false,
        };
        let targets = match (scheme, port) {
            (None, None) => vec![new("ssh", 22), new("tls", 443)],
            _ => vec![match (scheme, port) {
                (Some("ssh"), _) | (None, Some(22 | 2222)) => new("ssh", 22),
                (Some("smtp"), _) | (None, Some(25 | 587)) => new("smtp", 25),
                (Some("imap"), _) | (None, Some(143)) => new("imap", 143),
                (Some("pop3"), _) | (None, Some(110)) => new("pop3", 110),
                (Some("ftp"), _) | (None, Some(21)) => new("ftp", 21),
                (Some("ike"), _) | (None, Some(500 | 4500)) => new("ike", 500),
                (Some("tls" | "https"), _) | (None, _) => new("tls", 443),
                _ => {
                    let known = "use ssh, tls, https, smtp, imap, pop3, ftp or ike";
                    return Err(format!("{arg:?}: unknown scheme ({known})"));
                }
            }],
        };
        // In https://10.0.0.1/24, this is the path of a page.
        let bits = path.parse::<u32>().ok().filter(|_| scheme != Some("https"));
        let is_ip = host.contains(':') || host.parse::<Ipv4Addr>().is_ok();
        let Some(bits) = bits.filter(|_| is_ip) else { return Ok(targets) };
        if targets[0].scheme == "ike" {
            return Err(format!("{arg:?}: networks cannot be scanned for VPNs yet"));
        }
        let addresses = network(host, bits).map_err(|e| format!("{arg:?}: {e}"))?;
        let mut all = Vec::new();
        for ip in addresses {
            let host = ip.to_string();
            all.extend(targets.iter().map(|t| Target {
                host: host.clone(),
                guessed: false,
                range: true,
                ..t.clone()
            }));
        }
        Ok(all)
    }

    fn scan(&self, login: bool, local: bool, timeout: Option<Duration>) -> Report {
        let total = timeout.unwrap_or(Duration::from_secs(8));
        let connect = if self.range { timeout.unwrap_or(SWEEP) } else { total };
        let limits = Limits { connect, total };
        let addr = match self.host.contains(':') {
            true => format!("[{}]:{}", self.host, self.port),
            false => format!("{}:{}", self.host, self.port),
        };
        match self.scheme {
            "ssh" => {
                let user = login.then_some(self.user.as_str());
                ssh::scan(&addr, &self.host, self.port, user, local, limits)
            }
            "tls" => tls::scan(&addr, &self.host, "", limits),
            "ike" => ike::scan(&addr, limits),
            starttls => tls::scan(&addr, &self.host, starttls, limits),
        }
    }
}

/// Lists the addresses of a network, without the two that are not computers:
/// the first one names the network and the last one is for broadcasts.
fn network(host: &str, bits: u32) -> Result<Vec<Ipv4Addr>, &'static str> {
    let ip = host.parse::<Ipv4Addr>().map_err(|_| "only IPv4 networks can be scanned")?;
    match bits {
        20..=32 => {}
        0..=19 => return Err("too large, the limit is /20 (4096 addresses)"),
        _ => return Err("bad network size, use /20 to /32"),
    }
    let size = 1u32 << (32 - bits);
    let first = u32::from(ip) & !(size - 1);
    let skip = u32::from(size > 2);
    Ok((skip..size - skip).map(|i| Ipv4Addr::from(first + i)).collect())
}

fn parse_duration(s: &str) -> Option<Duration> {
    let (number, unit) = match s.strip_suffix("ms") {
        Some(n) => (n, 0.001),
        None => (s.strip_suffix('s').unwrap_or(s), 1.0),
    };
    let d = Duration::try_from_secs_f64(number.parse::<f64>().ok()? * unit).ok()?;
    (!d.is_zero()).then_some(d)
}

/// Bare hosts are tried as SSH and TLS. When only one of the two ports is
/// closed, that is not an error.
pub fn excuse_closed_ports(targets: &[Target], reports: &mut [Report]) {
    let mut i = 0;
    while i + 1 < targets.len() {
        if !targets[i].guessed {
            i += 1;
            continue;
        }
        if reports[i].closed != reports[i + 1].closed {
            let r = &mut reports[if reports[i].closed { i } else { i + 1 }];
            r.error.clear();
            r.note = format!("no {} service on this port, skipped", r.protocol.to_uppercase());
        }
        i += 2; // guessed targets come in pairs
    }
}

/// Finds the computers of a network that are on but refused every port that was
/// tried. Their servers may use other ports.
pub fn refused(targets: &[Target], reports: &[Report]) -> Refused {
    let all = || targets.iter().zip(reports);
    let answered: HashSet<&str> =
        all().filter(|(_, r)| !r.silent).map(|(t, _)| t.host.as_str()).collect();
    let mut found = Refused::default();
    for (t, r) in all().filter(|(t, _)| t.range) {
        if !found.ports.contains(&t.port) {
            found.ports.push(t.port);
        }
        // The ports of an address come one after the other.
        if r.closed && !answered.contains(t.host.as_str()) && found.hosts.last() != Some(&t.host) {
            found.hosts.push(t.host.clone());
        }
    }
    found
}

/// Keeps server-supplied text from writing control codes to the terminal.
fn clean(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { '?' } else { c }).collect()
}

fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("kexcheck: {msg}");
    exit(2)
}

fn login_failed(r: &Report) -> bool {
    r.login.as_ref().is_some_and(|l| !l.error.is_empty())
}

fn main() {
    let (mut names, mut timeout) = (Vec::new(), None);
    let (mut json, mut login, mut full) = (false, false, false);
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if !arg.starts_with('-') {
            names.push(arg);
            continue;
        }
        let flag = arg.trim_start_matches('-');
        let (flag, inline) = match flag.split_once('=') {
            Some((f, v)) => (f, Some(v.to_string())),
            None => (flag, None),
        };
        let mut value = || {
            inline
                .clone()
                .or_else(|| args.next())
                .unwrap_or_else(|| fail(format!("{arg} needs a value")))
        };
        match flag {
            "json" => json = true,
            "login" => login = true,
            "full" => full = true,
            "timeout" => {
                let v = value();
                let d = parse_duration(&v);
                timeout = Some(d.unwrap_or_else(|| fail(format!("bad timeout {v:?}"))));
            }
            "f" => {
                let path = value();
                let mut text = String::new();
                let read = match path.as_str() {
                    "-" => std::io::stdin().read_to_string(&mut text).map(|_| ()),
                    _ => std::fs::read_to_string(&path).map(|t| text = t),
                };
                read.unwrap_or_else(|e| fail(format!("{path}: {e}")));
                for line in text.lines() {
                    let line = line.split('#').next().unwrap_or_default();
                    names.extend(line.split_whitespace().map(String::from));
                }
            }
            "h" | "help" => {
                print!("{USAGE}");
                exit(0)
            }
            _ => fail(format!("unknown flag {arg} (see -help)")),
        }
    }
    if names.is_empty() {
        eprint!("{USAGE}");
        exit(2);
    }
    let started = Instant::now();
    let (mut targets, mut networks) = (Vec::new(), Vec::new());
    for n in &names {
        let new = Target::parse(n).unwrap_or_else(|e| fail(e));
        if new[0].range {
            networks.push(n.as_str());
        }
        targets.extend(new);
    }
    if login && !networks.is_empty() {
        fail("-login works with single servers, not with networks");
    }
    let table = !networks.is_empty() && !json && !full;

    // Most addresses of a network never answer, so waiting for them one by one
    // would take minutes. Each worker opens one connection at a time.
    let workers = match networks.is_empty() {
        true => 8,
        false => (net::raise_file_limit() / 2).min(512),
    };
    // The workers take the next target until none is left.
    let queue = Mutex::new(targets.iter().enumerate());
    let done = Mutex::new(Vec::new());
    let turn = Mutex::new(());
    std::thread::scope(|s| {
        for i in 0..targets.len().min(workers) {
            let work = || {
                loop {
                    let Some((i, t)) = queue.lock().unwrap().next() else { break };
                    if t.range {
                        let _turn = turn.lock().unwrap();
                        std::thread::sleep(PACE);
                    }
                    let report = t.scan(login, !table, timeout);
                    done.lock().unwrap().push((i, report));
                }
            };
            // The system may allow fewer threads. The others do the work then.
            if let Err(e) = std::thread::Builder::new().spawn_scoped(s, work)
                && i == 0
            {
                fail(format!("cannot start: {e}"));
            }
        }
    });
    let mut done = done.into_inner().unwrap();
    done.sort_by_key(|d| d.0);
    let mut reports: Vec<Report> = done.into_iter().map(|d| d.1).collect();
    excuse_closed_ports(&targets, &mut reports);
    let refused = refused(&targets, &reports);
    // Unused addresses are no news.
    let mut in_range = targets.iter().map(|t| t.range);
    reports.retain(|r| !(in_range.next() == Some(true) && r.silent));
    if reports.is_empty() {
        let hint = match refused.hosts.is_empty() {
            true => " Is this computer on that network, and allowed to reach it?".into(),
            false => format!("\n{}", refused.render(report::width(), false).trim_end()),
        };
        fail(format!("no server answered in {}.{hint}", networks.join(", ")));
    }

    let mut out = String::new();
    if json {
        // Not part of the JSON.
        eprint!("{}", refused.render(report::width(), false));
        out = serde_json::to_string_pretty(&reports).expect("reports are plain data") + "\n";
    } else {
        let color = std::io::stdout().is_terminal()
            && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty());
        let width = report::width();
        if table {
            let hosts: HashSet<&str> = targets.iter().map(|t| t.host.as_str()).collect();
            let sweep = report::Sweep {
                name: networks.join(", "),
                addresses: hosts.len(),
                ssh: targets.iter().any(|t| t.scheme == "ssh"),
                tls: targets.iter().any(|t| t.scheme != "ssh"),
                time: started.elapsed(),
                refused: &refused,
            };
            out = report::table(&reports, &sweep, width, color);
        }
        let mut explained = false;
        for (i, r) in reports.iter().enumerate().filter(|_| !table) {
            if i > 0 {
                out.push('\n');
            }
            // Once is enough.
            let legend = !explained && report::needs_legend(r);
            explained |= legend;
            out += &report::render(r, width, color, legend);
        }
        if !table {
            out += &refused.render(width, color);
        }
    }
    let _ = std::io::stdout().write_all(out.as_bytes()); // a closed pipe is fine
    exit(if reports.iter().any(|r| !r.error.is_empty() || login_failed(r)) {
        2
    } else {
        reports.iter().any(|r| r.worst() == Status::Fail) as i32
    })
}
