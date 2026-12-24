//! What the SSH client of the computer running the scan would do.

use crate::advice::{Advice, MLKEM_KEX, SNTRUP_KEX, step};
use crate::policy::ssh_kex_is_pq;
use serde::Serialize;
use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock, mpsc};
use std::time::Duration;

/// A key exchange method and what becomes of it with this server.
#[derive(Debug, Serialize)]
pub struct Method {
    pub name: String,
    pub status: &'static str,
}

#[derive(Debug, Default, Serialize)]
pub struct Client {
    /// Empty when there is no method in common.
    pub kex: String,
    pub pqc_key_exchange: bool,
    /// The reason for a classical method.
    #[serde(skip)]
    pub why: &'static str,
    /// Every post-quantum method it has, the preferred ones first.
    #[serde(rename = "pqc_methods")]
    pub methods: Vec<Method>,
    /// Methods in order of preference.
    #[serde(skip)]
    pub wants: Vec<String>,
    /// Every method it has, even if turned off.
    #[serde(skip)]
    pub supported: Vec<String>,
    /// Accepted host key types in order of preference.
    #[serde(skip)]
    pub host_keys: Vec<String>,
}

/// Returns the lines ssh prints, or none if it fails or takes too long.
fn run_ssh(args: &[&str]) -> Vec<String> {
    let mut command = Command::new("ssh");
    command.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    let Ok(mut child) = command.spawn() else { return Vec::new() };
    let mut stdout = child.stdout.take().expect("stdout is piped");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut text = String::new();
        let _ = tx.send(stdout.read_to_string(&mut text).map(|_| text));
    });
    let text = rx.recv_timeout(Duration::from_secs(5));
    if text.is_err() {
        let _ = child.kill();
    }
    match (child.wait(), text) {
        (Ok(status), Ok(Ok(text))) if status.success() => text.lines().map(String::from).collect(),
        _ => Vec::new(),
    }
}

impl Client {
    /// Reads the settings ssh would use for this server. "ssh -G" only prints
    /// them and does not connect. None when there is no usable ssh.
    pub fn local(host: &str, port: u16, server: &[String]) -> Option<Client> {
        if host.starts_with('-') {
            return None; // must not be taken for an option
        }
        // One at a time: a network scan would start hundreds of them.
        static TURN: Mutex<()> = Mutex::new(());
        static KEX: OnceLock<Vec<String>> = OnceLock::new();
        let turn = TURN.lock().unwrap();
        let settings = run_ssh(&["-G", "-p", &port.to_string(), "--", host]);
        let kex = KEX.get_or_init(|| run_ssh(&["-Q", "kex"])).clone();
        drop(turn);
        // Some versions print the name in lower case, others as KexAlgorithms.
        let list = |name: &str| -> Option<Vec<String>> {
            let mut pairs = settings.iter().filter_map(|l| l.split_once(' '));
            let (_, v) = pairs.find(|(k, _)| k.eq_ignore_ascii_case(name))?;
            Some(v.split(',').map(String::from).collect())
        };
        let wants = list("kexalgorithms")?;
        let host_keys = list("hostkeyalgorithms").unwrap_or_default();
        let supported = [kex, wants.clone()].concat();
        let mut c = Client { wants, supported, host_keys, ..Default::default() };
        c.negotiate(server);
        Some(c)
    }

    /// Applies RFC 4253, 7.1: the client's first method that the server also has.
    pub fn negotiate(&mut self, server: &[String]) {
        if let Some(n) = self.wants.iter().find(|n| server.contains(n)) {
            self.kex = n.clone();
            self.pqc_key_exchange = ssh_kex_is_pq(n);
        }
        for n in self.wants.iter().chain(&self.supported) {
            if !ssh_kex_is_pq(n) || self.methods.iter().any(|m| m.name == *n) {
                continue;
            }
            let status = if *n == self.kex {
                "used with this server"
            } else if !self.wants.contains(n) {
                "turned off in settings"
            } else if server.contains(n) {
                "also offered by server"
            } else {
                "not offered by server"
            };
            self.methods.push(Method { name: n.clone(), status });
        }
        let has_pq = |list: &[String]| list.iter().any(|n| ssh_kex_is_pq(n));
        self.why = if self.pqc_key_exchange {
            ""
        } else if !has_pq(&self.supported) {
            "It has no post-quantum method."
        } else if !has_pq(server) {
            "It supports post-quantum methods, but this server offers none."
        } else if !has_pq(&self.wants) {
            "It supports post-quantum methods, but its settings turn them off."
        } else if self.wants.iter().any(|n| ssh_kex_is_pq(n) && server.contains(n)) {
            "It supports post-quantum methods, but asks for a classical one first."
        } else {
            "It has no post-quantum method in common with this server."
        };
    }

    /// Says in plain words how this computer would connect: the result, then
    /// the explanation.
    pub fn summary(&self) -> (&'static str, String) {
        let uses = format!("Its ssh would use {}.", self.kex);
        if self.kex.is_empty() {
            ("cannot connect: no key exchange method in common", self.why.into())
        } else if self.pqc_key_exchange {
            let safe = "Traffic recorded today stays secret even from a future quantum computer.";
            ("can connect with post-quantum key exchange", safe.into())
        } else {
            ("would connect WITHOUT post-quantum key exchange", format!("{uses} {}", self.why))
        }
    }

    /// Suggests a change on this computer when its own settings are part of
    /// why a connection would not be post-quantum.
    pub fn advise(&self) -> Option<Advice> {
        if self.pqc_key_exchange || self.wants.first().is_some_and(|n| ssh_kex_is_pq(n)) {
            return None;
        }
        let pq: Vec<&str> = MLKEM_KEX
            .iter()
            .chain(&[SNTRUP_KEX])
            .copied()
            .filter(|n| self.supported.iter().any(|s| s == n))
            .collect();
        if pq.is_empty() {
            return Some(step(
                "On this computer first: upgrade OpenSSH to 9.9 or later",
                &["Its SSH client has no post-quantum key exchange."],
                &[],
            ));
        }
        Some(step(
            "On this computer first: ask for post-quantum key exchange",
            &[
                "In SSH the client's order wins, and this computer asks for a classical method first.",
                "Put this at the very top of ~/.ssh/config. It cannot lock anyone out, it helps with every",
                "server, and servers without post-quantum support keep working.",
            ],
            &["Host *", &format!("    KexAlgorithms ^{}", pq.join(","))],
        ))
    }
}
