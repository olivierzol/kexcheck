//! What the server says about itself after logging in with ssh (`-login`).

use crate::client::Method;
use crate::policy::{Report, is_pq_host_key, ssh_kex_is_pq};
use serde::Serialize;
use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

#[derive(Debug, Default, Serialize)]
pub struct Login {
    /// Red Hat systems.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub crypto_policy: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
    /// Post-quantum host key types it supports.
    #[serde(rename = "pqc_host_key_types", skip_serializing_if = "Vec::is_empty")]
    pub host_keys: Vec<String>,
    /// What `uname` prints.
    #[serde(skip)]
    pub system: String,
    /// Key exchange methods, even if turned off.
    #[serde(skip)]
    pub supported: Vec<String>,
}

const MACOS: &str = "macOS";
pub const MACOS_GUESS: &str = "probably macOS";

/// Only reads, and needs no special rights.
const SCRIPT: &str = "sh -c 'PATH=$PATH:/usr/sbin:/sbin; echo kexcheck-system; uname; \
    echo kexcheck-kex; ssh -Q kex; echo kexcheck-key; ssh -Q key; echo kexcheck-policy; update-crypto-policies --show 2>/dev/null; echo kexcheck-end'";

/// One password prompt at a time.
static TURN: Mutex<()> = Mutex::new(());

/// Runs SCRIPT with the user's own ssh, which asks for passwords and checks the
/// host key itself. kexcheck never sees a password or a key.
pub fn login(addr: &str, host: &str, port: u16, user: &str, timeout: Duration) -> Login {
    let failed = |e: String| Login { error: e, ..Default::default() };
    if host.starts_with('-') {
        return failed("bad host name".into()); // must not be taken for an option
    }
    let mut command = Command::new("ssh");
    command.args(["-T", "-x", "-a", "-o", "ClearAllForwardings=yes", "-o", "RemoteCommand=none"]);
    command.args(["-o", &format!("ConnectTimeout={}", timeout.as_secs().max(1))]);
    command.args(["-o", "ServerAliveInterval=15", "-p", &port.to_string()]);
    if !user.is_empty() {
        command.args(["-l", user]);
    }
    command.args(["--", host, SCRIPT]).stdin(Stdio::null()).stdout(Stdio::piped());

    let _turn = TURN.lock().unwrap();
    eprintln!("kexcheck: logging in to {} with ssh", crate::clean(addr));
    let Ok(mut child) = command.spawn() else { return failed("ssh is not available".into()) };
    let mut out = Vec::new();
    let stdout = child.stdout.take().expect("stdout is piped");
    let _ = stdout.take(1 << 16).read_to_end(&mut out);
    let status = child.wait();
    match (Login::parse(&String::from_utf8_lossy(&out)), status) {
        (Ok(l), _) => l,
        (Err(_), Ok(s)) if !s.success() => failed(match s.code() {
            Some(code) => format!("ssh failed: exit status {code}"),
            None => "ssh failed: stopped by a signal".into(),
        }),
        (Err(e), _) => failed(e.into()),
    }
}

fn is_name(s: &str, extra: &str) -> bool {
    s.len() <= 64
        && s.starts_with(|c: char| c.is_ascii_alphanumeric())
        && s.chars().all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}

impl Login {
    /// Keeps only plain names from what the server printed.
    pub fn parse(out: &str) -> Result<Login, &'static str> {
        let (mut l, mut section) = (Login::default(), "");
        for line in out.split('\n').map(str::trim) {
            if line.starts_with("kexcheck-") {
                section = line;
            } else if section == "kexcheck-system" && is_name(line, "._-") {
                l.system = line.into();
            } else if section == "kexcheck-kex" && is_name(line, "@.-") {
                l.supported.push(line.into());
            } else if section == "kexcheck-key" && is_name(line, "@.-") && is_pq_host_key(line) {
                l.host_keys.push(line.into());
            } else if section == "kexcheck-policy" && is_name(line, ":_-") {
                l.crypto_policy = line.into();
            }
        }
        match section {
            "kexcheck-end" if l.supported.is_empty() => Err("the server has no ssh command to ask"),
            "kexcheck-end" => Ok(l),
            _ => Err("the server did not run the command"),
        }
    }
}

impl Report {
    /// The login, if it told which methods the server supports.
    pub fn known_login(&self) -> Option<&Login> {
        self.login.as_ref().filter(|l| l.error.is_empty())
    }

    /// Finds out which system an SSH server runs on. macOS moves some algorithms
    /// to the front (/etc/ssh/crypto/apple.conf), which gives it away even when
    /// KexAlgorithms was changed.
    pub fn find_system(&mut self) {
        let starts = |kind: &str, want: &[&str]| {
            self.algorithms
                .get(kind)
                .is_some_and(|l| l.len() >= want.len() && l.iter().zip(want).all(|(a, b)| a == b))
        };
        let ciphers =
            ["aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com"];
        let macs = ["hmac-sha2-256-etm@openssh.com", "hmac-sha2-256", "umac-64-etm@openssh.com"];
        self.system = match self.known_login() {
            Some(l) if l.system == "Darwin" => MACOS.into(),
            Some(l) if !l.system.is_empty() => l.system.clone(),
            // Linux distributions often add their name to the version.
            _ if self.product.starts_with("SSH-2.0-OpenSSH_")
                && !self.product.contains(' ')
                && starts("cipher", &ciphers)
                && starts("mac", &macs) =>
            {
                MACOS_GUESS.into()
            }
            _ => String::new(),
        };
    }

    pub fn is_mac(&self) -> bool {
        self.system == MACOS || self.system == MACOS_GUESS
    }

    /// Lists the server's post-quantum SSH methods: the ones it offers, then
    /// the ones it has but does not offer.
    pub fn list_ssh_methods(&mut self, offered: &[String]) {
        let supported = self.known_login().map_or(Vec::new(), |l| l.supported.clone());
        let offered = offered.iter().map(|n| (n, "offered"));
        for (n, status) in offered.chain(supported.iter().map(|n| (n, "turned off in settings"))) {
            if ssh_kex_is_pq(n) && !self.methods.iter().any(|m| m.name == *n) {
                self.methods.push(Method { name: n.clone(), status });
            }
        }
    }

    /// Explains the server's side in the report.
    pub fn server_details(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.system == MACOS_GUESS {
            out.push(format!("System: {MACOS_GUESS}, from the order of its algorithms"));
        } else if !self.system.is_empty() {
            out.push(format!("System: {}", self.system));
        }
        if self.methods.is_empty() && self.known_login().is_some() {
            out.push("Its SSH has no post-quantum method.".into());
        }
        let key = "Post-quantum host key:";
        let offered = self.algorithms.get("host_key").map_or(&[][..], |v| v);
        let have: Vec<&str> =
            offered.iter().map(String::as_str).filter(|n| is_pq_host_key(n)).collect();
        match self.known_login() {
            _ if !have.is_empty() => out.push(format!("{key} {}", have.join(", "))),
            Some(l) if l.host_keys.is_empty() => {
                out.push(format!("{key} none, and its ssh does not support any"))
            }
            Some(l) => out.push(format!("{key} none, but it supports {}", l.host_keys.join(", "))),
            None => {}
        }
        match &self.login {
            None if self.protocol == "ssh" && !self.pqc_key_exchange => out.push(
                "To see what it supports, add -login: kexcheck logs in with your ssh.".into(),
            ),
            Some(l) if !l.error.is_empty() => {
                out.push(format!("Login did not work, so this is only what it offers: {}", l.error))
            }
            Some(l) if !l.crypto_policy.is_empty() => {
                out.push(format!("System crypto policy: {}", l.crypto_policy))
            }
            _ => {}
        }
        out
    }
}
