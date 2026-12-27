//! Turns the findings into recommended steps, with settings to copy.

use crate::login::MACOS_GUESS;
use crate::policy::{MLDSA44_KEY, Report, Status, is_pq_host_key};
use serde::Serialize;

/// One recommended step.
#[derive(Debug, Default, Serialize)]
pub struct Advice {
    pub title: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub config: Vec<String>,
    /// How to apply `config`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<Step>,
}

/// One thing to do, with the command that does it.
#[derive(Debug, Serialize)]
pub struct Step {
    pub text: String,
    pub command: String,
}

impl Advice {
    /// Everything else can wait.
    pub fn is_urgent(&self) -> bool {
        self.title.starts_with("Do now") || self.title.starts_with("On this computer first")
    }
}

/// The title for the strict settings. `about` ends up in brackets.
fn fully(r: &Report, about: &str) -> String {
    let title = match r.weak().is_empty() {
        true => "Optional: follow the advisory fully",
        false => "Follow the advisory fully",
    };
    if about.is_empty() { title.into() } else { format!("{title} ({about})") }
}

fn run(text: impl Into<String>, command: impl Into<String>) -> Step {
    Step { text: text.into(), command: command.into() }
}

pub fn step(title: &str, notes: &[&str], config: &[&str]) -> Advice {
    let owned = |l: &[&str]| l.iter().map(|s| s.to_string()).collect();
    Advice { title: title.into(), notes: owned(notes), config: owned(config), steps: Vec::new() }
}

// Only names from these lists end up in suggested settings, so a hostile
// server cannot put its own text into something people copy.
const KEEP_KEX: &[&str] = &[
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group14-sha256",
    "diffie-hellman-group15-sha512",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512",
];
pub const MLKEM_KEX: &[&str] = &[
    "mlkem1024-sha384",
    "mlkem1024nistp384-sha384",
    "mlkem768x25519-sha256",
    "mlkem768nistp256-sha256",
];
/// macOS asks for this one first (/etc/ssh/crypto/apple.conf), and in SSH the
/// client's order wins, so Macs skip post-quantum on servers that offer it.
const MAC_KEX: &str = "ecdh-sha2-nistp256";
pub const SNTRUP_KEX: &str = "sntrup761x25519-sha512@openssh.com";
const NEW_HOST_KEY: &str = "/etc/ssh/ssh_host_ecdsa_p384_key";

/// Returns the names of `list` that the server offers, in list order.
fn known(list: &[&'static str], r: &Report, kind: &str) -> Vec<&'static str> {
    let offered = r.algorithms.get(kind).map_or(&[][..], |v| v);
    list.iter().copied().filter(|n| offered.iter().any(|o| o == n)).collect()
}

fn failed(r: &Report, check: &str) -> bool {
    r.findings.iter().any(|f| f.check == check && f.status == Status::Fail)
}

/// Says nothing when nothing failed.
pub fn advise(r: &Report) -> Vec<Advice> {
    match r.protocol.as_str() {
        "ftp+starttls" => ftp(r),
        _ if r.worst() != Status::Fail => Vec::new(),
        "ssh" => ssh(r),
        "tls" if r.product.starts_with("Apache") => apache(r),
        "tls" => nginx(r),
        "ike" => vpn(r),
        _ => mail(r),
    }
}

/// Reads "SSH-2.0-OpenSSH_9.9p1" as (9, 9).
fn openssh_version(banner: &str) -> Option<(u32, u32)> {
    let (major, rest) = banner.strip_prefix("SSH-2.0-OpenSSH_")?.split_once('.')?;
    let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
    let number = |s: &str| if s.len() <= 3 { s.parse().ok() } else { None };
    Some((number(major)?, number(&rest[..end])?))
}

fn ssh(r: &Report) -> Vec<Advice> {
    let Some(version) = openssh_version(&r.product) else {
        return vec![step(
            "Apply the hints above with your SSH server's own settings",
            &[
                "This does not look like OpenSSH on Unix, so no settings are suggested.",
                "Ask the vendor about ML-KEM key exchange (mlkem768x25519-sha256) first.",
            ],
            &[],
        )];
    };
    let name = format!("OpenSSH {}.{}", version.0, version.1);
    // What this version can use.
    let mut pq: Vec<&str> = match version {
        v if v >= (9, 9) => vec!["mlkem768x25519-sha256", SNTRUP_KEX],
        v if v >= (8, 5) => vec![SNTRUP_KEX],
        _ => vec![],
    };
    if let Some(l) = r.known_login() {
        // Better than a guess from the version.
        let has = |n: &&&str| l.supported.iter().any(|s| s == **n);
        pq = MLKEM_KEX.iter().chain(&[SNTRUP_KEX]).filter(has).copied().collect();
    }

    let macs = !known(&[MAC_KEX], r, "kex").is_empty();
    let mut steps = Vec::new();
    let mut old = false;
    if !r.pqc_key_exchange && pq.is_empty() && version >= (9, 0) {
        // Only known after a login.
        let note =
            format!("{name} normally has one. It may be built without it, or run in FIPS mode.");
        let title = "Do now: find out why this OpenSSH has no post-quantum method";
        steps.push(step(title, &[&note], &[]));
    } else if !r.pqc_key_exchange && pq.is_empty() {
        let note = format!("{name} has no post-quantum key exchange.");
        let device = "On a NAS, a router or another device with its own system, do not replace OpenSSH yourself: update the firmware, or ask the vendor. Until then, turn SSH off when you do not need it.";
        steps.push(step("Do now: upgrade to OpenSSH 9.9 or later", &[&note, device], &[]));
        old = true;
    } else if !r.pqc_key_exchange || macs {
        let mut a = step("Do now: make Macs use post-quantum key exchange", &[], &[]);
        let mut kex = known(MLKEM_KEX, r, "kex");
        kex.extend(known(&["sntrup761x25519-sha512", SNTRUP_KEX], r, "kex"));
        if !r.pqc_key_exchange {
            a.title = "Do now: turn on post-quantum key exchange".into();
            kex = pq.clone();
            if let Some(l) = r.known_login() {
                let note = "The server supports it, but a setting turns it off, probably a KexAlgorithms line";
                if l.crypto_policy.is_empty() {
                    a.notes.push(format!("{note}."));
                } else {
                    a.notes.push(format!("{note} or"));
                    a.notes.push(format!("its system crypto policy, {}.", l.crypto_policy));
                }
            } else if version >= (9, 0) {
                a.notes.push(format!("{name} has it on by default, so something turns it off: a KexAlgorithms line, or"));
                a.notes.push("a system crypto policy (on RHEL, Rocky and Alma: update-crypto-policies --show).".into());
            }
            if version < (9, 9) {
                a.notes.push(
                    "ML-KEM, the standard method, needs OpenSSH 9.9 or later: plan an upgrade."
                        .into(),
                );
            }
        }
        if macs {
            a.notes.push(format!(
                "{MAC_KEX} is left out on purpose: macOS asks for it first, so Macs would"
            ));
            a.notes.push("skip post-quantum. Only clients limited to it, such as Macs in FIPS mode, lose access.".into());
        }
        let first = kex[0];
        let keep = known(KEEP_KEX, r, "kex");
        // Always leave a fallback for older clients.
        kex.extend(if keep.is_empty() { vec!["ecdh-sha2-nistp384"] } else { keep });
        a.config.push(format!("KexAlgorithms {}", kex.join(",")));
        let check = !r.pqc_key_exchange && r.known_login().is_none();
        if check {
            a.steps.extend(on_server(
                r,
                "check that it has the\nmethod. If this prints nothing, update its system first:",
                format!("ssh -Q kex | grep {first}"),
            ));
        }
        a.steps.extend(apply_ssh(r, &a.config, first, check));
        steps.push(a);
    }

    let title = match steps.first() {
        Some(a) if !a.config.is_empty() => fully(r, "replaces the settings above"),
        _ => fully(r, ""),
    };
    let mut strict = step(
        &title,
        &[
            "Clients that support none of these methods can no longer connect.",
            "Clients that saved another type of host key will show a host key warning.",
        ],
        &[],
    );
    if old {
        strict.notes.insert(0, "Not for a NAS, a router or another device with its own system: it manages its SSH settings itself, and these commands could lock you out.".into());
    }
    let mut kex = known(MLKEM_KEX, r, "kex");
    if kex.is_empty() {
        kex.extend(pq.first());
    }
    kex.push("ecdh-sha2-nistp384");
    let first = kex[0];
    strict.config.push(format!("KexAlgorithms {}", kex.join(",")));

    let mut keys = known(&["ssh-mldsa-87", "ecdsa-sha2-nistp384", "rsa-sha2-512"], r, "host_key");
    let bits = r.algorithms.get("rsa_host_key_bits").and_then(|b| b.first()?.parse().ok());
    if bits.unwrap_or(0) < 3072 {
        keys.retain(|k| *k != "rsa-sha2-512");
    }
    let mldsa44 = known(&[MLDSA44_KEY], r, "host_key");
    // Clients that know only classical keys must still get an approved one,
    // unless the server already does without them.
    let offered = r.algorithms.get("host_key").map_or(&[][..], |v| v);
    let others = offered.iter().any(|k| !k.starts_with(MLDSA44_KEY));
    if keys.is_empty() && (others || mldsa44.is_empty()) {
        strict.steps.push(run(
            "No approved host key was found. Create one first:",
            format!("ssh-keygen -t ecdsa -b 384 -N '' -f {NEW_HOST_KEY}"),
        ));
        strict.config.push(format!("HostKey {NEW_HOST_KEY}"));
        if !mldsa44.is_empty() {
            // One HostKey line turns the default keys off.
            strict.config.push(format!("HostKey {MLDSA44_FILE}"));
        }
        keys.push("ecdsa-sha2-nistp384");
    }
    let shadow = (!mldsa44.is_empty()).then(|| {
        run(
            "If you added the post-quantum host key with the steps from kexcheck, remove the\nHostKeyAlgorithms line they may have written, because it would win over the new one:",
            // The sed of macOS wants a suffix for a backup, even if empty.
            format!("sed -i {}'/^HostKeyAlgorithms/d' {HOST_KEY_FILE}", if r.is_mac() { "'' " } else { "" }),
        )
    });
    let keys = [mldsa44, keys].concat();
    strict.config.push(format!("HostKeyAlgorithms {}", keys.join(",")));
    strict.config.push("Ciphers aes256-gcm@openssh.com".into());
    strict.config.push("MACs hmac-sha2-512-etm@openssh.com".into());
    if steps.first().is_some_and(|a| !a.config.is_empty()) {
        let text = match r.is_mac() {
            true => "Write this file instead, then check and log in as above:",
            false => "Write this file instead, then check, reload and log in as above:",
        };
        strict.steps.extend(shadow);
        strict.steps.push(run(text, write_ssh(&strict.config)));
    } else {
        let mut apply = apply_ssh(r, &strict.config, first, false);
        if r.is_mac() {
            strict.steps.insert(0, apply.remove(0)); // become root first
        }
        apply.splice(1..1, shadow);
        strict.steps.extend(apply);
    }
    steps.push(strict);
    if r.system == MACOS_GUESS {
        steps[0].notes.extend([
            "The server looks like a Mac, so the commands are for macOS. If uname does not print Darwin".into(),
            "there, scan it again with -login to get the right ones.".into(),
        ]);
    }
    steps
}

/// The default name.
const MLDSA44_FILE: &str = "/etc/ssh/ssh_host_mldsa44_ed25519_key";
const SSH_FILE: &str = "/etc/ssh/sshd_config.d/00-pqc.conf";
/// Read before SSH_FILE.
const HOST_KEY_FILE: &str = "/etc/ssh/sshd_config.d/00-hostkey.conf";
const ON_SERVER: &str = "Log in to the server as root, keep that session open until the end, and ";

/// The first step on the server. A Mac has no root login, so it takes one more.
fn on_server(r: &Report, text: &str, command: String) -> Vec<Step> {
    if !r.is_mac() {
        return vec![run(format!("{ON_SERVER}{text}"), command)];
    }
    let text = text.replace('\n', " ");
    let root = "Log in to the server with an administrator account and become root. Keep that session open\nuntil the end:";
    vec![run(root, "sudo -s"), run(text[..1].to_uppercase() + &text[1..], command)]
}

/// Puts new sshd settings in use.
fn reload(r: &Report) -> Step {
    if r.is_mac() {
        return run(
            "Check the file. If this prints an error, undo it at once, or new logins will fail. If it prints\nnothing, it is already in use: macOS starts a new sshd for each connection.",
            "sshd -t",
        );
    }
    run("Reload. Open sessions stay connected:", format!("sshd -t && {}", reload_command(r)))
}

fn undo(r: &Report, remove: String) -> Step {
    let command = if r.is_mac() { remove } else { format!("{remove} && {}", reload_command(r)) };
    run("If you cannot log in, undo it from the session you kept open:", command)
}

fn write_ssh(config: &[String]) -> String {
    write_file(config, SSH_FILE)
}

fn write_file(config: &[String], file: &str) -> String {
    format!("printf '%s\\n' '{}' > {file}", config.join("' '"))
}

fn reload_command(r: &Report) -> &'static str {
    let debian = r.product.contains("Debian") || r.product.contains("Ubuntu");
    if debian { "systemctl reload ssh" } else { "systemctl reload sshd" }
}

/// Suggests the post-quantum host key of OpenSSH once a login has shown that
/// the server supports it, and tells how this computer can use it. It is
/// optional, so it does not need a failed check.
pub fn advise_host_key(r: &Report) -> Vec<Advice> {
    let mut out = Vec::new();
    let types = r.algorithms.get("host_key").map_or(&[][..], |v| v);
    let has = |list: &[String], name: &str| list.iter().any(|n| n == name);
    let offered = types.iter().any(|n| is_pq_host_key(n));
    if !offered {
        let supported = r.known_login().is_some_and(|l| has(&l.host_keys, MLDSA44_KEY));
        if !supported || openssh_version(&r.product).is_none() {
            return out;
        }
        let mut a = step(
            "Optional: add a post-quantum host key",
            &[
                "This can wait: a host key only matters while connecting, not for recorded traffic. The new",
                "key goes next to the current ones, so every computer can still connect. If you also apply",
                "settings from above, do that first.",
            ],
            &[],
        );
        let create = format!("ssh-keygen -t mldsa44-ed25519 -N '' -f {MLDSA44_FILE}");
        a.steps = on_server(r, "create the key:", create);
        a.steps.extend([
            run(
                "Make sshd load it, unless it already does:",
                format!(
                    "sshd -T | grep -qi '^hostkey .*mldsa44' || echo 'HostKey {MLDSA44_FILE}' >> {HOST_KEY_FILE}"
                ),
            ),
            run(
                "Allow its type, unless it is already allowed. This keeps the types allowed now:",
                format!(
                    "sshd -T | grep -Eqi '^hostkeyalgorithms .*mldsa44-ed25519(,|$)' || sshd -T | awk 'tolower($1) == \"hostkeyalgorithms\" {{print \"HostKeyAlgorithms {MLDSA44_KEY},\" $2}}' >> {HOST_KEY_FILE}"
                ),
            ),
            run(
                "Check it. This must print a HostKey and a HostKeyAlgorithms line. If not, sshd_config does\nnot include that folder: put the lines of that file at the top of sshd_config instead.",
                "sshd -T | grep -i '^hostkey.*mldsa44'",
            ),
            reload(r),
            run(
                "From a new terminal on your computer, log in to the server, then scan again:",
                format!("kexcheck ssh://{}", r.target),
            ),
            undo(r, format!("rm -f {HOST_KEY_FILE} {MLDSA44_FILE} {MLDSA44_FILE}.pub")),
        ]);
        out.push(a);
    }

    let (Some(c), Some((host, port))) = (&r.client, r.target.rsplit_once(':')) else { return out };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if !has(&c.host_keys, MLDSA44_KEY) || offered && !has(types, MLDSA44_KEY) {
        return out;
    }
    // The client's first type that the server has wins, as for key exchange.
    let first = c.host_keys.iter().find(|n| *n == MLDSA44_KEY || types.contains(n));
    if first.is_some_and(|n| is_pq_host_key(n)) {
        return out;
    }
    let (saved, option) = match port {
        "22" => (host.to_string(), String::new()),
        _ => (format!("'[{host}]:{port}'"), format!("-p {port} ")),
    };
    let title = match offered {
        true => "Optional, on this computer: ask for the post-quantum host key",
        false => "Optional, on this computer, once the server has that key: ask for it",
    };
    let mut a = step(
        title,
        &["In SSH the client's order wins, and this computer asks for the other host keys first."],
        &[],
    );
    a.steps = vec![
        run(
            "Log in once as usual, so that ssh saves the new key. This must then print a line. If it\ndoes not, stop here: ssh would refuse to connect.",
            format!("ssh-keygen -F {saved} | grep {MLDSA44_KEY}"),
        ),
        run(
            "Put this at the very top of ~/.ssh/config, for this server only:",
            format!("Host {host}\n    HostKeyAlgorithms ^{MLDSA44_KEY}"),
        ),
        run(
            format!("Check it. The line must end with {MLDSA44_KEY}:"),
            format!("ssh -v {option}{host} true 2>&1 | grep 'host key algorithm'"),
        ),
    ];
    out.push(a);
    out
}

/// Lists the commands that put config in place. `first` is the key exchange
/// method that must then come first, `started` whether a step on the server
/// comes before.
fn apply_ssh(r: &Report, config: &[String], first: &str, started: bool) -> Vec<Step> {
    const FIRST: &str = "The first value sshd reads wins, hence 00 in the name:";
    let write = write_ssh(config);
    let mut steps = match started {
        true => vec![run(format!("Write the settings file. {FIRST}"), write)],
        false => on_server(r, &format!("write the settings\nfile. {FIRST}"), write),
    };
    steps.extend([
        run(
            format!(
                "Check it. The line must start with {first}. If not, sshd_config does\nnot include that folder: put the settings at the top of sshd_config instead."
            ),
            "sshd -T | grep -i '^kexalgorithms'",
        ),
        reload(r),
        run(
            "From a new terminal on your computer, log in to the server, then scan again:",
            format!("kexcheck ssh://{}", r.target),
        ),
        undo(r, format!("rm {SSH_FILE}")),
    ]);
    steps
}

const CERT_ADVICE: &str = "Reissue the certificate with a P-384 key. With certbot: --key-type ecdsa --elliptic-curve secp384r1";

/// The setting that turns on post-quantum key exchange.
pub const APACHE_GROUPS: &str =
    "SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1:secp384r1";

const PROXY: &str =
    "If a proxy or load balancer in front of Apache handles TLS, change it there instead.";

/// Red Hat systems can turn it on for every program at once.
fn red_hat_policy(r: &Report, about: &str) -> Advice {
    let title = format!("Do now: turn on post-quantum key exchange ({about})");
    let mut a = step(
        &title,
        &[
            "This adds PQ to the system-wide crypto policy. Red Hat has it since RHEL 9.7. Since RHEL 10.1 it is on by default, unless the policy contains NO-PQ.",
            PROXY,
            "Other programs, such as the SSH server, follow the policy too once they restart.",
        ],
        &[],
    );
    a.steps = vec![
        run(
            format!(
                "{ON_SERVER}look at the current policy. Note it down, to be able to undo. If it already ends in :PQ, skip the next step. If it contains NO-PQ, set the same policy without that part instead:"
            ),
            "update-crypto-policies --show",
        ),
        run(
            "Add PQ to it. If this says that the policy is unknown, use the next recommendation instead:",
            "update-crypto-policies --set \"$(update-crypto-policies --show):PQ\"",
        ),
        run("Check and restart Apache:", "httpd -t && systemctl restart httpd"),
        run(
            "Open the site, then scan again from your computer. If nothing changed, use the next recommendation:",
            format!("kexcheck tls://{}", r.target),
        ),
        run(
            "To undo it, set the policy you noted down, here DEFAULT:",
            "update-crypto-policies --set DEFAULT && systemctl restart httpd",
        ),
    ];
    a
}

fn apache(r: &Report) -> Vec<Advice> {
    let (mut dir, mut file, mut test, mut service) =
        ("/etc/httpd", "/etc/httpd/conf.d/pqc.conf", "httpd -t", "httpd");
    let mut notes = vec![PROXY];
    if r.product.contains("Debian") || r.product.contains("Ubuntu") {
        dir = "/etc/apache2";
        file = "/etc/apache2/conf-enabled/pqc.conf";
        test = "apache2ctl -t";
        service = "apache2";
    } else if !r.product.contains("Red Hat") {
        notes.push("The commands are for Red Hat-style systems. On Debian and Ubuntu, use /etc/apache2, its");
        notes.push("conf-enabled folder, apache2ctl -t and the apache2 service.");
    }
    let check = || {
        run(
            format!(
                "{ON_SERVER}check that its\nOpenSSL has the method. If this prints nothing, stop here: it needs OpenSSL 3.5 or\nlater. The check below would still say OK, and Apache would go down at the reload:"
            ),
            "openssl list -tls1_3 -tls-groups | grep -o X25519MLKEM768",
        )
    };
    let find = |names: &str| format!("grep -rniE '^[[:space:]]*SSL({names})' {dir}");
    let apply = || {
        [
            run("Check and reload:", format!("{test} && systemctl reload {service}")),
            run(
                "Open the site, then scan again from your computer. If nothing changed, put the lines inside\nthe <VirtualHost> block of the site instead:",
                format!("kexcheck tls://{}", r.target),
            ),
            run(
                "If Apache stops or the site does not work, undo it:",
                format!("rm {file} && systemctl restart {service}"),
            ),
        ]
    };

    let mut steps = Vec::new();
    if !r.pqc_key_exchange {
        let old = known(&["TLS 1.3"], r, "version").is_empty();
        let mut title = "Do now: turn on post-quantum key exchange and keep the rest (Apache)";
        // The policy cannot help when Apache itself turns TLS 1.3 off.
        if service == "httpd" && !old {
            let about = match r.product.contains("Red Hat") {
                true => "whole system",
                false => "whole system, if it is Red Hat-style",
            };
            steps.push(red_hat_policy(r, about));
            title = "If that is not possible: turn it on in Apache only";
        }
        let mut a = step(title, &notes, &[APACHE_GROUPS]);
        let mut names = "OpenSSLConfCmd";
        if old {
            a.config.insert(0, "SSLProtocol -all +TLSv1.2 +TLSv1.3".into());
            names = "Protocol|OpenSSLConfCmd";
        }
        a.steps = vec![
            check(),
            run(
                "Look for lines that already set this. Remove those with the same setting as the next step\n(SSLOpenSSLConfCmd: only Groups or Curves), or they may win over it:",
                find(names),
            ),
            run("Write the settings file:", write_file(&a.config, file)),
        ];
        a.steps.extend(apply());
        steps.push(a);
    }
    let mut strict = step(
        &fully(r, "Apache"),
        &["Clients without ML-KEM or P-384, or without AES-256-GCM, can no longer connect."],
        &[
            "SSLProtocol -all +TLSv1.2 +TLSv1.3",
            "SSLOpenSSLConfCmd Groups SecP384r1MLKEM1024:X25519MLKEM768:secp384r1",
            "SSLCipherSuite ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384",
            "SSLCipherSuite TLSv1.3 TLS_AES_256_GCM_SHA384",
        ],
    );
    if failed(r, "Certificate key") {
        strict.notes.push(CERT_ADVICE.into());
    }
    let remove = run(
        "Look for lines that already set this. Remove them, above all in <VirtualHost> blocks, or\nthey win over the new ones (SSLOpenSSLConfCmd: only Groups or Curves):",
        find("Protocol|CipherSuite|OpenSSLConfCmd"),
    );
    let write = write_file(&strict.config, file);
    if steps.is_empty() {
        strict.notes.extend(notes.iter().map(|n| n.to_string()));
        strict.steps = vec![check(), remove, run("Write the settings file:", write)];
        strict.steps.extend(apply());
    } else {
        strict.title = fully(r, "Apache, replaces the settings above");
        let text = "Write this file instead, then check, reload and scan as above:";
        strict.steps = vec![remove, run(text, write)];
    }
    steps.push(strict);
    steps
}

fn nginx(r: &Report) -> Vec<Advice> {
    let mut steps = Vec::new();
    if !r.pqc_key_exchange {
        let mut a = step(
            "Do now: turn on post-quantum key exchange and keep the rest (nginx)",
            &["Needs OpenSSL 3.5 or later, see below."],
            &["ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;"],
        );
        if known(&["TLS 1.3"], r, "version").is_empty() {
            a.config.insert(0, "ssl_protocols TLSv1.2 TLSv1.3;".into());
        }
        if !r.product.starts_with("nginx") {
            a.notes.push(format!("For Apache: {APACHE_GROUPS}"));
        }
        steps.push(a);
    }
    let title = match steps.is_empty() {
        true => fully(r, "nginx"),
        false => fully(r, "nginx, replaces the settings above"),
    };
    let mut strict = step(
        &title,
        &["Clients without ML-KEM or P-384, or without AES-256-GCM, can no longer connect."],
        &[
            "ssl_protocols TLSv1.2 TLSv1.3;",
            "ssl_ecdh_curve SecP384r1MLKEM1024:X25519MLKEM768:secp384r1;",
            "ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;",
            "ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;",
        ],
    );
    if failed(r, "Certificate key") {
        strict.notes.push(CERT_ADVICE.into());
    }
    steps.push(strict);
    let mut apply = step(
        "Apply it safely (nginx)",
        &[
            "For another server or a load balancer, look for its TLS version, group (curve) and cipher settings.",
        ],
        &[],
    );
    apply.steps = vec![
        run(
            "On the server, as root, check that nginx uses OpenSSL 3.5 or later:",
            "nginx -V 2>&1 | grep OpenSSL",
        ),
        run(
            "Put the settings in the http block of nginx.conf, and remove the same settings from server\nblocks. Then check and reload:",
            "nginx -t && systemctl reload nginx",
        ),
        run("Scan again from your computer:", format!("kexcheck tls://{}", r.target)),
    ];
    steps.push(apply);
    steps
}

fn vpn(r: &Report) -> Vec<Advice> {
    let mut steps = Vec::new();
    if !r.pqc_key_exchange {
        let title = "Do now: turn on post-quantum key exchange and keep the rest";
        let notes = [
            "On a firewall or another VPN device, update its system, then look for ML-KEM or RFC 9370 in its IKE settings, or ask the vendor.",
            "With strongSwan 6.0 or later, put this proposal first in swanctl.conf and keep your current ones after it. The other side needs it too:",
        ];
        let config = ["proposals = aes256gcm16-prfsha384-ecp384-ke1_mlkem1024"];
        steps.push(step(title, &notes, &config));
    }
    let weak = r.weak();
    if !weak.is_empty() {
        let remove = format!("Remove these from the IKE proposals: {}.", weak.join(", "));
        let notes = [
            &remove,
            "Devices that support nothing else can no longer connect, so first make sure that they all have something stronger: P-384 or MODP with at least 3072 bits, with AES-256-GCM and SHA-384.",
        ];
        steps.push(step("Turn off what is weak even today", &notes, &[]));
    }
    steps
}

/// The scan cannot see how files are sent, so this always says so.
fn ftp(r: &Report) -> Vec<Advice> {
    let mut steps = Vec::new();
    if !r.pqc_key_exchange {
        let notes = [
            "Run the FTP server with OpenSSL 3.5 or later, which offers X25519MLKEM768 unless a setting says otherwise. Restart it, then run kexcheck again.",
            "If that changes nothing, look for a setting that limits the TLS groups or curves.",
        ];
        steps.push(step("Do now: turn on post-quantum key exchange", &notes, &[]));
    }
    let notes = [
        "This scan covers the connection for logins and commands. Files go over a second one, which the server may leave unencrypted.",
        "pure-ftpd: \"TLS 3\" requires encryption for both. vsftpd: force_local_logins_ssl=YES and force_local_data_ssl=YES. Clients without TLS can then no longer connect.",
    ];
    steps.push(step("Check that files are encrypted too", &notes, &[]));
    steps
}

fn mail(r: &Report) -> Vec<Advice> {
    if r.pqc_key_exchange {
        return Vec::new();
    }
    let (title, config) = if r.protocol.starts_with("smtp") {
        (
            "Do now: turn on post-quantum key exchange and keep the rest (Postfix)",
            "tls_eecdh_auto_curves = X25519MLKEM768 X25519 prime256v1 secp384r1",
        )
    } else {
        (
            "Do now: turn on post-quantum key exchange and keep the rest (Dovecot)",
            "ssl_curve_list = X25519MLKEM768:X25519:prime256v1:secp384r1",
        )
    };
    let note = "Needs OpenSSL 3.5 or later. Reload the mail server, then run kexcheck again.";
    vec![step(title, &[note], &[config])]
}
