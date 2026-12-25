//! What the NSA advisory "Immediate Actions to Push Toward Post-Quantum"
//! (PP-26-4956) says about each algorithm.

use crate::advice::Advice;
use crate::client::{Client, Method};
use crate::login::Login;
use crate::net::Error;
use Status::*;
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Status {
    /// Meets the recommendation.
    Pass,
    /// Acceptable for now: CNSA 1.0 interim, or PQC below CNSA 2.0.
    Warn,
    /// Does not follow the recommendation.
    Fail,
}

/// The result for one recommendation.
#[derive(Debug, Serialize)]
pub struct Finding {
    pub status: Status,
    /// Numbered action in the advisory.
    pub action: u8,
    pub check: &'static str,
    pub detail: String,
    /// What the advisory asks for, in short.
    #[serde(skip_serializing_if = "str::is_empty")]
    pub nsa: &'static str,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub fix: &'static str,
}

/// What the advisory says about each check. The algorithms come from its
/// appendix: table I (CNSA 2.0) and table II (CNSA 1.0, the interim solution).
/// P-521 is accepted in its action 1.
fn advisory(check: &str) -> &'static str {
    match check {
        "Post-quantum key exchange" => {
            "enable post-quantum cryptography where available. The approved method is ML-KEM-1024. Hybrids that follow RFC 10024 are accepted for TLS."
        }
        "Weak key exchange removed" => {
            "remove all weak elliptic curves and old DH groups. Approved: ML-KEM-1024. In the interim: ECDH with P-384 or P-521, or DH with at least 3072 bits."
        }
        "Classical key exchange removed" => {
            "do not leave methods that are not post-quantum in place after upgrading. Approved: ML-KEM-1024. In the interim: ECDH with P-384 or P-521, or DH with at least 3072 bits."
        }
        "Host key algorithms" | "Certificate key" => {
            "replace deprecated algorithms. Approved: ML-DSA-87. In the interim: ECDSA with P-384 or P-521, or RSA with at least 3072 bits."
        }
        "Certificate signatures" => {
            "replace deprecated algorithms. Approved: ML-DSA-87. In the interim: ECDSA or RSA, with SHA-384 or SHA-512."
        }
        "RSA host key size" => "RSA needs at least 3072 bits, and only in the interim.",
        "CA keys" => {
            "move to post-quantum certificate authorities. In the interim: P-384, or RSA with 3072 bits."
        }
        "Ciphers" | "Cipher suites" => {
            "use AES with 256-bit keys. The CNSA profiles for TLS, SSH and IPsec only list it in GCM mode."
        }
        "MACs" | "Hashes" => {
            "find algorithms that are not approved. Approved hashes: SHA-384 and SHA-512."
        }
        "TLS 1.3" | "Old TLS versions off" => {
            "use TLS 1.3 where possible, otherwise TLS 1.2 with the interim algorithms."
        }
        _ => "",
    }
}

/// Everything learned about one endpoint.
#[derive(Debug, Default, Serialize)]
pub struct Report {
    pub target: String,
    pub protocol: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub product: String,
    /// SSH only, when known: from a login, or a guess that says so.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub system: String,
    pub pqc_key_exchange: bool,
    #[serde(rename = "pqc_methods", skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<Method>,
    /// SSH with `-login` only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub login: Option<Login>,
    /// SSH only.
    #[serde(rename = "this_computer", skip_serializing_if = "Option::is_none")]
    pub client: Option<Client>,
    pub findings: Vec<Finding>,
    /// What the findings mean, in one or two sentences.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub summary: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub algorithms: BTreeMap<&'static str, Vec<String>>,
    #[serde(rename = "recommendations", skip_serializing_if = "Vec::is_empty")]
    pub advice: Vec<Advice>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub note: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
    /// Nothing listens on the port.
    #[serde(skip)]
    pub closed: bool,
    /// Not even a connection.
    #[serde(skip)]
    pub silent: bool,
}

/// Picks the advice for a finding: `warn` when only interim algorithms are
/// left, `fail` when something has to change.
pub fn hint(s: Status, warn: &'static str, fail: &'static str) -> &'static str {
    if s == Warn { warn } else { fail }
}

impl Report {
    pub fn fail(mut self, e: Error) -> Report {
        self.closed = e == Error::Closed;
        self.silent = self.closed || matches!(e, Error::Unreachable(_));
        self.error = e.to_string();
        self
    }

    pub fn add(
        &mut self,
        status: Status,
        action: u8,
        check: &'static str,
        detail: impl Into<String>,
        fix: &'static str,
    ) {
        let (nsa, fix) = if status == Pass { ("", "") } else { (advisory(check), fix) };
        self.findings.push(Finding { status, action, check, detail: detail.into(), nsa, fix });
    }

    /// Lists what can be attacked with today's computers. The other failures
    /// only matter for the advisory.
    pub fn weak(&self) -> Vec<String> {
        let all = self.algorithms.iter().flat_map(|(kind, l)| l.iter().map(|n| (*kind, n)));
        all.filter(|(kind, n)| is_weak(kind, n))
            .map(|(kind, n)| match kind {
                "rsa_host_key_bits" => format!("RSA-{n} host key"),
                "certificate_key" | "ca_key" => format!("{n} certificate"),
                "certificate_signature" => format!("{n} signature"),
                _ => n.clone(),
            })
            .fold(Vec::new(), |mut l, n| {
                // A hash can have two uses.
                if !l.contains(&n) {
                    l.push(n);
                }
                l
            })
    }

    /// Call it last, because it depends on the advice.
    pub fn summarize(&mut self) {
        let weak = self.weak();
        let names = brief(&weak.iter().map(String::as_str).collect::<Vec<_>>());
        self.summary = if self.worst() != Fail {
            "Nothing has to change now. WARN lines are fine until stronger methods are available."
                .into()
        } else if !self.pqc_key_exchange || self.advice.iter().any(Advice::is_urgent) {
            if weak.is_empty() {
                return; // the first recommendation says what to do
            }
            format!(
                "Start with the first recommendation. Some of the rest is weak even today. Replace it or\nturn it off: {names}"
            )
        } else if weak.is_empty() {
            "The urgent part is done: post-quantum key exchange is on. The FAIL lines left are not weak\ntoday. They matter if you must follow the advisory, as US National Security Systems do.".into()
        } else {
            format!(
                "Post-quantum key exchange is on, but some of the rest is weak even today. Replace it or\nturn it off: {names}"
            )
        };
    }

    pub fn worst(&self) -> Status {
        self.findings.iter().map(|f| f.status).max().unwrap_or(Pass)
    }
}

/// Keeps long lists readable; -json has every name.
fn brief(names: &[&str]) -> String {
    const LIMIT: usize = 6;
    if names.len() <= LIMIT + 1 {
        return names.join(", ");
    }
    format!("{} and {} more", names[..LIMIT].join(", "), names.len() - LIMIT)
}

/// Returns the worst status, and describes the names that are not a Pass.
pub fn grade<S: AsRef<str>>(names: &[S], classify: impl Fn(&str) -> Status) -> (Status, String) {
    let names: Vec<&str> = names.iter().map(AsRef::as_ref).collect();
    let worst = names.iter().map(|n| classify(n)).max().unwrap_or(Pass);
    let mut parts = Vec::new();
    for (status, label) in [(Fail, "not approved: "), (Warn, "interim only: ")] {
        let hits: Vec<&str> = names.iter().copied().filter(|n| classify(n) == status).collect();
        if !hits.is_empty() {
            parts.push(format!("{label}{}", brief(&hits)));
        }
    }
    (worst, if parts.is_empty() { brief(&names) } else { parts.join("; ") })
}

/// `kind` is a key of Report::algorithms.
fn is_weak(kind: &str, name: &str) -> bool {
    let has = |l: &[&str]| l.iter().any(|s| name.contains(s));
    let small = |bits: &str| bits.parse::<u32>().is_ok_and(|n| n < 2048);
    match kind {
        "version" => name != "TLS 1.2" && name != "TLS 1.3",
        "kex" => has(&["-sha1"]),
        "host_key" => name.starts_with("ssh-rsa") || name.starts_with("ssh-dss"),
        "cipher" => has(&["3DES", "RC4", "3des", "arcfour", "blowfish", "cast128", "-cbc"]),
        "mac" => has(&["md5"]),
        // 64-bit blocks, like 3DES.
        "ike_cipher" => has(&["DES", "Blowfish", "CAST"]),
        "ike_prf" | "ike_integrity" => has(&["MD5"]),
        "key_exchange" => name == "secp192r1",
        "ike_group" if name == "P-192" => true,
        "ike_group" => name.strip_prefix("MODP-").is_some_and(|n| n.split('-').take(1).any(small)),
        "certificate_signature" => has(&["MD5", "SHA1"]),
        "certificate_key" | "ca_key" => name.strip_prefix("RSA-").is_some_and(small),
        "rsa_host_key_bits" | "dhe" => name.split(['-', ' ']).any(small),
        _ => false,
    }
}

// SSH: CNSA 1.0 is RFC 9212, CNSA 2.0 is draft-becker-cnsa2-ssh-profile.

pub fn ssh_kex_is_pq(name: &str) -> bool {
    name.starts_with("mlkem") || name.starts_with("sntrup")
}

pub fn ssh_classical_kex(name: &str) -> Status {
    match name {
        "ecdh-sha2-nistp384"
        | "ecdh-sha2-nistp521"
        | "diffie-hellman-group15-sha512"
        | "diffie-hellman-group16-sha512"
        | "diffie-hellman-group17-sha512"
        | "diffie-hellman-group18-sha512" => Warn,
        _ => Fail,
    }
}

/// The post-quantum host key of OpenSSH, ML-DSA-44 combined with Ed25519.
pub const MLDSA44_KEY: &str = "ssh-mldsa44-ed25519";

/// Leaves out certificates, which need a CA of their own.
pub fn is_pq_host_key(name: &str) -> bool {
    name.contains("mldsa") && !name.contains("-cert")
}

pub fn ssh_host_key(name: &str) -> Status {
    let name = name.strip_suffix("-cert-v01@openssh.com").unwrap_or(name);
    match name.strip_suffix("-cert").unwrap_or(name) {
        "ssh-mldsa-87" => Pass,
        // Quantum-resistant, but below CNSA 2.0.
        MLDSA44_KEY => Warn,
        "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" | "rsa-sha2-512" => Warn,
        _ => Fail,
    }
}

pub fn ssh_cipher(name: &str) -> Status {
    match name {
        "aes256-gcm@openssh.com" | "AEAD_AES_256_GCM" => Pass,
        // 256-bit AES, but the CNSA SSH profiles only list GCM.
        "aes256-ctr" => Warn,
        _ => Fail,
    }
}

pub fn ssh_mac(name: &str) -> Status {
    match name {
        "hmac-sha2-512" | "hmac-sha2-512-etm@openssh.com" | "AEAD_AES_256_GCM" => Pass,
        _ => Fail,
    }
}

// TLS: CNSA 1.0 is RFC 9151, CNSA 2.0 is draft-becker-cnsa2-tls-profile.

pub struct Group {
    pub id: u16,
    pub name: &'static str,
    pub pq: bool,
    /// Status of leaving the group enabled. RFC 10024 hybrids are a Pass
    /// because the advisory names that RFC for hybrid key exchange.
    pub status: Status,
}

#[rustfmt::skip]
pub const GROUPS: &[Group] = &[
    Group { id: 0x0202, name: "MLKEM1024", pq: true, status: Pass },
    Group { id: 0x11ED, name: "SecP384r1MLKEM1024", pq: true, status: Pass },
    Group { id: 0x11EC, name: "X25519MLKEM768", pq: true, status: Pass },
    Group { id: 0x11EB, name: "SecP256r1MLKEM768", pq: true, status: Pass },
    Group { id: 0x0201, name: "MLKEM768", pq: true, status: Warn },
    Group { id: 0x0200, name: "MLKEM512", pq: true, status: Warn },
    Group { id: 0x6399, name: "X25519Kyber768Draft00", pq: true, status: Fail },
    Group { id: 0x0018, name: "secp384r1", pq: false, status: Warn },
    Group { id: 0x0019, name: "secp521r1", pq: false, status: Warn },
    Group { id: 0x0101, name: "ffdhe3072", pq: false, status: Warn },
    Group { id: 0x0102, name: "ffdhe4096", pq: false, status: Warn },
    Group { id: 0x0103, name: "ffdhe6144", pq: false, status: Warn },
    Group { id: 0x0104, name: "ffdhe8192", pq: false, status: Warn },
    Group { id: 0x001D, name: "x25519", pq: false, status: Fail },
    Group { id: 0x0017, name: "secp256r1", pq: false, status: Fail },
    Group { id: 0x001E, name: "x448", pq: false, status: Fail },
    Group { id: 0x0100, name: "ffdhe2048", pq: false, status: Fail },
    Group { id: 0x001A, name: "brainpoolP256r1", pq: false, status: Fail },
    Group { id: 0x001B, name: "brainpoolP384r1", pq: false, status: Fail },
    Group { id: 0x001C, name: "brainpoolP512r1", pq: false, status: Fail },
    Group { id: 0x0016, name: "secp256k1", pq: false, status: Fail },
    Group { id: 0x0015, name: "secp224r1", pq: false, status: Fail },
    Group { id: 0x0013, name: "secp192r1", pq: false, status: Fail },
];

/// Only called with ids taken from GROUPS.
pub fn group(id: u16) -> Option<&'static Group> {
    GROUPS.iter().find(|g| g.id == id)
}

pub fn group_status(name: &str) -> Status {
    GROUPS.iter().find(|g| g.name == name).map_or(Fail, |g| g.status)
}

// IPsec: CNSA 1.0 is RFC 9206, CNSA 2.0 is draft-guthrie-cnsa2-ipsec-profile. The
// ids are those of IKEv2.

pub struct IkeGroup {
    pub id: u16,
    pub name: &'static str,
    /// Status of accepting the group without ML-KEM.
    pub status: Status,
}

/// ML-KEM-1024, ML-KEM-768 and ML-KEM-512.
pub const IKE_PQ: &[u16] = &[37, 36, 35];

#[rustfmt::skip]
pub const IKE_GROUPS: &[IkeGroup] = &[
    IkeGroup { id: 37, name: "ML-KEM-1024", status: Pass },
    IkeGroup { id: 36, name: "ML-KEM-768", status: Warn },
    IkeGroup { id: 35, name: "ML-KEM-512", status: Warn },
    IkeGroup { id: 20, name: "P-384", status: Warn },
    IkeGroup { id: 21, name: "P-521", status: Warn },
    IkeGroup { id: 15, name: "MODP-3072", status: Warn },
    IkeGroup { id: 16, name: "MODP-4096", status: Warn },
    IkeGroup { id: 17, name: "MODP-6144", status: Warn },
    IkeGroup { id: 18, name: "MODP-8192", status: Warn },
    IkeGroup { id: 31, name: "X25519", status: Fail },
    IkeGroup { id: 19, name: "P-256", status: Fail },
    IkeGroup { id: 32, name: "X448", status: Fail },
    IkeGroup { id: 14, name: "MODP-2048", status: Fail },
    IkeGroup { id: 28, name: "brainpoolP256r1", status: Fail },
    IkeGroup { id: 29, name: "brainpoolP384r1", status: Fail },
    IkeGroup { id: 30, name: "brainpoolP512r1", status: Fail },
    IkeGroup { id: 26, name: "P-224", status: Fail },
    IkeGroup { id: 25, name: "P-192", status: Fail },
    IkeGroup { id: 24, name: "MODP-2048-256", status: Fail },
    IkeGroup { id: 23, name: "MODP-2048-224", status: Fail },
    IkeGroup { id: 22, name: "MODP-1024-160", status: Fail },
    IkeGroup { id: 5, name: "MODP-1536", status: Fail },
    IkeGroup { id: 2, name: "MODP-1024", status: Fail },
    IkeGroup { id: 1, name: "MODP-768", status: Fail },
];

pub fn ike_group_name(id: u16) -> &'static str {
    // The only other one that the scan may find.
    IKE_GROUPS.iter().find(|g| g.id == id).map_or("brainpoolP224r1", |g| g.name)
}

pub fn ike_group_status(name: &str) -> Status {
    IKE_GROUPS.iter().find(|g| g.name == name).map_or(Fail, |g| g.status)
}

pub fn ike_cipher_status(name: &str) -> Status {
    match name {
        "AES-256-GCM" => Pass,
        // 256-bit AES, but the CNSA profiles only list GCM with a full tag.
        _ if name.starts_with("AES-256-") => Warn,
        _ => Fail,
    }
}

pub fn ike_hash_status(name: &str) -> Status {
    if matches!(name, "HMAC-SHA-384" | "HMAC-SHA-512") { Pass } else { Fail }
}

pub type Suite = (u16, &'static str);

pub const SUITES13: &[Suite] = &[
    (0x1302, "TLS_AES_256_GCM_SHA384"),
    (0x1301, "TLS_AES_128_GCM_SHA256"),
    (0x1303, "TLS_CHACHA20_POLY1305_SHA256"),
    (0x1304, "TLS_AES_128_CCM_SHA256"),
    (0x1305, "TLS_AES_128_CCM_8_SHA256"),
];

pub const SUITES12: &[Suite] = &[
    (0xC02C, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"),
    (0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
    (0xC02B, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"),
    (0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
    (0xCCA9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0xCCA8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0xC0AD, "TLS_ECDHE_ECDSA_WITH_AES_256_CCM"),
    (0xC0AC, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM"),
    (0xC024, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384"),
    (0xC028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384"),
    (0xC023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"),
    (0xC027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"),
    (0xC00A, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA"),
    (0xC014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"),
    (0xC009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"),
    (0xC013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"),
    (0xC008, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA"),
    (0xC012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0xC007, "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA"),
    (0xC011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA"),
    (0x009F, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384"),
    (0x009E, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"),
    (0xCCAA, "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0x006B, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256"),
    (0x0067, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256"),
    (0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA"),
    (0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA"),
    (0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x009D, "TLS_RSA_WITH_AES_256_GCM_SHA384"),
    (0x009C, "TLS_RSA_WITH_AES_128_GCM_SHA256"),
    (0x003D, "TLS_RSA_WITH_AES_256_CBC_SHA256"),
    (0x003C, "TLS_RSA_WITH_AES_128_CBC_SHA256"),
    (0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA"),
    (0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA"),
    (0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x0005, "TLS_RSA_WITH_RC4_128_SHA"),
];

pub fn is_ecdhe(name: &str) -> bool {
    name.starts_with("TLS_ECDHE_")
}

pub fn suite_status(name: &str) -> Status {
    match name {
        "TLS_AES_256_GCM_SHA384" => Pass,
        // The RFC 9151 list for TLS 1.2.
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
        | "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
        | "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384"
        | "TLS_RSA_WITH_AES_256_GCM_SHA384" => Warn,
        _ => Fail,
    }
}
