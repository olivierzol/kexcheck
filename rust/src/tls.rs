//! TLS scan. Probes are hand-made ClientHello messages, because no TLS library
//! can offer every algorithm the advisory is about.

use crate::advice::advise;
use crate::cert::{self, Cert};
use crate::client::Method;
use crate::net::{Conn, Cursor, Error, Limits, Result, bit_length, ecdh_public, err, is_timeout};
use crate::net::{kem_public, random};
use crate::policy::{Status::*, *};
use aws_lc_rs::agreement::{ECDH_P256, ECDH_P384, ECDH_P521, X25519};
use aws_lc_rs::kem::{ML_KEM_768, ML_KEM_1024};
use std::cell::Cell;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::time::Duration;

/// Marks a ServerHello as a HelloRetryRequest (RFC 8446, 4.1.3).
const HELLO_RETRY_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

const MLDSA87: u16 = 0x0906;

pub const SIGNATURES: &[u16] = &[
    MLDSA87, 0x0905, 0x0904, 0x0503, 0x0403, 0x0603, 0x0807, 0x0808, 0x0805, 0x0804, 0x0806,
    0x080A, 0x0809, 0x080B, 0x0501, 0x0401, 0x0601, 0x0203, 0x0201,
];

struct Hello<'a> {
    version: u16,
    suites: &'a [u16],
    groups: &'a [u16],
    signatures: &'a [u16],
    /// A key share for groups[0]. When empty, a TLS 1.3 server replies with a
    /// HelloRetryRequest naming the group it wants, so any group can be probed
    /// without implementing it.
    share: &'a [u8],
}

fn vec16(b: &[u8]) -> Vec<u8> {
    [&(b.len() as u16).to_be_bytes(), b].concat()
}

fn list16(v: &[u16]) -> Vec<u8> {
    vec16(&v.iter().flat_map(|x| x.to_be_bytes()).collect::<Vec<_>>())
}

impl Hello<'_> {
    fn marshal(&self, host: &str) -> Vec<u8> {
        let mut ext = Vec::new();
        let mut add = |id: u16, body: &[u8]| {
            ext.extend(id.to_be_bytes());
            ext.extend(vec16(body));
        };
        if host.parse::<IpAddr>().is_err() {
            add(0, &vec16(&[&[0], &vec16(host.as_bytes())[..]].concat()));
        }
        add(10, &list16(self.groups));
        add(11, &[1, 0]);
        add(13, &list16(self.signatures));
        add(23, &[]);
        add(0xFF01, &[0]);
        if self.version >= 0x0304 {
            add(43, &[2, 3, 4]);
            let mut shares = Vec::new();
            if !self.share.is_empty() {
                shares.extend(self.groups[0].to_be_bytes());
                shares.extend(vec16(self.share));
            }
            add(51, &vec16(&shares));
        }

        let mut b = self.version.min(0x0303).to_be_bytes().to_vec();
        b.extend(random::<32>());
        b.push(32);
        b.extend(random::<32>());
        b.extend(list16(self.suites));
        b.extend([1, 0]);
        b.extend(vec16(&ext));

        let mut msg = vec![1];
        msg.extend(&(b.len() as u32).to_be_bytes()[1..]);
        msg.extend(b);
        [&[22, 3, 1], &vec16(&msg)[..]].concat()
    }
}

/// What the server chose. The chain is only visible up to TLS 1.2.
#[derive(Default)]
pub struct Answer {
    version: u16,
    suite: u16,
    group: u16,
    dh_bits: usize,
    chain: Vec<Vec<u8>>,
}

pub fn read_answer(r: &mut impl Read) -> Result<Answer> {
    let mut answer: Option<Answer> = None;
    let mut buf = Vec::new();
    loop {
        let mut head = [0; 5];
        if let Err(e) = r.read_exact(&mut head) {
            // Some servers just hang up instead of sending an alert.
            return Err(if is_timeout(&e) { e.into() } else { Error::Refused });
        }
        if head[1] != 3 {
            return err("not a TLS server");
        }
        let mut body = vec![0; u16::from_be_bytes([head[3], head[4]]) as usize];
        r.read_exact(&mut body)?;
        match head[0] {
            // A warning, such as unrecognized_name.
            21 if body.len() == 2 && body[0] == 1 && body[1] != 0 => continue,
            21 => return Err(Error::Refused),
            22 => buf.extend(body),
            _ => return err("unexpected TLS record"),
        }
        if buf.len() > 1 << 20 {
            return err("oversized TLS message");
        }
        loop {
            let mut c = Cursor(&buf);
            let (Some(kind), Some(msg)) = (c.int(1), c.vec(3)) else { break };
            match (kind, &mut answer) {
                (2, None) => {
                    let Some(a) = parse_server_hello(msg) else {
                        return err("malformed ServerHello");
                    };
                    if a.version >= 0x0304 {
                        return Ok(a); // the rest is encrypted
                    }
                    answer = Some(a);
                }
                (11, Some(a)) => a.chain = parse_chain(msg).unwrap_or_default(),
                (12, Some(a)) => {
                    parse_server_key_exchange(a, msg);
                    return Ok(answer.unwrap_or_default());
                }
                (14, Some(_)) => return Ok(answer.unwrap_or_default()),
                _ => {}
            }
            let used = buf.len() - c.0.len();
            buf.drain(..used);
        }
    }
}

pub fn parse_server_hello(msg: &[u8]) -> Option<Answer> {
    let mut c = Cursor(msg);
    let mut a = Answer { version: c.int(2)? as u16, ..Default::default() };
    let retry = c.take(32)? == HELLO_RETRY_RANDOM;
    c.vec(1)?;
    a.suite = c.int(2)? as u16;
    c.take(1)?;
    if c.0.is_empty() {
        return Some(a); // no extensions
    }
    let mut ext = Cursor(c.vec(2)?);
    while !ext.0.is_empty() {
        let (id, body) = (ext.int(2)?, ext.vec(2)?);
        let value = Cursor(body).int(2).map(|v| v as u16);
        match (id, value) {
            (43, Some(v)) => a.version = v,
            // A retry names just the group; a ServerHello adds a key share.
            (51, Some(v)) if retry == (body.len() == 2) => a.group = v,
            _ => {}
        }
    }
    Some(a)
}

fn parse_chain(msg: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut list = Cursor(Cursor(msg).vec(3)?);
    let mut chain = Vec::new();
    while !list.0.is_empty() {
        chain.push(list.vec(3)?.to_vec());
    }
    Some(chain)
}

pub fn parse_server_key_exchange(a: &mut Answer, msg: &[u8]) {
    let mut c = Cursor(msg);
    if SUITES12.iter().any(|&(id, name)| id == a.suite && is_ecdhe(name)) {
        if c.int(1) == Some(3) {
            a.group = c.int(2).unwrap_or(0) as u16;
        }
    } else if let Some(prime) = c.vec(2) {
        a.dh_bits = bit_length(prime);
    }
}

struct Target<'a> {
    addr: &'a str,
    host: &'a str,
    starttls: &'a str,
    limits: Limits,
    /// The server took a connection before.
    connected: Cell<bool>,
}

/// Everything the probes found, before it is judged.
#[derive(Default)]
struct Facts {
    versions: Vec<u16>,
    groups13: Vec<u16>,
    groups12: Vec<u16>,
    suites13: Vec<u16>,
    suites12: Vec<u16>,
    dh_bits: usize,
    mldsa87: bool,
    chain: Vec<Cert>,
    chain_error: String,
}

/// Offers ids, removes the one the server picks and repeats until the server
/// refuses, which lists everything it supports.
fn enumerate(ids: &[u16], mut attempt: impl FnMut(&[u16]) -> Result<u16>) -> Result<Vec<u16>> {
    let (mut left, mut found) = (ids.to_vec(), Vec::new());
    while !left.is_empty() {
        let got = match attempt(&left) {
            Err(Error::Refused) => break,
            other => other?,
        };
        let Some(i) = left.iter().position(|&x| x == got) else {
            break; // picked something not offered
        };
        found.push(left.remove(i));
    }
    Ok(found)
}

fn ids(suites: &[Suite]) -> Vec<u16> {
    suites.iter().map(|s| s.0).collect()
}

/// Builds a valid share for one of the groups the server supports.
fn key_share(supported: &[u16]) -> Option<(u16, Vec<u8>)> {
    supported.iter().find_map(|&g| {
        let share = match g {
            0x001D => ecdh_public(&X25519),
            0x0017 => ecdh_public(&ECDH_P256),
            0x0018 => ecdh_public(&ECDH_P384),
            0x0019 => ecdh_public(&ECDH_P521),
            0x0202 => kem_public(&ML_KEM_1024),
            0x0201 => kem_public(&ML_KEM_768),
            0x11EC => [kem_public(&ML_KEM_768), ecdh_public(&X25519)].concat(),
            0x11EB => [ecdh_public(&ECDH_P256), kem_public(&ML_KEM_768)].concat(),
            0x11ED => [ecdh_public(&ECDH_P384), kem_public(&ML_KEM_1024)].concat(),
            _ => return None,
        };
        Some((g, share))
    })
}

pub fn start_tls(c: &mut Conn, proto: &str) -> Result<()> {
    // What to send, and how the expected reply starts.
    let steps: &[(&str, &str)] = match proto {
        "smtp" => &[("", "220 "), ("EHLO kexcheck.invalid\r\n", "250 "), ("STARTTLS\r\n", "220 ")],
        "imap" => &[("", "* "), ("a STARTTLS\r\n", "a OK")],
        "pop3" => &[("", "+OK"), ("STLS\r\n", "+OK")],
        "ftp" => &[("", "220 "), ("AUTH TLS\r\n", "234 ")],
        _ => &[],
    };
    for (send, want) in steps {
        c.write_all(send.as_bytes())?;
        let mut lines = 0;
        loop {
            let line = c.line()?;
            if line.starts_with(want) {
                break;
            }
            // SMTP continues a reply with "250-" lines, and IMAP sends
            // untagged "* " lines first. In FTP, only the first line of a long
            // reply needs the "220-".
            lines += 1;
            let more = line.as_bytes().get(3) == Some(&b'-')
                || line.starts_with("* ")
                || proto == "ftp" && lines > 1;
            if !more || lines > 100 {
                return err(format!("STARTTLS: server said {:?}", line.trim()));
            }
        }
    }
    Ok(())
}

impl Target<'_> {
    fn dial(&self) -> Result<Conn> {
        let mut limits = self.limits;
        if self.connected.get() {
            limits.connect = limits.total; // it exists, so give it time
        }
        let mut c = match Conn::dial(self.addr, limits) {
            Err(e @ (Error::Closed | Error::Unreachable(_))) if self.connected.get() => {
                return err(format!("stopped answering during the scan: {e}"));
            }
            other => other?,
        };
        self.connected.set(true);
        start_tls(&mut c, self.starttls)?;
        Ok(c)
    }

    /// Sends one ClientHello and reads the server's choice.
    fn probe(&self, version: u16, suites: &[u16], groups: &[u16]) -> Result<Answer> {
        self.send(&Hello { version, suites, groups, signatures: SIGNATURES, share: &[] })
    }

    fn send(&self, hello: &Hello) -> Result<Answer> {
        let mut c = self.dial()?;
        c.write_all(&hello.marshal(self.host))?;
        read_answer(&mut c)
    }

    fn gather(&self) -> Result<Facts> {
        let mut f = Facts::default();
        let all: Vec<u16> = GROUPS.iter().map(|g| g.id).collect();
        // In TLS 1.2, offering RFC 7919 groups (0x01xx) stops a server that
        // uses its own DH parameters from choosing DHE, which would hide a
        // weak DH setup.
        let classical = GROUPS.iter().filter(|g| !g.pq && g.id >> 8 != 1);
        let groups12: Vec<u16> = classical.map(|g| g.id).collect();
        let (all13, all12) = (ids(SUITES13), ids(SUITES12));

        f.groups13 = enumerate(&all, |groups| {
            let a = self.probe(0x0304, &all13, groups)?;
            if a.version == 0x0304 { Ok(a.group) } else { Err(Error::Refused) }
        })?;
        if !f.groups13.is_empty() {
            f.versions.push(0x0304);
            f.suites13 = enumerate(&all13, |s| Ok(self.probe(0x0304, s, &f.groups13)?.suite))?;
            f.mldsa87 = self.has_mldsa87(&f.groups13)?;
        }

        let mut chain = Vec::new();
        for v in [0x0303, 0x0302, 0x0301] {
            match self.probe(v, &all12, &groups12) {
                Ok(a) if a.version == v => {
                    f.versions.push(v);
                    if chain.is_empty() {
                        chain = a.chain;
                    }
                }
                Ok(_) | Err(Error::Refused) => {}
                Err(e) => return Err(e),
            }
        }
        if f.versions.contains(&0x0303) {
            f.suites12 = enumerate(&all12, |s| {
                let a = self.probe(0x0303, s, &groups12)?;
                f.dh_bits = f.dh_bits.max(a.dh_bits);
                Ok(a.suite)
            })?;
            let ecdhe: Vec<u16> = SUITES12.iter().filter(|s| is_ecdhe(s.1)).map(|s| s.0).collect();
            f.groups12 = enumerate(&groups12, |g| Ok(self.probe(0x0303, &ecdhe, g)?.group))?;
        }
        if f.versions.is_empty() {
            return err("no TLS version could be negotiated");
        }

        if f.versions[0] == 0x0304 {
            match self.dial().and_then(|c| cert::fetch13(c, self.host)) {
                Ok(c) => chain = c,
                Err(e) => f.chain_error = e.to_string(),
            }
        }
        match chain.iter().map(|der| cert::parse(der)).collect() {
            Ok(c) => f.chain = c,
            Err(e) => f.chain_error = e.to_string(),
        }
        Ok(f)
    }

    /// Offers only ML-DSA-87 signatures. A server may ignore that list, so a
    /// made-up signature algorithm must be refused for the answer to count.
    fn has_mldsa87(&self, supported: &[u16]) -> Result<bool> {
        let Some((group, share)) = key_share(supported) else {
            return Ok(false);
        };
        let accepts = |signature| {
            let hello = Hello {
                version: 0x0304,
                suites: &ids(SUITES13),
                groups: &[group],
                signatures: &[signature],
                share: &share,
            };
            match self.send(&hello) {
                Err(Error::Refused) => Ok(false),
                other => other.map(|_| true),
            }
        };
        Ok(accepts(MLDSA87)? && !accepts(0xFE7F)?)
    }
}

pub fn scan(addr: &str, host: &str, starttls: &str, limits: Limits) -> Report {
    let protocol = if starttls.is_empty() { "tls".into() } else { format!("{starttls}+starttls") };
    let mut r = Report { target: addr.into(), protocol, ..Default::default() };
    match (Target { addr, host, starttls, limits, connected: Cell::new(false) }).gather() {
        Ok(f) => judge(&mut r, &f),
        Err(e) => return r.fail(e),
    }
    if starttls.is_empty() {
        let short = limits.total.min(Duration::from_secs(3));
        let short = Limits { connect: short, total: short };
        r.product =
            Conn::dial(addr, short).map_or(String::new(), |c| cert::web_server(c, addr, host));
    }
    r.advice = advise(&r);
    r.summarize();
    r
}

fn judge(r: &mut Report, f: &Facts) {
    let version = |v: &u16| format!("TLS 1.{}", v - 0x0301);
    let old: Vec<String> = f.versions.iter().filter(|&&v| v < 0x0303).map(version).collect();
    let (mut pq, mut classical) = (Vec::new(), Vec::new());
    for g in f.groups13.iter().chain(&f.groups12).filter_map(|&id| group(id)) {
        let list = if g.pq && g.status != Fail { &mut pq } else { &mut classical };
        if !list.contains(&g.name) {
            list.push(g.name);
        }
    }
    let ciphers: Vec<&str> = SUITES13
        .iter()
        .chain(SUITES12)
        .filter(|s| f.suites13.contains(&s.0) || f.suites12.contains(&s.0))
        .map(|s| s.1)
        .collect();
    r.pqc_key_exchange = !pq.is_empty();
    r.methods = pq.iter().map(|n| Method { name: n.to_string(), status: "offered" }).collect();
    let owned = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    r.algorithms.insert("version", f.versions.iter().map(version).collect());
    r.algorithms.insert("key_exchange", owned(&[&pq[..], &classical].concat()));
    r.algorithms.insert("cipher", owned(&ciphers));

    const VERSION_FIX: &str = "enable TLS 1.3 (nginx: ssl_protocols, Apache: SSLProtocol)";
    if f.versions.contains(&0x0304) {
        r.add(Pass, 2, "TLS 1.3", "supported", "");
    } else if f.versions.contains(&0x0303) {
        let d = "not supported, TLS 1.2 only: no post-quantum key exchange possible";
        r.add(Warn, 2, "TLS 1.3", d, VERSION_FIX);
    } else {
        r.add(Fail, 2, "TLS 1.3", "neither TLS 1.3 nor 1.2 is supported", VERSION_FIX);
    }
    const OLD: &str = "Old TLS versions off";
    if old.is_empty() {
        r.add(Pass, 2, OLD, "TLS 1.0 and 1.1 refused", "");
    } else {
        r.add(Fail, 2, OLD, old.join(", ") + " accepted", "disable TLS 1.0 and 1.1");
    }

    const PQ: &str = "Post-quantum key exchange";
    const PQ_FIX: &str = "enable X25519MLKEM768 or SecP384r1MLKEM1024 (OpenSSL 3.5+; nginx: ssl_ecdh_curve, Apache: SSLOpenSSLConfCmd Groups)";
    let names = pq.join(", ");
    if pq.is_empty() {
        r.add(Fail, 2, PQ, "none offered: recorded sessions can be decrypted later", PQ_FIX);
    } else if pq.iter().any(|n| n.ends_with("MLKEM1024")) {
        r.add(Pass, 2, PQ, names, "");
    } else {
        // One RFC 10024 hybrid is enough for a Pass.
        let s = pq.iter().map(|n| group_status(n)).min().unwrap_or(Fail);
        r.add(s, 2, PQ, names + " (CNSA 2.0 itself asks for ML-KEM-1024)", PQ_FIX);
    }

    const WEAK: &str = "Weak key exchange removed";
    let dhe = format!("DHE {}-bit (TLS 1.2)", f.dh_bits);
    if f.dh_bits > 0 {
        r.algorithms.insert("dhe", vec![format!("DHE {}-bit", f.dh_bits)]);
        classical.push(&dhe);
    }
    if classical.is_empty() {
        r.add(Pass, 2, WEAK, "only post-quantum groups offered", "");
    } else {
        let (s, d) = grade(&classical, |n| match n.starts_with("DHE ") {
            true if f.dh_bits >= 3072 => Warn,
            true => Fail,
            false => group_status(n),
        });
        r.add(s, 2, WEAK, d, "keep only secp384r1 as the classical fallback; older clients without it will stop connecting");
    }

    let (s, d) = grade(&ciphers, suite_status);
    r.add(
        s,
        2,
        "Cipher suites",
        d,
        "TLS 1.3: TLS_AES_256_GCM_SHA384 only; TLS 1.2: ECDHE with AES_256_GCM_SHA384 only",
    );

    if f.mldsa87 {
        r.add(Pass, 4, "ML-DSA-87 certificate", "available", "");
    }
    let Some(leaf) = f.chain.first() else {
        let d = format!("could not be read: {}", f.chain_error);
        r.add(Warn, 4, "Certificate chain", d, "check it with openssl s_client -showcerts");
        return;
    };
    let (s, d) = leaf.key.clone();
    r.algorithms.insert("certificate_key", vec![d.clone()]);
    r.add(
        s,
        4,
        "Certificate key",
        d,
        hint(
            s,
            "nothing to do until your CA offers ML-DSA-87",
            "reissue with ECDSA P-384 or RSA 3072+ now; ML-DSA-87 once your CA offers it",
        ),
    );

    let (mut worst, mut signatures) = (Pass, Vec::new());
    for (i, c) in f.chain.iter().enumerate() {
        if c.self_issued && i > 0 {
            continue; // a root's own signature is not relied on
        }
        worst = worst.max(c.signature.0);
        if !signatures.contains(&c.signature.1) {
            signatures.push(c.signature.1.clone());
        }
    }
    r.add(
        worst,
        4,
        "Certificate signatures",
        signatures.join(", "),
        hint(
            worst,
            "nothing to do until your CA offers ML-DSA-87",
            "chosen by your CA: ask for a SHA-384 chain",
        ),
    );
    r.algorithms.insert("certificate_signature", signatures);

    let cas = &f.chain[1..];
    if let Some(worst) = cas.iter().map(|c| c.key.0).max() {
        let keys: Vec<String> = cas.iter().map(|c| c.key.1.clone()).collect();
        r.add(
            worst,
            3,
            "CA keys",
            keys.join(", "),
            hint(
                worst,
                "nothing to do until your CA offers ML-DSA-87",
                "chosen by your CA: ask for RSA 3072+ or P-384 issuers, and for its PQC plans",
            ),
        );
        r.algorithms.insert("ca_key", keys);
    }
}
