//! SSH scan: reads the algorithm lists, which servers send before any login.

use crate::advice::{advise, advise_host_key};
use crate::client::Client;
use crate::login::login;
use crate::net::{Conn, Cursor, Limits, Result, bit_length, ecdh_public, err, kem_public, random};
use crate::policy::{Status::*, *};
use aws_lc_rs::agreement::{ECDH_P256, ECDH_P384, ECDH_P521, X25519};
use aws_lc_rs::kem::{ML_KEM_768, ML_KEM_1024};
use std::io::{Read, Write};

#[derive(Default)]
pub struct KexInit {
    pub kex: Vec<String>,
    pub host_keys: Vec<String>,
    pub ciphers: Vec<String>,
    pub macs: Vec<String>,
}

fn push_string(b: &mut Vec<u8>, s: &[u8]) {
    b.extend((s.len() as u32).to_be_bytes());
    b.extend(s);
}

fn write_packet(c: &mut Conn, payload: &[u8]) -> Result<()> {
    let mut pad = 8 - (5 + payload.len()) % 8;
    if pad < 4 {
        pad += 8;
    }
    let mut b = ((1 + payload.len() + pad) as u32).to_be_bytes().to_vec();
    b.push(pad as u8);
    b.extend(payload);
    b.resize(b.len() + pad, 0);
    Ok(c.write_all(&b)?)
}

/// Returns the next unencrypted packet, skipping IGNORE and DEBUG.
fn read_packet(c: &mut Conn) -> Result<Vec<u8>> {
    loop {
        let mut head = [0; 5];
        c.read_exact(&mut head)?;
        let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
        let pad = head[4] as usize;
        if len > 256 << 10 || len < pad + 2 {
            return err("malformed SSH packet");
        }
        let mut b = vec![0; len - 1];
        c.read_exact(&mut b)?;
        b.truncate(len - 1 - pad);
        if b[0] != 2 && b[0] != 4 {
            return Ok(b);
        }
    }
}

pub fn parse_kex_init(p: &[u8]) -> Option<KexInit> {
    let mut c = Cursor(p);
    if c.int(1)? != 20 {
        return None;
    }
    c.take(16)?;
    let mut list = || -> Option<Vec<String>> {
        let s = String::from_utf8_lossy(c.vec(4)?);
        Some(s.split(',').filter(|n| !n.is_empty()).map(String::from).collect())
    };
    let union = |mut a: Vec<String>, b: Vec<String>| {
        for n in b {
            if !a.contains(&n) {
                a.push(n);
            }
        }
        a
    };
    let mut kex = list()?;
    // Protocol markers, not key exchange methods.
    kex.retain(|n| !n.starts_with("ext-info-") && !n.starts_with("kex-strict-"));
    Some(KexInit {
        kex,
        host_keys: list()?,
        ciphers: union(list()?, list()?),
        macs: union(list()?, list()?),
    })
}

/// Exchanges version lines and reads the server's algorithm lists.
fn connect(addr: &str, limits: Limits) -> Result<(Conn, String, KexInit)> {
    let mut c = Conn::dial(addr, limits)?;
    let mut banner = String::new();
    for _ in 0..50 {
        // Servers may send other lines before the version.
        let line = match c.line() {
            Ok(l) => l,
            Err(e) => return err(format!("no SSH version line: {}", crate::net::Error::from(e))),
        };
        if line.starts_with("SSH-") {
            banner = line.trim().to_string();
            break;
        }
    }
    if banner.is_empty() {
        return err("not an SSH server");
    }
    c.write_all(b"SSH-2.0-kexcheck\r\n")?;
    match parse_kex_init(&read_packet(&mut c)?) {
        Some(k) => Ok((c, banner, k)),
        None => err("server did not send a valid SSH_MSG_KEXINIT"),
    }
}

/// Picks a method the server has and that we can start.
fn kex_share(offered: &[String]) -> Option<(&str, Vec<u8>)> {
    let hybrid = |kem, curve| [kem_public(kem), ecdh_public(curve)].concat();
    offered.iter().find_map(|name| {
        let share = match name.as_str() {
            "curve25519-sha256" | "curve25519-sha256@libssh.org" => ecdh_public(&X25519),
            "ecdh-sha2-nistp256" => ecdh_public(&ECDH_P256),
            "ecdh-sha2-nistp384" => ecdh_public(&ECDH_P384),
            "ecdh-sha2-nistp521" => ecdh_public(&ECDH_P521),
            "mlkem768x25519-sha256" => hybrid(&ML_KEM_768, &X25519),
            "mlkem768nistp256-sha256" => hybrid(&ML_KEM_768, &ECDH_P256),
            "mlkem1024nistp384-sha384" => hybrid(&ML_KEM_1024, &ECDH_P384),
            "mlkem1024-sha384" => kem_public(&ML_KEM_1024),
            _ => return None,
        };
        Some((name.as_str(), share))
    })
}

/// Continues the connection from `connect` just far enough to be sent the RSA
/// host key. Nothing is authenticated and no login is attempted. It does not
/// open a connection of its own: a few in a row look like a port scan to
/// intrusion prevention systems.
fn rsa_bits(c: &mut Conn, server: &KexInit, host_alg: &str) -> Result<usize> {
    let Some((method, share)) = kex_share(&server.kex) else {
        return err("no key exchange method in common");
    };
    let mut init = vec![20];
    init.extend(random::<16>());
    let (cipher, mac) = (server.ciphers.join(","), server.macs.join(","));
    for s in [method, host_alg, &cipher, &cipher, &mac, &mac, "none", "none", "", ""] {
        push_string(&mut init, s.as_bytes());
    }
    init.extend([0; 5]);
    write_packet(c, &init)?;
    let mut start = vec![30];
    push_string(&mut start, &share);
    write_packet(c, &start)?;

    let reply = read_packet(c)?;
    if reply[0] != 31 {
        return err(format!("unexpected SSH message {}", reply[0]));
    }
    match Cursor(&reply[1..]).vec(4).and_then(rsa_blob_bits) {
        Some(n) => Ok(n),
        None => err("unexpected host key"),
    }
}

/// Reads the modulus size of an "ssh-rsa" public key (type, e, n).
pub fn rsa_blob_bits(blob: &[u8]) -> Option<usize> {
    let mut c = Cursor(blob);
    if c.vec(4)? != b"ssh-rsa" {
        return None;
    }
    c.vec(4)?;
    Some(bit_length(c.vec(4)?))
}

/// Also logs in when `user` is given; empty means the user name ssh picks.
/// `local` asks for what the ssh of this computer would do.
pub fn scan(
    addr: &str,
    host: &str,
    port: u16,
    user: Option<&str>,
    local: bool,
    limits: Limits,
) -> Report {
    let mut r = Report { target: addr.into(), protocol: "ssh".into(), ..Default::default() };
    let (mut c, k) = match connect(addr, limits) {
        Ok((c, banner, k)) => {
            r.product = banner;
            (c, k)
        }
        Err(e) => return r.fail(e),
    };
    let rsa_alg = |n: &&String| matches!(n.as_str(), "rsa-sha2-512" | "rsa-sha2-256" | "ssh-rsa");
    let bits = k.host_keys.iter().find(rsa_alg).map(|alg| rsa_bits(&mut c, &k, alg));
    drop(c);
    if let Some(Ok(n)) = bits {
        r.algorithms.insert("rsa_host_key_bits", vec![n.to_string()]);
    }
    judge(&mut r, &k, bits);
    r.login = user.map(|u| login(addr, host, port, u, limits.total));
    r.list_ssh_methods(&k.kex);
    r.client = local.then(|| Client::local(host, port, &k.kex)).flatten();
    for (name, list) in
        [("kex", k.kex), ("host_key", k.host_keys), ("cipher", k.ciphers), ("mac", k.macs)]
    {
        r.algorithms.insert(name, list);
    }
    r.find_system();
    let client = r.client.iter().filter_map(Client::advise);
    r.advice = client.chain(advise(&r)).chain(advise_host_key(&r)).collect();
    r.summarize();
    r
}

/// `rsa` is None when the server has no RSA host key.
pub fn judge(r: &mut Report, k: &KexInit, rsa: Option<Result<usize>>) {
    let (pq, classical): (Vec<&str>, Vec<&str>) =
        k.kex.iter().map(String::as_str).partition(|n| ssh_kex_is_pq(n));
    r.pqc_key_exchange = !pq.is_empty();

    const CHECK: &str = "Post-quantum key exchange";
    const FIX: &str = "KexAlgorithms: put an ML-KEM method first: mlkem768x25519-sha256, or ML-KEM-1024 when your version has it";
    let names = pq.join(", ");
    if pq.iter().any(|n| n.starts_with("mlkem1024")) {
        r.add(Pass, 5, CHECK, names, "");
    } else if !pq.is_empty() {
        let note = " (quantum-resistant, but CNSA 2.0 asks for ML-KEM-1024)";
        let fix = match pq.iter().any(|n| n.starts_with("mlkem")) {
            true => "nothing to do until your SSH server has an ML-KEM-1024 method",
            false => "KexAlgorithms: add mlkem768x25519-sha256, the standard method (OpenSSH 9.9+)",
        };
        r.add(Warn, 5, CHECK, names + note, fix);
    } else {
        r.add(Fail, 5, CHECK, "none offered: recorded sessions can be decrypted later", FIX);
    }

    const REMOVED: &str = "Classical key exchange removed";
    if classical.is_empty() {
        r.add(Pass, 5, REMOVED, "only post-quantum methods offered", "");
    } else {
        let (s, d) = grade(&classical, ssh_classical_kex);
        r.add(s, 5, REMOVED, d, hint(s, "optional: drop these once every client supports ML-KEM", "KexAlgorithms: drop these once every client supports ML-KEM; ecdh-sha2-nistp384 is the approved interim fallback"));
    }

    let (s, d) = grade(&k.host_keys, ssh_host_key);
    r.add(s, 4, "Host key algorithms", d, hint(s, "nothing to do until your SSH server supports ML-DSA-87 host keys", "HostKeyAlgorithms: keep only ecdsa-sha2-nistp384, rsa-sha2-512 and ML-DSA for now, ML-DSA-87 when your SSH server supports it"));
    const SIZE: &str = "RSA host key size";
    match rsa {
        None => {}
        Some(Ok(n)) if n >= 3072 => r.add(Pass, 4, SIZE, format!("{n} bits"), ""),
        Some(Ok(n)) => {
            let d = format!("{n} bits, minimum is 3072");
            r.add(Fail, 4, SIZE, d, "replace it: ssh-keygen -t rsa -b 4096");
        }
        Some(Err(e)) => {
            let d = format!("could not be read: {e}");
            r.add(Warn, 4, SIZE, d, "check with ssh-keygen -lf on the server");
        }
    }

    let (s, d) = grade(&k.ciphers, ssh_cipher);
    r.add(s, 1, "Ciphers", d, "Ciphers aes256-gcm@openssh.com");

    // GCM and ChaCha20-Poly1305 authenticate by themselves, so the MAC list
    // only matters for other ciphers.
    let aead =
        |c: &String| c.contains("gcm") || c.contains("GCM") || c.starts_with("chacha20-poly1305");
    if !k.ciphers.iter().all(aead) {
        let (s, d) = grade(&k.macs, ssh_mac);
        r.add(
            s,
            1,
            "MACs",
            d,
            "MACs hmac-sha2-512-etm@openssh.com, or offer only aes256-gcm@openssh.com",
        );
    }
}
