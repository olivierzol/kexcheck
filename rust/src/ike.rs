//! IPsec scan: asks an IKEv2 server which key exchange it would choose. This
//! happens before any login (IKE_SA_INIT, RFC 7296).
//!
//! A server reserves memory for each complete request, and some block a
//! computer after about five. A request whose key belongs to a group that the
//! server does not want leaves nothing behind: it only names the group that it
//! does want. All requests but the last one are of that kind.

use crate::advice::advise;
use crate::client::Method;
use crate::net::{Cursor, Error, Limits, Result, ecdh_public, err, is_timeout, random};
use crate::policy::{Status::*, *};
use aws_lc_rs::agreement::{ECDH_P256, ECDH_P384, ECDH_P521, X25519};
use std::net::{ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

// Payloads
const SA: u8 = 33;
const KE: u8 = 34;
const NONCE: u8 = 40;
const NOTIFY: u8 = 41;

// Notifications
const INVALID_MAJOR_VERSION: u16 = 5;
const NO_PROPOSAL_CHOSEN: u16 = 14;
const INVALID_KE_PAYLOAD: u16 = 17;
const COOKIE: u16 = 16390;
const USE_PPK: u16 = 16435;
const INTERMEDIATE_EXCHANGE_SUPPORTED: u16 = 16438;

// Transform types
const ENCR: u8 = 1;
const PRF: u8 = 2;
const INTEG: u8 = 3;
const GROUP: u8 = 4;
/// The first additional key exchange of RFC 9370, next to the one in `GROUP`.
const EXTRA: u8 = 6;

/// AES-GCM and AES-CCM, then ChaCha20-Poly1305: id and key size.
const AEAD: &[(u16, u16)] = &[
    (20, 256),
    (20, 192),
    (20, 128),
    (19, 256),
    (19, 128),
    (18, 256),
    (18, 128),
    (16, 256),
    (16, 128),
    (28, 0),
];
/// AES-CBC, AES-CTR and 3DES, which need a separate integrity algorithm.
const PLAIN: &[(u16, u16)] = &[(12, 256), (12, 192), (12, 128), (13, 256), (13, 128), (3, 0)];
/// HMAC with SHA-512, SHA-384, SHA-256 and SHA-1.
const PRFS: &[u16] = &[7, 6, 5, 2];
const INTEGS: &[u16] = &[14, 13, 12, 2];

/// brainpoolP224r1 and P-192, with the size of their keys. Hardly any server
/// wants the first one, and the second one is for those that do.
const DECOYS: [(u16, usize); 2] = [(27, 56), (25, 48)];

/// What a server answered.
#[derive(Debug, PartialEq)]
pub enum Answer {
    /// Accepted, with the additional key exchange it chose.
    Chosen {
        extra: Option<u16>,
        ppk: bool,
    },
    /// It would accept, with a key for this group.
    Wants(u16),
    Declined,
    /// Another error, by number.
    Failed(u16),
    Cookie(Vec<u8>),
}

/// What the scan found.
#[derive(Debug, Default)]
pub struct Facts {
    /// Groups accepted without any other key exchange.
    pub groups: Vec<u16>,
    /// ML-KEM next to a group.
    pub extra: Vec<u16>,
    /// Preshared post-quantum keys, RFC 8784.
    pub ppk: bool,
}

fn payload(next: u8, body: &[u8]) -> Vec<u8> {
    let mut b = vec![next, 0];
    b.extend((body.len() as u16 + 4).to_be_bytes());
    b.extend(body);
    b
}

fn transform(kind: u8, id: u16, key_size: u16) -> Vec<u8> {
    let mut b = vec![kind, 0];
    b.extend(id.to_be_bytes());
    if key_size > 0 {
        b.extend([0x80, 14]);
        b.extend(key_size.to_be_bytes());
    }
    b
}

/// Two proposals, because AEAD and other ciphers cannot be mixed in one.
fn proposals(groups: &[u16], extra: &[u16]) -> Vec<u8> {
    let mut out = Vec::new();
    for (number, ciphers, integs) in [(1, AEAD, &[][..]), (2, PLAIN, INTEGS)] {
        let mut all: Vec<Vec<u8>> = ciphers.iter().map(|c| transform(ENCR, c.0, c.1)).collect();
        for (kind, ids) in [(PRF, PRFS), (INTEG, integs), (GROUP, groups), (EXTRA, extra)] {
            all.extend(ids.iter().map(|id| transform(kind, *id, 0)));
        }
        let mut body = vec![number, 1, 0, all.len() as u8];
        for (i, t) in all.iter().enumerate() {
            body.extend(payload(if i + 1 < all.len() { 3 } else { 0 }, t));
        }
        out.extend(payload(if number == 1 { 2 } else { 0 }, &body));
    }
    out
}

fn notify(kind: u16, data: &[u8]) -> Vec<u8> {
    let mut b = vec![0, 0];
    b.extend(kind.to_be_bytes());
    b.extend(data);
    b
}

/// One IKE_SA_INIT request. `key` is a group and the public key for it.
fn request(
    spi: [u8; 8],
    groups: &[u16],
    extra: &[u16],
    key: &(u16, Vec<u8>),
    nonce: [u8; 32],
    cookie: &[u8],
) -> Vec<u8> {
    let mut parts = Vec::new();
    if !cookie.is_empty() {
        parts.push((NOTIFY, notify(COOKIE, cookie)));
    }
    parts.push((SA, proposals(groups, extra)));
    let mut ke = key.0.to_be_bytes().to_vec();
    ke.extend([0, 0]);
    ke.extend(&key.1);
    parts.push((KE, ke));
    parts.push((NONCE, nonce.to_vec()));
    if !extra.is_empty() {
        parts.push((NOTIFY, notify(INTERMEDIATE_EXCHANGE_SUPPORTED, &[])));
    }
    parts.push((NOTIFY, notify(USE_PPK, &[])));

    let mut b = spi.to_vec();
    b.extend([0; 8]);
    // Version 2.0, IKE_SA_INIT, sent by the side that starts.
    b.extend([parts[0].0, 0x20, 34, 0x08, 0, 0, 0, 0]);
    let body: Vec<u8> = parts
        .iter()
        .enumerate()
        .flat_map(|(i, p)| payload(parts.get(i + 1).map_or(0, |n| n.0), &p.1))
        .collect();
    b.extend((body.len() as u32 + 28).to_be_bytes());
    b.extend(body);
    b
}

/// Reads the reply to the request with this SPI. None for anything else.
pub fn parse(msg: &[u8], spi: [u8; 8]) -> Option<Result<Answer>> {
    let mut c = Cursor(msg);
    if c.take(8)? != spi {
        return None;
    }
    c.take(8)?;
    let mut next = c.int(1)? as u8;
    let (version, exchange, flags) = (c.int(1)?, c.int(1)?, c.int(1)?);
    if exchange != 34 || flags & 0x20 == 0 {
        return None;
    }
    c.take(4)?;
    if c.int(4)? != msg.len() {
        return None;
    }
    let (mut chosen, mut ppk, mut error) = (None, false, None);
    while next != 0 {
        let kind = next;
        next = c.int(1)? as u8;
        c.take(1)?;
        let len = c.int(2)?.checked_sub(4)?;
        let mut p = Cursor(c.take(len)?);
        match kind {
            SA => chosen = Some(chosen_extra(&mut p)?),
            NOTIFY => {
                p.take(1)?;
                let spi_size = p.int(1)?;
                let what = p.int(2)? as u16;
                p.take(spi_size)?;
                match what {
                    COOKIE => return Some(Ok(Answer::Cookie(p.0.to_vec()))),
                    INVALID_KE_PAYLOAD => return Some(Ok(Answer::Wants(p.int(2)? as u16))),
                    NO_PROPOSAL_CHOSEN => return Some(Ok(Answer::Declined)),
                    USE_PPK => ppk = true,
                    1..16384 => error = Some(what),
                    _ => {}
                }
            }
            _ => {}
        }
    }
    Some(match (chosen, error) {
        (_, Some(e)) => Ok(Answer::Failed(e)),
        _ if version >> 4 != 2 => err("this VPN only supports the old IKEv1"),
        (Some(extra), None) => Ok(Answer::Chosen { extra, ppk }),
        (None, None) => err("the VPN sent an incomplete answer"),
    })
}

/// Reads the one proposal that the server accepted.
fn chosen_extra(p: &mut Cursor) -> Option<Option<u16>> {
    p.take(6)?;
    let spi_size = p.int(1)?;
    let count = p.int(1)?;
    p.take(spi_size)?;
    let mut extra = None;
    for _ in 0..count {
        p.take(2)?;
        let len = p.int(2)?.checked_sub(4)?;
        let mut t = Cursor(p.take(len)?);
        let kind = t.int(1)? as u8;
        t.take(1)?;
        let id = t.int(2)? as u16;
        if kind == EXTRA && id != 0 {
            extra = Some(id);
        }
    }
    Some(extra)
}

struct Prober {
    socket: UdpSocket,
    /// Ports other than 500 also carry the VPN traffic, so IKE has a marker
    /// there. RFC 3948 has it for port 4500, and strongSwan for all others.
    marker: &'static [u8],
    /// For one question.
    patience: Duration,
    /// For the whole scan.
    end: Instant,
    /// The group of the unusable key.
    decoy: (u16, usize),
}

impl Prober {
    fn new(addr: &str, limits: Limits) -> Result<Prober> {
        let a = addr.to_socket_addrs()?.next().ok_or(Error::Other("no address found".into()))?;
        let socket = UdpSocket::bind(if a.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })?;
        socket.connect(a).map_err(|e| Error::Unreachable(e.to_string()))?;
        let marker = if a.port() == 500 { &[][..] } else { &[0; 4] };
        Ok(Prober {
            socket,
            marker,
            patience: limits.total,
            end: Instant::now() + limits.total * 8,
            decoy: DECOYS[0],
        })
    }

    /// Sends one request, up to three times, because UDP packets get lost.
    /// None means silence.
    fn send(&self, spi: [u8; 8], msg: &[u8]) -> Result<Option<Answer>> {
        let msg = [self.marker, msg].concat();
        let mut buf = vec![0; 65536];
        for part in [1, 2, 4] {
            let until = Instant::now() + self.patience * part / 7;
            if let Err(e) = self.socket.send(&msg) {
                return Err(broken(e));
            }
            loop {
                let left = until.min(self.end).saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                self.socket.set_read_timeout(Some(left))?;
                match self.socket.recv(&mut buf) {
                    Ok(n) => {
                        let reply = buf[..n].strip_prefix(self.marker).unwrap_or_default();
                        if let Some(answer) = parse(reply, spi) {
                            return answer.map(Some);
                        }
                    }
                    Err(e) if is_timeout(&e) => break,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(broken(e)),
                }
            }
        }
        if Instant::now() >= self.end {
            return err("the VPN answers too slowly");
        }
        Ok(None)
    }

    fn ask(&self, groups: &[u16], extra: &[u16], key: &(u16, Vec<u8>)) -> Result<Option<Answer>> {
        // The cookie is only valid for the same SPI and nonce.
        let (spi, nonce) = (random::<8>(), random::<32>());
        let mut cookie = Vec::new();
        // A busy server first wants its cookie back.
        for _ in 0..3 {
            match self.send(spi, &request(spi, groups, extra, key, nonce, &cookie))? {
                Some(Answer::Cookie(c)) => cookie = c,
                other => return Ok(other),
            }
        }
        err("the VPN keeps asking for a cookie")
    }

    /// Asks without a usable key, so that the server keeps nothing.
    fn probe(&self, groups: &[u16], extra: &[u16]) -> Result<Option<Answer>> {
        let mut groups = groups.to_vec();
        let (id, size) = self.decoy;
        if !groups.contains(&id) {
            groups.push(id);
        }
        self.ask(&groups, extra, &(id, random::<64>()[..size].to_vec()))
    }
}

fn broken(e: std::io::Error) -> Error {
    match e.kind() {
        std::io::ErrorKind::ConnectionRefused => Error::Closed,
        _ => Error::Unreachable(e.to_string()),
    }
}

/// A key for the first group that we can make one for.
fn key_for(groups: &[u16]) -> Option<(u16, Vec<u8>)> {
    // The curve point without its first byte, which says that it is not compressed.
    let point = |alg| ecdh_public(alg)[1..].to_vec();
    // Every number below the prime will do: we never finish the exchange. The
    // primes all start with 64 one bits.
    let number = |size| {
        let mut n: Vec<u8> = (0..size / 32).flat_map(|_| random::<32>()).collect();
        n[0] &= 0x7f;
        n
    };
    [20, 19, 31, 21, 15, 14, 16, 17, 18, 5, 2, 1].into_iter().find(|g| groups.contains(g)).map(
        |g| {
            let key = match g {
                19 => point(&ECDH_P256),
                20 => point(&ECDH_P384),
                21 => point(&ECDH_P521),
                31 => ecdh_public(&X25519),
                1 => number(96),
                2 => number(128),
                5 => number(192),
                14 => number(256),
                15 => number(384),
                16 => number(512),
                17 => number(768),
                _ => number(1024),
            };
            (g, key)
        },
    )
}

fn collect(addr: &str, limits: Limits) -> Result<Facts> {
    let mut p = Prober::new(addr, limits)?;
    let mut f = Facts::default();
    let all: Vec<u16> = IKE_GROUPS.iter().map(|g| g.id).collect();

    // The server names one group at a time. Leave it out and ask again.
    let mut left = all.clone();
    loop {
        match p.probe(&left, &[])? {
            Some(Answer::Wants(g)) if left.contains(&g) => {
                left.retain(|x| *x != g);
                f.groups.push(g);
            }
            None if f.groups.is_empty() => {
                return Err(Error::Unreachable("no answer. There may be no IKEv2 VPN on this port, a firewall may block it, or it only answers computers it knows. After several scans, wait a minute: some VPNs then stop answering for a while".into()));
            }
            None => return err("the VPN stopped answering during the scan"),
            Some(Answer::Chosen { .. }) => {
                left.retain(|x| *x != p.decoy.0);
                f.groups.push(p.decoy.0);
                if p.decoy == DECOYS[1] {
                    break;
                }
                p.decoy = DECOYS[1];
            }
            Some(Answer::Failed(INVALID_MAJOR_VERSION)) => {
                return err("this VPN only supports the old IKEv1");
            }
            Some(Answer::Failed(e)) if f.groups.is_empty() => {
                return err(format!("the VPN answered with IKE error {e}"));
            }
            Some(_) => break,
        }
        // The server is there, so silence shows sooner.
        p.patience = limits.total.min(Duration::from_secs(4));
    }

    // ML-KEM may come with other groups than those accepted alone.
    let classical: Vec<u16> = all.into_iter().filter(|g| !IKE_PQ.contains(g)).collect();
    let beside = |extra: &[u16]| -> Result<Option<u16>> {
        Ok(match p.probe(&classical, extra)? {
            Some(Answer::Wants(g)) if classical.contains(&g) => Some(g),
            _ => None,
        })
    };
    let mut wanted = f.groups.clone();
    if beside(IKE_PQ)?.is_some() {
        for id in IKE_PQ {
            if let Some(g) = beside(&[*id])? {
                if f.extra.is_empty() {
                    wanted = vec![g];
                }
                f.extra.push(*id);
            }
        }
    }
    if f.groups.is_empty() && f.extra.is_empty() {
        return err(
            "the VPN declined everything. It probably only accepts computers it knows, so this says nothing about its settings",
        );
    }

    // Now with a real key. The answer has all that the server chose, which
    // shows whether it understood the request for ML-KEM or just ignored it.
    if let Some(key) = key_for(&wanted) {
        let best = f.extra.first().copied();
        match p.ask(&[key.0], best.as_slice(), &key)? {
            Some(Answer::Chosen { extra, ppk }) => {
                f.ppk = ppk;
                if extra != best {
                    f.extra.clear();
                }
            }
            Some(_) => f.extra.clear(),
            None => return err("the VPN stopped answering during the scan"),
        }
    }
    Ok(f)
}

pub fn scan(addr: &str, limits: Limits) -> Report {
    let mut r = Report { target: addr.into(), protocol: "ike".into(), ..Default::default() };
    match collect(addr, limits) {
        Ok(f) => judge(&mut r, &f),
        Err(e) => return r.fail(e),
    }
    r.advice = advise(&r);
    r.summarize();
    r
}

pub fn judge(r: &mut Report, f: &Facts) {
    let name = |id: &u16| ike_group_name(*id).to_string();
    let (alone, classical): (Vec<u16>, Vec<u16>) =
        f.groups.iter().copied().partition(|g| IKE_PQ.contains(g));
    let mut pq: Vec<String> = Vec::new();
    for id in IKE_PQ {
        if f.extra.contains(id) || alone.contains(id) {
            pq.push(name(id));
        }
    }
    r.pqc_key_exchange = !pq.is_empty();
    r.methods = pq.iter().map(|n| Method { name: n.clone(), status: "offered" }).collect();

    const CHECK: &str = "Post-quantum key exchange";
    let names = pq.join(", ");
    if pq.iter().any(|n| n == "ML-KEM-1024") {
        r.add(Pass, 5, CHECK, names, "");
    } else if !pq.is_empty() {
        let d = names + " (quantum-resistant, but CNSA 2.0 asks for ML-KEM-1024)";
        r.add(Warn, 5, CHECK, d, "add ML-KEM-1024 to the IKE proposals when your VPN has it");
    } else {
        let d = match f.ppk {
            true => {
                "no ML-KEM. The VPN accepts preshared post-quantum keys (RFC 8784), which only protect the connections that use one"
            }
            false => "none offered: recorded VPN traffic can be decrypted later",
        };
        r.add(Fail, 5, CHECK, d, "add ML-KEM-1024, or ML-KEM-768, to the IKE proposals as an additional key exchange (RFC 9370)");
    }

    const REMOVED: &str = "Classical key exchange removed";
    let classical: Vec<String> = classical.iter().map(name).collect();
    if classical.is_empty() {
        r.add(Pass, 5, REMOVED, "no connection without ML-KEM", "");
    } else {
        let (s, d) = grade(&classical, ike_group_status);
        r.add(s, 5, REMOVED, d, hint(s, "optional: require ML-KEM once every client supports it", "IKE proposals: drop these; P-384 is the approved interim method. Require ML-KEM once every client supports it"));
    }
    r.algorithms.insert("ike_group", classical);
    r.algorithms.insert("ike_pqc", pq);
    if f.ppk {
        r.algorithms.insert("ike_preshared_pq_key", vec!["accepted".into()]);
    }
}
