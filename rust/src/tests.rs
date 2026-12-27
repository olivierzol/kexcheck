use crate::Target;
use crate::net::{Error, bit_length};
use crate::policy::{Report, Status::*};
use crate::ssh::{self, KexInit};
use crate::tls::{self, Answer};

fn limits(seconds: u64) -> crate::net::Limits {
    let t = std::time::Duration::from_secs(seconds);
    crate::net::Limits { connect: t, total: t }
}

fn list(names: &[&str]) -> Vec<String> {
    names.iter().map(|s| s.to_string()).collect()
}

fn status(r: &Report, check: &str) -> crate::policy::Status {
    r.findings.iter().find(|f| f.check == check).expect(check).status
}

#[test]
fn ssh_cnsa2_server_passes() {
    let k = KexInit {
        kex: list(&["mlkem1024-sha384"]),
        host_keys: list(&["ssh-mldsa-87"]),
        ciphers: list(&["aes256-gcm@openssh.com"]),
        macs: list(&["hmac-sha1"]), // unused with GCM
    };
    let mut r = Report::default();
    ssh::judge(&mut r, &k, None);
    assert!(r.pqc_key_exchange);
    assert_eq!(r.worst(), Pass);
}

#[test]
fn ssh_old_server_fails() {
    let k = KexInit {
        kex: list(&["curve25519-sha256"]),
        host_keys: list(&["rsa-sha2-512"]),
        ciphers: list(&["aes256-ctr"]),
        macs: list(&["hmac-sha1"]),
    };
    let mut r = Report::default();
    ssh::judge(&mut r, &k, Some(Ok(2048)));
    for check in
        ["Post-quantum key exchange", "Classical key exchange removed", "RSA host key size", "MACs"]
    {
        assert_eq!(status(&r, check), Fail, "{check}");
    }
    assert_eq!(status(&r, "Host key algorithms"), Warn);
}

/// A self-signed P-384 certificate, made on the spot, and its private key.
fn certificate() -> (Vec<u8>, Vec<u8>) {
    use aws_lc_rs::signature::{ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
    let der = |tag: u8, parts: &[&[u8]]| {
        let body = parts.concat();
        let len = (body.len() as u16).to_be_bytes();
        [&[tag, 0x82, len[0], len[1]], &body[..]].concat()
    };
    let key = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_ASN1_SIGNING).unwrap();
    let ec_key = der(6, &[&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 2, 1]]);
    let p384 = der(6, &[&[0x2B, 0x81, 4, 0, 0x22]]);
    let sha384 = der(0x30, &[&der(6, &[&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 3, 3]])]);
    let name = der(0x30, &[]);
    let date = |d: &[u8]| der(0x17, &[d]);
    let validity = der(0x30, &[&date(b"260101000000Z"), &date(b"490101000000Z")]);
    let public = der(3, &[&[0], key.public_key().as_ref()]);
    let spki = der(0x30, &[&der(0x30, &[&ec_key, &p384]), &public]);
    let tbs = der(0x30, &[&der(2, &[&[1]]), &sha384, &name, &validity, &name, &spki]);
    let signature = key.sign(&aws_lc_rs::rand::SystemRandom::new(), &tbs).unwrap();
    let cert = der(0x30, &[&tbs, &sha384, &der(3, &[&[0], signature.as_ref()])]);
    (cert, key.to_pkcs8v1().unwrap().as_ref().to_vec())
}

/// Scans a local web server with these settings.
fn scan_tls(
    version: &'static rustls::SupportedProtocolVersion,
    groups: &[&'static dyn rustls::crypto::SupportedKxGroup],
) -> Report {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use rustls::sign::{CertifiedKey, SingleCertAndKey};
    use std::io::{Read, Write};
    use std::sync::Arc;
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = groups.to_vec();
    let (cert, key) = certificate();
    let key = PrivateKeyDer::Pkcs8(key.into());
    let key = provider.key_provider.load_private_key(key).unwrap();
    let certified = CertifiedKey::new(vec![CertificateDer::from(cert)], key);
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
    let config = Arc::new(config);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for c in listener.incoming().flatten() {
            let tls = rustls::ServerConnection::new(config.clone()).unwrap();
            std::thread::spawn(move || {
                let mut tls = rustls::StreamOwned::new(tls, c);
                if tls.read(&mut [0; 1024]).is_ok() {
                    let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nServer: test\r\n\r\n");
                    tls.conn.send_close_notify();
                    let _ = tls.flush();
                }
            });
        }
    });
    tls::scan(&addr, "127.0.0.1", "", limits(5))
}

#[test]
fn tls_hybrid_server() {
    use rustls::crypto::aws_lc_rs::kx_group::{SECP384R1, X25519MLKEM768};
    let r = scan_tls(&rustls::version::TLS13, &[X25519MLKEM768, SECP384R1]);
    assert!(r.pqc_key_exchange, "{r:?}");
    assert_eq!(r.product, "test");
    assert_eq!(r.algorithms["key_exchange"], ["X25519MLKEM768", "secp384r1"]);
    assert_eq!(r.algorithms["certificate_key"], ["ECDSA P-384"]);
    for (check, want) in [
        ("TLS 1.3", Pass),
        ("Post-quantum key exchange", Pass),
        ("Weak key exchange removed", Warn),
        ("Certificate key", Warn),
    ] {
        assert_eq!(status(&r, check), want, "{check}");
    }
}

#[test]
fn tls12_only_server() {
    let r = scan_tls(&rustls::version::TLS12, &[rustls::crypto::aws_lc_rs::kx_group::X25519]);
    assert!(!r.pqc_key_exchange, "{r:?}");
    assert_eq!(r.product, "test");
    assert_eq!(r.algorithms["version"], ["TLS 1.2"]);
    assert_eq!(r.algorithms["key_exchange"], ["x25519"]);
    assert_eq!(status(&r, "TLS 1.3"), Warn);
    assert_eq!(status(&r, "Post-quantum key exchange"), Fail);
}

/// Several connections in a row look like a port scan to some firewalls.
#[test]
fn ssh_scan_uses_one_connection() {
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    static CONNECTIONS: AtomicUsize = AtomicUsize::new(0);
    let string = |s: &[u8]| [&(s.len() as u32).to_be_bytes()[..], s].concat();
    let packet = |payload: Vec<u8>| {
        let pad = 16 - (5 + payload.len()) % 8;
        let len = ((1 + payload.len() + pad) as u32).to_be_bytes();
        [&len[..], &[pad as u8], &payload, &vec![0; pad]].concat()
    };
    let mut lists = vec![0; 17];
    lists[0] = 20;
    let (cipher, mac) = ("aes256-ctr", "hmac-sha2-512");
    for s in ["curve25519-sha256", "rsa-sha2-512", cipher, cipher, mac, mac, "none", "none", "", ""]
    {
        lists.extend(string(s.as_bytes()));
    }
    lists.extend([0; 5]);
    let modulus = [&[0, 0x80][..], &[0; 383]].concat();
    let key = [string(b"ssh-rsa"), string(&[1, 0, 1]), string(&modulus)].concat();
    let reply = [vec![31], string(&key)].concat();
    let hello = [b"SSH-2.0-test\r\n".to_vec(), packet(lists), packet(reply)].concat();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for mut c in listener.incoming().flatten() {
            CONNECTIONS.fetch_add(1, SeqCst);
            let hello = hello.clone();
            std::thread::spawn(move || {
                let _ = c.write_all(&hello);
                let _ = c.read_to_end(&mut Vec::new());
            });
        }
    });
    let r = ssh::scan(&addr.to_string(), "127.0.0.1", addr.port(), None, true, limits(5));
    let size = r.findings.iter().find(|f| f.check == "RSA host key size").expect("size");
    assert_eq!(size.detail, "3072 bits");
    assert_eq!(CONNECTIONS.load(SeqCst), 1);
}

#[test]
fn interim_hints() {
    // An interim-only server must not be told to do what it already does.
    for (kex, want) in [
        ("mlkem768x25519-sha256", "nothing to do"),
        ("sntrup761x25519-sha512@openssh.com", "KexAlgorithms: add mlkem768"),
    ] {
        let k = KexInit {
            kex: list(&[kex, "ecdh-sha2-nistp384"]),
            host_keys: list(&["rsa-sha2-512"]),
            ciphers: list(&["aes256-gcm@openssh.com"]),
            macs: Vec::new(),
        };
        let mut r = Report::default();
        ssh::judge(&mut r, &k, Some(Ok(3072)));
        for (check, want) in [
            ("Post-quantum key exchange", want),
            ("Classical key exchange removed", "optional"),
            ("Host key algorithms", "nothing to do"),
        ] {
            let f = r.findings.iter().find(|f| f.check == check).unwrap();
            assert!(f.status == Warn && f.fix.starts_with(want), "{kex}: {f:?}");
        }
    }
}

#[test]
fn malformed_input_is_rejected() {
    let mut kexinit = vec![20; 17];
    kexinit.extend([0xFF; 4]);
    assert!(ssh::parse_kex_init(&kexinit).is_none());
    for n in 0..60 {
        let b = vec![0xFF; n];
        // None of these may panic.
        let _ = ssh::parse_kex_init(&b);
        let _ = ssh::rsa_blob_bits(&b);
        let _ = tls::parse_server_hello(&b);
        tls::parse_server_key_exchange(&mut Answer::default(), &b);
        assert!(crate::cert::parse(&b).is_err());
    }
}

#[test]
fn hang_up_counts_as_refusal() {
    assert_eq!(tls::read_answer(&mut &b""[..]).err(), Some(Error::Refused));
    let alert = [21, 3, 3, 0, 2, 2, 40];
    assert_eq!(tls::read_answer(&mut &alert[..]).err(), Some(Error::Refused));
    assert!(matches!(tls::read_answer(&mut &b"HTTP/1.1 400"[..]).err(), Some(Error::Other(_))));
}

#[test]
fn bit_lengths() {
    assert_eq!(bit_length(&[]), 0);
    assert_eq!(bit_length(&[0, 0]), 0);
    assert_eq!(bit_length(&[0, 0x80, 0]), 16);
    assert_eq!(bit_length(&[1, 0]), 9);
}

#[test]
fn targets() {
    for (arg, want) in [
        ("h", "ssh h 22, tls h 443"),
        ("me@h:2222", "ssh h 2222"),
        ("h:8443", "tls h 8443"),
        ("https://h/path", "tls h 443"),
        ("smtp://h", "smtp h 25"),
        ("ftp://h", "ftp h 21"),
        ("h:21", "ftp h 21"),
        ("ftp://h:50021", "ftp h 50021"),
        ("ike://h", "ike h 500"),
        ("h:4500", "ike h 4500"),
        ("ssh://[2001:db8::1]", "ssh 2001:db8::1 22"),
        ("2001:db8::1", "ssh 2001:db8::1 22, tls 2001:db8::1 443"),
    ] {
        let got = Target::parse(arg).unwrap();
        let got: Vec<_> =
            got.iter().map(|t| format!("{} {} {}", t.scheme, t.host, t.port)).collect();
        assert_eq!(got.join(", "), want, "{arg}");
    }
    for bad in ["", "gopher://h", "ssh://", "h:99999", "[::1", "ike://10.0.0.0/24"] {
        assert!(Target::parse(bad).is_err(), "{bad}");
    }
}

/// A strict IKEv2 server that reads requests by itself, so that it does not
/// repeat a mistake of the scanner.
#[derive(Clone, Default)]
struct Vpn {
    groups: Vec<u16>,
    extra: Vec<u16>,
    /// Another group, for connections with an additional key exchange.
    beside: Option<u16>,
    /// Refuses connections without an additional key exchange.
    strict: bool,
    /// Ignores transforms it does not know, against the rules.
    sloppy: bool,
    cookie: bool,
    ppk: bool,
    /// What it does with a proposal that has unknown transforms.
    unknown: Option<u16>,
    /// Id and key size.
    ciphers: Vec<(u16, u16)>,
    prfs: Vec<u16>,
    integs: Vec<u16>,
    /// Ciphers that need an additional key exchange.
    only_beside: Vec<(u16, u16)>,
    /// Falls silent after the first complete request.
    tired: bool,
}

/// Returns the address, and a counter of the connections it had to remember.
fn vpn(v: Vpn) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap().to_string();
    let open = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = open.clone();
    std::thread::spawn(move || {
        let mut b = [0; 65536];
        let mut nonces: Vec<Vec<u8>> = Vec::new();
        loop {
            let (n, from) = socket.recv_from(&mut b).unwrap();
            assert!(n < 1400, "{n} bytes may not fit in one packet");
            if v.tired && count.load(std::sync::atomic::Ordering::Relaxed) > 0 {
                continue;
            }
            // On every port but 500, a marker comes first.
            let m = b[..n].strip_prefix(&[0; 4]).unwrap();
            let n = m.len();
            let n16 = |b: &[u8], i: usize| u16::from_be_bytes([b[i], b[i + 1]]) as usize;
            assert_eq!(m[17..24], [0x20, 34, 8, 0, 0, 0, 0]);
            assert_eq!(n16(m, 26), n);
            let (mut next, mut at) = (m[16], 28);
            let (mut offers, mut key, mut nonce) = (Vec::new(), (0, 0), Vec::new());
            let mut notes = Vec::new();
            while next != 0 {
                let (len, body) = (n16(m, at + 2), &m[at + 4..at + n16(m, at + 2)]);
                match next {
                    33 => {
                        let mut i = 0;
                        while i < body.len() {
                            let (end, total) = (i + n16(body, i + 2), body[i + 7]);
                            let (mut j, mut all) = (i + 8, Vec::new());
                            while j < end {
                                let size = match n16(body, j + 2) {
                                    12 => n16(body, j + 10),
                                    _ => 0,
                                };
                                all.push((body[j + 4], n16(body, j + 6) as u16, size as u16));
                                assert_eq!(body[j] == 0, j + n16(body, j + 2) == end);
                                j += n16(body, j + 2);
                            }
                            assert_eq!((j, all.len()), (end, total as usize));
                            offers.push(all);
                            i = end;
                        }
                    }
                    34 => key = (n16(body, 0) as u16, body.len() - 4),
                    40 => nonce = body.to_vec(),
                    41 => notes.push((n16(body, 2) as u16, body[4..].to_vec())),
                    _ => panic!("payload {next}"),
                }
                (next, at) = (m[at], at + len);
            }
            assert_eq!(at, n);
            let asks = |kind| notes.iter().any(|n| n.0 == kind);
            let reply = |first: u8, body: &[u8]| {
                let mut r =
                    [&[0; 4], &m[..8], &[7; 8], &[first, 0x20, 34, 0x20, 0, 0, 0, 0][..]].concat();
                r.extend((28 + body.len() as u32).to_be_bytes());
                r.extend(body);
                socket.send_to(&r, from).unwrap();
            };
            let error = |kind: u16, data: &[u8]| {
                let mut b = vec![0, 0, 0, 8 + data.len() as u8, 0, 0];
                b.extend(kind.to_be_bytes());
                b.extend(data);
                reply(41, &b);
            };
            if v.cookie {
                // The first payload, for the same nonce as before.
                if !(m[16] == 41 && notes[0] == (16390, b"yum".to_vec()) && nonces.contains(&nonce))
                {
                    nonces.push(nonce);
                    error(16390, b"yum");
                    continue;
                }
            }
            assert!(
                offers.iter().flatten().any(|t| *t == (4, key.0, 0)),
                "key for no offered group"
            );
            let has = |o: &[(u8, u16, u16)], kind, id: &u16| o.contains(&(kind, *id, 0));
            let extras = offers.iter().flatten().any(|t| t.0 == 6);
            assert_eq!(extras, asks(16438));
            if extras && v.extra.is_empty() && !v.sloppy {
                match v.unknown {
                    Some(0) => {}
                    Some(e) => error(e, &[]),
                    None => error(14, &[]),
                }
                continue;
            }
            // Takes the first proposal that has one of each.
            let choose = |o: &Vec<(u8, u16, u16)>| {
                let extras = o.iter().any(|t| t.0 == 6);
                let groups = match v.beside {
                    Some(g) if extras => vec![g],
                    _ => v.groups.clone(),
                };
                let group = groups.into_iter().find(|g| has(o, 4, g))?;
                let extra = v.extra.iter().find(|e| has(o, 6, e)).copied();
                let ok = if extras { extra.is_some() || v.sloppy } else { !v.strict };
                let mut ciphers = v.ciphers.clone();
                if extras {
                    ciphers.extend(&v.only_beside);
                }
                let cipher = ciphers.into_iter().find(|c| o.contains(&(1, c.0, c.1)))?;
                v.prfs.iter().find(|h| has(o, 2, h))?;
                let aead = matches!(cipher.0, 14..=16 | 18..=20 | 28);
                assert_eq!(aead, !o.iter().any(|t| t.0 == 3), "integrity with the wrong cipher");
                if !aead {
                    v.integs.iter().find(|h| has(o, 3, h))?;
                }
                ok.then_some((group, extra))
            };
            let Some((group, extra)) = offers.iter().find_map(choose) else {
                error(14, &[]);
                continue;
            };
            if group != key.0 {
                error(17, &group.to_be_bytes());
                continue;
            }
            let size = match group {
                19 => 64,
                20 => 96,
                31 => 32,
                14 => 256,
                27 => 56,
                _ => panic!("group {group}"),
            };
            assert_eq!(key.1, size);
            count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let mut chosen = vec![(1, 20), (2, 6), (4, group)];
            chosen.extend(extra.map(|e| (6, e)));
            let mut sa = vec![0, 0, 0, 8 + 8 * chosen.len() as u8, 1, 1, 0, chosen.len() as u8];
            for (kind, id) in chosen {
                sa.extend([3, 0, 0, 8, kind, 0, 0, id as u8]);
            }
            let mut b = vec![if v.ppk { 41 } else { 0 }, 0, 0, 4 + sa.len() as u8];
            b.extend(sa);
            if v.ppk && asks(16435) {
                b.extend([0, 0, 0, 8, 0, 0]);
                b.extend(16435u16.to_be_bytes());
            }
            reply(33, &b);
        }
    });
    (addr, open)
}

#[test]
fn ipsec() {
    let new = |groups: &[u16], extra: &[u16]| Vpn {
        groups: groups.to_vec(),
        extra: extra.to_vec(),
        ciphers: vec![(20, 256)],
        prfs: vec![6],
        ..Default::default()
    };
    let kex = "Post-quantum key exchange";
    let old = "Classical key exchange removed";
    for (v, pq, groups, want) in [
        (new(&[31, 20], &[36, 37]), "ML-KEM-1024, ML-KEM-768", "X25519, P-384", (Pass, Fail)),
        (new(&[20], &[36]), "ML-KEM-768", "P-384", (Warn, Warn)),
        (new(&[14, 2], &[]), "", "MODP-2048, MODP-1024", (Fail, Fail)),
        (new(&[14, 2], &[37]), "ML-KEM-1024", "MODP-2048, MODP-1024", (Pass, Fail)),
        (Vpn { strict: true, ..new(&[20], &[37]) }, "ML-KEM-1024", "", (Pass, Pass)),
        (Vpn { sloppy: true, ..new(&[19], &[]) }, "", "P-256", (Fail, Fail)),
        (Vpn { beside: Some(20), ..new(&[14], &[37]) }, "ML-KEM-1024", "MODP-2048", (Pass, Fail)),
        (Vpn { cookie: true, ..new(&[19], &[35]) }, "ML-KEM-512", "P-256", (Warn, Fail)),
        (Vpn { ppk: true, ..new(&[19], &[]) }, "", "P-256", (Fail, Fail)),
        (Vpn { unknown: Some(7), ..new(&[19], &[]) }, "", "P-256", (Fail, Fail)),
        (Vpn { unknown: Some(0), ..new(&[19], &[]) }, "", "P-256", (Fail, Fail)),
        // It takes the group that is meant to be refused.
        (new(&[27, 19], &[37]), "ML-KEM-1024", "brainpoolP224r1, P-256", (Pass, Fail)),
    ] {
        let decoy = v.groups[0] == 27;
        let ppk = v.ppk;
        let (addr, open) = vpn(v);
        let r = crate::ike::scan(&addr, limits(1));
        assert_eq!(r.error, "");
        assert_eq!(r.algorithms["ike_pqc"].join(", "), pq);
        assert_eq!(r.algorithms["ike_group"].join(", "), groups);
        assert_eq!((status(&r, kex), status(&r, old)), want, "{pq} {groups}");
        assert_eq!(r.pqc_key_exchange, !pq.is_empty());
        let weak = r.weak().join(", ");
        let titles: Vec<bool> = r.advice.iter().map(|a| a.is_urgent()).collect();
        let want = [(pq.is_empty(), true), (!weak.is_empty(), false)];
        assert_eq!(titles, want.iter().filter(|w| w.0).map(|w| w.1).collect::<Vec<_>>());
        assert!(weak.is_empty() || r.summary.contains(&format!("{weak}.\n")));
        assert!(weak.is_empty() || r.advice.last().unwrap().notes[0].contains(&weak));
        assert_eq!(r.findings[0].detail.contains("RFC 8784"), ppk);
        assert_eq!(r.weak().join(""), if groups.contains("1024") { "MODP-1024" } else { "" });
        if !decoy {
            // Some servers block a computer after five.
            assert_eq!(open.load(std::sync::atomic::Ordering::Relaxed), 1);
        }
    }
    // It knows neither this computer nor its proposals.
    let r = crate::ike::scan(&vpn(new(&[], &[])).0, limits(1));
    assert!(r.error.contains("declined everything"), "{}", r.error);
    // Nobody answers, or nobody is there.
    let quiet = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = quiet.local_addr().unwrap().to_string();
    let r = crate::ike::scan(&addr, limits(1));
    assert!(r.silent && !r.closed && r.error.starts_with("no answer"), "{}", r.error);
    drop(quiet);
    let r = crate::ike::scan(&addr, limits(1));
    assert!(r.silent, "{}", r.error);
}

#[test]
fn ipsec_ciphers_and_hashes() {
    let old = Vpn {
        groups: vec![14],
        ciphers: vec![(12, 256), (12, 128), (3, 0)],
        prfs: vec![5, 2, 1],
        integs: vec![12, 2, 1],
        ..Default::default()
    };
    let good = Vpn {
        groups: vec![20],
        extra: vec![37],
        ciphers: vec![(20, 256)],
        prfs: vec![7, 6],
        ..Default::default()
    };
    let cbc = Vpn { ciphers: vec![(12, 256)], prfs: vec![6], integs: vec![13], ..good.clone() };
    let mixed = Vpn { only_beside: vec![(28, 0)], ..good.clone() };
    let strict = Vpn { strict: true, ..good.clone() };
    // Only one cipher that hardly anyone uses, next to a good one.
    let rare = Vpn { ciphers: vec![(20, 256), (16, 192)], ..good.clone() };
    let camellia =
        Vpn { integs: vec![14], ciphers: vec![(20, 256), (23, 256), (6, 128)], ..good.clone() };
    let every = Vpn {
        ciphers: vec![(20, 256), (20, 128), (18, 256), (2, 0), (12, 256)],
        prfs: vec![1, 2, 4, 5, 6, 7, 8],
        integs: vec![14],
        ..good.clone()
    };
    let hashes = "HMAC-SHA-512, HMAC-SHA-384";
    for (v, want, ciphers, prfs, integs, weak) in [
        (&good, (Pass, Pass), "AES-256-GCM", hashes, "", ""),
        (&strict, (Pass, Pass), "AES-256-GCM", hashes, "", ""),
        (&mixed, (Fail, Pass), "AES-256-GCM, ChaCha20-Poly1305", hashes, "", ""),
        (&rare, (Fail, Pass), "AES-256-GCM, AES-192-CCM", hashes, "", ""),
        (
            &camellia,
            (Fail, Pass),
            "AES-256-GCM, Camellia-256-CBC, CAST-128",
            hashes,
            "HMAC-SHA-512",
            "CAST-128",
        ),
        (&cbc, (Warn, Pass), "AES-256-CBC", "HMAC-SHA-384", "HMAC-SHA-384", ""),
        (
            &old,
            (Fail, Fail),
            "AES-256-CBC, AES-128-CBC, 3DES",
            "HMAC-SHA-256, HMAC-SHA-1, HMAC-MD5",
            "HMAC-SHA-256, HMAC-SHA-1, HMAC-MD5",
            "3DES, HMAC-MD5",
        ),
        (
            &every,
            (Fail, Fail),
            "AES-256-GCM, AES-128-GCM, AES-256-GCM-8, AES-256-CBC, DES",
            "HMAC-SHA-512, HMAC-SHA-384, HMAC-SHA-256, HMAC-SHA-1, AES-XCBC, AES-CMAC, HMAC-MD5",
            "HMAC-SHA-512",
            "DES, HMAC-MD5",
        ),
    ] {
        let (addr, open) = vpn(v.clone());
        let r = crate::ike::scan(&addr, limits(1));
        assert_eq!((status(&r, "Ciphers"), status(&r, "Hashes")), want, "{ciphers}");
        let names = |kind| r.algorithms.get(kind).map(|l| l.join(", ")).unwrap_or_default();
        assert_eq!(names("ike_cipher"), ciphers);
        assert_eq!((names("ike_prf").as_str(), names("ike_integrity").as_str()), (prfs, integs));
        assert_eq!(r.weak().join(", "), weak);
        assert!(r.summary.contains("(ESP)"));
        assert_eq!(open.load(std::sync::atomic::Ordering::Relaxed), 1);
    }
    // The key exchange is still reported if the VPN then stops answering.
    let r = crate::ike::scan(&vpn(Vpn { tired: true, ..good }).0, limits(1));
    assert!(r.pqc_key_exchange && r.error.is_empty());
    assert_eq!(status(&r, "Ciphers"), Warn);
    let all = format!("{:?}", r.findings);
    assert!(all.contains("could not be read: the VPN stopped answering"), "{all}");
}

#[test]
fn malformed_ike_is_rejected() {
    use crate::ike::{Answer, parse};
    let spi = [1; 8];
    let mut m = [[1; 8], [7; 8], [41, 0x20, 34, 0x20, 0, 0, 0, 0]].concat();
    m.extend([0, 0, 0, 38, 0, 0, 0, 10, 0, 0, 0, 17, 0, 20]);
    assert_eq!(parse(&m, spi), Some(Ok(Answer::Wants(20))));
    assert_eq!(parse(&m, [2; 8]), None);
    for i in 0..m.len() {
        assert_eq!(parse(&m[..i], spi), None);
        // Any byte can be wrong, without a crash.
        for b in [0, 1, 3, 33, 255] {
            let mut m = m.clone();
            m[i] = b;
            let _ = parse(&m, spi);
        }
    }
    m[31] = 3; // shorter than its own header
    assert_eq!(parse(&m, spi), None);
}

#[test]
fn starttls_dialogues() {
    use std::io::{BufRead, BufReader, Write};
    // Each step is a line to wait for and the reply to send.
    let smtp =
        [("", "220-hi\r\n220 x\r\n"), ("EHLO", "250-x\r\n250 y\r\n"), ("STARTTLS", "220 go\r\n")];
    let imap = [("", "* OK hi\r\n"), ("a STARTTLS", "* x\r\na OK go\r\n")];
    let pop3 = [("", "+OK hi\r\n"), ("STLS", "+OK go\r\n")];
    // The middle line of a long greeting can look like anything.
    let ftp = [("", "220-hi\r\n welcome\r\n220 x\r\n"), ("AUTH TLS", "234 go\r\n")];
    let ftp_plain = [("", "220 x\r\n"), ("AUTH TLS", "500 what?\r\n")];
    let ftp_full = [("", "421 too many users\r\n")];
    let refused = [("", "+OK hi\r\n"), ("STLS", "-ERR no\r\n")];
    for (proto, steps, ok) in [
        ("smtp", &smtp[..], true),
        ("imap", &imap, true),
        ("pop3", &pop3, true),
        ("pop3", &refused, false),
        ("ftp", &ftp, true),
        ("ftp", &ftp_plain, false),
        ("ftp", &ftp_full, false),
    ] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        std::thread::scope(|s| {
            s.spawn(|| {
                let (mut c, _) = listener.accept().unwrap();
                let mut lines = BufReader::new(c.try_clone().unwrap()).lines();
                for (want, reply) in steps {
                    if !want.is_empty() {
                        assert!(lines.next().unwrap().unwrap().starts_with(want));
                    }
                    c.write_all(reply.as_bytes()).unwrap();
                }
            });
            let mut c = crate::net::Conn::dial(&addr, limits(5)).unwrap();
            assert_eq!(tls::start_tls(&mut c, proto).is_ok(), ok, "{proto}");
        });
    }
}

#[test]
fn ftp_always_mentions_files() {
    for (pqc_key_exchange, want) in [(true, 1), (false, 2)] {
        let protocol = "ftp+starttls".into();
        let r = Report { protocol, pqc_key_exchange, ..Default::default() };
        let advice = crate::advice::advise(&r);
        assert_eq!(advice.len(), want);
        assert!(advice.last().unwrap().title.contains("files"));
    }
}

#[test]
fn ssh_advice_fits_the_version() {
    for (banner, bits, want, not) in [
        (
            "SSH-2.0-OpenSSH_9.9",
            3072,
            "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256\"",
            "evil",
        ),
        ("SSH-2.0-OpenSSH_10.6p1", 3072, "sshd -t && systemctl reload sshd\"", "sha1"),
        ("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3", 2048, "sshd -t && systemctl reload ssh\"", "mlkem"),
        ("SSH-2.0-OpenSSH_8.4", 3072, "upgrade to OpenSSH 9.9", "sntrup"),
        ("SSH-2.0-dropbear_2025.1", 3072, "own settings", "sshd_config"),
        ("SSH-2.0-OpenSSH_for_Windows_9.5", 3072, "own settings", "sshd_config"),
    ] {
        let k = KexInit {
            kex: list(&[
                "curve25519-sha256",
                "ecdh-sha2-nistp256",
                "evil;name",
                "diffie-hellman-group14-sha1",
            ]),
            host_keys: list(&["rsa-sha2-512", "ssh-ed25519"]),
            ciphers: list(&["aes128-ctr"]),
            macs: list(&["hmac-sha1"]),
        };
        let mut r = Report { protocol: "ssh".into(), product: banner.into(), ..Default::default() };
        ssh::judge(&mut r, &k, Some(Ok(bits)));
        r.algorithms.insert("kex", k.kex);
        r.algorithms.insert("host_key", k.host_keys);
        r.algorithms.insert("rsa_host_key_bits", vec![bits.to_string()]);
        let got = format!("{:?}", crate::advice::advise(&r));
        assert!(got.contains(want) && !got.contains(not), "{banner}: {got}");
        assert!(!got.contains(",ecdh-sha2-nistp256"), "{banner}: {got}");
    }
}

#[test]
fn mldsa44_host_key() {
    use crate::policy::{MLDSA44_KEY as ML, grade, ssh_host_key};
    let only = "nistp384 HostKeyAlgorithms ssh-mldsa44-ed25519 Ciphers";
    let cert = "ssh-mldsa44-ed25519-cert";
    let created = "HostKey /etc/ssh/ssh_host_mldsa44_ed25519_key HostKeyAlgorithms ssh-mldsa44-ed25519,ecdsa-sha2-nistp384 ";
    for (keys, status, want) in [
        (&[ML][..], Warn, only),
        (&[cert, ML], Warn, only),
        (
            &[ML, "rsa-sha2-512"],
            Warn,
            "nistp384 HostKeyAlgorithms ssh-mldsa44-ed25519,rsa-sha2-512 Ciphers",
        ),
        (&[ML, "ssh-ed25519"], Fail, created),
    ] {
        assert_eq!(grade(keys, ssh_host_key).0, status, "{keys:?}");
        let k = KexInit {
            kex: list(&["mlkem768x25519-sha256"]),
            host_keys: list(keys),
            ciphers: list(&["aes128-ctr"]),
            macs: list(&["hmac-sha1"]),
        };
        let mut r = Report {
            protocol: "ssh".into(),
            product: "SSH-2.0-OpenSSH_10.6".into(),
            ..Default::default()
        };
        ssh::judge(&mut r, &k, Some(Ok(3072)));
        r.algorithms.insert("kex", k.kex);
        r.algorithms.insert("host_key", k.host_keys);
        r.algorithms.insert("rsa_host_key_bits", vec!["3072".into()]);
        let got = crate::advice::advise(&r).last().unwrap().config.join(" ");
        assert!(got.contains(want), "{keys:?}: {got}");
    }
}

#[test]
fn login_details() {
    use crate::login::{Login, login};
    const X: &str = "curve25519-sha256";
    const ML: &str = "mlkem768x25519-sha256";
    const SN: &str = crate::advice::SNTRUP_KEX;
    let no_end = format!("kexcheck-kex\n{ML}");
    for bad in ["", "welcome\n", &no_end, "kexcheck-kex\nkexcheck-policy\nkexcheck-end\n"] {
        assert!(Login::parse(bad).is_err(), "{bad:?}");
    }
    let sntrup = format!("KexAlgorithms {SN},");
    // What the server prints, then what is and is not in the report.
    for (printed, policy, want, not) in [
        (
            format!("{X}\n{ML}\nmlkem';rm -rf ~'\nmlkem\x1b[2J"),
            "",
            "turned off in settings",
            "rm -rf",
        ),
        (format!("{X}\r\n{ML}\r"), "DEFAULT", "its system crypto policy, DEFAULT.", "ssh -Q kex |"),
        (format!("{X}\n{SN}"), "$(evil)", &sntrup, "evil"),
        (X.to_string(), "FIPS", "find out why", "KexAlgorithms sntrup"),
    ] {
        let text =
            format!("motd\nkexcheck-kex\n{printed}\nkexcheck-policy\n{policy}\nkexcheck-end\n");
        let k =
            KexInit { kex: list(&[X]), host_keys: list(&["rsa-sha2-512"]), ..Default::default() };
        let mut r = Report {
            protocol: "ssh".into(),
            product: "SSH-2.0-OpenSSH_9.9".into(),
            login: Some(Login::parse(&text).unwrap()),
            ..Default::default()
        };
        r.list_ssh_methods(&k.kex);
        ssh::judge(&mut r, &k, None);
        r.algorithms.insert("kex", k.kex);
        r.algorithms.insert("host_key", k.host_keys);
        let got =
            format!("{:?} {:?} {:?}", r.methods, r.server_details(), crate::advice::advise(&r));
        assert!(got.contains(want) && !got.contains(not), "{printed:?}: {got}");
    }
    let supported = list(&[SN, ML, X]);
    let mut r =
        Report { login: Some(Login { supported, ..Default::default() }), ..Default::default() };
    r.list_ssh_methods(&list(&[ML, X]));
    let got: Vec<_> = r.methods.iter().map(|m| (m.name.as_str(), m.status)).collect();
    assert_eq!(got, [(ML, "offered"), (SN, "turned off in settings")]);
    let second = std::time::Duration::from_secs(1);
    assert!(!login("x", "-oProxyCommand=x", 22, "", second).error.is_empty());
    assert_eq!(Target::parse("ssh://me@h").unwrap()[0].user, "me");
}

#[test]
fn host_key_advice() {
    use crate::advice::advise_host_key;
    use crate::client::Client;
    use crate::login::Login;
    use crate::policy::MLDSA44_KEY as ML;
    const ED: &str = "ssh-ed25519";
    const SERVER: &str = "Optional: add";
    const CLIENT: &str = "Optional, on this computer";
    let evil = format!("{ML}\nssh-mldsa';evil");
    let cert = format!("{ED}\n{ML}-cert");
    let config = format!("Host h\\n    HostKeyAlgorithms ^{ML}");
    // `supported` is printed by the server; empty without a login.
    for (product, offered, supported, wants, want, not) in [
        ("OpenSSH_10.6", &[ED][..], ML, &[ED, ML][..], "once the server has that key", "evil"),
        ("OpenSSH_10.6", &[ED], ML, &[ML, ED], SERVER, CLIENT),
        ("OpenSSH_10.6", &[ED], &evil, &[ED], "ssh-keygen -t mldsa44", CLIENT),
        ("OpenSSH_9.9", &[ED], &cert, &[ED, ML], "[]", "Optional"),
        ("OpenSSH_10.6", &[ED], "", &[ED, ML], "[]", "Optional"),
        ("other", &[ED], ML, &[ED, ML], "[]", "Optional"),
        // Already there: only this computer is left.
        ("OpenSSH_10.6", &[ED, ML], "", &[ED, ML], &config, SERVER),
        ("OpenSSH_10.6", &[ED, ML], ML, &[ML, ED], "[]", "Optional"),
    ] {
        let text = format!(
            "kexcheck-kex\ncurve25519-sha256\nkexcheck-key\n{supported}\nkexcheck-policy\nkexcheck-end\n"
        );
        let mut r = Report {
            target: "h:2222".into(),
            protocol: "ssh".into(),
            product: format!("SSH-2.0-{product}"),
            login: (!supported.is_empty()).then(|| Login::parse(&text).unwrap()),
            client: Some(Client { host_keys: list(wants), ..Default::default() }),
            ..Default::default()
        };
        r.algorithms.insert("host_key", list(offered));
        let got = format!("{:?}", advise_host_key(&r));
        assert!(got.contains(want) && !got.contains(not), "{product} {supported}: {got}");
    }
}

#[test]
fn apache_advice() {
    use crate::advice::{APACHE_GROUPS, advise};
    use crate::cert::server_header;
    for (head, want) in [
        ("HTTP/1.1 200 OK\r\nserver:  Apache/2.4.62 (Red Hat) \r\n\r\n", "Apache/2.4.62 (Red Hat)"),
        ("HTTP/1.1 200 OK\r\nDate: x\r\n\r\nServer: body", ""),
        ("* OK IMAP\r\nServer: x\r\n", ""),
        ("", ""),
    ] {
        assert_eq!(server_header(head), want, "{head:?}");
    }
    let write = format!("'{APACHE_GROUPS}' > /etc/httpd/conf.d/pqc.conf");
    let old = format!("'SSLProtocol -all +TLSv1.2 +TLSv1.3' '{APACHE_GROUPS}");
    let other = format!("For Apache: {APACHE_GROUPS}");
    let reload = "apache2ctl -t && systemctl reload apache2";
    let strict = "Optional: follow the advisory fully (Apache)";
    for (product, version, pqc, want, not) in [
        ("Apache/2.4.62 (Red Hat) OpenSSL/3.5.10", "TLS 1.3", false, write.as_str(), "nginx"),
        ("Apache/2.4.62 (Red Hat)", "TLS 1.2", false, &old, "Debian"),
        ("Apache/2.4.66 (Debian)", "TLS 1.3", false, reload, "httpd"),
        ("Apache", "TLS 1.3", false, "On Debian and Ubuntu", "nginx"),
        ("Apache';evil", "TLS 1.3", true, strict, "evil"),
        ("nginx/1.28", "TLS 1.3", false, "ssl_ecdh_curve", "Apache"),
        ("", "TLS 1.3", false, &other, "httpd"),
    ] {
        let mut r = Report {
            target: "h:443".into(),
            protocol: "tls".into(),
            product: product.into(),
            pqc_key_exchange: pqc,
            ..Default::default()
        };
        r.algorithms.insert("version", list(&[version]));
        r.add(Fail, 2, "x", "", "");
        let got = format!("{:?}", advise(&r));
        assert!(got.contains(want) && !got.contains(not), "{product} {version}: {got}");
        // Red Hat's system-wide policy comes first where it can help.
        let policy = !pqc
            && version == "TLS 1.3"
            && product.starts_with("Apache")
            && !product.contains("Debian");
        assert_eq!(got.contains("update-crypto-policies"), policy, "{product} {version}: {got}");
        let advice = advise(&r);
        assert_eq!(advice.iter().filter(|a| a.is_urgent()).count(), usize::from(!pqc), "{got}");
        assert_eq!(advice[0].is_urgent(), !pqc, "{got}");
    }
}

#[test]
fn one_closed_port_of_a_bare_host_is_fine() {
    use crate::net::Error::Closed;
    for (ssh, tls, errors) in [(false, true, 0), (true, false, 0), (true, true, 2)] {
        let mut reports = [ssh, tls].map(|closed| match closed {
            true => Report::default().fail(Closed),
            false => Report::default(),
        });
        crate::excuse_closed_ports(&Target::parse("h").unwrap(), &mut reports);
        assert_eq!(reports.iter().filter(|r| !r.error.is_empty()).count(), errors);
    }
}

#[test]
fn client_side() {
    use crate::client::Client;
    const ML: &str = "mlkem768x25519-sha256";
    const P256: &str = "ecdh-sha2-nistp256";
    const X: &str = "curve25519-sha256";
    let fix = "KexAlgorithms ^mlkem768x25519-sha256";
    for (wants, extra, server, kex, advice, summary) in [
        // macOS defaults: a server with P-256, one without it, one without PQ.
        (
            &[P256, ML, X][..],
            &[][..],
            &[ML, X, P256][..],
            P256,
            fix,
            "asks for a classical one first",
        ),
        (&[P256, ML, X], &[], &[X, ML], ML, "None", "can connect with post-quantum"),
        (&[P256, ML, X], &[], &[X], X, fix, "this server offers none"),
        // A good client is not to blame for the server.
        (&[ML, X], &[], &[X], X, "None", "this server offers none"),
        (
            &[ML, X],
            &[],
            &[crate::advice::SNTRUP_KEX, X],
            X,
            "None",
            "no post-quantum method in common",
        ),
        // Turned off in the settings, and not available at all.
        (&[X], &[ML], &[ML, X], X, fix, "its settings turn them off"),
        (&[X], &[], &[ML, X], X, "upgrade", "It has no post-quantum method."),
        (&[X], &[ML], &[ML], "", fix, "cannot connect"),
    ] {
        let supported = list(&[wants, extra].concat());
        let mut c = Client { wants: list(wants), supported, ..Default::default() };
        c.negotiate(&list(server));
        let got = format!("{:?}", c.advise());
        assert_eq!(c.kex, kex);
        assert!(got.contains(advice), "{wants:?} {server:?}: {got}");
        let (result, details) = c.summary();
        let got = format!("{result} {}", details);
        assert!(got.contains(summary), "{wants:?} {server:?}: {got}");
    }
    let mut c = Client {
        wants: list(&[ML, "mlkem768nistp256-sha256", "sntrup761x25519-sha512", X]),
        supported: list(&[crate::advice::SNTRUP_KEX, ML, X]),
        ..Default::default()
    };
    c.negotiate(&list(&[X, "sntrup761x25519-sha512", ML]));
    let got: Vec<_> = c.methods.iter().map(|m| (m.name.as_str(), m.status)).collect();
    let want = [
        (ML, "used with this server"),
        ("mlkem768nistp256-sha256", "not offered by server"),
        ("sntrup761x25519-sha512", "also offered by server"),
        (crate::advice::SNTRUP_KEX, "turned off in settings"),
    ];
    assert_eq!(got, want);
    assert!(Client::local("-oProxyCommand=x", 22, &[]).is_none());
}

#[test]
fn mac_server() {
    use crate::login::Login;
    let ciphers =
        ["aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com"];
    let macs = ["hmac-sha2-256-etm@openssh.com", "hmac-sha2-256", "umac-64-etm@openssh.com"];
    let swapped = [macs[1], macs[0], macs[2]];
    const PLAIN: &str = "SSH-2.0-OpenSSH_10.6";
    const GUESS: &str = "probably macOS";
    for (product, macs, uname, system, want, not) in [
        (PLAIN, &macs, "", GUESS, "If uname does not print Darwin", "systemctl"),
        (PLAIN, &macs, "Darwin", "macOS", "sudo -s", "Darwin"),
        // A login beats the guess.
        (PLAIN, &macs, "Linux", "Linux", "systemctl reload sshd", "sudo"),
        (PLAIN, &swapped, "Darwin", "macOS", "new sshd for each connection", "systemctl"),
        (PLAIN, &swapped, "", "", "systemctl reload sshd", "sudo"),
        ("SSH-2.0-OpenSSH_10.6 Debian-1", &macs, "", "", "systemctl reload ssh\"", "sudo"),
        (PLAIN, &swapped, "$(evil)", "", "systemctl reload sshd", "evil"),
    ] {
        let k = KexInit {
            kex: list(&["ecdh-sha2-nistp256", "mlkem768x25519-sha256"]),
            host_keys: list(&["rsa-sha2-512", "ssh-ed25519"]),
            ciphers: list(&ciphers),
            macs: list(macs),
        };
        let text = format!(
            "kexcheck-system\n{uname}\nkexcheck-kex\nmlkem768x25519-sha256\nkexcheck-policy\nkexcheck-end\n"
        );
        let mut r = Report {
            protocol: "ssh".into(),
            product: product.into(),
            login: (!uname.is_empty()).then(|| Login::parse(&text).unwrap()),
            ..Default::default()
        };
        ssh::judge(&mut r, &k, Some(Ok(3072)));
        for (name, l) in
            [("kex", k.kex), ("host_key", k.host_keys), ("cipher", k.ciphers), ("mac", k.macs)]
        {
            r.algorithms.insert(name, l);
        }
        r.find_system();
        assert_eq!(r.system, system, "{product} {uname}");
        let got = format!("{:?}", crate::advice::advise(&r));
        assert!(got.contains(want) && !got.contains(not), "{product} {uname}: {got}");
    }
}

#[test]
fn summary_says_what_is_left() {
    const PQ: &str = "mlkem768x25519-sha256";
    let modern = [PQ, "curve25519-sha256"];
    let sha1 = [PQ, "diffie-hellman-group14-sha1"];
    let urgent = [PQ, "ecdh-sha2-nistp256"];
    let strict = [PQ, "ecdh-sha2-nistp384"];
    let (gcm, cbc) = ("aes256-gcm@openssh.com", "3des-cbc");
    let optional = Some("Optional: follow the advisory fully");
    let plain = Some("Follow the advisory fully");
    for (kex, cipher, bits, want, title) in [
        (&modern[..], gcm, 3072, "The urgent part is done", optional),
        (&strict, gcm, 3072, "Nothing has to change now", None),
        (&sha1, gcm, 3072, "turn it off: diffie-hellman-group14-sha1", plain),
        (&modern, cbc, 3072, "turn it off: 3des-cbc", plain),
        (&modern, gcm, 1024, "turn it off: RSA-1024 host key", plain),
        // The first recommendation is still to be done.
        (&urgent, gcm, 3072, "", Some("Do now: make Macs use post-quantum key exchange")),
        (&["curve25519-sha256"], gcm, 3072, "", Some("Do now: turn on post-quantum key exchange")),
        // Weak methods are named even then.
        (
            &["curve25519-sha256"],
            cbc,
            3072,
            "Start with the first recommendation. Some of the rest is weak even today. Replace it or\nturn it off: 3des-cbc",
            Some("Do now: turn on post-quantum key exchange"),
        ),
    ] {
        let k = KexInit {
            kex: list(kex),
            host_keys: list(&["rsa-sha2-512"]),
            ciphers: list(&[cipher]),
            macs: list(&["hmac-sha2-512"]),
        };
        let mut r = Report {
            protocol: "ssh".into(),
            product: "SSH-2.0-OpenSSH_10.6".into(),
            ..Default::default()
        };
        ssh::judge(&mut r, &k, Some(Ok(bits)));
        r.algorithms.insert("kex", k.kex);
        r.algorithms.insert("host_key", k.host_keys);
        r.algorithms.insert("cipher", k.ciphers);
        r.algorithms.insert("rsa_host_key_bits", vec![bits.to_string()]);
        r.advice = crate::advice::advise(&r);
        r.summarize();
        assert!(
            r.summary.contains(want) && r.summary.is_empty() == want.is_empty(),
            "{kex:?} {cipher}: {}",
            r.summary
        );
        assert_eq!(r.advice.first().map(|a| a.title.as_str()), title, "{kex:?} {cipher}");
    }
}

#[test]
fn weak_today() {
    for (kind, name, weak) in [
        ("version", "TLS 1.0", true),
        ("version", "TLS 1.2", false),
        ("cipher", "TLS_RSA_WITH_3DES_EDE_CBC_SHA", true),
        ("cipher", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", false),
        ("cipher", "chacha20-poly1305@openssh.com", false),
        ("dhe", "DHE 1024-bit", true),
        ("dhe", "DHE 2048-bit", false),
        ("certificate_key", "RSA-1024", true),
        ("certificate_key", "RSA-2048", false),
        ("certificate_key", "ECDSA P-256", false),
        ("certificate_signature", "ECDSA-SHA1", true),
        ("certificate_signature", "SHA256-RSA", false),
        ("host_key", "ssh-rsa", true),
        ("host_key", "ssh-ed25519", false),
        ("mac", "hmac-md5-96", true),
        ("ike_cipher", "3DES", true),
        ("ike_cipher", "AES-128-CBC", false),
        ("ike_prf", "HMAC-MD5", true),
        ("ike_integrity", "HMAC-SHA-1", false),
        ("ike_group", "MODP-1536", true),
        ("ike_group", "MODP-1024-160", true),
        ("ike_group", "P-192", true),
        ("ike_group", "MODP-2048-256", false),
        ("ike_group", "P-256", false),
    ] {
        let mut r = Report::default();
        r.algorithms.insert(kind, list(&[name]));
        assert_eq!(!r.weak().is_empty(), weak, "{kind} {name}");
    }
}

#[test]
fn report_fits_the_terminal() {
    use crate::client::Client;
    use crate::report::render;
    let k = KexInit {
        kex: list(&["mlkem768x25519-sha256", "curve25519-sha256", "ecdh-sha2-nistp384"]),
        host_keys: list(&["rsa-sha2-512", "ssh-ed25519", "evil\x1b[2J"]),
        ciphers: list(&["aes256-gcm@openssh.com", "aes128-ctr"]),
        macs: list(&["hmac-sha2-256-etm@openssh.com", "umac-128-etm@openssh.com", "hmac-sha1"]),
    };
    let mut c = Client {
        wants: list(&["mlkem768x25519-sha256", "sntrup761x25519-sha512"]),
        ..Default::default()
    };
    c.negotiate(&k.kex);
    let mut r = Report {
        target: "h:22".into(),
        protocol: "ssh".into(),
        product: "SSH-2.0-OpenSSH_9.9".into(),
        client: Some(c),
        ..Default::default()
    };
    ssh::judge(&mut r, &k, Some(Ok(3072)));
    r.list_ssh_methods(&k.kex);
    r.algorithms.insert("kex", k.kex);
    r.algorithms.insert("host_key", k.host_keys);
    r.advice = crate::advice::advise(&r);
    r.summarize();
    for width in [60, 80, 100] {
        let text = render(&r, width, false, true);
        for l in text.lines() {
            // Only commands and the link may be wider.
            let fits = l.chars().count() <= width
                || l.starts_with("          ")
                || l == format!("  {}", crate::ADVISORY);
            assert!(fits, "{width}: {l}");
        }
        assert!(!text.contains('\x1b'), "{text}");
        let one_line = text.split_whitespace().collect::<Vec<_>>().join(" ");
        for want in [
            "RESULT 4 FAIL, 1 WARN, 1 PASS The urgent part is done",
            "Method Server This computer mlkem768x25519-sha256 offered used",
            "sntrup761x25519-sha512 not offered supported",
            "FAIL Ciphers not approved aes128-ctr NSA action 1 use AES with 256-bit keys.",
            "not approved In neither of the NSA's lists",
            "1. Optional: follow the advisory fully",
        ] {
            assert!(one_line.contains(want), "{width}: {want}: {text}");
        }
        // The conclusion comes first, and the worst checks before the others.
        let at = |s: &str| text.find(s).expect(s);
        assert!(at("RESULT") < at("CHECKS") && at("FAIL  Ciphers") < at("PASS  RSA"));
    }
    assert!(crate::USAGE.contains(crate::ADVISORY));
    assert!(!render(&r, 80, false, false).contains(crate::ADVISORY));
    // Every check that can fail says what the advisory asks for.
    for f in r.findings.iter().filter(|f| f.status != Pass) {
        assert!(!f.nsa.is_empty(), "{}", f.check);
    }
    assert!(render(&r, 80, true, false).contains("\x1b[31mFAIL\x1b[0m"));
}

/// The shell must read a command the same way after it is split.
#[test]
#[cfg(unix)]
fn split_commands_do_the_same() {
    use crate::report::split_command;
    let sh = |c: &str| {
        let out = std::process::Command::new("sh").args(["-c", c]).output().unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    let command = "printf '%s\\n' 'KexAlgorithms a,b' 'MACs c' > /dev/stdout";
    let split = split_command(command);
    assert_eq!(split.lines().count(), 4, "{split}");
    assert_eq!(sh(&split), "KexAlgorithms a,b\nMACs c\n");
    assert_eq!(sh(&split), sh(command));
    for same in ["sshd -t && systemctl reload sshd", "printf '%s\\n' 'one' > f"] {
        assert_eq!(split_command(same), same);
    }
}

/// Old versions are often found on devices that manage SSH themselves.
#[test]
fn appliances() {
    for (product, kex, warn) in [
        ("SSH-2.0-OpenSSH_8.2", "curve25519-sha256", true),
        ("SSH-2.0-OpenSSH_9.9", "curve25519-sha256", false),
        ("SSH-2.0-OpenSSH_9.9", "mlkem768x25519-sha256", false),
    ] {
        let k = KexInit {
            kex: list(&[kex]),
            host_keys: list(&["ssh-ed25519"]),
            ciphers: list(&["aes128-ctr"]),
            macs: list(&["hmac-sha1"]),
        };
        let mut r = Report {
            target: "h:22".into(),
            protocol: "ssh".into(),
            product: product.into(),
            ..Default::default()
        };
        ssh::judge(&mut r, &k, None);
        r.algorithms.insert("kex", k.kex);
        r.algorithms.insert("host_key", k.host_keys);
        let advice = crate::advice::advise(&r);
        assert!(advice.len() > 1 || !warn);
        for a in &advice {
            assert_eq!(a.notes.iter().any(|n| n.contains("a NAS")), warn, "{product} {kex}: {a:?}");
        }
    }
}

#[test]
fn networks() {
    let hosts = |arg: &str| -> Vec<String> {
        let all = Target::parse(arg).unwrap();
        all.iter().map(|t| format!("{}://{}:{} {}", t.scheme, t.host, t.port, t.range)).collect()
    };
    let all = hosts("192.168.1.77/24");
    assert_eq!(all.len(), 2 * 254);
    assert_eq!(all[0], "ssh://192.168.1.1:22 true");
    assert_eq!(all[507], "tls://192.168.1.254:443 true");
    assert_eq!(hosts("ssh://10.0.0.0/30"), ["ssh://10.0.0.1:22 true", "ssh://10.0.0.2:22 true"]);
    assert_eq!(hosts("tls://10.0.0.0:8443/31")[0], "tls://10.0.0.0:8443 true");
    assert_eq!(hosts("ssh://10.0.0.9/32"), ["ssh://10.0.0.9:22 true"]);
    assert_eq!(hosts("10.0.0.0/20").len(), 2 * 4094);
    // Paths of a page, not networks.
    assert_eq!(hosts("https://10.0.0.1/24"), ["tls://10.0.0.1:443 false"]);
    assert_eq!(hosts("https://example.com/24"), ["tls://example.com:443 false"]);
    for bad in ["10.0.0.0/19", "10.0.0.0/0", "10.0.0.0/33", "fe80::1/64", "[::1]/64"] {
        assert!(Target::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn network_table() {
    use crate::report::{Sweep, table};
    let new = |target: &str, protocol: &str, pq| Report {
        target: target.into(),
        protocol: protocol.into(),
        pqc_key_exchange: pq,
        ..Default::default()
    };
    let mut old = new("10.0.0.2:443", "tls", false);
    old.algorithms.insert("version", list(&["TLS 1.0"]));
    let odd = new("10.0.0.3:2222", "ssh", true).fail(Error::Other("evil\x1b[2J".into()));
    let reports = [new("10.0.0.1:22", "ssh", true), new("10.0.0.1:443", "tls", true), old, odd];
    let refused = crate::report::Refused { hosts: list(&["10.0.0.9"]), ports: vec![22] };
    let sweep = Sweep {
        name: "10.0.0.0/24".into(),
        addresses: 254,
        ssh: true,
        tls: true,
        time: std::time::Duration::from_millis(1540),
        refused: &refused,
    };
    let text = table(&reports, &sweep, 80, false);
    for want in [
        "3 servers answered on SSH or TLS, out of 254 addresses. It took 1.5 s.",
        "1 server lacks post-quantum key exchange.",
        "10.0.0.1         yes    yes\n",
        "10.0.0.2         -      NO     TLS: TLS 1.0",
        "10.0.0.3:2222    error  -      SSH: evil?[2J",
        "          kexcheck 10.0.0.2\n",
        "REFUSED PORT 22\n  10.0.0.9\n",
    ] {
        assert!(text.contains(want), "{want}: {text}");
    }
    let odd = table(&[new("10.0.0.3:2222", "ssh", false)], &sweep, 80, false);
    assert!(odd.contains("kexcheck ssh://10.0.0.3:2222"), "{odd}");
}

#[test]
fn refused_ports() {
    // .1 answers on one port, .2 refuses both, .3 refuses one, .4 is unused.
    let targets = [Target::parse("10.0.0.0/29").unwrap(), Target::parse("10.0.1.1").unwrap()];
    let targets = targets.concat();
    let closed = || Report::default().fail(Error::Closed);
    let unused = || Report::default().fail(Error::Unreachable("timed out".into()));
    let mut reports = vec![closed(), Report::default(), closed(), closed(), unused(), closed()];
    reports.extend((0..6).map(|_| unused()));
    reports.extend([closed(), closed()]); // not from a network
    let found = crate::refused(&targets, &reports);
    assert_eq!((&found.hosts, &found.ports), (&list(&["10.0.0.2", "10.0.0.3"]), &vec![22, 443]));
    let text = found.render(80, false);
    assert!(text.contains("PORTS 22 AND 443\n  10.0.0.2\n  10.0.0.3\n\n"), "{text}");
    // .2 also answers on a port that was given by itself.
    let more = [&targets[..], &Target::parse("ssh://10.0.0.2:1221").unwrap()].concat();
    reports.push(Report::default());
    assert_eq!(crate::refused(&more, &reports).hosts, ["10.0.0.3"]);
    reports.iter_mut().for_each(|r| r.closed = false);
    assert_eq!(crate::refused(&targets, &reports).render(80, false), "");
}

/// Waits until a port refuses connections. A program that another test starts
/// can keep a copy of the listener for a moment after it is dropped.
fn wait_closed(addr: &std::net::SocketAddr) {
    for _ in 0..200 {
        match std::net::TcpStream::connect(addr) {
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => return,
            _ => std::thread::sleep(std::time::Duration::from_millis(5)),
        }
    }
    panic!("{addr} still accepts connections");
}

/// Addresses where nothing answers are told apart from broken servers.
#[test]
fn silent_addresses() {
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    wait_closed(&free);
    let r = tls::scan(&free.to_string(), "127.0.0.1", "", limits(2));
    assert!(r.silent && r.closed, "{}", r.error);

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        // One connection, then nothing listens any more.
        let (mut c, _) = listener.accept().unwrap();
        drop(listener);
        wait_closed(&addr);
        let _ = std::io::Read::read(&mut c, &mut [0; 4096]);
    });
    let r = tls::scan(&addr.to_string(), "127.0.0.1", "", limits(2));
    assert!(!r.silent && r.error.starts_with("stopped answering"), "{}", r.error);
}
