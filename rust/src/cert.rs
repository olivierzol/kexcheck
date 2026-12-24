//! Certificate chains: how to read one from a TLS 1.3 server, and how to
//! judge the algorithms in it. Also asks a web server for its name, the only
//! other thing that needs a real TLS connection.

use crate::net::{Conn, Error, Result, bit_length, err};
use crate::policy::Status::{self, *};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::version::{TLS12, TLS13};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned,
    SupportedProtocolVersion,
};
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use x509_parser::prelude::{FromDer, X509Certificate};
use x509_parser::public_key::PublicKey;

/// The parts of a certificate that matter here.
pub struct Cert {
    pub self_issued: bool,
    pub key: (Status, String),
    pub signature: (Status, String),
}

const OID_MLDSA44: &str = "2.16.840.1.101.3.4.3.17";
const OID_MLDSA65: &str = "2.16.840.1.101.3.4.3.18";
const OID_MLDSA87: &str = "2.16.840.1.101.3.4.3.19";

pub fn parse(der: &[u8]) -> Result<Cert> {
    let Ok((_, c)) = X509Certificate::from_der(der) else {
        return err("malformed certificate");
    };
    Ok(Cert {
        self_issued: c.subject().as_raw() == c.issuer().as_raw(),
        key: judge_key(&c),
        signature: judge_signature(&c),
    })
}

fn judge_key(c: &X509Certificate) -> (Status, String) {
    let spki = c.public_key();
    let oid = spki.algorithm.algorithm.to_id_string();
    let sized = |ok, name| (if ok { Warn } else { Fail }, name);
    match oid.as_str() {
        OID_MLDSA87 => return (Pass, "ML-DSA-87".into()),
        OID_MLDSA65 => return (Warn, "ML-DSA-65".into()),
        OID_MLDSA44 => return (Warn, "ML-DSA-44".into()),
        "1.3.101.112" => return (Fail, "Ed25519".into()),
        "1.2.840.10045.2.1" => {
            let curve = spki.algorithm.parameters.as_ref().and_then(|p| p.as_oid().ok());
            let curve = curve.map(|o| o.to_id_string()).unwrap_or_default();
            let bits = match curve.as_str() {
                "1.3.132.0.33" => 224,
                "1.2.840.10045.3.1.7" => 256,
                "1.3.132.0.34" => 384,
                "1.3.132.0.35" => 521,
                _ => return (Fail, format!("ECDSA curve {curve}")),
            };
            return sized(bits >= 384, format!("ECDSA P-{bits}"));
        }
        _ => {}
    }
    if let Ok(PublicKey::RSA(k)) = spki.parsed() {
        let bits = bit_length(k.modulus);
        return sized(bits >= 3072, format!("RSA-{bits}"));
    }
    (Fail, format!("key type {oid}"))
}

/// Names follow Go's crypto/x509.
fn judge_signature(c: &X509Certificate) -> (Status, String) {
    let alg = &c.signature_algorithm;
    let oid = alg.algorithm.to_id_string();
    let (status, name) = match oid.as_str() {
        OID_MLDSA87 => (Pass, "ML-DSA-87"),
        OID_MLDSA65 | OID_MLDSA44 => (Warn, "ML-DSA below 87"),
        "1.2.840.113549.1.1.12" => (Warn, "SHA384-RSA"),
        "1.2.840.113549.1.1.13" => (Warn, "SHA512-RSA"),
        "1.2.840.10045.4.3.3" => (Warn, "ECDSA-SHA384"),
        "1.2.840.10045.4.3.4" => (Warn, "ECDSA-SHA512"),
        "1.2.840.113549.1.1.4" => (Fail, "MD5-RSA"),
        "1.2.840.113549.1.1.5" => (Fail, "SHA1-RSA"),
        "1.2.840.113549.1.1.11" => (Fail, "SHA256-RSA"),
        "1.2.840.10045.4.1" => (Fail, "ECDSA-SHA1"),
        "1.2.840.10045.4.3.2" => (Fail, "ECDSA-SHA256"),
        "1.3.101.112" => (Fail, "Ed25519"),
        "1.2.840.113549.1.1.10" => {
            // RSASSA-PSS names its hash in the parameters, always as the first
            // SHA-2 identifier: 2.16.840.1.101.3.4.2.x.
            let params = alg.parameters.as_ref().map_or(&[][..], |p| p.data);
            let sha2 = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02];
            let at = params.windows(sha2.len()).position(|w| w == sha2);
            match at.and_then(|i| params.get(i + sha2.len())) {
                Some(1) => (Fail, "SHA256-RSAPSS"),
                Some(2) => (Warn, "SHA384-RSAPSS"),
                Some(3) => (Warn, "SHA512-RSAPSS"),
                _ => (Fail, "RSAPSS"),
            }
        }
        other => return (Fail, format!("signature {other}")),
    };
    (status, name.into())
}

/// Keeps the chain and then stops the handshake. Trust is not checked: this
/// tool looks at algorithms only, and internal servers often use a private CA.
#[derive(Debug, Default)]
struct Capture(Mutex<Vec<Vec<u8>>>);

impl ServerCertVerifier for Capture {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        rest: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let chain = std::iter::once(leaf).chain(rest).map(|c| c.to_vec()).collect();
        *self.0.lock().unwrap() = chain;
        Err(rustls::Error::General("certificate read, stopping".into()))
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("not used".into()))
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("not used".into()))
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        crate::tls::SIGNATURES.iter().map(|&s| SignatureScheme::from(s)).collect()
    }
}

/// Accepts any certificate, to read a public header that is not trusted.
#[derive(Debug)]
struct AcceptAny;

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        crate::tls::SIGNATURES.iter().map(|&s| SignatureScheme::from(s)).collect()
    }
}

/// Asks for the headers of the home page and returns the server's own name for
/// itself, or nothing if it gives none or does not speak HTTP.
pub fn web_server(conn: Conn, addr: &str, host: &str) -> String {
    let Ok(tls) = client(host, &[&TLS13, &TLS12], Arc::new(AcceptAny)) else {
        return String::new();
    };
    let mut tls = StreamOwned::new(tls, conn);
    let request = format!(
        "HEAD / HTTP/1.1\r\nHost: {addr}\r\nUser-Agent: kexcheck\r\nConnection: close\r\n\r\n"
    );
    if tls.write_all(request.as_bytes()).is_err() {
        return String::new();
    }
    let mut head = Vec::new();
    let _ = tls.take(1 << 14).read_to_end(&mut head); // what came before an error counts
    server_header(&String::from_utf8_lossy(&head))
}

pub fn server_header(head: &str) -> String {
    if !head.starts_with("HTTP/") {
        return String::new();
    }
    // An empty line ends the headers.
    let headers = head.split('\n').skip(1).map(str::trim).take_while(|l| !l.is_empty());
    let found = headers
        .filter_map(|l| l.split_once(':'))
        .find(|(k, v)| k.eq_ignore_ascii_case("server") && v.len() <= 200);
    found.map_or(String::new(), |(_, v)| v.trim().into())
}

/// Reads the encrypted chain of a TLS 1.3 server.
pub fn fetch13(mut conn: Conn, host: &str) -> Result<Vec<Vec<u8>>> {
    let capture = Arc::new(Capture::default());
    let mut tls = client(host, &[&TLS13], capture.clone())?;
    let result = tls.complete_io(&mut conn);
    let chain = std::mem::take(&mut *capture.0.lock().unwrap());
    match result {
        Err(e) if chain.is_empty() => Err(e.into()),
        _ => Ok(chain),
    }
}

fn client(
    host: &str,
    versions: &[&'static SupportedProtocolVersion],
    verifier: Arc<dyn ServerCertVerifier>,
) -> Result<ClientConnection> {
    let other = |e: &dyn std::fmt::Display| Error::Other(e.to_string());
    let mut provider = default_provider();
    provider.kx_groups = vec![
        kx_group::X25519MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
        kx_group::SECP384R1,
        kx_group::SECP256R1MLKEM768,
        kx_group::SECP384R1MLKEM1024,
        kx_group::MLKEM1024,
        kx_group::MLKEM768,
    ];
    let config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .map_err(|e| other(&e))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_string()).map_err(|e| other(&e))?;
    ClientConnection::new(Arc::new(config), name).map_err(|e| other(&e))
}
