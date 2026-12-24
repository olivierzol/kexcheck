//! Connections with one overall deadline, bounds-checked parsing and key shares.

use aws_lc_rs::{agreement, kem, rand::SystemRandom};
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

#[derive(Debug, PartialEq)]
pub enum Error {
    /// The server answered but declined what was offered.
    Refused,
    /// Nothing listens on the port.
    Closed,
    /// No connection, for another reason: often there is no such computer.
    Unreachable(String),
    Other(String),
}

pub type Result<T> = std::result::Result<T, Error>;

pub fn err<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::Other(msg.into()))
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Error::Refused => f.write_str("handshake refused"),
            Error::Closed => f.write_str("connection refused"),
            Error::Unreachable(s) | Error::Other(s) => f.write_str(s),
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Other(if is_timeout(&e) { "timed out".into() } else { e.to_string() })
    }
}

pub fn is_timeout(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)
}

#[derive(Clone, Copy)]
pub struct Limits {
    /// For opening a connection.
    pub connect: Duration,
    /// For everything that follows on it.
    pub total: Duration,
}

/// Allows more open connections, up to 2048, and returns the limit.
pub fn raise_file_limit() -> usize {
    #[cfg(unix)]
    {
        // SAFETY: both calls only read or write this rlimit, plain numbers.
        unsafe {
            let mut l: libc::rlimit = std::mem::zeroed();
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) == 0 {
                let old = l.rlim_cur;
                l.rlim_cur = l.rlim_cur.max(l.rlim_max.min(2048));
                let set = libc::setrlimit(libc::RLIMIT_NOFILE, &l) == 0;
                return usize::try_from(if set { l.rlim_cur } else { old }).unwrap_or(usize::MAX);
            }
        }
    }
    256
}

/// A TCP stream whose reads and writes all share one deadline, so a server
/// that sends one byte at a time cannot hold the scan.
pub struct Conn {
    tcp: TcpStream,
    deadline: Instant,
}

impl Conn {
    pub fn dial(addr: &str, limits: Limits) -> Result<Conn> {
        let addrs: Vec<_> = addr.to_socket_addrs()?.collect();
        let mut last = Error::Other("no address found".into());
        // Share the time so a dead IPv6 address leaves some for IPv4.
        let each = limits.connect / addrs.len().max(1) as u32;
        for a in addrs {
            match TcpStream::connect_timeout(&a, each) {
                Ok(tcp) => return Ok(Conn { tcp, deadline: Instant::now() + limits.total }),
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => last = Error::Closed,
                Err(e) => last = Error::Unreachable(Error::from(e).to_string()),
            }
        }
        Err(last)
    }

    fn left(&self) -> io::Result<Option<Duration>> {
        match self.deadline.checked_duration_since(Instant::now()) {
            Some(d) if !d.is_zero() => Ok(Some(d)),
            _ => Err(io::ErrorKind::TimedOut.into()),
        }
    }

    /// Reads a line of at most 4096 bytes, one byte at a time so that nothing
    /// after it is consumed.
    pub fn line(&mut self) -> io::Result<String> {
        let (mut line, mut b) = (Vec::new(), [0]);
        while line.len() < 4096 {
            self.read_exact(&mut b)?;
            line.push(b[0]);
            if b[0] == b'\n' {
                return Ok(String::from_utf8_lossy(&line).into_owned());
            }
        }
        Err(io::Error::other("line too long"))
    }
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.tcp.set_read_timeout(self.left()?)?;
        self.tcp.read(buf)
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tcp.set_write_timeout(self.left()?)?;
        self.tcp.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

/// Reads fields from a message; every method returns None past the end.
pub struct Cursor<'a>(pub &'a [u8]);

impl<'a> Cursor<'a> {
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }
    /// A big-endian integer of n bytes, at most 4.
    pub fn int(&mut self, n: usize) -> Option<usize> {
        Some(self.take(n)?.iter().fold(0, |v, &b| v << 8 | b as usize))
    }
    /// A byte string preceded by its length, itself n bytes long.
    pub fn vec(&mut self, n: usize) -> Option<&'a [u8]> {
        let len = self.int(n)?;
        self.take(len)
    }
}

pub fn bit_length(big_endian: &[u8]) -> usize {
    match big_endian.iter().position(|&b| b != 0) {
        Some(i) => (big_endian.len() - i) * 8 - big_endian[i].leading_zeros() as usize,
        None => 0,
    }
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    aws_lc_rs::rand::fill(&mut b).expect("system random generator");
    b
}

/// The public half of a fresh ECDH key. The private half is dropped: probes
/// never finish a handshake.
pub fn ecdh_public(alg: &'static agreement::Algorithm) -> Vec<u8> {
    let key = agreement::EphemeralPrivateKey::generate(alg, &SystemRandom::new());
    let public = key.and_then(|k| k.compute_public_key()).expect("ECDH key generation");
    public.as_ref().to_vec()
}

pub fn kem_public(alg: &'static kem::Algorithm<kem::AlgorithmId>) -> Vec<u8> {
    let key = kem::DecapsulationKey::generate(alg).and_then(|k| k.encapsulation_key());
    let bytes = key.and_then(|k| Ok(k.key_bytes()?.as_ref().to_vec()));
    bytes.expect("ML-KEM key generation")
}
