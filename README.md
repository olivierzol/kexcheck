# kexcheck

Checks whether SSH, TLS and IPsec servers follow the NSA advisory
[Immediate Actions to Push Toward Post-Quantum](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)
(PP-26-4956, December 2026). No login needed.

- **One report for SSH, TLS and IPsec VPNs**, with what the NSA asks for next to each check that does not pass.
- **What is urgent and what is not**: post-quantum key exchange first, the strict settings as an option.
- **How to fix it**: settings matched to your OpenSSH or Apache server, with the commands to test and undo
  them, and settings for nginx, Postfix and Dovecot.
- **Both ends**: whether the `ssh` of your own computer would really use post-quantum key exchange.

Other tools do parts of this, and some do more: see [Similar tools](#similar-tools).

This is an independent project. It is not affiliated with or endorsed by the NSA.

## Install

With [Homebrew](https://brew.sh), on a Mac or Linux:

```bash
brew install olivierzol/tap/kexcheck
```

Without it, the [releases](https://github.com/olivierzol/kexcheck/releases) have ready-made programs, which need neither
Rust nor a C compiler:

| Computer | `uname -sm` | File |
|---|---|---|
| Linux, x86_64 | `Linux x86_64` | `kexcheck-linux-x86_64.tar.gz` |
| Linux, arm64 | `Linux aarch64` | `kexcheck-linux-arm64.tar.gz` |
| Mac, Apple silicon | `Darwin arm64` | `kexcheck-macos-arm64.tar.gz` |
| Mac, Intel | `Darwin x86_64` | `kexcheck-macos-x86_64.tar.gz` |

For example, on Linux x86_64:

```bash
curl -fLO https://github.com/olivierzol/kexcheck/releases/latest/download/kexcheck-linux-x86_64.tar.gz
curl -fLO https://github.com/olivierzol/kexcheck/releases/latest/download/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf kexcheck-linux-x86_64.tar.gz
sudo install kexcheck-linux-x86_64/kexcheck /usr/local/bin/
```

On a Mac, use `shasum -a 256` instead of `sha256sum`. The last step is optional: the program also runs from its folder.

- **Linux:** the programs are static, so they do not depend on the system's glibc. Tested on Rocky Linux 9.
- **macOS:** the programs are not signed with an Apple developer certificate or notarized. Use the commands above:
  macOS blocks the program if it was downloaded with a browser and unpacked in the Finder.

To build it yourself, you need [Rust](https://rustup.rs) 1.88 or later and a C compiler:

```bash
cargo install --locked kexcheck
```

Or, for the latest changes, from the source code:

```bash
git clone https://github.com/olivierzol/kexcheck.git
cargo install --locked --path kexcheck/rust
```

## Use

```bash
kexcheck example.com
```

Other targets look like `ssh://bastion.example.com:2222` or `smtp://mail.example.com:587`.
A bare host is scanned as SSH on 22 and TLS on 443, and if only one of them is open the other is skipped. Schemes: `ssh`, `tls`, `https`, `smtp`,
`imap`, `pop3` and `ftp` (they switch to TLS after connecting), and `ike` ([IPsec VPNs](#ipsec-vpns)). `-f hosts.txt` reads targets from a file. `-json` prints every algorithm
found, which serves as the inventory of action 1.

The report starts with the result, then gives the checks, the worst ones first, and ends with what to
do. It fits the width of the terminal, up to 100 columns. Commands are never cut, so they can be copied.

Exit status: 0 nothing failed, 1 a recommendation is not met, 2 a scan error.

## What the results mean

- **PASS**: meets the recommendation.
- **WARN**: acceptable for now. Either a CNSA 1.0 algorithm (P-384, RSA/DH 3072+), which the advisory
  allows as an interim step, or post-quantum cryptography below CNSA 2.0 strength.
- **FAIL**: not in CNSA 1.0 or 2.0. This includes X25519, Ed25519, P-256, AES-128 and ChaCha20,
  which are not broken today but which the advisory asks to remove.

The advisory targets US National Security Systems, so almost every public server fails something.
If you are not bound by it, the line to act on first is "post-quantum key exchange": without it,
traffic recorded today can be decrypted once a quantum computer exists.

The report always names what is weak even today, such as TLS 1.0, 3DES, SHA-1 signatures, or RSA keys
and Diffie-Hellman groups under 2048 bits. If nothing is, and post-quantum key exchange is on, it says
so and calls the strict settings optional. In JSON this is `summary`.

Every check that does not pass says what the advisory asks for, with the number of the action
("NSA action 2"). In JSON this is `nsa` and `action`. The approved algorithms come from the two tables in
its appendix:

| | CNSA 2.0, the goal | CNSA 1.0, the interim solution |
|---|---|---|
| Key exchange | ML-KEM-1024 | ECDH with P-384, DH or RSA with at least 3072 bits |
| Signatures | ML-DSA-87 | ECDSA with P-384, RSA with at least 3072 bits |
| Encryption | AES with 256-bit keys | AES with 256-bit keys |
| Hashes | SHA-384 or SHA-512 | SHA-384 |

It also accepts P-521 (action 1) and, for TLS, hybrid key exchange as in RFC 10024 (action 2).

| Advisory action | Checked |
|---|---|
| 1 Inventory | algorithms in use, SSH ciphers and MACs |
| 2 TLS 1.3 | versions, key exchange groups (TLS 1.2 and 1.3), cipher suites |
| 3 CAs | keys of the CA certificates the server sends |
| 4 Certificates | server key, chain signatures, SSH host keys and RSA size |
| 5 Enable PQC | SSH and IPsec key exchange, classical methods left on |
| 6 Triage | not checked, it is a process |

## Recommendations

When something fails, the report ends with steps to follow: a low-risk change that only turns on
post-quantum key exchange, the strict settings that follow the advisory, and how to apply them
safely. OpenSSH settings are matched to the server's version and current algorithms, and come with
the commands to run on the server: write the file, check it, reload, test, and undo. Macs get their own
commands: kexcheck recognizes them by the order of their algorithms, or for certain with `-login`. Mail servers get
only the first step, for Postfix or Dovecot, and FTP servers get general advice. With `-json` they are under `recommendations`.

Web servers get settings for Apache or nginx. kexcheck reads the `Server` header of the home page to
tell which one it is, and whether Apache runs on a Red Hat or a Debian system. If the header does not
name Apache, the settings are for nginx, with the Apache line for the first step unless the header
names nginx. A proxy can pass on the header of a server behind it: the settings belong on the machine
that handles TLS. The Apache commands were tested with Apache 2.4.72 and OpenSSL 4.1.1 on macOS, in
folders laid out like those of Red Hat and Debian, but not on those systems themselves.

On Red Hat systems the first recommendation for Apache is the system-wide crypto policy, with the
`PQ` part added (RHEL 9.7 and later). One such server with the policy `DEFAULT:PQ` and no TLS groups set
in Apache was seen to offer post-quantum key exchange,
but the steps themselves have not been run from start to finish on a Red Hat system.

The scanner does not read the server's configuration, so read the settings before applying them.

### Scanning a network

```bash
kexcheck 192.168.1.0/24
```

This prints one line for each server that answers, with SSH and TLS side by side, instead of a report for
each. `-full` prints the reports, and `-json` has everything. `ssh://192.168.1.0/24` and
`tls://192.168.1.0:8443/24` scan one port only. Networks can have up to 4096 addresses (/20), IPv4 only.

It takes about 5 seconds for 254 addresses. New connections are spread out a little, because routers drop
packets when hundreds come at once, and an address has 3.5 seconds to accept one. The report also
names computers that are on but refused the connection: their servers may use another port. If a server
is missing, scan it alone, or try the network again with `-timeout 8s`. The table leaves out what the `ssh` of this computer would do. Web servers are asked by address, so one that hosts several
sites shows the settings of its default site.

Such a scan looks like an attack to intrusion prevention, which may block your computer for a while. Scan
only networks you are allowed to test.

### IPsec VPNs

```bash
kexcheck ike://vpn.example.com
```

This asks an IPsec VPN with IKEv2 whether it accepts ML-KEM next to a classical key exchange (RFC 9370),
which classical methods it accepts without ML-KEM, and which ciphers and hashes. The port is 500 unless you
give another one.

There is no login, so the report only covers the first step of a connection, which protects the login. The
certificates and the settings of the VPN traffic itself (ESP) are agreed after that: check them on the VPN.

- **No answer** proves nothing: many VPNs only answer computers they know.
- **Do not repeat a scan too often.** strongSwan stops answering after 5 open connections from one computer, for
  about half a minute. A scan usually sends 25 to 70 small requests, but normally opens only one connection.
- ML-KEM is found when it is the first additional key exchange, the usual place. A VPN that requires it elsewhere,
  or requires two, seems to decline everything.

Tested with strongSwan 6.2.

Other VPNs: for one that uses TLS, `kexcheck tls://vpn.example.com` checks the TLS part. WireGuard does not
answer strangers, so it cannot be scanned.

### Logging in

A scan sees only what a server offers. With `-login`, kexcheck also logs in to SSH servers and lists
the post-quantum methods they support but have turned off:

```bash
kexcheck -login ssh://root@bastion.example.com
```

It uses your own `ssh`, with your keys and settings, and `ssh` itself asks for any password and
checks the host key: kexcheck sees neither. On the server it runs `uname`, `ssh -Q kex`, `ssh -Q key` and,
on Red Hat systems, `update-crypto-policies --show`. It changes nothing, and any user that can run commands
will do, not only root. Leave the user name out to use the one from your `ssh` settings.

The suggested settings then rely on what the server has instead of a guess from its version. If the
login does not work, the rest of the report is still printed, and the exit status is 2. `ssh -Q`
asks the server's `ssh` command, which is assumed to be the same version as its `sshd`.

### Post-quantum host key

When a login shows that the server supports the `ssh-mldsa44-ed25519` host key but has none, the
report ends with optional steps to add one next to the current keys. This is less urgent than key
exchange: a host key only matters while connecting, not for recorded traffic. It stays a WARN,
because ML-DSA-44 is below CNSA 2.0.

Adding the key is not enough for it to be used. The client's order wins here too, and OpenSSH 10.6
asks for the new type last. When the `ssh` of this computer accepts the type, the report therefore
also gives the setting for `~/.ssh/config`. Log in once before using it, so that `ssh` saves the new
key. Otherwise it reports a changed host key and may refuse to connect.

### This computer

In SSH the client's order wins, so a server can offer post-quantum key exchange and a client still
not use it. macOS, for one, asks for `ecdh-sha2-nistp256` first. For each SSH server, kexcheck
therefore reads this computer's settings with `ssh -G`, which does not connect, and says whether
this computer can connect with post-quantum key exchange, and if it cannot, why. It also lists every
post-quantum method its `ssh` supports:

```
  POST-QUANTUM KEY EXCHANGE
  Server         offers it
  This computer  can connect with post-quantum key exchange
                 Traffic recorded today stays secret even from a future quantum computer.

  Method                              Server         This computer
  mlkem768x25519-sha256               offered        used
  mlkem768nistp256-sha256             not offered    supported
  sntrup761x25519-sha512@openssh.com  not offered    supported
  sntrup761x25519-sha512              not offered    supported
```

This is about the encryption of the connection. The keys used to log in and to identify the server
are separate, and can still be classical. If the client is part of the problem, its fix comes first.
In JSON this is `this_computer`.

It covers the `ssh` command on the computer running the scan, with your own configuration for the
host name as you typed it. Other clients, and TLS clients such as browsers, are not checked. The
result does not change the exit status, and the check is skipped when `ssh` is not installed.

## Interpretation

The advisory gives no SSH settings. SSH is judged with its algorithm tables, RFC 9212 (CNSA 1.0) and
draft-becker-cnsa2-ssh-profile (CNSA 2.0). IPsec is judged with RFC 9206 and
draft-guthrie-cnsa2-ipsec-profile. For SSH, `mlkem768x25519-sha256` is therefore a WARN, and so is the
`ssh-mldsa44-ed25519` host key of recent OpenSSH: post-quantum, but below CNSA 2.0. In TLS,
`X25519MLKEM768` is a PASS because the advisory points to RFC 10024 for hybrids.

## Limits

- Certificate trust, expiry and host names are not checked, only algorithms.
- Apache is not recognized if it only has old CBC ciphers: the settings are then for nginx.
- One certificate chain is read per server, even if it has both RSA and ECDSA ones.
- For FTP, only the connection for logins and commands is checked. Files go over a second one, which the server may
  leave unencrypted. For servers that use TLS from the start, usually on port 990, use `tls://host:990`.
- Wi-Fi, code signing, QUIC and SSH user keys are not covered, and IPsec only in part.
- A TLS scan opens a few dozen short connections, one of them with a `HEAD` request for the home page
  (only for `tls` and `https`). An SSH scan opens one, plus one with `-login`.
- Intrusion prevention or fail2ban may notice and block you for a while. One common rule counts 5 SSH
  connections in 2 minutes from one computer, normal logins included. OpenSSH 9.8+ can also refuse an
  address for a while after failed logins. Scan only servers you are allowed to test.

Before removing classical SSH algorithms, keep a session open and test a new login, so you don't lock
yourself out.

## Similar tools

Other tools are a better choice to:

- **audit SSH in depth**, clients included: [ssh-audit](https://github.com/jtesta/ssh-audit)
- **find known vulnerabilities or certificate problems in TLS**:
  [testssl.sh](https://github.com/testssl/testssl.sh) or [SSLyze](https://github.com/nabla-c0d3/sslyze)
- **block a build when a TLS server gets worse**, or get SARIF or CycloneDX files:
  [pqaudit](https://github.com/YasogaN/pqaudit)
- **follow the CNSA 2.0 deadlines for TLS**: [QRAMM TLS Analyzer](https://github.com/csnp/tls-analyzer)
- **see which post-quantum connections a server really negotiates**:
  [pqcheck](https://github.com/neoground/pqcheck) from Neoground
- **scan a home network from a web page**: [pqcheck](https://github.com/serversathome/pqcheck) from
  Serversathome
- **analyze recorded traffic** without connecting to anything: pqcdump, in
  [pqcutils](https://github.com/anvilsecure/pqcutils)
- **take stock of a whole organization**, with source code, cloud and identity systems:
  [QU.I.R.K.](https://github.com/0xD1g5/QU.I.R.K)

This list is based on their documentation in December 2026. Corrections are welcome.

## License

Licensed under either the [MIT license](https://github.com/olivierzol/kexcheck/blob/main/LICENSE-MIT) or the
[Apache License 2.0](https://github.com/olivierzol/kexcheck/blob/main/LICENSE-APACHE), at your option.

Unless you explicitly state otherwise, any contribution you intentionally submit for inclusion in this
project, as defined in the Apache-2.0 license, is dual licensed as above, without any additional terms
or conditions.
