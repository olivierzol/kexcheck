//! The report for people. It fits the width of the terminal, and says what
//! matters first.

use crate::clean;
use crate::policy::{Finding, Report, Status};
use std::time::Duration;

const BOLD: &str = "1";
const DIM: &str = "2";
const RED: &str = "31";
const GREEN: &str = "32";
const YELLOW: &str = "33";
const PURPLE: &str = "35";
const CYAN: &str = "36";

/// Longer lines are hard to follow, even on a wide screen.
const WIDEST: usize = 100;

/// A space where a line must not break.
const GLUE: char = '\u{a0}';

/// The width to print for. A file or a pipe gets the widest.
pub fn width() -> usize {
    #[cfg(unix)]
    {
        // SAFETY: TIOCGWINSZ only writes a winsize, which is plain numbers.
        let (ok, size) = unsafe {
            let mut size: libc::winsize = std::mem::zeroed();
            (libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut size) == 0, size)
        };
        if ok && size.ws_col > 0 {
            return usize::from(size.ws_col).clamp(40, WIDEST);
        }
    }
    WIDEST
}

/// Breaks text at spaces. A longer word, such as a setting, stays whole so that
/// it can be copied, and so does text joined by GLUE.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = vec![String::new()];
    for word in text.split(' ').filter(|w| !w.is_empty()) {
        let line = lines.last_mut().expect("never empty");
        if line.is_empty() {
            line.push_str(word);
        } else if line.chars().count() + 1 + word.chars().count() <= width {
            line.push(' ');
            line.push_str(word);
        } else {
            lines.push(word.into());
        }
    }
    lines.iter().map(|l| l.replace(GLUE, " ")).collect()
}

/// Puts back together the sentences that `notes` spreads over several lines.
fn paragraphs(notes: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for n in notes {
        match out.last_mut() {
            Some(p) if !p.ends_with('.') && n.starts_with(|c: char| c.is_lowercase()) => {
                p.push(' ');
                p.push_str(n);
            }
            _ => out.push(n.clone()),
        }
    }
    out
}

/// Gives each setting of a "write the file" command its own line. The shell
/// reads it the same way.
pub fn split_command(command: &str) -> String {
    match command.strip_prefix("printf '%s\\n' '") {
        Some(rest) if rest.contains("' '") => {
            let rest = rest.replace("' '", "' \\\n  '").replacen("' > ", "' \\\n  > ", 1);
            format!("printf '%s\\n' \\\n  '{rest}")
        }
        _ => command.into(),
    }
}

struct Page {
    out: String,
    width: usize,
    color: bool,
}

impl Page {
    fn paint(&self, code: &str, s: &str) -> String {
        match self.color && !code.is_empty() {
            true => format!("\x1b[{code}m{s}\x1b[0m"),
            false => s.into(),
        }
    }

    fn line(&mut self, s: &str) {
        self.out.push_str(s.trim_end());
        self.out.push('\n');
    }

    /// Prints `label`, in parts with a color each, then `text` next to it in a
    /// column of its own.
    fn put(&mut self, indent: usize, label: &[(&str, &str)], text: &str, code: &str) {
        let start = indent + label.iter().map(|(s, _)| s.chars().count()).sum::<usize>();
        let label: String = label.iter().map(|(s, code)| self.paint(code, s)).collect();
        for (i, l) in wrap(text, self.width.saturating_sub(start).max(20)).iter().enumerate() {
            let before = match i {
                0 => " ".repeat(indent) + &label,
                _ => " ".repeat(start),
            };
            let line = before + &self.paint(code, l);
            self.line(&line);
        }
    }

    fn heading(&mut self, kind: &str, name: &str) {
        let h = format!("━━━ {kind}  {} ", clean(name));
        let rest = self.width.saturating_sub(h.chars().count()).max(3);
        let h = self.paint("1;36", &(h + &"━".repeat(rest)));
        self.line("");
        self.line(&h);
    }

    fn title(&mut self, s: &str) {
        let s = self.paint(BOLD, s);
        self.line("");
        self.line(&format!("  {s}"));
    }

    fn results(&mut self, r: &Report) {
        let count = |s| r.findings.iter().filter(|f| f.status == s).count();
        let mut parts = Vec::new();
        for s in [Status::Fail, Status::Warn, Status::Pass] {
            if count(s) > 0 {
                let (name, code) = label(s);
                parts.push(self.paint(code, &format!("{} {name}", count(s))));
            }
        }
        self.title("RESULT");
        self.line(&format!("  {}", parts.join(", ")));
        let first = r.advice.first().is_some_and(|a| a.is_urgent());
        match r.summary.as_str() {
            "" if first => self.put(2, &[], "Start with recommendation 1 below.", BOLD),
            "" => {}
            s => self.put(2, &[], &clean(&s.replace('\n', " ")), BOLD),
        }
    }

    fn key_exchange(&mut self, r: &Report) {
        self.title("POST-QUANTUM KEY EXCHANGE");
        // With one column, a list says it all.
        let table = !r.methods.is_empty() && (r.client.is_some() || r.known_login().is_some())
            || r.client.as_ref().is_some_and(|c| !c.methods.is_empty());
        let names: Vec<&str> = r.methods.iter().map(|m| m.name.as_str()).collect();
        let (text, code) = match r.pqc_key_exchange {
            true if table => ("offers it".into(), GREEN),
            true => (format!("offers it: {}", names.join(", ")), GREEN),
            false => ("does NOT offer it".into(), RED),
        };
        self.put(2, &[("Server         ", "")], &clean(&text), code);
        for d in r.server_details() {
            self.put(17, &[], &clean(&d), "");
        }
        if let Some(c) = &r.client {
            let (result, why) = c.summary();
            let code = if c.pqc_key_exchange { GREEN } else { RED };
            self.put(2, &[("This computer  ", "")], result, code);
            self.put(17, &[], &clean(&why), "");
        }
        if table {
            self.line("");
            self.methods(r);
        }
    }

    /// One row for each method that the server or this computer knows.
    fn methods(&mut self, r: &Report) {
        let mine = r.client.as_ref().map_or(&[][..], |c| &c.methods);
        let mut names: Vec<&str> = Vec::new();
        for m in mine.iter().filter(|m| m.status == "used with this server") {
            names.push(&m.name);
        }
        for m in r.methods.iter().chain(mine) {
            if !names.contains(&m.name.as_str()) {
                names.push(&m.name);
            }
        }
        let wide = names.iter().map(|n| n.chars().count()).max().unwrap_or(0).max(6);
        let missing = if r.known_login().is_some() { "not supported" } else { "not offered" };
        let mut head = format!("{:<wide$}  {:<13}", "Method", "Server");
        if r.client.is_some() {
            head += "  This computer";
        }
        let head = self.paint(DIM, &head);
        self.line(&format!("  {head}"));
        for n in names {
            let server = match r.methods.iter().find(|m| m.name == n) {
                Some(m) if m.status == "offered" => "offered",
                Some(_) => "turned off",
                None => missing,
            };
            let (computer, code) = match mine.iter().find(|m| m.name == n).map(|m| m.status) {
                _ if r.client.is_none() => ("", ""),
                Some("used with this server") => ("used", GREEN),
                Some("turned off in settings") => ("turned off", ""),
                Some(_) => ("supported", ""),
                None => ("not supported", ""),
            };
            let computer = self.paint(code, computer);
            self.line(&format!("  {:<wide$}  {server:<13}  {computer}", clean(n)));
        }
    }

    /// Says what the words in the findings mean.
    fn legend(&mut self) {
        let intro = "They compare the server with this NSA advisory. \"NSA action\" is the number of the action in it, in short:";
        self.put(2, &[], intro, "");
        self.line(&format!("  {}", self.paint(CYAN, crate::ADVISORY)));
        self.line("");
        for (word, text) in [
            (
                "not approved",
                "In neither of the NSA's lists, CNSA 2.0 and CNSA 1.0. That alone does not mean that it is broken today: RESULT names what is weak today.",
            ),
            (
                "interim only",
                "Not the final goal, CNSA 2.0, but acceptable until the server can reach it.",
            ),
        ] {
            self.put(2, &[(word, BOLD), ("  ", "")], text, "");
        }
        self.line("");
    }

    fn finding(&mut self, f: &Finding) {
        let (name, code) = label(f.status);
        let detail = clean(&f.detail);
        let groups: Vec<(&str, &str)> = detail
            .split("; ")
            .filter_map(|p| p.split_once(": "))
            .filter(|(k, _)| matches!(*k, "not approved" | "interim only"))
            .collect();
        let one_line = format!("{:<31} {detail}", f.check);
        if groups.is_empty()
            && (f.status == Status::Pass || 8 + one_line.chars().count() <= self.width)
        {
            let check = format!("  {:<31} ", f.check);
            self.put(2, &[(name, code), (&check, "")], &detail, "");
        } else {
            self.put(2, &[(name, code), ("  ", "")], f.check, BOLD);
            if groups.is_empty() {
                self.put(8, &[], &detail, "");
            }
            for (k, v) in groups {
                self.put(8, &[(k, DIM), ("  ", "")], v, "");
            }
        }
        if !f.nsa.is_empty() {
            // As wide as "not approved" and "interim only".
            self.put(8, &[(&format!("NSA action {}", f.action), DIM), ("  ", "")], f.nsa, "");
        }
        if !f.fix.is_empty() {
            self.put(8, &[("→ ", DIM)], f.fix, DIM);
        }
    }

    fn recommendations(&mut self, r: &Report) {
        if r.advice.is_empty() {
            return;
        }
        self.title("RECOMMENDED");
        for (i, a) in r.advice.iter().enumerate() {
            if i > 0 {
                self.line("");
            }
            self.put(2, &[(&format!("{}. ", i + 1), BOLD)], &a.title, BOLD);
            for n in paragraphs(&a.notes) {
                self.put(5, &[("• ", "")], &n, "");
            }
            for (s, letter) in a.steps.iter().zip('a'..) {
                self.line("");
                self.put(5, &[(&format!("{letter}. "), "")], &s.text.replace('\n', " "), "");
                self.command(&split_command(&s.command));
            }
            if a.steps.is_empty() && !a.config.is_empty() {
                self.line("");
                self.command(&a.config.join("\n"));
            }
        }
    }

    /// Never wrapped, so that it can be copied.
    fn command(&mut self, command: &str) {
        for l in command.lines() {
            let l = self.paint(CYAN, l);
            self.line(&format!("          {l}"));
        }
    }
}

fn label(s: Status) -> (&'static str, &'static str) {
    match s {
        Status::Pass => ("PASS", GREEN),
        Status::Warn => ("WARN", YELLOW),
        Status::Fail => ("FAIL", RED),
    }
}

/// What was scanned, for `table`.
pub struct Sweep<'a> {
    pub name: String,
    pub addresses: usize,
    pub ssh: bool,
    pub tls: bool,
    pub time: Duration,
    pub refused: &'a Refused,
}

/// Computers that are on but refused the connection, and the ports tried.
#[derive(Debug, Default, PartialEq)]
pub struct Refused {
    pub hosts: Vec<String>,
    pub ports: Vec<u16>,
}

impl Refused {
    /// One computer per line, or nothing when there are none.
    pub fn render(&self, width: usize, color: bool) -> String {
        const LIMIT: usize = 50;
        let mut p = Page { out: String::new(), width, color };
        if self.hosts.is_empty() {
            return p.out;
        }
        let ports: Vec<String> = self.ports.iter().map(u16::to_string).collect();
        let word = if ports.len() == 1 { "PORT" } else { "PORTS" };
        p.title(&format!("ON, BUT REFUSED {word} {}", ports.join(" AND ")));
        for h in self.hosts.iter().take(LIMIT) {
            p.line(&format!("  {h}"));
        }
        if self.hosts.len() > LIMIT {
            p.line(&format!("  and {} more", self.hosts.len() - LIMIT));
        }
        p.line("");
        let text = "Their servers may be off or on another port. If you know the port, try:";
        p.put(2, &[], text, DIM);
        p.command(&format!("kexcheck ssh://{}:PORT", self.hosts[0]));
        p.out
    }
}

/// One server in the table.
#[derive(Default)]
struct Row<'a> {
    name: &'a str,
    ssh: Option<&'a Report>,
    tls: Option<&'a Report>,
}

fn rows(reports: &[Report]) -> Vec<Row<'_>> {
    let mut rows: Vec<Row> = Vec::new();
    for r in reports {
        let ssh = r.protocol == "ssh";
        let usual = if ssh { ":22" } else { ":443" };
        let name = r.target.strip_suffix(usual).unwrap_or(&r.target);
        let free = |row: &&mut Row| {
            row.name == name && if ssh { row.ssh.is_none() } else { row.tls.is_none() }
        };
        let row = match rows.last_mut().filter(free) {
            Some(row) => row,
            None => {
                rows.push(Row { name, ..Default::default() });
                rows.last_mut().expect("just added")
            }
        };
        *(if ssh { &mut row.ssh } else { &mut row.tls }) = Some(r);
    }
    rows
}

/// Prints one line for each server of a network.
pub fn table(reports: &[Report], s: &Sweep<'_>, width: usize, color: bool) -> String {
    let mut p = Page { out: String::new(), width, color };
    p.heading("NETWORK", &s.name);
    let rows = rows(reports);
    let ready = |r: &&Report| r.error.is_empty() && r.note.is_empty();
    let lacks = |r: &Report| ready(&r) && !r.pqc_key_exchange;
    let missing: Vec<&Row> =
        rows.iter().filter(|w| w.ssh.is_some_and(lacks) || w.tls.is_some_and(lacks)).collect();
    p.title("RESULT");
    let plural =
        |n: usize, one: &str, more: &str| format!("{n} {}", if n == 1 { one } else { more });
    let services = match (s.ssh, s.tls) {
        (true, true) => "SSH or TLS",
        (true, false) => "SSH",
        _ => "TLS",
    };
    let text = format!(
        "{} answered on {services}, out of {}. It took {:.1} s.",
        plural(rows.len(), "server", "servers"),
        plural(s.addresses, "address", "addresses"),
        s.time.as_secs_f64(),
    );
    p.put(2, &[], &text, "");
    let failed = reports.iter().filter(|r| !r.error.is_empty()).count();
    let (text, code) = match missing.len() {
        0 if failed == 0 => ("All of them offer post-quantum key exchange.".into(), GREEN),
        0 => {
            ("Every service that could be scanned offers post-quantum key exchange.".into(), GREEN)
        }
        1 => ("1 server lacks post-quantum key exchange. Start with it.".into(), RED),
        n => (format!("{n} servers lack post-quantum key exchange. Start with them."), RED),
    };
    // With errors only, there is nothing to conclude.
    if reports.iter().any(|r| ready(&r)) {
        p.put(2, &[], &text, code);
    }

    p.title("POST-QUANTUM KEY EXCHANGE");
    let wide = rows.iter().map(|r| r.name.chars().count()).max().unwrap_or(0).max(15);
    let mut head = format!("{:<wide$}  ", "Server");
    for (on, name) in [(s.ssh, "SSH"), (s.tls, "TLS")] {
        if on {
            head += &format!("{name:<7}");
        }
    }
    let head = p.paint(DIM, &(head + "Weak even today, or error"));
    p.line(&format!("  {head}"));
    for row in &rows {
        let name = format!("{:<wide$}  ", clean(row.name));
        let mut label = vec![(name.as_str(), "")];
        let mut notes = Vec::new();
        for (on, kind, r) in [(s.ssh, "SSH", row.ssh), (s.tls, "TLS", row.tls)] {
            if !on {
                continue;
            }
            label.push(match r {
                Some(r) if !r.error.is_empty() => ("error  ", PURPLE),
                Some(r) if r.pqc_key_exchange => ("yes    ", GREEN),
                Some(r) if r.note.is_empty() => ("NO     ", RED),
                _ => ("-      ", DIM),
            });
            let Some(r) = r else { continue };
            if !r.error.is_empty() {
                notes.push(format!("{kind}: {}", r.error));
            } else if !r.weak().is_empty() {
                notes.push(format!("{kind}: {}", r.weak().join(", ")));
            }
        }
        p.put(2, &label, &clean(&notes.join("; ")), "");
    }
    p.line("");
    p.put(2, &[], "yes: offered. NO: not offered. -: nothing answered on that port.", DIM);
    p.out += &s.refused.render(width, color);

    p.title("NEXT");
    let row = missing.first().copied().unwrap_or(&rows[0]);
    // Without a scheme, an unusual port would be taken for TLS.
    let first = match row.ssh.or(row.tls) {
        Some(r) if r.target == row.name => {
            format!("{}://{}", r.protocol.trim_end_matches("+starttls"), r.target)
        }
        _ => row.name.to_string(),
    };
    p.put(2, &[], "See the checks and how to fix them, one server at a time:", "");
    p.command(&format!("kexcheck {}", clean(&first)));
    p.out
}

/// Whether the report has words that need an explanation.
pub fn needs_legend(r: &Report) -> bool {
    r.error.is_empty() && r.note.is_empty() && r.findings.iter().any(|f| !f.nsa.is_empty())
}

/// Prints one report. `width` is in characters.
pub fn render(r: &Report, width: usize, color: bool, legend: bool) -> String {
    let mut p = Page { out: String::new(), width, color };
    p.heading(&r.protocol.to_uppercase(), &r.target);
    if !r.product.is_empty() {
        p.put(2, &[], &clean(&r.product), "");
    }
    if !r.error.is_empty() {
        p.put(2, &[("ERROR ", PURPLE)], &clean(&r.error), "");
        return p.out;
    }
    if !r.note.is_empty() {
        p.put(2, &[], &r.note, "");
        return p.out;
    }
    p.results(r);
    p.key_exchange(r);
    p.title("CHECKS");
    if legend {
        p.legend();
    }
    let mut findings: Vec<&Finding> = r.findings.iter().collect();
    findings.sort_by_key(|f| std::cmp::Reverse(f.status));
    for f in findings {
        p.finding(f);
    }
    p.recommendations(r);
    p.out
}
