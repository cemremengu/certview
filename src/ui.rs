use crate::{
    Mode, Result,
    input::Trust,
    model::{Certificate, Report},
};
use crossterm::{
    cursor::{Hide, MoveTo, Show},
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    execute, queue,
    terminal::{self, Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen},
};
use std::io::{self, Write};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

pub fn safe(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control()
                || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'|'\u{2028}'|'\u{2029}')
            {
                '�'
            } else {
                c
            }
        })
        .collect()
}
const BLUE: &str = "1;36";
const DIM: &str = "90";
const GOOD: &str = "1;32";
const WARN: &str = "1;33";
const BAD: &str = "1;31";
const HASH: &str = "35";

fn paint(s: &str, code: &str, color: bool) -> String {
    if color && !code.is_empty() {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.into()
    }
}
fn wrap(s: &str, width: usize) -> Vec<String> {
    let mut rows = vec![];
    let mut text = String::new();
    let mut used = 0;
    for ch in s.chars() {
        let w = ch.width().unwrap_or(0);
        if used + w > width && used > 0 {
            rows.push(std::mem::take(&mut text));
            used = 0;
        }
        used += w;
        text.push(ch);
    }
    rows.push(text);
    rows
}
fn duration(seconds: i64) -> String {
    let n = seconds.unsigned_abs();
    for (scale, name) in [
        (86400, "day"),
        (3600, "hour"),
        (60, "minute"),
        (1, "second"),
    ] {
        if n >= scale {
            let count = n / scale;
            return format!("{count} {name}{}", if count == 1 { "" } else { "s" });
        }
    }
    "0 seconds".into()
}
struct Page {
    rows: Vec<String>,
    width: usize,
    color: bool,
}
impl Page {
    fn new(width: usize, color: bool) -> Self {
        Self {
            rows: vec![],
            width: width.max(28),
            color,
        }
    }
    fn line(&mut self, value: &str, code: &str) {
        for s in wrap(&safe(value), self.width - 2) {
            self.rows.push(format!("  {}", paint(&s, code, self.color)));
        }
    }
    fn title(&mut self, title: &str) {
        self.rows.push(String::new());
        let len = self.width.min(74).saturating_sub(title.width() + 4);
        self.line(&format!("{title}  {}", "─".repeat(len)), BLUE);
    }
    fn field(&mut self, label: &str, value: &str, code: &str) {
        let label = safe(label);
        let indent = if self.width >= 54 { 21 } else { 15 };
        if label.width() >= indent {
            self.line(&label, DIM);
            self.line(&format!("  {value}"), code);
            return;
        }
        let available = self.width - indent - 2;
        // Keep pairs of hex digits together in narrow terminals.
        let chunks = if (code == HASH || label == "Serial number") && value.len() > available {
            value
                .as_bytes()
                .chunks(available / 3 * 3)
                .map(|s| String::from_utf8_lossy(s).trim_end_matches(':').to_owned())
                .collect()
        } else {
            wrap(&safe(value), available)
        };
        for (i, chunk) in chunks.iter().enumerate() {
            let left = if i == 0 { &label } else { "" };
            self.rows.push(format!(
                "  {}{}",
                paint(&format!("{left:indent$}"), DIM, self.color),
                paint(chunk, code, self.color)
            ));
        }
    }
    fn general(&mut self, c: &Certificate, expiry: bool) {
        self.title(if expiry { "Validity" } else { "General" });
        self.field("Issued to", &c.issued_to, "1");
        if !expiry {
            self.field("Issued by", &c.issued_by, "");
        }
        self.field(
            "Valid from",
            &c.not_before.replace('T', " ").replace('Z', " UTC"),
            "",
        );
        self.field(
            "Valid until",
            &c.not_after.replace('T', " ").replace('Z', " UTC"),
            "",
        );
        let left = c.seconds_until_expiry;
        let (status, code) = match c.validity {
            "expired" => (format!("Expired {} ago", duration(left)), BAD),
            "not_yet_valid" => ("Not yet valid".into(), WARN),
            "invalid_interval" => ("Invalid validity interval".into(), BAD),
            _ => (
                format!("Expires in {}", duration(left)),
                if left < 30 * 86400 { WARN } else { GOOD },
            ),
        };
        self.field("Validity", &status, code);
        if expiry {
            return;
        }
        for (heading, fields) in [
            ("Subject", &c.subject),
            ("Issuer", &c.issuer),
            ("Subject Alternative Names", &c.alternative_names),
        ] {
            if !fields.is_empty() {
                self.title(heading);
                for f in fields {
                    self.field(&f.name, &f.value, "");
                }
            }
        }
        self.title("Certificate Details");
        self.field("Version", &c.version.to_string(), "");
        self.field("Serial number", &c.serial_number, "");
        self.field("Signature", &c.signature_algorithm, "");
        self.field("Public key", &c.public_key, "");
        let pq = &c.post_quantum;
        let (status, code) = match pq.status {
            "ready" => ("Yes — post-quantum key and signature", GOOD),
            "partial" if pq.signature => ("Partial — post-quantum signature, classical key", WARN),
            "partial" => ("Partial — post-quantum key, classical signature", WARN),
            _ => ("No — classical key and signature", WARN),
        };
        self.field("PQC ready", status, code);
        if let Some(ca) = c.ca {
            let kind = if ca { "CA: TRUE" } else { "CA: FALSE" };
            let value = match c.path_length {
                Some(limit) => format!("{kind}, path length {limit}"),
                None => kind.to_owned(),
            };
            self.field("Basic constraints", &value, "");
        }
        if let Some(usage) = &c.key_usage {
            self.field("Key usage", usage, "");
        }
        if !c.extended_key_usage.is_empty() {
            self.field("Extended usage", &c.extended_key_usage.join(", "), "");
        }
        self.title("Fingerprints");
        self.field("SHA-1", &c.sha1, HASH);
        self.field("SHA-256", &c.sha256, HASH);
    }
    fn details(&mut self, c: &Certificate) {
        self.title("Decoded X.509 fields");
        for line in c.details.as_deref().unwrap_or("").lines() {
            self.line(
                line,
                if line.trim_end().ends_with(':') {
                    BLUE
                } else {
                    ""
                },
            );
        }
        if let Some(pem) = &c.pem {
            self.title("Extension values (hex)");
            for e in &c.extensions {
                self.field(&e.oid, e.value_hex.as_deref().unwrap_or(""), HASH);
            }
            self.title("Public certificate");
            for line in pem.lines() {
                self.line(line, "");
            }
        }
    }
    fn chain(&mut self, t: &Trust) {
        self.title("Certification Path");
        for (i, n) in t.path.iter().enumerate() {
            let branch = if i == 0 {
                String::new()
            } else {
                format!("{}└─ ", "   ".repeat((i - 1).min(8)))
            };
            self.line(&format!("{branch}{n}"), "1");
        }
        self.rows.push(String::new());
        self.field("Trust roots", &t.roots, "");
        if let Some(host) = &t.hostname {
            self.field("TLS hostname", host, "");
        }
        if t.verified {
            self.field("Trust", "Verified", GOOD);
        } else {
            self.field("Trust", &format!("Not verified — {}", t.reason), WARN);
        }
        for note in &t.warnings {
            self.field("Warning", note, WARN);
        }
    }
}

pub fn print(r: &Report, mode: Mode, color: bool) -> Result<()> {
    let width = if io::IsTerminal::is_terminal(&io::stdout()) {
        terminal::size().map_or(100, |s| s.0 as usize)
    } else {
        160
    };
    let mut p = Page::new(width, color);
    p.line(&format!("certview   /   {}", r.source), "1");
    if mode != Mode::Chain {
        for (i, c) in r.certificates.iter().enumerate() {
            if r.certificates.len() > 1 {
                p.title(&format!(
                    "Certificate {} of {}",
                    i + 1,
                    r.certificates.len()
                ));
            }
            p.general(c, mode == Mode::Expiry);
            if c.details.is_some() {
                p.details(c);
            }
        }
    }
    if mode != Mode::Expiry {
        p.chain(&r.trust);
    }
    writeln!(io::stdout().lock(), "{}", p.rows.join("\n"))?;
    Ok(())
}

struct Restore;
impl Drop for Restore {
    fn drop(&mut self) {
        let _ = execute!(io::stdout(), Show, LeaveAlternateScreen);
        let _ = terminal::disable_raw_mode();
    }
}
pub fn browse(r: &Report, color: bool) -> Result<()> {
    terminal::enable_raw_mode()?;
    let _guard = Restore;
    let mut out = io::stdout();
    execute!(out, EnterAlternateScreen, Hide)?;
    let mut tab = 0;
    let mut index = 0;
    let mut offset = 0usize;
    let total = r.certificates.len();
    loop {
        let (cols, rows) = terminal::size()?;
        if cols < 32 || rows < 7 {
            return Err("enlarge the terminal to at least 32 columns and 7 rows".into());
        }
        let width = cols as usize - 1;
        let height = rows as usize - 4;
        let mut p = Page::new(width, color);
        let c = &r.certificates[index];
        match tab {
            0 => p.general(c, false),
            1 => p.details(c),
            _ => p.chain(&r.trust),
        }
        let max = p.rows.len().saturating_sub(height);
        offset = offset.min(max);
        let heading = if tab == 2 {
            format!("Path for {}", r.certificates[0].issued_to)
        } else {
            format!("{} / {}   {}", index + 1, total, c.issued_to)
        };
        let header = wrap(&format!("  certview    {}", safe(&heading)), width).remove(0);
        let tabs = if width >= 55 {
            ["General", "Details", "Certification Path"]
        } else {
            ["General", "Details", "Path"]
        };
        queue!(out, MoveTo(0, 0), Clear(ClearType::All))?;
        write!(out, "{}", paint(&header, BLUE, color))?;
        queue!(out, MoveTo(0, 1))?;
        for (i, name) in tabs.iter().enumerate() {
            if i == tab {
                write!(out, " {}", paint(&format!("[{name}]"), "1;7", color))?;
            } else {
                write!(out, "  {name} ")?;
            }
        }
        for (j, s) in p.rows.iter().skip(offset).take(height).enumerate() {
            queue!(out, MoveTo(0, (j + 2) as u16))?;
            write!(out, "{s}")?;
        }
        let controls = if width >= 72 {
            format!(
                "  Tab views   ↑↓ scroll   n/p certificate   q quit      {}/{}",
                offset + 1,
                max + 1
            )
        } else {
            "  Tab views  n/p cert  q quit".into()
        };
        queue!(out, MoveTo(0, rows - 1))?;
        write!(out, "{}", paint(&controls, "36", color))?;
        out.flush()?;
        if let Event::Key(key) = event::read()?
            && key.kind != KeyEventKind::Release
        {
            match key.code {
                KeyCode::Esc | KeyCode::Char('q') => break,
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => break,
                KeyCode::Tab | KeyCode::Right => {
                    tab = (tab + 1) % 3;
                    offset = 0;
                }
                KeyCode::BackTab | KeyCode::Left => {
                    tab = (tab + 2) % 3;
                    offset = 0;
                }
                KeyCode::Char('n' | 'p') => {
                    index = (index
                        + if key.code == KeyCode::Char('n') {
                            1
                        } else {
                            total - 1
                        })
                        % total;
                    if tab == 2 {
                        tab = 0;
                    }
                    offset = 0;
                }
                KeyCode::Down | KeyCode::Char('j') => offset += 1,
                KeyCode::Up | KeyCode::Char('k') => offset = offset.saturating_sub(1),
                KeyCode::PageDown => offset += height,
                KeyCode::PageUp => offset = offset.saturating_sub(height),
                KeyCode::Home => offset = 0,
                KeyCode::End => offset = max,
                _ => {}
            }
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn escape_sequences_cannot_reach_display() {
        assert_eq!(safe("A\x1b[31m\nB\u{202e}"), "A�[31m�B�");
    }
    #[test]
    fn wraps_unicode() {
        assert_eq!(wrap("あa界", 3), ["あa", "界"]);
    }
}
