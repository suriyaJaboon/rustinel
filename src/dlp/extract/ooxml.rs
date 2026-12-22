//! OOXML text extraction: strip tags, join runs, one line per paragraph/cell.

use std::io::{Cursor, Read};

use zip::result::ZipError;
use zip::ZipArchive;

use super::{ExtractError, ExtractLimits};

const CHUNK: usize = 64 * 1024;
/// Ratio checks apply only above this size; tiny entries legitimately compress well.
const RATIO_FLOOR: u64 = 64 * 1024;

fn wanted(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    if name == "word/document.xml" || name == "xl/sharedstrings.xml" {
        return true;
    }
    for prefix in ["xl/worksheets/", "ppt/slides/"] {
        if let Some(rest) = name.strip_prefix(prefix) {
            return rest.ends_with(".xml") && !rest.contains('/');
        }
    }
    false
}

fn map_zip(e: ZipError) -> ExtractError {
    match e {
        ZipError::Io(io) if io.kind() == std::io::ErrorKind::UnexpectedEof => {
            ExtractError::Truncated
        }
        _ => ExtractError::Malformed,
    }
}

fn ratio_exceeded(uncompressed: u64, compressed: u64, max_ratio: u64) -> bool {
    uncompressed > RATIO_FLOOR && uncompressed / compressed.max(1) > max_ratio
}

pub(super) fn extract(bytes: &[u8], limits: &ExtractLimits) -> Result<String, ExtractError> {
    let mut archive = ZipArchive::new(Cursor::new(bytes)).map_err(map_zip)?;
    if archive.len() > limits.max_entries {
        return Err(ExtractError::LimitHit("entries"));
    }
    let mut out: Vec<u8> = Vec::new();
    let mut raw_total: u64 = 0;
    let mut found = false;
    let budget = limits.max_text_bytes as u64;
    for i in 0..archive.len() {
        limits.check_deadline()?;
        // Filter on the name first: opening an unrelated (encrypted, unsupported or
        // corrupt) entry must not fail the whole package.
        match archive.name_for_index(i) {
            Some(Ok(n)) if wanted(&n) => {}
            _ => continue,
        }
        found = true;
        let mut entry = archive.by_index(i).map_err(map_zip)?;
        let compressed = entry.compressed_size();
        if ratio_exceeded(entry.size(), compressed, limits.max_ratio) {
            return Err(ExtractError::LimitHit("ratio"));
        }
        let mut parser = XmlText {
            formulas: entry
                .name()
                .is_ok_and(|n| n.to_ascii_lowercase().starts_with("xl/worksheets/")),
            ..XmlText::default()
        };
        let mut buf = vec![0u8; CHUNK];
        let mut read_here: u64 = 0;
        loop {
            limits.check_deadline()?;
            // Bounded read: never more than the remaining raw budget (+1 to detect overflow).
            let room = budget.saturating_sub(raw_total).saturating_add(1);
            let want = usize::try_from(room).unwrap_or(CHUNK).min(CHUNK);
            let n = (&mut entry)
                .take(want as u64)
                .read(&mut buf[..want])
                .map_err(|e| match e.kind() {
                    std::io::ErrorKind::UnexpectedEof => ExtractError::Truncated,
                    _ => ExtractError::Malformed,
                })?;
            if n == 0 {
                break;
            }
            read_here += n as u64;
            raw_total += n as u64;
            if raw_total > budget {
                return Err(ExtractError::LimitHit("text"));
            }
            if ratio_exceeded(read_here, compressed, limits.max_ratio) {
                return Err(ExtractError::LimitHit("ratio"));
            }
            parser.feed(&buf[..n], &mut out);
            if out.len() as u64 > budget {
                return Err(ExtractError::LimitHit("text"));
            }
        }
        parser.finish(&mut out);
    }
    if !found {
        // A package with no recognised text part must not read as "clean".
        return Err(ExtractError::Malformed);
    }
    let text = match String::from_utf8(out) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    };
    if text.len() > limits.max_text_bytes {
        return Err(ExtractError::LimitHit("text"));
    }
    Ok(text)
}

#[derive(Default)]
enum State {
    #[default]
    Text,
    /// Inside a start/end tag; `quote` is the open attribute quote, if any.
    Tag {
        name: Vec<u8>,
        in_name: bool,
        quote: Option<u8>,
        last: u8,
    },
    Entity(Vec<u8>),
    /// `<!-- ... -->`; `dashes` counts trailing `-`.
    Comment {
        dashes: u8,
    },
    /// `<? ... ?>`; `q` is true right after a `?`.
    Pi {
        q: bool,
    },
    /// `<![CDATA[ ... ]]>`; `brackets` counts trailing `]`.
    Cdata {
        brackets: u8,
    },
}

#[derive(Default)]
struct XmlText {
    state: State,
    /// Worksheet part: `<f>` holds formula text, kept as its own segment so it
    /// neither glues onto the cached value nor disappears.
    formulas: bool,
}

/// Splits a tag name into "is a closing tag" and the local name without its
/// namespace prefix (the bytes after the last `:`). Producers such as the Open
/// XML SDK write `<x:c>` where Excel writes `<c>`.
fn local_name(name: &[u8]) -> (bool, &[u8]) {
    let (closing, rest) = match name.strip_prefix(b"/") {
        Some(rest) => (true, rest),
        None => (false, name),
    };
    (closing, rest.rsplit(|&b| b == b':').next().unwrap_or(rest))
}

fn is_break_tag(closing: bool, local: &[u8]) -> bool {
    closing && matches!(local, b"p" | b"c" | b"si")
}

fn is_space_tag(closing: bool, local: &[u8]) -> bool {
    !closing && matches!(local, b"tab" | b"br")
}

fn decode_entity(body: &[u8]) -> Option<char> {
    match body {
        b"amp" => Some('&'),
        b"lt" => Some('<'),
        b"gt" => Some('>'),
        b"quot" => Some('"'),
        b"apos" => Some('\''),
        _ => {
            let digits = body.strip_prefix(b"#")?;
            let (radix, digits) = match digits.strip_prefix(b"x") {
                Some(h) => (16, h),
                None => (10, digits),
            };
            let s = std::str::from_utf8(digits).ok()?;
            char::from_u32(u32::from_str_radix(s, radix).ok()?)
        }
    }
}

const NEW_TAG: State = State::Tag {
    name: Vec::new(),
    in_name: true,
    quote: None,
    last: 0,
};

impl XmlText {
    fn emit(&self, out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(bytes);
    }

    fn feed(&mut self, chunk: &[u8], out: &mut Vec<u8>) {
        for &b in chunk {
            let state = std::mem::take(&mut self.state);
            self.state = match state {
                State::Text => match b {
                    b'<' => NEW_TAG,
                    b'&' => State::Entity(Vec::new()),
                    _ => {
                        self.emit(out, &[b]);
                        State::Text
                    }
                },
                State::Tag {
                    mut name,
                    mut in_name,
                    mut quote,
                    last,
                } => {
                    if name.is_empty() && in_name && last == 0 && b == b'?' {
                        State::Pi { q: false }
                    } else {
                        let mut close = false;
                        match quote {
                            Some(q) => {
                                if b == q {
                                    quote = None;
                                }
                            }
                            None => match b {
                                b'>' => close = true,
                                // Quotes only count after the tag name.
                                b'"' | b'\'' if !in_name => quote = Some(b),
                                b' ' | b'\t' | b'\r' | b'\n' | b'/'
                                    if in_name && !name.is_empty() =>
                                {
                                    in_name = false;
                                }
                                _ if in_name && name.len() < 32 => name.push(b),
                                _ => {}
                            },
                        }
                        if in_name && !close && name == b"!--" {
                            State::Comment { dashes: 0 }
                        } else if in_name && !close && name == b"![CDATA[" {
                            State::Cdata { brackets: 0 }
                        } else if close {
                            let self_closing = last == b'/';
                            let (closing, local) = local_name(&name);
                            if is_break_tag(closing, local) && !self_closing {
                                out.push(b'\n');
                            }
                            if is_space_tag(closing, local)
                                || (self.formulas && local == b"f" && !self_closing)
                            {
                                out.push(b' ');
                            }
                            State::Text
                        } else {
                            State::Tag {
                                name,
                                in_name,
                                quote,
                                last: b,
                            }
                        }
                    }
                }
                State::Comment { dashes } => match b {
                    b'>' if dashes >= 2 => State::Text,
                    b'-' => State::Comment {
                        dashes: dashes.saturating_add(1),
                    },
                    _ => State::Comment { dashes: 0 },
                },
                State::Pi { q } => match b {
                    b'>' if q => State::Text,
                    b'?' => State::Pi { q: true },
                    _ => State::Pi { q: false },
                },
                State::Cdata { brackets } => match b {
                    b'>' if brackets >= 2 => {
                        out.truncate(out.len().saturating_sub(2));
                        State::Text
                    }
                    b']' => {
                        self.emit(out, &[b]);
                        State::Cdata {
                            brackets: brackets.saturating_add(1),
                        }
                    }
                    _ => {
                        self.emit(out, &[b]);
                        State::Cdata { brackets: 0 }
                    }
                },
                State::Entity(mut body) => match b {
                    b';' => {
                        match decode_entity(&body) {
                            Some(c) => {
                                let mut buf = [0u8; 4];
                                self.emit(out, c.encode_utf8(&mut buf).as_bytes());
                            }
                            None => {
                                self.emit(out, b"&");
                                self.emit(out, &body);
                                self.emit(out, b";");
                            }
                        }
                        State::Text
                    }
                    b'<' | b'&' | b' ' | b'\n' | b'\r' | b'\t' => {
                        self.emit(out, b"&");
                        self.emit(out, &body);
                        if b == b'<' {
                            NEW_TAG
                        } else if b == b'&' {
                            State::Entity(Vec::new())
                        } else {
                            self.emit(out, &[b]);
                            State::Text
                        }
                    }
                    _ => {
                        body.push(b);
                        if body.len() > 12 {
                            self.emit(out, b"&");
                            self.emit(out, &body);
                            State::Text
                        } else {
                            State::Entity(body)
                        }
                    }
                },
            };
        }
    }

    fn finish(&mut self, out: &mut Vec<u8>) {
        if let State::Entity(body) = std::mem::take(&mut self.state) {
            self.emit(out, b"&");
            self.emit(out, &body);
        }
    }
}
