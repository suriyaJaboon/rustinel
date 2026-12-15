//! OOXML text extraction: strip tags, join runs, one line per paragraph/cell.

use std::io::{Cursor, Read};

use zip::result::ZipError;
use zip::ZipArchive;

use super::{ExtractError, ExtractLimits};

const CHUNK: usize = 64 * 1024;
/// Ratio checks apply only above this size; tiny entries legitimately compress well.
const RATIO_FLOOR: u64 = 64 * 1024;

fn wanted(name: &str) -> bool {
    if name == "word/document.xml" || name == "xl/sharedStrings.xml" {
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
    let budget = limits.max_text_bytes as u64;
    for i in 0..archive.len() {
        limits.check_deadline()?;
        let mut entry = archive.by_index(i).map_err(map_zip)?;
        if !entry.name().is_ok_and(|n| wanted(&n)) {
            continue;
        }
        let compressed = entry.compressed_size();
        if ratio_exceeded(entry.size(), compressed, limits.max_ratio) {
            return Err(ExtractError::LimitHit("ratio"));
        }
        let mut parser = XmlText::default();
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
    Ok(String::from_utf8_lossy(&out).into_owned())
}

#[derive(Default)]
enum State {
    #[default]
    Text,
    /// Collecting a tag; `quote` is the open attribute quote, if any.
    Tag {
        name: Vec<u8>,
        in_name: bool,
        quote: Option<u8>,
        last: u8,
    },
    Entity(Vec<u8>),
}

#[derive(Default)]
struct XmlText {
    state: State,
}

fn is_break_tag(name: &[u8]) -> bool {
    matches!(name, b"/w:p" | b"/a:p" | b"/c" | b"/si")
}

fn push_char(out: &mut Vec<u8>, c: char) {
    let mut b = [0u8; 4];
    out.extend_from_slice(c.encode_utf8(&mut b).as_bytes());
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

impl XmlText {
    fn feed(&mut self, chunk: &[u8], out: &mut Vec<u8>) {
        for &b in chunk {
            let state = std::mem::take(&mut self.state);
            self.state = match state {
                State::Text => match b {
                    b'<' => State::Tag {
                        name: Vec::new(),
                        in_name: true,
                        quote: None,
                        last: 0,
                    },
                    b'&' => State::Entity(Vec::new()),
                    _ => {
                        out.push(b);
                        State::Text
                    }
                },
                State::Tag {
                    mut name,
                    mut in_name,
                    mut quote,
                    last,
                } => {
                    let mut close = false;
                    match quote {
                        Some(q) => {
                            if b == q {
                                quote = None;
                            }
                        }
                        None => match b {
                            b'>' => close = true,
                            b'"' | b'\'' => quote = Some(b),
                            b' ' | b'\t' | b'\r' | b'\n' | b'/' if in_name && !name.is_empty() => {
                                // "/" only ends the name when it is not the closing-tag marker.
                                in_name = false;
                            }
                            _ if in_name && name.len() < 16 => name.push(b),
                            _ => {}
                        },
                    }
                    if close {
                        let self_closing = last == b'/';
                        if is_break_tag(&name) && !self_closing {
                            out.push(b'\n');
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
                State::Entity(mut body) => match b {
                    b';' => {
                        match decode_entity(&body) {
                            Some(c) => push_char(out, c),
                            None => {
                                out.push(b'&');
                                out.extend_from_slice(&body);
                                out.push(b';');
                            }
                        }
                        State::Text
                    }
                    b'<' | b'&' | b' ' | b'\n' | b'\r' | b'\t' => {
                        out.push(b'&');
                        out.extend_from_slice(&body);
                        if b == b'<' {
                            State::Tag {
                                name: Vec::new(),
                                in_name: true,
                                quote: None,
                                last: 0,
                            }
                        } else if b == b'&' {
                            State::Entity(Vec::new())
                        } else {
                            out.push(b);
                            State::Text
                        }
                    }
                    _ => {
                        body.push(b);
                        if body.len() > 12 {
                            out.push(b'&');
                            out.extend_from_slice(&body);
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
            out.push(b'&');
            out.extend_from_slice(&body);
        }
    }
}
