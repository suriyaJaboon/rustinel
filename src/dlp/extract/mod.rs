//! softnix-dlp: text extraction from plain-text and OOXML files.
//!
//! Runs on untrusted files, so every path is bounded and non-panicking.
//! Errors never carry file content.

use std::fmt;
use std::path::Path;
use std::time::Instant;

mod ooxml;
mod plain;
mod win874;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum FileKind {
    Plain,
    Ooxml,
}

const PLAIN_EXTENSIONS: &[&str] = &["txt", "csv", "tsv", "json", "xml", "log", "sql", "md"];
const OOXML_EXTENSIONS: &[&str] = &["docx", "docm", "xlsx", "xlsm", "pptx", "pptm"];
const ALL_EXTENSIONS: &[&str] = &[
    "txt", "csv", "tsv", "json", "xml", "log", "sql", "md", "docx", "docm", "xlsx", "xlsm", "pptx",
    "pptm",
];

/// Extensions (lowercase, no dot) that Phase 1 can extract.
pub(crate) fn extensions() -> &'static [&'static str] {
    ALL_EXTENSIONS
}

fn kind_for_ext(ext: &str) -> Option<FileKind> {
    let matches = |list: &[&str]| list.iter().any(|e| e.eq_ignore_ascii_case(ext));
    if matches(PLAIN_EXTENSIONS) {
        Some(FileKind::Plain)
    } else if matches(OOXML_EXTENSIONS) {
        Some(FileKind::Ooxml)
    } else {
        None
    }
}

pub(crate) fn kind_for(path: &Path) -> Option<FileKind> {
    kind_for_ext(path.extension()?.to_str()?)
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ExtractLimits {
    pub max_text_bytes: usize,
    pub max_entries: usize,
    pub max_ratio: u64,
    pub deadline: Instant,
}

impl ExtractLimits {
    pub(crate) fn phase1(deadline: Instant) -> Self {
        Self {
            max_text_bytes: 64 * 1024 * 1024,
            max_entries: 500,
            max_ratio: 100,
            deadline,
        }
    }

    pub(crate) fn check_deadline(&self) -> Result<(), ExtractError> {
        if Instant::now() >= self.deadline {
            Err(ExtractError::Deadline)
        } else {
            Ok(())
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExtractError {
    Truncated,
    LimitHit(&'static str),
    Deadline,
    Malformed,
}

impl fmt::Display for ExtractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("archive truncated"),
            Self::LimitHit(which) => write!(f, "extraction limit hit: {which}"),
            Self::Deadline => f.write_str("extraction deadline exceeded"),
            Self::Malformed => f.write_str("malformed file"),
        }
    }
}

impl std::error::Error for ExtractError {}

pub(crate) fn extract_text(
    kind: FileKind,
    bytes: &[u8],
    limits: &ExtractLimits,
) -> Result<String, ExtractError> {
    limits.check_deadline()?;
    match kind {
        FileKind::Plain => plain::extract(bytes, limits),
        FileKind::Ooxml => ooxml::extract(bytes, limits),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};
    use std::time::Duration;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    fn limits() -> ExtractLimits {
        ExtractLimits::phase1(Instant::now() + Duration::from_secs(30))
    }

    fn zip_of(entries: &[(&str, &[u8])], method: CompressionMethod) -> Vec<u8> {
        let mut w = ZipWriter::new(Cursor::new(Vec::new()));
        let opts = SimpleFileOptions::default().compression_method(method);
        for (name, data) in entries {
            w.start_file(*name, opts).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    fn deflated(entries: &[(&str, &[u8])]) -> Vec<u8> {
        zip_of(entries, CompressionMethod::Deflated)
    }

    fn plain(bytes: &[u8]) -> Result<String, ExtractError> {
        extract_text(FileKind::Plain, bytes, &limits())
    }

    fn ooxml(bytes: &[u8]) -> Result<String, ExtractError> {
        extract_text(FileKind::Ooxml, bytes, &limits())
    }

    #[test]
    fn plain_utf8_and_bom_utf16() {
        let text = "เลขบัตร 1103702071811";
        assert_eq!(plain(text.as_bytes()).unwrap(), text);
        let mut bom8 = vec![0xEF, 0xBB, 0xBF];
        bom8.extend_from_slice(text.as_bytes());
        assert_eq!(plain(&bom8).unwrap(), text);
        let mut le = vec![0xFF, 0xFE];
        let mut be = vec![0xFE, 0xFF];
        for u in text.encode_utf16() {
            le.extend_from_slice(&u.to_le_bytes());
            be.extend_from_slice(&u.to_be_bytes());
        }
        assert_eq!(plain(&le).unwrap(), text);
        assert_eq!(plain(&be).unwrap(), text);
    }

    #[test]
    fn plain_windows_874_decoded() {
        assert_eq!(plain(&[0xE0, 0xC5, 0xA2]).unwrap(), "เลข");
        assert_eq!(plain(b"id \xE0\xC5\xA2 123").unwrap(), "id เลข 123");
    }

    #[test]
    fn plain_mostly_utf8_with_stray_byte_stays_utf8() {
        let mut bytes = "เลขบัตร 1103702071811\n".as_bytes().to_vec();
        bytes.push(0xFF);
        let out = plain(&bytes).unwrap();
        assert!(out.contains("เลขบัตร"), "{out:?}");
    }

    #[test]
    fn plain_genuine_windows_874_still_thai() {
        // "เลขบัตร 1103702071811" in Windows-874.
        let mut bytes = vec![0xE0, 0xC5, 0xA2, 0xBA, 0xD1, 0xB5, 0xC3];
        bytes.extend_from_slice(b" 1103702071811");
        assert_eq!(plain(&bytes).unwrap(), "เลขบัตร 1103702071811");
    }

    #[test]
    fn win874_table() {
        use super::win874::decode;
        assert_eq!(decode(&[0x41, 0x80, 0x85]), "A€…");
        assert_eq!(
            decode(&[0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97]),
            "‘’“”•–—"
        );
        assert_eq!(decode(&[0xA1, 0xFB]), "\u{0E01}\u{0E5B}");
        assert_eq!(
            decode(&[0xDB, 0xDE, 0x81, 0xFF]),
            "\u{FFFD}\u{FFFD}\u{FFFD}\u{FFFD}"
        );
    }

    fn docx(body: &str) -> Vec<u8> {
        let xml = format!(
            "<?xml version=\"1.0\"?><w:document xmlns:w=\"x\"><w:body>{body}</w:body></w:document>"
        );
        deflated(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("word/document.xml", xml.as_bytes()),
        ])
    }

    #[test]
    fn ooxml_docx_text() {
        let out = ooxml(&docx(
            "<w:p><w:r><w:t>Hello &amp; &lt;world&gt; &#3648;&#x0E25;</w:t></w:r></w:p>",
        ))
        .unwrap();
        assert!(out.contains("Hello & <world> เล"), "{out:?}");
        assert!(!out.contains("<w:"));
    }

    #[test]
    fn ooxml_split_runs_joined() {
        let out = ooxml(&docx(
            "<w:p><w:r><w:t>1-1037-</w:t></w:r><w:r><w:t>02071-81-1</w:t></w:r></w:p><w:p><w:r><w:t>next</w:t></w:r></w:p>",
        ))
        .unwrap();
        assert!(out.contains("1-1037-02071-81-1"), "{out:?}");
        assert!(out.contains("1-1037-02071-81-1\nnext\n"), "{out:?}");
    }

    #[test]
    fn ooxml_xlsx_shared_strings_and_numeric_cells() {
        let shared = "<sst><si><t>ชื่อ</t></si><si><t>สมชาย</t></si></sst>";
        let sheet = "<worksheet><sheetData><row><c r=\"A1\" t=\"s\"><v>0</v></c><c r=\"B1\"><v>1103702071811</v></c></row></sheetData></worksheet>";
        let slide = "<p:sld><a:p><a:r><a:t>slide text</a:t></a:r></a:p></p:sld>";
        let z = deflated(&[
            ("xl/sharedStrings.xml", shared.as_bytes()),
            ("xl/worksheets/sheet1.xml", sheet.as_bytes()),
            ("xl/worksheets/_rels/sheet1.xml.rels", b"<r>IGNORED</r>"),
            ("ppt/slides/slide1.xml", slide.as_bytes()),
            ("docProps/core.xml", b"<x>IGNORED</x>"),
        ]);
        let out = ooxml(&z).unwrap();
        assert!(out.contains("สมชาย\n"), "{out:?}");
        assert!(out.contains("1103702071811"), "{out:?}");
        assert!(out.contains("slide text\n"), "{out:?}");
        assert!(!out.contains("IGNORED"), "{out:?}");
    }

    #[test]
    fn ooxml_truncated_zip_is_error_not_panic() {
        let z = deflated(&[("xl/sharedStrings.xml", b"<sst><si><t>abc</t></si></sst>")]);
        let half = &z[..z.len() / 2];
        let r = ooxml(half);
        assert!(
            matches!(r, Err(ExtractError::Truncated | ExtractError::Malformed)),
            "{r:?}"
        );
        assert!(matches!(
            ooxml(b"not a zip at all"),
            Err(ExtractError::Truncated | ExtractError::Malformed)
        ));
        assert!(ooxml(&[]).is_err());
    }

    #[test]
    fn ooxml_zip_bomb_stops() {
        let big = "<w:t>a</w:t>".repeat(300_000);
        let z = deflated(&[("word/document.xml", big.as_bytes())]);
        assert!(matches!(ooxml(&z), Err(ExtractError::LimitHit(_))));

        let names: Vec<String> = (0..501)
            .map(|i| {
                if i == 0 {
                    "word/document.xml".to_string()
                } else {
                    format!("f{i}.txt")
                }
            })
            .collect();
        let entries: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &b"x"[..])).collect();
        let z = zip_of(&entries, CompressionMethod::Stored);
        assert!(matches!(ooxml(&z), Err(ExtractError::LimitHit(_))));
        let z = zip_of(&entries[..500], CompressionMethod::Stored);
        assert!(ooxml(&z).is_ok());
    }

    #[test]
    fn text_budget_enforced() {
        let mut l = limits();
        l.max_text_bytes = 1000;
        assert!(matches!(
            extract_text(FileKind::Plain, &[b'a'; 2000], &l),
            Err(ExtractError::LimitHit(_))
        ));
        let body = "<w:p><w:t>".to_string() + &"b".repeat(5000) + "</w:t></w:p>";
        assert!(matches!(
            extract_text(FileKind::Ooxml, &docx(&body), &l),
            Err(ExtractError::LimitHit(_))
        ));
    }

    #[test]
    fn deadline_in_past_returns_deadline() {
        let past = Instant::now() - Duration::from_secs(1);
        let l = ExtractLimits::phase1(past);
        assert_eq!(
            extract_text(FileKind::Plain, b"abc", &l),
            Err(ExtractError::Deadline)
        );
        assert_eq!(
            extract_text(FileKind::Ooxml, &docx("<w:p/>"), &l),
            Err(ExtractError::Deadline)
        );
    }

    #[test]
    fn error_display_has_no_content() {
        for e in [
            ExtractError::Truncated,
            ExtractError::LimitHit("entries"),
            ExtractError::Deadline,
            ExtractError::Malformed,
        ] {
            let s = format!("{e} {e:?}");
            assert!(!s.contains("1103702071811"));
        }
    }

    #[test]
    fn every_listed_extension_is_extractable() {
        assert_eq!(extensions().len(), 14);
        assert!(extensions()
            .iter()
            .all(|e| kind_for(Path::new(&format!("f.{e}"))).is_some()));
        assert_eq!(kind_for(Path::new("a.TXT")), Some(FileKind::Plain));
        assert_eq!(kind_for(Path::new("a.pdf")), None);
    }

    #[test]
    fn output_expansion_is_capped() {
        let n = 1000;
        let mut l = limits();
        l.max_text_bytes = n;
        let r = extract_text(FileKind::Plain, &vec![0xA1u8; n], &l);
        assert!(matches!(r, Err(ExtractError::LimitHit(_))), "{r:?}");
        let mut utf16 = vec![0xFF, 0xFE];
        utf16.extend(std::iter::repeat_n(0x00u8, 0).chain([0x00, 0xD8].repeat(n / 2 - 1)));
        let r = extract_text(FileKind::Plain, &utf16, &l);
        assert!(matches!(r, Err(ExtractError::LimitHit(_))), "{r:?}");
    }

    #[test]
    fn ooxml_formula_not_glued_to_value() {
        let sheet = "<worksheet><c><f>A1</f><v>1103702071811</v></c></worksheet>";
        let z = deflated(&[("xl/worksheets/sheet1.xml", sheet.as_bytes())]);
        let out = ooxml(&z).unwrap();
        assert!(!out.contains("A11103702071811"), "{out:?}");
        assert!(
            out.split_whitespace().any(|t| t == "1103702071811"),
            "{out:?}"
        );
        assert!(out.split_whitespace().any(|t| t == "A1"), "{out:?}");
    }

    #[test]
    fn ooxml_formula_literal_without_cached_value_is_kept() {
        for f in [
            "&quot;1103702071811&quot;",
            "CONCAT(&quot;1103702071811&quot;)",
        ] {
            let sheet = format!("<worksheet><c><f>{f}</f></c></worksheet>");
            let z = deflated(&[("xl/worksheets/sheet1.xml", sheet.as_bytes())]);
            let out = ooxml(&z).unwrap();
            assert!(out.contains("1103702071811"), "{out:?}");
        }
    }

    #[test]
    fn ooxml_prefixed_spreadsheet_cells_are_separated() {
        let sheet = "<x:worksheet><x:sheetData><x:row><x:c><x:v>7</x:v></x:c>\
            <x:c><x:v>1103702071811</x:v></x:c></x:row></x:sheetData></x:worksheet>";
        let z = deflated(&[("xl/worksheets/sheet1.xml", sheet.as_bytes())]);
        let out = ooxml(&z).unwrap();
        assert!(!out.contains("71103702071811"), "{out:?}");
        assert!(
            out.split_whitespace().any(|t| t == "1103702071811"),
            "{out:?}"
        );
        let strings =
            "<x:sst><x:si><x:t>7</x:t></x:si><x:si><x:t>1103702071811</x:t></x:si></x:sst>";
        let z = deflated(&[("xl/sharedStrings.xml", strings.as_bytes())]);
        let out = ooxml(&z).unwrap();
        assert!(
            out.split_whitespace().any(|t| t == "1103702071811"),
            "{out:?}"
        );
    }

    #[test]
    fn ooxml_prefixed_formula_not_glued_to_value() {
        let sheet = "<x:worksheet><x:c><x:f>A1</x:f><x:v>1103702071811</x:v></x:c></x:worksheet>";
        let z = deflated(&[("xl/worksheets/sheet1.xml", sheet.as_bytes())]);
        let out = ooxml(&z).unwrap();
        assert!(!out.contains("A11103702071811"), "{out:?}");
        assert!(out.split_whitespace().any(|t| t == "A1"), "{out:?}");
    }

    #[test]
    fn ooxml_f_element_outside_worksheets_is_ordinary_text() {
        let out = ooxml(&docx("<w:p><f>ab</f>cd</w:p>")).unwrap();
        assert!(out.contains("abcd"), "{out:?}");
    }

    #[test]
    fn ooxml_tab_and_break_separate_text() {
        let out = ooxml(&docx(
            "<w:p><w:t>aaa</w:t><w:tab/><w:t>bbb</w:t><w:br/><w:t>ccc</w:t></w:p><a:p><a:t>x</a:t><a:br/><a:t>y</a:t></a:p>",
        ))
        .unwrap();
        for glued in ["aaabbb", "bbbccc", "xy"] {
            assert!(!out.contains(glued), "{out:?}");
        }
        assert!(out.contains("aaa") && out.contains("ccc"));
    }

    #[test]
    fn ooxml_junk_unsupported_entry_is_skipped() {
        let mut z = deflated(&[
            ("word/document.xml", b"<w:p><w:t>1103702071811</w:t></w:p>"),
            ("word/media/junk.bin", b"junkjunkjunk"),
        ]);
        // Corrupt the junk entry's local header offset and method in its central directory
        // header, so opening it fails while the archive itself still parses.
        let name = b"word/media/junk.bin";
        let pos = z
            .windows(name.len())
            .enumerate()
            .filter(|(i, w)| *w == name && *i >= 46 && z[i - 46..i - 42] == [0x50, 0x4B, 1, 2])
            .map(|(i, _)| i)
            .next()
            .unwrap();
        z[pos - 46 + 10] = 0x63; // method 99 (AES), unsupported without the feature
        z[pos - 46 + 11] = 0x00;
        z[pos - 46 + 42..pos - 46 + 46].copy_from_slice(&[0xF0, 0xFF, 0xFF, 0x0F]);
        let out = ooxml(&z).unwrap();
        assert!(out.contains("1103702071811"), "{out:?}");
    }

    #[test]
    fn ooxml_cdata_comment_and_pi() {
        let out = ooxml(&docx(
            "<?xml version=\"1.0\" ?><w:p><w:t><![CDATA[CD1 <b> ]] x]]></w:t></w:p><!-- a > b it's -->after<?pi it's > ?>tail",
        ))
        .unwrap();
        assert!(out.contains("CD1 <b> ]] x"), "{out:?}");
        assert!(!out.contains("a > b") && !out.contains("it's"), "{out:?}");
        assert!(!out.contains("a ") || out.contains("after"));
        assert!(out.contains("aftertail"), "{out:?}");
        assert!(!out.contains("version"), "{out:?}");
    }

    #[test]
    fn ooxml_part_names_case_insensitive() {
        let z = deflated(&[("Word/Document.XML", b"<w:p><w:t>hello</w:t></w:p>")]);
        assert!(ooxml(&z).unwrap().contains("hello"));
    }

    #[test]
    fn ooxml_without_text_parts_is_malformed() {
        let z = deflated(&[("docProps/core.xml", b"<x/>")]);
        assert_eq!(ooxml(&z), Err(ExtractError::Malformed));
    }
}
