#!/usr/bin/env python3
"""Writes synthetic DLP lab fixtures. Python 3 standard library only.

    python3 softnix/lab/make_fixtures.py <outdir> [--big]

Every value is synthetic: Thai IDs are computed from an obviously fake base
(they pass the mod-11 checksum but belong to nobody) and cards are the public
payment-network test numbers. Also writes values.txt (every raw value, for the
no-raw-values search) and manifest.md (expected classification per file).
"""
import csv
import io
import sys
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape


def thai_id(n):
    """13 digits: '1' + '9999' + 7-digit counter (+ checksum digit, mod 11)."""
    body = "19999" + "%07d" % n
    s = sum(int(d) * (13 - i) for i, d in enumerate(body))
    return body + str((11 - s % 11) % 10)


def thai_id_ok(v):
    if len(v) != 13 or not v.isdigit() or not "1" <= v[0] <= "8":
        return False
    s = sum(int(d) * (13 - i) for i, d in enumerate(v[:12]))
    return (11 - s % 11) % 10 == int(v[12])


def luhn_ok(v):
    t = 0
    for i, c in enumerate(reversed(v)):
        d = int(c)
        if i % 2 == 1:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        t += d
    return t % 10 == 0


def bad_thai_id(n):
    """Same shape as a Thai ID with the check digit changed so it fails."""
    v = thai_id(n)
    return v[:12] + str((int(v[12]) + 1) % 10)


IDS = [thai_id(i) for i in range(1, 26)]            # 25 valid IDs
BAD_IDS = [bad_thai_id(i) for i in range(101, 126)]  # 25 failing checksum
# Public test numbers (Visa, Mastercard x2, Amex, JCB, Visa 13, Visa x2,
# Mastercard 2-series, Amex, JCB).
CARDS = ["4111111111111111", "4012888888881881", "5555555555554444",
         "5105105105105100", "378282246310005", "3530111333300000",
         "4222222222222", "4000056655665556", "2223003122003222",
         "371449635398431"]


def bad_card(c):
    """Changes the last digit so Luhn fails (and a 13-digit one is not a valid Thai ID by chance)."""
    for k in range(1, 10):
        v = c[:-1] + str((int(c[-1]) + k) % 10)
        if not luhn_ok(v) and not thai_id_ok(v):
            return v


BAD_CARDS = [bad_card(c) for c in CARDS]
ICD = ["J45.9", "E11.9", "I10", "K21.9", "M54.5", "N39.0", "F32.9", "G43.9"]
EMP = ["EMP-%06d" % (900000 + i) for i in range(1, 26)]
# 13-digit epoch milliseconds; any that would pass the ID checksum by chance are skipped.
TIMESTAMPS = [t for t in ("17343000%05d" % i for i in range(1, 60)) if not thai_id_ok(t)][:25]

for v in IDS:
    assert thai_id_ok(v), v
for v in BAD_IDS:
    assert not thai_id_ok(v), v
for v in CARDS:
    assert luhn_ok(v), v
for v in BAD_CARDS:
    assert not luhn_ok(v), v
for v in TIMESTAMPS:
    assert not thai_id_ok(v), v  # must not be an accidental valid ID
assert len(set(IDS)) == 25 and len(set(CARDS)) == 10

RAW = []  # every raw value placed in a fixture, for values.txt
MANIFEST = []  # (file, expectation)


def note(values):
    for v in values:
        if v not in RAW:
            RAW.append(v)


# --- row builders -----------------------------------------------------------
def id_rows(ids, keyword):
    # With the keyword, every row carries it so each ID is High (the keyword
    # must be within 300 characters of the value, a header is too far for later rows).
    if keyword:
        return [["name", "id", "note"]] + [["Test Person %02d" % (i + 1), v, "national id"]
                                           for i, v in enumerate(ids)]
    return [["name", "ref"]] + [["Test Person %02d" % (i + 1), v] for i, v in enumerate(ids)]


def card_rows(cards):
    return [["name", "number", "note"]] + [["Test Holder %02d" % (i + 1), v, "card number"]
                                        for i, v in enumerate(cards)]


def patient_rows():
    return [["hn", "diagnosis"]] + [["HN%07d" % (8000001 + i), "Diagnosis " + c] for i, c in enumerate(ICD)]


def rows_csv(rows):
    buf = io.StringIO()
    csv.writer(buf, lineterminator="\r\n").writerows(rows)
    return buf.getvalue().encode("utf-8")


def rows_txt(rows):
    return ("\n".join("  ".join(r) for r in rows) + "\n").encode("utf-8")


# --- OOXML ------------------------------------------------------------------
CT_HEAD = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
RELS = (CT_HEAD + '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/'
        'officeDocument" Target="%s"/></Relationships>')
NS_MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"


def zip_bytes(parts):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in parts:
            z.writestr(name, data)
    return buf.getvalue()


def make_docx(rows):
    paras = "".join(
        "<w:p><w:r><w:t xml:space=\"preserve\">%s</w:t></w:r></w:p>" % escape("  ".join(r)) for r in rows)
    doc = (CT_HEAD + '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
           "<w:body>%s</w:body></w:document>" % paras)
    ct = (CT_HEAD + '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
          '<Default Extension="xml" ContentType="application/xml"/>'
          '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.'
          'wordprocessingml.document.main+xml"/></Types>')
    return zip_bytes([("[Content_Types].xml", ct), ("_rels/.rels", RELS % "word/document.xml"),
                      ("word/document.xml", doc)])


def sheet_parts(sheets, prefix=""):
    """Worksheets + sharedStrings. prefix='x:' writes the Open XML SDK style."""
    p = prefix
    ns = ("xmlns:x" if p else "xmlns") + '="%s"' % NS_MAIN
    strings = []

    def sidx(s):
        if s not in strings:
            strings.append(s)
        return strings.index(s)

    parts = []
    for n, rows in enumerate(sheets, 1):
        body = ""
        for r, row in enumerate(rows, 1):
            cells = "".join('<%sc r="%s%d" t="s"><%sv>%d</%sv></%sc>' % (p, "ABCDEFG"[c], r, p, sidx(v), p, p)
                            for c, v in enumerate(row))
            body += '<%srow r="%d">%s</%srow>' % (p, r, cells, p)
        parts.append(("xl/worksheets/sheet%d.xml" % n, CT_HEAD + "<%sworksheet %s><%ssheetData>%s</%ssheetData>"
                      "</%sworksheet>" % (p, ns, p, body, p, p)))
    sst = "".join("<%ssi><%st>%s</%st></%ssi>" % (p, p, escape(s), p, p) for s in strings)
    parts.append(("xl/sharedStrings.xml", CT_HEAD + "<%ssst %s count=\"%d\" uniqueCount=\"%d\">%s</%ssst>"
                  % (p, ns, len(strings), len(strings), sst, p)))
    return parts


def make_xlsx(sheets, prefix=""):
    p = prefix
    ns = ("xmlns:x" if p else "xmlns") + '="%s"' % NS_MAIN
    rns = 'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"'
    sheet_tags = "".join('<%ssheet name="Sheet%d" sheetId="%d" r:id="rId%d"/>' % (p, i, i, i)
                         for i in range(1, len(sheets) + 1))
    wb = CT_HEAD + "<%sworkbook %s %s><%ssheets>%s</%ssheets></%sworkbook>" % (p, ns, rns, p, sheet_tags, p, p)
    rel_ns = "http://schemas.openxmlformats.org/package/2006/relationships"
    rel_t = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"
    rels = "".join('<Relationship Id="rId%d" Type="%sworksheet" Target="worksheets/sheet%d.xml"/>' % (i, rel_t, i)
                   for i in range(1, len(sheets) + 1))
    rels += '<Relationship Id="rId%d" Type="%ssharedStrings" Target="sharedStrings.xml"/>' % (len(sheets) + 1, rel_t)
    wbrels = CT_HEAD + '<Relationships xmlns="%s">%s</Relationships>' % (rel_ns, rels)
    ov = "".join('<Override PartName="/xl/worksheets/sheet%d.xml" ContentType="application/vnd.openxmlformats-'
                 'officedocument.spreadsheetml.worksheet+xml"/>' % i for i in range(1, len(sheets) + 1))
    ct = (CT_HEAD + '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
          '<Default Extension="xml" ContentType="application/xml"/>'
          '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.'
          'spreadsheetml.sheet.main+xml"/>' + ov +
          '<Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.'
          'spreadsheetml.sharedStrings+xml"/></Types>')
    return zip_bytes([("[Content_Types].xml", ct), ("_rels/.rels", RELS % "xl/workbook.xml"),
                      ("xl/workbook.xml", wb), ("xl/_rels/workbook.xml.rels", wbrels)] + sheet_parts(sheets, p))


# --- main -------------------------------------------------------------------
def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if len(args) != 1:
        sys.exit("usage: make_fixtures.py <outdir> [--big]")
    out = Path(args[0])
    out.mkdir(parents=True, exist_ok=True)

    def put(name, data, expect):
        (out / name).write_bytes(data)
        MANIFEST.append((name, expect))

    ids_kw = id_rows(IDS, True)
    ids_plain = id_rows(IDS, False)
    cards = card_rows(CARDS)
    patients = patient_rows()
    note(IDS + CARDS)

    ID_USB = "written+removable: softnix-dlp-thai-id-to-usb (thai_id >=20)"
    ID_UP = "opened_by_uploader: softnix-dlp-patients-to-uploader (thai_id low >=20)"
    ID_W = "written+fixed: softnix-dlp-patients-to-uploader (trigger written, destination any)"
    ids_expect = "; ".join([ID_USB, ID_UP, ID_W])
    card_expect = ("written+removable or fixed: softnix-dlp-card-numbers (credit_card high, 10 >= 5). "
                   "No uploader alert (card policy is written-only)")

    # Thai IDs, 25, with the keyword 'national id' on each row -> high confidence.
    put("ids-high.csv", rows_csv(ids_kw), "thai_id high x25. " + ids_expect)
    put("ids-high.txt", rows_txt(ids_kw), "thai_id high x25. " + ids_expect)
    # 25 IDs without any keyword -> low confidence only.
    put("ids-bulk-25.csv", rows_csv(ids_plain), "thai_id low x25. " + ids_expect)
    put("ids-bulk-25.txt", rows_txt(ids_plain), "thai_id low x25. " + ids_expect)
    put("ids-bulk-25.docx", make_docx(ids_plain), "thai_id low x25 (docx). " + ids_expect)
    put("ids-bulk-25.xlsx", make_xlsx([ids_plain]), "thai_id low x25 (xlsx). " + ids_expect)
    # 3 IDs only: High confidence but below every min_count -> no alert.
    put("ids-3.txt", rows_txt(ids_kw[:4]), "thai_id high x3. NO alert (below min_count 20)")
    # Cards: 10 test numbers, 'card number' header keyword near each -> high.
    put("cards-10.csv", rows_csv(cards), "credit_card high x10. " + card_expect)
    put("cards-10.txt", rows_txt(cards), "credit_card high x10. " + card_expect)
    put("cards-10.docx", make_docx(cards), "credit_card high x10 (docx). " + card_expect)
    put("cards-10.xlsx", make_xlsx([cards]), "credit_card high x10 (xlsx). " + card_expect)
    # Same data as the spec's USB check, plus the IDs so the same file also
    # trips the uploader policy.
    put("combined.xlsx", make_xlsx([cards, ids_plain]),
        "credit_card high x10 + thai_id low x25. removable: card-numbers AND thai-id-to-usb. "
        "fixed: card-numbers AND patients-to-uploader. uploader open: patients-to-uploader only")
    # Same IDs/cards in an Open XML SDK style package: every element has the x: prefix.
    put("ids-xprefix.xlsx", make_xlsx([ids_plain], prefix="x:"),
        "thai_id low x25 from an x:-prefixed xlsx. " + ids_expect)
    # Health: 8 distinct ICD-10 codes with the word 'Diagnosis' -> high (>=5).
    put("patients.csv", rows_csv(patients), "health high x8. written/uploader: softnix-dlp-patients-to-uploader")
    put("patients.xlsx", make_xlsx([patients]), "health high x8 (xlsx). written/uploader: softnix-dlp-patients-to-uploader")
    note(["HN%07d" % (8000001 + i) for i in range(len(ICD))])
    # Audit policy: 25 employee ids.
    emp = [["employee_id", "name"]] + [[e, "Test Employee"] for e in EMP]
    note(EMP)
    put("employees.csv", rows_csv(emp), "custom employee_id Low x25. written: softnix-dlp-employee-ids (audit: informational alert tagged dlp-audit)")
    # Negative controls.
    note(BAD_IDS + BAD_CARDS)
    put("neg-bad-checksum.csv", rows_csv(id_rows(BAD_IDS, True)), "NO alert: 25 numbers failing the Thai ID checksum")
    put("neg-bad-luhn.csv", rows_csv(card_rows(BAD_CARDS)), "NO alert: 10 numbers failing Luhn")
    fp = [["ts_ms", "formula"]] + [[t, "=SUM(C12:C20)"] for t in TIMESTAMPS]
    note(TIMESTAMPS)
    put("neg-timestamps.csv", rows_csv(fp), "NO alert: 13-digit timestamps and a spreadsheet formula")
    put("neg-clean.txt", b"Meeting notes. Nothing sensitive here. Lunch at noon.\n", "NO alert: no sensitive data")

    # Probe files: a marker only, matched by softnix/lab/lab-probe.yml. One per
    # app so the 10 minute repeat window of one test never hides another.
    for app in ("chrome", "edge", "line", "outlook", "newoutlook", "teams", "newteams", "firefox"):
        put("probe-%s.docx" % app, make_docx([["probe file for " + app, "LAB-PROBE-MARKER"]]),
            "keyword LAB-PROBE-MARKER x1. opened_by_uploader: lab-probe (needs softnix/lab/lab-probe.yml; audit, informational)")

    if "--big" in sys.argv:
        pad = b"x" * 1023 + b"\n"
        data = bytearray(rows_csv(ids_kw))
        while len(data) <= 32 * 1024 * 1024 + 1024:
            data += pad
        put("big-33mb.csv", bytes(data), "NO alert: over 32 MiB -> counter skipped_size (25 IDs inside)")

    (out / "values.txt").write_text("\n".join(RAW) + "\n", encoding="utf-8")
    lines = ["# Fixture manifest", "", "Synthetic data only. Alerts on a write depend on the drive: `removable` is a "
             "USB stick, `fixed` is any local disk (including C:).", "",
             "| File | Expected |", "| --- | --- |"]
    lines += ["| `%s` | %s |" % (n, e) for n, e in MANIFEST]
    (out / "manifest.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("wrote %d fixtures, %d raw values to %s" % (len(MANIFEST), len(RAW), out))


if __name__ == "__main__":
    main()
