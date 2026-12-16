# DLP content classifier (Phase 1) — Design

สถานะ: **v2 ผ่าน builder check แล้ว รออนุมัติ** (v1 อนุมัติ 2026-12-15; v2 เพิ่มชนิดข้อมูลและการตรวจ "โปรแกรมส่งออกเปิดไฟล์อ่อนไหว") · repo: fork `suriyaJaboon/rustinel` ของ upstream `Karib0u/rustinel`

## 0. สิ่งที่เปลี่ยนจาก v1

1. **ชนิดข้อมูลเพิ่ม**: ตัวตรวจ regex ที่องค์กรกำหนดเอง (รหัสพนักงาน, HN/เลขเวชระเบียน ฯลฯ) และหมวดสำเร็จรูป: ที่อยู่ไทย, ข้อมูลสุขภาพ, เบอร์โทรไทย, อีเมล (§6.3)
2. **Trigger ใหม่ (Windows)**: เมื่อโปรแกรมที่ส่งไฟล์ออกได้ (browser, LINE, Outlook) **เปิด** ไฟล์ Rustinel จำแนกไฟล์นั้นทันที (§6.11) — ต้องแตะ ETW decoder 1 จุด (§4)
3. **โหมด audit** ใน policy สำหรับปรับเกณฑ์ FP ก่อนเปิดแจ้งเตือนจริง (§6.6)
4. รวมการปรับจุดเชื่อมจากขั้นเขียน plan v1 เข้ามาในเอกสารนี้ (§6.2): ไม่แก้ `reload/*`, `stores.rs`, `target.rs`, `ecs/alert.rs`; alert อยู่ที่ `edr.match.dlp`; ไม่เพิ่ม crate
5. ประมาณเวลาคร่าวๆ (ไม่ได้วัด): v1 4–7 สัปดาห์ → v2 **7–12 สัปดาห์** (วิศวกร 1 คนที่คุ้นกับ codebase)

## 1. Intent

เพิ่มความสามารถ DLP แบบ **ตรวจจับอย่างเดียว** ให้ Rustinel สำหรับลูกค้าองค์กร 2 กลุ่ม:

- องค์กรที่อ่อนไหวเรื่องข้อมูล (ใช้ Windows เป็นหลัก)
- องค์กรทั่วไปที่ต้องรู้ว่าข้อมูลส่วนบุคคลไหลไปไหน (PDPA)

คำถามที่ Phase 1 ต้องตอบได้:

1. **ไฟล์ที่มีข้อมูลอ่อนไหวถูกเขียนไปไว้ที่ไหน โดย process และ user ใด** — โดยเฉพาะ USB
2. **(Windows) โปรแกรมที่ส่งข้อมูลออกนอกองค์กรได้ (browser, LINE, Outlook) เปิดไฟล์ที่มีข้อมูลอ่อนไหวหรือไม่** — สัญญาณของการอัปโหลด/แนบไฟล์/ส่งทางแชท แม้การส่งจะเข้ารหัส HTTPS

ข้อมูลอ่อนไหวใน Phase 1: เลขบัตรประชาชนไทย, เลขบัตรเครดิต, keyword, รหัส/เลขที่องค์กรกำหนดเอง (รหัสพนักงาน, HN), ที่อยู่ไทย, ข้อมูลสุขภาพ/เวชระเบียน, เบอร์โทรไทย, อีเมล

การบล็อกเป็น "มีแล้วดี" (ตัดสินโดยผู้ใช้) จึงไม่อยู่ใน Phase 1 แต่การออกแบบต้องไม่ปิดทางไว้ (ดู `softnix/specs/2026-12-15-dlp-roadmap.md`)

## 2. Goals / Non-goals / Anti-goals

**Goals**
1. Classifier ตรวจเนื้อหาไฟล์ที่ถูกเขียน โดยใช้ bytes ที่ artifact pipeline อ่านอยู่แล้ว (เปิดไฟล์ครั้งเดียว ผ่านการตรวจ file identity)
2. (Windows) Classifier ตรวจไฟล์ที่ **ถูกเปิดโดยโปรแกรมส่งออก** (§6.11)
3. ตัวตรวจ: Thai national ID, credit card, keyword, regex ที่องค์กรกำหนด, หมวดสำเร็จรูป (ที่อยู่ไทย, สุขภาพ, เบอร์โทรไทย, อีเมล)
4. ดึงข้อความจากไฟล์ text/CSV และ OOXML (docx, xlsx, pptx)
5. Policy แบบ YAML (`rules/dlp/`) มีเงื่อนไขปลายทาง (removable / fixed / any), trigger (written / opened_by_uploader), โหมด (alert / audit) และ reload เองเมื่อไฟล์เปลี่ยน
6. Alert แบบ ECS NDJSON ผ่าน `AlertSink` เดิม โดย **ไม่มีค่าจริงของข้อมูลอ่อนไหวใน alert** (mask + keyed hash เท่านั้น)
7. Windows เป็นแพลตฟอร์มหลักที่ต้องผ่าน acceptance; Linux/macOS ต้อง compile และ unit test ผ่าน (trigger `written` ใช้ได้ทุก OS)

**Non-goals (Phase 1)**
- การบล็อกทุกรูปแบบ (minifilter, ESF AUTH, BPF LSM, fanotify, browser extension)
- **เนื้อหาที่วิ่งบน network** (HTTPS เข้ารหัสในตัวโปรแกรมก่อนถึง kernel; ไม่ทำ TLS interception/ฉีด DLL), **พิสูจน์ว่าไฟล์ถูกส่งจริง**, ปริมาณข้อมูลที่ส่งออก → Phase 2
- copy-paste/clipboard, การพิมพ์, ข้อความที่พิมพ์ลงเว็บ/แชทโดยไม่ผ่านไฟล์
- trigger `opened_by_uploader` บน Linux/macOS (eBPF ข้าม read-only open โดยตั้งใจเพราะแพง 20–29%, `ebpf/src/file.rs:29-31`) → Phase 2
- PDF, `.doc`/`.xls` แบบเก่า (OLE), รูปภาพ/OCR
- network share (UNC) — upstream ข้ามไว้โดยตั้งใจ (`src/artifact/target.rs:94-121`)
- สแกนข้อมูลบนดิสก์ที่มีอยู่แล้ว (data discovery), ใช้ field DLP ใน Sigma → Phase 2
- ชื่อบุคคล (ไม่มีรูปแบบที่จับได้แม่นพอ)

**Anti-goals** (ทำงานได้ก็ถือว่าล้มเหลว)
- ทำให้ merge จาก upstream ขัดแย้งบ่อย (ข้อจำกัดที่ผู้ใช้กำหนด, §4)
- Alert หรือ log รั่วค่าจริงของข้อมูลอ่อนไหว
- False positive ท่วมจน analyst ปิด feature (timestamp 13 หลัก, ที่อยู่บริษัทในหัวจดหมาย, ศัพท์แพทย์ในเอกสารทั่วไปของโรงพยาบาล)
- เปลี่ยนพฤติกรรมเดิมเมื่อไม่ได้เปิด DLP (YARA/IOC เห็นไฟล์ชุดเดิม ใช้งบเวลาเดิม)
- ทำให้ ETW callback หรือ admission ช้าลง (กฎของ upstream: ห้ามบล็อก sensor path) — hook ใน ETW ต้องเป็น O(1) และไม่ allocate สำหรับ process ที่ไม่ใช่โปรแกรมส่งออก
- ทำให้ browser/LINE ช้าลงที่ผู้ใช้รู้สึกได้

## 3. Constraints (ยืนยันจากโค้ดแล้ว)

| ข้อเท็จจริง | ที่มา |
| --- | --- |
| Written-file pipeline: settle 250 ms, queue 8192, read cap 256 MiB, deadline 10 s, I/O ≤ 4 threads | `src/artifact/written_file.rs:18-23`, `src/artifact/job.rs:19-21` |
| ไฟล์ถูกอ่านเฉพาะเมื่อมี consumer ต้องการ (`plan.needs.is_empty()` → ข้าม) | `src/artifact/ingress.rs:210-213` |
| Gate รับเฉพาะ exe/dll/script/archive/iso/pdf/office/rtf/lnk หรือ magic bytes; `.txt/.csv` ไม่ถูกอ่าน | `src/artifact/written_file.rs:193-298`, เรียกที่ `src/artifact/resolver.rs:756-766` |
| `ArtifactNeeds { hashes, imphash, pe_metadata, signature, yara }`, derive `Default` | `src/artifact/mod.rs:65-73` |
| `DetectionEngine { Sigma, Yara, Ioc }`; ECS แสดงชื่อด้วย `format!("{:?}")` | `src/models/alert.rs:88-92`, `src/models/ecs/mod.rs:238` |
| `Alert` มี struct literal 61 จุด; `MatchDetails` 8 จุด และถูก render เป็น `edr.match` | `src/models/match_details.rs:15-27`, `src/models/ecs/alert.rs:711-712` |
| Response engine ทำงานกับ alert ทุก engine ที่ถึง `min_severity` | `src/response/mod.rs:135-150` |
| `DetectorStore::new(sigma, yara, ioc)` เรียก 5 จุด | `src/engine/detectors.rs:26`, `src/runtime/pipeline.rs:228` ฯลฯ |
| Layering บังคับโดยเทสต์; detectors = layer 7, artifact = layer 9 | `tests/module_dependencies.rs:14-40` |
| **Windows Kernel-File event 12 (Create) แบบ `FILE_DISPOSITION_OPEN` (เปิดไฟล์ที่มีอยู่) ถูกทิ้งที่ decoder** ณ จุดนั้นมี `record.process_id()` และ path (`named_path`) อยู่แล้ว | `src/sensor/windows/etw/decode.rs:578-583, 620-629`, `src/sensor/windows/etw/routing.rs:265-289` |
| Event 15 (Read) ถูกทิ้งก่อน schema lookup | `src/sensor/windows/etw/routing.rs:204-226` |
| Upstream ตัดสินใจไม่บล็อก ("passive by decision") | `docs/coverage.md:64-66`, `docs/security.md` |
| Crate ที่มีแล้วใช้ได้: `zip`, `regex` (linear-time, ไม่มี catastrophic backtracking), `hmac`, `sha2`, `arc-swap`, `yaml_serde`, `config`, `windows` (`ToolHelp`, `ProcessStatus`, `Storage_FileSystem`, `Security_Cryptography` เปิดอยู่แล้ว) | `Cargo.toml` |

## 4. ข้อจำกัดเรื่อง upstream (ต้องไม่ conflict)

Churn ของ upstream ใน 6 เดือน (จำนวน commit ที่แตะไฟล์):

| ห้ามแตะ (churn สูง) | แตะได้แบบ hook สั้นๆ |
| --- | --- |
| `field_availability.rs` (51), `models/fields.rs` (40), `config.rs` (39), `models/ecs/alert.rs` (32), `config/reference.rs` (21), `models/field_view.rs` (17), `telemetry/**`, `reload/**`, `artifact/stores.rs`, `artifact/target.rs`, `Cargo.toml`/`Cargo.lock`, `docs/**` | `artifact/alerts.rs` (1), `artifact/job.rs` (2), `engine/detectors.rs` (3), `models/alert.rs` (4), `models/match_details.rs` (3), `artifact/mod.rs` (6), `artifact/resolver.rs` (8), `runtime/pipeline.rs` (22, **1 statement**), `sensor/windows/etw/decode.rs` (33, **ข้อยกเว้น: 1 บรรทัด** ดู §6.11) |

กฎ:
1. โค้ด DLP ทั้งหมดอยู่ใน **ไฟล์ใหม่**: `src/dlp/`, `src/dlp_hook.rs`, `tests/dlp_*.rs`, `tests/fixtures/dlp/`, `softnix/`
2. แก้ไฟล์ upstream แบบ **เพิ่มอย่างเดียว** ไม่ refactor ไม่ย้าย ไม่ format ส่วนอื่น แต่ละจุด ≤ ~20 บรรทัด มี comment `// softnix-dlp`
3. เอกสาร DLP อยู่ใน `softnix/` ไม่ใช่ `docs/`
4. ไม่ใช้ `[dlp]` ใน `config.toml` — ใช้ไฟล์แยก `dlp.toml` (§6.5)
5. ซิงก์ upstream อย่างน้อยสัปดาห์ละครั้งบน branch `feature/dlp-classifier`; CI ของ upstream ต้องเขียวบน fork
6. ระยะยาว (ไม่บังคับ): เสนอ hook "file opened" และ "generic content consumer" กลับ upstream (upstream มีแผน "file reads for sensitive paths" อยู่แล้ว, `docs/coverage.md:46`)

## 5. Approaches ที่พิจารณา

**ตัวจำแนก**

| | แนวทาง | ผล |
| --- | --- | --- |
| **A** | DLP classifier เป็น consumer ใหม่ใน artifact pipeline | **เลือก** (ผู้ใช้เลือก) |
| B | ใช้ YARA เป็น classifier | ตัดทิ้ง — ไม่มี checksum, ไม่เห็นข้อความใน docx/xlsx |
| C | Sidecar process | ตัดทิ้ง — เปิดไฟล์ซ้ำ, ลูกค้าต้องลง 2 agent |

**การเห็นการส่งออกทางเว็บ/อีเมล/LINE**

| | แนวทาง | ผล |
| --- | --- | --- |
| **D** | ETW: โปรแกรมส่งออกเปิดไฟล์ → จำแนกไฟล์จาก path ทันที | **เลือกเข้า Phase 1** (ผู้ใช้เลือก) — ครอบคลุม browser, LINE desktop, Outlook; ไม่ต้องมี driver; ต้องแตะ decoder 1 บรรทัด |
| E | Browser extension + native messaging | เลื่อนไปหลัง Phase 1 — เห็นเนื้อหาจริงและบล็อกได้ แต่ browser เท่านั้น และเป็น component ใหม่ |
| F | ไฟล์อ่าน + ปริมาณ network ที่ส่งออก (correlation) | Phase 2 — ต้อง subscribe ETW network send events ใหม่ |
| — | TLS interception / ฉีด DLL / kernel driver | ไม่ทำ — กระทบความน่าเชื่อถือ, พังเมื่อโปรแกรมอัปเดต, ต้องใช้ EV cert |

## 6. Design

### 6.1 โครงสร้าง module ใหม่

```text
src/dlp_hook.rs      (layer 1, ไม่ import อะไรใน crate) จุดรับ "file opened" จาก ETW: เช็ก pid แบบ O(1), ส่งเข้า channel แบบ try_send
src/dlp/
├── mod.rs           DlpDetector (immutable, ArcSwap-able) + API ที่ artifact/runtime เรียก
├── config.rs        โหลด dlp.toml
├── policy.rs        โหลด/validate rules/dlp/*.yml
├── key.rs           HMAC key ต่อเครื่อง
├── extract/         plain (UTF-8, UTF-16 BOM, Windows-874), OOXML
├── detectors/       thai_id, card, keyword, custom, thai_address, health, thai_phone, email
├── verdict.rs       ผลต่อไฟล์ (counts, masked samples, hmac)
├── cache.rs         verdict cache ตาม FileIdentity
├── destination.rs   ชนิดไดรฟ์ (Windows GetDriveTypeW)
├── uploader.rs      (Windows) รายการ pid ของโปรแกรมส่งออก + worker จำแนกไฟล์ที่ถูกเปิด
├── watch.rs         โหลดตอนเริ่ม + poll ไฟล์ทุก 10 s
└── alert.rs         สร้าง Alert (`MatchDetails.dlp`)
```

Layer: `dlp` อยู่ layer 7 (ร่วมกับ `ioc`/`scanner`); `dlp_hook` อยู่ layer 1 (ร่วมกับ `vocab`) เพื่อให้ `sensor` (layer 5) เรียกได้โดยไม่ import ขึ้น; `artifact` (9) และ `runtime` (12) เรียก `dlp`

### 6.2 จุดเชื่อมกับ upstream (รายการทั้งหมด)

| ไฟล์ | การแก้ |
| --- | --- |
| `src/lib.rs` | `pub mod dlp;` และ `pub mod dlp_hook;` |
| `tests/module_dependencies.rs` | `"dlp_hook"` ใน layer 1, `"dlp"` ใน layer 7 |
| `src/models/alert.rs` | `DetectionEngine::Dlp` (+ arm ใน match ที่ exhaustive เช่น `src/replay/mod.rs:211`) |
| `src/models/match_details.rs` | `pub dlp: Option<DlpMatchDetails>` + type; เติม `dlp: None` ใน literal 8 จุด → ECS เป็น `edr.match.dlp` อัตโนมัติ |
| `src/engine/detectors.rs` | `ArcSwapOption<DlpDetector>` เริ่มเป็น empty ใน `new` (signature เดิม) + `dlp()`, `swap_dlp()` |
| `src/artifact/mod.rs` | `dlp: bool` ใน `ArtifactNeeds` (รวมใน `is_empty`); ผล DLP ใน `Artifact` |
| `src/artifact/job.rs` | ตั้ง `needs.dlp` สำหรับ `ArtifactKind::WrittenFile` เมื่อ policy ที่มี trigger `written` ต้องการ |
| `src/artifact/resolver.rs` | ไฟล์ที่ไม่ผ่าน gate เดิมแต่ผ่าน `dlp.qualifies` → path แยก "DLP อย่างเดียว" (ไม่ส่งให้ YARA/IOC/PE, ไม่เก็บใน stores); `needs_bytes` รวม `dlp`; step classify ต่อจาก YARA |
| `src/artifact/alerts.rs` | สร้าง alert DLP; **ไม่ส่งเข้า `ResponseEngine`** |
| `src/runtime/pipeline.rs` | 1 statement หลังจุดที่ `alert_sink` และ `state.host` พร้อม (`:248-251`): `crate::dlp::start(DlpStart { config_path, swap, alert_sink: alert_sink.clone(), host: Arc::downgrade(&state.host) })` — worker ของ uploader ใช้ `AlertSink` เดิม และเติม `process.*`/`user.*` จาก `HostState` (dlp layer 7 → state layer 4 เป็นการ import ลง จึงถูกกติกา); thread ทั้งหมดของ DLP ถือ `Weak` และจบเองเมื่อ runtime หยุด |
| `src/sensor/windows/etw/decode.rs` | 1 บรรทัดใน branch `None` ของ `refine_file_create_action` (`:625-628`): `crate::dlp_hook::file_opened(record.process_id(), named_path.as_deref());` |

### 6.3 ตัวตรวจ (detectors)

ทุกตัวนับค่า **ไม่ซ้ำ** ต่อไฟล์, แปลงเลขไทย `๐-๙` เป็นเลขอารบิกก่อน, ระยะ keyword = 300 ตัวอักษร (นับเป็นตัวอักษร ไม่ใช่ byte)

| ตัวตรวจ | วิธี | `high` | `low` | ค่าเริ่มต้นใน policy |
| --- | --- | --- | --- | --- |
| `thai_id` | 13 หลัก หรือ `d-dddd-ddddd-dd-d`, หลักแรก 1–8, checksum mod 11, ไม่ติดตัวเลขอื่น | checksum + keyword (`บัตรประชาชน`, `เลขประจำตัวประชาชน`, `national id` …) | checksum อย่างเดียว | high ≥ 1, low ≥ 10 |
| `credit_card` | 13–19 หลัก (เว้นวรรค/ขีดได้), Luhn, IIN Visa/MC/Amex/JCB/UnionPay | Luhn + keyword | Luhn อย่างเดียว | high ≥ 1, low ≥ 10 |
| `keywords` | list ใน policy, ไทย/อังกฤษ, อังกฤษไม่สนตัวพิมพ์ | — | — | ≥ 1 |
| `custom` | regex ที่องค์กรกำหนด (เช่น รหัสพนักงาน `EMP-\d{6}`, HN `HN\d{7}`) + keyword (ไม่บังคับ) | ตรง regex + keyword (ถ้ากำหนด keyword) | ตรง regex อย่างเดียว | ตามที่ policy กำหนด (บังคับใส่ `min_count`) |
| `thai_address` | ภายใน 200 ตัวอักษร: (`ต.`/`ตำบล`/`แขวง`) + (`อ.`/`อำเภอ`/`เขต`) + (`จ.`/`จังหวัด`/`กรุงเทพ`) + รหัสไปรษณีย์ 5 หลัก (10000–96xxx) | ครบทั้ง 4 ส่วน | ครบ 3 ใน 4 (ต้องมีรหัสไปรษณีย์) | high ≥ **20** (มีค่าเมื่อเป็นรายชื่อจำนวนมาก) |
| `health` | รหัส ICD-10 **ตัวพิมพ์ใหญ่เท่านั้น** `[A-TV-Z]\d{2}(\.\d{1,2})?` มี word boundary และไม่อยู่ติด `:`/`$`/ตัวอักษร/ตัวเลข (ตัด cell reference เช่น `SUM(C12:C20)`); คำทางการแพทย์: ไทยตามตัว (`การวินิจฉัย`, `ผู้ป่วย`, `แพ้ยา`, `ประวัติการรักษา`, `เวชระเบียน`), อังกฤษไม่สนตัวพิมพ์มี word boundary (`diagnosis`, `ICD-10`), `HN`/`AN` **ตัวพิมพ์ใหญ่เท่านั้น** ตามด้วยเลข/`:`/เว้นวรรค+เลข | ICD-10 + คำทางการแพทย์ภายใน 300 ตัวอักษร | ICD-10 อย่างเดียว | high ≥ **5** |
| `thai_phone` | มือถือ `0[689]\d{8}` / บ้าน `0[2-7]\d{7}` (รองรับขีด/เว้นวรรค) | + keyword (`โทร`, `tel`, `mobile`) | อย่างเดียว | high ≥ **20** |
| `email` | regex มาตรฐาน | — | — | ≥ **20** |

ค่าเริ่มต้นของหมวดที่ไม่มี checksum ตั้งไว้สูงโดยตั้งใจ (จับ "รายชื่อ/ฐานข้อมูล" ไม่ใช่เอกสารทั่วไป) และควรรันโหมด `audit` ก่อนกับข้อมูลจริงของลูกค้าเพื่อปรับ

Regex ที่องค์กรกำหนด: ใช้ crate `regex` (linear-time) จำกัด compiled size (เช่น 1 MiB) และความยาว pattern; regex ที่ compile ไม่ผ่านหรือเกินขนาดทำให้ policy นั้น invalid

### 6.4 Text extraction

- Plain: `.txt .csv .tsv .json .xml .log .sql .md` — ตรวจ BOM (UTF-8/UTF-16); ถ้าไม่ใช่ UTF-8 ที่ถูกต้อง ใช้ Windows-874 (ตารางในโค้ด ไม่เพิ่ม crate)
- OOXML: `.docx .docm .xlsx .xlsm .pptx .pptm` — `zip` ที่มีอยู่, อ่าน `word/document.xml`, `xl/sharedStrings.xml`, `xl/worksheets/*.xml`, `ppt/slides/*.xml`; ตัด tag; ต่อข้อความใน paragraph/cell เดียวกันโดยไม่มีตัวคั่น (Word แยกเลขข้าม run ได้)
- ขีดจำกัด: ไฟล์ ≤ 32 MiB, ข้อความ ≤ 64 MiB, entry ≤ 500, ratio ≤ 100:1, ≤ 2 s ต่อไฟล์; เกิน → หยุด, นับ counter, ไม่ alert

### 6.5 Configuration — `dlp.toml`

อยู่โฟลเดอร์เดียวกับ `config.toml` ที่โหลด; ไม่มีไฟล์ = DLP ปิด และพฤติกรรมเหมือน upstream ทุกประการ (รวมถึง hook ใน ETW ซึ่งคืนค่าทันทีเมื่อไม่มีใครลงทะเบียน)

Managed install (Windows): `C:\ProgramData\Rustinel\dlp.toml` และ `C:\ProgramData\Rustinel\rules\dlp\` (**ข้าง** `rules\current\` ซึ่งเป็นของ rule-pack updater ของ upstream; builder ยืนยันว่า updater ไม่ลบโฟลเดอร์พี่น้อง)

```toml
enabled = true
policies_path = "rules/dlp"
max_file_size_mb = 32
hmac_key_path = "dlp.key"
# Windows: โปรแกรมส่งออก (ชื่อไฟล์ image, ไม่สนตัวพิมพ์) — ค่าเริ่มต้นตามนี้ แก้ได้
uploaders = ["chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe",
             "LINE.exe", "OUTLOOK.EXE", "olk.exe", "Teams.exe", "ms-teams.exe",
             "Telegram.exe", "WhatsApp.exe"]
# ไม่รวม sync client (OneDrive/Dropbox/Google Drive) โดยตั้งใจ: มันเปิดทุกไฟล์ในโฟลเดอร์ sync ซ้ำตลอด
# ไฟล์ที่ถูกเขียน/คัดลอกเข้าโฟลเดอร์ sync จับได้แล้วด้วย trigger `written` + `paths.include`
```

### 6.6 Policy (`rules/dlp/*.yml`)

```yaml
id: softnix-dlp-patients-to-uploader
title: Patient records opened by a browser or chat app
severity: high
mode: alert                     # alert | audit (audit = alert ระดับ informational ติด tag "dlp-audit" สำหรับปรับเกณฑ์)
trigger: [written, opened_by_uploader]   # default [written]
detect:                         # หลายตัว = OR (ตัวไหนถึงเกณฑ์ก็ match)
  health: { min_count: 5, confidence: high }
  thai_id: { min_count: 5, confidence: high }
  custom:
    - name: hn
      pattern: 'HN\d{7}'
      keywords: ['เลขที่ผู้ป่วย', 'hospital number']
      min_count: 10
      confidence: low
destination: [any]              # removable | fixed | any — ใช้กับ trigger written, Windows เท่านั้น
paths:
  include: []                   # prefix ตามกติกา path allowlist ของ YARA
  exclude: ['C:\Program Files\']
processes:
  exclude: ['C:\Windows\System32\SearchIndexer.exe']
```

Policy ที่ invalid → คงชุดเดิมไว้ทั้งชุด และ log warning (เช่น GPO คัดลอกไฟล์ไม่ครบ)

### 6.7 Alert

- `DetectionEngine::Dlp`; ECS fields เดิม (`rule.*`, `file.*`, `process.*`, `user.*`, `host.*`)
- `edr.match.dlp`: `policy_id`, `trigger` (`written` | `opened_by_uploader`), `destination`, `matches: [{kind, confidence, count}]` (custom ใช้ชื่อที่องค์กรตั้ง), `samples: [{kind, masked, hmac}]` ≤ 3 ต่อ kind
- Masking: Thai ID `x-xxxx-xxxxx-81-1` (เหลือ 3 หลักท้าย), card `xxxx-xxxx-xxxx-1111`, phone `0xx-xxx-1234`, email `a***@domain`, custom/HN เหลือ 3 ตัวท้าย, ที่อยู่/สุขภาพ **ไม่มี sample** (นับอย่างเดียว เพราะ mask แล้วยังระบุตัวบุคคลได้)
- ห้ามมีค่าจริงใน alert, log ทุกระดับ, error, panic message
- `opened_by_uploader`: dedup ต่อ (file identity, image, policy) ภายใน 10 นาที (browser เปิดไฟล์ซ้ำหลายครั้งต่อการอัปโหลดหนึ่งครั้ง)

### 6.8 USB (Windows)

Security event 6416 subscribe อยู่แล้ว → Sigma rule ตัวอย่างใน `softnix/examples/` + คู่มือเปิด "Audit PNP Activity" (ไม่แก้โค้ด)

### 6.9 Telemetry

Counter ใน `src/dlp` (scanned, matched, skipped_type, skipped_size, extract_failed, limit_hit, timeout, uploader_open_seen, uploader_open_dropped) log สรุปทุก 5 นาทีเมื่อค่าเปลี่ยน; ไม่แก้ `telemetry/**`

### 6.10 Testing / acceptance

- Unit: ตัวตรวจทุกตัว (บวก/ลบ), masking, encoding, OOXML, zip-bomb, policy (รวม regex ที่ invalid/ใหญ่เกิน)
- Integration (synthetic): written-file → alert; ไม่มี `dlp.toml` → upstream behavior เดิม; DLP alert ไม่ถึง response
- FP corpus: CSV/log timestamp 13 หลัก, จดหมายที่มีที่อยู่บริษัท 1–3 รายการ, เอกสารทั่วไปของโรงพยาบาลที่มีศัพท์แพทย์แต่ไม่มี ICD-10, xlsx ที่มีสูตร (`SUM(C12:C20)`, `=A10*B20`) และรหัสสินค้า (`K12`, `M20.5`) ที่ไม่มีคำทางการแพทย์, ข้อความอังกฤษทั่วไปที่มีคำว่า "an" → policy ค่าเริ่มต้นไม่ alert
- `dlp_hook`: benchmark (`benches/`) ว่าการเรียกสำหรับ pid ที่ไม่อยู่ในรายการ และสำหรับไฟล์ profile/cache ของ uploader ไม่ allocate และใช้เวลา < 50 ns; channel เต็ม → drop + นับ
- Windows manual acceptance (lab VM):
  1. copy xlsx ที่มีเลขบัตร 10 รายการไป USB → alert ภายใน 5 s, `destination = removable`
  2. แนบไฟล์เดียวกันใน Chrome (Gmail/Drive), Edge, LINE desktop, Outlook → alert `opened_by_uploader` ภายใน 5 s ต่อโปรแกรม, ไม่ซ้ำเกิน 1 ครั้งต่อ 10 นาที
  3. ใช้งาน browser ปกติ 30 นาที (ไม่แนบไฟล์อ่อนไหว) → ไม่มี alert DLP, ไม่รู้สึกช้า
  4. ไม่มีค่าจริงใน `C:\ProgramData\Rustinel\logs`
- ทุกเทสต์ผ่านด้วย `RUSTINEL_EBPF_STUB=1`

### 6.11 Trigger `opened_by_uploader` (Windows)

```text
ETW Kernel-File 12, disposition OPEN (เดิมถูกทิ้ง)
  └─ decode.rs: dlp_hook::file_opened(pid, path)          ← 1 บรรทัด, ใน ETW callback
       ├─ ไม่มี observer ลงทะเบียน → return               (DLP ปิด: ต้นทุน ≈ atomic load)
       ├─ pid ไม่อยู่ใน uploader set (ArcSwap<HashSet<u32>>) → return   (ไม่ allocate)
       ├─ กรองบน &str โดยไม่ allocate: นามสกุลไม่อยู่ในรายการที่ DLP อ่านได้ → return;
       │  path ขึ้นต้นด้วย prefix ที่ไม่สนใจ (profile/cache ของโปรแกรม, `\Windows\`, `\Program Files`) → return
       │  (รายการนามสกุลและ prefix ส่งเข้ามาตอนลงทะเบียน; browser เปิดไฟล์ profile/cache หลายพันไฟล์ ต้องไม่ไปแย่งที่ใน channel)
       └─ try_send((pid, path.to_owned())) ลง channel ขนาด 1024; เต็ม → drop + นับ
  └─ DLP uploader worker (thread ของ DLP เอง, ไม่ใช้ I/O slot ของ artifact)
       ├─ path จาก ETW เป็น NT device path (`decode.rs:583`, แปลงที่ `:722`) → แปลงด้วย `crate::utils::convert_nt_to_dos` (`src/utils/path.rs:94`); รับเฉพาะ local volume: **fixed และ removable** (อัปโหลดจาก USB โดยตรงเป็นช่องทางรั่วที่พบบ่อย) บันทึก `destination` ใน alert
       ├─ เปิดไฟล์ (share read/write/delete), อ่าน ≤ 32 MiB, file identity จาก handle
       ├─ verdict cache (identity) → classify ถ้ายังไม่มี
       └─ evaluate policies ที่มี trigger opened_by_uploader → alert (dedup 10 นาที)
```

- **Uploader pid set**: worker รีเฟรชทุก 2 s ด้วย process snapshot (`ToolHelp`) ที่ `src/dlp/uploader.rs` เรียกเอง (helper ใน `platform::windows` อยู่ layer สูงกว่า ห้าม import); process ที่เพิ่งเริ่มอาจพลาด ≤ 2 s แรก (ยอมรับได้: browser/LINE เป็น process อายุยาว)
- Pid reuse: worker ตรวจ image ของ pid อีกครั้งก่อนสร้าง alert
- ข้อสันนิษฐานที่ต้องตรวจบน Windows ก่อน/ระหว่าง Task แรกของส่วนนี้: Chrome/Edge/LINE/Outlook เปิดไฟล์ที่ผู้ใช้เลือกด้วย process ที่ชื่อ image อยู่ในรายการ และ event 12 แบบ OPEN มี path (FileName) ครบ
- ข้อจำกัด: การเปิดไฟล์ ≠ การส่งจริง (เช่นเปิด PDF ดูใน browser) — alert ระบุว่า "โปรแกรมส่งออกเปิดไฟล์อ่อนไหว"; การยืนยันด้วยปริมาณ network เป็น Phase 2

## 7. Phase ถัดไป

ดู `softnix/specs/2026-12-15-dlp-roadmap.md`. สิ่งที่ Phase 1 ต้องไม่ปิดทาง: verdict cache ตาม `FileIdentity`; `Destination` เพิ่มค่าได้; `trigger` เพิ่มค่าได้ (เช่น `uploaded_bytes` ใน Phase 2); hook `file_opened` ใช้ซ้ำได้กับ browser extension

## 8. การตัดสินใจของผู้ใช้

- แนวทาง: DLP classifier ใน artifact pipeline (A); เพิ่ม trigger โปรแกรมส่งออกเปิดไฟล์ (D) เข้า Phase 1
- การกระจาย policy: GPO / Intune / SCCM ของลูกค้า (ไม่สร้างช่องทางเอง); DLP reload เองเมื่อไฟล์เปลี่ยน
- HMAC key: แยกต่อเครื่อง สร้างอัตโนมัติ, ACL เฉพาะ SYSTEM/Administrators หรือ root 0600, ห้ามกระจายผ่าน GPO
- ชนิดข้อมูลเพิ่ม: รหัสพนักงาน, ที่อยู่, เวชระเบียน/ประวัติผู้ป่วย "และอื่นๆ" — **ยังเปิดอยู่**: รายการ "อื่นๆ" ขึ้นกับลูกค้ากลุ่มแรก (หมวดใหม่เพิ่มเป็น detector ในตารางข้อ 6.3 ได้ภายหลังโดยไม่เปลี่ยนโครงสร้าง; ระหว่างนี้ลูกค้าใช้ `custom` ได้)

## 9. สิ่งที่ปล่อยให้ builder ตัดสิน

- ชื่อ type/function, การแบ่งไฟล์ภายใน `src/dlp/`
- วิธี strip XML tag, รายละเอียด regex
- path profile/cache ของแต่ละโปรแกรมที่ต้องกรอง (ยืนยันบนเครื่องจริง)
- รูปแบบ log สรุป, ลำดับ commit ภายใน branch
