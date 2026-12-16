# DLP Roadmap: Phase 2–3

สถานะ: roadmap (ยังไม่ใช่ spec) · วันที่: 2026-12-15 · ต่อจาก `softnix/specs/2026-12-15-dlp-classifier-design.md` (Phase 1)

เอกสารนี้บอก **ทิศทาง เงื่อนไขเริ่ม และการตัดสินใจที่ค้าง** ของ Phase 2–3. แต่ละ phase จะได้ spec และ plan เต็มรูปแบบ (brainstorming → spec → plan) เมื่อถึงเวลาเริ่ม เพื่อให้อิงกับโค้ดและ upstream ในตอนนั้น

ประมาณการเวลาเป็นการประเมินคร่าวๆ (คนเดียวที่คุ้นกับ codebase) ยังไม่ได้วัด

## ภาพรวม

| Phase | คำถามที่ตอบได้ | ลักษณะ | เวลาคร่าวๆ | ความเสี่ยง |
| --- | --- | --- | --- | --- |
| 1 (อนุมัติแล้ว) | ไฟล์ที่มีข้อมูลอ่อนไหวถูก **เขียน** ไปไว้ไหน | ตรวจจับ, ใช้ telemetry เดิม | 4–7 สัปดาห์ | ต่ำ–กลาง |
| 2 | ใคร **อ่าน** ไฟล์อ่อนไหว แล้ว **ส่งออก** ไปไหนแค่ไหน, ข้อมูลอ่อนไหวอยู่ที่ไหนบ้าง | ตรวจจับ, เพิ่ม telemetry ใหม่ | 6–10 สัปดาห์ | กลาง |
| 3 | **กัน** ไม่ให้ข้อมูลอ่อนไหวออกทาง USB | บล็อก | 10–20+ สัปดาห์ (Linux + macOS) | สูง |

## Phase 2: เพิ่มการมองเห็น (ยังตรวจจับอย่างเดียว)

**เป้าหมาย**: ปิดช่องที่ Phase 1 มองไม่เห็น โดยยังไม่บล็อก จึงยังอยู่ในแนว "passive by decision" ของ upstream และส่งบางส่วนกลับ upstream ได้

| # | งาน | ทำไม | หมายเหตุ |
| --- | --- | --- | --- |
| 2.1 | **การอ่านไฟล์ที่ถูกจัดว่าอ่อนไหว** (ใช้ verdict cache จาก Phase 1 ตาม file identity) | ตรวจ "browser/โปรแกรมอัปโหลดเปิดไฟล์อ่อนไหว" | ตรวจทุกการอ่านแพงมาก (Linux วัดได้ 20–29%, `ebpf/src/file.rs:29-31`) ต้องจำกัดเฉพาะ path/verdict; upstream มีในแผน "sensitive paths" (`docs/coverage.md:46`) |
| 2.2 | **ปริมาณข้อมูลที่ส่งออกต่อ process/ปลายทาง** | กฎเชิงพฤติกรรม: "P อ่านไฟล์อ่อนไหว แล้วส่ง ≥ N MB ไปปลายทางนอกองค์กรภายใน T นาที" ใช้ได้แม้เป็น HTTPS | Windows: ETW Kernel-Network send (ID 10/26 ถูกจัดประเภทไว้แล้วแต่ยังไม่ subscribe, `src/sensor/windows/etw/providers.rs:86-92`); upstream ระบุเป็นช่องว่าง (`docs/limitations.md:95`) |
| 2.3 | **Event อุปกรณ์และ mount** (vendor/product/serial) ทุก OS + การพิมพ์ (Windows PrintService 307) | ผูก alert กับอุปกรณ์จริง, ใช้ `destination` บน Linux/macOS ได้ | Windows 6416 มีแล้วแต่ต้องเปิด audit policy |
| 2.4 | **สแกนข้อมูลบนดิสก์** (`rustinel dlp scan <path>`, ตั้งเวลาได้, จำกัดความเร็ว) | ทำ data mapping ตาม PDPA และใช้ปรับเกณฑ์ FP ของ Phase 1 จากข้อมูลจริง | ขายได้แยกเป็น "PDPA data discovery" |
| 2.5 | **ใช้ผล DLP ใน Sigma** (`DlpClassifier`, `DlpMatchCount`, `TargetVolumeType`) | เขียน policy ซับซ้อนด้วย Sigma, รวมกับกฎอื่นได้ | ต้องแตะ `field_availability.rs`/`fields.rs` ที่ upstream แก้บ่อยที่สุด → **ควรเสนอเป็น PR ให้ upstream** แทนการแก้ใน fork |
| 2.6 | **ไฟล์ archive เข้ารหัส/ขนาดใหญ่ถูกเขียนลง USB หรือ sync folder** | ปิดช่องหลบด้วยการเข้ารหัสก่อนคัดลอก (ไม่ต้องดูเนื้อหา) | ทำเป็น Sigma rule ได้เมื่อมี 2.5 |
| 2.7 | ขยายชนิดไฟล์: PDF (Flate stream), network share (UNC) | ลูกค้าองค์กรเก็บไฟล์บน file share มาก | UNC: upstream ข้ามเพราะเปิดไฟล์ทาง network อาจค้างหลายวินาที ต้องออกแบบ worker แยก |
| 2.8 | แยกตัวดึงข้อความไปรันใน process สิทธิ์ต่ำ (AppContainer / seccomp) | parser อ่านไฟล์ทุกไฟล์ด้วยสิทธิ์ SYSTEM/root เป็นเป้าโจมตี | |
| 2.9 | **Clipboard: ตรวจเมื่อผู้ใช้ copy ข้อความที่มีข้อมูลอ่อนไหว** (ยังตรวจจับอย่างเดียว) | ปิดช่องหลบ "เปิดไฟล์แล้ว copy เนื้อหาไปวางในเว็บ/แชท" ซึ่ง trigger แบบไฟล์ไม่เห็น | service (session 0) อ่าน clipboard ของผู้ใช้ไม่ได้ ต้องมี **helper ใน user session** (เริ่มตอน logon) ฟัง `AddClipboardFormatListener` บน Windows, จำแนกข้อความด้วย detector เดิมในเครื่อง แล้วส่งเฉพาะ verdict (mask/HMAC เหมือน Phase 1) ให้ service ผ่าน named pipe; ห้ามส่งหรือเก็บข้อความดิบ; รู้ได้ว่า copy จากโปรแกรมไหน (เจ้าของ clipboard) แต่ไม่รู้ว่าไปวางที่ไหน; macOS ใช้ `NSPasteboard.changeCount`, Linux (X11/Wayland) ยาก ทำทีหลัง; helper ตัวเดียวกันใช้กับ UX "เตือนผู้ใช้" ของ Phase 3 ได้ |

**เงื่อนไขเริ่ม Phase 2** (ข้อใดข้อหนึ่ง):
- Phase 1 ใช้งานจริงกับลูกค้าอย่างน้อย 1 ราย และ FP อยู่ในระดับที่ analyst รับได้
- ลูกค้าขอ "รู้ว่าข้อมูลส่งออกทางเน็ต" หรือ "data discovery สำหรับ PDPA"

**การตัดสินใจที่ค้าง (เจ้าของ: product owner):**
- ลำดับความสำคัญระหว่าง 2.2 (network) กับ 2.4 (discovery)
- จะเสนอ 2.1 / 2.2 / 2.5 กลับ upstream หรือไม่ (ถ้า upstream รับ จะลดภาระดูแล fork มาก)
- ต้องมีช่องทางกระจาย policy ของ Softnix เอง (แทน GPO/Intune) หรือยัง
- จะใช้ HMAC key ร่วมทั้งองค์กรเพื่อ correlate ข้ามเครื่องหรือไม่ (ต้องมีระบบกระจาย/หมุน key)
- 2.9 ต้องเพิ่ม component ใหม่ (helper ใน user session) และตรวจทุกครั้งที่ผู้ใช้ copy: ต้องตกลงเรื่อง privacy กับลูกค้า (แจ้งพนักงาน, เปิด/ปิดได้ต่อ policy) ก่อนทำ

## Phase 3: บล็อก

**เป้าหมาย**: กันไม่ให้ไฟล์อ่อนไหวออกทาง USB เป็นหลัก

**เงื่อนไขก่อนเริ่ม (ต้องครบ):**
1. **ADR ของ Softnix** ที่ยืนยันว่าจะแยกทางจาก upstream เรื่องการบล็อก (upstream: "detection stays passive by decision", `docs/coverage.md:64-66`, `docs/security.md`) และรับภาระดูแล fork ระยะยาว
2. มีลูกค้าที่ยืนยันว่าจะซื้อเพราะการบล็อก (อย่างน้อย 3 รายในกลุ่มอ่อนไหว — เป็นข้อเสนอ ให้ product owner ปรับ)
3. Verdict cache จาก Phase 1–2 ใช้งานได้จริง (การบล็อกต้องตอบทันที จาก verdict ที่คำนวณไว้แล้ว ห้ามจำแนกเนื้อหาระหว่างรอ)

| แพลตฟอร์ม | กลไก | สิ่งที่ทำได้ | ต้นทุน/ความเสี่ยง |
| --- | --- | --- | --- |
| **macOS** (ทำก่อน คุ้มที่สุด) | Endpoint Security `AUTH_MOUNT`/`AUTH_REMOUNT`, `AUTH_OPEN` (ตัดสิทธิ์เขียน) | USB อ่านอย่างเดียว/ห้าม mount, ห้ามเขียนไฟล์อ่อนไหวลง removable | ใช้ entitlement เดิมได้; ถ้าตอบไม่ทันกำหนดเวลา macOS จะ kill agent |
| **Linux** | fanotify `FAN_OPEN_PERM` เฉพาะ removable mount, หรือ BPF LSM `sb_mount`/`file_open` | ห้าม/อ่านอย่างเดียวกับ USB | agent ล่ม = ปล่อยผ่านหมด (fail-open); BPF LSM อาจต้องแก้ boot parameter บางเครื่อง; แนะนำ USBGuard สำหรับคุมอุปกรณ์ |
| **Windows** (ลูกค้าหลัก) | ไม่มี driver: WFP user-mode (บล็อกโปรแกรม/ปลายทาง), ตรวจ/แนะนำ Device Installation Restriction (GPO) | บล็อกแบบไม่ดูเนื้อหา | ถูก แต่ไม่ใช่ DLP เต็มรูปแบบ |
| **Windows** (เต็มรูปแบบ) | **Filesystem minifilter** (kernel driver) | บล็อกการคัดลอกไฟล์อ่อนไหวลง USB ตามเนื้อหา | ต้องมี Microsoft Hardware Dev Center + **EV certificate** ในนามนิติบุคคล, pipeline เซ็น driver แยกจาก SignPath, คุณภาพระดับ kernel (bug = จอฟ้าทั้งองค์กร) → **เป็นโปรเจกต์แยก ต้องตัดสินใจแยก** |

**การตัดสินใจที่ค้าง (เจ้าของ: ผู้บริหาร/product owner):**
- ลงทุน Windows minifilter หรือไม่ — เป็นตัวชี้ขาดว่า Phase 3 มีคุณค่ากับลูกค้าหลัก (Windows) แค่ไหน
- UX แบบ "เตือน/ให้ผู้ใช้กรอกเหตุผล" ต้องมี agent ฝั่ง user session ใหม่ — ทำหรือไม่
- ข้อความถึงลูกค้า: Rustinel ไม่มี anti-tamper ผู้มีสิทธิ์ admin หยุด agent ได้ การบล็อกจึงกันพนักงานทั่วไปได้ แต่กันผู้มีสิทธิ์สูงที่ตั้งใจไม่ได้

## ไม่แนะนำทุก phase

- TLS interception (ทำลายความน่าเชื่อถือและ privacy, แอปที่ pin certificate พัง)
- OCR / ML classifier
- อ่านเนื้อหา clipboard จาก service โดยตรง (session 0 อ่าน clipboard ของผู้ใช้ไม่ได้) — ใช้ helper ใน user session ตาม 2.9 แทน

## สิ่งที่ Phase 1 ต้องไม่ปิดทาง (ตรวจตอน review Phase 1)

- Verdict ถูก cache ตาม `FileIdentity` (ใช้ใน 2.1 และ Phase 3)
- `Destination` เป็น enum ที่เพิ่มค่าได้ (`network`, `sync_root` ใน Phase 2)
- Counter ของ DLP แยกชัด เพื่อรายงาน "ช่องว่าง" (ไฟล์ที่ไม่ได้สแกน) แทนการถือว่า "สะอาด"
- โค้ด DLP ไม่ขึ้นกับ YARA ทำให้ย้ายไป process แยก (2.8) ได้

## แหล่งที่มา

รายงานวิจัยโดเมนและการตรวจโค้ด (2026-12-15): `softnix/research/2026-12-15-dlp-domain.md`, `softnix/research/2026-12-15-dlp-codebase.md`. ข้อเท็จจริงที่อ้าง `file:line` ตรวจกับโค้ดแล้ว; ข้อมูลกลไกของ OS มาจากเอกสาร Microsoft/Apple/kernel ตามที่รายงานอ้าง; ประมาณการเวลาเป็นการประเมิน
