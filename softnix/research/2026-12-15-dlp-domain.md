# DLP for Rustinel: domain research brief

Scope: domain research only. Codebase facts are taken from docs in /Users/suriya/Documents/Softnix/softnix-edr/docs, not verified against source (another agent covers that).
Date: 2026-12-15.
Labels: **verified** means an official vendor or kernel doc fetched in this session, a local SDK header, a repo doc file:line, or a computation I ran. **reasoned** means my inference. **assumed** means a third-party web claim or general knowledge I did not corroborate.

---

## 0. Assessment (read this first)

1. **The project has recorded a decision against blocking.** `docs/coverage.md:64-65` lists "Blocking" under *Not in scope*: "Linux (BPF LSM) and macOS (Endpoint Security AUTH events) could block an action before it happens. Rustinel does not use them: detection stays passive by decision." `docs/security.md:6-16` says the same: no pre-execution blocking, no quarantine, no console (**verified**, repo docs). A DLP Phase 3 with blocking reverses a documented architectural decision. That needs an ADR and maintainer sign-off before anyone scopes the engineering.
2. **The telemetry DLP needs most is file reads and egress volume, and Rustinel does not collect either today.** `docs/limitations.md:95` says Windows has "No telemetry for ... network data volume, and not yet for file reads". `docs/coverage.md:46` lists sensitive-path file reads as *Planned* on Windows and Linux, "bounded to sensitive paths, not every read" (**verified**, repo docs). Today Rustinel sees files being **written** (and YARA-scans them) and connections being **opened**. It cannot see that a sensitive file was read and then sent. So DLP Phase 1 can only be "sensitive content appeared in a risky place": written to removable media, written to a sync folder, or archived into staging. It cannot be "sensitive content left the host over the network".
3. **Content checksums are weak on their own.** A random 13-digit string passes the Thai national ID check about **7.9%** of the time, and a random 16-digit string passes Luhn about **9.9%** of the time (**verified**, 200k-sample simulation, section 2.2). A checksum is a 10x filter, not a detector. Keyword proximity and count thresholds are what make these patterns usable.
4. **Network-upload DLP is largely unreachable for an endpoint agent without TLS interception or browser integration.** Rustinel already documents that DoH/DoT are invisible (`docs/limitations.md:186`) and that macOS network data comes from packet capture (`:200`). Content of HTTPS uploads is out of reach. Only metadata (destination, process, and eventually byte counts) is achievable (**reasoned**, consistent with repo docs).

The credible MVP is detect-only **"sensitive file staged for egress"**: content classification on files written to removable volumes, cloud-sync folders, and archives, reusing the existing written-file YARA path and adding validators. Everything beyond that is either new telemetry (reads, byte counts, mounts) or a reversal of the no-blocking decision.

---

## 1. DLP capability taxonomy for an endpoint agent

### 1.1 Data discovery (data at rest)
- Scheduled or on-demand crawl of local disks and shares, classifying content and reporting "host X holds N files with M Thai IDs". This was the original OpenDLP model: an agent-based, centrally managed tool for finding data at rest on Windows (**assumed**: Dark Reading / Help Net Security coverage of OpenDLP launch, https://darkreading.com/vulnerabilities-threats/open-source-dlp-package-launched).
- Value for PDPA: the controller needs to know where personal data lives (records of processing). Discovery output feeds that directly (**reasoned**).
- Cost: full-disk I/O. It must be throttled, nice'd, resumable, and incremental by mtime or file ID (**reasoned**).
- It is **independent of real-time telemetry**, so it is the lowest-risk DLP feature for Rustinel. It needs no new sensor (**reasoned**).

### 1.2 Content classification
| Technique | What it catches | FP profile | Notes |
|---|---|---|---|
| Regex + validator (Thai ID mod-11, Luhn, IBAN mod-97) | Structured identifiers | High without context (see section 2.2) | Core of every product. Microsoft's Thai ID SIT needs checksum plus keyword within 300 chars for "high" confidence (**verified**, https://learn.microsoft.com/en-us/purview/sit-defn-thai-population-identification-code) |
| Keyword / dictionary with proximity | "บัตรประชาชน", "เลขประจำตัวประชาชน", "confidential", "ลับ" | Medium | Thai text has no spaces between words. `\b` word boundaries do not work for Thai script. Use substring or ICU segmentation (**reasoned**) |
| Count thresholds | Bulk exfil (for example 10 or more distinct valid IDs) | Low at high thresholds | The most effective FP control. Distinguishes "a form with my ID" from "a customer list" (**reasoned**) |
| Document fingerprinting (template) | Forms derived from a known template | Low | Purview offers it (**verified**, Purview endpoint DLP page) |
| Exact Data Match (EDM) | Rows from a real customer database, hashed | Very low | Needs a hashed reference set distributed to agents, salted, with updates. Heavy (**reasoned**) |
| Labels / metadata | MIP sensitivity labels in Office custom XML, PDF XMP | Very low | Only works if the org labels documents (**reasoned**) |
| ML / trainable classifiers, OCR | Unstructured docs, screenshots | Variable | Out of scope for an OSS MVP (**reasoned**) |
| File-type detection | Magic bytes, not extension | n/a | Rustinel already skips "unsupported extensions without a recognized file signature" (`docs/limitations.md:18`, **verified**) |

**Text extraction is the hidden cost.** DOCX, XLSX and PPTX are ZIP containers of XML, and digits can be split across XML runs (`<w:t>`). Legacy .doc and .xls are OLE/CFB. PDF text streams are usually Flate-compressed and font-encoded. Raw-byte YARA on these formats **misses most PII** (**reasoned**, well-known format property). A real classifier needs a text-extraction stage: unzip, parse XML text nodes, inflate PDF streams. Each stage needs bounds on size, ratio (zip bombs), depth, and time. This is new parsing of attacker-controlled input in a privileged agent, so it is also the largest new attack surface (**reasoned**).

### 1.3 Egress channels
| Channel | Observe signal | Content visible to endpoint? |
|---|---|---|
| Removable media (USB mass storage, MTP phones) | Mount events, file writes to mounted volume | Yes for MSC (it is a file write). MTP is **not** a filesystem on Windows or macOS, so writes go through a userspace protocol and file-write telemetry misses them (**reasoned**) |
| Network upload HTTP(S) | Process, destination, bytes | No for TLS without a proxy or browser hook (section 3.1) |
| Email | Outlook/Thunderbird attachments, SMTP | Only as file reads plus a network connection. Webmail equals HTTPS (**reasoned**) |
| Cloud sync (OneDrive, Google Drive, Dropbox, iCloud) | File written into a sync root | Yes. The best endpoint DLP signal available without TLS interception (**reasoned**) |
| Clipboard | Windows `AddClipboardFormatListener` per session, macOS NSPasteboard polling, Linux X11/Wayland per session | Yes, but only from the user session, not a system service (**reasoned**) |
| Print | Windows PrintService/Operational 307 (off by default; job names need extra policy, **assumed**, vendor guides e.g. https://www.ninjaone.com/blog/track-print-history/), CUPS logs on Linux and macOS | Document name and page count, not content, unless the spool file is read (**reasoned**) |
| Screen capture / screen sharing | macOS ES `NOTIFY_SCREENSHARING_ATTACH`/`DETACH` (macOS 13+, **verified**, ESTypes.h:223-232). Windows: no clean API; Graphics Capture use is not logged (**reasoned**) | No |
| AirDrop / Bluetooth | macOS sharingd process activity. Windows fsquirt/Bluetooth OBEX | Partial. Purview lists "unallowed Bluetooth apps" as auditable and restrictable (**verified**, Purview page) |
| Archives / staging (MITRE T1560, T1074) | Write of a large zip/7z/rar, especially into temp or sync roots | Yes, if extraction is done (**reasoned**) |
| Network shares (SMB) | File write to a UNC path | Rustinel Windows does **not** scan files on network volumes (`docs/limitations.md:17`, **verified**) |

### 1.4 Policy model
Minimal workable shape (**reasoned**, consistent with the Purview model):
`policy = {content condition (classifier + min_count + confidence)} x {channel} x {scope (user/group/host/path)} -> action`, plus exceptions (process allowlist, destination allowlist, device serial allowlist).
Purview requires both the device and the user to be in scope (**verified**, Purview page). For Rustinel without a console, policies would be TOML/YAML files on disk, like rule packs. They could ship as Sigma rules over a new `dlp` field set (e.g. `DlpClassifier`, `DlpMatchCount`, `TargetVolumeType`).

### 1.5 Actions
| Action | Needs | Rustinel today |
|---|---|---|
| Monitor / alert | Telemetry + classifier | Yes (alert pipeline exists) |
| Warn / justify (user prompt) | A per-user-session UI agent and IPC | No UI component at all (**reasoned**) |
| Block | Pre-operation hook (section 2) | Out of scope by decision (`docs/coverage.md:64`) |
| Encrypt | Key management + recipient tooling | No, and not an EDR concern (**reasoned**) |
| Quarantine (move/delete) | File write rights + restore UX | Out of scope (`docs/security.md:15`, **verified**) |
| Kill process | Exists, after the fact | Yes (`docs/active-response.md`). Killing an Explorer or Finder copy after bytes have landed on USB does not prevent the loss (**reasoned**) |

### 1.6 Incident evidence and privacy
- Evidence options in increasing privacy cost: classifier name and count, then a masked match (`1-1120-xxxxx-56-2`), then a context snippet, then a file hash, then a full file copy. Purview keeps an evidence cache and records SHA-1/SHA-256, USB vendor/model/serial, and the source app (**verified**, Purview page).
- **A DLP alert that contains the matched PII is itself a PDPA processing activity and a breach vector.** Rustinel alerts go to local NDJSON and optionally a webhook to a SIEM. Writing raw Thai IDs into the SIEM copies personal data to every SIEM reader (**reasoned**). Default to masked values plus a keyed hash (HMAC with a per-deployment secret, so the SIEM can correlate the same ID across alerts without holding it). An unkeyed SHA-256 of a 13-digit ID can be brute-forced; 10^12 candidates is feasible on a GPU (**reasoned**).
- Thai PDPA: B.E. 2562 (2019). Section 26 sensitive data. Section 37(4) requires breach notification to the PDPC Office within 72 hours of awareness (**assumed**: secondary law-firm summaries, e.g. https://www.tilleke.com/insights/thailand-pdpc-notification-on-data-breaches/ and https://iapp.org/news/a/thailand-s-pdpc-clarifies-data-breach-notification-requirements; confirm against the official text). Two implications (**reasoned**): (a) DLP alerts are evidence for that 72-hour clock, so they need accurate timestamps and counts; (b) monitoring employees' file content is itself processing that needs a lawful basis and an employee notice. Rustinel should ship the feature off by default and document that.

---

## 2. Per-OS mechanisms: observe vs block

### 2.1 Summary matrix
| Need | Windows | Linux | macOS |
|---|---|---|---|
| **Observe file write** (exists) | Kernel-File ETW (in use) | eBPF tracepoints (in use) | ES NOTIFY (in use) |
| **Observe file read/open** | Kernel-File ETW has read/open events, but they are very high volume (**reasoned**; Rustinel plans "sensitive paths" only, `coverage.md:46`) | eBPF on openat (already hooked for write paths) or fanotify `FAN_OPEN`/`FAN_ACCESS` | `ES_EVENT_TYPE_NOTIFY_OPEN`, `NOTIFY_CLOSE` (modified flag) (**verified**, ES doc index) |
| **Block file open** | **Filesystem minifilter: kernel driver** | fanotify `FAN_OPEN_PERM` (userspace) or BPF LSM `file_open` | `ES_EVENT_TYPE_AUTH_OPEN` (userspace, ES entitlement) |
| **Observe USB mount** | Device arrival via SetupAPI/CM notifications, WMI `Win32_VolumeChangeEvent`, Kernel-PnP ETW (**reasoned**) | udev netlink, `/proc/self/mountinfo` poll, mount syscall tracepoint | `NOTIFY_MOUNT`, `NOTIFY_UNMOUNT`, DiskArbitration (**verified** for ES events) |
| **Block USB** | Device Installation Restriction policy (GPO/CSP, no driver) (**verified**, below). Read-only enforcement needs a minifilter or Defender Device Control | USBGuard / sysfs `authorized` (no kernel module) (**assumed**, RHEL docs) | `ES_EVENT_TYPE_AUTH_MOUNT` (deny or force read-only via remount) (**verified** event exists) |
| **Observe network connect** | ETW (in use) | eBPF (in use) | packet capture (in use) |
| **Observe bytes sent** | Not collected (`limitations.md:95`) | Possible with eBPF on `tcp_sendmsg` / cgroup skb counters (**reasoned**) | Packet capture byte counts (**reasoned**) |
| **Block network by app/dest** | WFP user-mode filters (no driver) (**reasoned**, WFP has a user-mode API, https://learn.microsoft.com/en-us/windows/win32/fwp/windows-filtering-platform-start-page) | BPF LSM `socket_connect`, cgroup/connect4 BPF, nftables | Network Extension content filter (`NEFilterDataProvider`, macOS 10.15+) (**verified**) |
| **Inspect upload content** | WFP callout driver (kernel) sees ciphertext only. Needs TLS MITM or browser hook | Same (ciphertext) | `NEFilterDataProvider` sees flow data; for TLS that is ciphertext (**reasoned**) |
| **Print** | PrintService/Operational 307 (off by default, **assumed**) | CUPS `page_log` (**assumed**) | CUPS |
| **Clipboard** | User-session listener | User-session (X11/Wayland) | User-session pasteboard polling |

### 2.2 Validators (verified computation)
- Thai national ID: 13 digits, first digit not 0 or 9 (**verified**, Microsoft SIT page). Check digit = `(11 - (Σ_{i=1..12} d_i·(14-i)) mod 11) mod 10` (**assumed** from community implementations; matched Microsoft's "checksum: yes" and validated by me on the worked example `1112034563562`, **verified** computation).
- FP base rate: of 200,000 random 13-digit strings, **7.93%** pass the first-digit plus checksum test. Of 200,000 random 16-digit strings, **9.94%** pass Luhn (**verified**, local Python run).
- Implication: phone numbers, invoice and order numbers, timestamps (ms epoch is 13 digits starting with 1) and serials will produce matches. Millisecond Unix epochs are 13 digits beginning with `1`, so they pass the first-digit rule, and about 8% will pass the checksum. Logs, JSON, and CSV exports full of epochs will fire (**reasoned**, worth a test against real host data before shipping). Mitigations: require formatting (`1-2345-67890-12-3` dashed form) **or** keyword proximity; exclude matches embedded in longer digit runs; use count thresholds.
- Thai ID formatting variants: `x-xxxx-xxxxx-xx-x` with dashes or spaces, and Thai digits (๐-๙) are possible in Thai documents. Normalize Thai digits to ASCII before matching (**reasoned**).

### 2.3 Windows
- **Minifilter (FltMgr)**: the only supported way to block or inspect file opens and writes pre-operation, including copy-to-USB with content check. It is a kernel driver. Since Windows 10 1607 with Secure Boot, "Windows will not load any new kernel-mode drivers which are not signed by the Dev Portal", and "an EV code signing certificate is required to establish a dashboard account". Attestation signing exists for client systems without HLK testing (**verified**, https://learn.microsoft.com/en-us/windows-hardware/drivers/install/kernel-mode-code-signing-policy--windows-vista-and-later-).
  - Implication for OSS: Rustinel's current SignPath Foundation signing covers `rustinel.exe` only (`docs/code-signing-policy.md:5-13`, **verified**). Kernel drivers need a Microsoft Hardware Dev Center account with an EV cert held by one legal entity, a signing pipeline outside SignPath, and kernel-quality code (a bugcheck is a BSOD fleet-wide). Self-builders cannot load their own build without test-signing mode (**reasoned**). This is the main reason OSS EDRs stay user-mode on Windows.
- **Device Installation Restrictions** (GPO/MDM, Windows 10 1809+): prevent install by device ID, instance ID, setup class, or "removable devices". It can apply retroactively, but Microsoft warns that retroactive class blocks can disable the boot disk or the NIC (**verified**, https://learn.microsoft.com/en-us/windows/client-management/client-tools/manage-device-installation-with-group-policy). This is a policy tool, not content-aware. Rustinel could audit the policy but should not own it (**reasoned**).
- **WFP**: user-mode filters can permit or block by app ID, IP, and port without a driver (**reasoned**, WFP exposes a user-mode management API; deep or stream inspection needs a callout driver per the same page's reference to WDK callout drivers). This is the basis of a "block unsanctioned uploader process to the internet" control. It cannot inspect content.
- **ETW**: Kernel-File has read and open events (volume is the issue). Kernel-PnP / DriverFrameworks-UserMode give device arrival. PrintService/Operational gives print jobs. Rustinel already consumes ETW, so adding providers is the cheapest new telemetry (**reasoned**).
- **Clipboard / print content**: needs a component running in each interactive user session. Rustinel runs as a service (session 0) and cannot read session clipboards directly (**reasoned**).

### 2.4 Linux
- **fanotify permission events**: `FAN_OPEN_PERM` and `FAN_ACCESS_PERM` require a `FAN_CLASS_CONTENT` or `FAN_CLASS_PRE_CONTENT` group. `FAN_OPEN_EXEC_PERM` exists since 5.0. `FAN_PRE_ACCESS` (range-based, pre-content) since 6.14. `FAN_MARK_FILESYSTEM` since 4.20 needs `CAP_SYS_ADMIN`. A mount mark only sees events through that mount, so bind-mounted paths can be missed. Closing the fanotify fd **allows** all pending permission events, which means a crashed agent fails open. Queue overflow drops events (`FAN_Q_OVERFLOW`) (**verified**, https://man7.org/linux/man-pages/man7/fanotify.7.html, https://man7.org/linux/man-pages/man2/fanotify_mark.2.html).
  - Risk (**reasoned**): every open on a marked filesystem blocks in-kernel until userspace responds. A slow classifier stalls the whole host, and a listener that opens the file by path recurses (the event fd uses `FMODE_NONOTIFY`, so read through that fd, **verified**). Scope marks to removable-media mounts only, never `/`.
  - **This is the best-fit Linux blocking mechanism for USB DLP**: mark only newly mounted removable filesystems. Note, though, that permission events trigger on open, and at open time the bytes to be written do not exist yet. Content-aware "block the copy" on Linux is really "block the reader of a sensitive source when the destination is USB", which requires correlating source and destination. That is not a single hook (**reasoned**). The practical Linux form is: block or mark removable mounts read-only by policy, and do content-aware **detection** after the fact.
- **BPF LSM**: `CONFIG_BPF_LSM` depends on `BPF_EVENTS`, `BPF_SYSCALL`, `SECURITY`, `BPF_JIT` (**verified**, kernel/bpf/Kconfig). A program denies by returning a negative errno, e.g. `-EPERM` (**verified**, https://docs.kernel.org/bpf/prog_lsm.html). `bpf` must also be in the active LSM list (`lsm=` boot parameter or `CONFIG_LSM`). Many distro kernels build `CONFIG_BPF_LSM=y` but do not enable `bpf` in the LSM list by default (**assumed**, general knowledge; check `/sys/kernel/security/lsm` on target hosts). So BPF LSM blocking may need a reboot with a kernel cmdline change on part of the fleet. Hooks: `file_open`, `sb_mount`, `socket_connect`, `socket_sendmsg`. BPF LSM cannot read file content synchronously in a useful way, so it can enforce a precomputed decision (e.g. an inode marked sensitive in a BPF map) but cannot classify (**reasoned**).
- **USB**: udev netlink for observation. USBGuard uses the kernel USB authorization feature to block devices by policy with no kernel module (**assumed**, RHEL docs https://docs.redhat.com/en/documentation/Red_Hat_Enterprise_Linux/10/html/security_hardening/protecting-systems-against-intrusive-usb-devices). It is better to integrate with or recommend USBGuard than to reimplement it (**reasoned**).
- Existing Rustinel gaps that carry over to DLP (**verified**, `docs/limitations.md`): io_uring file operations produce no file event (`:119`), so a copy tool using io_uring escapes write-based DLP. File paths are cut at 511 bytes. Kernel 5.8+.

### 2.5 macOS
- **ES AUTH events** relevant to DLP (**verified**, local SDK `ESTypes.h` and Apple doc index): `AUTH_OPEN` (must use `es_respond_flags_result`, so it can strip FWRITE and allow read-only, ESTypes.h:96), `AUTH_MOUNT`, `AUTH_REMOUNT`, `AUTH_COPYFILE`, `AUTH_CLONE`, `AUTH_RENAME`, `AUTH_CREATE`, `AUTH_IOKIT_OPEN`, `AUTH_FILE_PROVIDER_MATERIALIZE/UPDATE` (relevant to iCloud and third-party File Provider sync). NOTIFY: `SCREENSHARING_ATTACH/DETACH` (13.0+), `TCC_MODIFY` (15.4+, useful to see Screen Recording permission grants).
- **Deadlines**: if the client misses an AUTH deadline, "Endpoint Security may terminate the client process ... If your client repeatedly misses deadlines, Endpoint Security may refuse new connections" (**verified**, https://developer.apple.com/documentation/endpointsecurity/es_message_t/deadline). Content classification inside an AUTH_OPEN handler is therefore dangerous. Caching (`es_respond_*(..., cache=true)`) is essential, and the cache is cleared globally and rate-limited (**verified**, ESClient.h:83-130, 608-611).
- **Entitlement**: Rustinel already ships a signed, notarized `Rustinel.app` with the ES entitlement (`docs/macos-permissions.md:7`, **verified**). AUTH events use the same entitlement as NOTIFY, so no new Apple approval is needed for file or mount blocking (**reasoned**; the ES entitlement is not split by event type).
- **Network Extension content filter**: `NEFilterDataProvider` (macOS 10.15+) can pass, block, or request more of a flow's data. It runs in a restrictive sandbox designed so user content cannot leave the provider (**verified**, Apple docs). It needs the `content-filter-provider-systemextension` Network Extension entitlement for Developer ID distribution, a system extension, and user/MDM approval (**verified** that a separate NE entitlement with Developer ID variants exists). This is a **second** entitlement and a second bundle Rustinel does not have. For TLS it sees ciphertext (**reasoned**).
- **USB**: `AUTH_MOUNT` plus DiskArbitration (`DARegisterDiskMountApprovalCallback`) can deny or force read-only. MDM can also restrict external storage (**assumed**).

---

## 3. Hard limits

### 3.1 TLS-encrypted uploads
- An endpoint agent sees process, destination IP/SNI, and byte counts, not content. The three real options are (**reasoned**):
  1. **TLS interception proxy** (local or network) with a CA pushed to the trust store. It breaks pinned apps and is a major trust and privacy change. Not appropriate for an EDR agent.
  2. **Browser integration**: Chrome Enterprise Connectors "Local Content Analysis" sends upload file contents, pasted bulk text, and print content to a local vendor agent, with an admin choice to allow or block on verdict timeout. Listed vendors include Broadcom Symantec and Trellix (**assumed**, Google admin help https://support.google.com/chrome/a/answer/13876556; the agent protocol/SDK availability to third parties is not confirmed). Microsoft Purview takes another route: it blocks "unallowed browsers" from opening sensitive files and redirects users to Edge (**verified**, Purview page). Edge and Chrome are where the plaintext is.
  3. **Pre-egress file classification**: classify the file when it is read by a browser or uploader process, and alert on "browser read a sensitive file, then sent N MB to a non-corporate domain". This needs file-read telemetry plus byte counts, and is behavioural, not content-on-the-wire.
- Purview itself states: "If data is never saved to a file on the local device, Endpoint DLP cannot scan or classify it" (**verified**). Even the market leader's endpoint DLP is file-centric.

### 3.2 Performance
- Classifying on every open is not viable. Synchronous hooks (fanotify perm, ES AUTH, minifilter pre-op) put classifier latency into every application's I/O path (**reasoned**). Industry pattern (**reasoned**, consistent with Purview "classified on create/modify ... reading an already classified file ... will not re-extract the text", **verified**): classify **asynchronously on write/close**, cache the verdict by file identity (Rustinel already keys artifact stores by `FileIdentity`, `docs/architecture.md`, **verified**), then enforce from the cached verdict at the egress moment.
- Existing pipeline bounds apply. The written-file queue is 8,192 jobs and sheds scans under pressure (`docs/limitations.md:45`, **verified**). A DLP classifier on that path must report shed scans as DLP gaps, not as "clean".
- Text extraction CPU: zip/XML/PDF parsing on every Office save. Bound size (e.g. skip above 50 MB), decompression ratio, entries, and time per file (**reasoned**; tune with measurements).

### 3.3 False positives
- Base rates above: 8-10% of arbitrary digit runs pass. Payment card numbers in test data and docs, sample IDs in templates, and millisecond epochs are the usual offenders (**reasoned**).
- Precision levers in order of value: count threshold > keyword proximity > format strictness > channel scoping (only removable/sync) > process allowlist (**reasoned**).
- Before shipping any classifier: run it in discovery mode on a representative sample of real endpoints. Measure match rate per host and per file type, and pull 20 samples per classifier to read (**reasoned**, see "How to verify").

### 3.4 Privacy and trust
- DLP inspects employee content. That is a different trust relationship than EDR's process and network metadata. It needs an explicit opt-in config, a documented data inventory (what leaves the host in an alert), masking by default, and no content in webhooks unless configured (**reasoned**).
- An open-source agent that reads all documents is attractive attack surface: parser bugs in extraction run as root/SYSTEM. Sandbox the extractor (separate low-privilege process, seccomp/AppContainer, memory-safe parsers only) (**reasoned**).

### 3.5 Evasion (what a DLP control will miss)
(**reasoned**; described so detections can account for them)
- Encrypt or password-protect the archive before copying. The classifier sees ciphertext. Countermeasure: alert on **encrypted archive written to removable or sync** as its own signal.
- Re-encode (base64, image of a table, screenshot, photo with phone). Content classifiers miss it, and OCR is expensive.
- Rename or change the extension. Use magic bytes, not extension.
- Split data across many small files below the count threshold. Use per-user, per-window aggregation of counts.
- Use an unmonitored channel: MTP phone, Bluetooth, personal webmail over TLS, io_uring copy tool on Linux, a network share on Windows (Rustinel does not scan files on network volumes).
- Kill or unload the agent: Rustinel has no anti-tamper (`docs/security.md:11`, **verified**). For blocking modes, the fanotify fd-close fails open (**verified**) and ES deadline misses terminate the client (**verified**).

---

## 4. How others scope it

| Project | Model | Status / scope |
|---|---|---|
| OpenDLP | Agent-based Windows data-at-rest discovery, central web console, GPL | Launched ~2010. Appears dormant; no current status found (**assumed**, https://darkreading.com/vulnerabilities-threats/open-source-dlp-package-launched) |
| MyDLP | Network + endpoint DLP incl. USB block | Acquired by Comodo in 2014. Community edition not updated since early 2014 (**assumed**, https://en.wikipedia.org/wiki/MyDLP) |
| osquery | `yara` table, `usb_devices`, `file`, `hash`, carving | Discovery/inventory and periodic YARA, no real-time content DLP or blocking (**assumed**, general knowledge) |
| Wazuh | FIM, log rules, osquery integration | Detect-only. "DLP" is FIM on sensitive paths plus rules. No content classifiers (**assumed**) |
| USBGuard | Linux USB device authorization policy | Device control, not content-aware (**assumed**, RHEL docs) |
| Microsoft Purview Endpoint DLP | Win 10/11, Server 2019+, latest three macOS releases. Audit/block/warn on upload to cloud domains, paste to browser, clipboard, USB copy, network share, print, Bluetooth, RDP, restricted apps. Browser control via Edge. Just-in-time protection blocks egress until evaluation completes | (**verified**, https://learn.microsoft.com/en-us/purview/endpoint-dlp-learn-about) |
| Chrome Enterprise Connectors | Browser hands upload, paste, and print content to a local DLP agent | (**assumed**, Google admin help) |

**What a credible MVP looks like (reasoned):** the open-source tools that survived (osquery, Wazuh, USBGuard) each do one narrow thing well: discovery, FIM-based detection, or device control. The ones that attempted "full DLP" (OpenDLP, MyDLP) did not survive as maintained projects. Full DLP (content-aware blocking across browser, clipboard, print, and USB with user justification prompts) is what Purview builds with a kernel minifilter, a browser, Office integration, a cloud classification service, and a console. Rustinel has none of those parts.

Credible MVP for Rustinel: **content-aware detection of sensitive files at rest and at staging points**, with validators that are good enough on Thai IDs, cards, and keywords, masked evidence, and honest reporting of gaps.

---

## 5. Recommended phased scope for Rustinel

Effort is rough engineer-weeks for one engineer familiar with the codebase (**reasoned** estimates, not measured). Risk covers technical, operational, and project-governance risk.

### Phase 1: detect-only on existing telemetry (approx. 4-7 weeks; low-medium risk)
1. **Validator-backed classifiers** in a `dlp` module, run in the existing written-file artifact worker after the bytes are read once (the worker already fans bytes out to YARA and hashing, `docs/architecture.md`). Built-ins: Thai national ID (mod-11, first digit not 0/9, dashed and Thai-digit normalization), payment card (Luhn plus IIN ranges), Thai phone numbers, email address counts, and keyword dictionaries (Thai + English) with proximity. Output: `DlpClassifier`, `DlpMatchCount`, `DlpConfidence`, and a masked sample. **No raw matched values in alerts.** HMAC-keyed match hash.
   - YARA alone cannot do checksums. YARA's `math` and string-count functions do not implement Luhn or mod-11, so a native validator is required (**reasoned**). YARA can still carry keyword and document-marker rules.
2. **Bounded text extraction** for OOXML (zip + XML text nodes, joining runs) and plain text/CSV. PDF text optional (Flate streams only). Hard caps on size, ratio, entries, depth, and time. Run it in a separate low-privilege process if feasible.
3. **Destination context** on file-write events: `TargetVolumeType` = removable | network | sync-root | local. Derive it from mount tables (Linux mountinfo, macOS `statfs` `MNT_REMOVABLE`/DiskArbitration, Windows `GetDriveType`/bus type) plus a configured list of sync roots (OneDrive, Google Drive, Dropbox, iCloud paths).
4. **Sigma-expressible policies** over the new fields, e.g. `DlpClassifier: thai_national_id AND DlpMatchCount >= 10 AND TargetVolumeType: removable`. This reuses the rule engine, reload, and alert sink with no new policy language.
5. **Staging behaviour** rules: large or encrypted archive written to removable or sync. That is content-independent, so it covers the encryption evasion.
6. **Doctor and telemetry**: count DLP scans shed, skipped by size, extraction failures, and unsupported formats. Report these as DLP gaps.
- Risks: FP volume (mitigated by count thresholds, defaults tested on real data), CPU on Office-heavy hosts, parser attack surface, and PII in alerts (mitigated by masking).
- Known misses: reads, network uploads, MTP, clipboard, print, Windows network shares, Linux io_uring copies.

### Phase 2: new observation telemetry, still detect-only (approx. 6-10 weeks; medium risk)
1. **Sensitive-path file reads** (already *Planned*, `coverage.md:46`), extended to "read of a file previously classified sensitive" via a verdict cache keyed by file identity. This enables "browser or uploader process read a sensitive file".
2. **Egress byte counts per process and destination** (Linux eBPF socket send accounting, Windows ETW TCP/IP send events, macOS packet capture). This closes the "network data volume" gap (`limitations.md:95`). Correlation rule: sensitive read by process P, then P sends N MB or more to a non-allowlisted destination within T minutes. Content is never seen, so this is **behavioural**, with a long shelf life.
3. **Removable-media and device events**: mount/unmount with vendor, product, and serial. Linux: udev. macOS: ES `NOTIFY_MOUNT`. Windows: PnP ETW / device arrival. Also print events (Windows PrintService 307 if enabled; CUPS) and macOS screen-sharing attach.
4. **Discovery scan** command (`rustinel dlp scan <path>`): scheduled, throttled data-at-rest inventory with counts per classifier. This serves PDPA data mapping and is also the **FP calibration tool** for Phase 1 thresholds.
- Risks: read-event volume (must stay path- or verdict-bounded), correlation memory, byte-count accuracy under the shared 128 events/s network limits already documented for Linux.

### Phase 3: blocking (approx. 10-20+ weeks for Linux + macOS; high risk; Windows content-aware blocking out of reach without a driver)
**Prerequisite: an ADR reversing `docs/coverage.md:64-65` and `docs/security.md:13-15`. Without that, do not start.**
1. **macOS first** (best ratio): `AUTH_MOUNT`/`AUTH_REMOUNT` to force read-only or deny unapproved removable volumes, and `AUTH_OPEN` with flag stripping (deny FWRITE on removable volumes for non-allowlisted processes) using **cached precomputed verdicts only**, never inline classification. Uses the existing ES entitlement.
2. **Linux**: fanotify `FAN_OPEN_PERM` scoped to removable mounts only, or BPF LSM `sb_mount`/`file_open` with verdicts in a BPF map. Check that `bpf` is in the active LSM list per host. Document fail-open on agent crash. Recommend USBGuard for device-level control rather than reimplementing it.
3. **Windows**: no content-aware blocking without a signed minifilter (Hardware Dev Center, EV cert, attestation signing; **verified** requirement). Driver-free options: WFP user-mode filters to block specific uploader processes or destinations, and auditing or recommending Device Installation Restriction policy. Treat a minifilter as a separate project decision (signing entity, kernel QA, BSOD risk).
4. **Warn/justify UX** needs a per-session user agent with IPC. That is a new component class for Rustinel. Defer it unless a console exists.
- Risks: host-wide I/O stalls or app hangs from synchronous hooks; ES client termination on deadline misses; fail-open on crash; a privileged attacker can stop the agent (no anti-tamper), so blocking gives a false sense of prevention against a capable insider; support burden ("my USB stopped working").

### Not recommended at any phase (reasoned)
TLS interception; OCR/ML classifiers; EDM distribution without a console; clipboard content inspection from a session-0 service.

---

## 6. What this brief misses / could not measure
- No measurement of actual Rustinel CPU cost or written-file event rates on a representative Thai office endpoint. Phase 1 thresholds and size caps must be set from such data.
- No measurement of how often real Thai documents use dashed vs undashed IDs or Thai digits.
- `bpf` in the default LSM list on Ubuntu/RHEL kernels in the fleet: not checked (needs `/sys/kernel/security/lsm` from target hosts).
- Chrome Local Content Analysis agent protocol availability to third parties: not confirmed.
- Thai PDPA section text: only secondary sources; confirm with counsel.
- Codebase feasibility (artifact worker hooks, field-availability contract, Sigma field additions) is covered by the other agent.

## 7. How to verify (before shipping Phase 1)
1. Precision: run the classifier in discovery mode over a sample of real endpoints (e.g. 20 hosts, home and Documents dirs). Record files matched per classifier per host and per extension, then hand-label 20 random matches per classifier. Target: at least 80% of alerting matches (after count threshold) judged real personal data.
2. Recall: seed known-bad test files (a synthetic CSV of 50 valid-checksum Thai IDs with the keyword header; a DOCX table of the same; a PDF; an AES-encrypted zip) and copy each to a USB stick, a OneDrive folder, and a local path. Expected: alerts on USB and OneDrive for the CSV, DOCX, and PDF; a staging alert for the encrypted zip; no content alert for the local path (if policy scoped). Any silent miss is a bug.
3. FP canary: a file of 10,000 millisecond epochs and 10,000 random 16-digit order numbers must not alert under the default policy.
4. Load: replay a burst of 5,000 Office saves; confirm `doctor` reports DLP shed counts and CPU stays within the existing artifact-worker budget.
