# Data loss prevention

The DLP classifier looks inside files that users write or hand to a sending program and raises an alert when the content matches a policy.
It detects only.
It never blocks a copy or an upload, and DLP alerts never trigger active response.

## What it detects

| Detector | Matches |
| --- | --- |
| `thai_id` | Thai national ID numbers that pass the checksum |
| `credit_card` | Card numbers that pass the Luhn check |
| `thai_address` | Thai addresses with subdistrict, district, province and postcode |
| `health` | ICD-10 codes and medical terms |
| `thai_phone` | Thai mobile and landline numbers |
| `email` | Email addresses |
| `keywords` | A list of words you choose |
| `custom` | Your own regular expression, optionally tied to nearby keywords |

Thai digits are read as ASCII digits.
Counts are of distinct values, so one number repeated 100 times counts once.
A keyword counts only when it sits within 300 characters of the value.

Matching rules for the keywords of a `custom` pattern (`custom[].keywords`) and for the built-in ID and card keywords, which are case-insensitive:
- An ASCII keyword of 3 characters or fewer (such as `pan`) must stand alone as a word, so it is not found in `company` or `pans`.
- A longer ASCII keyword needs a word start only, so `card` also matches `cards` and `patient` matches `patients`.
- Thai and other non-ASCII keywords match anywhere, as plain text.

The `keywords` detector is different: it is a plain substring match with no word rules.

Files are read as `.txt`, `.csv`, `.tsv`, `.json`, `.xml`, `.log`, `.sql`, `.md`, `.docx`, `.docm`, `.xlsx`, `.xlsm`, `.pptx` and `.pptm`.
Other types are counted as skipped and never alerted.

## Enable it

Copy `dlp.toml` next to `config.toml` and the policy files into `rules\dlp\` beside it.
On a managed Windows install that is `C:\ProgramData\Rustinel\dlp.toml` and `C:\ProgramData\Rustinel\rules\dlp\`.
Without `dlp.toml`, DLP is off and Rustinel behaves as if DLP did not exist.

Rustinel checks `dlp.toml` and the policy folder every 10 seconds and reloads when a file changes.
An invalid policy keeps the previous set and logs a warning.

| Setting | Default | Meaning |
| --- | --- | --- |
| `enabled` | `true` | Set `false` to turn DLP off |
| `policies_path` | `rules/dlp` | Policy folder, relative to `dlp.toml` |
| `max_file_size_mb` | `32` | Larger files are counted and not read |
| `hmac_key_path` | `dlp.key` | Per-host key file |
| `uploaders` | see below | Programs for the `opened_by_uploader` trigger |

## Deploy with GPO or Intune

Examples are in `softnix/examples`.
The script `softnix/scripts/deploy-dlp-intune.ps1` copies `dlp.toml` and `rules\dlp\*.yml` into `C:\ProgramData\Rustinel`, creating folders as needed.
It overwrites the host's `dlp.toml`, so local edits to that file are lost.
It also removes any `*.yml` file in the target `rules\dlp` folder that is not in the source, so a policy you retire from the source stops being enforced on the next run.
It touches nothing else, never touches `dlp.key` and does not change permissions.
Running it again gives the same result.

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\deploy-dlp-intune.ps1
```

Rustinel refuses to load DLP files that ordinary users can write.
This applies to `dlp.toml`, the policy folder and the folder that holds the key.
The inherited permissions of `C:\ProgramData\Rustinel` pass this check, so deploy there and do not loosen them.
When the check fails, DLP stays off or keeps its previous policies, and a warning is logged.
Fixing only the permissions does not trigger a reload: it takes effect at the next change to a policy file or when the service restarts.

## The per-host key

Each host creates its own random 32-byte key on first start, readable only by SYSTEM and Administrators.
Never deploy the key by GPO or Intune.
Alerts carry a keyed hash of each sample, so the same value gives different hashes on different hosts.
Hashes cannot be compared across hosts, and they cannot be turned back into the value.

## Write a policy

```yaml
id: softnix-dlp-patients-to-uploader
title: Patient records opened by a browser or chat app
severity: high
mode: alert
trigger: [written, opened_by_uploader]
detect:
  health: { min_count: 5, confidence: high }
  thai_id: { min_count: 20, confidence: low }
destination: [any]
paths:
  exclude: ['C:\Program Files\']
processes:
  exclude: ['C:\Windows\System32\SearchIndexer.exe']
```

| Key | Meaning |
| --- | --- |
| `id`, `title`, `severity` | Required. Severity is `informational`, `low`, `medium`, `high` or `critical` |
| `mode` | `alert` (default) or `audit` |
| `trigger` | `written` (default), `opened_by_uploader`, or both |
| `detect` | One or more detectors. Several detectors are alternatives: any one reaching its threshold matches |
| `destination` | `removable`, `fixed` or `any` (default) |
| `paths.include`, `paths.exclude` | Directory prefixes. An empty include list means every path |
| `processes.exclude` | Full image paths of writing or opening programs to ignore |

Each detector takes `min_count` and `confidence` (`high` or `low`).
Detectors without a checksum default to high thresholds on purpose: they find lists and databases, not ordinary documents.
A policy with an unknown key or detector is invalid.
A `min_count` of 0, an empty `trigger` list or an empty `destination` list is invalid too.
`keywords.min_count` counts distinct keywords, so it cannot exceed the length of the list; the loader rejects a larger value.
A `custom` pattern without `keywords` only yields low-confidence matches, so it needs `confidence: low`; the loader rejects it otherwise.

A Thai ID is `high` only when one of the ID keywords (such as `บัตรประชาชน` or `national id`) sits within 300 characters of it.
In a spreadsheet the header is usually far from most rows, so a bulk rule on `high` can stay silent.
For lists of IDs use `confidence: low` with a higher `min_count`, as the examples do.
`low` still requires a checksum-valid ID.

## Audit mode and tuning

An audit policy raises its alert at informational severity, tags it `dlp-audit` and sets `audit` to true under `edr.match.dlp`.
Alerts from policies in `alert` mode never carry the tag.
Run new policies in audit mode against real data, review the counts, then raise `min_count` or narrow `paths` until the volume is acceptable.
Switch `mode` to `alert` when the results are quiet enough.

## The written trigger

A file matches when a program finishes writing it and its content reaches a threshold.
The `destination` filter works on Windows, where a drive is `removable` (USB) or `fixed`.
On Linux and macOS only `any` matches.

## The uploader trigger

On Windows, `opened_by_uploader` classifies a file when one of the listed programs opens it.
The default programs are browsers (`chrome.exe`, `msedge.exe`, `firefox.exe`, `brave.exe`, `opera.exe`), mail and chat (`LINE.exe`, `OUTLOOK.EXE`, `olk.exe`, `Teams.exe`, `ms-teams.exe`, `Telegram.exe`, `WhatsApp.exe`).
Change the list with `uploaders` in `dlp.toml`.

Sync clients such as OneDrive, Dropbox and Google Drive are not in the list.
They reopen every file in the sync folder again and again, which would bury real alerts.
Files copied into a sync folder are still caught by the `written` trigger with `paths.include`.

An open is not proof of an upload.
A user who previews a PDF in a browser opens the file the same way.
The alert says that a sending program opened a sensitive file, nothing more.

Rules that keep the noise down:

- Opens under `\Program Files\` and `\Program Files (x86)\` on the system volume are ignored.
  Nothing is ignored on other volumes or on network paths.
- Files on network shares are not read.
  They are counted as skipped.
- One alert is raised per file, program and policy every 10 minutes.
- An unchanged file that was opened again within 60 seconds is not read again, but only when its last change-journal (USN) record is a close record.
  A file still held open for writing is read again.
  This may rarely apply until it is confirmed in the lab.
- The trigger does not exist on Linux and macOS.

Only one uploader open is classified at a time.
When opens arrive faster than they can be read, the extra ones are dropped and counted.

## Limits and counters

These cases are counted and never alerted:

- A file over `max_file_size_mb` (32 MiB by default).
- A file that takes more than 2 seconds to classify.
- A file that cannot be parsed, such as a damaged Office file, or one that exceeds an extraction limit such as an archive that is too large or too deeply compressed.
- A written file that arrives while the classifier is busy with another one.
  The classifier handles one written file at a time and skips the others.

A determined user can therefore avoid classification by padding a file beyond the size limit or by writing many files at once.
Watch the counters for this.

Rustinel writes the counters to its log as `DLP counters` every 5 minutes, only when a value has changed.

| Counter | Counts |
| --- | --- |
| `scanned` | Files classified |
| `matched` | Classifications that matched at least one policy |
| `skipped_type` | Files of an unsupported type |
| `skipped_size` | Files over the size limit |
| `extract_failed` | Files that could not be parsed |
| `limit_hit` | Files that exceeded an extraction limit |
| `timeout` | Files that ran out of the 2 second budget |
| `skipped_busy` | Written files skipped because the classifier was busy |
| `uploader_open_seen` | Opens by listed programs taken from the queue for checking |
| `uploader_open_dropped` | Opens dropped because the queue was full |
| `skipped_destination` | Uploader opens on network paths or unresolved volumes |
| `uploader_open_failed` | Uploader opens whose file could not be opened or read |
| `uploader_memo_hit` | Uploader opens answered without reading the file again |

## Alerts

DLP alerts use the usual ECS fields for the rule, file, process, user and host.
The DLP details are under `edr.match.dlp`.

| Field | Meaning |
| --- | --- |
| `policy_id` | The policy that matched |
| `trigger` | `written` or `opened_by_uploader` |
| `destination` | `removable`, `fixed` or `any` |
| `audit` | True for an audit policy, which also has the tag `dlp-audit` |
| `matches` | A list of `kind`, `confidence` and `count` |
| `samples` | Up to 3 per kind, each with `kind`, `masked` and `hmac` |

Alerts, logs and errors never hold the full value.
Samples are masked per kind: a Thai ID keeps its last 3 digits, a card its last 4, a phone number its last 4, an email its first character and domain, and custom or keyword values their last 3 characters.
Address and health matches carry no samples.

## Detect USB storage

The Sigma rule `softnix/examples/rules/sigma/softnix_windows_usb_storage_connected.yml` fires on Security event 6416 for a USB storage device.
Turn on the Windows audit subcategory Plug and Play Events (Audit PNP Activity) for Success, as described in [Windows host logging](../../docs/windows-logging.md).
Copy the rule into your Sigma rules folder.
It tells you a drive was connected, while the `written` trigger with `destination: [removable]` tells you what was copied to it.

## What it does not do

- It does not block anything.
- It does not see content sent over the network.
  HTTPS is encrypted inside the program before Rustinel can see it, and there is no TLS interception.
- It does not prove that a file was sent, or how much data left.
- It does not see clipboard, printing or text typed into a web page or chat.
- It does not read PDF, old `.doc` and `.xls`, images or scanned documents.
- It decides the file type by its extension.
  A renamed file is not classified as what it really is.
  Archives (`.zip`, `.7z`, `.rar`), `.xlsb`, `.ods`, `.odt`, `.xls`, `.doc`, `.pdf` and password-protected Office files are not classified.
- In `.docx`, `.xlsx` and `.pptx` it does not read comments, headers and footers, text boxes, notes, embedded workbooks or pivot caches.
- It treats a USB disk that Windows reports as a fixed drive (many external HDDs and SSDs) as `fixed`, so `destination: [removable]` does not match it.
- It skips files opened from network shares.
- It matches the sending program by image name only.
  Tools that are not in the `uploaders` list are not covered, for example `curl`, PowerShell, `rclone`, WinSCP, Slack, Thunderbird and other Chromium-based browsers.
  A renamed or portable copy of a listed program is not covered.
  Apps that open files through a WebView2 host are not covered either.
- It reports the file path as it is.
  A file name that contains an ID shows that ID in the alert.
- It does not scan files already on disk.
- It does not find personal names.
- It does not read files on network shares.
- It cannot use DLP fields in Sigma rules.
