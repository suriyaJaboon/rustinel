# DLP Windows lab acceptance guide

This guide is Task 12 Step 6 of the DLP plan (`softnix/plans/2026-12-15-dlp-classifier.md`).
A person in a Windows lab VM follows it step by step and pastes the results table (last section) into the draft PR.
It covers the Windows checks of spec section 6.10 and the hook assumptions of section 6.11.

**Safety: synthetic data only.**
Every value in the fixtures is made up (Thai IDs computed from a fake base, public card test numbers).
Never put real personal data, real customer files or real credentials in the VM, in a Gmail or Drive test account, or in a chat app.
Use throw-away test accounts for Chrome, Edge, LINE, Outlook and Teams.

## 1. Prerequisites

| Item | Requirement |
| --- | --- |
| VM | Windows 10 or 11, or Server 2016+, x64. 4 vCPU, 8 GB RAM, 60 GB disk. Local Administrator. Snapshot before you start. |
| Hardware | One USB flash drive (reports as removable), one USB SSD and one USB HDD (T11). The hypervisor must pass USB devices through. |
| Apps | Chrome, Edge, LINE desktop, classic Outlook (Microsoft 365 desktop), new Outlook, new Teams. A throw-away Gmail or Drive account. |
| Tools | Git, Rustup (the repo pins Rust 1.98.1 in `rust-toolchain.toml`), Visual Studio Build Tools with the C++ workload, Python 3 (`py -3`, or generate fixtures on another machine), Sysinternals Process Monitor. |

### 1.1 Build this branch

```powershell
git clone <fork-url> rustinel; cd rustinel
git checkout feature/dlp-classifier
cargo build --locked --release        # MSVC target; output: target\release\rustinel.exe
```

### 1.2 Fixtures

```powershell
py -3 softnix\lab\make_fixtures.py C:\dlp-lab\fixtures --big
Get-Content C:\dlp-lab\fixtures\manifest.md
```

`--big` adds a 33 MiB file for T15.
Generating them on another machine and copying them in is fine.
Do this step before the agent runs, so writing the fixtures raises no alert.
`manifest.md` says which file should produce which rule.
`values.txt` lists every raw value, for T16.

### 1.3 Install and configure

Run in an elevated PowerShell from the repo folder.
`setup` downloads a rules pack from GitHub, so the VM needs internet access.

```powershell
.\target\release\rustinel.exe setup --yes --no-start     # managed install, service registered, not started
Copy-Item softnix\examples\dlp.toml C:\ProgramData\Rustinel\dlp.toml
New-Item -ItemType Directory C:\ProgramData\Rustinel\rules\dlp -Force | Out-Null
Copy-Item softnix\examples\rules\dlp\*.yml C:\ProgramData\Rustinel\rules\dlp\
Copy-Item softnix\lab\lab-probe.yml C:\ProgramData\Rustinel\rules\dlp\
```

`softnix\scripts\deploy-dlp-intune.ps1` does the first two copies, but it would also delete `lab-probe.yml`, so copy by hand here.
Keep the default ACL of `C:\ProgramData\Rustinel`: Rustinel refuses DLP files that ordinary users can write (`softnix/docs/dlp.md`).

Paths used below (managed install, `docs/operations.md`):

| What | Path |
| --- | --- |
| Config | `C:\ProgramData\Rustinel\config.toml` |
| DLP settings, policies | `C:\ProgramData\Rustinel\dlp.toml`, `C:\ProgramData\Rustinel\rules\dlp\` |
| HMAC key | `C:\ProgramData\Rustinel\dlp.key` (created on first start) |
| Operational log | `C:\ProgramData\Rustinel\logs\rustinel.log.<date>` |
| Alerts (NDJSON) | `C:\ProgramData\Rustinel\logs\alerts.json.<date>` |

### 1.4 Debug logging for the hook

DLP logs under the tracing target `dlp`.
Edit `C:\ProgramData\Rustinel\config.toml`, section `[logging]`, and set:

```toml
filter = "info,dlp=debug"
```

(`logging.filter` overrides `level`; `src/runtime/logging.rs:47`.)
Restart after any config change: `& 'C:\Program Files\Rustinel\rustinel.exe' service restart`.
(`rustinel` is not on `PATH` in the window that ran `setup`; the installer adds `C:\Program Files\Rustinel` to the system `PATH` only for new terminals, `docs/operations.md`. Use the full path, or open a new elevated PowerShell and paste the helpers of 1.5 again.)

What the debug level shows and does not show (read this before T2):

- The hook itself (`src/dlp_hook.rs`) logs nothing, by design: it is an allocation-free hot path.
  There is no per-send log line.
- The worker logs, at debug and only after it takes an open from the queue:
  `opener is not an uploader`, `uploader open skipped: <why>`, `uploader open not classified`, `uploader open matched` (`src/dlp/uploader.rs`).
- At info it logs `DLP policies loaded` and `DLP uploader hook registered` at start and on reload, and `DLP counters` every 5 minutes, only when a value changed.

So hook activity is observed two ways: the counter `uploader_open_seen` (opens taken from the queue), and the lab probe policy `lab-probe`.
The probe policy raises one informational alert (audit, tag `dlp-audit`) whenever a listed program opens a `probe-*.docx` file, naming the process and the full path.
That is the evidence for the assumptions of spec section 6.11.

### 1.5 Start, and PowerShell helpers

```powershell
& 'C:\Program Files\Rustinel\rustinel.exe' service start     # or: ... run   (console, elevated)
```

Paste this into the elevated PowerShell session you test from (`$Logs` is used by all later commands):

```powershell
$Logs = 'C:\ProgramData\Rustinel\logs'; $Fx = 'C:\dlp-lab\fixtures'
function Get-DlpAlerts([DateTimeOffset]$Since = [DateTimeOffset]::MinValue) {
  Get-ChildItem "$Logs\alerts.json.*" -ErrorAction SilentlyContinue | ForEach-Object { Get-Content -LiteralPath $_.FullName -Encoding UTF8 } |
    Where-Object { $_ -match '"edr\.rule\.engine"\s*:\s*"Dlp"' } | ForEach-Object { $_ | ConvertFrom-Json } | ForEach-Object {
      $ts = $_.'@timestamp'
      $t = if ($ts -is [datetime]) { [DateTimeOffset]$ts } else { [DateTimeOffset]::Parse($ts, [Globalization.CultureInfo]::InvariantCulture, 'AssumeUniversal') }
      if ($t -ge $Since) { $d = $_.'edr.match'.dlp
        [pscustomobject]@{ Time=$t; Rule=$_.'rule.id'; Sev=$_.'edr.rule.severity'; Trigger=$d.trigger; Dest=$d.destination; Audit=$d.audit
          Proc=$_.'process.executable'; ProcId=$_.'process.pid'; User=$_.'user.name'; Domain=$_.'user.domain'; File=$_.'file.path'
          Count=$_.'event.count'; Matches=(($d.matches | ForEach-Object { "$($_.kind):$($_.confidence):$($_.count)" }) -join ','); Samples=$d.samples } } }
}
function Mark { $script:t0 = [DateTimeOffset]::Now; "t0 = $($t0.ToString('HH:mm:ss.fff'))" }
function Wait-DlpAlert([string]$Rule, [string]$Trigger, [DateTimeOffset]$Since = $t0, [int]$TimeoutSec = 30) {
  $sw = [Diagnostics.Stopwatch]::StartNew()
  do { $a = @(Get-DlpAlerts $Since | Where-Object { $_.Rule -eq $Rule -and (-not $Trigger -or $_.Trigger -eq $Trigger) })
       if ($a) { $seen = [DateTimeOffset]::Now
         $a | ForEach-Object { $_ | Add-Member -NotePropertyName Seen -NotePropertyValue $seen -PassThru |
           Add-Member -NotePropertyName Latency -NotePropertyValue ([math]::Round(($seen - $Since).TotalSeconds,1)) -PassThru }; return }
       Start-Sleep -Milliseconds 500 } while ($sw.Elapsed.TotalSeconds -lt $TimeoutSec)
  Write-Warning "no $Rule alert within $TimeoutSec s"
}
function Get-DlpCounter([string]$Name) { $m = [regex]::Match((Get-DlpCounters), "\b$Name`: (\d+)"); if ($m.Success) { [int]$m.Groups[1].Value } }
function Get-DlpCounters { $f = Get-ChildItem "$Logs\rustinel.log*" | Sort-Object LastWriteTime | Select-Object -Last 1
  (Select-String -Path $f.FullName -Pattern 'DLP counters' | Select-Object -Last 1).Line }
Add-Type -Namespace Lab -Name Win -MemberDefinition '[DllImport("kernel32.dll", CharSet=CharSet.Unicode)] public static extern uint GetDriveType(string root);'
```

`Mark` stores a start time.
The alert `@timestamp` has whole-second resolution (it is cut, not rounded), so it can be up to 1 s early and must not be used for the 5 s criterion.
`Wait-DlpAlert` polls every 0.5 s and reports `Seen`, the wall-clock time it first found the alert, and `Latency = Seen - t0`.
That is an upper bound (polling error 0.5 s).
For a copy, `Mark` is taken immediately before `Copy-Item`, so the latency also includes the copy time of the small fixture.
For manual app steps, run `Mark`, then click Open within about 2 seconds; the latency then includes your delay.
5 s or less is a sure PASS; 5 to 8 s needs a Process Monitor re-check (the alert time against the `CreateFile` time of day).
`Count` is `event.count`: a rollup line of the general `[dedup]` window (60 s) that stands for suppressed repeats, not a new event.
Copying the same file name again from the same shell within 60 s is suppressed and shows up as a rollup later, so use a new destination name or wait 60 s between repeats.

Do not edit policy files or `dlp.toml` between a "before" and an "after" counter read (T5, T7, T13, T15): a reload builds a new detector and the counters restart.

Counters are printed as a Rust debug struct, for example `... scanned: 3, matched: 2, ..., uploader_memo_hit: 0 }`.
They are logged at most every 5 minutes, so after an action wait up to 5 minutes and re-run `Get-DlpCounters`.
Counter names (`src/dlp/counters.rs`): `scanned matched skipped_type skipped_size extract_failed limit_hit timeout skipped_busy uploader_open_seen uploader_open_dropped skipped_destination uploader_open_failed uploader_memo_hit`.

## 2. Test overview

| ID | Covers |
| --- | --- |
| T1 | Preflight: policies, hook, key, fixed-disk written alert |
| T2 | Spec 6.11 hook assumptions: Chrome, Edge, LINE, classic Outlook |
| T3 | Spec 6.10 check 1: USB copy, `destination = removable`, 5 s |
| T4 | Spec 6.10 check 2: uploader alert per app, 5 s, no repeat within 10 min |
| T5 | Spec 6.10 check 3: 30 min normal use, no DLP alert, no slowdown |
| T6 | Plan extra: LevelDB `*.log` opens by browsers and false positives (runs during T5) |
| T7 | Plan extra: `uploader_memo_hit` above 0 |
| T8 | Plan extra: new Outlook (`olk.exe`) and new Teams, which process opens the file |
| T9 | Plan extra: `user.*` on uploader alerts |
| T10 | Plan extra: header pid vs payload ProcessId on file-create events |
| T11 | Plan extra: USB SSD and USB HDD, `GetDriveTypeW` |
| T12 | Plan extra: `x:`-prefixed xlsx |
| T13 | Plan extra: NTFS write held open while content changes, then an uploader open |
| T14 | Plan extra: `dlp_hook` bench on Windows |
| T15 | Limits and negative controls (32 MiB, false-positive corpus) |
| T16 | Spec 6.10 check 4: no raw values in logs |

Run T1 first and T16 last.
Between tests, note the time (`Mark`) so you can ask `Get-DlpAlerts $t0` for only the new alerts.
Alerts of identical content within 60 s are also rolled up by the general `[dedup]` window (`config.toml`); the first one is always written at once.

## 3. Tests

### T1 Preflight

Goal: DLP is loaded, the hook is registered, the key exists and is protected, and a write on a fixed disk alerts.

1. Run the following and expect the log lines:

```powershell
Select-String "$Logs\rustinel.log*" -Pattern 'DLP policies loaded','DLP uploader hook registered' | Select-Object -Last 3 | ForEach-Object Line
```

   Expect `DLP policies loaded` with `policies=7` (six examples plus `lab-probe`) and `DLP uploader hook registered` with `uploaders=12`.
2. Key: `icacls C:\ProgramData\Rustinel\dlp.key` lists only `SYSTEM` and `Administrators`. `(Get-Item C:\ProgramData\Rustinel\dlp.key).Length` is 32.
3. `Mark; Copy-Item $Fx\cards-10.csv C:\dlp-lab\w-cards.csv; Wait-DlpAlert softnix-dlp-card-numbers`
4. Pass criteria: steps 1 to 2 as stated. Step 3 returns an alert with `Trigger = written`, `Dest = fixed`, `Matches = credit_card:high:10`, `Latency` 5 or less.
5. Capture: the log lines, the `icacls` output, the alert row.
6. Key per host: do not copy `dlp.key` anywhere. If a second VM exists, copy `cards-10.csv` there too and confirm the `hmac` values in `Samples` differ between the two VMs for the same card.

### T2 Spec 6.11 assumption: the four apps open the file with a listed process and a full path

Goal: confirm that each app opens a user-selected file from a process whose image name is in `uploaders`, and that the open event carries the full path.
`uploaders` holds image file names (`C:\ProgramData\Rustinel\dlp.toml`), not full paths.

Setup: T1 passed. `probe-chrome.docx`, `probe-edge.docx`, `probe-line.docx` and `probe-outlook.docx` are in `$Fx`. Debug filter on (1.4).

For each app, attach or upload the matching probe file straight from `C:\dlp-lab\fixtures` (do not copy it first):

| App | Action |
| --- | --- |
| Chrome | Gmail compose, paperclip, choose `probe-chrome.docx`. Also try drag and drop onto the compose window. |
| Edge | Same with `probe-edge.docx` (Gmail or Drive). |
| LINE desktop | Chat with yourself, attach file, `probe-line.docx`. |
| Outlook (classic) | New mail, Attach File, `probe-outlook.docx`. |

After each attach run `Wait-DlpAlert lab-probe opened_by_uploader` (with `Mark` before the click).

Expected: one `lab-probe` alert per app with `Trigger = opened_by_uploader`, `Dest = fixed`, `File` equal to the full path (for example `C:\dlp-lab\fixtures\probe-chrome.docx`, with a drive letter, no `\Device\` prefix), and `Proc` a full path whose file name is in `uploaders` (`chrome.exe`, `msedge.exe`, `LINE.exe`, `OUTLOOK.EXE`).

If an app raises no alert (this is the point of the test):
1. Check `uploader_open_seen` (wait 5 minutes for the counter line) and the debug lines for that file name: `Select-String "$Logs\rustinel.log*" -Pattern 'probe-'`.
2. Run Process Monitor with filter `Path ends with probe-<app>.docx`, operation `CreateFile`, repeat the attach, and record `Process Name`, `PID`, full `Path` and `Desired Access`.
3. Record that image name. It is the answer: add it to `uploaders` in `dlp.toml` only as a finding, not as a fix inside this test.

Verdicts: PASS when all four apps alert as above. FAIL for an app with no alert. NOTE for an alert from a process outside the default list or an app that opens in a different way (for example a drag and drop that bypasses the dialog).
Capture: the four alert rows, Process Monitor screenshots for any miss, counters before and after.

### T3 Spec 6.10 check 1: copy to USB

Goal: a copy of a workbook with 10 card numbers to a USB drive alerts within 5 s with `destination = removable`.

1. Plug in the USB flash drive. Find its letter and confirm Windows reports it as removable:

```powershell
$Usb = 'E:'                      # change to your drive
[Lab.Win]::GetDriveType("$Usb\")  # must print 2 (removable)
```

2. `Mark; Copy-Item $Fx\combined.xlsx "$Usb\combined.xlsx"; Wait-DlpAlert softnix-dlp-card-numbers written; Wait-DlpAlert softnix-dlp-thai-id-to-usb written`

Expected (`combined.xlsx` has 10 cards with keywords and 25 IDs): three alerts, all `Trigger = written`, `Dest = removable`, `Latency` 5 or less (measured from the start of the copy, so it includes the copy).
`softnix-dlp-card-numbers` has `Matches = credit_card:high:10`; `softnix-dlp-thai-id-to-usb` has `Matches = thai_id:low:25`.
`softnix-dlp-patients-to-uploader` (it has the `written` trigger and destination any) also fires with `thai_id:low:25`.

Sample check (no raw values in the alert):

```powershell
(Get-DlpAlerts $t0 | Where-Object Rule -eq softnix-dlp-card-numbers).Samples | Format-Table kind, masked, hmac
```

   - At most 3 samples per kind. Card `masked` looks like `xxxx-xxxx-xxxx-1111` (last 4 digits). Thai ID `masked` looks like `x-xxxx-xxxxx-NN-N` (last 3 digits). `hmac` is 64 hex characters (reasoned: SHA-256 HMAC, `src/dlp/verdict.rs:133`).
3. Repeat with `cards-10.xlsx` alone (delete the earlier files from the USB drive first): `Mark; Copy-Item $Fx\cards-10.xlsx "$Usb\cards-10.xlsx"; Wait-DlpAlert softnix-dlp-card-numbers written; Start-Sleep 10; Get-DlpAlerts $t0 | Select Rule, Trigger, Dest`.
   Expected: exactly the card alert (`removable`) and no ID alert.

Capture: alert JSON lines (`Get-Content` of the matching lines), the `GetDriveType` output, the latency.

### T4 Spec 6.10 check 2: uploader alert per app, 5 s, no repeat within 10 minutes

Goal: attaching `combined.xlsx` raises one `opened_by_uploader` alert per app within 5 s, and no second one for 10 minutes.

Policy used: `softnix-dlp-patients-to-uploader` (`thai_id` low, 20 or more; the 25 IDs in `combined.xlsx` count).
The card policy is write-only, so it does not fire here.
Attach straight from `C:\dlp-lab\fixtures` so no write alert is mixed in.

For Chrome (Gmail), Edge, LINE and classic Outlook, each in turn.
The repeat window is keyed on file identity, image and policy (600 s), so a second attach of the same file by the same app never alerts again: Chrome with Drive is tested with a different file (`ids-high.csv`, 25 IDs, also matches `patients-to-uploader`) or in a separate pass more than 10 minutes later.
Start each app at least 5 s before attaching (the uploader process list refreshes every 2 s).

1. `Mark`, attach `combined.xlsx`, then `Wait-DlpAlert softnix-dlp-patients-to-uploader opened_by_uploader`.
2. Expected: exactly one alert, `Proc` the app, `Dest = fixed`, `Matches = thai_id:low:25`, `Latency` 5 or less.
3. Remove the attachment and attach the same file again 3 times within the next 10 minutes (same app).
4. `Get-DlpAlerts $t0 | Where-Object { $_.Rule -eq 'softnix-dlp-patients-to-uploader' -and $_.Trigger -eq 'opened_by_uploader' -and $_.File -like '*combined.xlsx' } | Group-Object Proc | Select Name, Count`
   Count per app must be 1. (Dedup key is file identity, image and policy, window 600 s: `src/dlp/uploader.rs:38`.)
5. Wait until more than 10 minutes after the first alert, attach again: a second alert appears for that app.

The same program under a different image (Chrome then Edge) gives separate alerts by design; the one-per-10-minutes rule is per app.
Capture: the grouped count, both alert rows with times, the attach times.

### T5 Spec 6.10 check 3: 30 minutes of normal use

Goal: normal browsing raises no DLP alert and does not slow the machine.

1. Remove the fixtures from reach: do not attach anything from `C:\dlp-lab`. Note `Mark` (`$start = $t0`) and run `Get-DlpCounters` (before).
2. Start CPU sampling in a second window (30 minutes, every 10 s):

```powershell
Get-Counter '\Process(rustinel*)\% Processor Time' -SampleInterval 10 -MaxSamples 180 |
  ForEach-Object { $_.CounterSamples.CookedValue } | Measure-Object -Average -Maximum
```

3. For 30 minutes use Chrome and Edge normally: search, open news, watch a video, open Gmail, use Drive, download a few ordinary files (no sensitive data), open and save a PDF, open Office documents from a normal folder, use the file picker without attaching.
4. After 30 minutes: `Get-DlpAlerts $start | Where-Object Rule -ne lab-probe`, then wait for the next counters line and `Get-DlpCounters` (after).

Pass criteria: no DLP alert (the list is empty); `uploader_open_dropped` did not grow; the average `rustinel` CPU is under 5 percent of one core (assumed lab threshold, the spec only says "no noticeable slowdown"); the browsing felt normal (page loads, typing, no stalls). Record anything that did not.
Capture: before and after counter lines, CPU average and maximum, any alert.

### T6 LevelDB `*.log` opens by browsers and false positives (during T5)

Goal: browsers open LevelDB `*.log` files in their profile folders all the time. The hook keeps `.log` as an extractable type and has no profile-folder exclusion (`src/dlp/uploader.rs`, `open_filter`).
Measure how many reach the worker and whether any is a false positive.

1. Before T5 starts, run Process Monitor with filter `Path contains leveldb` and `Path ends with .log` and `Process Name is chrome.exe` (repeat for `msedge.exe`), operation `CreateFile`. Clear, capture during the 30 minutes, then `Tools > Count Occurrences` by Process Name and Path. Save the CSV.
2. From the T5 counters: `uploader_open_seen` growth, `uploader_open_failed` (files that could not be opened or read, for example locked by the browser) and `uploader_open_dropped` (queue full).
3. List the DLP alerts whose `File` contains `leveldb`: `Get-DlpAlerts $start | Where-Object File -like '*leveldb*'`.

Pass criteria: no alert on any `leveldb` file. Record the number of LevelDB `.log` opens, the growth of `uploader_open_seen`, `uploader_open_failed` and `uploader_open_dropped` (any dropped is a NOTE with the numbers). Other alerts during T5 are false positives: record rule and file.

### T7 `uploader_memo_hit` above 0

Goal: repeated opens of an unchanged file are answered from the 60 s memo without a re-read (`MEMO_TTL`, `src/dlp/uploader.rs:40`).

1. `Get-DlpCounters` (note `uploader_memo_hit`).
2. In Chrome attach `ids-bulk-25.xlsx` from `$Fx`, remove it and attach it again, 3 attachments within 60 seconds.
3. Wait up to 5 minutes for the next counters line, then `Get-DlpCounters`.

Pass: `uploader_memo_hit` grew by at least 1 (the memo is used only when the file's last change-journal record is a close record, so it applies to a file that is not being written).
If it stays 0, record `scanned`, `uploader_open_seen` and say whether the file sits on NTFS; this is the finding "memo never hits" (`docs/dlp.md`: "may rarely apply until it is confirmed in the lab").
Capture: both counter lines.

### T8 New Outlook (`olk.exe`) and new Teams

Goal: find out which process opens an attached file in new Outlook and new Teams (for example a WebView2 host).

1. Attach `probe-newoutlook.docx` in new Outlook, `probe-newteams.docx` in a new Teams chat. (`probe-teams.docx` is spare for classic Teams.)
2. `Mark` before each; `Wait-DlpAlert lab-probe opened_by_uploader`.
3. If there is no alert, use Process Monitor as in T2 and record `Process Name`, PID, parent process (`Process Tree`) and `Path` of the `CreateFile` for the probe file.

Record for each: the process image that opens the file, and whether it is in `uploaders` (`olk.exe`, `ms-teams.exe`, `Teams.exe` are; `msedgewebview2.exe` is not).
Verdict: PASS if an alert names `olk.exe` or `ms-teams.exe`; NOTE, with the process name, if another process opens the file (that is the answer, and a coverage gap per `docs/dlp.md` "WebView2 host"). There is no expected value to assume here.

### T9 `user.*` on uploader alerts

Goal: `user.name` and `user.domain` are present on `opened_by_uploader` alerts.

1. Take an alert from T4 or T2 (`Get-DlpAlerts $t0 | Where-Object Trigger -eq opened_by_uploader | Select Rule, Proc, User, Domain`).
2. Compare with `whoami` of the user who attached the file.

Pass: `User` is that user's name (not empty, not `SYSTEM`) and `Domain` is the computer or domain name. Also check a `written` alert from T3 (the copying process runs as the same user).
If `User` is empty, FAIL: record the raw JSON line (`edr.match` can be trimmed) to show which `user.*` keys exist.
Capture: raw alert JSON line (keys only if long).

### T10 Header pid vs payload ProcessId on file-create events

Goal: the pid the hook uses (ETW record header, `src/sensor/windows/etw/decode.rs:623`) matches the `ProcessId` in the event payload, which written alerts use first (`decode.rs:685`, header is the fallback).
If they differ, uploader alerts would name the wrong process.

1. Indirect check. In a new PowerShell window run `$PID`, then write a file from it: `Copy-Item $Fx\cards-10.csv C:\dlp-lab\pidtest.csv`. The written alert's `ProcId` must equal that `$PID`.
2. In T2 or T4 compare an uploader alert's `ProcId` with the app: `Get-Process chrome | Select Id` (the process in `Proc` must be one of its pids; the pid that opened the file is the browser main process).
3. Direct check (assumed commands, adjust if they fail): trace the provider, repeat the copy, dump and compare header and payload.

```powershell
logman create trace dlppid -p "Microsoft-Windows-Kernel-File" 0xFFFFFFFFFFFFFFFF 5 -o C:\dlp-lab\k.etl -ets
Copy-Item $Fx\cards-10.csv C:\dlp-lab\pidtest2.csv; logman stop dlppid -ets
tracerpt C:\dlp-lab\k.etl -of XML -o C:\dlp-lab\k.xml -y
Select-String C:\dlp-lab\k.xml -Pattern 'pidtest2' -Context 12,3 | Select-Object -First 1
```

In the matching `<EventID>12</EventID>` record, read `<Execution ProcessID="...">` (header) and any `ProcessId` data item (payload).
Pass: step 1 and 2 match. For step 3 record whether the payload carries a `ProcessId` at all and whether it equals the header value. NOTE if the Kernel-File create payload has no `ProcessId` (then the fallback to the header is always used and the question is moot).

### T11 USB SSD and USB HDD: what `GetDriveTypeW` reports

Goal: learn how external SSD and HDD classify; `destination: [removable]` matches only drive type 2.

For the USB flash drive, the SSD and the HDD, each with its letter `X:`:

```powershell
[Lab.Win]::GetDriveType('X:\')      # 2 = removable, 3 = fixed
Mark; Copy-Item $Fx\combined.xlsx 'X:\combined.xlsx'; Wait-DlpAlert softnix-dlp-card-numbers written | Out-Null; Start-Sleep 8; Get-DlpAlerts $t0 | Select Rule, Trigger, Dest, Count
```

Delete `X:\combined.xlsx` after each drive. `Wait-DlpAlert` anchors on the card alert (it fires for both drive types); the sleep lets the other alerts land.

Expected per `src/dlp/destination.rs:9`: type 2 gives `Dest = removable` (all three policies of T3 fire), type 3 gives `Dest = fixed` (only `card-numbers` and `patients-to-uploader` fire; `thai-id-to-usb` stays silent).
Pass: the alert `Dest` agrees with the `GetDriveType` number for each drive. Record the number for each device (the doc says many external HDDs and SSDs report fixed). A drive reported as fixed is a documented coverage gap, not a failure.

### T12 `x:`-prefixed xlsx

Goal: a workbook whose every element has the `x:` prefix (as the Open XML SDK writes it) is classified.

1. Set `$Usb` again if the session was restarted. `Mark; Copy-Item $Fx\ids-xprefix.xlsx "$Usb\ids-xprefix.xlsx"; Wait-DlpAlert softnix-dlp-thai-id-to-usb written | Out-Null; Start-Sleep 8; Get-DlpAlerts $t0 | Select Rule, Trigger, Dest, Matches`
2. Control: `Mark; Copy-Item $Fx\ids-bulk-25.xlsx "$Usb\ids-bulk-25.xlsx"` and the same wait and listing. A missing alert for the prefixed file is a FAIL; the control proves the wait and the policy work.

Pass: both files give the same alerts (`softnix-dlp-thai-id-to-usb`, `Matches = thai_id:low:25`, and `patients-to-uploader`). FAIL if only the control alerts.
Optional: also run a workbook your team produced with the Open XML SDK and record the result.

### T13 NTFS write held open while content changes, then an uploader open

Goal: a file that is still open for writing is not answered from a stale memo (USN close semantics).

```powershell
New-Item -ItemType Directory C:\dlp-lab\held -Force | Out-Null
$p = 'C:\dlp-lab\held\held.csv'
$fs = [IO.File]::Open($p, 'Create', 'ReadWrite', 'ReadWrite,Delete')
$w = New-Object IO.StreamWriter($fs, (New-Object Text.UTF8Encoding($false)))
$w.Write("ref,note`r`nnothing sensitive`r`n"); $w.Flush(); $fs.Flush($true)
```

1. In Chrome attach `C:\dlp-lab\held\held.csv`. Expected: no DLP alert.
2. Rewrite the content while the handle stays open:

```powershell
$fs.SetLength(0); $fs.Position = 0
$w.Write((Get-Content $Fx\ids-high.csv -Raw)); $w.Flush(); $fs.Flush($true)
Mark
```

3. Within 60 seconds, remove and re-attach the same file in Chrome: `Wait-DlpAlert softnix-dlp-patients-to-uploader opened_by_uploader`.
4. Close: `$w.Dispose()`. Expected: a `written` alert for `held.csv` appears after the close.

Pass: step 3 alerts within 5 s with `Matches = thai_id:low:25` (the open sees the new content), and `uploader_memo_hit` did not grow for that open (compare `Get-DlpCounters` before and after).
FAIL: no alert in step 3 (a stale benign verdict was reused). Record `Get-DlpCounters` and the NTFS volume type.

### T14 `dlp_hook` bench

Goal: the hook reject paths cost under 50 ns on Windows (spec 6.10, plan Task 6).
On the build machine, with nothing else running:

```powershell
cargo bench --locked --bench dlp_hook -- --quick
```

Benchmarks: `unregistered`, `non_uploader_pid`, `uploader_deep_reject` (`benches/dlp_hook.rs`).
Pass: the middle value of `time: [low mid high]` is under 50 ns for all three. Allocation-freedom is covered by unit tests; here only the time is measured.
Capture: the three `time:` lines and the CPU model.

### T15 Limits and negative controls

Goal: size limit, and no alert on data that should not alert.

1. Size (set `$Usb` again if the session was restarted, and delete old files from the drive): `Get-DlpCounters`; `Copy-Item $Fx\big-33mb.csv "$Usb\big-33mb.csv"`. Expected: no alert (the file has 25 IDs but is over 32 MiB); after the next counters line `skipped_size` grew by at least 1 (one copy can write several times).
2. Negative controls. The written trigger classifies one file at a time and skips others while busy (`skipped_busy`), so a skipped file would also give "no alert". Copy one file at a time and check the counters.
   First wait for a fresh `DLP counters` line (up to 5 minutes after the last activity) and note `before = scanned`, `skipped_busy`:

```powershell
$b = @{ scanned = Get-DlpCounter scanned; busy = Get-DlpCounter skipped_busy }; $b
New-Item -ItemType Directory C:\dlp-lab\neg -Force | Out-Null
$t0 = [DateTimeOffset]::Now
'neg-bad-checksum.csv','neg-bad-luhn.csv','neg-timestamps.csv','neg-clean.txt','ids-3.txt' | ForEach-Object {
  Copy-Item "$Fx\$_" "$Usb\$_"; Start-Sleep 3; Copy-Item "$Fx\$_" "C:\dlp-lab\neg\$_"; Start-Sleep 3 }
Start-Sleep 15; Get-DlpAlerts $t0
```

   Wait for the next counters line, then `Get-DlpCounter scanned` and `Get-DlpCounter skipped_busy`.
   PASS needs all of: no alert output; `scanned` grew by at least 10 (5 files, 2 targets); `skipped_busy` unchanged.
   If an alert appears it is a FAIL. If there is no alert but `scanned` grew by less than 10 or `skipped_busy` grew, the result is **INCONCLUSIVE**, not PASS: repeat with longer pauses. (Do not edit policy files meanwhile; a reload restarts the counters.)
   `ids-3.txt` has 3 high-confidence IDs, below the threshold of 20.
   Then audit mode, with the same counter check for 1 file: `$t0 = [DateTimeOffset]::Now; Copy-Item "$Fx\employees.csv" C:\dlp-lab\neg\employees.csv; Wait-DlpAlert softnix-dlp-employee-ids written`.
   Expected: exactly one alert from `softnix-dlp-employee-ids` at informational severity, tagged `dlp-audit`, with `audit` true under `edr.match.dlp`.
3. `timeout` stays 0 through the whole lab; record the final counters.

### T16 No raw values anywhere in the logs (spec 6.10 check 4)

Run last, after all tests, with the agent still running.

1. Positive control, to prove the command can find a value:

```powershell
New-Item -ItemType Directory C:\dlp-lab\ctl -Force | Out-Null
Set-Content C:\dlp-lab\ctl\control.log ((Get-Content $Fx\values.txt)[0])
$vals = Get-Content $Fx\values.txt | Where-Object { $_ }
Get-ChildItem C:\dlp-lab\ctl -File | Select-String -SimpleMatch -Pattern $vals -List | Select-Object Path, Pattern
```

   It must print one hit. Delete `C:\dlp-lab\ctl`.
2. The real check:

```powershell
Get-ChildItem C:\ProgramData\Rustinel\logs -Recurse -File |
  Select-String -SimpleMatch -Pattern $vals -List | Select-Object Path, LineNumber
```

   **It must return nothing.** The alerts are in the same folder (`alerts.json.*`), so this covers alerts and the operational log, including the debug lines of 1.4.
3. Also run it over `C:\ProgramData\Rustinel\captures` if that folder exists, and the Windows event log if desired.

`values.txt` holds the IDs, card numbers, employee IDs and HN numbers placed in fixtures (the short ICD codes are left out because they would match unrelated log text and are not personal data).
Pass: both searches return nothing and the control returns its hit. Any hit is a FAIL: record the file and the line number, not the matched text (the real check prints only `Path` and `LineNumber` for that reason).

## 4. Results template (paste into the PR)

| Test | Result | Evidence |
| --- | --- | --- |
| T1 Preflight | PASS / FAIL / NOTE | policies=7, hook registered, key ACL, written alert latency |
| T2 Hook assumptions (Chrome, Edge, LINE, Outlook) | PASS / FAIL / NOTE | process + full path per app |
| T3 USB copy, 5 s, removable | PASS / FAIL / NOTE | latency, `Dest`, masked samples |
| T4 Uploader alert, 5 s, no repeat in 10 min | PASS / FAIL / NOTE | per-app latency, repeat count, second alert after 10 min |
| T5 30 min normal use | PASS / FAIL / NOTE | alerts = 0, CPU avg/max, counters before/after |
| T6 LevelDB `.log` opens, false positives | PASS / FAIL / NOTE | open count, `uploader_open_*`, FP list |
| T7 `uploader_memo_hit` | PASS / FAIL / NOTE | counter before/after |
| T8 New Outlook, new Teams | PASS / FAIL / NOTE | opening process names |
| T9 `user.*` present | PASS / FAIL / NOTE | `user.name`, `user.domain` |
| T10 Header pid vs payload pid | PASS / FAIL / NOTE | `$PID` vs `ProcId`, ETW dump |
| T11 USB SSD and HDD drive type | PASS / FAIL / NOTE | flash, SSD, HDD: type number and `Dest` |
| T12 `x:`-prefixed xlsx | PASS / FAIL / NOTE | alerts vs control |
| T13 Held-open write | PASS / FAIL / NOTE | alert after rewrite, memo counter |
| T14 `dlp_hook` bench | PASS / FAIL / NOTE | three `time:` lines, CPU |
| T15 Limits and negatives | PASS / FAIL / NOTE | `skipped_size`, no alert on controls |
| T16 No raw values | PASS / FAIL / NOTE | empty search output, control hit |

Alert JSON pasted into a public PR contains `user.name`, computer name and file paths; redact them if the VM uses real names. Alerts hold only masked samples and HMACs, no raw values.
Also paste: Windows build, Rustinel commit (`git rev-parse HEAD`), app versions, the final `Get-DlpCounters` line.

## 5. Cleanup

```powershell
Remove-Item C:\ProgramData\Rustinel\rules\dlp\lab-probe.yml
```

Set `filter` back or remove it from `config.toml`, restart the service, delete the lab folders and the test accounts' attachments, and revert the VM snapshot.
Do not commit the generated fixtures.
