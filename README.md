# file-integrity-monitor

[![tests](https://github.com/CalebCov/file-integrity-monitor/actions/workflows/tests.yml/badge.svg)](https://github.com/CalebCov/file-integrity-monitor/actions/workflows/tests.yml)

A small Python tool that tells you when files in a folder have been **added, changed or deleted**, and refuses to trust its own records if someone has tampered with them. Standard library only, no network access.

> **Scope and honesty.** This is a portfolio and learning project, not a certified product. Using it does not make anyone PCI DSS compliant or satisfy any other standard. The mapping sections below document how the tool relates to those requirements and where it stops.

## The problem

File integrity monitoring records a fingerprint (a *hash*: a short value that changes if even one byte of a file changes) for every file, then compares later.

The weak spot is the list of fingerprints, called the *baseline*. It is just a file. Someone who can edit your files can usually edit the baseline to match, and then every check says "all clear".

This tool **signs the baseline with a secret key** using HMAC-SHA256 (a keyed fingerprint: only someone holding the key can produce a valid one). Before it believes anything in a baseline it verifies the signature. If the baseline was edited, replaced, or signed with a different key, the tool prints `BASELINE UNTRUSTED` and stops. See the [attack demo](#attack-demo).

## How it works

1. `keygen` creates a secret signing key. You store it away from the monitored folder.
2. `init` scans a folder and writes a signed baseline (path, SHA-256 hash and size for every file).
3. `check` verifies the signature **first**, then scans and reports ADDED, MODIFIED and DELETED files.
4. `update` is the deliberate way to accept approved changes: it shows the differences, asks you to confirm, and keeps a verified backup of the old baseline.

It never writes to, moves or deletes anything in the monitored folder.

For a guided tour of the code and the reasoning behind each choice, see [docs/walkthrough.md](docs/walkthrough.md).

## Requirements

- Python 3.12 or newer (`DirEntry.is_junction` needs 3.12).
- No third-party packages.
- Tested on Windows and Linux (see the CI badge). macOS is not tested.

## Quick start

Run these from the repository root. The `fim` package is not installed anywhere, so `python -m fim` only works from here.

```bash
# 1. Create a signing key OUTSIDE the folder you will monitor
mkdir -p ~/fim-keys
python -m fim keygen --key-file ~/fim-keys/site.key

# 2. Record a signed baseline
python -m fim init /path/to/monitored --baseline ~/fim-keys/site.baseline.json --key-file ~/fim-keys/site.key

# 3. Later, check for changes
python -m fim check /path/to/monitored --baseline ~/fim-keys/site.baseline.json --key-file ~/fim-keys/site.key
echo "exit code: $?"

# 4. After a change you approved, review and accept it
python -m fim update /path/to/monitored --baseline ~/fim-keys/site.baseline.json --key-file ~/fim-keys/site.key
```

### Commands and options

| Command | What it does |
|---|---|
| `keygen --key-file PATH` | Creates a new random key file. Refuses to overwrite an existing file. |
| `init FOLDER --baseline FILE` | Writes a signed baseline. Refuses to overwrite an existing baseline. |
| `check FOLDER --baseline FILE` | Verifies the baseline, then reports differences. Add `--json` for machine-readable output. |
| `update FOLDER --baseline FILE` | Verifies, shows differences, asks you to type `update`, backs up the old baseline, writes the new one. |

| Option | Meaning |
|---|---|
| `--key-file PATH` | The key file. Alternatives: environment variable `FIM_KEY_FILE` (a path) or `FIM_KEY` (the key itself, least safe). |
| `--case-insensitive` / `--case-sensitive` | `check` and `update` only. Default is case-insensitive on Windows, case-sensitive elsewhere. |

There is deliberately **no `--key` option**: a key on the command line shows up in process lists and shell history. Abbreviated options are disabled so `--key` cannot silently match `--key-file`.

### Exit codes

| Code | `check` | `update` | other commands |
|---|---|---|---|
| 0 | clean | updated, or nothing to update | success |
| 1 | changes found, or some paths could not be checked | you cancelled | not used |
| 2 | error, or the baseline cannot be trusted | refused or error | error |

## Sample output

Everything is clean:

```text
File integrity check
  Folder:   C:/Users/you/fim-demo/data
  Baseline: created 2026-12-16T03:27:16Z, sequence 2; signature verified

Result: CLEAN - 2 files checked, no differences.
```

Files changed (exit code 1):

```text
File integrity check
  Folder:   C:/Users/you/fim-demo/data
  Baseline: created 2026-12-16T02:21:38Z, sequence 1; signature verified

ADDED (1) - not in the baseline
  + c.txt

MODIFIED (1) - differs from the baseline
  ~ a.txt - content changed, size changed from 6 to 15 bytes

DELETED (1) - in the baseline, now missing
  - b.txt

Result: CHANGES FOUND - 1 added, 1 modified, 1 deleted, 0 not checked, 0 unchanged.
```

A path the tool could not examine, shown here with a named pipe (exit code 1). The result is INCOMPLETE, never CLEAN:

```text
File integrity check
  Folder:   C:/Users/you/fim-demo/data
  Baseline: created 2026-12-16T02:21:38Z, sequence 1; signature verified

NOT CHECKED (1) - could not be examined, so nothing can be said about them
  ? pipe - not a regular file

Result: INCOMPLETE - 1 could not be checked; 3 unchanged.
```

Baseline edited, replaced or signed with the wrong key (exit code 2). Nothing else is printed: no file names, no counts, no hint about which check failed.

```text
BASELINE UNTRUSTED: the signature does not verify, so this baseline cannot be relied on. No file results are reported because they could not be trusted.
```

## Attack demo

Scenario: an attacker can write to the monitored folder and tries to hide a change by also editing the baseline.

```bash
# Set up a demo folder, key and baseline (outside the repo)
mkdir -p ~/fim-demo/data ~/fim-keys
echo "hello" > ~/fim-demo/data/a.txt
echo "world" > ~/fim-demo/data/b.txt
python -m fim keygen --key-file ~/fim-keys/demo.key
python -m fim init ~/fim-demo/data --baseline ~/fim-keys/demo.baseline.json --key-file ~/fim-keys/demo.key

# The attacker modifies a file: a plain check catches it (exit 1)
echo "tampered" >> ~/fim-demo/data/a.txt
python -m fim check ~/fim-demo/data --baseline ~/fim-keys/demo.baseline.json --key-file ~/fim-keys/demo.key

# The attacker edits the baseline to cover their tracks: rejected (exit 2)
sed -i 's/"size": 6/"size": 7/' ~/fim-keys/demo.baseline.json
python -m fim check ~/fim-demo/data --baseline ~/fim-keys/demo.baseline.json --key-file ~/fim-keys/demo.key
```

Editing one number is the simplest forgery. `tests/test_attack.py` goes further and builds a baseline that matches the tampered files exactly:

- Against an **unsigned** baseline (a plain hash list), editing the file and the baseline together goes undetected.
- Against the **signed** baseline, four forgeries without the key all fail: reusing the old signature on new content, inventing a signature, signing with the attacker's own key, and stripping the signature entirely.
- A final test shows the limit: an attacker who **has the key** can forge a baseline that verifies.

## Design choices

- **Signed, verified first.** The HMAC covers a canonical form of the baseline (sorted keys, fixed separators, ASCII-escaped) so identical data always gives identical bytes. It is compared with `hmac.compare_digest` before any content is used.
- **The algorithm is fixed in code.** It is never read from the file, so an attacker cannot downgrade it.
- **Domain separation.** The signed message starts with a fixed label, so a signature made for one purpose cannot be replayed for another.
- **Strict parsing of untrusted input.** Until the signature verifies, the baseline is untrusted. Oversized files, duplicate keys, NaN and Infinity, floats, byte-order marks, invalid UTF-8 and deeply nested data are rejected. After verification, unknown fields and unsafe paths (absolute, drive letters, `..`, backslashes, NUL) are rejected too.
- **Key handling.** 32 random bytes from `secrets.token_bytes`, stored as 64 hex characters, created with exclusive-create so it never overwrites. Never accepted as a command-line argument, printed, logged, or stored in the baseline. A key stored inside the monitored folder is a hard error.
- **Read-only on monitored files.** Files are opened for reading only and hashed in chunks. The baseline and key files are excluded from the scan.
- **Symlinks and Windows junctions are recorded, not followed.** Replacing a file with a link is reported as a type change.
- **"Not checked" is never "unchanged".** Unreadable files and folders, and special files such as pipes, are listed as NOT CHECKED. The result is INCOMPLETE with exit code 1, never CLEAN.
- **Atomic writes.** A baseline is written to a temporary file in the same folder, flushed, synced to disk and renamed into place, so a crash cannot leave a half-written baseline. Python documents atomic rename for POSIX only, so on Windows this is best effort.
- **Terminal-safe output.** File names are attacker-influenced. Control characters, right-to-left overrides and look-alike spaces are escaped so a name cannot fake a "CLEAN" line. JSON output is plain ASCII.
- **`update` is slow on purpose.** It needs a person at a terminal, has no `--yes` flag, requires typing the word `update`, and refuses to run if anything could not be checked. The backup is re-verified, and it records exactly the state you reviewed, not a fresh scan taken after you confirmed. The tool never deletes a verified backup.
- **No dependencies, no network.**

## What this tool does NOT catch

Be clear about these before relying on it.

- **An attacker who has the key, or who changes the tool itself.** Anyone who can read the key can forge a baseline that verifies. Anyone who can edit this code can make it report "clean".
- **The key has to be where `check` runs.** HMAC uses one shared secret for signing and verifying, so whoever can verify can also forge. Keeping the key on another machine only helps if `check` runs there too. Asymmetric signatures would remove this limit; this tool does not use them.
- **Changes between scans.** A file changed and changed back between two checks leaves no trace. With a weekly schedule, the gap is a week.
- **Who made a change, and why.** The tool reports what differs, not who did it or whether it was approved.
- **Real-time detection.** It checks when you run it. Nothing watches the folder.
- **A baseline taken after compromise.** `init` records whatever is there. If the folder is already tampered with, the baseline blesses it.
- **Replay of an older signed baseline.** Putting an earlier, genuinely signed baseline file back is not detected in this version. The baseline carries a sequence number, and a test documents the gap. A rollback guard is planned.
- **A wrong key and a tampered baseline look the same.** By design, the tool cannot tell you which.

Smaller limitations:

- Empty folders are not tracked. A case-only rename (`A.txt` to `a.txt`) is not reported in case-insensitive mode.
- Unicode normalization differences in file names are not handled. macOS case-insensitive volumes are not auto-detected; pass `--case-insensitive`.
- A file can change while it is being hashed, and a file can be swapped for a link between the scan and the hash. There is a small gap between checking that a baseline exists and writing it, and the containing folder is not synced to disk.
- `FIM_KEY` can leak through process listings, crash dumps and logs. Prefer a key file.
- A literal backslash in a file name is not escaped in text output.
- `update` refuses when any path is unreadable, so one new unreadable file blocks updates until fixed.
- Backups accumulate. The tool never deletes a verified backup, so manage them yourself. It only removes its own copy if that copy fails verification.

## Protecting the key

- Keep the key **outside** every monitored folder, and ideally off the machine you are protecting.
- Back it up. Without it, existing baselines cannot be verified.
- On Windows, Python's `chmod` only toggles the read-only flag. It does **not** control who can read the file. Use NTFS permissions:

```powershell
$key = "$HOME\fim-keys\site.key"
icacls $key /inheritance:r /grant:r "${env:USERNAME}:R"   # only your account, read-only
icacls $key                                                 # show the result and check nobody else is listed
```

`/inheritance:r` removes inherited permissions. If a scheduled task runs as a different account, grant that account read access too (`/grant:r "DOMAIN\account:R"`). Try this on a copy of the key first.

## Weekly scheduled check (Windows)

PCI DSS 11.5.2 expects comparisons at least weekly. This sample registers a weekly Task Scheduler job. `schtasks /create` has no option for the working directory, and `fim` only runs from the repository folder, so the sample uses PowerShell's `New-ScheduledTaskAction -WorkingDirectory`.

Edit the paths, then run in PowerShell:

```powershell
$repo = "C:\Tools\file-integrity-monitor"   # the folder that contains the fim package
$cmd  = '/c ""C:\Python314\python.exe" -m fim check "C:\Data\to-monitor" --baseline "D:\fim-vault\data.baseline.json" --key-file "D:\fim-vault\site.key" >> "D:\fim-vault\weekly-check.txt" 2>&1"'

$action  = New-ScheduledTaskAction -Execute "cmd.exe" -Argument $cmd -WorkingDirectory $repo
$trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Monday -At 06:00
Register-ScheduledTask -TaskName "FIM weekly check" -Action $action -Trigger $trigger -Description "Weekly file integrity check"
```

Notes:

- The output goes to a log file because a scheduled task has no console. A person must read it: this tool does not send alerts. Exit code 1 or 2 is the signal to alert on.
- As registered above, the task runs under your account while you are logged on. For unattended runs use a dedicated low-privilege account that can read the monitored folder and the key, and nothing else. See Microsoft's documentation for `Register-ScheduledTask`.
- **Test it before trusting it.** Run the `cmd` line by hand first, then trigger the task once and read the log. The quoting in `$cmd` is deliberate (`cmd /c` strips the outer quotes) and easy to break.
- Confirm that a failing check really shows up. For example, point the task at a baseline you edited and check that the log says `BASELINE UNTRUSTED`.

## Compliance mapping (documentation only)

This tool is a building block, not a compliance program. **It does not make you compliant with anything.**

### PCI DSS v4.0.1, requirement 11.5.2

In plain words: deploy a change-detection mechanism (file integrity monitoring is the example given) that alerts personnel to unauthorized changes, additions and deletions of critical files, and compares critical files at least weekly. Read the requirement itself in the PCI Security Standards Council document library.

| Element | What this tool offers | What is still your job |
|---|---|---|
| A change-detection mechanism is deployed | Hash-based comparison against a signed baseline | Decide which files are "critical" (the standard expects you to define custom-application files yourself), deploy it, and keep it working |
| Alert personnel to unauthorized changes, additions, deletions | Reports ADDED, MODIFIED and DELETED with exit codes 1 and 2 | Connect the result to an alert people actually see, and investigate. The tool cannot tell authorized from unauthorized changes: that needs your change-management process |
| Compare critical files at least weekly | `check` can be run weekly (sample above) | Schedule it, confirm it ran, and keep evidence |

Related PCI requirements, such as protecting audit logs or noticing when a security control fails, are outside what this tool covers.

### NIST SP 800-53 Rev 5, System and Information Integrity

| Control | Relationship |
|---|---|
| SI-7, Software, Firmware, and Information Integrity | The tool is an integrity verification tool for files you choose. It does not cover firmware. |
| SI-7(1), Integrity Checks | Checks run when you or a scheduler run them. It does not trigger on events or at startup. |
| SI-7(6), Cryptographic Protection | Partial. It uses a cryptographic mechanism (HMAC-SHA256) to detect unauthorized changes to the baseline. NIST's guidance gives asymmetric signed hashes as an example; HMAC is a symmetric design, so key protection carries the weight. |
| SI-7(2) automated notifications, SI-7(7) detection and response | Not provided. The tool produces exit codes and reports; integrating them is up to you. |

## Tests and CI

```bash
python -m unittest -v
```

The suite builds its own temporary folders, uses only made-up files, and needs no network. It covers hashing, scanning, baseline parsing, signing, comparison, the commands, output safety, `update` and its backups, and the attack scenarios above. GitHub Actions runs it on Ubuntu and Windows with Python 3.12, 3.13 and 3.14.

## Planned

- A rollback guard to detect an older signed baseline being put back.
- A hostile-baseline test suite and a table linking each security claim to the test that proves it.
- Evidence output for audits: `check --report` (Markdown) and `check --log` (JSON lines).

## License

MIT. See `LICENSE`.
