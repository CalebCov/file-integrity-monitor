# Walkthrough

Written for v0.1.0 (203 tests). Update the counts when the test suite grows.

## In one minute
This tool records a fingerprint (a *hash*) of every file in a folder, then
later reports which files were added, changed or deleted. Its extra feature is
protecting the record itself. The record, called the *baseline*, is signed with
a secret key. If someone edits a file and also edits the baseline to hide it,
the signature no longer matches and the tool stops with `BASELINE UNTRUSTED`.

It never writes to, moves or deletes anything in the monitored folder.

**Say it in 30 seconds:** "A file integrity monitor is only as trustworthy as
its baseline. An attacker who can change a file can usually change the baseline
too. I sign the baseline with HMAC-SHA256, so without the key they cannot
produce a baseline the tool will accept. It is standard library only, read-only
on the monitored files, and the project includes an attack test that shows an
unsigned baseline losing and the signed one winning."

## How it flows
| Step | Command | File doing the work | What happens |
|---|---|---|---|
| 1 | `keygen` | `keys.py` | Make 32 random bytes, save as 64 hex characters, never overwrite |
| 2 | `init` | `scanner.py`, `baseline.py`, `signing.py` | Scan the folder, build the baseline, sign it, write it atomically |
| 3 | `check` | `signing.py`, `scanner.py`, `compare.py`, `output.py` | Verify the signature, scan again, compare, report |
| 4 | `update` | all of the above plus `update.py` | Verify, show differences, a person confirms, back up, write the new baseline |

`cli.py` wires these together and turns every outcome into an exit code.

## The life of a `check`
Order matters. This is the order the code runs in (`_cmd_check` in `cli.py`).

1. **Load the key** (`load_key`). From `--key-file`, then `FIM_KEY_FILE`, then `FIM_KEY`.
2. **Guard the paths.** A key inside the monitored folder is a hard error,
   because anyone who can change files there could read it and forge a baseline.
   A baseline inside the folder is only a warning.
3. **Verify the baseline** (`load_baseline`). Nothing below runs unless the
   signature is genuine.
4. **Scan the folder** (`scan`). Hash every regular file, record links, list
   anything unreadable as *not checked*.
5. **Compare** (`compare`). Sort every path into added, modified, deleted,
   not checked or unchanged.
6. **Report** (`render_text` or `render_json`) and return exit code 0, 1 or 2.

## The baseline file
```json
{
  "baseline": {
    "algorithm": "sha256",
    "created": "2026-12-20T21:52:06Z",
    "files": {
      "a.txt": { "sha256": "5891b5b5...", "size": 6, "type": "file" }
    },
    "format_version": 1,
    "sequence": 1
  },
  "hmac": "<64 hex characters>"
}
```
- `sequence` starts at 1 and goes up by 1 at every `update`.
- Links are recorded as `{"type": "symlink", "target": ...}` (or `junction` on Windows) and are never followed.
- The key is never stored in this file.

## Why the signature design holds up
The checks in `verify_envelope` (`signing.py`) run in a fixed order. Each step has a reason.

| Step | What it does | Why |
|---|---|---|
| 1. Parse strictly | Reject duplicate keys, NaN, floats, a byte-order mark, bad UTF-8, huge or deeply nested data | Until the signature is checked the file is attacker input. This step only finds the fields. |
| 2. Check the envelope shape | Exactly two fields: `baseline` and `hmac`, and the `hmac` must be 64 lowercase hex characters | Anything outside `baseline` is not covered by the signature, so no extra fields are allowed |
| 3. Rebuild the canonical bytes | Sorted keys, fixed separators, ASCII-escaped | The same data must always give the same bytes, or a signature would break on harmless formatting |
| 4. Compute the HMAC | Key, a fixed label, then the canonical bytes | The label (*domain separation*) stops a signature made for one purpose being accepted for another |
| 5. Compare with `hmac.compare_digest` | Takes the same time wherever the values differ | A plain `==` can stop at the first different byte, which can leak how much of a guess was right |
| 6. Only now validate the contents | Version, algorithm, time, sequence, paths, entries | Content is trusted only after authenticity is proven |

Two more rules in the code:
- **The algorithm is fixed in code**, never read from the file, so an attacker cannot downgrade it by editing the baseline.
- **Every signature failure gives the same message**, `baseline untrusted`. The tool will not tell an attacker which check failed. It also cannot tell a wrong key from a tampered file, by design.

## Module guide
| File | Job | The one thing to remember |
|---|---|---|
| `hashing.py` | SHA-256 of a file, read in 1 MiB chunks | Opens files `rb` (read-only, binary), so it cannot modify them |
| `scanner.py` | Walk the folder, describe each entry | Read-only. Links are recorded, not followed. Unreadable means *not checked*. |
| `baseline.py` | Build, serialise, strictly parse and validate the baseline; write atomically | Treats the file as hostile until `signing.py` has verified it |
| `keys.py` | Create and load the key | Key only from a file or environment variable, never an argument; refuses to overwrite |
| `signing.py` | Sign and verify | Verify first, validate second |
| `compare.py` | Classify paths | Pure logic, no filesystem access. "Not checked" is never "unchanged". |
| `output.py` | Text and JSON reports | Escapes file names so they cannot fake a result line |
| `update.py` | Verified backup of the old baseline | Exclusive create, so it never overwrites an earlier backup |
| `cli.py` | Commands, exit codes, safety checks | Exit codes are the contract schedulers rely on |

## Decisions and why
| Decision | Why |
|---|---|
| HMAC, not a public-key signature | Python's standard library has no public-key signatures. The cost: whoever can verify can also forge, so the key must be where `check` runs. |
| Standard library only | Nothing to install, nothing from outside to trust |
| Sign a canonical form | The same data always produces the same signed bytes |
| One generic "untrusted" message | No hint to an attacker about which check failed |
| Key never an argument | Arguments show up in shell history and process lists. There is no `--key` option, and abbreviations are off so `--key` cannot silently match `--key-file`. |
| Key must be outside the monitored folder | A key in the folder can be read by whoever can change the folder |
| Not checked makes `check` exit 1 | A file the tool could not read must never count as "unchanged" |
| Links recorded, not followed | Following a link could hash or leak something outside the folder |
| Atomic baseline write | Temp file in the same folder, flushed, synced, renamed. A crash cannot leave a half-written baseline. On Windows this is best effort. |
| Output escaped | File names are attacker-controlled. A name with control characters could recolour the terminal or print a fake `Result: CLEAN`. |
| `update` needs a person | See below |

## What `update` does and why it is slow on purpose
Accepting changes makes them the new normal, so this is the dangerous command.

1. Refuses unless a person is at a terminal (`sys.stdin.isatty()`). There is no `--yes` flag.
2. Verifies the baseline first, exactly like `check`.
3. Refuses if any path could not be checked, because accepting would silently drop it.
4. Shows every difference and a warning. The person must type the word `update`. Anything else, end of input or Ctrl+C cancels.
5. Copies the old baseline to `<baseline>.<UTC time>.bak` and re-verifies the copy.
6. Writes the new baseline from **the scan the person reviewed**, not a fresh scan, so what was approved is what is saved. Sequence goes up by 1.
7. Reads the new baseline back and verifies it.

The confirmation guards against accidents and automation. It is not a barrier against someone who already holds the key.

## Tests
A test builds a small temporary folder, runs one piece of the tool, and checks the result. Run them all with `python -m unittest -v`. Every test uses made-up files and builds its own folder.

| Test file | Tests | Protects against |
|---|---|---|
| `test_hashing.py` | 9 | Wrong hashes, chunk-boundary bugs, altered line endings, a bad chunk size, modifying the file |
| `test_scanner.py` | 17 | Following links, missing unreadable files, unsafe names, reading special files |
| `test_baseline.py` | 30 | Hostile JSON, bad fields, half-written files |
| `test_keys.py` | 24 | Weak or malformed keys, overwriting, key text in errors |
| `test_signing.py` | 22 | Forged or altered baselines, wrong order of checks |
| `test_compare.py` | 23 | Wrong classification, false "deleted", case problems |
| `test_output.py` | 11 | Terminal tricks in file names |
| `test_cli.py` | 10 | A `--key` option or abbreviation sneaking in, missing arguments, a key printed by `keygen` |
| `test_cli_commands.py` | 26 | Exit codes and behaviour of each command |
| `test_update.py` | 22 | Unsafe or unverified updates and backups |
| `test_attack.py` | 5 | The attack scenarios in the README |
| `test_hardening.py` | 4 | Terminal injection through error messages |

Example: `test_editing_the_file_and_the_baseline_together_goes_undetected`
shows an unsigned hash list losing to an attacker who edits both. The signed
version beats the same attack, and a separate test shows that an attacker
**with the key** wins. That test records the tool's honest limit.

Passing tests show the tested cases work. They do not prove there are no bugs.
Check the count too: 203 now, with some skipped on platforms where a test does
not apply (links and permissions differ between Windows and Linux).

## Reading results
| Result | Exit code | Meaning |
|---|---|---|
| `CLEAN` | 0 | Every file was checked and none differ |
| `CHANGES FOUND` | 1 | Files were added, modified or deleted |
| `INCOMPLETE` | 1 | Nothing differs in what was seen, but some paths could not be checked |
| `BASELINE UNTRUSTED` | 2 | The signature failed. No file results are shown. |
| `error: ...` | 2 | Something stopped the tool, such as a missing key or folder |

## What it does not catch
The README has the full list. Four to be able to explain:
- **Someone with the key.** They can forge a baseline that verifies.
- **Someone who changes the tool.** They can make it print "clean".
- **Replay of an older signed baseline.** The old file still has a genuine
  signature. Example: a patch is approved with `update` (sequence 2). An attacker
  puts the vulnerable file back and restores the sequence-1 baseline. The old
  file's signature is genuine, so `check` accepts it and the files match. A real
  run confirmed the tool accepts the old baseline as genuine, and
  `test_old_validly_signed_baseline_still_verifies_known_limitation` documents
  it. The planned fix: remember the highest sequence number seen, in a signed
  state file kept beside the key, and treat a lower number as untrusted.
- **Changes between scans.** A file changed and changed back leaves no trace.

## Questions to be ready for
**Why HMAC and not a plain hash?** A plain hash has no secret, so anyone can
recompute it after editing. HMAC mixes in a key, so only a key holder can.

**Why not public-key signatures?** They would remove the "verifier can also
forge" limit, but Python's standard library does not include them, and the
project rule is no dependencies. The README documents the trade-off instead of
hiding it.

**Why verify before looking at the contents?** The file is attacker input until
proven genuine. Parsing and acting on it first would let a crafted file affect
the tool before it has any right to be trusted.

**Why `compare_digest`?** Ordinary comparison can return early at the first
difference. The time taken could leak how much of a forged signature was
correct. `compare_digest` takes the same time either way. A sequence-number
comparison does not need it, because that number is not secret.

**What is a canonical form, and why sign it?** A fixed way of writing the data
(sorted keys, no extra spaces) so the same content always produces the same
bytes. Without it, reformatting the file would break a genuine signature.

**What if an attacker has the key?** They win. The tool says so, and a test
proves it. That is why the key lives outside the monitored folder, ideally on
another machine, and why Windows needs real permissions (`icacls`), because
`chmod` there only sets the read-only flag.

**Why does an unreadable file make `check` exit 1?** The alternative is
"unchanged", which is a false all-clear. An attacker who can make a file
unreadable could otherwise hide it.

**Why no `--yes` on `update`?** If a script could confirm it, so could malware
running as the user. A human reading the differences is the control.

**Why not follow symlinks?** A link could point outside the folder. Following
it would hash or expose files that are not being monitored, and replacing a file
with a link is itself a change worth reporting.

**Does this make a company PCI DSS compliant?** No. PCI DSS 11.5.2 expects a
change-detection mechanism, alerts to personnel, and weekly comparison of
critical files that the company defines. The tool supplies one building block.
Scheduling, alerting, choosing critical files and investigating are still the
company's job.

**What would you build next?** The rollback guard, then a hostile-baseline test
suite with a table linking each security claim to its test, then audit evidence
output (`--report`, `--log`).

**What went wrong along the way?** One example from the build: a deliberate
break-the-code check ended with one unexpected failure. The cause was a test,
not the tool. It counted the text `Result:` in the output, and an escaped file
name still contained it. The fix was to count lines that *start* with
`Result:`. It is the same lesson as the tool's design: do not trust text just
because it looks right.

## Words used
| Word | Meaning |
|---|---|
| Hash | A short fingerprint of data. One changed byte gives a completely different value. |
| Baseline | The signed record of every file's hash and size at one moment |
| HMAC | A keyed fingerprint. Only someone with the key can make or check it. |
| Canonical form | One fixed way of writing data so equal data gives equal bytes |
| Constant-time comparison | A comparison whose duration does not depend on where values differ |
| Domain separation | A fixed label mixed into a signature so it only counts for its own purpose |
| Atomic write | Replace a file in one step so readers never see a half-written one |
| Symlink / junction | A file or folder that points to another path (junctions are the Windows folder kind) |
| Replay | Putting back an old, genuinely signed file |
