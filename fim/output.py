"""Turn comparison results into plain-English text or JSON, safely.

Everything printed that came from the filesystem goes through safe_text():
file names are attacker-influenced and can contain terminal control
sequences or look-alike characters.
"""

import json

from fim.compare import Comparison


def safe_text(value) -> str:
    """Escape every non-printable character so text cannot spoof the terminal.

    str.isprintable() is False for control characters (such as ESC and
    newline), invisible and bidirectional-override characters (which can
    reverse how a name is displayed), unusual space characters and lone
    surrogates (which would otherwise crash printing). Letters in any
    language and the plain space stay readable.
    """
    pieces = []
    for char in str(value):
        if char.isprintable():
            pieces.append(char)
            continue
        code = ord(char)
        if code <= 0xFF:
            pieces.append(f"\\x{code:02x}")
        elif code <= 0xFFFF:
            pieces.append(f"\\u{code:04x}")
        else:
            pieces.append(f"\\U{code:08x}")
    return "".join(pieces)


def status_of(comparison: Comparison) -> str:
    if comparison.has_changes:
        return "changes"
    if comparison.not_checked:
        return "incomplete"  # nothing changed in what we saw, but we did not see everything
    return "clean"


def _section(lines: list, title: str, rows: list) -> None:
    if rows:
        lines.append(f"{title.format(n=len(rows))}")
        lines.extend(rows)
        lines.append("")


def render_text(comparison: Comparison, root, body: dict) -> str:
    c = comparison
    lines = [
        "File integrity check",
        f"  Folder:   {safe_text(root)}",
        f"  Baseline: created {body['created']}, sequence {body['sequence']}; signature verified",
        "",
    ]
    _section(lines, "ADDED ({n}) - not in the baseline",
             [f"  + {safe_text(path)}" for path in c.added])
    _section(lines, "MODIFIED ({n}) - differs from the baseline",
             [f"  ~ {safe_text(ch.path)} - {safe_text(ch.detail)}" for ch in c.modified])
    _section(lines, "DELETED ({n}) - in the baseline, now missing",
             [f"  - {safe_text(path)}" for path in c.deleted])
    _section(lines, "NOT CHECKED ({n}) - could not be examined, so nothing can be said about them",
             [f"  ? {safe_text(ch.path)} - {safe_text(ch.detail)}" for ch in c.not_checked])

    status = status_of(c)
    if status == "changes":
        lines.append(
            f"Result: CHANGES FOUND - {len(c.added)} added, {len(c.modified)} modified, "
            f"{len(c.deleted)} deleted, {len(c.not_checked)} not checked, "
            f"{c.unchanged} unchanged."
        )
    elif status == "incomplete":
        lines.append(
            f"Result: INCOMPLETE - {len(c.not_checked)} could not be checked; "
            f"{c.unchanged} unchanged."
        )
    else:
        lines.append(f"Result: CLEAN - {c.unchanged} files checked, no differences.")
    return "\n".join(lines)


def render_json(comparison: Comparison, body: dict, exit_code: int) -> str:
    c = comparison
    payload = {
        "status": status_of(c),
        "exit_code": exit_code,
        "baseline": {"created": body["created"], "sequence": body["sequence"]},
        "summary": {
            "added": len(c.added),
            "modified": len(c.modified),
            "deleted": len(c.deleted),
            "not_checked": len(c.not_checked),
            "unchanged": c.unchanged,
        },
        "added": list(c.added),
        "modified": [{"path": ch.path, "detail": ch.detail} for ch in c.modified],
        "deleted": list(c.deleted),
        "not_checked": [{"path": ch.path, "reason": ch.detail} for ch in c.not_checked],
    }
    # ensure_ascii=True escapes every odd character, so the output is plain
    # ASCII that no terminal can misinterpret.
    return json.dumps(payload, indent=2, ensure_ascii=True)


def render_error_json(status: str, message: str, exit_code: int = 2) -> str:
    return json.dumps(
        {"status": status, "exit_code": exit_code, "message": message}, ensure_ascii=True
    )


def render_update_preview(comparison: Comparison, root, body: dict) -> str:
    """The screen a person reviews before accepting an update.

    Not-checked paths never appear here: the update command refuses to run
    when any exist, so only added, modified and deleted need showing.
    """
    c = comparison
    lines = [
        "Baseline update - review every difference before accepting",
        f"  Folder:   {safe_text(root)}",
        f"  Baseline: created {body['created']}, sequence {body['sequence']}; signature verified",
        "",
    ]
    _section(lines, "ADDED ({n}) - not in the baseline",
             [f"  + {safe_text(path)}" for path in c.added])
    _section(lines, "MODIFIED ({n}) - differs from the baseline",
             [f"  ~ {safe_text(ch.path)} - {safe_text(ch.detail)}" for ch in c.modified])
    _section(lines, "DELETED ({n}) - in the baseline, now missing",
             [f"  - {safe_text(path)}" for path in c.deleted])
    lines.append(
        f"If accepted, these become the new normal: {len(c.added)} added, "
        f"{len(c.modified)} modified, {len(c.deleted)} deleted; "
        f"{c.unchanged} unchanged."
    )
    return "\n".join(lines)
