#!/usr/bin/env python3
"""Shared working memory for Hermes Brain agents.

Store one compact, redacted JSON record per task under work/working.
Replace records atomically and keep each within 4 KB. Treat summaries
as reference data only. The event ledger retains task history."""
import argparse
import datetime as dt
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

SCRIPT = Path(__file__).resolve()
DEFAULT_ROOT = SCRIPT.parents[2]
SCHEMA = "working-memory/v1"
MAX_BYTES = 4096
VALID_STATUS = ("in_progress", "interrupted", "blocked")
VALID_AGENTS = ("coordinator", "hermes", "antigravity", "opencode", "codex", "claude", "cursor", "generic")
LAST_APPS = frozenset({"hermes", "antigravity", "opencode", "codex", "claude", "cursor", "generic"})
SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$")
WIN_RESERVED = frozenset({
    "con", "prn", "aux", "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
})
TOOL_GARBAGE = ("<｜dsml｜", "<tool_call>", "</invoke>")

REDACTED = "[REDACTED]"
_SECRET_WORDS = frozenset({
    "password", "passwd", "passphrase", "secret", "token",
    "credential", "credentials", "authorization", "cookie", "jwt",
})
_SECRET_PAIRS = frozenset({
    "apikey", "secretkey", "privatekey", "accesskey", "authkey",
    "authtoken", "accesstoken", "refreshtoken",
})
_NAME_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-")
_DELIMITER = re.compile(r"[:=]")
_CAMEL = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z0-9]+|[A-Z]+")
_MAX_KEY_LEN = 64
_MAX_VALUE_SCAN = 20000
_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN[ A-Z0-9]*PRIVATE KEY-----[\s\S]*?-----END[ A-Z0-9]*PRIVATE KEY-----"),
    re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    re.compile(r"\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}", re.IGNORECASE),
    re.compile(r"\bsk-[A-Za-z0-9_-]{6,}"),
    re.compile(r"\b(?:gh[pousr]_|github_pat_|glpat-|xox[baprs]-|AIza)[A-Za-z0-9_-]{12,}"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b\d{6,12}:[A-Za-z0-9_-]{20,}\b"),
)
_DRAFT_TASK_RE = re.compile(r"(?im)^(?:task_id|task)\s*:\s*([a-z0-9][a-z0-9-]{0,63})\s*$")


class WorkingError(Exception):
    def __init__(self, message, exit_code=2):
        super().__init__(message)
        self.exit_code = exit_code


def _is_secret_name(name):
    tokens = []
    for chunk in re.split(r"[_.\-]+", name):
        parts = _CAMEL.findall(chunk) or [chunk]
        tokens.extend(part.casefold() for part in parts if part)
    for index, token in enumerate(tokens):
        if token in _SECRET_WORDS:
            return True
        if index + 1 < len(tokens) and token + tokens[index + 1] in _SECRET_PAIRS:
            return True
    return False


def _value_end(text, start):
    size = len(text)
    if start >= size:
        return start
    first = text[start]
    if first in "\"'":
        index = start + 1
        while index < size:
            char = text[index]
            if char == "\\":
                index += 2
                continue
            if char == first or char == "\n":
                return index + 1 if char == first else index
            index += 1
        return size
    if first in "{[":
        closing = "}" if first == "{" else "]"
        depth = 0
        index = start
        limit = min(size, start + _MAX_VALUE_SCAN)
        while index < limit:
            char = text[index]
            if char in "\"'":
                index += 1
                while index < limit and text[index] != char:
                    index += 2 if text[index] == "\\" else 1
            elif char == first:
                depth += 1
            elif char == closing:
                depth -= 1
                if depth == 0:
                    return index + 1
            index += 1
        return limit
    index = start
    while index < size and text[index] not in " \t\r\n,;":
        index += 1
    return index


def _redact_assignments(text):
    if not text or (":" not in text and "=" not in text):
        return text
    pieces = []
    cursor = 0
    for match in _DELIMITER.finditer(text):
        index = match.start()
        if index < cursor:
            continue
        back = index - 1
        while back >= cursor and text[back] in " \t":
            back -= 1
        quoted = back >= cursor and text[back] in "\"'"
        if quoted:
            back -= 1
        key_end = back + 1
        start = key_end
        while start > cursor and text[start - 1] in _NAME_CHARS and key_end - start < _MAX_KEY_LEN:
            start -= 1
        if start == key_end or (start > cursor and text[start - 1] in _NAME_CHARS):
            continue
        name = text[start:key_end]
        if not (name[0].isalpha() or name[0] == "_") or not _is_secret_name(name):
            continue
        forward = index + 1
        if forward < len(text) and text[forward] in "=:":
            forward += 1
        while forward < len(text) and text[forward] in " \t\r\n":
            forward += 1
        if text.startswith(REDACTED, forward):
            continue
        end = _value_end(text, forward)
        span_start = start - 1 if quoted and start > cursor else start
        pieces.append(text[cursor:span_start])
        pieces.append(REDACTED)
        cursor = end
    if not pieces:
        return text
    pieces.append(text[cursor:])
    return "".join(pieces)


def redact(value):
    """Redact in linear time before building the record and again before writing."""
    text = "" if value is None else str(value)
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub(REDACTED, text)
    return _redact_assignments(text)


def _clip(text, limit):
    cleaned = " ".join(redact(text).split())
    lowered = cleaned.casefold()
    for tag in TOOL_GARBAGE:
        if tag in lowered:
            idx = lowered.find(tag)
            cleaned = cleaned[:idx].rstrip()
            lowered = cleaned.casefold()
    if limit <= 0 or len(cleaned) <= limit:
        return cleaned
    if limit == 1:
        return "…"
    return cleaned[:limit - 1].rstrip() + "…"


def _is_reparse_or_link(path):
    try:
        if path.is_symlink():
            return True
        if getattr(path, "is_junction", lambda: False)():
            return True
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            return True
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400):
            return True
    except OSError:
        return False
    return False


def _validate_root(root):
    p = Path(root)
    if not p.is_absolute():
        raise WorkingError(f"refuse: root path must be absolute: {root}", exit_code=3)
    if _is_reparse_or_link(p):
        raise WorkingError(f"refuse: root is a symlink or junction: {root}", exit_code=3)
    try:
        resolved = p.resolve(strict=True)
    except OSError as exc:
        raise WorkingError(f"refuse: missing root directory: {root}", exit_code=3) from exc
    if resolved != p or not resolved.is_dir():
        raise WorkingError(f"refuse: invalid root directory: {root}", exit_code=3)
    return resolved


def _safe_dir(root, parts, create=False):
    cur = root
    for part in parts:
        cur = cur / part
        if cur.exists() or _is_reparse_or_link(cur):
            if _is_reparse_or_link(cur):
                raise WorkingError(f"refuse: symlink or junction: {cur}", exit_code=3)
            if not cur.is_dir():
                raise WorkingError(f"refuse: expected a directory: {cur}", exit_code=3)
            if cur.resolve() != cur:
                raise WorkingError(f"refuse: path escapes root: {cur}", exit_code=3)
        elif create:
            cur.mkdir(exist_ok=False)
        else:
            return None
    return cur


def _safe_file(path, root):
    if _is_reparse_or_link(path):
        raise WorkingError(f"refuse: file is a symlink or junction: {path}", exit_code=3)
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise WorkingError(f"refuse: expected a regular file with one link: {path}", exit_code=3)
    resolved = path.resolve(strict=True)
    resolved.relative_to(root)
    return resolved


def validate_task_id(task_id, allow_last=False):
    value = (task_id or "").strip()
    if allow_last and value.startswith("_last-"):
        app = value[6:]
        if app in LAST_APPS:
            return value
    if not SLUG_RE.fullmatch(value) or value in WIN_RESERVED:
        raise WorkingError(
            f"Invalid task ID: {task_id!r} (use 1 to 64 lowercase ASCII letters, digits or hyphens).",
            exit_code=2,
        )
    return value


def _merge_list(existing, replace_items, add_items, max_items, item_limit):
    if isinstance(replace_items, str):
        replace_items = [replace_items]
    if isinstance(add_items, str):
        add_items = [add_items]
    if replace_items is not None:
        base = []
        for item in replace_items:
            text = _clip(item, item_limit)
            if text and text not in base:
                base.append(text)
    else:
        base = [_clip(item, item_limit) for item in (existing or []) if _clip(item, item_limit)]
    for item in (add_items or []):
        text = _clip(item, item_limit)
        if text and text not in base:
            base.append(text)
    return base[-max_items:]


def _encode_within_limit(record):
    """Keep serialized JSON within MAX_BYTES after the second redaction pass."""
    def _dump(rec):
        raw = json.dumps(rec, ensure_ascii=False, indent=2) + "\n"
        # Redact the final JSON string again.
        clean = redact(raw)
        return clean.encode("utf-8")

    rec = dict(record)
    data = _dump(rec)
    if len(data) <= MAX_BYTES:
        return data

    # Shorten the longest fields first when over 4 KB.
    for open_lim, next_lim, goal_lim, list_cap in (
        (320, 180, 160, 4),
        (200, 140, 120, 3),
        (120, 100, 90, 2),
        (80, 80, 70, 1),
    ):
        rec["open_state"] = _clip(rec.get("open_state", ""), open_lim)
        rec["next_step"] = _clip(rec.get("next_step", ""), next_lim)
        rec["goal"] = _clip(rec.get("goal", ""), goal_lim)
        for key in ("done_steps", "tried_failed", "files_touched", "warnings", "decisions"):
            items = rec.get(key) or []
            rec[key] = [_clip(x, 90) for x in items[-list_cap:]]
        data = _dump(rec)
        if len(data) <= MAX_BYTES:
            return data

    rec["done_steps"] = []
    rec["tried_failed"] = []
    rec["files_touched"] = []
    rec["warnings"] = []
    rec["decisions"] = []
    rec["open_state"] = _clip(rec.get("open_state", ""), 60)
    data = _dump(rec)
    if len(data) > MAX_BYTES:
        raise WorkingError("Cannot fit the record within 4 KB.", exit_code=2)
    return data


def _atomic_write(path, data):
    fd, tmp_name = tempfile.mkstemp(prefix=".working-", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


def load_task(root, task_id, allow_last=True):
    root = _validate_root(root)
    tid = validate_task_id(task_id, allow_last=allow_last)
    wdir = _safe_dir(root, ("work", "working"), create=False)
    if wdir is None:
        return None
    target = wdir / f"{tid}.json"
    if not target.exists():
        return None
    _safe_file(target, root)
    if target.stat().st_size > MAX_BYTES * 2:
        raise WorkingError(f"File too large: {target.name}", exit_code=2)
    return json.loads(target.read_text(encoding="utf-8"))


def list_tasks(root):
    root = _validate_root(root)
    wdir = _safe_dir(root, ("work", "working"), create=False)
    if wdir is None:
        return []
    items = []
    for path in sorted(wdir.glob("*.json")):
        try:
            _safe_file(path, root)
            if path.stat().st_size > MAX_BYTES * 2:
                continue
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("task_id"):
                items.append(data)
        except Exception:
            continue
    items.sort(key=lambda r: (r.get("task_id", "").startswith("_last-"), -(dt.datetime.fromisoformat(r["updated_at"]).timestamp() if r.get("updated_at") else 0)))
    return items


def save_task(
    root,
    task_id,
    *,
    project=None,
    status=None,
    agent=None,
    goal=None,
    open_state=None,
    next_step=None,
    done_steps=None,
    add_done=None,
    tried_failed=None,
    add_failed=None,
    files_touched=None,
    add_file=None,
    warnings=None,
    add_warning=None,
    add_decision=None,
    reset_fields=False,
    allow_last=False,
):
    root = _validate_root(root)
    tid = validate_task_id(task_id, allow_last=allow_last)
    existing = load_task(root, tid, allow_last=allow_last) or {}

    new_status = status or existing.get("status") or "in_progress"
    if new_status not in VALID_STATUS:
        raise WorkingError(f"Invalid status: {new_status}", exit_code=2)
    new_agent = (agent or existing.get("agent") or "coordinator").strip().lower()
    if new_agent not in VALID_AGENTS:
        new_agent = "generic"

    rev = int(existing.get("rev") or 0) + 1
    if reset_fields and tid.startswith("_last-"):
        existing = {}
    now = dt.datetime.now().astimezone().isoformat(timespec="seconds")

    record = {
        "schema": SCHEMA,
        "task_id": tid,
        "project": _clip(project if project is not None else existing.get("project", ""), 80),
        "status": new_status,
        "agent": new_agent,
        "updated_at": now,
        "rev": rev,
        "goal": _clip(goal if goal is not None else existing.get("goal", ""), 220),
        "done_steps": _merge_list(existing.get("done_steps"), done_steps, add_done, 5, 140),
        "open_state": _clip(open_state if open_state is not None else existing.get("open_state", ""), 500),
        "tried_failed": _merge_list(existing.get("tried_failed"), tried_failed, add_failed, 5, 160),
        "files_touched": _merge_list(existing.get("files_touched"), files_touched, add_file, 10, 140),
        "next_step": _clip(next_step if next_step is not None else existing.get("next_step", ""), 260),
        "warnings": _merge_list(existing.get("warnings"), warnings, add_warning, 4, 160),
        "decisions": _merge_list(existing.get("decisions"), None, add_decision, 4, 160),
    }

    wdir = _safe_dir(root, ("work", "working"), create=True)
    target = wdir / f"{tid}.json"
    if target.exists():
        _safe_file(target, root)
    data = _encode_within_limit(record)
    _atomic_write(target, data)
    return record, target


def _draft_matches_task(path, task_id):
    """Require an exact task_id or task match in the first 20 lines of draft front matter."""
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            head = "".join(handle.readline() for _ in range(25))
    except OSError:
        return False
    for match in _DRAFT_TASK_RE.finditer(head):
        if match.group(1).strip() == task_id:
            return True
    return False


def clear_task(root, task_id, dry_run=False, allow_last=True):
    """Remove only this task's working memory and matching auto drafts. Preserve events, NOW.md, notes and other tasks.    """
    root = _validate_root(root)
    tid = validate_task_id(task_id, allow_last=allow_last)
    removed_working = []
    removed_drafts = []

    wdir = _safe_dir(root, ("work", "working"), create=False)
    if wdir is not None:
        target = wdir / f"{tid}.json"
        if target.exists():
            _safe_file(target, root)
            rel = target.relative_to(root).as_posix()
            if not dry_run:
                target.unlink()
            removed_working.append(rel)

    if not tid.startswith("_last-"):
        adir = _safe_dir(root, ("work", "manual", "auto"), create=False)
        if adir is not None:
            for draft in sorted(adir.glob("*.md")):
                try:
                    _safe_file(draft, root)
                except WorkingError:
                    continue
                if _draft_matches_task(draft, tid):
                    rel = draft.relative_to(root).as_posix()
                    if not dry_run:
                        draft.unlink()
                    removed_drafts.append(rel)

    return {
        "task_id": tid,
        "dry_run": bool(dry_run),
        "removed_working": removed_working,
        "removed_drafts": removed_drafts,
    }


_LABELS = {
    "goal": ("mục tiêu", "goal"),
    "done_steps": ("đã làm", "đã xong", "đã hoàn thành", "done"),
    "tried_failed": ("lỗi", "đã thử lỗi", "failed"),
    "decisions": ("quyết định", "decision"),
    "open_state": ("đang làm", "dở dang", "tiến độ", "progress"),
    "next_step": ("tiếp", "bước tiếp theo", "next step"),
}
_KEYS = {label: key for key, labels in _LABELS.items() for label in (*labels, key)}
_REPORT = re.compile(
    r"^(?:(?:mình|tôi|chúng ta) )?"
    r"(?P<verb>mục tiêu là|đã quyết định|đã thống nhất|đã chốt|đã thử nhưng|"
    r"gặp lỗi|bị lỗi|đã hoàn thành|đã làm xong|đã kiểm tra|đã sửa|đã cập nhật|"
    r"đã chạy|đã lưu|đang làm|đang kiểm tra|bước tiếp theo là|tiếp theo sẽ)"
    r"\s+\S", re.I)


def parse_handoff(summary):
    """Accept explicit fields or plain prose. Never treat UI JSON as a work report."""
    if not isinstance(summary, str) or not _clip(summary, 500):
        return {}
    text = summary.strip()
    fenced = re.fullmatch(r"```(?:json)?\s*(.*?)\s*```", text, re.S | re.I)
    if fenced:
        text = fenced[1].strip()
    try:
        obj = json.loads(text)
    except ValueError:
        if text.startswith("{") or (text.startswith("[") and text.endswith("]")):
            return {}
        pairs = []
        reports = []
        in_code = False
        for line in text.splitlines():
            if line.lstrip().startswith(("```", "~~~")):
                in_code = not in_code
            label, sep, value = line.lstrip(" -*#•\t").partition(":")
            key = _KEYS.get(label.strip(" *").casefold())
            if not in_code and sep and key:
                pairs.append((key, (value[2:] if value.startswith("**") else value).strip()))
            elif not in_code:
                sentence = line.strip(" -*#•\t")
                match = _REPORT.match(sentence)
                if not match or sentence.endswith("?"):
                    continue
                verb = match["verb"].casefold()
                if verb.startswith(("đã quyết", "đã thống", "đã chốt")):
                    field = "decisions"
                elif verb.startswith(("gặp", "bị", "đã thử")) or re.search(
                        r"\b(?:thất bại|chưa thành công|báo lỗi)\b", sentence, re.I):
                    field = "tried_failed"
                elif verb.startswith("đã"):
                    field = "done_steps"
                elif verb.startswith("đang"):
                    field = "open_state"
                elif verb.startswith("mục tiêu"):
                    field = "goal"
                else:
                    field = "next_step"
                reports.append((field, sentence))
        # Explicit labels take priority. Preserve surrounding prose in plain reports.
        if reports and not pairs:
            pairs = reports + [("open_state", text)]
        if not pairs:
            if text.casefold().strip(" .!") in ("ok", "okay", "thanks", "cảm ơn", "đã rõ"):
                return {}
            return {"open_state": text} if any(c.isalnum() for c in text) else {}
    else:
        if not isinstance(obj, dict) or "suggestions" in obj:
            return {}
        pairs = [(k, v) for k, v in obj.items() if k in _LABELS]
    fields = {}
    for key, value in pairs:
        if key in ("done_steps", "tried_failed", "decisions"):
            for item in value if isinstance(value, list) else [value]:
                if isinstance(item, str) and _clip(item, 160):
                    fields.setdefault(key, []).append(item.strip())
        elif isinstance(value, str) and _clip(value, 500):
            fields[key] = value.strip()
    return fields


def record_hook_stop(root, app, summary, task_id=None, outcome="end"):
    """Save a compact end-of-turn checkpoint. The calling hook can continue on failure."""
    fields = parse_handoff(summary)
    if not fields:
        return None
    clean_app = (app or "generic").strip().lower()
    if clean_app not in LAST_APPS:
        clean_app = "generic"
    tid = None
    if task_id:
        try:
            tid = validate_task_id(task_id, allow_last=False)
        except WorkingError:
            tid = None
    rolling = not tid
    if rolling:
        tid = f"_last-{clean_app}"
    # Without a task ID, only merge when an explicit goal identifies the same work.
    reset = rolling
    if rolling and fields.get("goal"):
        previous = load_task(root, tid) or {}
        reset = previous.get("goal") != _clip(fields["goal"], 220)
    status = "interrupted" if outcome in ("interrupted", "failed") else "in_progress"
    return save_task(
        root,
        tid,
        status=status,
        agent=clean_app,
        reset_fields=reset,
        goal=fields.get("goal"),
        open_state=fields.get("open_state"),
        next_step=fields.get("next_step"),
        add_done=fields.get("done_steps"),
        add_failed=fields.get("tried_failed"),
        add_decision=fields.get("decisions"),
        allow_last=True,
    )


def render_summary(root, task_id=None, budget=1500):
    """Build a read-only startup summary. Treat content as reference data only."""
    try:
        root = _validate_root(root)
    except WorkingError:
        return ""
    if task_id:
        item = load_task(root, task_id, allow_last=True)
        items = [item] if item else []
    else:
        items = list_tasks(root)
    if not items:
        return ""
    lines = []
    for item in items:
        tid = item.get("task_id", "?")
        status = item.get("status", "in_progress")
        rev = item.get("rev", 1)
        agent = item.get("agent", "?")
        proj = item.get("project") or ""
        head = f"- {tid} [{status} · rev={rev} · {agent}" + (f" · {proj}" if proj else "") + "]"
        state = item.get("open_state")
        if state and not parse_handoff(state):
            state = ""
            if tid.startswith("_last-") and not any(item.get(k) for k in _LABELS if k != "open_state"):
                continue
        parts = [head]
        if item.get("goal"):
            parts.append(f"  Goal: {_clip(item['goal'], 120)}")
        if state:
            parts.append(f"  In progress: {_clip(state, 180)}")
        for key, label in (("done_steps", "Completed"), ("decisions", "Decisions")):
            if item.get(key):
                parts.append(f"  {label}: {_clip('; '.join(item[key]), 160)}")
        if item.get("tried_failed"):
            parts.append(f"  Failed attempts: {_clip('; '.join(item['tried_failed']), 160)}")
        if item.get("next_step"):
            parts.append(f"  Next: {_clip(item['next_step'], 160)}")
        lines.append("\n".join(parts))
    text = "\n".join(lines)
    if budget and len(text) > budget:
        text = text[: max(1, budget - 1)].rstrip() + "…"
    return redact(text)


def prune_report(root, stale_days=14):
    """List working files older than stale_days without writing."""
    root = _validate_root(root)
    now = dt.datetime.now(dt.timezone.utc)
    cutoff = now - dt.timedelta(days=max(1, int(stale_days)))
    stale = []
    items = list_tasks(root)
    for item in items:
        ts_raw = item.get("updated_at") or ""
        try:
            ts = dt.datetime.fromisoformat(ts_raw)
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=dt.timezone.utc)
        except ValueError:
            ts = None
        if ts is None or ts < cutoff:
            age_days = None if ts is None else int((now - ts.astimezone(dt.timezone.utc)).total_seconds() // 86400)
            stale.append({
                "task_id": item.get("task_id"),
                "status": item.get("status"),
                "updated_at": ts_raw,
                "age_days": age_days,
            })
    return {"stale_days": int(stale_days), "total": len(items), "stale": stale}


def _ledger_latest_rev(root, task_id):
    events_dir = root / "work" / "events"
    if not events_dir.is_dir():
        return 0
    best = 0
    for path in events_dir.rglob(f"{task_id}.*.json"):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if data.get("id") == task_id:
                best = max(best, int(data.get("revision") or 0))
        except Exception:
            continue
    return best


def complete_task(root, task_id, *, lesson, evidence, next_step=None, check=None,
                  project=None, goal=None, plan=None, why=None, owner=None,
                  files=None, risks=None, milestone=False):
    """Save a done checkpoint via ledger.py before cleaning working memory and auto drafts."""
    root = _validate_root(root)
    tid = validate_task_id(task_id, allow_last=False)
    working_rec = load_task(root, tid, allow_last=False) or {}
    ledger_script = root / "tools" / "continuity" / "ledger.py"
    if not ledger_script.is_file():
        raise WorkingError("Cannot save a done checkpoint without tools/continuity/ledger.py.", exit_code=2)
    _safe_file(ledger_script, root)

    rev = _ledger_latest_rev(root, tid)
    cmd = [
        sys.executable, "-I", "-B", "-X", "utf8", str(ledger_script),
        "save", f"--id={tid}", "--status=done", f"--lesson={lesson}",
    ]
    if rev > 0:
        cmd.append(f"--expect={rev}")
    else:
        # Use working memory or arguments for tasks missing from the ledger.
        proj_val = project or working_rec.get("project") or "chung"
        goal_val = goal or working_rec.get("goal") or working_rec.get("open_state") or f"Complete {tid}"
        plan_val = plan or ("; ".join(working_rec.get("done_steps") or []) or "Implementation and verification")
        why_val = why or "Consolidate completion evidence from working memory."
        check_val = check or "Completion evidence checked."
        next_val = next_step or "Closed. No further steps."
        cmd.extend([
            f"--project={proj_val}",
            f"--goal={goal_val}",
            f"--plan={plan_val}",
            f"--why={why_val}",
            f"--next={next_val}",
            f"--check={check_val}",
        ])
    if evidence:
        cmd.append(f"--evidence={evidence}")
    if rev > 0 and next_step:
        cmd.append(f"--next={next_step}")
    if rev > 0 and check:
        cmd.append(f"--check={check}")
    if owner:
        cmd.append(f"--owner={owner}")
    if files is None and working_rec.get("files_touched"):
        files = ";".join(working_rec["files_touched"])
    if files:
        cmd.append(f"--files={files}")
    if risks:
        cmd.append(f"--risks={risks}")
    if milestone:
        cmd.append("--milestone")

    proc = subprocess.run(
        cmd,
        cwd=str(root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout or f"ledger exit {proc.returncode}").strip()
        raise WorkingError(f"Ledger update failed. Working memory retained: {msg}", exit_code=proc.returncode)

    cleared = clear_task(root, tid, dry_run=False, allow_last=False)
    return {
        "task_id": tid,
        "ledger_output": proc.stdout.strip(),
        "cleared": cleared,
    }


def _split_multi(values):
    if values is None:
        return None
    out = []
    for raw in values:
        for part in str(raw).split(";"):
            part = part.strip()
            if part:
                out.append(part)
    return out


def build_parser():
    parser = argparse.ArgumentParser(description="Hermes Brain working memory.")
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT, help="Absolute path to the Hermes Brain repository root.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_save = sub.add_parser("save", help="Create or update local working memory (up to 4 KB).")
    p_save.add_argument("--task", required=True)
    p_save.add_argument("--project")
    p_save.add_argument("--status", choices=VALID_STATUS)
    p_save.add_argument("--agent", choices=VALID_AGENTS)
    p_save.add_argument("--goal")
    p_save.add_argument("--open-state", dest="open_state")
    p_save.add_argument("--next-step", dest="next_step")
    p_save.add_argument("--done-steps", dest="done_steps", action="append")
    p_save.add_argument("--add-done", dest="add_done", action="append")
    p_save.add_argument("--tried-failed", dest="tried_failed", action="append")
    p_save.add_argument("--add-failed", dest="add_failed", action="append")
    p_save.add_argument("--files-touched", dest="files_touched", action="append")
    p_save.add_argument("--add-file", dest="add_file", action="append")
    p_save.add_argument("--warnings", action="append")
    p_save.add_argument("--add-warning", dest="add_warning", action="append")
    p_save.add_argument("--add-decision", action="append")
    p_save.add_argument("--allow-last", action="store_true")
    p_save.add_argument("--json", action="store_true", dest="as_json")

    p_show = sub.add_parser("show", help="Summarize unfinished tasks.")
    p_show.add_argument("--task")
    p_show.add_argument("--budget", type=int, default=1500)
    p_show.add_argument("--json", action="store_true", dest="as_json")

    p_clear = sub.add_parser("clear", help="Remove working memory and drafts for this task_id.")
    p_clear.add_argument("--task", required=True)
    p_clear.add_argument("--dry-run", action="store_true")
    p_clear.add_argument("--json", action="store_true", dest="as_json")

    p_comp = sub.add_parser("complete", help="Record completion in the ledger and clean up working memory and drafts.")
    p_comp.add_argument("--task", required=True)
    p_comp.add_argument("--lesson", required=True)
    p_comp.add_argument("--evidence", required=True)
    p_comp.add_argument("--next-step", dest="next_step")
    p_comp.add_argument("--check")
    p_comp.add_argument("--project")
    p_comp.add_argument("--goal")
    p_comp.add_argument("--plan")
    p_comp.add_argument("--why")
    p_comp.add_argument("--owner")
    p_comp.add_argument("--files")
    p_comp.add_argument("--risks")
    p_comp.add_argument("--milestone", action="store_true")
    p_comp.add_argument("--json", action="store_true", dest="as_json")

    p_prune = sub.add_parser("prune", help="Report unfinished tasks older than stale-days without writing.")
    p_prune.add_argument("--stale-days", type=int, default=14)
    p_prune.add_argument("--json", action="store_true", dest="as_json")

    return parser


def main(argv=None):
    sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    sys.stderr.reconfigure(encoding="utf-8", newline="\n")
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "save":
            rec, path = save_task(
                args.root,
                args.task,
                project=args.project,
                status=args.status,
                agent=args.agent,
                goal=args.goal,
                open_state=args.open_state,
                next_step=args.next_step,
                done_steps=_split_multi(args.done_steps),
                add_done=_split_multi(args.add_done),
                tried_failed=_split_multi(args.tried_failed),
                add_failed=_split_multi(args.add_failed),
                files_touched=_split_multi(args.files_touched),
                add_file=_split_multi(args.add_file),
                warnings=_split_multi(args.warnings),
                add_warning=_split_multi(args.add_warning),
                add_decision=_split_multi(args.add_decision),
                allow_last=args.allow_last,
            )
            if args.as_json:
                print(json.dumps({"ok": True, "path": str(path), "record": rec}, ensure_ascii=False))
            else:
                print(f"working: {rec['task_id']} rev={rec['rev']} ({rec['status']})")
        elif args.command == "show":
            if args.as_json:
                items = [load_task(args.root, args.task)] if args.task else list_tasks(args.root)
                items = [x for x in items if x]
                print(json.dumps({"ok": True, "count": len(items), "items": items}, ensure_ascii=False))
            else:
                text = render_summary(args.root, task_id=args.task, budget=args.budget)
                print(text or "No unfinished tasks in work/working/.")
        elif args.command == "clear":
            res = clear_task(args.root, args.task, dry_run=args.dry_run)
            if args.as_json:
                print(json.dumps({"ok": True, **res}, ensure_ascii=False))
            else:
                total = len(res["removed_working"]) + len(res["removed_drafts"])
                tag = "DRY-RUN clear" if args.dry_run else "cleared"
                print(f"{tag}: {res['task_id']} ({total} files)")
        elif args.command == "complete":
            res = complete_task(
                args.root,
                args.task,
                lesson=args.lesson,
                evidence=args.evidence,
                next_step=args.next_step,
                check=args.check,
                project=args.project,
                goal=args.goal,
                plan=args.plan,
                why=args.why,
                owner=args.owner,
                files=args.files,
                risks=args.risks,
                milestone=args.milestone,
            )
            if args.as_json:
                print(json.dumps({"ok": True, **res}, ensure_ascii=False))
            else:
                c = res["cleared"]
                n = len(c["removed_working"]) + len(c["removed_drafts"])
                print(f"completed: {res['task_id']} ({res['ledger_output']}) · cleared={n}")
        elif args.command == "prune":
            res = prune_report(args.root, stale_days=args.stale_days)
            if args.as_json:
                print(json.dumps({"ok": True, **res}, ensure_ascii=False))
            else:
                print(f"working total={res['total']} stale(>{res['stale_days']}d)={len(res['stale'])}")
                for item in res["stale"]:
                    print(f"- {item['task_id']} ({item['status']}, updated={item['updated_at']}, age={item['age_days']}d)")
        return 0
    except WorkingError as exc:
        print(str(exc), file=sys.stderr)
        return exc.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
