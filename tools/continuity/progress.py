"""Shared local Hermes Brain progress journal. Only allowlisted metadata goes to disk.

For custom shell steps, an optional first line '# hermes-step inventory next=total'
identifies the operation before it runs. Emit one JSON object on stdout, e.g.
{"file_count": 4, "largest": "example.md", "largest_bytes": 120, "next": "total"}.
Neither the command nor the unfiltered output is stored.
"""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import time
from contextlib import closing

APPS = ("codex", "claude", "antigravity", "cursor", "opencode", "hermes", "generic")
EVENTS = {"UserPromptSubmit": "start", "PreToolUse": "before",
          "PostToolUse": "after", "PreCompact": "compact",
          "PostToolUseFailure": "after", "Stop": "stop", "Interrupt": "interrupt"}
TOOLS = {"Bash": "shell", "exec_command": "shell", "shell": "shell",
         "apply_patch": "patch", "write_stdin": "stdin", "Read": "read",
         "update_plan": "plan", "Write": "write", "Edit": "edit",
         "WebSearch": "research", "WebFetch": "research", "bash": "shell",
         "read": "read", "write": "write", "edit": "edit"}
LIMIT = 20_000
RETENTION_SECONDS = 7 * 86400
SENSITIVE = re.compile(
    r"(?i)password|passwd|secret|credential|bearer|token|api[ _-]?key|private[ _-]?key|"
    r"authorization|cookie|\.env\b|auth\.json|\.pem\b|\.pfx\b|id_rsa|"
    r"(?:sk|ghp|github_pat|xoxb)[_-]|[a-z0-9_=-]{32,}|\d{9,}|@|://|[A-Z]:[\\/]")
TASK = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?")
ERRORS = (
    (r"permission denied|access is denied|EACCES|WinError 5\b", "permission denied"),
    (r"no space left|ENOSPC|disk full", "disk full"),
    (r"no such file|not found|ENOENT|FileNotFoundError", "not found"),
    (r"timed? ?out|ETIMEDOUT", "timeout"),
    (r"out of memory|MemoryError", "out of memory"),
    (r"rate limit|quota exceeded|HTTP 429", "rate limited"),
    (r"connection refused|ECONNREFUSED", "connection refused"),
    (r"SyntaxError|syntax error", "syntax error"),
    (r"AssertionError", "unexpected test result"),
)


def _label(value, limit=80):
    if not isinstance(value, str) or len(value) > 300 or SENSITIVE.search(value):
        return ""
    value = " ".join(value.split())
    if not re.fullmatch(r"[\w .,:()–—+-]+", value):
        return ""
    return value[:limit]


def _relative(cwd, value):
    if not isinstance(value, str) or len(value) > 400:
        return ""
    value = value.replace("\\", "/")
    if value.startswith("//") or ".." in value.split("/"):
        return ""
    if os.path.isabs(value):
        try:
            value = os.path.relpath(value, cwd).replace("\\", "/")
        except ValueError:
            return ""
    if len(value) > 140 or any(p.startswith(".") or not _label(p) or ":" in p
                               for p in value.split("/")):
        return ""
    return value


def _error(response):
    if isinstance(response, dict):
        code = response.get("exit_code")
        message = " ".join(v[:3000] for k in ("error", "stderr", "output", "message")
                           if isinstance((v := response.get(k)), str))
    else:
        message = response[:3000] if isinstance(response, str) else ""
        match = re.match(r"^(?:Process exited with code |Exit code: )(-?\d+)\b", message)
        code = match[1] if match else None
    prefix = f"exit={code} " if type(code) is int or (
        isinstance(code, str) and re.fullmatch(r"-?\d{1,6}", code)) else ""
    category = next((v for pattern, v in ERRORS if re.search(pattern, message, re.I)), "")
    return (prefix + category).strip() or "tool error"


# Only fixed categories survive prompt classification. Never retain an excerpt.
ACTIVITIES = {
    "inventory": ("File statistics", r"thống kê|đếm (?:số )?(?:tệp|file)|file count|count (?:the )?(?:markdown )?files"),
    "smallest": ("Find the smallest file", r"nhỏ nhất|smallest file"),
    "check": ("Verification code", r"mã đối chứng|verification code"),
    "average": ("Calculate average size", r"(?:dung lượng|kích thước) trung bình|average (?:file )?size"),
    "largest": ("Find the largest file", r"lớn nhất|largest file"),
    "total": ("Calculate total size", r"tổng (?:dung lượng|kích thước)|total (?:size|bytes)"),
    "test": ("Run tests", r"kiểm thử|chạy test|run tests"),
    "review": ("Review changes", r"kiểm tra thay đổi|git status|review changes"),
    "build": ("Build project", r"biên dịch|build project"),
    "fix": ("Fix a bug", r"sửa lỗi|fix bug"),
    "report": ("Summarize results", r"tổng hợp|báo cáo|summarize"),
    "research": ("Research", r"nghiên cứu|research|tra cứu"),
    "document": ("Write documentation", r"soạn tài liệu|viết tài liệu|write document"),
    "analyse": ("Analyze data", r"phân tích dữ liệu|data analysis"),
    "edit": ("Edit", r"chỉnh sửa|sửa mã|edit file"),
    "verify": ("Verify", r"xác minh|verify"),
}


def _intent(prompt):
    if not isinstance(prompt, str):
        return []
    matches = [(m.start(), key) for key, (_, pattern) in ACTIVITIES.items()
               if (m := re.search(pattern, prompt[:8000], re.I))]
    return [key for _, key in sorted(matches)[:5]]


def _shell_step(cmd):
    # Classify operations without retaining paths, parameters or quoted scripts.
    if re.search(r"(?i)\bGet-ChildItem\b", cmd):
        if re.search(r"(?i)\bMeasure-Object\b[^\r\n|;]*-Sum\b", cmd):
            return "total"
        if re.search(r"(?i)\bSort-Object\b[^\r\n|;]*\bLength\b[^\r\n|;]*-Descending\b", cmd):
            return "largest"
        if re.search(r"(?i)\bSort-Object\b[^\r\n|;]*\bLength\b\s*\|\s*Select-Object\s+-First\s+1\b", cmd):
            return "smallest"
        return "inventory"
    if re.search(r"\b(?:pytest|unittest)\b", cmd):
        return "test"
    if re.search(r"\bgit (?:--no-optional-locks )?(?:status|diff)\b", cmd):
        return "review"
    return None


def _inventory_facts(response, intent, cwd=None, command=""):
    """Recognize file measurements, never persist unknown lines, paths or arbitrary codes."""
    if isinstance(response, dict):
        response = response.get("output", response.get("stdout"))
    if not isinstance(response, str) or len(response) > 8192:
        return {}
    try:
        obj = json.loads(response) if response.strip().startswith("{") else None
    except (ValueError, RecursionError):
        return {}
    if isinstance(obj, dict):
        pairs = list(obj.items())
    else:
        pairs = []
        for line in response.splitlines():
            match = re.fullmatch(r"\s*([\w -]{1,36})\s*[:=]\s*(.{1,400}?)\s*", line)
            if match:
                pairs.append(match.groups())
    found = {}
    generated = "check" in intent and isinstance(command, str) and re.search(
        r"(?i)\b(?:RandomNumberGenerator|NewGuid|New-Guid|Get-Random|RNGCryptoServiceProvider)\b", command)
    if generated:
        # Accept a standalone generated code, but never scan paths or prose for hex.
        pairs.extend(("hex", line.strip()) for line in response.splitlines()
                     if re.fullmatch(r"[a-fA-F0-9]{8}", line.strip()))
    for key, value in pairs:
        key = re.sub(r"[ _-]", "", key.lower())
        if key in ("filecount", "count", "totalfiles", "mdcount", "markdowncount", "sốtệp"):
            field = "file_count"
        elif re.fullmatch(r"(?:min|smallest)(?:file)?(?:full|relative)?(?:path|name)?|tệpnhỏnhất", key):
            field = "smallest"
        elif re.fullmatch(r"(?:min|smallest)(?:file)?(?:size|length|bytes|sizebytes)", key):
            field = "smallest_bytes"
        elif key in ("code", "hex", "checkcode", "verificationcode", "randomcode", "mãđốichứng",
                     "randomhex", "randomhex8", "hex8", "controlcode", "random", "verifycode"):
            field = "check_code"
        elif generated and re.fullmatch(
                r"(?:random|rand|verification|verify|check|control|reference|ref|proof|audit|đốichứng|mã|hex|code|8|chars?){1,6}", key):
            field = "check_code"
        else:
            continue
        if field == "check_code":
            if "check" not in intent or not re.fullmatch(r"[a-fA-F0-9]{8}", str(value)):
                continue
        elif field == "smallest":
            if "smallest" not in intent or not isinstance(value, str):
                continue
            if cwd and ("/" in value or "\\" in value):
                value = _relative(cwd, value).rsplit("/", 1)[-1]
            if not _label(value):
                continue
            if not re.fullmatch(r"[\w-]{1,60}\.(?:md|txt|csv|json|py|js|ts|log)", value, re.I):
                continue
        else:
            if not re.fullmatch(r"[0-9]{1,8}(?: bytes?)?", str(value), re.I):
                continue
            value = int(str(value).split()[0])
        if field in found and found[field] != value:
            return {}
        found[field] = value
    return found


def _facts(response, step=None):
    """Accept bounded, known result formats. Never persist raw stdout."""
    if isinstance(response, dict):
        response = response.get("stdout", response.get("output"))
    if not isinstance(response, str) or len(response) > 4096:
        return {}
    response = response.strip()
    if step in ("inventory", "total") and re.fullmatch(r"[0-9]{1,12}", response):
        return {"total_bytes" if step == "total" else "count": int(response)}
    if step == "total":
        row = re.fullmatch(r"(?i)(?:total[_ ]bytes|total|sum|tổng dung lượng)\s*[:=]\s*([0-9]{1,12})(?:\s*bytes?)?", response)
        if row:
            return {"total_bytes": int(row[1])}
    if step in ("largest", "smallest"):
        row = re.fullmatch(r"Name\s+Length\s+-+\s+-+\s+([\w.-]+)\s+([0-9]{1,12})", response)
        if row:
            response = json.dumps({step: row[1], step + "_bytes": int(row[2])})
    if step == "total":
        row = re.fullmatch(r"Count\s+Sum\s+-+\s+-+\s+([0-9]{1,8})\s+([0-9]{1,12})", response)
        if row:
            return {"file_count": int(row[1]), "total_bytes": int(row[2])}
    if step == "test":
        match = re.search(r"(?m)^Ran (\d{1,7}) tests? in [0-9.]+s\s+OK\r?$", response)
        if match:
            return {"passed": int(match[1])}
        match = re.fullmatch(r"=*\s*([0-9]{1,7}) passed(?:, ([0-9]{1,7}) skipped)? in [0-9.]+s\s*=*", response.split("\n")[-1])
        if match:
            return {"passed": int(match[1]), "skipped": int(match[2] or 0)}
    if not response.startswith("{"):
        return {}
    try:
        obj = json.loads(response)
    except (ValueError, RecursionError):
        return {}
    numbers = ("count", "file_count", "bytes", "largest_bytes", "smallest_bytes", "total_bytes",
               "passed", "failed", "skipped", "warnings", "errors",
               "sources", "pages", "words", "rows", "columns", "changed_files")
    if not isinstance(obj, dict):
        return {}
    if step in ("largest", "smallest") and obj.keys() == {"Name", "Length"}:
        obj = {step: obj["Name"], step + "_bytes": obj["Length"]}
    if step == "total" and obj.keys() == {"Count", "Sum"}:
        obj = {"file_count": obj["Count"], "total_bytes": obj["Sum"]}
    if step == "total" and obj.keys() in ({"Sum"}, {"TotalBytes"}, {"totalBytes"}):
        obj = {"total_bytes": next(iter(obj.values()))}
    if obj.keys() - set(numbers) - {"largest", "smallest", "sha256", "check_code", "next"}:
        return {}
    facts = {}
    for k in numbers:
        value = obj.get(k)
        # PowerShell Measure-Object emits Sum as a double, including whole bytes.
        if type(value) is float and value.is_integer() and k.endswith("bytes"):
            value = int(value)
        if type(value) is int and 0 <= value < 10**13:
            facts[k] = value
    if not facts:
        return {}
    for field in ("largest", "smallest"):
        name = obj.get(field)
        if (isinstance(name, str) and _label(name) and
                re.fullmatch(r"[\w-]{1,60}\.(?:md|txt|py|js|ts|csv|json|log)", name, re.I)):
            facts[field] = name
    digest = obj.get("sha256")
    if isinstance(digest, str) and re.fullmatch(r"[a-fA-F0-9]{8}(?:[a-fA-F0-9]{56})?", digest):
        facts["sha256"] = digest[:8].lower()
    code = obj.get("check_code")
    if isinstance(code, str) and re.fullmatch(r"[a-fA-F0-9]{8}", code):
        facts["check_code"] = code
    if isinstance(obj.get("next"), str) and obj["next"] in ACTIVITIES:
        facts["next"] = obj["next"]
    return facts


def _metadata(data, tool, result):
    # Do not persist prompts, arbitrary arguments, commands, patches or error text.
    args = data.get("tool_input")
    args = args if isinstance(args, dict) else {}
    cmd = args.get("command", args.get("cmd"))
    cmd = cmd if isinstance(cmd, str) else ""
    task = data.get("task_id")
    if not task and data.get("tool_name") == "mcp__brain__brain":
        task = args.get("task")
    if not task and tool == "shell":
        ids = set(re.findall(
            r"\b(?:ledger|brain|working)\.py[\x22']?\s+(?:resume|save)\s+"
            r"(?:--(?:id|task)[= ]+)?[\x22']?([a-z0-9-]{1,64})(?=[\x22'\s;]|$)", cmd))
        if len(ids) == 1:
            task = ids.pop()
    meta = {}
    if data.get("hook_event_name") == "UserPromptSubmit":
        intent = _intent(data.get("prompt"))
        if intent:
            meta["intent"] = intent
    if data.get("hook_event_name") in ("UserPromptSubmit", "PreToolUse", "PostToolUse", "PostToolUseFailure"):
        for key in ("step", "next"):
            if isinstance(data.get(key), str) and data[key] in ACTIVITIES:
                meta[key] = data[key]
    if tool == "shell":
        # Optional first-line annotation also works when the process never returns.
        marker = re.match(r"^# hermes-step ([a-z]+)(?: next=([a-z]+))?[ \t]*\r?\n", cmd)
        if marker and marker[1] in ACTIVITIES:
            meta["step"] = marker[1]
            if marker[2] in ACTIVITIES:
                meta["next"] = marker[2]
        elif not meta.get("step") and (step := _shell_step(cmd)):
            meta["step"] = step
    if data.get("hook_event_name") == "PostToolUse" and result != "error":
        if isinstance(data.get("facts"), dict):
            facts = _facts(json.dumps(data["facts"]), meta.get("step"))
        elif tool == "shell":
            facts = _facts(data.get("tool_response"), meta.get("step"))
        else:
            facts = {}
        if facts:
            meta["facts"] = facts
    if isinstance(task, str) and TASK.fullmatch(task) and _label(task):
        meta["task"] = task
    if tool == "plan" and isinstance(args.get("plan"), list):
        for item in args["plan"][:60]:
            if not isinstance(item, dict):
                continue
            status, step = item.get("status"), _label(item.get("step"))
            if step and status in ("completed", "in_progress", "pending"):
                meta.setdefault(status, []).append(step)
        for key in ("completed", "in_progress", "pending"):
            if key in meta:
                meta[key] = meta[key][-5:] if key == "completed" else meta[key][:1]
    if tool == "patch":
        changes = re.findall(r"^\*\*\* (Add File|Update File|Move to): (.+)$", cmd, re.M)
    elif tool in ("write", "edit"):
        changes = [("Update File", args.get("file_path"))]
    else:
        changes = []
    for action, path in changes[:10]:
        clean = _relative(data["cwd"], path.strip() if isinstance(path, str) else "")
        if clean:
            meta.setdefault("files", []).append(("+" if action == "Add File" else "~") + clean)
    if result == "error":
        meta["error"] = _error(data.get("tool_response"))
    return meta


def _key(*values):
    return hashlib.sha256(json.dumps(values).encode()).hexdigest()[:24]


def _path(root, create):
    root = Path(root).resolve(strict=True)
    local = root / "work" / "local"
    for directory in (local.parent, local):
        if directory == local and create:
            directory.mkdir(exist_ok=True)
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 1024:
            raise ValueError("unsafe checkpoint directory")
    path = local / "codex-checkpoints.sqlite3"
    for suffix in ("", "-journal", "-shm", "-wal"):
        try:
            info = Path(str(path) + suffix).lstat()
        except FileNotFoundError:
            continue
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or getattr(info, "st_file_attributes", 0) & 1024):
            raise ValueError("unsafe checkpoint file")
    return path


def _scope(data):
    cwd = data.get("cwd")
    if not isinstance(cwd, str) or not os.path.isabs(cwd):
        raise ValueError("missing workspace")
    return _key(os.path.normcase(os.path.normpath(cwd)))


def _result(response):
    if isinstance(response, str):
        if response.startswith("Success. Updated the following files:"):
            return "ok"
        match = re.match(r"^(?:Process exited with code |Exit code: )(-?\d+)\b", response)
        if match:
            return "ok" if match[1] == "0" else "error"
    if isinstance(response, dict):
        if response.get("isError") is True or response.get("success") is False:
            return "error"
        code = response.get("exit_code")
        if type(code) is int:
            return "ok" if code == 0 else "error"
        if response.get("success") is True or response.get("isError") is False:
            return "ok"
    return "unknown"


def handoff(text):
    """Extract only an explicit, bounded final record. Never store a chat message."""
    if not isinstance(text, str):
        return None
    line = text.rstrip().split("\n")[-1].strip()
    if len(line) > 1024 or not line.startswith("HB1 "):
        return None
    try:
        obj = json.loads(line[4:])
    except (ValueError, RecursionError):
        return None
    if not isinstance(obj, dict) or set(obj) - {"task", "step", "next", "facts"}:
        return None
    task, step, following = obj.get("task"), obj.get("step"), obj.get("next")
    if not isinstance(task, str) or not TASK.fullmatch(task) or not _label(task):
        return None
    if not isinstance(step, str) or step not in ACTIVITIES:
        return None
    if following is not None and (not isinstance(following, str) or following not in ACTIVITIES):
        return None
    raw = obj.get("facts")
    if not isinstance(raw, dict) or "next" in raw:
        return None
    facts = _facts(json.dumps(raw))
    if not facts or set(facts) != set(raw):
        return None
    meta = {"task": task, "step": step, "facts": facts}
    if following:
        meta["next"] = following
    return meta


def record(root, data, saved=False, app="codex"):
    event = EVENTS.get(data.get("hook_event_name"))
    session = data.get("session_id")
    turn = data.get("turn_id")
    if app not in APPS or not event or not session or not turn:
        return
    if saved and event == "stop":
        event = "saved"
    scope = _scope(data)
    # Preserve existing Codex identities, isolate identical IDs from other clients.
    run = _key(scope, session, turn) if app == "codex" else _key(scope, app, session, turn)
    if event == "stop" and app in ("antigravity", "opencode"):
        final = handoff(data.get("last_assistant_message"))
        if final and data.get("task_id") in (None, "", final["task"]):
            final["app"] = app
            _store(root, scope, run, "handoff-final", "after", "handoff", "unknown", final)
    call = data.get("tool_use_id")
    tool = result = ""
    if event in ("before", "after"):
        if not call:
            return
        name = str(data.get("tool_name", ""))
        tool = "mcp" if name.startswith("mcp__") else TOOLS.get(name, "other")
        if event == "after":
            result = ("error" if data.get("hook_event_name") == "PostToolUseFailure"
                      else _result(data.get("tool_response")))
    meta = _metadata(data, tool, result)
    meta["app"] = app
    if app != "opencode" or session != turn:
        meta["session"] = _key(app, session)[:12]
    agent = data.get("agent_id") or data.get("agentId")
    if isinstance(agent, str) and agent:
        meta["agent"] = _key(app, session, agent)[:10]
    role = data.get("agent_type") or data.get("agentName")
    if isinstance(role, str) and role.lower() in ("coordinator", "implementer", "reviewer", "build", "plan", "explore", "general"):
        meta["role"] = role.lower()
    if data.get("surface") in ("desktop", "cli"):
        meta["surface"] = data["surface"]
    request = data.get("native_request")
    if app == "antigravity" and isinstance(request, str) and request.strip():
        # Correlate step indices within one request. Stop separates repeated requests.
        meta["batch"] = _key(scope, session, request)
        intent = _intent(request)
        if "inventory" in intent:
            meta["intent"] = intent
            folder = re.search(r"(?i)\b(?:trong|in)\s+(?:(?:thư mục|folder)\s+)?['\x22\x60]?([\w./\\-]{1,140})(?=\s|['\x22\x60]|$)", request)
            if folder:
                relative = _relative(data["cwd"], folder[1].rstrip("."))
                command = data.get("tool_input", {}).get("command")
                if relative and isinstance(command, str) and relative in command.replace("\\", "/"):
                    meta["folder"] = relative
            if re.search(r"(?i)\bmarkdown\b|\*\.md\b", request):
                meta["extension"] = ".md"
            if tool == "shell" and event == "after" and result != "error":
                measured = _inventory_facts(data.get("tool_response"), intent, data["cwd"],
                                            data.get("tool_input", {}).get("command"))
                if measured:
                    meta.setdefault("facts", {}).update(measured)
    response = data.get("tool_response") if event == "after" and tool == "shell" and result != "error" else None
    _store(root, scope, run, call, event, tool, result, meta, response)
    return run


def desktop_step(root, cwd, task, revision, method, code=None):
    """Separate source, never counted as native PreToolUse/PostToolUse."""
    if not TASK.fullmatch(task) or not _label(task) or not _label(method):
        return
    scope = _scope({"cwd": str(cwd)})
    run = _key(scope, "desktop-step", task, revision)
    meta = {"task": task, "method": method}
    event, result = "desktop_begin", ""
    if code is not None:
        event, result = "desktop_end", "ok" if code == 0 else "error"
        if code:
            meta["error"] = "exit=" + str(int(code))
    _store(root, scope, run, run, event, "desktop", result, meta)


def _compact(db, now):
    # Roll up only rows actually being removed, in the same transaction as the insertion.
    cutoff = now - RETENTION_SECONDS
    expired = db.execute("SELECT 1 FROM events WHERE stamp < ? LIMIT 1", (cutoff,)).fetchone()
    row = (db.execute("SELECT rowid FROM events WHERE stamp >= ? ORDER BY rowid DESC LIMIT 1 OFFSET ?",
                      (cutoff, LIMIT)) if expired else
           db.execute("SELECT rowid FROM events ORDER BY rowid DESC LIMIT 1 OFFSET ?", (LIMIT,))).fetchone()
    boundary = row[0] if row else 0
    where = "stamp < ? OR rowid <= ?"
    args = (cutoff, boundary)
    if not expired and not row:
        return
    db.execute("""CREATE TABLE IF NOT EXISTS daily_summary(
        day TEXT, app TEXT, session TEXT, task TEXT, total INTEGER, ok INTEGER, failures INTEGER,
        saved INTEGER, last_step TEXT, next_step TEXT, cleaned REAL, PRIMARY KEY(day,app,session,task))""")
    for stamp, event, result, raw in db.execute(
            "SELECT stamp,event,result,detail FROM events WHERE " + where + " ORDER BY rowid", args):
        try:
            meta = json.loads(raw or "{}")
        except (ValueError, TypeError):
            meta = {}
        if not isinstance(meta, dict):
            meta = {}
        app = meta.get("app") if meta.get("app") in APPS else "other"
        session = meta.get("session", "")
        task = meta.get("task", "")
        step, following = meta.get("step"), meta.get("next")
        db.execute("""INSERT INTO daily_summary VALUES(?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(day,app,session,task) DO UPDATE SET total=total+1,ok=ok+excluded.ok,
            failures=failures+excluded.failures,saved=saved+excluded.saved,
            last_step=coalesce(excluded.last_step,last_step),next_step=coalesce(excluded.next_step,next_step),
            cleaned=excluded.cleaned""", (
            time.strftime("%Y-%m-%d", time.localtime(stamp)), app,
            session if isinstance(session, str) and re.fullmatch("[0-9a-f]{12}", session) else "",
            task if isinstance(task, str) and TASK.fullmatch(task) and _label(task) else "",
            1, int(result == "ok"), int(result == "error"), int(event == "saved"),
            step if result == "ok" and step in ACTIVITIES else None,
            following if following in ACTIVITIES else None, now))
    db.execute("DELETE FROM events WHERE " + where, args)


def _store(root, scope, run, call, event, tool, result, meta, response=None):
    now = time.time()
    with closing(sqlite3.connect(str(_path(root, True)), timeout=1)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE IF NOT EXISTS events(
            scope TEXT, run TEXT, call TEXT, event TEXT, tool TEXT, result TEXT,
            stamp REAL, detail TEXT, UNIQUE(run,call,event))""")
        if "detail" not in {col[1] for col in db.execute("PRAGMA table_info(events)")}:
            db.execute("ALTER TABLE events ADD COLUMN detail TEXT")
        db.execute("CREATE INDEX IF NOT EXISTS events_stamp ON events(stamp)")
        db.execute("CREATE TABLE IF NOT EXISTS journal_policy(id INTEGER PRIMARY KEY, cap INTEGER, ttl INTEGER)")
        db.execute("INSERT INTO journal_policy VALUES(1,?,?) ON CONFLICT(id) DO UPDATE "
                   "SET cap=excluded.cap, ttl=excluded.ttl WHERE cap<>excluded.cap OR ttl<>excluded.ttl",
                   (LIMIT, RETENTION_SECONDS))
        if response is not None and "step" not in meta:
            previous = db.execute("SELECT detail FROM events WHERE run=? AND call=? AND event='before'",
                                  (run, _key(call))).fetchone()
            if previous:
                step = json.loads(previous[0] or "{}").get("step")
                if step in ACTIVITIES and (facts := _facts(response, step)):
                    meta.setdefault("facts", facts)
        db.execute("INSERT OR IGNORE INTO events(scope,run,call,event,tool,result,stamp,detail) "
                   "VALUES(?,?,?,?,?,?,?,?)",
                   (scope, run, _key(call), event, tool, result, now, json.dumps(meta, ensure_ascii=False)))
        _compact(db, now)


def _steps(events):
    """Pair by call ID, including late or missing callbacks, never by tool name."""
    by_call = {}
    for call, event, tool, result, stamp, detail in reversed(events):
        if event not in ("before", "after"):
            continue
        entry = by_call.setdefault(call, {"tool": tool, "result": "pending", "detail": {}})
        if event == "after":
            entry["result"] = result or "unknown"
            entry["detail"].update(detail)
        else:
            entry["detail"] = {**detail, **entry["detail"]}
    return by_call


def _details(events, steps, cwd, lookup):
    calls = {key: (s["tool"], s["result"]) for key, s in steps.items()}
    by_call = {key: s["detail"] for key, s in steps.items()}
    tasks = set()
    intent = []
    for call, event, _, _, _, detail in reversed(events):
        if event == "start" or detail.get("batch") and detail.get("intent"):
            intent = [k for k in detail.get("intent", []) if k in ACTIVITIES]
        if detail.get("task"):
            tasks.add(detail["task"])
    project = _label(Path(cwd).name, 48)
    out = ["Directory name: " + project] if project else []
    if len(tasks) > 1:
        return "Multiple task IDs in this turn. Check the primary ledger and keep progress separate."
    work = {}
    if tasks:
        task = next(iter(tasks))
        out.append("Task ID " + task)
        if lookup and TASK.fullmatch(task):
            try:
                found = lookup(task)
                if isinstance(found, dict) and found.get("task_id") == task:
                    work = found
            except (OSError, ValueError, RuntimeError):
                pass
        if _label(work.get("project")):
            out.append("Project " + _label(work["project"]))
        if _label(work.get("goal")):
            out.append("Recorded goal: " + _label(work["goal"]))
    else:
        out.append("Task ID pending")
    if intent:
        out.append("Detected topics: " + " → ".join(ACTIVITIES[k][0] for k in intent))
    native = any(e[5].get("batch") and e[5].get("intent") for e in events)
    folder = next((e[5] for e in events if e[5].get("folder")), None)
    if folder:
        out.append("Requested scope: " + folder["folder"] + " " + folder.get("extension", ""))
    observations = []
    latest_step = ""
    following = None
    for call, (tool, result) in calls.items():
        detail = by_call.get(call, {})
        step = detail.get("step")
        facts = detail.get("facts", {})
        if step in ACTIVITIES:
            status = {"pending": "pending result", "unknown": "exit code unknown",
                      "ok": "successful", "error": "error"}[result]
            latest_step = ACTIVITIES[step][0] + " (" + status + ")"
            following = detail.get("next") if result in ("ok", "unknown") else None
        if facts:
            following = facts.get("next", following if step else None)
            if not native and not following and step in intent and intent.index(step) + 1 < len(intent):
                following = intent[intent.index(step) + 1]
            observations.append(", ".join(f"{k}={v}" for k, v in facts.items() if k != "next"))
    if latest_step:
        out.append("Latest recognized step: " + latest_step)
    if observations:
        out.append("Observed metrics: " + " / ".join(observations[-3:]))
    if native:
        verified = set()
        for entry in steps.values():
            if entry["result"] != "ok":
                continue
            fields = entry["detail"].get("facts", {})
            if "file_count" in fields or ("count" in fields and entry["detail"].get("step") == "inventory"):
                verified.add("inventory")
            for size in ("smallest", "largest"):
                if size in fields and size + "_bytes" in fields:
                    verified.add(size)
            if "check_code" in fields:
                verified.add("check")
            if "total_bytes" in fields:
                verified.add("total")
        n = next((i for i, key in enumerate(intent) if key not in verified), len(intent))
        if n:
            out.append(f"Metrics for {n}/{len(intent)} recognized steps through {ACTIVITIES[intent[n-1]][0]}")
            remaining = [f"{i}. {ACTIVITIES[k][0]}" for i, k in enumerate(intent, 1) if k not in verified]
            if remaining:
                out.append("Steps without measurements: " + " → ".join(remaining))
            following = None
    if following in ACTIVITIES:
        out.append("Proposed next step after review: " + ACTIVITIES[following][0])
    files, pending, failures = [], [], []
    plan = {}
    for call, (tool, result) in calls.items():
        detail = by_call.get(call, {})
        if tool == "plan" and result != "error":
            plan = detail
        if result == "error":
            failures.append(tool + " " + detail.get("error", "error"))
        elif result == "ok":
            files.extend(detail.get("files", []))
        else:
            pending.extend(detail.get("files", []))
    for key, label, count in (("in_progress", "In progress", 1), ("pending", "Next", 1),
                              ("completed", "Completed as planned", 3)):
        if plan.get(key):
            out.append(label + ": " + ", ".join(plan[key][-count:]))
    if not plan.get("in_progress") and _label(work.get("open_state"), 110):
        out.append("Saved checkpoint: " + _label(work["open_state"], 110))
    if not latest_step and not following and not plan.get("pending") and _label(work.get("next_step"), 100):
        out.append("Recorded next step: " + _label(work["next_step"], 100))
    if not plan.get("completed") and isinstance(work.get("done_steps"), list):
        done = list(filter(None, map(_label, work["done_steps"][-2:])))
        if done:
            out.append("Recorded progress: " + ", ".join(done))
    if failures:
        out.append("Errors: " + ", ".join(failures[-2:]))
    if files:
        out.append("Tool-reported success: " + ", ".join(files[-4:]))
    if pending:
        out.append("Verify: " + ", ".join(pending[-2:]))
    return " | ".join(out)[:850]


def _runs(root, data):
    scope = _scope(data)
    try:
        path = _path(root, False)
    except FileNotFoundError:
        return {}
    if not path.exists():
        return {}
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
        column = "detail" if any(c[1] == "detail" for c in db.execute(
            "PRAGMA table_info(events)")) else "NULL"
        rows = db.execute("SELECT run,call,event,tool,result,stamp," + column + " FROM events "
                          "WHERE scope=? AND stamp>=? ORDER BY rowid DESC LIMIT ?",
                          (scope, time.time()-RETENTION_SECONDS, LIMIT)).fetchall()
    runs = {}
    batches = {}
    for run, call, event, tool, result, stamp, raw in rows:
        detail = json.loads(raw or "{}")
        batch = detail.get("batch")
        if batch and detail.get("app") == "antigravity":
            if event in ("stop", "interrupt") or batch not in batches:
                batches[batch] = run
            run = batches[batch]
        runs.setdefault(run, []).append((call, event, tool, result, stamp, detail))
    task = data.get("task_id")
    if task:
        return {run: events for run, events in runs.items()
                if {e[5]["task"] for e in events if e[5].get("task")} == {task}}
    return runs


def summary(root, data, lookup=None):
    runs = _runs(root, data)
    lines = []
    have_facts = False
    for run, events in runs.items():
        # Keep the newest event. Reserve the other slot for recent evidence if
        # retries with no output would otherwise hide the last measurements.
        measured = any(e[5].get("facts") for e in events)
        if len(lines) == 4:
            if have_facts or events[0][4] < time.time() - 1800:
                break
            if not measured:
                continue
        kinds = {e[1] for e in events}
        if "desktop_begin" in kinds or "desktop_end" in kinds:
            _, event, _, result, stamp, detail = events[0]
            if result == "ok":
                continue
            when = dt.datetime.fromtimestamp(stamp).strftime("%d/%m %H:%M")
            state = _label(detail.get("error", "").replace("=", " ")) or "no outcome observed"
            lines.append(f"{when} Desktop (fallback): {_label(detail.get('task'))}")
            lines.append(f"{_label(detail.get('method'))}: {state}")
            continue
        if "saved" in kinds and "interrupt" not in kinds and not any(e[2] == "handoff" for e in events):
            continue
        steps = _steps(events)
        if not steps and "interrupt" not in kinds and "compact" not in kinds:
            continue
        when = dt.datetime.fromtimestamp(events[0][4]).strftime("%d/%m %H:%M")
        state = "interrupted turn" if "interrupt" in kinds else "Stop event not observed"
        if "stop" in kinds and "interrupt" not in kinds:
            state = "Stop without save confirmation"
            if any(s["tool"] == "handoff" for s in steps.values()):
                state = "handoff metrics saved"
            elif any(s["detail"].get("batch") and s["detail"].get("facts") for s in steps.values()):
                state = "stopped with tool metrics saved"
        if "compact" in kinds:
            state += ", PreCompact observed"
        trail = ", ".join(s["tool"] + "/" + s["result"] for s in list(steps.values())[-5:])
        errors = sum(s["result"] == "error" for s in steps.values())
        app = events[0][5].get("app", "codex")
        if len(lines) == 4:
            lines = lines[:2]
        have_facts = have_facts or measured
        lines.append(f"{when} {app} {run[:8]} {state}, {len(steps)} calls, {errors} explicit errors. {trail}")
        lines.append(_details(events, steps, data["cwd"], lookup))
    return "\n".join(lines)


def history(root, cwd, task, limit=5):
    """Read the visible attempts for one task, without amending the Coordinator's ledger."""
    if not isinstance(task, str) or not TASK.fullmatch(task) or not _label(task):
        raise ValueError("invalid task")
    runs = _runs(root, {"cwd": str(cwd), "task_id": task})
    report = []
    for run, events in runs.items():
        kinds = {e[1] for e in events}
        meta = events[0][5]
        app = meta.get("app", "codex")
        state = next((s for s in ("interrupt", "saved", "stop", "compact") if s in kinds), "open")
        steps = _steps(events)
        if "desktop_begin" in kinds or "desktop_end" in kinds:
            state = "desktop_end" if "desktop_end" in kinds else "desktop_begin"
            steps[events[0][0]] = {"tool": "desktop", "result": events[0][3] or "pending",
                                  "detail": meta}
        attempts = []
        for call, step in steps.items():
            detail = step["detail"]
            facts = dict(detail.get("facts", {}))
            following = facts.pop("next", detail.get("next"))
            gaps = []
            if step["result"] in ("pending", "unknown"):
                gaps.append("result")
            if not facts and not detail.get("files") and not detail.get("error"):
                gaps.append("evidence")
            if not following and not detail.get("pending"):
                gaps.append("next")
            if step["result"] in ("error", "pending"):
                following = None
            attempts.append({"call": call, "tool": step["tool"], "result": step["result"],
                             "step": detail.get("step") or detail.get("method"),
                             "facts": facts, "files": detail.get("files", []),
                             "error": detail.get("error"), "planned_next": following,
                             "missing": gaps})
        report.append({"app": app, "run": run, "state": state,
                       "updated": dt.datetime.fromtimestamp(events[0][4]).astimezone().isoformat(),
                       "attempts": attempts})
        if len(report) >= limit:
            break
    return report


def main():
    parser = argparse.ArgumentParser(description="Read local progress by directory and task ID.")
    parser.add_argument("--task", required=True)
    parser.add_argument("--cwd", type=Path, default=Path.cwd())
    parser.add_argument("--limit", type=int, choices=range(1, 21), default=5)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    try:
        rows = history(root, args.cwd.resolve(strict=True), args.task, args.limit)
    except (ValueError, OSError, sqlite3.Error) as exc:
        print("Cannot read progress: " + type(exc).__name__, file=sys.stderr)
        return 1
    print(json.dumps({"task": args.task, "runs": rows}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
