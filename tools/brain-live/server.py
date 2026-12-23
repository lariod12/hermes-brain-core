#!/usr/bin/env python3
"""Hermes Brain Live Observatory - read-only backend (Python 3.14 stdlib only)."""
import argparse, json, os, queue, re, select, socket, sqlite3, stat, subprocess, sys, threading, time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ALLOWED_HOSTS = ("127.0.0.1", "localhost", "::1")
HOST_HEADER_RE = re.compile(r"^(?:127\.0\.0\.1|localhost|\[::1\])(?::\d{1,5})?$", re.IGNORECASE)
ACTIVE_STATUSES = ("active", "in_progress", "running", "open")
MAX_SEEN_UIDS = 5000
REDACT = "[REDACTED]"
SECRET_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"),
    re.compile(r"sk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{16,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ASIA[0-9A-Z]{16}"),
    re.compile(r"AIza[0-9A-Za-z_-]{35}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"\b\d{8,11}:[A-Za-z0-9_-]{30,}\b"),
    re.compile(r"://[^/\s:@]+:[^/\s@]+@"),
    re.compile(r"(?i)Bearer\s+[A-Za-z0-9._+/=-]{12,}"),
    re.compile(r"(?i)Basic\s+[A-Za-z0-9+/=]{12,}"),
    re.compile(r'(?i)(api[_-]?key|access[_-]?key|token|password|passwd|secret)\s*["\']?\s*[:=]\s*["\']?[^\s"\',;{}]{6,}'),
]
HUBS = [("hub:mcp", "MCP"), ("hub:ledger", "Ledger"), ("hub:guard", "Guard"),
        ("hub:access", "Access Gate"), ("hub:runtime", "Runtime")]


def sanitize_text(text, max_len=240):
    if text is None:
        return ""
    if not isinstance(text, str):
        text = str(text)
    out = text.replace("\x00", "")
    for pat in SECRET_PATTERNS:
        out = pat.sub(REDACT, out)
    return out[:max_len] if max_len is not None else out


def _log_err(where, msg):
    try:
        print(f"[warn] {where}: {sanitize_text(str(msg), 200)}", file=sys.stderr, flush=True)
    except Exception:
        pass


def _add_warning(warnings, msg):
    text = sanitize_text(str(msg), 200)
    if warnings is not None and text and text not in warnings and len(warnings) < 50:
        warnings.append(text)


def is_valid_host_header(host_header):
    if not host_header or not isinstance(host_header, str):
        return False
    h = host_header.strip()
    if not HOST_HEADER_RE.match(h):
        return False
    if h.startswith("["):
        rest = h[5:]
        if rest:
            port = int(rest[1:])
            if not (1 <= port <= 65535):
                return False
    elif ":" in h:
        port = int(h.rsplit(":", 1)[1])
        if not (1 <= port <= 65535):
            return False
    return True


def is_safe_path(p, base_resolved):
    """Return True iff p is not a symlink (nor beneath one inside base) and resolves inside base."""
    try:
        if p.is_symlink():
            return False
        cur = p.parent
        while cur != base_resolved and cur != cur.parent:
            if cur.is_symlink():
                return False
            cur = cur.parent
        resolved = p.resolve(strict=True)
        return resolved.is_relative_to(base_resolved)
    except (OSError, RuntimeError):
        return False


def iso_ts(ts):
    try:
        return datetime.fromtimestamp(float(ts)).astimezone().isoformat(timespec="seconds")
    except Exception:
        return ""


def open_ro(path):
    """Open SQLite strictly read-only via URI (never writes to the source DB)."""
    return sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro&immutable=0", uri=True, timeout=1.5)


def read_json(path, warnings=None):
    p = Path(path)
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception as exc:
        msg = f"json_error ({p.name}): {type(exc).__name__}"
        _log_err("read_json", msg)
        _add_warning(warnings, msg)
        return None


def to_epoch(value, fallback):
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            try:
                return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
            except ValueError:
                pass
    return fallback


# ---------------------------------------------------------------- knowledge graph

def parse_frontmatter(raw):
    title, tags = None, []
    if raw.startswith("---"):
        end = raw.find("\n---", 3)
        if end != -1:
            for line in raw[3:end].splitlines():
                if ":" not in line:
                    continue
                key, val = line.split(":", 1)
                key, val = key.strip().lower(), val.strip()
                if key == "title" and val:
                    title = val.strip("\"'")
                elif key == "tags":
                    tags = [t.strip().strip("\"'") for t in val.strip("[]").split(",") if t.strip()]
    if not title:
        for line in raw.splitlines():
            if line.startswith("# "):
                title = line[2:].strip()
                break
    return title, tags


def normalize_link(target):
    t = target.strip().split("|", 1)[0].split("#", 1)[0].strip().replace("\\", "/")
    if not t:
        return None
    t = re.sub(r"/+", "/", t)
    while t.startswith("./"):
        t = t[2:]
    t = t.lstrip("/")
    if t.startswith("brain/"):
        t = t[len("brain/"):]
    if t.endswith(".md"):
        t = t[:-3]
    if not t or any(part in ("", ".", "..") for part in t.split("/")):
        return None
    return t


def is_protected(rel):
    parts = rel.split("/")
    region = parts[0] if len(parts) > 1 else "root"
    return parts[-1] in ("rules", "index") or region in ("decisions", "continuity", "people")


def load_brain(brain_root, warnings=None):
    root_res = Path(brain_root).resolve()
    bdir = root_res / "brain"
    notes, edges, pending, ids, by_name = [], [], [], set(), {}
    if not bdir.exists():
        return notes, edges
    if bdir.is_symlink() or not bdir.is_dir():
        msg = "symlink_blocked (brain): brain dir"
        _log_err("load_brain", msg)
        _add_warning(warnings, msg)
        return notes, edges
    try:
        bdir_res = bdir.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        _log_err("load_brain", exc)
        _add_warning(warnings, f"brain_dir_error: {type(exc).__name__}")
        return notes, edges
    if not bdir_res.is_relative_to(root_res):
        msg = "symlink_blocked (brain): escapes root"
        _log_err("load_brain", msg)
        _add_warning(warnings, msg)
        return notes, edges
    for p in sorted(bdir_res.rglob("*.md")):
        if not is_safe_path(p, bdir_res):
            msg = f"symlink_blocked (brain): {p.name}"
            _log_err("load_brain", msg)
            _add_warning(warnings, msg)
            continue
        try:
            with open(p, "rb") as f:
                st = os.fstat(f.fileno())
                if not stat.S_ISREG(st.st_mode):
                    continue
                raw = f.read().decode("utf-8", errors="replace")
        except OSError as exc:
            msg = f"brain_read_error ({p.name}): {type(exc).__name__}"
            _log_err("load_brain", msg)
            _add_warning(warnings, msg)
            continue
        rel = p.relative_to(bdir_res).as_posix()[:-3]
        parts = rel.split("/")
        title, tags = parse_frontmatter(raw)
        ids.add(rel)
        by_name.setdefault(parts[-1], []).append(rel)
        notes.append({
            "id": "note:" + rel, "kind": "note", "label": sanitize_text(title or parts[-1], 120),
            "title": sanitize_text(title or parts[-1], 120), "region": parts[0] if len(parts) > 1 else "root",
            "tags": [sanitize_text(t, 40) for t in tags], "protected": is_protected(rel),
            "size": st.st_size, "mtime": st.st_mtime,
        })
        pending.append((rel, raw))
    for rel, raw in pending:
        for m in re.finditer(r"\[\[([^\[\]]+?)\]\]", raw):
            target = normalize_link(m.group(1))
            if not target:
                continue
            if target not in ids:
                parent = rel.rsplit("/", 1)[0] if "/" in rel else ""
                rel_cand = f"{parent}/{target}" if parent else target
                if rel_cand in ids:
                    target = rel_cand
                elif by_name.get(target.split("/")[-1]):
                    target = by_name[target.split("/")[-1]][0]
            if target in ids:
                edges.append({"source": "note:" + rel, "target": "note:" + target, "kind": "wikilink"})
    return notes, edges


# ---------------------------------------------------------------- ledger & work

def _load_work_full(brain_root, warnings=None):
    root_res = Path(brain_root).resolve()
    events_dir, learning_dir = root_res / "work" / "events", root_res / "work" / "learning"
    learning_count = 0
    if learning_dir.exists():
        if learning_dir.is_symlink() or not learning_dir.is_dir() or not is_safe_path(learning_dir, root_res):
            msg = "symlink_blocked (work): learning dir"
            _log_err("load_work", msg)
            _add_warning(warnings, msg)
        else:
            lres = learning_dir.resolve()
            for p in lres.glob("*.json"):
                if not is_safe_path(p, lres):
                    msg = f"symlink_blocked (learning): {p.name}"
                    _log_err("load_work", msg)
                    _add_warning(warnings, msg)
                    continue
                if p.is_file():
                    learning_count += 1
    raw_events = []
    file_map = {}
    if events_dir.exists():
        if events_dir.is_symlink() or not events_dir.is_dir() or not is_safe_path(events_dir, root_res):
            msg = "symlink_blocked (work): events dir"
            _log_err("load_work", msg)
            _add_warning(warnings, msg)
        else:
            eres = events_dir.resolve()
            for p in sorted(eres.rglob("*.json")):
                if not is_safe_path(p, eres):
                    msg = f"symlink_blocked (events): {p.name}"
                    _log_err("load_work", msg)
                    _add_warning(warnings, msg)
                    continue
                if not p.is_file():
                    continue
                try:
                    st = p.stat()
                except OSError as exc:
                    msg = f"event_stat_error ({p.name}): {type(exc).__name__}"
                    _log_err("load_work", msg)
                    _add_warning(warnings, msg)
                    continue
                rel_name = p.relative_to(eres).as_posix()
                data = read_json(p, warnings=warnings)
                if isinstance(data, dict):
                    ts = to_epoch(data.get("timestamp"), st.st_mtime)
                    raw_events.append((ts, data, p.name))
                    file_map[rel_name] = (st.st_mtime_ns, st.st_size, ts, data)
                else:
                    file_map[rel_name] = (st.st_mtime_ns, st.st_size, st.st_mtime, {})
    tasks = {}
    for ts, ev, _ in raw_events:
        if "id" not in ev:
            continue
        sid = str(ev.get("id"))
        try:
            rev = int(ev.get("revision", 0) or 0)
        except (TypeError, ValueError):
            rev = 0
        prev = tasks.get(sid)
        if prev is None or (rev, ts) >= (prev["_rev"], prev["timestamp"]):
            tasks[sid] = {
                "_rev": rev, "id": sid, "revision": rev, "timestamp": ts, "iso": iso_ts(ts),
                "status": sanitize_text(str(ev.get("status") or "unknown"), 40),
                "project": sanitize_text(str(ev.get("project") or ""), 80),
                "owner": sanitize_text(str(ev.get("owner") or ""), 80),
                "goal": sanitize_text(str(ev.get("goal") or ""), 240),
                "next": sanitize_text(str(ev.get("next") or ""), 240),
                "evidence": sanitize_text(str(ev.get("evidence") or ""), 240),
            }
    task_list = list(tasks.values())
    task_list.sort(key=lambda t: (0 if t["status"].lower() in ACTIVE_STATUSES else 1, -t["timestamp"]))
    for t in task_list:
        t.pop("_rev", None)
    raw_events.sort(key=lambda item: item[0], reverse=True)
    milestones = []
    for ts, ev, name in raw_events[:30]:
        title = (ev.get("title") or ev.get("goal") or ev.get("summary")
                 or ev.get("status") or ev.get("id") or name)
        milestones.append({
            "id": str(ev.get("id") or name), "title": sanitize_text(str(title), 200),
            "status": sanitize_text(str(ev.get("status") or ""), 40), "file": name,
            "project": sanitize_text(str(ev.get("project") or ""), 80),
            "owner": sanitize_text(str(ev.get("owner") or ""), 80), "timestamp": ts, "iso": iso_ts(ts),
        })
    return task_list, milestones, learning_count, file_map


def load_work(brain_root, warnings=None):
    tasks, milestones, learning_count, _ = _load_work_full(brain_root, warnings=warnings)
    return tasks, milestones, learning_count


def event_file_activity(ev, name, ts):
    title = ev.get("goal") or ev.get("title") or ev.get("summary") or ev.get("status") or name
    return {"uid": "event:" + name, "ts": ts, "iso": iso_ts(ts), "agent_id": "agent:ledger",
            "agent_name": "Ledger", "model": None, "tool": "work_event", "kind": "ledger",
            "source_node": "hub:ledger", "via_node": "hub:ledger", "target_node": "hub:ledger",
            "summary": sanitize_text("New event: " + str(title), 240)}


# ---------------------------------------------------------------- agents & activity

def discover_agents(hermes_home):
    home = Path(hermes_home) if hermes_home else None
    agents = [{"profile": "default", "id": "agent:coordinator", "name": "Coordinator",
               "db": (home / "state.db") if home else None}]
    if home and (home / "profiles").is_dir():
        for d in sorted((home / "profiles").iterdir()):
            if not d.is_dir() or not (d / "state.db").is_file() or d.name in ("default", "coordinator"):
                continue
            name = " ".join(p.capitalize() for p in re.split(r"[-_]", d.name) if p)
            agents.append({"profile": d.name, "id": "agent:" + d.name, "name": name, "db": d / "state.db"})
    return agents


def flatten_strings(obj, out):
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            flatten_strings(v, out)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            flatten_strings(v, out)


def parse_tool_calls(raw):
    if not raw:
        return []
    try:
        data = json.loads(raw) if isinstance(raw, str) else raw
    except Exception:
        return []
    items = [data] if isinstance(data, dict) else (data if isinstance(data, list) else [])
    out = []
    for item in items:
        if not isinstance(item, dict):
            continue
        fn = item.get("function") if isinstance(item.get("function"), dict) else {}
        name = fn.get("name") or item.get("name") or ""
        args = fn.get("arguments") if "arguments" in fn else item.get("arguments")
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except Exception:
                args = {"raw": args}
        if not isinstance(args, dict):
            args = {} if args is None else {"raw": args}
        if name:
            out.append((str(name), args))
    return out


def infer_event(tool, args):
    pieces = [tool]
    flatten_strings(args, pieces)
    try:
        pieces.append(json.dumps(args, ensure_ascii=False))
    except Exception:
        pass
    combined = " ".join(pieces).replace("\\", "/")
    m = re.search(r"brain/([^\s\"'`]+?)\.md(?![A-Za-z0-9_])", combined)
    brain_rel = normalize_link("brain/" + m.group(1) + ".md") if m else None
    if brain_rel and ".." in brain_rel.split("/"):
        brain_rel = None
    if tool == "mcp__brain__brain" or "brain.py" in combined:
        kind, via = "mcp", "hub:mcp"
        target = "note:" + brain_rel if brain_rel else "hub:mcp"
    elif "ledger.py" in combined or "work/events" in combined or "work/NOW.md" in combined:
        kind, via, target = "ledger", "hub:ledger", "hub:ledger"
    elif "guard.py" in combined:
        kind, via, target = "guard", "hub:guard", "hub:guard"
    elif tool in ("delegate_task", "message_agent") or re.search(r"hermes\s+-p\s+[A-Za-z0-9_-]+", combined):
        kind, via = "delegate", None
        mm = re.search(r"hermes\s+-p\s+([A-Za-z0-9_-]+)", combined)
        prof = mm.group(1).lower() if mm else str(
            args.get("profile") or args.get("agent") or args.get("target") or "").lower()
        if prof in ("implementer", "reviewer"):
            target = "agent:" + prof
        elif prof in ("coordinator", "default"):
            target = "agent:coordinator"
        else:
            target = "hub:ledger"
    elif brain_rel:
        kind = "brain_write" if tool in ("write_file", "patch", "edit_file", "apply_patch") else "brain_read"
        via, target = None, "note:" + brain_rel
    else:
        kind, via, target = "tool", None, "hub:runtime"
    detail = ""
    if isinstance(args, dict):
        for k in ("path", "file_path", "target", "query", "command", "op", "name"):
            v = args.get(k)
            if isinstance(v, str) and v.strip():
                short = v.strip().splitlines()[0]
                if k in ("path", "file_path"):
                    short = short.replace("\\", "/")
                    parts = [p for p in short.split("/") if p]
                    short = "/".join(parts[-2:]) if len(parts) >= 2 else short
                detail = sanitize_text(short, 72)
                break
    summaries = {"brain_read": f"Read brain/{brain_rel}.md", "brain_write": f"Write brain/{brain_rel}.md",
                 "mcp": f"Brain MCP: {tool}" + (f" → brain/{brain_rel}.md" if brain_rel else (f" ({detail})" if detail else "")),
                 "ledger": f"Task log: {detail or tool}", "guard": f"Core safeguards: {detail or tool}",
                 "delegate": f"Delegate: {tool} → {target}"}
    fallback = f"{tool}: {detail}" if detail else f"Tool: {tool}"
    return kind, via, target, sanitize_text(summaries.get(kind, fallback), 240)


def read_agent_events(agent, warnings=None):
    db = agent.get("db")
    if not db or not Path(db).is_file():
        return []
    conn = None
    try:
        conn = open_ro(db)
        conn.row_factory = sqlite3.Row
        tabs = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "messages" not in tabs:
            return []
        mcols = {r[1] for r in conn.execute("PRAGMA table_info(messages)")}
        scols = ({r[1] for r in conn.execute("PRAGMA table_info(sessions)")} if "sessions" in tabs else set())
        ts_col = "timestamp" if "timestamp" in mcols else ("created_at" if "created_at" in mcols else None)
        id_col = "id" if "id" in mcols else "rowid"
        has_join = ("sessions" in tabs and "session_id" in mcols and "id" in scols)
        join = "LEFT JOIN sessions s ON s.id = m.session_id" if has_join else ""
        if "model" in mcols:
            model_expr = "m.model"
        elif has_join and "model" in scols:
            model_expr = "s.model"
        else:
            model_expr = "NULL"
        tc_expr = "m.tool_calls" if "tool_calls" in mcols else "NULL"
        tn_expr = "m.tool_name" if "tool_name" in mcols else "NULL"
        conds = []
        if "tool_calls" in mcols:
            conds.append("m.tool_calls IS NOT NULL")
        if "tool_name" in mcols:
            conds.append("m.tool_name IS NOT NULL")
        if not conds:
            return []
        ts_expr = f"m.{ts_col}" if ts_col else "NULL"
        order = f"m.{id_col} DESC"
        sql = (f"SELECT m.{id_col} AS mid, {tc_expr} AS tool_calls, {tn_expr} AS tool_name, "
               f"{ts_expr} AS ts, {model_expr} AS model FROM messages m {join} "
               f"WHERE ({' OR '.join(conds)}) ORDER BY {order} LIMIT 30")
        rows = conn.execute(sql).fetchall()
    except Exception as exc:
        msg = f"agent_db_error ({agent.get('profile', 'unknown')}): {type(exc).__name__}: {exc}"
        _log_err("read_agent_events", msg)
        _add_warning(warnings, msg)
        return []
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception as exc:
                _log_err("read_agent_events.close", exc)
    events = []
    for row in rows:
        ts = to_epoch(row["ts"], 0.0) if row["ts"] is not None else 0.0
        iso = iso_ts(ts) if ts > 0 else ""
        model = sanitize_text(row["model"] or "", 80) or None
        calls = parse_tool_calls(row["tool_calls"])
        if not calls and row["tool_name"]:
            calls = [(str(row["tool_name"]), {})]
        for idx, (tool, args) in enumerate(calls):
            kind, via, target, summary = infer_event(tool, args)
            events.append({
                "uid": f"{agent['profile']}:{row['mid']}:{idx}", "ts": ts, "iso": iso,
                "agent_id": agent["id"], "agent_name": agent["name"], "model": model,
                "tool": sanitize_text(tool, 80), "kind": kind, "source_node": agent["id"],
                "via_node": via, "target_node": target, "summary": summary,
            })
    return events


def agent_status(last_ts, now):
    if last_ts is None or last_ts <= 0:
        return "idle"
    age = now - last_ts
    return "active" if age < 45 else ("warm" if age < 300 else "idle")


def collect_activity(agents, warnings=None):
    events = []
    for a in agents:
        events.extend(read_agent_events(a, warnings=warnings))
    events.sort(key=lambda e: e["ts"], reverse=True)
    return events


LOCAL_APPS = {"antigravity": "Antigravity", "opencode": "OpenCode", "codex": "Codex"}


def journal_health(root, warnings):
    local = root / "work/local"
    status = local / "auto-sync-status"
    data = {}
    if is_safe_path(status, root.resolve()):
        try:
            match = re.fullmatch(r"(\d{10}) (verified|failed) ([0-9a-f]{40}|none) (\d+)",
                                 status.read_text("ascii").strip())
            if match:
                stamp, state, sha, deferred = match.groups()
                data.update(sync=state, synced=int(stamp), commit=sha[:7], deferred=int(deferred))
                if state == "failed":
                    _add_warning(warnings, "The last automatic sync failed.")
        except (OSError, UnicodeError):
            _add_warning(warnings, "Cannot read sync status.")
    if (local / "sync-pending").is_file():
        data["pending"] = True
        _add_warning(warnings, "An automatic update is waiting to be pushed to GitHub.")
    path = local / "codex-checkpoints.sqlite3"
    db = None
    try:
        if is_safe_path(path, root.resolve()):
            db = open_ro(path)
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            data.update(size=path.stat().st_size, count=db.execute("SELECT count(*) FROM events").fetchone()[0])
            if "journal_policy" in tables:
                policy = db.execute("SELECT cap,ttl FROM journal_policy WHERE id=1").fetchone()
                if policy:
                    data.update(cap=policy[0], ttl=policy[1])
            if "daily_summary" in tables:
                total, errors, saved, cleaned = db.execute(
                    "SELECT sum(total),sum(failures),sum(saved),max(cleaned) FROM daily_summary").fetchone()
                data.update(archived=total, errors=errors, saved=saved, cleaned=cleaned)
            latest = {}
            for raw, ts, event in db.execute("SELECT detail,stamp,event FROM events ORDER BY rowid DESC"):
                try:
                    meta = json.loads(raw or "{}")
                except (TypeError, ValueError):
                    continue
                if not isinstance(meta, dict):
                    continue
                app = meta.get("app")
                if not isinstance(app, str) or app not in LOCAL_APPS:
                    continue
                latest.setdefault(app, ts)
                session = meta.get("session")
                if isinstance(session, str) and re.fullmatch("[0-9a-f]{12}", session):
                    latest.setdefault((app, session), (ts, event))
            for key, value in latest.items():
                if isinstance(key, tuple) and value[1] in ("before", "start") and time.time()-value[0] > 900:
                    _add_warning(warnings, f"{LOCAL_APPS[key[0]]} · {key[1][:8]} has no result after 15 minutes. The task may still be running.")
        else:
            latest = {}
        for app, name in LOCAL_APPS.items():
            marker = local / (app + ".write-error")
            if is_safe_path(marker, root.resolve()) and marker.stat().st_mtime > latest.get(app, 0):
                _add_warning(warnings, name + " encountered a log error. No new entry has been recorded.")
    except (OSError, sqlite3.Error, TypeError, ValueError):
        _add_warning(warnings, "Cannot check log health.")
    finally:
        if db is not None:
            db.close()
    return data


def checkpoint_activity(root, warnings):
    path = root / "work/local/codex-checkpoints.sqlite3"
    if not path.is_file() or not is_safe_path(path, root.resolve()):
        return []
    labels = {"start": "Session started", "before": "Action started", "after": "Action finished",
              "stop": "Turn ended", "saved": "Saved", "interrupt": "Interrupted"}
    tools = {"shell": "Run command", "read": "Read file", "edit": "Edit file", "mcp": "MCP",
             "patch": "Edit file", "write": "Write file", "research": "Search", "plan": "Plan"}
    results = {"ok": "succeeded", "error": "unsuccessful", "failed": "unsuccessful", "fail": "unsuccessful",
               "unknown": "outcome unknown"}
    events = []
    db = None
    try:
        db = open_ro(path)
        # Only project allowlisted metadata. Never send command text, facts or session IDs.
        for app, name in LOCAL_APPS.items():
            rows = db.execute("""SELECT rowid, stamp, event, tool, result,
                json_extract(detail,'$.session'), json_extract(detail,'$.agent'),
                json_extract(detail,'$.role'), json_extract(detail,'$.surface') FROM events
                WHERE CASE WHEN json_valid(detail) THEN json_extract(detail, '$.app') END = ?
                ORDER BY rowid DESC LIMIT 50""", (app,))
            for rid, ts, event, tool, result, session, agent, role, surface in rows:
                if event not in labels or not isinstance(ts, (float, int)) or not 0 < ts < 1e10:
                    continue
                aid = 'agent:' + app + '-local'
                label = labels[event]
                session = session if isinstance(session, str) and re.fullmatch("[0-9a-f]{12}", session) else None
                agent = agent if isinstance(agent, str) and re.fullmatch("[0-9a-f]{10}", agent) else None
                role = role if role in ("coordinator","implementer","reviewer","plan","build","explore","general") else None
                surface = surface if surface in ("desktop", "cli") else None
                identity = [name, surface, "Session " + session[:8] if session else None,
                            role, "Agent " + agent[:6] if agent else None]
                summary = ' · '.join(filter(None, identity + [label, tools.get(tool), results.get(result)]))
                events.append(dict(uid=f'cp:{app}:{rid}:{ts}', ts=ts, iso=iso_ts(ts), agent_id=aid,
                                   agent_name=name, model=None, tool=tools.get(tool, label),
                                   kind='checkpoint', session=session, agent_ref=agent, role=role, surface=surface, source_node=aid, via_node='hub:mcp',
                                   target_node='topic:flows', summary=summary, label=label, event=event,
                                   notes=[], task_id=None, live=False))
    except (sqlite3.Error, OSError, ValueError, OverflowError):
        _add_warning(warnings, "Cannot read the local app log.")
    finally:
        if db is not None:
            db.close()
    return events


def opencode_activity(root, notes, tasks, now):
    """Read local signals, never forward arbitrary strings from a draft."""
    root = Path(root).resolve()
    folder = root / 'work/local/opencode'
    if not is_safe_path(folder, root) or folder.resolve() != folder:
        return []
    available = {n['id'] for n in notes if not n.get('protected')}
    known = {t['id'] for t in tasks}
    labels = {'running': 'Processing', 'failed': 'Turn failed', 'interrupted': 'Interrupted',
              'succeeded': 'Turn complete'}
    events = []
    try:
        paths = sorted(folder.glob('*.json'), reverse=True)[:80]
    except OSError:
        return []
    for path in paths:
        if not re.fullmatch(r'\d{17,20}-[a-f0-9]{32}', path.stem):
            continue
        try:
            st = path.lstat()
            if (not stat.S_ISREG(st.st_mode) or st.st_size > 4096 or st.st_nlink != 1
                    or not is_safe_path(path, root) or path.resolve() != path):
                continue
            row = json.loads(path.read_text(encoding='utf8'))
            stage = row['execution']
            stamp = datetime.fromisoformat(row['time'])
            ts = stamp.timestamp()
            if (row.get('approved') is not False or stage not in labels or not stamp.tzinfo
                    or not 0 <= now - ts < 30 * 86400):
                continue
            task = row.get('task')
            if not isinstance(task, str) or task not in known:
                task = None
            refs = row.get('notes', [])
            if not isinstance(refs, list):
                continue
            refs = [s for s in refs[:3] if isinstance(s, str) and 'note:' + s in available]
            exp = row.get('experience')
            exp = exp if isinstance(exp, str) and exp in known else None
            tools = row['tools']
            if not isinstance(tools, dict):
                continue
            lesson = None
            if stage != 'running' and row.get('lesson_candidate'):
                if tools.get('failed'):
                    lesson = 'Compare the error with the retest.'
                elif tools.get('changes') and not tools.get('checked_after_change'):
                    lesson = 'Check the result after the last edit.'
            stale = stage == 'running' and now - ts >= 45
            label = 'Signal lost' if stale else labels[stage]
            parts = ['OpenCode', label]
            if task:
                parts.append('Suggestion: ' + task)
            if refs:
                parts.append('References: ' + ', '.join(refs))
            if lesson:
                parts.append('Draft: ' + lesson)
            uid = 'oc:' + path.stem + ':' + stage
            events.append(dict(uid=uid, ts=ts, iso=iso_ts(ts), agent_id='agent:opencode-local',
                               agent_name='OpenCode', model=None, tool='recall' if stage == 'running' else 'handoff',
                               kind='opencode', source_node='agent:opencode-local', via_node='hub:mcp',
                               target_node='note:' + refs[0] if refs else 'topic:flows',
                               summary=sanitize_text(' · '.join(parts), 300), task_id=task, notes=refs,
                               experience=exp, lesson=lesson, label=label, live=stage == 'running' and not stale))
        except (ValueError, OSError, TypeError, KeyError, OverflowError, RecursionError):
            continue
    return sorted(events, key=lambda e: e['ts'], reverse=True)


# ---------------------------------------------------------------- system health

def read_git(brain_root):
    env = dict(os.environ, GIT_OPTIONAL_LOCKS="0")

    def run(args):
        return subprocess.run(
            ["git", "--no-optional-locks", "-C", str(brain_root)] + args,
            capture_output=True, text=True, timeout=3, env=env,
        )

    try:
        r = run(["rev-parse", "--short", "HEAD"])
        if r.returncode != 0:
            return {"head": None, "branch": None, "dirty": 0, "error": "not a git repository"}
        rb = run(["rev-parse", "--abbrev-ref", "HEAD"])
        rs = run(["status", "--porcelain"])
        dirty = len([ln for ln in rs.stdout.splitlines() if ln.strip()]) if rs.returncode == 0 else 0
        return {"head": r.stdout.strip() or None,
                "branch": rb.stdout.strip() if rb.returncode == 0 else None, "dirty": dirty}
    except Exception as exc:
        _log_err("read_git", exc)
        return {"head": None, "branch": None, "dirty": 0, "error": "git unavailable"}


def read_guard(brain_root):
    gp = Path(brain_root) / "tools" / "core-guard" / "guard.py"
    if not gp.is_file():
        return {"status": "absent"}
    try:
        p = subprocess.run([sys.executable, "-I", "-B", "-X", "utf8", str(gp), "status"],
                           cwd=str(brain_root), capture_output=True, text=True, timeout=5)
        return {"status": "ok" if p.returncode == 0 and "STATUS OK" in ((p.stdout or "") + (p.stderr or "")) else "warn"}
    except Exception as exc:
        _log_err("read_guard", exc)
        return {"status": "warn"}


def read_access_gate(access_db, warnings=None):
    if not access_db or not Path(access_db).is_file():
        return {"present": False}
    conn = None
    try:
        conn = open_ro(access_db)
        conn.row_factory = sqlite3.Row
        tabs = {r[0].lower() for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"state", "accounts", "documents", "audit"}.issubset(tabs):
            msg = "access_gate_error: missing required tables"
            _log_err("read_access_gate", msg)
            _add_warning(warnings, msg)
            return {"present": False, "error": "invalid_schema"}
        state_map = {}
        for r in conn.execute("SELECT * FROM state"):
            d = {k.lower(): r[k] for k in r.keys()}
            if "key" in d and "value" in d:
                state_map[str(d["key"]).lower()] = d["value"]
            elif "coordinator_id" in d:
                state_map["coordinator_id"] = d["coordinator_id"]
        cur = conn.execute("SELECT * FROM accounts")
        cols = [c[0].lower() for c in cur.description]
        rows = [{k.lower(): r[k] for k in r.keys()} for r in cur.fetchall()]
        role_col = next((c for c in ("role", "kind", "type") if c in cols), None)
        name_col = next((c for c in ("name", "username", "id") if c in cols), None)
        id_col = "id" if "id" in cols else name_col
        has_active = "active" in cols
        coordinator = state_map.get("coordinator")
        coordinator_id = state_map.get("coordinator_id")
        if coordinator is None and coordinator_id is not None:
            for r in rows:
                if id_col and str(r.get(id_col)) == str(coordinator_id):
                    coordinator = r.get(name_col) if name_col else coordinator_id
                    break
            if coordinator is None:
                coordinator = coordinator_id
        workers = 0
        for r in rows:
            if has_active and r.get("active") == 0:
                continue
            role = str(r.get(role_col) or "").lower() if role_col else ""
            if role == "owner":
                continue
            if role_col and ("coordinator" in role or "admin" in role):
                if coordinator is None and name_col:
                    coordinator = r.get(name_col)
            elif coordinator_id is not None and id_col and str(r.get(id_col)) == str(coordinator_id):
                continue
            else:
                workers += 1
        dcols = {r[1].lower() for r in conn.execute("PRAGMA table_info(documents)")}
        docs = conn.execute(
            "SELECT COUNT(*) FROM documents WHERE active=1" if "active" in dcols else "SELECT COUNT(*) FROM documents"
        ).fetchone()[0]
        audits = conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
        return {"present": True, "coordinator": sanitize_text(str(coordinator), 80) if coordinator is not None else None,
                "workers": int(workers), "documents": int(docs), "audit_entries": int(audits)}
    except Exception as exc:
        err = sanitize_text(f"{type(exc).__name__}: {exc}", 160)
        msg = f"access_gate_error: {err}"
        _log_err("read_access_gate", msg)
        _add_warning(warnings, msg)
        return {"present": False, "error": err}
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception as exc:
                _log_err("read_access_gate.close", exc)


# ---------------------------------------------------------------- snapshot + SSE state

class AppState:
    def __init__(self, brain_root, hermes_home, access_db, host, port, poll_ms):
        self.brain_root = Path(brain_root)
        self.hermes_home = Path(hermes_home) if hermes_home else None
        self.access_db = Path(access_db) if access_db else None
        self.host, self.port, self.poll_ms = host, port, max(50, int(poll_ms))
        self.started = time.time()
        self.lock = threading.Lock()
        self._health_lock = threading.Lock()
        self.clients = set()
        self.seen_uids = {}
        self.seen_event_files = {}
        self.last_sig, self.last_heartbeat = None, time.time()
        self.stop_event = threading.Event()
        self._health_cache, self._health_warnings, self._health_at = None, [], 0.0
        self._poll_error = None
        self._latest_warnings = []

    def client_count(self):
        with self.lock:
            return len(self.clients)

    def _remember_uid(self, uid):
        if uid in self.seen_uids:
            return False
        self.seen_uids[uid] = None
        while len(self.seen_uids) > MAX_SEEN_UIDS:
            self.seen_uids.pop(next(iter(self.seen_uids)))
        return True

    def get_health(self):
        with self._health_lock:
            now = time.time()
            if self._health_cache is not None and (now - self._health_at) < 10.0:
                return self._health_cache, list(self._health_warnings)
            hw = []
            data = {
                "journal": journal_health(self.brain_root, hw),
                "git": read_git(self.brain_root),
                "guard": read_guard(self.brain_root),
                "access_gate": read_access_gate(self.access_db, warnings=hw),
            }
            self._health_cache = data
            self._health_warnings = hw
            self._health_at = time.time()
            return self._health_cache, list(self._health_warnings)

    def build_snapshot(self, agents_def=None, activity_all=None, work_tuple=None, extra_warnings=None):
        now = time.time()
        warnings = []
        if extra_warnings:
            for w in extra_warnings:
                _add_warning(warnings, w)
        notes, edges = load_brain(self.brain_root, warnings=warnings)
        if work_tuple is not None:
            tasks, milestones, learning_count = work_tuple
        else:
            tasks, milestones, learning_count = load_work(self.brain_root, warnings=warnings)
        if agents_def is None:
            agents_def = discover_agents(self.hermes_home)
        if activity_all is None:
            activity_all = collect_activity(agents_def, warnings=warnings)
        oc = opencode_activity(self.brain_root, notes, tasks, now)
        local = oc + checkpoint_activity(self.brain_root, warnings)
        if local:
            activity_all = sorted(activity_all + local, key=lambda e: e['ts'], reverse=True)
            present = {e['agent_id'] for e in local}
            agents_def = agents_def + [
                dict(profile=app + '-local', id='agent:' + app + '-local', name=name)
                for app, name in LOCAL_APPS.items() if 'agent:' + app + '-local' in present]
        last_by, count_by = {}, {}
        for ev in activity_all:
            aid = ev["agent_id"]
            count_by[aid] = count_by.get(aid, 0) + 1
            last_by.setdefault(aid, ev)
        agents, agent_nodes = [], []
        for a in agents_def:
            last = last_by.get(a["id"])
            last_ts = last["ts"] if (last and last["ts"] > 0) else None
            status = agent_status(last_ts, now)
            details = {}
            if oc and a['id'] == 'agent:opencode-local':
                live = [e for e in oc if e['live']]
                status = 'active' if live else 'idle'
                details = {'turns': live[:3] or oc[:1], 'live_count': len(live)}
            if last and last['kind'] == 'checkpoint':
                if last['event'] in ('stop', 'saved', 'interrupt'):
                    status = 'idle'
                else:
                    status = agent_status(last_ts, now)
                recent = {}
                for item in local:
                    if item['agent_id'] == a['id'] and item['kind'] == 'checkpoint' and item.get('session'):
                        recent.setdefault((item['session'], item['agent_ref']), item)
                turns = [dict(last, live=status == 'active')]
                for item in recent.values():
                    if item != last and now-item['ts'] < 300 and item['event'] not in ('stop','saved','interrupt'):
                        turns.append(dict(item, live=now-item['ts'] < 45))
                details = {'turns': turns[:4], 'live_count': sum(t['live'] for t in turns)}
                if details['live_count']:
                    status = 'active'
            agents.append({
                **details,
                "id": a["id"], "name": a["name"], "profile": a["profile"], "status": status,
                "last_ts": last_ts, "iso": iso_ts(last_ts) if last_ts is not None else None,
                "model": last["model"] if last else None, "last_tool": last["tool"] if last else None,
                "event_count": count_by.get(a["id"], 0),
            })
            agent_nodes.append({"id": a["id"], "kind": "agent", "label": a["name"],
                                "profile": a["profile"], "status": status})
        health_base, health_warns = self.get_health()
        all_warnings = []
        for w in health_warns:
            _add_warning(all_warnings, w)
        with self.lock:
            pe = self._poll_error
            n_clients = len(self.clients)
        if pe:
            _add_warning(all_warnings, pe)
        for w in warnings:
            _add_warning(all_warnings, w)
        with self.lock:
            self._latest_warnings = list(all_warnings)
        health = dict(health_base)
        health["warnings"] = all_warnings
        graph = {"nodes": notes + agent_nodes + [{"id": h, "kind": "hub", "label": l} for h, l in HUBS],
                 "edges": edges, "regions": sorted({n["region"] for n in notes})}
        return {
            "server": {"ts": now, "iso": iso_ts(now), "uptime_s": round(now - self.started, 3),
                       "brain_root": self.brain_root.name, "poll_ms": self.poll_ms,
                       "clients": n_clients},
            "health": health, "graph": graph, "agents": agents, "tasks": tasks,
            "milestones": milestones[:25], "activity": activity_all[:50],
            "stats": {"notes": len(notes), "links": len(edges), "tasks_total": len(tasks),
                      "tasks_active": sum(1 for t in tasks if t["status"].lower() in ACTIVE_STATUSES),
                      "learning_count": learning_count,
                      "agents_active": sum(1 for a in agents if a["status"] == "active")},
        }

    @staticmethod
    def snapshot_sig(snap):
        return json.dumps({k: snap[k] for k in ("graph", "agents", "tasks", "milestones", "health", "stats")},
                          sort_keys=True, ensure_ascii=False)

    def broadcast(self, event, data):
        payload = f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"
        with self.lock:
            queues = list(self.clients)
        for q in queues:
            try:
                q.put_nowait(payload)
            except queue.Full:
                pass

    def seed(self):
        seed_warnings = []
        agents_def = discover_agents(self.hermes_home)
        events = collect_activity(agents_def, warnings=seed_warnings)
        for ev in reversed(events):
            self._remember_uid(ev["uid"])
        tasks, milestones, learning_count, file_map = _load_work_full(self.brain_root, warnings=seed_warnings)
        self.seen_event_files = {k: (v[0], v[1]) for k, v in file_map.items()}
        snap = self.build_snapshot(
            agents_def=agents_def,
            activity_all=events,
            work_tuple=(tasks, milestones, learning_count),
            extra_warnings=seed_warnings,
        )
        for ev in snap['activity']:
            self._remember_uid(ev['uid'])
        self.last_sig = self.snapshot_sig(snap)

    def start(self):
        self.seed()
        threading.Thread(target=self.poll_loop, name="poller", daemon=True).start()

    def poll_loop(self):
        while not self.stop_event.is_set():
            try:
                self.poll_once()
            except Exception as exc:
                msg = f"poll_error: {type(exc).__name__}: {exc}"
                _log_err("poll_loop", msg)
                with self.lock:
                    self._poll_error = sanitize_text(msg, 200)
            else:
                with self.lock:
                    self._poll_error = None
            self.stop_event.wait(self.poll_ms / 1000.0)

    def poll_once(self):
        poll_warnings = []
        agents_def = discover_agents(self.hermes_home)
        events = collect_activity(agents_def, warnings=poll_warnings)
        for ev in reversed([e for e in events if e["uid"] not in self.seen_uids]):
            self._remember_uid(ev["uid"])
            self.broadcast("activity", ev)
        tasks, milestones, learning_count, file_map = _load_work_full(self.brain_root, warnings=poll_warnings)
        cur_files = {}
        for name, (mtime_ns, size, ts, data) in sorted(file_map.items()):
            meta = (mtime_ns, size)
            cur_files[name] = meta
            if self.seen_event_files.get(name) == meta:
                continue
            self.broadcast("activity", event_file_activity(data if isinstance(data, dict) else {}, name, ts))
        self.seen_event_files = cur_files
        snap = self.build_snapshot(
            agents_def=agents_def,
            activity_all=events,
            work_tuple=(tasks, milestones, learning_count),
            extra_warnings=poll_warnings,
        )
        for ev in reversed(snap['activity']):
            if ev['kind'] in ('opencode', 'checkpoint') and self._remember_uid(ev['uid']):
                self.broadcast('activity', ev)
        sig = self.snapshot_sig(snap)
        if sig != self.last_sig:
            self.last_sig = sig
            self.broadcast("snapshot", snap)
        now = time.time()
        if now - self.last_heartbeat >= 5.0:
            self.last_heartbeat = now
            with self.lock:
                n_clients = len(self.clients)
            if n_clients:
                self.broadcast("heartbeat", {"ts": now, "clients": n_clients})


# ---------------------------------------------------------------- HTTP layer

class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class Server6(Server):
    address_family = socket.AF_INET6


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "HermesBrainLive/1.0"

    def log_message(self, fmt, *args):
        pass

    @property
    def state(self):
        return self.server.state

    def _send(self, data, ctype, status=200):
        try:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except OSError:
            pass

    def send_json(self, obj, status=200):
        self._send(json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                   "application/json; charset=utf-8", status)

    def _client_disconnected(self):
        try:
            r, _, _ = select.select([self.connection], [], [], 0)
            if not r:
                return False
            data = self.connection.recv(1, socket.MSG_PEEK)
            return len(data) == 0
        except OSError:
            return True

    def do_GET(self):
        hosts = self.headers.get_all("Host") or []
        if len(hosts) != 1 or not is_valid_host_header(hosts[0]):
            return self.send_json({"error": "forbidden_host"}, 403)
        parsed = urlparse(self.path)
        path = parsed.path
        try:
            if path == "/":
                return self.serve_index()
            if path == "/api/health":
                st = self.state
                with st.lock:
                    n_clients = len(st.clients)
                    warns = list(st._latest_warnings)
                return self.send_json({"ok": True, "host": st.host, "port": st.port,
                                       "uptime_s": round(time.time() - st.started, 3),
                                       "clients": n_clients, "warnings": warns})
            if path == "/api/snapshot":
                return self.send_json(self.state.build_snapshot())
            if path == "/api/note":
                return self.serve_note(parse_qs(parsed.query))
            if path == "/api/stream":
                return self.serve_stream()
            return self.send_json({"error": "not_found", "path": path}, 404)
        except Exception as exc:
            _log_err("do_GET", exc)
            self.send_json({"error": "internal_error", "detail": sanitize_text(str(exc), 160)}, 500)

    def serve_index(self):
        idx = Path(__file__).resolve().parent / "index.html"
        if idx.is_file():
            try:
                return self._send(idx.read_text(encoding="utf-8", errors="replace").encode("utf-8"),
                                  "text/html; charset=utf-8")
            except OSError as exc:
                _log_err("serve_index", exc)
        html = ("<!doctype html><html><head><meta charset='utf-8'>"
                "<title>Hermes Brain Live Observatory</title></head>"
                "<body><h1>Hermes Brain Live Observatory</h1>"
                "<p>The server is running. The interface is missing (index.html).</p></body></html>")
        self._send(html.encode("utf-8"), "text/html; charset=utf-8")

    def serve_note(self, query):
        ids = query.get("id") or []
        if not ids or not ids[0].strip():
            return self.send_json({"error": "missing_id"}, 400)
        note_id = ids[0]
        if (len(note_id) > 300 or "\x00" in note_id or ":" in note_id
                or note_id.startswith(("/", "\\", "./", ".\\"))):
            return self.send_json({"error": "invalid_id"}, 400)
        raw_parts = re.split(r"[/\\]", note_id)
        if any(part in ("", ".", "..") for part in raw_parts):
            return self.send_json({"error": "invalid_id"}, 400)
        nid = note_id.replace("\\", "/")
        if nid.endswith(".md"):
            nid = nid[:-3]
        if not nid or any(part in ("", ".", "..") for part in nid.split("/")):
            return self.send_json({"error": "invalid_id"}, 400)
        bdir_raw = self.state.brain_root / "brain"
        if bdir_raw.is_symlink() or not bdir_raw.is_dir():
            return self.send_json({"error": "not_found"}, 404)
        try:
            bdir = bdir_raw.resolve(strict=True)
        except (OSError, RuntimeError):
            return self.send_json({"error": "not_found"}, 404)
        cand = bdir / (nid + ".md")
        if not is_safe_path(cand, bdir):
            return self.send_json({"error": "not_found"}, 404)
        try:
            resolved = cand.resolve(strict=True)
            if not resolved.is_relative_to(bdir):
                return self.send_json({"error": "not_found"}, 404)
            with open(resolved, "rb") as f:
                st = os.fstat(f.fileno())
                if not stat.S_ISREG(st.st_mode):
                    return self.send_json({"error": "not_found"}, 404)
                raw = f.read().decode("utf-8", errors="replace")
        except (OSError, RuntimeError):
            return self.send_json({"error": "not_found"}, 404)
        title, _ = parse_frontmatter(raw)
        parts = nid.split("/")
        region = parts[0] if len(parts) > 1 else "root"
        self.send_json({
            "id": nid,
            "title": sanitize_text(title or parts[-1], 120),
            "region": region,
            "protected": is_protected(nid),
            "size": st.st_size,
            "mtime": st.st_mtime,
            "content": sanitize_text(raw, 12000),
        })

    def serve_stream(self):
        st = self.state
        self.close_connection = True
        try:
            self.connection.settimeout(15.0)
        except OSError:
            pass
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
        except OSError:
            return
        q = queue.Queue(maxsize=200)
        with st.lock:
            st.clients.add(q)
        try:
            snap = st.build_snapshot()
            self.wfile.write(f"event: snapshot\ndata: {json.dumps(snap, ensure_ascii=False)}\n\n".encode("utf-8"))
            self.wfile.flush()
            while not st.stop_event.is_set():
                try:
                    payload = q.get(timeout=0.25)
                except queue.Empty:
                    if self._client_disconnected():
                        break
                    continue
                self.wfile.write(payload.encode("utf-8"))
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError, socket.timeout, OSError, ValueError):
            pass
        finally:
            with st.lock:
                st.clients.discard(q)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Hermes Brain Live Observatory backend (read-only)")
    ap.add_argument("--brain-root", required=True)
    ap.add_argument("--hermes-home", default=None)
    ap.add_argument("--access-db", default=None)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--poll-ms", type=int, default=900)
    args = ap.parse_args(argv)
    if args.host not in ALLOWED_HOSTS:
        print(f"error: host must be loopback {ALLOWED_HOSTS}, got {args.host!r}", file=sys.stderr)
        return 2
    state = AppState(
        brain_root=Path(args.brain_root).expanduser().resolve(),
        hermes_home=Path(args.hermes_home).expanduser().resolve() if args.hermes_home else None,
        access_db=Path(args.access_db).expanduser().resolve() if args.access_db else None,
        host=args.host, port=args.port, poll_ms=args.poll_ms)
    state.start()
    bind_host = "127.0.0.1" if args.host == "localhost" else args.host
    server_cls = Server6 if args.host == "::1" else Server
    try:
        httpd = server_cls((bind_host, args.port), Handler)
    except OSError as exc:
        print(f"error: cannot bind {bind_host}:{args.port}: {exc}", file=sys.stderr)
        state.stop_event.set()
        return 1
    httpd.state = state
    state.port = httpd.server_address[1]
    print(f"Hermes Brain Live Observatory listening on http://{args.host}:{state.port}", flush=True)
    try:
        httpd.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        state.stop_event.set()
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
