#!/usr/bin/env python3
"""insight.py — read-only audit of evidence-backed insight candidates.

Design goals (see INSIGHT.md):
  * never writes, never reaches the network, stdlib only;
  * reads only ``work/insights/*.json`` (candidate proposals), the declared
    ``work/insights/rules.json`` ledger, and evidence paths from a strict
    allowlist of repository documents;
  * never echoes quotes: only path, line, length and a short hash;
  * proposes *candidates* (never self-approves) and holds anything that is
    contradicted, expired, stale/superseded, unverifiable, or under-evidenced;
  * answers Vietnamese queries with/without diacritics; a miss returns a GAP
    with a research/measurement procedure instead of invented data.

Public API
----------
audit(root, query="", as_of=None, strict=False, max_bytes=MAX_FILE_BYTES) -> dict
render_text(result) -> str
main(argv=None) -> int
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
import re
import stat
import sys
import unicodedata
from pathlib import Path

SCHEMA = "insight.audit/1"
DEFAULT_ROOT = Path(__file__).resolve().parents[2]
MAX_FILE_BYTES = 512 * 1024
MAX_TEXT = 4000
MAX_EXAMPLES = 100
MAX_TRIGGERS = 50

# A generic word alone cannot satisfy a long trigger.
_GENERIC_TOKENS = frozenset("""
va cua cho mot cac nhung de co the nay do ra vao thi ma la voi trong tren duoi
khi lam viec nho lon hay can nen gi sao nhu nao rat cung nhieu it hon hai ba
toi ban chung minh no ho da dang bi se duoc cai do khong phai
""".split())
_TOKEN_SPLIT = re.compile(r"[^0-9a-z]+")


INSIGHT_KEYS = frozenset({"id", "mechanism", "triggers", "limit", "experiment", "review_by", "examples"})
EXAMPLE_KEYS = frozenset({"domain", "path", "quote", "stance"})
RULE_KEYS = frozenset({"key", "value", "path", "quote", "state", "replacement"})

_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_ALLOWED = (
    re.compile(r"^brain/lessons/[^/]+\.md$"),
    re.compile(r"^brain/jobs/(?:[^/]+/)*[^/]+\.md$"),
    re.compile(r"^brain/continuity/[^/]+\.md$"),
    re.compile(r"^skills/creative/[^/]+/SKILL\.md$"),
    re.compile(r"^work/learning/[^/]+\.json$"),
)
ALLOWED_GLOBS = (
    "brain/lessons/*.md",
    "brain/jobs/**/*.md",
    "brain/continuity/*.md",
    "skills/creative/*/SKILL.md",
    "work/learning/*.json",
)
FILE_ATTRIBUTE_REPARSE_POINT = 0x400

_NEXT_STEPS = {
    "counter_evidence": [
        "Design an experiment to isolate the condition in the counterexample.",
        "If the counterexample holds, narrow the limit or reject the principle. Keep the counterexample on record.",
    ],
    "insufficient_evidence": [
        "Add an independent supporting source from another domain.",
        "Each example requires an allowed path and a verbatim quote of at least 12 characters.",
    ],
    "quote_mismatch": [
        "Check the source at the specified line and correct the quote or path.",
        "Never change a source just to match a quote.",
    ],
    "review_expired": [
        "Rerun the declared experiment and record measurements.",
        "Update review_by only after receiving new results. Keep the earlier history.",
    ],
    "stale_source": ["Replace stale evidence with a current source and retain the old record."],
    "superseded_source": ["Use a current replacement. Superseded sources are for historical reference only."],
    "source_review_expired": ["Review overdue evidence and record the new source."],
    "source_unreadable": ["Check the allowed path, file size, existence and absence of links or junctions."],
    "source_unverifiable": ["Cannot determine the state of the JSON source. Correct it or use another source."],
    "path_rejected": ["Use only allowed relative paths without links, junctions or parent references."],
    "duplicate_source_content": [
        "Supporting sources must differ in path, domain, normalized content hash and excerpt.",
        "Copies count as one source. Find independent evidence before proposing a principle.",
    ],
}

_GAP_STEPS = [
    "Look for evidence in brain/lessons, brain/jobs, brain/continuity, skills/creative/*/SKILL.md or work/learning.",
    "Quote at least 12 characters verbatim per source. Specify a support or counter stance and a domain slug.",
    "Define the variable, sample, timing and rejection threshold before collecting data.",
    "Write work/insights/<slug>.json only with at least two supporting sources in at least two domains. Set review_by.",
]


# --------------------------------------------------------------------- errors
class _Reject(Exception):
    def __init__(self, code, detail=""):
        super().__init__(code)
        self.code = code
        self.detail = detail or ""


class _DupKey(Exception):
    pass


# --------------------------------------------------------------------- paths
def _norm_rel(rel):
    """Structural validation of a relative path; returns a POSIX-style string."""
    if not isinstance(rel, str):
        raise _Reject("path_not_string")
    s = rel.strip()
    if not s:
        raise _Reject("path_empty")
    if "\x00" in s:
        raise _Reject("path_nul")
    if len(s) > 400:
        raise _Reject("path_too_long")
    s = s.replace("\\", "/")
    if s.startswith("/") or s.startswith("//") or re.match(r"^[A-Za-z]:", s):
        raise _Reject("path_absolute")
    parts = s.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise _Reject("path_traversal")
    return s


def _is_reparse(path):
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    return bool(getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT)


def _resolve(root, rel, allowlist=True):
    norm = _norm_rel(rel)
    if allowlist and not any(p.match(norm) for p in _ALLOWED):
        raise _Reject("path_not_allowed")
    cand = root / norm
    cur = root
    for part in norm.split("/"):
        cur = cur / part
        if _is_reparse(cur):
            raise _Reject("path_link")
    try:
        real = os.path.realpath(cand)
        root_s = os.path.normcase(os.path.realpath(str(root)))
        if os.path.commonpath([root_s, os.path.normcase(real)]) != root_s:
            raise _Reject("path_escape")
    except ValueError:
        raise _Reject("path_escape")
    return cand, norm


def _read_text(path, max_bytes):
    try:
        st = os.stat(path)
    except FileNotFoundError:
        raise _Reject("source_missing")
    except OSError:
        raise _Reject("source_unreadable")
    if not stat.S_ISREG(st.st_mode):
        raise _Reject("not_regular_file")
    if st.st_size > max_bytes:
        raise _Reject("file_too_large")
    try:
        data = Path(path).read_bytes()
    except FileNotFoundError:
        raise _Reject("source_missing")
    except OSError:
        raise _Reject("source_unreadable")
    if len(data) > max_bytes:
        raise _Reject("file_too_large")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise _Reject("bad_encoding")


# --------------------------------------------------------------------- json
def _pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise _DupKey(str(k))
        out[k] = v
    return out


def _loads(text):
    try:
        return json.loads(text, object_pairs_hook=_pairs)
    except _DupKey as e:
        raise _Reject("duplicate_key", "key=" + str(e)[:60])
    except json.JSONDecodeError as e:
        raise _Reject("bad_json", f"line={e.lineno}")


# --------------------------------------------------------------------- text
def _norm_nl(s):
    return s.replace("\r\n", "\n").replace("\r", "\n")


def _nfc(s):
    return unicodedata.normalize("NFC", s)


def _fold(s):
    d = unicodedata.normalize("NFD", s)
    d = "".join(ch for ch in d if not unicodedata.combining(ch))
    d = d.replace("đ", "d").replace("Đ", "D")
    return re.sub(r"\s+", " ", d).strip().casefold()


def _sha(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def _quote_key(q):
    return re.sub(r"\s+", " ", _nfc(_norm_nl(q)).strip())


def _doc_hash(text):
    """Hash the text after normalizing line endings and NFC."""
    return _sha(_nfc(_norm_nl(text)))


def _quote_key_hash(q):
    return _sha(_quote_key(q))[:16]


def _pair_ok(a, b):
    """Require different paths, domains, content hashes and excerpts for independent support."""
    if a["path"] == b["path"]:
        return False
    if not a["doc_sha256"] or a["doc_sha256"] == b["doc_sha256"]:
        return False
    if a["quote_norm_sha256"] == b["quote_norm_sha256"]:
        return False
    return any(da != db for da in a["domains"] for db in b["domains"])


def _pair_domains(a, b):
    for da in a["domains"]:
        for db in b["domains"]:
            if da != db:
                return da, db
    return (a["domains"] or [""])[0], (b["domains"] or [""])[0]


def _support_pairs(items):
    ordered = sorted(items, key=lambda m: (m["path"], m["line"]))
    out = []
    for i in range(len(ordered)):
        for j in range(i + 1, len(ordered)):
            if _pair_ok(ordered[i], ordered[j]):
                out.append((ordered[i], ordered[j]))
    return out


def _source_duplicates(items):
    """Identical content or quotes count as a single source."""
    out = []
    by_doc, by_quote = {}, {}
    for m in items:
        by_doc.setdefault(m["doc_sha256"], []).append(m)
        by_quote.setdefault(m["quote_norm_sha256"], []).append(m)
    for h, ms in sorted(by_doc.items()):
        paths = sorted({m["path"] for m in ms})
        if h and len(paths) > 1:
            out.append({"kind": "same_content", "doc_sha256": h, "paths": paths})
    for h, ms in sorted(by_quote.items()):
        paths = sorted({m["path"] for m in ms})
        if len(paths) > 1:
            out.append({"kind": "same_quote", "quote_sha256": h, "paths": paths})
    return out


def _find_quote(text, quote):
    t = _nfc(_norm_nl(text))
    q = _nfc(_norm_nl(quote)).strip()
    idx = t.find(q)
    if idx < 0:
        return -1, 0
    return idx, t.count("\n", 0, idx) + 1


def _frontmatter(text):
    t = _norm_nl(text)
    if not t.startswith("---\n"):
        return {}
    end = t.find("\n---", 4)
    if end < 0:
        return {}
    fm = {}
    for line in t[4:end].splitlines():
        if ":" in line and not line.lstrip().startswith("#"):
            k, v = line.split(":", 1)
            fm[k.strip().lower()] = v.strip().strip("'\"")
    return fm


def _preview(s, n=200):
    return s if len(s) <= n else s[:n] + "…"


def _safe_text(v):
    return _preview(v, MAX_TEXT) if isinstance(v, str) else ""


def _add_finding(findings, scope, ident, code, path="", line=0, detail=""):
    key = (scope, ident, code, path, line)
    for x in findings:
        if (x["scope"], x["id"], x["code"], x["path"], x["line"]) == key:
            return
    findings.append({
        "scope": scope,
        "id": ident,
        "code": code,
        "path": path,
        "line": line,
        "detail": _preview(str(detail), 160),
    })


# --------------------------------------------------------------------- ctx
class _Ctx:
    def __init__(self, root, as_of, max_bytes):
        self.root = root
        self.as_of = as_of
        self.max_bytes = max_bytes
        self.cache = {}

    def read(self, rel):
        if rel in self.cache:
            return self.cache[rel]
        try:
            cand, norm = _resolve(self.root, rel, allowlist=True)
        except _Reject as e:
            shown = rel.replace("\\", "/") if isinstance(rel, str) else ""
            out = (shown, None, e.code)
        else:
            try:
                out = (norm, _read_text(cand, self.max_bytes), None)
            except _Reject as e:
                out = (norm, None, e.code)
        self.cache[rel] = out
        return out

    def doc_hash(self, rel):
        """Return the normalized document hash or an empty string on read failure."""
        key = ("doc", rel)
        if key not in self.cache:
            got = self.cache.get(rel)
            text = got[1] if got else None
            self.cache[key] = _doc_hash(text)[:16] if text is not None else ""
        return self.cache[key]

    def source_flags(self, norm, text):
        key = ("flags", norm)
        if key in self.cache:
            return self.cache[key]
        flags = {"stale": False, "superseded": False, "review_expired": False, "error": None}
        try:
            if norm.endswith(".json"):
                doc = _loads(text)
                if isinstance(doc, dict):
                    flags["stale"] = doc.get("stale") is True
                    flags["superseded"] = str(doc.get("status", "")).strip().lower() == "superseded"
                    rb = doc.get("review_by")
                else:
                    rb = None
            else:
                fm = _frontmatter(text)
                flags["stale"] = fm.get("stale", "").lower() in ("true", "yes", "1")
                flags["superseded"] = fm.get("status", "").lower() == "superseded"
                rb = fm.get("review_by", "")
            if isinstance(rb, str) and _DATE.match(rb.strip()):
                try:
                    if _dt.date.fromisoformat(rb.strip()) < self.as_of:
                        flags["review_expired"] = True
                except ValueError:
                    pass
        except _Reject as e:
            flags["error"] = e.code
        self.cache[key] = flags
        return flags


# --------------------------------------------------------------------- dates
def _parse_date(value):
    if value is None:
        return _dt.date.today()
    if isinstance(value, _dt.datetime):
        return value.date()
    if isinstance(value, _dt.date):
        return value
    if isinstance(value, str):
        s = value.strip()
        if not _DATE.match(s):
            raise ValueError("as_of_invalid: expected YYYY-MM-DD, received " + s[:12])
        try:
            return _dt.date.fromisoformat(s)
        except ValueError:
            raise ValueError("as_of_invalid: nonexistent date " + s[:12])
    raise ValueError("as_of_invalid: expected a YYYY-MM-DD string")


# --------------------------------------------------------------------- scan
def _scan_insights(ctx, findings):
    d = ctx.root / "work" / "insights"
    try:
        st = os.stat(d)
    except FileNotFoundError:
        return []
    except OSError:
        _add_finding(findings, "scan", "work/insights", "dir_unreadable", "work/insights")
        return []
    if not stat.S_ISDIR(st.st_mode):
        _add_finding(findings, "scan", "work/insights", "dir_invalid", "work/insights")
        return []
    if _is_reparse(d):
        _add_finding(findings, "scan", "work/insights", "path_link", "work/insights")
        return []
    files = []
    try:
        with os.scandir(d) as it:
            entries = sorted(it, key=lambda e: e.name)
    except OSError:
        _add_finding(findings, "scan", "work/insights", "dir_unreadable", "work/insights")
        return []
    for e in entries:
        name = e.name
        if not name.endswith(".json") or name == "rules.json":
            continue
        p = d / name
        if _is_reparse(p) or e.is_symlink():
            _add_finding(findings, "scan", Path(name).stem, "path_link", f"work/insights/{name}")
            continue
        try:
            if not e.is_file(follow_symlinks=False):
                continue
        except OSError:
            continue
        files.append(p)
    return files


# --------------------------------------------------------------------- insight
def _shell(stem):
    return {
        "id": stem,
        "status": "candidate",
        "mechanism": "",
        "triggers": [],
        "limit": "",
        "experiment": "",
        "review_by": "",
        "evidence": [],
        "support": {"sources": 0, "domains": 0, "domains_list": [], "examples": 0},
        "holds": [],
        "invalid": [],
        "rejected": [],
    }


def _validate_insight(doc, stem):
    errs = []
    if not isinstance(doc, dict):
        return [("not_object", "Insight must be an object")]
    if set(doc) != INSIGHT_KEYS:
        missing = ",".join(sorted(INSIGHT_KEYS - set(doc)))
        extra = ",".join(sorted(set(doc) - INSIGHT_KEYS))
        errs.append(("schema_keys", f"missing={missing};extra={extra}"))
    idv = doc.get("id")
    if not isinstance(idv, str) or not _SLUG.match(idv):
        errs.append(("bad_slug", "id"))
    elif idv != stem:
        errs.append(("id_mismatch", f"{idv}!={stem}"))
    for f in ("mechanism", "limit", "experiment"):
        v = doc.get(f)
        if not isinstance(v, str) or not v.strip():
            errs.append(("empty_field", f))
        elif len(v) > MAX_TEXT:
            errs.append(("text_too_long", f))
    tr = doc.get("triggers")
    if not isinstance(tr, list) or not tr or len(tr) > MAX_TRIGGERS:
        errs.append(("triggers_invalid", "Expected a list of size 1..%d" % MAX_TRIGGERS))
    else:
        for i, t in enumerate(tr):
            if not isinstance(t, str) or not (2 <= len(t.strip()) <= 200):
                errs.append(("triggers_invalid", f"item={i}"))
                break
    rb = doc.get("review_by")
    if not isinstance(rb, str) or not _DATE.match(rb.strip()):
        errs.append(("review_by_invalid", "Expected YYYY-MM-DD"))
    else:
        try:
            _dt.date.fromisoformat(rb.strip())
        except ValueError:
            errs.append(("review_by_invalid", "Nonexistent date"))
    ex = doc.get("examples")
    if not isinstance(ex, list) or not ex:
        errs.append(("no_examples", "At least one example required"))
    elif len(ex) > MAX_EXAMPLES:
        errs.append(("too_many_examples", str(len(ex))))
    else:
        for i, e in enumerate(ex):
            if not isinstance(e, dict) or set(e) != EXAMPLE_KEYS:
                errs.append(("example_invalid", f"index={i}"))
                break
            if not isinstance(e.get("domain"), str) or not _SLUG.match(e["domain"]):
                errs.append(("bad_slug", f"domain={i}"))
                break
            if e.get("stance") not in ("support", "counter"):
                errs.append(("bad_stance", f"index={i}"))
                break
            q = e.get("quote")
            if not isinstance(q, str) or len(q.strip()) < 12:
                errs.append(("quote_too_short", f"index={i}"))
                break
            if not isinstance(e.get("path"), str):
                errs.append(("example_invalid", f"path={i}"))
                break
    return errs


def _audit_insight(ctx, path, findings):
    stem = path.stem
    rel = f"work/insights/{path.name}"
    rec = _shell(stem)
    try:
        text = _read_text(path, ctx.max_bytes)
        doc = _loads(text)
    except _Reject as e:
        rec["status"] = "invalid"
        rec["invalid"].append({"code": e.code, "detail": _preview(e.detail)})
        _add_finding(findings, "insight", stem, e.code, rel, 0, e.detail)
        return rec

    errs = _validate_insight(doc, stem)
    if errs:
        rec["status"] = "invalid"
        for code, detail in errs:
            rec["invalid"].append({"code": code, "detail": _preview(detail)})
            _add_finding(findings, "insight", stem, code, rel, 0, detail)
        if isinstance(doc, dict):
            rec["mechanism"] = _safe_text(doc.get("mechanism"))
            rec["limit"] = _safe_text(doc.get("limit"))
            rec["experiment"] = _safe_text(doc.get("experiment"))
            rb = doc.get("review_by")
            rec["review_by"] = rb if isinstance(rb, str) and len(rb) <= 20 else ""
            tr = doc.get("triggers")
            if isinstance(tr, list):
                rec["triggers"] = [t for t in tr if isinstance(t, str) and len(t) <= 200][:MAX_TRIGGERS]
        return rec

    rec["mechanism"] = doc["mechanism"]
    rec["triggers"] = list(doc["triggers"])
    rec["limit"] = doc["limit"]
    rec["experiment"] = doc["experiment"]
    rec["review_by"] = doc["review_by"]

    merged = {}
    order = []
    holds = {}

    def add_hold(code, reason, research=(), steps=()):
        h = holds.get(code)
        if h is None:
            h = {"code": code, "reason": reason, "research": [], "next_steps": list(steps)}
            holds[code] = h
        for item in research:
            if not any(x["path"] == item["path"] and x["line"] == item["line"] for x in h["research"]):
                h["research"].append({"path": item["path"], "line": int(item.get("line") or 0)})

    support_paths = set()
    support_domains = set()
    counter_items = []
    support_examples = 0

    def reject(dom, relp, stance, quote, code, norm=""):
        rec["rejected"].append({
            "domain": dom,
            "path": norm or (relp.replace("\\", "/") if isinstance(relp, str) else ""),
            "stance": stance,
            "code": code,
            "quote_len": len(quote) if isinstance(quote, str) else 0,
            "quote_sha256": _sha(quote.strip())[:12] if isinstance(quote, str) and quote.strip() else "",
        })

    for i, e in enumerate(doc["examples"]):
        relp = e["path"]
        dom = e["domain"]
        stance = e["stance"]
        quote = e["quote"].strip()
        norm, src, code = ctx.read(relp)
        if src is None:
            hold_code = "path_rejected" if code.startswith("path_") else "source_unreadable"
            _add_finding(findings, "insight", stem, code, norm, 0, "evidence unreadable")
            add_hold(hold_code, "Cannot read evidence. Do not rely on it to propose a principle.",
                     [{"path": norm, "line": 0}], _NEXT_STEPS[hold_code])
            reject(dom, relp, stance, quote, code, norm)
            continue
        flags = ctx.source_flags(norm, src)
        if flags["error"]:
            _add_finding(findings, "insight", stem, flags["error"], norm, 0, "source state unreadable")
            add_hold("source_unverifiable", "Cannot verify JSON source status.",
                     [{"path": norm, "line": 0}], _NEXT_STEPS["source_unverifiable"])
            reject(dom, relp, stance, quote, flags["error"], norm)
            continue
        if flags["stale"]:
            add_hold("stale_source", "Source declares stale=true.",
                     [{"path": norm, "line": 0}], _NEXT_STEPS["stale_source"])
        if flags["superseded"]:
            add_hold("superseded_source", "Source status is superseded. Use for history only.",
                     [{"path": norm, "line": 0}], _NEXT_STEPS["superseded_source"])
        if flags["review_expired"]:
            add_hold("source_review_expired", "Source review is overdue.",
                     [{"path": norm, "line": 0}], _NEXT_STEPS["source_review_expired"])

        idx, line = _find_quote(src, quote)
        if idx < 0:
            _add_finding(findings, "insight", stem, "quote_not_found", norm, 0, "quote mismatch")
            add_hold("quote_mismatch", "Quote does not match the original text.",
                     [{"path": norm, "line": 0}], _NEXT_STEPS["quote_mismatch"])
            reject(dom, relp, stance, quote, "quote_not_found", norm)
            continue

        key = (norm, _quote_key(quote))
        if key in merged:
            m = merged[key]
            m["merged"] += 1
            if stance == "counter":
                m["stance"] = "counter"
            if dom not in m["domains"]:
                m["domains"].append(dom)
        else:
            m = {
                "domain": dom,
                "domains": [dom],
                "path": norm,
                "stance": stance,
                "line": line,
                "quote_len": len(quote),
                "quote_sha256": _sha(quote)[:12],
                "quote_norm_sha256": _quote_key_hash(quote),
                "doc_sha256": ctx.doc_hash(relp),
                "merged": 1,
            }
            merged[key] = m
            order.append(key)

    rec["evidence"] = sorted((merged[k] for k in order), key=lambda m: (m["path"], m["line"]))
    support_items = [m for m in merged.values() if m["stance"] == "support"]
    counter_items = [m for m in merged.values() if m["stance"] == "counter"]
    for m in support_items:
        support_paths.add(m["path"])
        support_domains.update(m["domains"])
    support_examples = len(support_items)
    source_hashes = {m["doc_sha256"] for m in support_items if m["doc_sha256"]}
    pairs = _support_pairs(support_items)
    duplicates = _source_duplicates(support_items)

    pair_view = []
    if pairs:
        a, b = pairs[0]
        da, db = _pair_domains(a, b)
        pair_view = [
            {"path": a["path"], "line": a["line"], "domain": da},
            {"path": b["path"], "line": b["line"], "domain": db},
        ]

    rec["support"] = {
        "sources": len(source_hashes),
        "paths": len(support_paths),
        "domains": len(support_domains),
        "domains_list": sorted(support_domains),
        "examples": support_examples,
        "pairs": len(pairs),
        "pair": pair_view,
        "duplicates": duplicates,
    }

    if counter_items:
        add_hold(
            "counter_evidence",
            "Counterexample present. Resolve the conflict before considering this principle as a candidate.",
            [{"path": m["path"], "line": m["line"]} for m in counter_items],
            _NEXT_STEPS["counter_evidence"],
        )
    if not pairs:
        if duplicates:
            add_hold(
                "duplicate_source_content",
                "Identical supporting content or quotes count once. "
                "No independent pair yet.",
                [{"path": p, "line": 0} for d in duplicates for p in d["paths"]],
                _NEXT_STEPS["duplicate_source_content"],
            )
        add_hold(
            "insufficient_evidence",
            f"Found {len(source_hashes)} independent sources / {len(support_domains)} domains / "
            f"{len(pairs)} valid pairs. Require at least one pair with distinct paths, domains, content and excerpts.",
            [{"path": p, "line": 0} for p in sorted(support_paths)],
            _NEXT_STEPS["insufficient_evidence"],
        )

    try:
        if _dt.date.fromisoformat(rec["review_by"].strip()) < ctx.as_of:
            add_hold(
                "review_expired",
                f"review_by {rec['review_by']} has passed as of {ctx.as_of.isoformat()}.",
                [{"path": m["path"], "line": m["line"]} for m in rec["evidence"]],
                _NEXT_STEPS["review_expired"],
            )
    except ValueError:
        pass

    rec["holds"] = list(holds.values())
    rec["status"] = "hold" if rec["holds"] else "candidate"
    return rec


# --------------------------------------------------------------------- rules
def _find_cycles(graph):
    state = {}
    out = []

    def visit(node, path):
        state[node] = 1
        path.append(node)
        nxt = graph.get(node)
        if nxt in graph:
            if state.get(nxt) == 1:
                out.append(path[path.index(nxt):])
            elif state.get(nxt, 0) == 0:
                visit(nxt, path)
        path.pop()
        state[node] = 2

    for node in list(graph):
        if state.get(node, 0) == 0:
            visit(node, [])
    return out


def _audit_rules(ctx, findings):
    out = {"entries": [], "conflicts": [], "holds": [], "effective": {}, "missing": False}
    rel = "work/insights/rules.json"
    try:
        cand, norm = _resolve(ctx.root, rel, allowlist=False)
        text = _read_text(cand, ctx.max_bytes)
    except _Reject as e:
        if e.code == "source_missing":
            out["missing"] = True
        else:
            _add_finding(findings, "rules", "rules", e.code, rel, 0, e.detail)
            out["holds"].append({"code": e.code, "key": "", "path": rel, "line": 0,
                                 "reason": "Cannot read rules.json"})
        return out
    try:
        doc = _loads(text)
    except _Reject as e:
        _add_finding(findings, "rules", "rules", e.code, rel, 0, e.detail)
        out["holds"].append({"code": e.code, "key": "", "path": rel, "line": 0,
                             "reason": "Invalid JSON in rules.json"})
        return out
    if not isinstance(doc, list):
        _add_finding(findings, "rules", "rules", "schema_keys", rel, 0, "rules.json must contain a list")
        out["holds"].append({"code": "schema_keys", "key": "", "path": rel, "line": 0,
                             "reason": "rules.json must contain a list"})
        return out

    for i, raw in enumerate(doc):
        ent = {
            "index": i, "key": "", "value": "", "path": "", "state": "",
            "replacement": "", "line": 0, "quote_sha256": "", "status": "hold", "holds": [],
        }
        holds = []

        def bad(code, reason):
            holds.append({"code": code, "key": ent["key"], "path": ent["path"],
                          "line": ent["line"], "reason": reason})

        if not isinstance(raw, dict) or set(raw) != RULE_KEYS:
            bad("schema_keys", "Missing or unexpected schema keys.")
            ent["holds"] = holds
            out["entries"].append(ent)
            out["holds"].extend(holds)
            continue

        key, val = raw.get("key"), raw.get("value")
        path, quote = raw.get("path"), raw.get("quote")
        stt, rep = raw.get("state"), raw.get("replacement")
        ent["key"] = key if isinstance(key, str) else ""
        ent["value"] = val if isinstance(val, str) else ""
        ent["path"] = path.replace("\\", "/") if isinstance(path, str) else ""
        ent["state"] = stt if isinstance(stt, str) else ""
        ent["replacement"] = rep if isinstance(rep, str) else ""

        if not isinstance(key, str) or not _SLUG.match(key):
            bad("bad_slug", "Key must be a slug.")
        if not isinstance(val, str) or not val.strip() or len(val) > 1000:
            bad("bad_value", "Value must contain 1 to 1,000 characters.")
        if stt not in ("active", "superseded"):
            bad("invalid_state", "State must be active or superseded.")
        if not isinstance(rep, str) or (rep and not _SLUG.match(rep)):
            bad("bad_replacement", "Replacement must be a slug or empty.")
        elif stt == "active" and rep != "":
            bad("invalid_replacement", "Active rules require an empty replacement.")

        if isinstance(path, str):
            norm_p, src, code = ctx.read(path)
            ent["path"] = norm_p
            if src is None:
                bad(code, "Cannot read the rule source.")
            else:
                flags = ctx.source_flags(norm_p, src)
                if flags["error"]:
                    bad(flags["error"], "Cannot verify rule source status.")
                if flags["stale"]:
                    bad("stale_source", "Rule source declares stale=true.")
                if flags["superseded"]:
                    bad("superseded_source", "Rule source is superseded.")
                if flags["review_expired"]:
                    bad("source_review_expired", "Rule source review is overdue.")
                if not isinstance(quote, str) or len(quote.strip()) < 12:
                    bad("quote_too_short", "Quote must contain at least 12 characters.")
                else:
                    idx, line = _find_quote(src, quote)
                    ent["line"] = line
                    ent["quote_sha256"] = _sha(quote.strip())[:12]
                    if idx < 0:
                        bad("quote_not_found", "Verbatim quote mismatch.")
        else:
            bad("bad_path", "Path must be a string.")

        if holds:
            ent["holds"] = holds
            out["holds"].extend(holds)
        else:
            ent["status"] = ent["state"]
        out["entries"].append(ent)

    valid = [e for e in out["entries"] if e["status"] in ("active", "superseded")]
    by_key = {}
    for e in valid:
        if e["status"] == "active":
            by_key.setdefault(e["key"], []).append(e)

    conflicted = set()
    for k, ents in by_key.items():
        fps = {}
        for e in ents:
            fps.setdefault(_sha(e["value"].strip())[:12], []).append(e)
        if len(fps) > 1:
            conflicted.add(k)
            out["conflicts"].append({
                "code": "active_value_conflict",
                "key": k,
                "sources": [{"path": e["path"], "line": e["line"], "entry_index": e["index"]} for e in ents],
                "value_hashes": sorted(fps),
            })

    active_keys = set(by_key)
    valid_keys = {e["key"] for e in valid}
    for e in valid:
        if e["status"] != "superseded":
            continue
        rep = e["replacement"]
        src = [{"path": e["path"], "line": e["line"], "entry_index": e["index"]}]
        if not rep:
            out["conflicts"].append({"code": "replacement_missing", "key": e["key"], "sources": src})
        elif rep != e["key"] and rep not in valid_keys:
            out["conflicts"].append({"code": "replacement_dangling", "key": e["key"], "sources": src})
        elif rep == e["key"] and e["key"] not in active_keys:
            out["conflicts"].append({"code": "replacement_self", "key": e["key"], "sources": src})

    graph = {
        e["key"]: e["replacement"]
        for e in valid
        if e["status"] == "superseded" and e["replacement"] and e["replacement"] != e["key"]
    }
    seen_cycles = set()
    for cyc in _find_cycles(graph):
        sig = frozenset(cyc)
        if sig in seen_cycles:
            continue
        seen_cycles.add(sig)
        srcs = [
            {"path": e["path"], "line": e["line"], "entry_index": e["index"]}
            for e in valid if e["status"] == "superseded" and e["key"] in sig
        ]
        out["conflicts"].append({"code": "replacement_cycle", "key": cyc[0], "sources": srcs})

    held_by_key = {}
    for e in out["entries"]:
        if e["status"] == "hold" and e["key"]:
            held_by_key.setdefault(e["key"], []).append(e)

    blocked = set()
    for k in sorted(held_by_key):
        others = [e for e in out["entries"]
                  if e["key"] == k and e["status"] in ("active", "superseded")]
        if not others:
            continue
        blocked.add(k)
        out["conflicts"].append({
            "code": "key_unverified_duplicate",
            "key": k,
            "reason": "At least one declaration for this key is unverifiable due to an expired, stale or superseded source or an incorrect quote. "
                      "Do not treat this key as valid.",
            "sources": [
                {"path": e["path"], "line": e["line"], "entry_index": e["index"], "status": e["status"]}
                for e in held_by_key[k] + others
            ],
        })

    for k, ents in by_key.items():
        if k in conflicted or k in blocked:
            continue
        values = {_sha(e["value"].strip())[:12]: e["value"] for e in ents}
        if len(values) == 1:
            out["effective"][k] = next(iter(values.values()))

    for e in out["entries"]:
        full = e["value"]
        e["value"] = _preview(full, 240)
        e["value_len"] = len(full)
    return out


# --------------------------------------------------------------------- query
def _tokens(s):
    return [t for t in _TOKEN_SPLIT.split(_fold(s)) if t]


def _trigger_hit(q, trigger):
    """Match whole normalized tokens. A single generic term cannot match a long trigger.    """
    if not isinstance(q, str) or not isinstance(trigger, str):
        return False
    q_tokens = _tokens(q)
    t_tokens = _tokens(trigger)
    if not q_tokens or not t_tokens:
        return False
    if len(q_tokens) == 1:
        tok = q_tokens[0]
        return len(tok) >= 3 and tok not in _GENERIC_TOKENS and tok in t_tokens
    if all(tok in t_tokens for tok in q_tokens):
        return any(tok not in _GENERIC_TOKENS for tok in q_tokens)
    if all(tok in q_tokens for tok in t_tokens):
        return any(tok not in _GENERIC_TOKENS for tok in t_tokens)
    return False


def _query_matches(insights, query):
    q = _fold(query)
    if not q:
        return []
    matches = []
    for rec in insights:
        if rec["status"] == "invalid":
            continue
        hits = [t for t in rec["triggers"] if _trigger_hit(q, t)]
        if not hits:
            continue
        matches.append({
            "id": rec["id"],
            "status": rec["status"],
            "solution": rec["status"] == "candidate",
            "score": len(hits),
            "triggers_matched": hits,
            "mechanism": rec["mechanism"],
            "limit": rec["limit"],
            "experiment": rec["experiment"],
            "review_by": rec["review_by"],
            "evidence": [
                {"path": e["path"], "line": e["line"], "stance": e["stance"], "domain": e["domain"]}
                for e in rec["evidence"]
            ],
            "holds": [h["code"] for h in rec["holds"]],
        })
    matches.sort(key=lambda m: (-m["score"], m["id"]))
    return matches


# --------------------------------------------------------------------- audit
def audit(root, query="", as_of=None, strict=False, max_bytes=MAX_FILE_BYTES, require_rules=False):
    """Audit insight proposals without writing anything. Returns a JSON dict."""
    root_path = Path(root)
    root_real = Path(os.path.realpath(str(root_path)))
    as_of_date = _parse_date(as_of)
    cap = int(max_bytes)
    if cap <= 0:
        raise ValueError("max_bytes_invalid")
    ctx = _Ctx(root_real, as_of_date, cap)

    findings = []
    files = _scan_insights(ctx, findings)
    insights = []
    for p in files:
        try:
            insights.append(_audit_insight(ctx, p, findings))
        except Exception as e:  # never crash the audit on one weird file
            stem = p.stem
            rec = _shell(stem)
            rec["status"] = "invalid"
            rec["invalid"].append({"code": "audit_error", "detail": type(e).__name__})
            _add_finding(findings, "insight", stem, "audit_error", f"work/insights/{p.name}",
                         0, type(e).__name__)
            insights.append(rec)
    insights.sort(key=lambda r: r["id"])

    rules = _audit_rules(ctx, findings)
    rules_missing_required = bool(require_rules) and rules["missing"]
    if rules_missing_required:
        _add_finding(findings, "rules", "rules", "rules_missing", "work/insights/rules.json", 0,
                     "--require-rules: missing file")
        rules["holds"].append({
            "code": "rules_missing", "key": "", "path": "work/insights/rules.json", "line": 0,
            "reason": "Rule checks were requested but work/insights/rules.json is missing.",
        })

    q_text = str(query).strip()
    matches = _query_matches(insights, query) if q_text else []
    solutions = [m for m in matches if m["solution"]]

    gap = None
    if q_text and not matches:
        gap = {
            "code": "no_trigger_match",
            "query": q_text[:200],
            "message": "No matching triggers. Do not fabricate substitutes.",
            "suggestions": list(_GAP_STEPS),
            "required_paths": list(ALLOWED_GLOBS),
        }
    elif q_text and not solutions:
        gap = {
            "code": "no_solution_match",
            "query": q_text[:200],
            "message": "An insight matched but is on HOLD. Do not use it as a solution. "
                       "Resolve the hold first.",
            "suggestions": list(_GAP_STEPS),
            "required_paths": list(ALLOWED_GLOBS),
            "held": [m["id"] for m in matches],
        }

    invalid_records = sum(1 for r in insights if r["status"] == "invalid")
    hold_records = sum(1 for r in insights if r["status"] == "hold")
    candidates = sum(1 for r in insights if r["status"] == "candidate")
    no_records = len(files) == 0

    reasons = []
    if invalid_records or findings:
        reasons.append("invalid")
    if rules["conflicts"]:
        reasons.append("conflict")
    if hold_records or rules["holds"]:
        reasons.append("hold")
    if no_records:
        reasons.append("no_records")
    if gap:
        reasons.append("gap")
    if rules_missing_required:
        reasons.append("rules_missing")

    strict_failed = bool(reasons)
    summary = {
        "insight_files": len(files),
        "candidates": candidates,
        "holds": hold_records,
        "invalid": invalid_records,
        "invalid_findings": len(findings),
        "rule_entries": len(rules["entries"]),
        "rule_conflicts": len(rules["conflicts"]),
        "rule_holds": len(rules["holds"]),
        "rules_missing": bool(rules["missing"]),
        "gap": gap is not None,
        "solutions": len(solutions),
        "no_records": no_records,
        "strict_reasons": reasons,
    }

    return {
        "schema": SCHEMA,
        "root": str(root_path),
        "as_of": as_of_date.isoformat(),
        "query": str(query) if str(query).strip() else None,
        "summary": summary,
        "insights": insights,
        "matches": matches,
        "rules": rules,
        "invalid": findings,
        "gap": gap,
        "strict_requested": bool(strict),
        "strict_failed": strict_failed,
        "ok": not strict_failed,
    }


# --------------------------------------------------------------------- render
def render_text(result):
    """Human-readable summary. Never prints quotes or long free text."""
    out = []
    out.append(f"INSIGHT audit  schema={result['schema']}")
    out.append(f"root={result['root']}")
    out.append(f"as_of={result['as_of']}  query={result['query'] or '-'}")
    s = result["summary"]
    out.append(
        f"insights: {s['insight_files']} file | candidate {s['candidates']} | "
        f"hold {s['holds']} | invalid {s['invalid']} | findings {s['invalid_findings']}"
    )
    for rec in result["insights"]:
        sup = rec["support"]
        out.append(
            f"  [{rec['status']}] {rec['id']}  sources={sup['sources']} paths={sup['paths']} "
            f"domains={sup['domains']} pairs={sup['pairs']}"
        )
        for d in sup["duplicates"][:3]:
            kind = "identical content" if d["kind"] == "same_content" else "identical excerpt"
            out.append(f"    duplicate source ({kind}): " + ", ".join(d["paths"][:3]))
        for h in rec["holds"]:
            loc = ", ".join(f"{x['path']}:{x['line']}" for x in h["research"][:3])
            out.append(f"    hold {h['code']}" + (f" @ {loc}" if loc else ""))
            for step in h["next_steps"][:1]:
                out.append(f"      -> {step}")
    if result["matches"]:
        out.append("matches:")
        for m in result["matches"]:
            if m["solution"]:
                out.append(f"  {m['id']} [candidate] score={m['score']}")
                out.append(f"    limit: {_preview(m['limit'], 120)}")
                out.append(f"    experiment: {_preview(m['experiment'], 120)}")
                for e in m["evidence"][:5]:
                    out.append(f"    {e['path']}:{e['line']} ({e['stance']})")
            else:
                out.append(
                    f"  {m['id']} [HOLD — unresolved] score={m['score']} "
                    f"hold={','.join(m['holds']) or '-'}"
                )
                out.append("    -> resolve the hold before use (see research/next_steps)")
    if result["gap"]:
        out.append("GAP: " + _preview(result["gap"]["message"], 160))
        for step in result["gap"]["suggestions"]:
            out.append("  - " + _preview(step, 160))
    rules = result["rules"]
    out.append(
        f"rules: {len(rules['entries'])} entries | conflicts {len(rules['conflicts'])} | "
        f"holds {len(rules['holds'])} | effective {len(rules['effective'])}"
    )
    for c in rules["conflicts"]:
        loc = ", ".join(f"{x['path']}:{x['line']}" for x in c["sources"][:3])
        out.append(f"  conflict {c['code']} key={c['key']} @ {loc}")
    for h in rules["holds"][:10]:
        out.append(f"  hold {h['code']} key={h['key'] or '-'} @ {h['path']}:{h['line']}")
    if result["invalid"]:
        out.append("findings:")
        for f in result["invalid"][:10]:
            out.append(f"  {f['code']} {f['scope']}={f['id']} @ {f['path']}:{f['line']}")
    out.append(
        "strict: " + ("FAILED (" + ", ".join(s["strict_reasons"]) + ")"
                      if result["strict_failed"] else "OK")
    )
    return "\n".join(out)


# --------------------------------------------------------------------- cli
def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    ap = argparse.ArgumentParser(
        prog="insight.py",
        description="Audit evidence-backed insight candidates (read-only, no network).",
    )
    ap.add_argument("--root", default=str(DEFAULT_ROOT), help="repository root")
    ap.add_argument("--json", action="store_true", dest="as_json", help="emit JSON")
    ap.add_argument("--strict", action="store_true", help="exit 1 on invalid/conflict/hold/no_records/gap")
    ap.add_argument("--query", default="", help="Vietnamese query (with or without diacritics)")
    ap.add_argument("--as-of", default=None, dest="as_of", help="reference date YYYY-MM-DD")
    ap.add_argument("--require-rules", action="store_true", dest="require_rules",
                    help="fail (strict reason rules_missing) when work/insights/rules.json is absent")
    args = ap.parse_args(argv)

    try:
        result = audit(args.root, query=args.query, as_of=args.as_of, strict=args.strict,
                       require_rules=args.require_rules)
    except ValueError as e:
        print(f"insight: {e}", file=sys.stderr)
        return 2

    if args.as_json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(render_text(result))

    if args.strict and result["strict_failed"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
