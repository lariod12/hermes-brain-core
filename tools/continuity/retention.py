#!/usr/bin/env python3
"""Preserve immutable local copies of knowledge sources.

Keep original bytes outside the repository, validate metadata and paths,
and distinguish private sources from repository documents."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

VERSION = "1.1.0"
MAX_BYTES = 64 * 1024 * 1024
MAX_REL_PATH = 240
MAX_SEGMENT = 100
MAX_TITLE = 200
MAX_TOPIC = 80
MAX_ORIGIN = 500
CHUNK = 1024 * 1024

META_DIR_REL = "work/retention"
ORIGINALS_SUFFIX = "-originals"
PRIVATE_SUFFIX = "-private"
STORE_MARKER = ".retention-store"
MARKER_TMPL = "retention-store v1\nkind={kind}\nroot={root}\n"
PRIVATE_LAYER = "private"
PUBLIC_LAYERS = ("knowledge", "experience", "source")
PRIVATE_SUFFIXES = (".pdf", ".md", ".txt")
META_KEYS = ("id", "topic", "title", "layer", "path", "sha256", "bytes", "origin")

ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
ABS_PATH_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|[\\/]|~[\\/])")
INVALID_SEG_CHARS = set('<>:"|?*')
RESERVED_NAMES = {"con", "prn", "aux", "nul"} | {f"com{i}" for i in range(1, 10)} | {
    f"lpt{i}" for i in range(1, 10)
}
REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


class RetentionError(Exception):
    """Report a retention error on stderr and exit with status 1."""


# --------------------------------------------------------------------------
# Safe filesystem operations
# --------------------------------------------------------------------------
def is_link_like(p: Path) -> bool:
    """Detect symlinks, junctions and Windows reparse points."""
    try:
        st = os.lstat(p)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    return bool(getattr(st, "st_file_attributes", 0) & REPARSE_POINT)


def reject_links(p: Path, stop: Path, what: str) -> None:
    """Reject links on every component from p through stop inclusive."""
    cur = Path(p)
    stop = Path(stop)
    for _ in range(256):
        if is_link_like(cur):
            raise RetentionError(
                f"{what}: refusing '{cur.name}' is a symlink or junction and could escape the allowed location"
            )
        if cur == stop:
            return
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    raise RetentionError(f"{what}: cannot establish safe root '{stop}'")


def reject_links_abs(p: Path, what: str) -> None:
    """Check the entire absolute path before calling resolve()."""
    cur = Path(os.path.abspath(os.fspath(p)))
    for _ in range(256):
        if is_link_like(cur):
            raise RetentionError(
                f"{what}: refusing '{cur.name}' is a symlink or junction (checked before resolution)"
            )
        parent = cur.parent
        if parent == cur:
            return
        cur = parent
    raise RetentionError(f"{what}: path too deep")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(p: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    size = 0
    with open(p, "rb") as f:
        while True:
            chunk = f.read(CHUNK)
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_BYTES:
                raise RetentionError(f"file too large (> {MAX_BYTES} bytes): {p.name}")
            h.update(chunk)
    return h.hexdigest(), size


def read_blob(p: Path, label: str) -> bytes:
    try:
        st = p.stat()
    except OSError as exc:
        raise RetentionError(f"{label}: cannot read '{p.name}': {exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise RetentionError(f"{label}: expected a regular file")
    if st.st_size > MAX_BYTES:
        raise RetentionError(f"{label}: file too large (> {MAX_BYTES} bytes)")
    with open(p, "rb") as f:
        data = f.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise RetentionError(f"{label}: file too large (> {MAX_BYTES} bytes)")
    return data


def newline_regenerated(data: bytes, sha: str, size: int) -> tuple[bytes, str] | None:
    """Reconstruct line endings only when both digest and size match exactly."""
    variants: list[tuple[str, bytes]] = []
    if b"\r\n" in data:
        variants.append(("CRLF→LF", data.replace(b"\r\n", b"\n")))
        variants.append(("mixed→CRLF", data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")))
    else:
        variants.append(("LF→CRLF", data.replace(b"\n", b"\r\n")))
    for label, cand in variants:
        if cand != data and len(cand) == size and sha256_bytes(cand) == sha:
            return cand, label
    return None


def match_archived(data: bytes, sha: str, size: int) -> tuple[bytes | None, str]:
    """Match exact bytes or warn when only line endings differ."""
    if len(data) == size and sha256_bytes(data) == sha:
        return data, ""
    got = newline_regenerated(data, sha, size)
    if got is not None:
        return got
    return None, ""


def warn_newline(label: str) -> None:
    warn(
        f"line endings differ ({label}) — reconstructed bytes match the stored "
        "SHA256 and size. Original data preserved"
    )


def emit_text(text: str) -> None:
    """Print complete UTF-8 text even with redirected stdout."""
    buf = getattr(sys.stdout, "buffer", None)
    if buf is not None:
        buf.write(text.encode("utf-8"))
        buf.flush()
    else:
        sys.stdout.write(text)


def warn(msg: str) -> None:
    print(f"warning: {msg}", file=sys.stderr)


# --------------------------------------------------------------------------
# Argument validation
# --------------------------------------------------------------------------
def validate_id(ident: str) -> str:
    if not isinstance(ident, str) or not ID_RE.match(ident):
        raise RetentionError(
            "Invalid ID: use an immutable lowercase ASCII slug matching ^[a-z0-9][a-z0-9._-]{0,63}$"
        )
    if ident.split(".")[0].lower() in RESERVED_NAMES:
        raise RetentionError(f"ID '{ident}' conflicts with a reserved Windows device name")
    return ident


def validate_text(value: str | None, label: str, maxlen: int, required: bool = True) -> str:
    if value is None:
        if required:
            raise RetentionError(f"missing {label}")
        return ""
    s = str(value).strip()
    if not s:
        if required:
            raise RetentionError(f"{label} cannot be empty")
        return ""
    if len(s) > maxlen:
        raise RetentionError(f"{label} too long (>{maxlen} characters, got {len(s)})")
    if any(ord(c) < 32 or ord(c) == 127 for c in s):
        raise RetentionError(f"{label} contains control characters")
    return s


def validate_origin(value: str | None, required: bool = False) -> str:
    s = validate_text(value, "origin", MAX_ORIGIN, required=required)
    if s and ABS_PATH_RE.match(s):
        raise RetentionError(
            "origin must be relative or a version label. Absolute paths are forbidden"
        )
    return s


def validate_segment(seg: str, label: str = "path") -> None:
    if not seg or seg in (".", ".."):
        raise RetentionError(f"{label}: empty, '.' and '..' components are blocked")
    if seg != seg.strip():
        raise RetentionError(f"{label}: component '{seg}' has leading or trailing spaces")
    if seg[-1] in (" ", "."):
        raise RetentionError(f"{label}: component '{seg}' ends with a period or space")
    if len(seg) > MAX_SEGMENT:
        raise RetentionError(f"{label}: component too long (>{MAX_SEGMENT} characters)")
    for ch in seg:
        if ch in INVALID_SEG_CHARS or ord(ch) < 32 or ord(ch) == 127:
            raise RetentionError(f"{label}: character {ch!r} is invalid on Windows")
    if seg.split(".")[0].lower() in RESERVED_NAMES:
        raise RetentionError(f"{label}: '{seg}' is a reserved Windows device name")


def allowlist_ok(rel: str) -> bool:
    """Allow only lowercase public source paths within the approved scope."""
    parts = rel.split("/")
    if parts[0] == "brain" and len(parts) >= 3 and parts[1] in (
        "jobs",
        "lessons",
        "decisions",
        "continuity",
    ):
        return rel.endswith(".md")
    if parts[0] == "skills" and len(parts) >= 3 and parts[1] == "creative":
        return parts[-1] == "SKILL.md"
    if parts[0] == "work" and len(parts) >= 3 and parts[1] in ("learning", "events"):
        return rel.endswith(".json")
    return False


def validate_rel_path(raw: str) -> str:
    """Validate and normalize an allowed repository-relative path."""
    if not isinstance(raw, str) or not raw:
        raise RetentionError("missing PATH relative to the repository")
    if raw != raw.strip():
        raise RetentionError("PATH has leading or trailing spaces")
    if "\\" in raw:
        raise RetentionError("PATH requires forward slashes")
    if raw.startswith("/") or raw.startswith("~"):
        raise RetentionError("PATH must be repository-relative and cannot start with '/' or '~'")
    if re.match(r"^[A-Za-z]:", raw):
        raise RetentionError("PATH cannot be absolute or contain a drive prefix")
    if len(raw) > MAX_REL_PATH:
        raise RetentionError(f"PATH too long (>{MAX_REL_PATH} characters)")
    for ch in raw:
        if ord(ch) < 32 or ord(ch) == 127:
            raise RetentionError("PATH contains control characters")
    segments = raw.split("/")
    for seg in segments:
        validate_segment(seg)
    rel = "/".join(segments)
    if not allowlist_ok(rel):
        raise RetentionError(
            "path outside allowlist. Accepted paths include brain/{jobs,lessons,decisions,continuity}/...md, "
            "skills/creative/.../SKILL.md, work/{learning,events}/...json"
        )
    return rel


def validate_private_name(raw: str) -> str:
    """Store only a private basename in metadata."""
    if not isinstance(raw, str) or not raw:
        raise RetentionError("missing private filename")
    if "/" in raw or "\\" in raw:
        raise RetentionError("private metadata cannot contain directories")
    validate_segment(raw, "private filename")
    if not raw.lower().endswith(PRIVATE_SUFFIXES):
        raise RetentionError("private files must use .pdf, .md or .txt")
    return raw


# --------------------------------------------------------------------------
# Stores and metadata
# --------------------------------------------------------------------------
class Stores:
    """Use two fixed sibling stores outside the repository."""

    def __init__(self, root_arg: str | None) -> None:
        raw = Path(root_arg) if root_arg else Path(__file__).resolve().parents[2]
        try:
            if not raw.is_dir():
                raise RetentionError(f"root is not a directory: {raw}")
            reject_links_abs(raw, "root")
            self.root = raw.resolve(strict=True)
        except RetentionError:
            raise
        except OSError as exc:
            raise RetentionError(
                f"cannot open root ({exc.__class__.__name__}: {exc.strerror or 'system error'})"
            ) from exc
        if not self.root.is_dir():
            raise RetentionError("expected a directory after resolving root")
        for parent in self.root.parents:
            if os.path.lexists(parent / ".git"):
                raise RetentionError(
                    f"root is nested inside another Git repository ('{parent.name}' contains .git). Refusing access. "
                    "select the actual repository root instead of a subdirectory or substitute"
                )
        base = self.root.parent
        self.meta_dir = self.root / META_DIR_REL
        self.originals = base / (self.root.name + ORIGINALS_SUFFIX)
        self.private = base / (self.root.name + PRIVATE_SUFFIX)
        for store, label in ((self.originals, "original store"), (self.private, "private store")):
            if store.resolve(strict=False).is_relative_to(self.root):
                raise RetentionError(f"{label} must be outside the repository")

    # Required repository layout for writes
    def require_write_root(self) -> None:
        """Require a genuine root with brain/ and work/ before writing."""
        for name in ("brain", "work"):
            p = self.root / name
            reject_links(p, self.root, "root")
            if not p.is_dir():
                raise RetentionError(
                    f"missing directory '{name}/' in root — writes require brain/ and work/"
                )

    # Store marker
    def _verify_marker(self, store: Path, label: str, kind: str) -> None:
        marker = store / STORE_MARKER
        if is_link_like(marker):
            raise RetentionError(f"{label}: marker '{STORE_MARKER}' is a symlink or junction. Access denied")
        try:
            text = marker.read_text(encoding="utf-8")
        except FileNotFoundError as exc:
            raise RetentionError(
                f"{label}: sibling directory '{store.name}' exists without the required marker "
                f"'{STORE_MARKER}' created by retention on write. Unknown store rejected"
            ) from exc
        except OSError as exc:
            raise RetentionError(
                f"{label}: cannot read marker ({exc.strerror or exc.__class__.__name__})"
            ) from exc
        if text != MARKER_TMPL.format(kind=kind, root=self.root.name):
            raise RetentionError(
                f"{label}: marker type or root mismatch ('{store.name}') — unknown store rejected"
            )

    def _write_marker(self, store: Path, label: str, kind: str) -> None:
        marker = store / STORE_MARKER
        if is_link_like(marker):
            raise RetentionError(f"{label}: marker '{STORE_MARKER}' is a symlink or junction. Access denied")
        try:
            with open(marker, "x", encoding="utf-8", newline="\n") as f:
                f.write(MARKER_TMPL.format(kind=kind, root=self.root.name))
        except FileExistsError:
            self._verify_marker(store, label, kind)

    # Safe directory creation
    def ensure_store(self, store: Path, label: str, kind: str) -> Path:
        base = self.root.parent
        if store.exists() or is_link_like(store):
            reject_links(store, base, label)
            if not store.is_dir():
                raise RetentionError(f"{label}: '{store.name}' is not a directory")
            if store.resolve(strict=True) != store:
                raise RetentionError(f"{label}: '{store.name}' is redirected. Write blocked")
            self._verify_marker(store, label, kind)
        else:
            reject_links(base, base, label)
            store.mkdir()
            self._write_marker(store, label, kind)
        return store

    def read_store(self, store: Path, label: str, kind: str) -> bool:
        """Return true for an existing valid store and false for an absent one. Reject unknown or linked stores."""
        if not os.path.lexists(store):
            return False
        reject_links(store, self.root.parent, label)
        if not store.is_dir():
            raise RetentionError(f"{label}: '{store.name}' is not a directory")
        if store.resolve(strict=True) != store:
            raise RetentionError(f"{label}: '{store.name}' is redirected. Read blocked")
        self._verify_marker(store, label, kind)
        return True

    def ensure_sub(self, p: Path, stop: Path, label: str) -> Path:
        reject_links(p, stop, label)
        if p.exists() or is_link_like(p):
            if not p.is_dir():
                raise RetentionError(f"{label}: '{p.name}' is not a directory")
        else:
            p.mkdir()
        return p

    def public_objects(self) -> Path:
        self.ensure_store(self.originals, "original store", "originals")
        return self.ensure_sub(self.originals / "objects", self.originals, "original store")

    def meta_objects(self) -> Path:
        self.ensure_store(self.private, "private store", "private")
        return self.ensure_sub(self.private / "objects", self.private, "private store")

    def private_meta_dir(self) -> Path:
        self.ensure_store(self.private, "private store", "private")
        return self.ensure_sub(self.private / "meta", self.private, "private store")

    def public_meta_dir(self) -> Path:
        reject_links(self.meta_dir, self.root, "index")
        if self.meta_dir.exists() or is_link_like(self.meta_dir):
            if not self.meta_dir.is_dir():
                raise RetentionError("index: expected a directory at work/retention")
        else:
            self.meta_dir.mkdir(parents=True)
        return self.meta_dir


def resolve_inside(root: Path, rel: str, what: str) -> Path:
    """Join rel to root without following links or leaving root."""
    target = root
    for part in rel.split("/"):
        target = target / part
    reject_links(target, root, what)
    real = target.resolve(strict=False)
    if not real.is_relative_to(root) or real != target:
        raise RetentionError(f"{what}: '{rel}' redirects outside the repository. Access denied")
    return target


def objects_read(st: Stores, private: bool) -> Path:
    """Reject redirected stores, redirected parents and missing markers before reading."""
    store = st.private if private else st.originals
    label = "private store" if private else "original store"
    kind = "private" if private else "originals"
    objects = store / "objects"
    if not st.read_store(store, label, kind):
        return objects
    if os.path.lexists(objects):
        reject_links(objects, st.root.parent, label)
    return objects


def find_object(objects: Path, sha: str) -> tuple[Path | None, str]:
    """Return the copy path and its status by hash (ok, missing, corrupt or link)."""
    if not objects.is_dir():
        return None, "missing"
    candidates: list[Path] = []
    base = objects / sha
    if os.path.lexists(base):
        candidates.append(base)
    try:
        for entry in sorted(objects.iterdir()):
            rest = entry.name[len(sha):] if entry.name.startswith(sha) else ""
            if rest.startswith(".r") and rest[2:].isdigit():
                candidates.append(entry)
    except OSError:
        pass
    if not candidates:
        return None, "missing"
    saw_link = False
    for cand in candidates:
        if is_link_like(cand):
            saw_link = True
            continue
        if not cand.is_file():
            continue
        try:
            if sha256_file(cand)[0] == sha:
                return cand, "ok"
        except (OSError, RetentionError):
            continue
    return None, ("link" if saw_link else "corrupt")


def store_object(objects: Path, data: bytes, sha: str) -> Path:
    """Never overwrite an existing copy, including corrupt files and links."""
    target = objects / sha
    if os.path.lexists(target):
        if not is_link_like(target):
            try:
                if sha256_file(target)[0] == sha:
                    return target
            except (OSError, RetentionError):
                pass
        for i in range(1, 100):
            alt = objects / f"{sha}.r{i}"
            if os.path.lexists(alt):
                if not is_link_like(alt):
                    try:
                        if sha256_file(alt)[0] == sha:
                            return alt
                    except (OSError, RetentionError):
                        pass
                continue
            target = alt
            break
        else:
            raise RetentionError("too many recovery copies for the same hash. Stopping")
    if is_link_like(target):
        raise RetentionError(f"original store: '{target.name}' is a symlink. Write blocked")
    try:
        with open(target, "xb") as f:
            f.write(data)
    except FileExistsError as exc:
        raise RetentionError("original store: file created concurrently. Overwrite blocked") from exc
    if sha256_file(target)[0] != sha:
        raise RetentionError("original store: SHA256 mismatch after write. Stopping")
    return target


def write_meta(path: Path, meta: dict) -> None:
    if is_link_like(path):
        raise RetentionError("metadata is a symlink or junction. Write blocked")
    text = json.dumps(meta, ensure_ascii=False, indent=2) + "\n"
    try:
        with open(path, "x", encoding="utf-8", newline="\n") as f:
            f.write(text)
    except FileExistsError as exc:
        raise RetentionError(f"ID already exists: '{path.stem}' — IDs are immutable. Choose a new ID") from exc


def iter_meta_files(meta_dir: Path, stop: Path) -> list[Path]:
    """Read only the top level of work/retention."""
    if not meta_dir.exists():
        return []
    reject_links(meta_dir, stop, "index")
    if not meta_dir.is_dir():
        raise RetentionError("index: expected a directory at work/retention")
    out: list[Path] = []
    try:
        with os.scandir(meta_dir) as it:
            for entry in it:
                if entry.name.endswith(".json"):
                    out.append(meta_dir / entry.name)
    except OSError as exc:
        raise RetentionError(f"index: read failed: {exc}") from exc
    return sorted(out)


def load_meta(path: Path, private: bool) -> dict:
    """Validate metadata strictly. Reject forged metadata, changed IDs and unexpected paths."""
    if is_link_like(path):
        raise RetentionError("metadata is a symlink or junction. Access denied")
    try:
        raw = read_blob(path, "metadata")
    except RetentionError as exc:
        raise RetentionError(str(exc)) from exc
    try:
        meta = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RetentionError(f"cannot read JSON: {exc}") from exc
    if not isinstance(meta, dict):
        raise RetentionError("metadata must be a JSON object")
    keys = set(meta)
    missing = set(META_KEYS) - keys
    extra = keys - set(META_KEYS)
    if missing or extra:
        raise RetentionError(
            f"invalid keys (missing: {sorted(missing) or 'none'}, unexpected: {sorted(extra) or 'none'})"
        )
    if not isinstance(meta["id"], str) or meta["id"] != path.stem:
        raise RetentionError("metadata id differs from filename. Possible id change")
    validate_id(meta["id"])
    meta["topic"] = validate_text(meta["topic"], "topic", MAX_TOPIC)
    meta["title"] = validate_text(meta["title"], "title", MAX_TITLE)
    if not isinstance(meta["origin"], str):
        raise RetentionError("origin must be a string")
    meta["origin"] = validate_origin(meta["origin"], required=False)
    if not isinstance(meta["sha256"], str) or not SHA_RE.match(meta["sha256"]):
        raise RetentionError("invalid sha256 (expected 64 lowercase hex characters)")
    if isinstance(meta["bytes"], bool) or not isinstance(meta["bytes"], int) or not (
        0 <= meta["bytes"] <= MAX_BYTES
    ):
        raise RetentionError("invalid byte count")
    if private:
        if meta["layer"] != PRIVATE_LAYER:
            raise RetentionError(f"layer must be '{PRIVATE_LAYER}' for private copies")
        meta["path"] = validate_private_name(meta["path"])
    else:
        if meta["layer"] not in PUBLIC_LAYERS:
            raise RetentionError(f"invalid layer (allowed: {', '.join(PUBLIC_LAYERS)})")
        meta["path"] = validate_rel_path(meta["path"])
    return meta


def load_meta_at(path: Path, private: bool, stop: Path) -> dict:
    reject_links(path, stop, "metadata")
    if not path.exists():
        where = "private" if private else "public"
        raise RetentionError(f"unknown ID {where}: '{path.stem}'")
    return load_meta(path, private)


def public_meta_path(st: Stores, ident: str) -> Path:
    return st.meta_dir / f"{ident}.json"


def private_meta_path(st: Stores, ident: str) -> Path:
    return st.private / "meta" / f"{ident}.json"


def check_id_free(st: Stores, ident: str) -> None:
    """Prevent ID collisions across public and private stores."""
    if public_meta_path(st, ident).exists():
        raise RetentionError(f"ID already exists in public store: '{ident}' — choose a new ID")
    if private_meta_path(st, ident).exists():
        raise RetentionError(f"ID already exists in private store: '{ident}' — choose a new ID")
    if public_meta_path(st, ident).is_symlink() or private_meta_path(st, ident).is_symlink():
        raise RetentionError(f"ID '{ident}' has linked metadata. Access denied")


# --------------------------------------------------------------------------
# Add command
# --------------------------------------------------------------------------
def cmd_add(st: Stores, args: argparse.Namespace) -> int:
    ident = validate_id(args.id)
    rel = validate_rel_path(args.path)
    topic = validate_text(args.topic, "topic", MAX_TOPIC)
    title = validate_text(args.title, "title", MAX_TITLE)
    origin = validate_origin(args.origin, required=False)
    if args.layer not in PUBLIC_LAYERS:
        raise RetentionError(f"invalid layer (allowed: {', '.join(PUBLIC_LAYERS)})")

    st.require_write_root()
    check_id_free(st, ident)
    src = resolve_inside(st.root, rel, "source")
    if not src.is_file():
        raise RetentionError(f"missing or non-regular source: {rel}")
    data = read_blob(src, "source")
    sha = sha256_bytes(data)
    if b"\r\n" in data:
        warn(f"source '{rel}' uses CRLF — keeping original bytes without normalization")

    objects = st.public_objects()
    reject_links(objects, st.root.parent, "original store")
    backup = store_object(objects, data, sha)

    meta = {
        "id": ident,
        "topic": topic,
        "title": title,
        "layer": args.layer,
        "path": rel,
        "sha256": sha,
        "bytes": len(data),
        "origin": origin,
    }
    meta_dir = st.public_meta_dir()
    write_meta(meta_dir / f"{ident}.json", meta)

    print(f"OK {ident} → {rel} | {args.layer} | {sha[:16]}… | {len(data)} byte")
    print(f"metadata: {META_DIR_REL}/{ident}.json")
    print(f"backup:  {backup}")
    return 0


# --------------------------------------------------------------------------
# Private command
# --------------------------------------------------------------------------
def cmd_private(st: Stores, args: argparse.Namespace) -> int:
    ident = validate_id(args.id)
    topic = validate_text(args.topic, "topic", MAX_TOPIC)
    title = validate_text(args.title, "title", MAX_TITLE)
    origin = validate_origin(args.origin, required=True)

    raw = Path(args.path)
    if not raw.is_absolute():
        raw = Path.cwd() / raw
    reject_links_abs(raw, "private file")  # Before resolution
    try:
        real = raw.resolve(strict=True)
    except OSError as exc:
        raise RetentionError(
            f"cannot open private file ({exc.__class__.__name__}: {exc.strerror or 'system error'})"
        ) from exc
    if not real.is_file():
        raise RetentionError("expected a regular private file")
    if real.is_relative_to(st.root):
        raise RetentionError("file is inside the repository. Use 'add' for allowed paths")
    for store, label in ((st.originals, "original store"), (st.private, "private store")):
        try:
            store_real = store.resolve(strict=False)
        except OSError as exc:
            raise RetentionError(f"cannot determine {label}") from exc
        if real.is_relative_to(store_real):
            raise RetentionError("choose the original user file outside the retention stores")
    name = validate_private_name(real.name)

    st.require_write_root()
    check_id_free(st, ident)
    data = read_blob(real, "private file")
    sha = sha256_bytes(data)
    if b"\r\n" in data:
        warn("private file uses CRLF — preserving original bytes")

    objects = st.meta_objects()
    reject_links(objects, st.root.parent, "private store")
    store_object(objects, data, sha)
    meta = {
        "id": ident,
        "topic": topic,
        "title": title,
        "layer": PRIVATE_LAYER,
        "path": name,
        "sha256": sha,
        "bytes": len(data),
        "origin": origin,
    }
    meta_dir = st.private_meta_dir()
    write_meta(meta_dir / f"{ident}.json", meta)

    print(f"OK {ident} (private) | {sha[:16]}… | {len(data)} bytes | stored outside the repository")
    print("backup:  (external private store — verify by sha256)")
    print("no repository writes. Private metadata is read only on explicit request")
    return 0


# --------------------------------------------------------------------------
# List command
# --------------------------------------------------------------------------
def collect(st: Stores, private: bool) -> list[dict]:
    meta_dir = (st.private / "meta") if private else st.meta_dir
    stop = st.private if private else st.root
    records: list[dict] = []
    for path in iter_meta_files(meta_dir, stop):
        try:
            records.append(load_meta(path, private))
        except RetentionError as exc:
            warn(f"skipping {path.name}: {exc}")
    return records


def cmd_list(st: Stores, args: argparse.Namespace) -> int:
    records = collect(st, args.private)
    if args.topic:
        want = validate_text(args.topic, "topic", MAX_TOPIC)
        records = [r for r in records if r["topic"] == want]
    if not records:
        print("(no records)")
        return 0
    by_topic: dict[str, list[dict]] = {}
    for rec in records:
        by_topic.setdefault(rec["topic"], []).append(rec)
    for topic in sorted(by_topic):
        items = sorted(by_topic[topic], key=lambda r: r["id"])
        print(f"{topic} ({len(items)})")
        for rec in items:
            print(f"  - {rec['id']}  [{rec['layer']}]  {rec['path']}  {rec['title']}")
    return 0


# --------------------------------------------------------------------------
# Show command
# --------------------------------------------------------------------------
def print_meta(rec: dict) -> None:
    print(f"id:     {rec['id']}")
    print(f"topic:  {rec['topic']}")
    print(f"title:  {rec['title']}")
    print(f"layer:  {rec['layer']}")
    print(f"path:   {rec['path']}")
    print(f"bytes:  {rec['bytes']}")
    print(f"sha256: {rec['sha256']}")
    print(f"origin: {rec['origin'] or '(unspecified)'}")


def emit_content(data: bytes, rec: dict, location: Path | None) -> None:
    if rec["path"].lower().endswith(".pdf"):
        print(f"(PDF) backup location: {location}")
        return
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RetentionError(f"invalid UTF-8 content: {exc}") from exc
    if b"\r\n" in data:
        warn("file uses CRLF (Windows) — printing original text without normalization")
    emit_text(text)


def other_versions_for(st: Stores, rec: dict, data: bytes) -> list[str]:
    """Find other versions at this path matching the current content."""
    sha = sha256_bytes(data)
    ids: list[str] = []
    for meta_path in iter_meta_files(st.meta_dir, st.root):
        try:
            other = load_meta(meta_path, private=False)
        except RetentionError:
            continue
        if other["path"] == rec["path"] and other["id"] != rec["id"] and other["sha256"] == sha:
            ids.append(other["id"])
    return sorted(ids)


def cmd_show(st: Stores, args: argparse.Namespace) -> int:
    ident = validate_id(args.id)
    if args.original and not args.full:
        raise RetentionError("--original requires --full")
    if args.private:
        rec = load_meta_at(private_meta_path(st, ident), private=True, stop=st.private)
    else:
        rec = load_meta_at(public_meta_path(st, ident), private=False, stop=st.root)
    objects = objects_read(st, private=args.private)

    if not args.full:
        print_meta(rec)
        return 0

    if args.original or args.private:
        obj, status = find_object(objects, rec["sha256"])
        if status == "missing":
            raise RetentionError(
                "external backup missing. Original unavailable on this machine"
            )
        if status == "link":
            raise RetentionError("backup is a symlink or junction. Read blocked")
        if status == "corrupt" or obj is None:
            raise RetentionError("corrupt backup (SHA256 mismatch). Original unavailable")
        emit_content(read_blob(obj, "backup"), rec, obj)
        return 0

    src = resolve_inside(st.root, rec["path"], "source")
    if not src.is_file():
        raise RetentionError(
            f"missing source: {rec['path']} — use 'show {ident} --original --full' if a backup exists"
        )
    data = read_blob(src, "source")
    matched, newline_label = match_archived(data, rec["sha256"], rec["bytes"])
    if matched is None:
        others = other_versions_for(st, rec, data)
        if others:
            raise RetentionError(
                f"source currently matches another version ({', '.join(others)}), differs from ID '{ident}' — "
                f"try 'show {others[0]} --full' or 'show {ident} --original --full'"
            )
        raise RetentionError(
            f"source changed (SHA256 mismatch) — use 'show {ident} --original --full' or 'recover {ident}'"
        )
    if newline_label:
        warn_newline(newline_label)
    emit_content(matched, rec, src)
    return 0


# --------------------------------------------------------------------------
# Check and recover commands
# --------------------------------------------------------------------------
def audit_public(st: Stores) -> tuple[int, int]:
    records = 0
    problems = 0
    metas: list[dict] = []
    for path in iter_meta_files(st.meta_dir, st.root):
        try:
            rec = load_meta(path, private=False)
        except RetentionError as exc:
            print(f"  - {path.name}: invalid metadata: {exc}")
            problems += 1
            continue
        records += 1
        metas.append(rec)

    groups: dict[str, list[dict]] = {}
    for rec in metas:
        groups.setdefault(rec["path"], []).append(rec)

    for rel, group in sorted(groups.items()):
        group = sorted(group, key=lambda r: r["id"])
        ids = ", ".join(r["id"] for r in group)
        src = None
        try:
            src = resolve_inside(st.root, rel, "source")
        except RetentionError as exc:
            print(f"  - {ids}: {exc}")
            problems += 1
        current: bytes | None = None
        if src is not None:
            if not src.is_file():
                print(f"  - {ids}: missing source ({rel})")
                problems += 1
            else:
                try:
                    data = read_blob(src, "source")
                except (OSError, RetentionError) as exc:
                    print(f"  - {ids}: unreadable source ({exc})")
                    problems += 1
                else:
                    current = data
        if current is not None:
            sha, size = sha256_bytes(current), len(current)
            # Compare all registered versions of the same path.
            matched = [r for r in group if r["sha256"] == sha and r["bytes"] == size]
            newline_label = ""
            if not matched:
                for rec in group:
                    got = newline_regenerated(current, rec["sha256"], rec["bytes"])
                    if got is not None:
                        matched = [rec]
                        newline_label = got[1]
                        break
            if matched:
                if newline_label:
                    warn_newline(newline_label)
                if len(group) > 1:
                    print(
                        f"  - {rel}: source matches {matched[0]['id']}, history contains {len(group)} versions ({ids})"
                    )
            else:
                print(
                    f"  - {rel}: source changed (SHA256 or size mismatch) — no matching "
                    f"version in {len(group)} (ID: {ids})"
                )
                problems += 1

        try:
            objects = objects_read(st, private=False)
        except RetentionError as exc:
            print(f"  - {ids}: {exc}")
            problems += 1
            continue
        # Check every backup, including earlier and damaged versions.
        for rec in group:
            _, status = find_object(objects, rec["sha256"])
            if status == "missing":
                print(
                    f"  - {rec['id']}: missing backup. The external store may be absent on this machine. "
                    f"try 'recover {rec['id']}' if the source still matches"
                )
                problems += 1
            elif status == "corrupt":
                print(f"  - {rec['id']}: corrupt backup (SHA256 mismatch)")
                problems += 1
            elif status == "link":
                print(f"  - {rec['id']}: backup is a symlink or junction. Access denied")
                problems += 1
    return records, problems


def audit_private(st: Stores) -> tuple[int, int]:
    records = 0
    problems = 0
    for path in iter_meta_files(st.private / "meta", st.private):
        try:
            rec = load_meta(path, private=True)
        except RetentionError as exc:
            print(f"  - {path.name}: invalid private metadata: {exc}")
            problems += 1
            continue
        records += 1
        try:
            objects = objects_read(st, private=True)
        except RetentionError as exc:
            print(f"  - {rec['id']}: {exc}")
            problems += 1
            continue
        _, status = find_object(objects, rec["sha256"])
        if status == "missing":
            print(f"  - {rec['id']}: missing private backup")
            problems += 1
        elif status == "corrupt":
            print(f"  - {rec['id']}: corrupt private backup (SHA256 mismatch)")
            problems += 1
        elif status == "link":
            print(f"  - {rec['id']}: private backup is a symlink or junction. Access denied")
            problems += 1
    return records, problems


def cmd_check(st: Stores, args: argparse.Namespace) -> int:
    min_count = getattr(args, "min_count", None)
    if min_count is not None:
        if args.private:
            raise RetentionError("--min-count requires a public check")
        if min_count < 0:
            raise RetentionError("--min-count must be >= 0")
    title = "PRIVATE" if args.private else "PUBLIC"
    print(f"CHECK ({title})")
    records, problems = audit_private(st) if args.private else audit_public(st)
    if min_count is not None and records < min_count:
        print(f"missing records: {records} < {min_count} — insufficient public records")
        problems += 1
    print(f"{records} records, {problems} errors")
    return 1 if problems else 0


def cmd_recover(st: Stores, args: argparse.Namespace) -> int:
    ident = validate_id(args.id)
    rec = load_meta_at(public_meta_path(st, ident), private=False, stop=st.root)
    obj, status = find_object(objects_read(st, private=False), rec["sha256"])
    if status == "ok" and obj is not None:
        print(f"backup verified. No recovery needed: {obj}")
        return 0

    src = resolve_inside(st.root, rec["path"], "source")
    if not src.is_file():
        raise RetentionError(f"cannot recover: missing source ({rec['path']})")
    data = read_blob(src, "source")
    matched, newline_label = match_archived(data, rec["sha256"], rec["bytes"])
    if matched is None:
        raise RetentionError("cannot recover: current source differs from recorded SHA256")
    if newline_label:
        warn_newline(newline_label)
    st.require_write_root()
    objects = st.public_objects()
    backup = store_object(objects, matched, rec["sha256"])
    print(f"recovered backup from verified source: {backup}")
    if status == "corrupt":
        print("original damaged copy preserved")
    elif status == "link":
        print("created a new recovery copy without writing through a symlink or junction")
    return 0


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="retention.py",
        description="Retain external originals, index metadata and optionally read full source content.",
        epilog=(
            "Examples:\n"
            "  python retention.py add job1-v1 brain/jobs/job1.md --topic hiring "
            "--layer knowledge --title \"Task 1\" --origin backlog@v1\n"
            "  python retention.py list --topic hiring\n"
            "  python retention.py show job1-v1 --full | --original --full\n"
            "  python retention.py check   |   python retention.py recover job1-v1"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--root", default=None, help="repository root (default: parents[2] of this file)"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    def with_root(p: argparse.ArgumentParser) -> None:
        p.add_argument("--root", default=argparse.SUPPRESS, help=argparse.SUPPRESS)

    p_add = sub.add_parser("add", help="register an allowed public source")
    with_root(p_add)
    p_add.add_argument("id")
    p_add.add_argument("path")
    p_add.add_argument("--topic", required=True)
    p_add.add_argument("--layer", required=True, choices=PUBLIC_LAYERS)
    p_add.add_argument("--title", required=True)
    p_add.add_argument("--origin", default=None)
    p_add.set_defaults(func=cmd_add)

    p_priv = sub.add_parser("private", help="register an external private file (pdf/md/txt)")
    with_root(p_priv)
    p_priv.add_argument("id")
    p_priv.add_argument("path")
    p_priv.add_argument("--topic", required=True)
    p_priv.add_argument("--title", required=True)
    p_priv.add_argument("--origin", required=True)
    p_priv.set_defaults(func=cmd_private)

    p_list = sub.add_parser("list", help="list a compact index by topic")
    with_root(p_list)
    p_list.add_argument("--topic", default=None)
    p_list.add_argument("--private", action="store_true")
    p_list.set_defaults(func=cmd_list)

    p_show = sub.add_parser("show", help="show metadata or use --full for complete text")
    with_root(p_show)
    p_show.add_argument("id")
    p_show.add_argument("--full", action="store_true")
    p_show.add_argument("--original", action="store_true")
    p_show.add_argument("--private", action="store_true")
    p_show.set_defaults(func=cmd_show)

    p_check = sub.add_parser("check", help="check all metadata and exit 1 on error")
    with_root(p_check)
    p_check.add_argument("--private", action="store_true")
    p_check.add_argument(
        "--min-count",
        type=int,
        default=None,
        metavar="N",
        help="fail when fewer than N public records exist (public checks only)",
    )
    p_check.set_defaults(func=cmd_check)

    p_rec = sub.add_parser("recover", help="recover a public backup from verified source bytes")
    with_root(p_rec)
    p_rec.add_argument("id")
    p_rec.set_defaults(func=cmd_recover)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:  # Help request or argparse syntax error
        return int(exc.code or 0)
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None and (getattr(stream, "encoding", "") or "").lower() not in (
            "utf-8",
            "utf8",
        ):
            with contextlib.suppress(Exception):
                reconfigure(errors="replace")
    try:
        st = Stores(getattr(args, "root", None))
        return int(args.func(st, args))
    except RetentionError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(
            "system error: "
            f"{exc.__class__.__name__}: {exc.strerror or 'unknown error'} "
            "(traceback and path omitted to protect private files)",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
