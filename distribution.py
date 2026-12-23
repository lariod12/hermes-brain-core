"""Build or verify an isolated Core installation. Never replace an existing workspace."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import re
import tempfile

SOURCE = Path(__file__).resolve().parent
RECEIPT = "core-release.json"


def plain(path, folder=False):
    info = path.lstat()
    if getattr(info, "st_file_attributes", 0) & 1024 or not (
        stat.S_ISDIR(info.st_mode) if folder else stat.S_ISREG(info.st_mode) and info.st_nlink == 1
    ):
        raise ValueError(f"Refusing redirected or unexpected path: {path}")
    return path


def runtime_files():
    names = json.loads(plain(SOURCE / "runtime.json").read_text(encoding="utf-8"))
    if not isinstance(names, list) or not names or len({s.casefold() for s in names}) != len(names):
        raise ValueError("Invalid release file list")
    for name in names:
        p = PurePosixPath(name)
        if len(p.parts) < 3 or p.parts[0] != "tools" or p.parts[1] not in (
            "connect", "continuity", "brain-live"
        ) or ".." in p.parts or "\\" in name or ":" in name or str(p) != name:
            raise ValueError(f"Unexpected runtime member: {name}")
    return sorted(names)


def read_member(root, name):
    path = root
    for part in PurePosixPath(name).parts[:-1]:
        path = plain(path / part, folder=True)
    return plain(root / name).read_bytes()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def localize_messages(name, data, messages):
    """Apply reviewed literal translations once, preserving the source line endings."""
    source = data.decode("utf-8")
    newline = "\r\n" if "\r\n" in source else "\n"
    source = source.replace("\r\n", "\n")
    edits = []
    for phrase, translations in messages.items():
        # Repeated fragments can have different meanings. Null keeps an occurrence intact.
        values = translations if isinstance(translations, list) else [translations]
        matches = list(re.finditer(re.escape(phrase), source))
        if not phrase or not matches or len(matches) != len(values):
            raise ValueError(f"Stale language catalog for {name}")
        for match, value in zip(matches, values):
            if value is not None:
                edits.append((match.start(), match.end(), value))
    parts = []
    offset = 0
    for start, end, value in sorted(edits):
        if start < offset:
            raise ValueError(f"Overlapping messages in {name}")
        parts.extend((source[offset:start], value))
        offset = end
    parts.append(source[offset:])
    return "".join(parts).replace("\n", newline).encode("utf-8")


def release_files(language):
    """Compile the selected UI from the trusted source tree, never from workspace data."""
    files = {name: read_member(SOURCE, name) for name in runtime_files()}
    if language == "en":
        return files
    if language != "vi":
        raise ValueError("Unsupported language")
    messages = json.loads(read_member(SOURCE, "locales/vi-messages.json"))
    for name, phrases in messages.items():
        files[name] = localize_messages(name, files[name], phrases)
    catalog = json.loads(read_member(SOURCE, "locales/vi.json"))
    for name, phrases in catalog.items():
        text = files[name].decode("utf-8")
        if not all(phrase and phrase in text for phrase in phrases):
            raise ValueError(f"Stale language catalog for {name}")
        pattern = "|".join(re.escape(word) for word in sorted(phrases, key=len, reverse=True))
        files[name] = re.sub(pattern, lambda m: phrases[m.group()], text).encode("utf-8")
    return files


def receipt(payload, language):
    checksums = {name: digest(data) for name, data in sorted(payload.items())}
    fingerprint = digest(json.dumps(checksums, sort_keys=True).encode())
    return {"format": 1, "language": language, "version": fingerprint, "files": checksums}


def verify(root):
    plain(root, folder=True)
    recorded = json.loads(plain(root / RECEIPT).read_text(encoding="utf-8"))
    names = runtime_files()
    language = recorded.get("language")
    actual = receipt({name: read_member(root, name) for name in names}, language)
    if recorded != actual:
        raise ValueError("Installed files differ from the receipt")
    expected = receipt(release_files(language), language)
    if actual != expected:
        raise ValueError("Installed files differ from this Core version")
    return actual["version"]


def build(target, language="en"):
    target = target.absolute()
    if target.exists() or target.is_symlink():
        raise FileExistsError("Choose a new directory. Existing workspaces are never replaced.")
    parent = target.parent.resolve(strict=True)
    if parent == SOURCE or SOURCE in parent.parents:
        raise ValueError("Keep private workspaces outside the Core repository")
    plain(target.parent, folder=True)
    payload = release_files(language)
    with tempfile.TemporaryDirectory(dir=parent, prefix=".build-") as temp:
        root = Path(temp) / "workspace"
        root.mkdir()
        for name, data in payload.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        for folder in ("work/events", "work/working", "work/local", "brain/projects", "brain/lessons"):
            (root / folder).mkdir(parents=True, exist_ok=True)
        (root / RECEIPT).write_text(json.dumps(receipt(payload, language), indent=2) + "\n", encoding="utf-8")
        version = verify(root)
        if os.path.lexists(target):
            raise FileExistsError(target)
        root.rename(target)
    return version


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["build", "verify"])
    parser.add_argument("target", type=Path)
    parser.add_argument("--language", choices=["en", "vi"], help="Build language. Default English.")
    args = parser.parse_args()
    if args.command == "verify" and args.language:
        parser.error("verify uses the installed language")
    try:
        print(build(args.target, args.language or "en") if args.command == "build" else verify(args.target))
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Core release failed: {exc}\n")
