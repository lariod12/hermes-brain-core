#!/usr/bin/env python3
"""Read-only gateway readiness checks. No network or Hermes required."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]


def _is_file(path):
    try:
        return path.is_file()
    except OSError:
        return False


def _is_dir(path):
    try:
        return path.is_dir()
    except OSError:
        return False


def _venv_python(root):
    relative = ".venv/Scripts/python.exe" if os.name == "nt" else ".venv/bin/python"
    return root / relative


def _boot(root, script):
    result = {"ok": False, "status": "unavailable", "read_only": False, "required": True}
    try:
        proc = subprocess.run(
            [sys.executable, "-I", "-B", "-X", "utf8", str(script), "boot"],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=15, cwd=str(root),
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if proc.returncode != 0:
            return result
        for line in reversed(proc.stdout.splitlines()):
            try:
                data = json.loads(line)
            except ValueError:
                continue
            if not isinstance(data, dict):
                continue
            result["status"] = str(data.get("status", "unavailable"))[:32]
            result["read_only"] = data.get("read_only") is True
            result["ok"] = result["status"] == "ok" and result["read_only"]
            break
    except Exception:
        pass
    return result


def _mcp(venv_python):
    result = {"ok": False, "required": False}
    if not _is_file(venv_python):
        result["detail"] = "venv python missing"
        return result
    try:
        proc = subprocess.run(
            [str(venv_python), "-I", "-B", "-X", "utf8", "-c",
             "from mcp.server.mcpserver import MCPServer"],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=15, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        result["ok"] = proc.returncode == 0
        result["detail"] = "import ok" if result["ok"] else "MCP SDK unavailable"
    except Exception:
        result["detail"] = "MCP SDK unavailable"
    return result


def inspect(root):
    root = root.expanduser().resolve()
    brain_py = root / "tools" / "continuity" / "brain.py"
    venv_python = _venv_python(root)
    checks = {
        "brain_py": {"ok": _is_file(brain_py), "path": str(brain_py), "required": True},
        "boot": _boot(root, brain_py),
        "venv_python": {"ok": _is_file(venv_python), "path": str(venv_python), "required": True},
        "mcp_sdk": _mcp(venv_python),
        "brain/index.md": {"ok": _is_file(root / "brain" / "index.md"), "required": True},
        "work/NOW.md": {"ok": _is_file(root / "work" / "NOW.md"), "required": True},
        "work/events/": {"ok": _is_dir(root / "work" / "events"), "required": True},
    }
    required_ok = all(item.get("ok") is True for item in checks.values() if item.get("required"))
    warnings = []
    if not checks["mcp_sdk"]["ok"]:
        warnings.append("MCP SDK missing. The CLI remains available. No installation attempted.")
    return {
        "mode": "doctor",
        "brain_root": str(root),
        "python": {"version": sys.version.split()[0], "executable": sys.executable},
        "checks": checks,
        "ok": required_ok,
        "warnings": warnings,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Check gateway readiness in read-only mode by default")
    parser.add_argument("--brain-root", type=Path, default=ROOT)
    try:
        args = parser.parse_args(argv)
        report = inspect(args.brain_root)
    except Exception as exc:
        report = {"mode": "doctor", "ok": False, "error": type(exc).__name__,
                  "checks": {}, "warnings": ["Check failed. No automatic repair or installation attempted."]}
    line = json.dumps(report, ensure_ascii=False, separators=(",", ":"))
    sys.stdout.buffer.write((line + "\n").encode("utf-8", errors="replace"))
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
