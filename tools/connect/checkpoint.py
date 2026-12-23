"""Compatibility entry for callers of the original Desktop checkpoint module."""
import importlib.util
from pathlib import Path

_path_module = Path(__file__).resolve().parents[1] / "continuity" / "progress.py"
if _path_module.resolve(strict=True) != _path_module:
    raise ValueError("unexpected progress module location")
_spec = importlib.util.spec_from_file_location("_brain_progress", _path_module)
_progress = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_progress)

record = _progress.record
handoff = _progress.handoff
summary = _progress.summary
desktop_step = _progress.desktop_step
_path = _progress._path
_facts = _progress._facts
