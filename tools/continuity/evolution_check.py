"""Conservative, standalone screening of supplied before/after observations.

This module does not run code, execute benchmarks, write files, use the
network, or independently verify any observation.  Each case is exactly one
supplied comparison record.  The only output is a screening verdict; a
``candidate`` verdict is not approval or authorization.

Schema (all keys required, no extra keys):
    {
      "metric": "steps" | "ms" | "tokens",
      "baseline": slug,
      "candidate": slug,              # must differ from baseline
      "cases": [{
        "id": slug,                   # unique across cases
        "phase": "trial" | "transfer",
        "source": slug,               # unique across cases
        "before": positive int,
        "after": positive int,
        "baseline_ok": bool,
        "candidate_ok": bool,
        "scope_ok": bool,
        "same_conditions": bool
      }]
    }

A slug is a nonempty lowercase ASCII identifier made of alphanumeric runs
separated by a single ``-`` or ``_``.  JSON booleans are not accepted as
integers.  Floats, NaN, Infinity, duplicate JSON object keys, unknown keys,
and duplicate case ids or sources are rejected.  The CLI accepts at most
65536 bytes of UTF-8 JSON on stdin and no command-line arguments.

Verdict precedence:
    reject    invalid input, same method, duplicate id/source, or any supplied
              case losing candidate quality/scope or increasing cost.
    hold      exactly one trial is not present, any transfer precedes the
              trial, no independent transfer follows it, a baseline or
              condition comparison is unavailable, or strict cost
              improvement is absent on the trial or on every later transfer.
              A pretrial transfer invalidates chronology even when another
              transfer follows the trial or the pretrial transfer improved.
    candidate quality and scope hold and cost never increases in any case,
              with the trial before every transfer, strict improvement on
              the trial, and strict improvement on at least one later
              transfer.

Only ``candidate`` exits 0.  ``hold`` exits 2 and ``reject`` exits 1.  Reasons
are fixed Vietnamese messages and never include raw input.

CLI:
    python -I -B -X utf8 evolution_check.py
"""

import json
import re
import sys

MAX_INPUT_BYTES = 64 * 1024

_TOP_KEYS = frozenset({"metric", "baseline", "candidate", "cases"})
_CASE_KEYS = frozenset({
    "id", "phase", "source", "before", "after",
    "baseline_ok", "candidate_ok", "scope_ok", "same_conditions",
})
_METRICS = frozenset({"steps", "ms", "tokens"})
_PHASES = frozenset({"trial", "transfer"})
_SLUG_RE = re.compile(r"[a-z0-9]+(?:[-_][a-z0-9]+)*")

_REASON_CANDIDATE = (
    "Eligible for screening based on submitted observations. "
    "No approval or independent verification."
)
_REASON_INVALID = "Input does not match the required schema."
_REASON_SAME_METHOD = "Baseline and candidate methods must differ."
_REASON_DUPLICATE = "Duplicate case or source ID."
_REASON_QUALITY = "Candidate quality declined in at least one case."
_REASON_SCOPE = "Candidate scope shrank in at least one case."
_REASON_COST = "Candidate cost increased in at least one case."
_REASON_STRUCTURE = (
    "Require exactly one trial, no transfer before the trial and "
    "at least one independent transfer afterwards."
)
_REASON_BASELINE = "At least one case lacks a comparable baseline."
_REASON_CONDITIONS = "Conditions differ in at least one case."
_REASON_NO_PROOF = (
    "Insufficient evidence of strict cost improvement in both the trial and "
    "at least one transfer."
)


class _BadInput(ValueError):
    """Internal marker for input that must fail closed."""


def _result(status, reason):
    return {"status": status, "approved": False, "reason": reason}


def _is_slug(value):
    return type(value) is str and _SLUG_RE.fullmatch(value) is not None


def _is_positive_int(value):
    return type(value) is int and value > 0


def _is_bool(value):
    return type(value) is bool


def _validate(obj):
    """Return a rejection reason, or None when the strict schema is met."""
    if type(obj) is not dict or set(obj) != _TOP_KEYS:
        return _REASON_INVALID

    metric = obj["metric"]
    if type(metric) is not str or metric not in _METRICS:
        return _REASON_INVALID

    baseline = obj["baseline"]
    candidate = obj["candidate"]
    if not _is_slug(baseline) or not _is_slug(candidate):
        return _REASON_INVALID
    if baseline == candidate:
        return _REASON_SAME_METHOD

    cases = obj["cases"]
    if type(cases) is not list:
        return _REASON_INVALID

    seen_ids = set()
    seen_sources = set()
    for case in cases:
        if type(case) is not dict or set(case) != _CASE_KEYS:
            return _REASON_INVALID

        case_id = case["id"]
        phase = case["phase"]
        source = case["source"]
        if not _is_slug(case_id) or not _is_slug(source):
            return _REASON_INVALID
        if type(phase) is not str or phase not in _PHASES:
            return _REASON_INVALID
        if not _is_positive_int(case["before"]):
            return _REASON_INVALID
        if not _is_positive_int(case["after"]):
            return _REASON_INVALID
        if not all(_is_bool(case[key]) for key in (
            "baseline_ok", "candidate_ok", "scope_ok", "same_conditions"
        )):
            return _REASON_INVALID

        if case_id in seen_ids or source in seen_sources:
            return _REASON_DUPLICATE
        seen_ids.add(case_id)
        seen_sources.add(source)

    return None


def evaluate(obj):
    """Screen one already-parsed payload and return verdict, approval, reason."""
    problem = _validate(obj)
    if problem is not None:
        return _result("reject", problem)

    cases = obj["cases"]

    # A supplied loss is conclusive even if other evidence is incomplete.
    if any(not case["candidate_ok"] for case in cases):
        return _result("reject", _REASON_QUALITY)
    if any(not case["scope_ok"] for case in cases):
        return _result("reject", _REASON_SCOPE)
    if any(case["after"] > case["before"] for case in cases):
        return _result("reject", _REASON_COST)

    trial_positions = [
        index for index, case in enumerate(cases) if case["phase"] == "trial"
    ]
    if len(trial_positions) != 1:
        return _result("hold", _REASON_STRUCTURE)

    trial_position = trial_positions[0]
    # The trial must come first: any pretrial transfer invalidates chronology.
    if any(case["phase"] == "transfer" for case in cases[:trial_position]):
        return _result("hold", _REASON_STRUCTURE)

    transfers_after = [
        case for case in cases[trial_position + 1:]
        if case["phase"] == "transfer"
    ]
    if not transfers_after:
        return _result("hold", _REASON_STRUCTURE)

    if any(not case["baseline_ok"] for case in cases):
        return _result("hold", _REASON_BASELINE)
    if any(not case["same_conditions"] for case in cases):
        return _result("hold", _REASON_CONDITIONS)

    trial = cases[trial_position]
    trial_improved = trial["after"] < trial["before"]
    transfer_improved = any(
        case["after"] < case["before"] for case in transfers_after
    )
    if not (trial_improved and transfer_improved):
        return _result("hold", _REASON_NO_PROOF)

    return _result("candidate", _REASON_CANDIDATE)


def _reject_json_number(_token):
    raise _BadInput()


def _unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise _BadInput()
        obj[key] = value
    return obj


def _parse_json(raw):
    if len(raw) > MAX_INPUT_BYTES:
        raise _BadInput()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise _BadInput() from exc
    try:
        return json.loads(
            text,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_json_number,
            parse_float=_reject_json_number,
        )
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise _BadInput() from exc


def _emit(result):
    sys.stdout.write(
        json.dumps(result, ensure_ascii=False, separators=(",", ":")) + "\n"
    )


def main():
    """Read one bounded JSON value from stdin, emit one JSON verdict."""
    if len(sys.argv) != 1:
        _emit(_result("reject", _REASON_INVALID))
        return 1

    try:
        raw = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
        result = evaluate(_parse_json(raw))
    except Exception:
        # Fail closed without printing input, paths, or parser details.
        result = _result("reject", _REASON_INVALID)

    _emit(result)
    if result["status"] == "candidate":
        return 0
    if result["status"] == "hold":
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
