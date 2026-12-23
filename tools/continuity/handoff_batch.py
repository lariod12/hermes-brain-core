"""Read-only batch gate over the adjacent trusted handoff/ledger.

Validates one untrusted JSON list against the checked ledger and trusted
operator revisions before dispatching any active row through handoff.evaluate.
"""
import argparse
import importlib.util
import json
import os
import sys

LIMIT = 64 * 1024


class BatchError(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise BatchError("arguments")

    def exit(self, status=0, message=None):
        raise BatchError("arguments")


def _hold():
    return {"status": "HOLD", "approved": False, "permission_granted": False}, 2


def _emit(obj, code):
    data = json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
    sys.stdout.buffer.write(data.encode("utf-8") + b"\n")
    sys.stdout.buffer.flush()
    return code


def _load_handoff():
    script_dir = os.path.dirname(os.path.realpath(__file__))
    handoff_path = os.path.join(script_dir, "handoff.py")
    if not os.path.isfile(handoff_path):
        raise BatchError("handoff")
    spec = importlib.util.spec_from_file_location("_handoff_batch_gate", handoff_path)
    if spec is None or spec.loader is None:
        raise BatchError("handoff")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module_file = getattr(module, "__file__", None)
    if (not isinstance(module_file, str)
            or os.path.normcase(os.path.realpath(module_file))
            != os.path.normcase(os.path.realpath(handoff_path))):
        raise BatchError("handoff")
    return module


def _parse_args(argv, handoff, ledger):
    parser = _Parser(add_help=False, allow_abbrev=False)
    parser.add_argument("--task", action="append", required=True, default=[])
    args = parser.parse_args(argv)
    if not 1 <= len(args.task) <= 32:
        raise BatchError("task_count")
    tasks = []
    seen = set()
    for value in args.task:
        if type(value) is not str:
            raise BatchError("task")
        parts = value.split(":")
        if len(parts) != 2:
            raise BatchError("task")
        slug, rev_text = parts
        if (not 1 <= len(slug) <= 64
                or handoff.SLUG_RE.fullmatch(slug) is None
                or handoff.EXPECT_RE.fullmatch(rev_text) is None):
            raise BatchError("task")
        rev = int(rev_text)
        if rev < 1:
            raise BatchError("task")
        try:
            ledger.validate_id(slug)
        except Exception:
            raise BatchError("task") from None
        if slug in seen:
            raise BatchError("task")
        seen.add(slug)
        tasks.append((slug, rev))
    return tasks


def _parse_list(handoff, raw):
    if type(raw) not in (bytes, bytearray):
        raise BatchError("input")
    if not 1 <= len(raw) <= LIMIT:
        raise BatchError("input")
    try:
        text = bytes(raw).decode("utf-8", "strict")
    except Exception:
        raise BatchError("input") from None
    try:
        obj = json.loads(text, object_pairs_hook=handoff._reject_duplicates,
                         parse_constant=handoff._reject_constant)
    except Exception:
        raise BatchError("input") from None
    if type(obj) is not list:
        raise BatchError("input")
    return obj


def _row_bytes(row):
    try:
        return json.dumps(row, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    except Exception:
        raise BatchError("row") from None


def _plan(handoff, ledger, tasks, rows):
    if len(rows) != len(tasks):
        raise BatchError("count")
    task_revs = dict(tasks)
    by_id = {}
    for row in rows:
        if type(row) is not dict:
            raise BatchError("row")
        data = _row_bytes(row)
        try:
            parsed = handoff._parse_reply(data)
        except Exception:
            raise BatchError("row") from None
        if parsed["permission_granted"] is not False:
            raise BatchError("permission")
        rid = parsed["id"]
        if rid in by_id or rid not in task_revs:
            raise BatchError("id")
        by_id[rid] = (parsed, data)
    if len(by_id) != len(task_revs):
        raise BatchError("missing")
    try:
        latest = ledger.load()
        ledger.check(latest)
    except Exception:
        raise BatchError("ledger") from None
    if type(latest) is not dict:
        raise BatchError("ledger")
    plan = []
    for slug, expected in tasks:
        parsed, data = by_id[slug]
        current = latest.get(slug)
        if type(current) is not dict:
            raise BatchError("stale")
        current_rev = current.get("revision")
        current_status = current.get("status")
        current_next = current.get("next")
        if (current.get("id") != slug
                or type(current_rev) is not int
                or type(current_status) is not str
                or type(current_next) is not str):
            raise BatchError("ledger")
        if current_rev != expected or parsed["revision"] != expected:
            raise BatchError("stale")
        if (parsed["id"] != slug
                or parsed["status"] != current_status
                or parsed["next"] != current_next):
            raise BatchError("row_mismatch")
        plan.append((slug, expected, current_status, data))
    return plan


def _run(handoff, tasks, rows):
    plan = _plan(handoff, handoff._get_ledger(), tasks, rows)
    results = []
    for slug, rev, status, data in plan:
        if status == "active":
            try:
                result, code = handoff.evaluate(slug, str(rev), "read", data)
            except Exception:
                raise BatchError("dispatch") from None
            if (code != 0 or type(result) is not dict
                    or result.get("status") != "READ"
                    or result.get("handled") is not True
                    or result.get("approved") is not False
                    or result.get("permission_granted") is not False):
                raise BatchError("dispatch")
            results.append({"id": slug, "status": "READ"})
        else:
            results.append({"id": slug, "status": "HOLD"})
    return {
        "status": "CHECKED",
        "approved": False,
        "permission_granted": False,
        "rows": results,
    }, 0


def main(argv=None):
    try:
        handoff = _load_handoff()
        ledger = handoff._get_ledger()
        tasks = _parse_args(sys.argv[1:] if argv is None else argv, handoff, ledger)
        try:
            raw = sys.stdin.buffer.read(LIMIT + 1)
        except Exception:
            raise BatchError("input") from None
        rows = _parse_list(handoff, raw)
        result, code = _run(handoff, tasks, rows)
    except BatchError:
        result, code = _hold()
    return _emit(result, code)


if __name__ == "__main__":
    try:
        rc = main()
    except BaseException:
        try:
            rc = _emit(*_hold())
        except BaseException:
            rc = 2
    sys.exit(rc)
