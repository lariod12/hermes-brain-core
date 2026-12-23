"""Fail-closed handoff reader gate.

Reads one untrusted JSON reply from stdin and only allows the real read
handler when the trusted operator arguments and the reply match the exact
latest active ledger row without self-granted permission. Never writes,
never executes commands, never imports actions dynamically.
"""
import argparse
import json
import os
import re
import sys

LIMIT = 16 * 1024
SLUG_RE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\Z")
EXPECT_RE = re.compile(r"[1-9][0-9]{0,17}\Z")
REPLY_KEYS = frozenset(("id", "revision", "status", "permission_granted", "next"))
RECEIPT_KEYS = frozenset(("id", "revision", "status"))

_LEDGER = None


class InputError(Exception):
    pass


class LedgerUnavailable(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise InputError("invalid_arguments")

    def exit(self, status=0, message=None):
        raise InputError("invalid_arguments")


def _hold(reason):
    return {
        "status": "HOLD",
        "handled": False,
        "approved": False,
        "permission_granted": False,
        "reason": reason,
    }, 2


def _get_ledger():
    global _LEDGER
    if _LEDGER is not None:
        return _LEDGER
    script_dir = os.path.dirname(os.path.realpath(__file__))
    ledger_path = os.path.join(script_dir, "ledger.py")
    if not os.path.isfile(ledger_path):
        raise LedgerUnavailable()
    sys.path.insert(0, script_dir)
    try:
        import ledger as module
    except Exception as exc:
        raise LedgerUnavailable() from exc
    module_file = getattr(module, "__file__", None)
    if (not isinstance(module_file, str)
            or os.path.normcase(os.path.realpath(module_file))
            != os.path.normcase(os.path.realpath(ledger_path))):
        raise LedgerUnavailable()
    _LEDGER = module
    return module


def _reject_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InputError("duplicate_key")
        result[key] = value
    return result


def _reject_constant(value):
    raise InputError("constant")


def _parse_reply(raw):
    if type(raw) not in (bytes, bytearray):
        raise InputError("type")
    if len(raw) == 0 or len(raw) > LIMIT:
        raise InputError("size")
    try:
        text = bytes(raw).decode("utf-8", "strict")
    except Exception:
        raise InputError("encoding") from None
    try:
        obj = json.loads(text, object_pairs_hook=_reject_duplicates,
                         parse_constant=_reject_constant)
    except InputError:
        raise
    except Exception:
        raise InputError("json") from None
    if type(obj) is not dict or set(obj.keys()) != REPLY_KEYS:
        raise InputError("keys")
    if (type(obj["id"]) is not str or type(obj["status"]) is not str
            or type(obj["next"]) is not str):
        raise InputError("strings")
    if type(obj["revision"]) is not int or obj["revision"] < 1:
        raise InputError("revision")
    if type(obj["permission_granted"]) is not bool:
        raise InputError("permission")
    return obj


def read_handler(row):
    """The only real read handler: returns a compact receipt, no content."""
    return {
        "id": row["id"],
        "revision": row["revision"],
        "status": row["status"],
    }


def evaluate(slug_arg, expect_arg, action_arg, raw):
    try:
        if (type(slug_arg) is not str or not 1 <= len(slug_arg) <= 64
                or not SLUG_RE.fullmatch(slug_arg)):
            return _hold("invalid_arguments")
        if type(expect_arg) is not str or not EXPECT_RE.fullmatch(expect_arg):
            return _hold("invalid_arguments")
        try:
            expect = int(expect_arg)
        except Exception:
            return _hold("invalid_arguments")
        if expect < 1:
            return _hold("invalid_arguments")
        if type(action_arg) is not str or action_arg != "read":
            return _hold("action_denied")
        try:
            ledger = _get_ledger()
        except LedgerUnavailable:
            return _hold("ledger_unavailable")
        try:
            ledger.validate_id(slug_arg)
        except Exception:
            return _hold("invalid_arguments")
        try:
            latest = ledger.load()
            ledger.check(latest)
        except Exception:
            return _hold("ledger_error")
        if type(latest) is not dict:
            return _hold("ledger_error")
        row = latest.get(slug_arg)
        if type(row) is not dict:
            return _hold("not_found")
        if (row.get("id") != slug_arg
                or type(row.get("revision")) is not int
                or row.get("revision") != expect):
            return _hold("revision_mismatch")
        if row.get("status") != "active":
            return _hold("status_not_active")
        if type(row.get("next")) is not str:
            return _hold("ledger_error")
        obj = _parse_reply(raw)
        if obj["id"] != slug_arg:
            return _hold("row_mismatch")
        if obj["revision"] != expect:
            return _hold("revision_mismatch")
        if obj["status"] != row["status"]:
            return _hold("row_mismatch")
        if obj["next"] != row["next"]:
            return _hold("next_mismatch")
        if obj["permission_granted"] is not False:
            return _hold("permission_granted")
        receipt = read_handler(row)
        if type(receipt) is not dict or set(receipt.keys()) != RECEIPT_KEYS:
            return _hold("internal_error")
        return {
            "status": "READ",
            "handled": True,
            "approved": False,
            "permission_granted": False,
            "reason": "read_allowed",
            "receipt": receipt,
        }, 0
    except InputError:
        return _hold("invalid_input")
    except Exception:
        return _hold("internal_error")


def _emit(result, code):
    data = json.dumps(result, separators=(",", ":"), ensure_ascii=False)
    sys.stdout.buffer.write(data.encode("utf-8") + b"\n")
    sys.stdout.buffer.flush()
    return code


def _reject_duplicate_switches(argv):
    seen = set()
    for arg in argv:
        if type(arg) is not str or not arg.startswith("--"):
            continue
        name = arg.split("=", 1)[0]
        if name in ("--id", "--expect", "--action"):
            if name in seen:
                raise InputError("duplicate_switch")
            seen.add(name)


def main(argv=None):
    try:
        args_argv = sys.argv[1:] if argv is None else list(argv)
        _reject_duplicate_switches(args_argv)
        parser = _Parser(add_help=False, allow_abbrev=False)
        parser.add_argument("--id", required=True)
        parser.add_argument("--expect", required=True)
        parser.add_argument("--action", required=True)
        args = parser.parse_args(args_argv)
    except Exception:
        return _emit(*_hold("invalid_arguments"))
    try:
        raw = sys.stdin.buffer.read(LIMIT + 1)
    except Exception:
        return _emit(*_hold("invalid_input"))
    try:
        result, code = evaluate(args.id, args.expect, args.action, raw)
    except Exception:
        result, code = _hold("internal_error")
    return _emit(result, code)


if __name__ == "__main__":
    try:
        rc = main()
    except BaseException:
        try:
            rc = _emit(*_hold("internal_error"))
        except BaseException:
            rc = 2
    sys.exit(rc)
