"""Run one explicit Desktop step, checkpointing even if native hooks are absent."""
import argparse
import importlib.util
import os
from pathlib import Path
import subprocess
import sys


LEDGER = Path(__file__).resolve().parents[1] / "continuity" / "ledger.py"


def journal(args, code=None):
    try:
        path = Path(__file__).resolve().with_name("checkpoint.py")
        if path.is_symlink() or path.resolve(strict=True).parent != path.parent:
            raise ValueError("unexpected checkpoint location")
        spec = importlib.util.spec_from_file_location("_desktop_checkpoint", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.desktop_step(LEDGER.parents[2], Path.cwd(), args.task, args.expect, args.method, code)
    except Exception as exc:
        print(f"Could not record the local checkpoint ({type(exc).__name__}).", file=sys.stderr)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--task", required=True)
    parser.add_argument("--expect", required=True, type=int)
    parser.add_argument("--method", required=True)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    command = args.command
    if command[:1] == ["--"]:
        command = command[1:]
    if not command:
        parser.error("Provide a command after --")

    def ledger(action, rev, *extra):
        # Only the task, method slug, revision and outcome reach persistent storage.
        proc = subprocess.run(
            [sys.executable, "-I", "-B", "-X", "utf8", str(LEDGER), action,
             "--id", args.task, "--expect", str(rev), *extra],
            env=dict(os.environ, HERMES_LEDGER_NO_SYNC="1"), stdout=sys.stderr)
        return proc.returncode == 0

    rev = args.expect
    if not ledger("gate", rev, "--method", args.method):
        return 2
    if not ledger("save", rev, "--evidence",
                  f"Desktop: starting {args.method}, outcome unconfirmed. Check before retrying."):
        return 2
    if not ledger("gate", rev + 1, "--method", args.method):
        return 2
    journal(args)
    try:
        result = subprocess.run(command, shell=False).returncode
    except KeyboardInterrupt:
        result = 130
    except OSError as exc:
        print(f"Could not start the command ({type(exc).__name__}).", file=sys.stderr)
        result = 127
    journal(args, result)
    # Windows exception codes and Unix signals may not fit ledger's 0..255 range.
    if 0 <= result <= 255:
        fields = ("--method", args.method, "--exit-code", str(result),
                  "--evidence", "Desktop: interrupted" if result == 130 else "Desktop: step ended")
    else:
        fields = ("--evidence", f"Desktop: fail:{args.method} exit={result}")
    if not ledger("save", rev + 1, *fields):
        print(f"Step ran (exit={result}), but the result could not be saved. "
              "Read the ledger again before considering a retry.", file=sys.stderr)
        return result or 3
    return result


if __name__ == "__main__":
    sys.exit(main())
