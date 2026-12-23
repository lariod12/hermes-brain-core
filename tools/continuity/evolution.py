"""Read-only, stdlib-only review planner.

Emits at most two work items plus one independent exploration item.
It never approves work and never writes anything.
"""

import argparse
import datetime
import json
import os
import re
import stat
import subprocess
import sys


class PlanError(ValueError):
    """The supplied plan inputs or reports are invalid."""


class ReportError(ValueError):
    """A sibling report could not be trusted or loaded."""


_SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*\Z", re.ASCII)
_GROUPS = ("priority", "routine", "reuse", "duplicate_candidate")
_WORK_GROUPS = ("priority", "routine", "reuse")
_ROTATION_GROUPS = ("reuse", "routine")


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _check_slug(value):
    if not isinstance(value, str) or not _SLUG_RE.fullmatch(value):
        raise PlanError("invalid slug")
    return value


def _validate_quality(q):
    if not isinstance(q, dict):
        raise PlanError("quality report is not an object")
    if q.get("strict_fail") is not False:
        raise PlanError("quality strict failure")
    data = q.get("data")
    if not isinstance(data, dict) or data.get("ok") is not True:
        raise PlanError("quality data is not ok")
    summary = q.get("summary")
    if not isinstance(summary, dict):
        raise PlanError("quality summary missing")
    pending = summary.get("pending")
    if not _is_int(pending) or pending < 0:
        raise PlanError("quality pending total invalid")
    queue = q.get("queue")
    if not isinstance(queue, dict):
        raise PlanError("quality queue missing")
    groups = queue.get("groups")
    if not isinstance(groups, dict):
        raise PlanError("quality groups missing")

    seen = set()
    total = 0
    for group in _GROUPS:
        rows = groups.get(group)
        if not isinstance(rows, list):
            raise PlanError("quality group is not a list")
        for row in rows:
            if not isinstance(row, dict):
                raise PlanError("quality row is not an object")
            item_id = _check_slug(row.get("id"))
            revision = row.get("revision")
            if not _is_int(revision) or revision <= 0:
                raise PlanError("quality revision invalid")
            signals = row.get("signals")
            if not isinstance(signals, list) or any(not isinstance(s, str) for s in signals):
                raise PlanError("quality signals invalid")
            if item_id in seen:
                raise PlanError("duplicate quality id")
            seen.add(item_id)
            total += 1
    if pending != total:
        raise PlanError("quality pending total mismatch")


def _validate_behavior(b):
    if not isinstance(b, dict):
        raise PlanError("behavior report is not an object")
    if b.get("strict_fail") is not False:
        raise PlanError("behavior strict failure")
    invalid = b.get("invalid")
    if not isinstance(invalid, list):
        raise PlanError("behavior invalid list missing")
    if invalid:
        raise PlanError("behavior invalid entries present")
    lessons = b.get("unmeasured_lessons")
    if not isinstance(lessons, list):
        raise PlanError("behavior lessons list missing")
    seen = set()
    kept = []
    for slug in lessons:
        _check_slug(slug)
        if slug in seen:
            raise PlanError("duplicate behavior lesson")
        seen.add(slug)
        kept.append(slug)
    return kept


def _safe_script_path(name):
    """Return an absolute, plain sibling script path or reject it."""
    if name not in ("quality.py", "behavior.py"):
        raise ReportError("unknown report")
    base = os.path.dirname(os.path.abspath(__file__))
    path = os.path.join(base, name)
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ReportError("report script unavailable") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ReportError("report script is not a plain file")
    if getattr(st, "st_nlink", 1) != 1:
        raise ReportError("report script has hardlinks")
    if getattr(st, "st_file_attributes", 0) & 0x400:  # reparse point / junction
        raise ReportError("report script is a junction")
    try:
        real = os.path.realpath(path)
    except OSError as exc:
        raise ReportError("report script path invalid") from exc
    if os.path.normcase(real) != os.path.normcase(os.path.abspath(path)):
        raise ReportError("report script path redirected")
    return os.path.abspath(path)


def _load_report(name):
    """Run one fixed sibling script with isolated Python and parse JSON."""
    path = _safe_script_path(name)
    command = [
        sys.executable,
        "-I",
        "-B",
        "-X",
        "utf8",
        path,
        "--strict",
        "--json",
    ]
    try:
        proc = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=45,
            check=False,
            shell=False,
            text=True,
            encoding="utf-8",
        )
    except (subprocess.SubprocessError, OSError) as exc:
        raise ReportError("report script failed") from exc
    if proc.returncode != 0:
        raise ReportError("report script exit status")
    def _object_pairs(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ReportError("duplicate JSON key")
            obj[key] = value
        return obj

    def _reject_constant(_value):
        raise ReportError("non-finite JSON number")

    try:
        report = json.loads(
            proc.stdout,
            object_pairs_hook=_object_pairs,
            parse_constant=_reject_constant,
        )
    except ReportError:
        raise
    except (TypeError, ValueError) as exc:
        raise ReportError("report is not valid JSON") from exc
    if not isinstance(report, dict):
        raise ReportError("report is not an object")
    return report


def default_week(today=None):
    """Monday ordinal of the local date; identical all week, no year reset."""
    if today is None:
        today = datetime.date.today()
    if isinstance(today, datetime.datetime):
        today = today.date()
    monday = today - datetime.timedelta(days=today.weekday())
    return monday.toordinal()


def _tokens(signals):
    tokens = set()
    for raw in signals:
        normalized = re.sub(r"[^a-z0-9]+", "-", raw.lower()).strip("-")
        tokens.update(part for part in normalized.split("-") if part)
    return tokens


def _is_repeat_fail(signals):
    for raw in signals:
        normalized = re.sub(r"[^a-z0-9]+", "-", raw.lower()).strip("-")
        if "repeat" in normalized and any(
            word in normalized for word in ("fail", "error", "broken", "timeout")
        ):
            return True
    return False


_POSITIVE = {
    "win", "wins", "positive", "strength", "success", "successful", "resolved",
    "improved", "improvement", "gain", "gains", "good", "healthy", "progress",
    "pass", "passed",
}
_NEGATIVE = {
    "fail", "failed", "failure", "error", "errors", "bug", "buggy", "issue",
    "issues", "problem", "problems", "regression", "timeout", "invalid",
    "missing", "broken", "defect", "bad", "warning", "crash", "exception",
    "blocked", "stuck",
}


def _work_item(row, group):
    signals = row["signals"]
    tokens = _tokens(signals)
    if _is_repeat_fail(signals):
        question = (
            "STOP: What alternative should replace the current approach "
            "(same method), and what local evidence could refute it?"
        )
        verification = (
            "Stop repeating this approach (same method). Record where it failed, "
            "then test an alternative without repeating the failed attempt."
        )
    elif group in _ROTATION_GROUPS:
        question = (
            "Can we reduce the effort while maintaining "
            "the same quality?"
        )
        verification = (
            "Compare one small local change with the current approach using identical "
            "quality criteria. Record timing and results as local observations only."
        )
    elif (tokens & _POSITIVE) and not (tokens & _NEGATIVE):
        question = (
            "Which conditions produced this positive outcome? Can a small local "
            "check reproduce it?"
        )
        verification = (
            "Repeat the smallest local observation under the same conditions and record "
            "the outcome without assuming it will persist."
        )
    elif tokens & _NEGATIVE:
        question = (
            "What is the simplest testable cause of this error and what "
            "result would refute it?"
        )
        verification = (
            "Run a small local test that could refute the cause. Record "
            "evidence before changing anything."
        )
    else:
        question = (
            "What is the simplest testable explanation for this item and what "
            "local result would refute it?"
        )
        verification = (
            "Run a small local test that could refute the explanation. Record "
            "evidence before changing anything."
        )
    return {
        "id": row["id"],
        "revision": row["revision"],
        "group": group,
        "question": question,
        "verification": verification,
    }


_EXPLORATION = (
    {
        "skill": "reasoning",
        "question": (
            "When did I last encounter uncertainty and which "
            "assumptions did I check before drawing a conclusion?"
        ),
        "experiment": (
            "In ten minutes, list three assumptions behind a recent decision and check "
            "each against a command or local file. Count incorrect assumptions."
        ),
        "falsifier": (
            "If no assumption can be tested with local "
            "evidence, the experiment fails."
        ),
        "source": "local-planner",
    },
    {
        "skill": "recall",
        "question": (
            "What information did I recently use without recalling its source, and where "
            "can I verify it?"
        ),
        "experiment": (
            "In five minutes, recall five recent facts and compare each with local notes "
            "or documentation. Count errors and missing sources."
        ),
        "falsifier": (
            "If all five match without looking them up first, treat the result as "
            "a small observation. Gather more examples before assessing memory "
            "in general."
        ),
        "source": "local-planner",
    },
    {
        "skill": "delegation",
        "question": (
            "Which recurring task could I assign to a tool or another person "
            "with measurable acceptance criteria?"
        ),
        "experiment": (
            "Choose a task under 15 minutes and assign it to a local tool or script. "
            "Measure elapsed time and errors before and after delegation."
        ),
        "falsifier": (
            "If time or errors do not decrease on the second run, treat that outcome "
            "as a small local observation. Collect more data before judging the "
            "benefit of delegation."
        ),
        "source": "local-planner",
    },
    {
        "skill": "verification",
        "question": (
            "What local evidence could confirm or refute a recent result, "
            "and have I actually checked it?"
        ),
        "experiment": (
            "Choose a recent result and run a repeatable local check. "
            "Record the exit code and measured output. Compare with the original claim."
        ),
        "falsifier": (
            "If this run fails to reproduce the result or produces no measurable "
            "output, the claim remains unverified. Avoid generalizing "
            "from this case."
        ),
        "source": "local-planner",
    },
)


def _exploration(week, lessons):
    item = dict(_EXPLORATION[week % 4])
    lesson = lessons[week % len(lessons)] if lessons else None
    item["lesson"] = lesson
    item["lesson_label"] = "unmeasured" if lesson else None
    return item


def _pick_rotation(groups, selected, week, avoid_group=None):
    active = [group for group in _ROTATION_GROUPS if groups[group]]
    if not active:
        return None
    if len(active) == 2:
        preferred = _ROTATION_GROUPS[week % 2]
        other = _ROTATION_GROUPS[1 - (week % 2)]
        order = [preferred, other]
        if avoid_group == preferred:
            order = [other, preferred]
        row_index = week // 2
    else:
        order = [active[0]]
        row_index = week
    for group in order:
        rows = groups[group]
        start = row_index % len(rows)
        for offset in range(len(rows)):
            row = rows[(start + offset) % len(rows)]
            if row["id"] not in selected:
                return row, group
    return None


def plan(q, b, week, task=None):
    """Build the deterministic plan from validated in-memory reports."""
    _validate_quality(q)
    lessons = _validate_behavior(b)
    if not _is_int(week) or not 0 <= week <= 999999:
        raise PlanError("week out of range")
    if task is not None:
        _check_slug(task)

    groups = q["queue"]["groups"]
    workable = {}
    for group in _WORK_GROUPS:
        for row in groups[group]:
            workable[row["id"]] = (row, group)
    if task is not None and task not in workable:
        raise PlanError("unknown task")

    chosen = []
    selected = set()

    def add(pair):
        row, group = pair
        chosen.append((row, group))
        selected.add(row["id"])

    if task is not None:
        add(workable[task])
    elif groups["priority"]:
        first = groups["priority"][0]
        add((first, "priority"))
    else:
        rotated = _pick_rotation(groups, selected, week)
        if rotated:
            add(rotated)

    if len(chosen) < 2:
        if task is not None or chosen:
            first_group = chosen[0][1] if chosen else None
            has_rotation = first_group in _ROTATION_GROUPS
            if chosen and not has_rotation:
                rotated = _pick_rotation(groups, selected, week)
                if rotated:
                    add(rotated)
            if len(chosen) < 2:
                for row in groups["priority"]:
                    if row["id"] not in selected:
                        add((row, "priority"))
                        break
            if len(chosen) < 2:
                avoid = chosen[0][1] if chosen and chosen[0][1] in _ROTATION_GROUPS else None
                rotated = _pick_rotation(groups, selected, week, avoid_group=avoid)
                if rotated:
                    add(rotated)

    work = [_work_item(row, group) for row, group in chosen]
    return {
        "status": "ok",
        "approved": False,
        "work": work,
        "explore": _exploration(week, lessons),
    }


def _hold():
    return {"status": "hold", "approved": False, "work": [], "explore": {}}


def render_text(result):
    """Short Vietnamese plain-text rendering of a plan or hold result."""
    if result.get("status") != "ok":
        return (
            "Status: on hold, pending approval.\n"
            "No work or exploration items."
        )
    lines = ["Review plan (read-only, pending approval)."]
    work = result.get("work") or []
    if work:
        lines.append("Work items:")
        for item in work:
            lines.append(
                f"- {item['id']} (r{item['revision']}, {item['group']}): "
                f"{item['question']}"
            )
            lines.append(f"  Verify: {item['verification']}")
    else:
        lines.append("No work items.")
    explore = result.get("explore") or {}
    if explore:
        lines.append(f"Exploration ({explore.get('skill', '')}): {explore.get('question', '')}")
        lines.append(f"  Experiment: {explore.get('experiment', '')}")
        lines.append(f"  Refute if: {explore.get('falsifier', '')}")
        lines.append(f"  Source: {explore.get('source', '')}")
        if explore.get("lesson"):
            lines.append(
                f"  Related lesson: {explore['lesson']} "
                f"[{explore.get('lesson_label', 'unmeasured')}] "
                "(unmeasured, no evidence)"
            )
    else:
        lines.append("No exploration items.")
    lines.append("Approval: none (read-only).")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="evolution.py",
        description="Prepare a read-only review plan without granting approval.",
    )
    parser.add_argument("--json", action="store_true", dest="as_json")
    parser.add_argument("--week", type=int, default=None)
    parser.add_argument("--task", default=None)
    args = parser.parse_args(argv)

    if args.week is not None and not 0 <= args.week <= 999999:
        result = _hold()
        code = 2
    else:
        week = default_week() // 7 if args.week is None else args.week
        try:
            q = _load_report("quality.py")
            b = _load_report("behavior.py")
            result = plan(q, b, week, task=args.task)
            code = 0
        except (PlanError, ReportError):
            result = _hold()
            code = 2

    if args.as_json:
        print(json.dumps(result, ensure_ascii=False))
    else:
        print(render_text(result))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
