#!/usr/bin/env python3
"""Create review drafts from sourced manual learning decisions.

Offline, standard-library only. Event files are read-only inputs.
"""

import argparse
import json
import os
import re
import sys
from datetime import date


class ValidationError(Exception):
    pass


SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
DATE_DIR_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

EVENT_FIELDS = ("id", "revision", "evidence", "status")
DECISION_FIELDS = (
    "task",
    "revision",
    "result",
    "claim",
    "scope",
    "limits",
    "action",
    "review_when",
    "quote",
)
TEXT_FIELDS = ("claim", "scope", "limits", "action", "review_when", "quote")


def _no_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValidationError("duplicate JSON key: {!r}".format(key))
        result[key] = value
    return result


def load_json(path, label):
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            text = handle.read()
    except (OSError, UnicodeError) as exc:
        raise ValidationError("cannot read {}: {}".format(label, exc)) from exc
    if not text.strip():
        raise ValidationError("{} is empty".format(label))
    try:
        return json.loads(text, object_pairs_hook=_no_duplicate_keys)
    except ValidationError:
        raise
    except json.JSONDecodeError as exc:
        raise ValidationError("invalid JSON in {}: {}".format(label, exc)) from exc


def ensure_not_symlink(path, label):
    if os.path.islink(path):
        raise ValidationError("{} must not be a symlink: {}".format(label, path))


def validate_slug(value, label):
    if not isinstance(value, str) or not value:
        raise ValidationError("{} must be a non-empty string".format(label))
    if not SLUG_RE.fullmatch(value):
        raise ValidationError(
            "{} must be a lowercase ASCII slug: {!r}".format(label, value)
        )


def validate_revision(value, label):
    if type(value) is not int or value < 0:
        raise ValidationError("{} must be a non-negative integer".format(label))


def validate_event(data, source):
    if not isinstance(data, dict):
        raise ValidationError("event in {} must be a JSON object".format(source))
    missing = [field for field in EVENT_FIELDS if field not in data]
    if missing:
        raise ValidationError(
            "event in {} is missing field(s): {}".format(source, ", ".join(missing))
        )
    validate_slug(data["id"], "event id")
    validate_revision(data["revision"], "event revision")
    if not isinstance(data["evidence"], str) or not data["evidence"].strip():
        raise ValidationError("event evidence in {} must be a non-empty string".format(source))
    if not isinstance(data["status"], str) or not data["status"].strip():
        raise ValidationError("event status in {} must be a non-empty string".format(source))
    return {
        "id": data["id"],
        "revision": data["revision"],
        "evidence": data["evidence"],
        "status": data["status"],
    }


def load_events(events_dir):
    ensure_not_symlink(events_dir, "events directory")
    if not os.path.exists(events_dir):
        raise ValidationError("events directory does not exist: {}".format(events_dir))
    if not os.path.isdir(events_dir):
        raise ValidationError("events path is not a directory: {}".format(events_dir))

    try:
        top_entries = sorted(os.scandir(events_dir), key=lambda entry: entry.name)
    except OSError as exc:
        raise ValidationError("cannot scan events directory: {}".format(exc)) from exc

    events_by_id = {}
    event_file_count = 0

    for entry in top_entries:
        if entry.is_symlink():
            raise ValidationError("symlink not allowed under events: {}".format(entry.path))
        if not entry.is_dir(follow_symlinks=False):
            continue
        if not DATE_DIR_RE.fullmatch(entry.name):
            continue
        try:
            date.fromisoformat(entry.name)
        except ValueError as exc:
            raise ValidationError(
                "invalid event date directory: {!r}".format(entry.name)
            ) from exc

        try:
            day_entries = sorted(os.scandir(entry.path), key=lambda item: item.name)
        except OSError as exc:
            raise ValidationError(
                "cannot scan event date directory {}: {}".format(entry.path, exc)
            ) from exc

        for file_entry in day_entries:
            if file_entry.is_symlink():
                raise ValidationError(
                    "symlink not allowed under events: {}".format(file_entry.path)
                )
            if not file_entry.is_file(follow_symlinks=False):
                continue
            if not file_entry.name.endswith(".json"):
                continue

            event_file_count += 1
            source = os.path.join(entry.name, file_entry.name)
            data = load_json(file_entry.path, "event file {}".format(source))
            event = validate_event(data, source)

            revisions = events_by_id.setdefault(event["id"], {})
            if event["revision"] in revisions:
                raise ValidationError(
                    "duplicate event revision for {!r}: {}".format(
                        event["id"], event["revision"]
                    )
                )
            revisions[event["revision"]] = event

    if event_file_count == 0:
        raise ValidationError("no event JSON files found under events/YYYY-MM-DD/")

    return events_by_id


def validate_decision(row, index, seen_tasks):
    if not isinstance(row, dict):
        raise ValidationError("decision row {} must be a JSON object".format(index))
    missing = [field for field in DECISION_FIELDS if field not in row]
    if missing:
        raise ValidationError(
            "decision row {} is missing field(s): {}".format(index, ", ".join(missing))
        )

    validate_slug(row["task"], "decision task")
    if row["task"] in seen_tasks:
        raise ValidationError("duplicate decision task: {!r}".format(row["task"]))
    seen_tasks.add(row["task"])

    validate_revision(row["revision"], "decision revision")
    if row["result"] not in ("success", "failure"):
        raise ValidationError(
            "decision result for {!r} must be 'success' or 'failure'".format(row["task"])
        )

    for field in TEXT_FIELDS:
        value = row[field]
        if not isinstance(value, str) or not value.strip():
            raise ValidationError(
                "decision {} for {!r} must be a non-empty string".format(
                    field, row["task"]
                )
            )

    quote = row["quote"]
    meaningful_quote = quote.strip()
    if len(meaningful_quote) < 12:
        raise ValidationError(
            "quote for {!r} must contain at least 12 meaningful characters".format(
                row["task"]
            )
        )
    if not any(character.isalnum() for character in meaningful_quote):
        raise ValidationError(
            "quote for {!r} must contain meaningful text".format(row["task"])
        )

    return {
        "task": row["task"],
        "revision": row["revision"],
        "result": row["result"],
        "claim": row["claim"],
        "scope": row["scope"],
        "limits": row["limits"],
        "action": row["action"],
        "review_when": row["review_when"],
        "quote": quote,
    }


def load_decisions(decisions_path):
    ensure_not_symlink(decisions_path, "decisions file")
    if not os.path.exists(decisions_path):
        raise ValidationError("decisions file does not exist: {}".format(decisions_path))
    if not os.path.isfile(decisions_path):
        raise ValidationError("decisions path is not a file: {}".format(decisions_path))

    data = load_json(decisions_path, "decisions file")
    if not isinstance(data, list):
        raise ValidationError("decisions must be a JSON list")
    if not data:
        raise ValidationError("decisions list is empty")

    decisions = []
    seen_tasks = set()
    for index, row in enumerate(data):
        decisions.append(validate_decision(row, index, seen_tasks))
    return decisions


def build_outputs(decisions, events_by_id):
    outputs = {}
    for decision in decisions:
        task = decision["task"]
        revisions = events_by_id.get(task)
        if not revisions:
            raise ValidationError("no events found for decision task {!r}".format(task))

        final_revision = max(revisions)
        if decision["revision"] != final_revision:
            if decision["revision"] < final_revision:
                reason = "stale decision (latest revision is {})".format(final_revision)
            else:
                reason = "missing event revision {} (latest is {})".format(
                    decision["revision"], final_revision
                )
            raise ValidationError("{} for task {!r}".format(reason, task))

        final_event = revisions[final_revision]
        if final_event["status"] != "done":
            raise ValidationError(
                "final event for task {!r} at revision {} is not done".format(
                    task, final_revision
                )
            )
        if decision["quote"] not in final_event["evidence"]:
            raise ValidationError(
                "quote for task {!r} does not occur verbatim in evidence at revision {}".format(
                    task, final_revision
                )
            )

        outputs[task] = {
            "task": task,
            "revision": decision["revision"],
            "claim": decision["claim"],
            "scope": decision["scope"],
            "limits": decision["limits"],
            "action": decision["action"],
            "review_when": decision["review_when"],
            "observations": [
                {
                    "rev": final_revision,
                    "result": decision["result"],
                    "quote": decision["quote"],
                }
            ],
        }
    return outputs


def validate_out_path(out_dir):
    if not isinstance(out_dir, str) or not out_dir.strip():
        raise ValidationError("output directory path must not be empty")
    ensure_not_symlink(out_dir, "output directory")
    if os.path.lexists(out_dir):
        raise ValidationError(
            "output directory already exists and will not be overwritten: {}".format(
                out_dir
            )
        )

    absolute_out = os.path.abspath(out_dir)
    parent = os.path.dirname(absolute_out)
    ensure_not_symlink(parent, "output parent directory")
    if not os.path.isdir(parent):
        raise ValidationError(
            "output parent directory does not exist: {}".format(parent)
        )


def write_outputs(out_dir, outputs):
    try:
        os.mkdir(out_dir)
    except OSError as exc:
        raise ValidationError(
            "cannot create output directory {!r}: {}".format(out_dir, exc)
        ) from exc

    for task in sorted(outputs):
        target = os.path.join(out_dir, task + ".json")
        payload = json.dumps(outputs[task], ensure_ascii=False, indent=2) + "\n"
        try:
            with open(target, "x", encoding="utf-8", newline="\n") as handle:
                handle.write(payload)
        except OSError as exc:
            raise ValidationError(
                "cannot write draft {!r}: {}".format(target, exc)
            ) from exc


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Create new review drafts from manual sourced learning decisions."
    )
    parser.add_argument("--events", required=True, help="events directory")
    parser.add_argument("--decisions", required=True, help="decisions JSON list file")
    parser.add_argument("--out", required=True, help="new output directory")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    try:
        events_by_id = load_events(args.events)
        decisions = load_decisions(args.decisions)
        outputs = build_outputs(decisions, events_by_id)
        validate_out_path(args.out)
        write_outputs(args.out, outputs)
    except ValidationError as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 1
    except OSError as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
