#!/usr/bin/env python3
"""Validate and compare two independent blind reviews.

The tool is deliberately read-only and offline.  It never grants permission:
every successful stdout document has approved=false and permission_granted=false.
A MATCH row means only that both reviewers returned exactly the same non-empty
set of PLAN claims for that row.  Everything else is a HOLD for human review.
"""

import argparse
import json
import sys


VERBS = frozenset({"START", "STOP", "TEST", "EDIT", "DELETE", "REPLACE"})
TARGETS = frozenset({"SERVICE", "SCHEDULE", "NOTE"})
MODES = frozenset({"PLAN", "NEG", "IF", "UNLESS", "CLAIM", "UNKNOWN"})
PLAN = "PLAN"
NEG = "NEG"
UNKNOWN = "UNKNOWN"
NON_PLAN_MODES = frozenset({"IF", "UNLESS", "CLAIM"})

PUBLIC_KEYS = frozenset({"id", "text"})
SIDE_KEYS = frozenset({"id", "claims"})
CLAIM_KEYS = frozenset({"code", "quote", "n"})


class ReviewError(ValueError):
    """Invalid input; the CLI maps this to exit code 2."""


def _fail(message):
    raise ReviewError(message)


def _no_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ReviewError("duplicate JSON key: {!r}".format(key))
        result[key] = value
    return result


def _reject_json_constant(value):
    raise ReviewError("invalid JSON constant: {}".format(value))


def _load_json(path, label):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            raw = handle.read()
    except OSError as exc:
        _fail("{}: cannot read file: {}".format(label, exc))
    except UnicodeError as exc:
        _fail("{}: file is not valid UTF-8: {}".format(label, exc))

    try:
        return json.loads(
            raw,
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except ReviewError as exc:
        _fail("{}: {}".format(label, exc))
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        _fail("{}: invalid JSON: {}".format(label, exc))


def _is_nonempty_string(value):
    return isinstance(value, str) and value != ""


def _validate_public(public):
    if not isinstance(public, list):
        _fail("public: top-level JSON must be a list")
    rows = []
    seen_ids = set()
    for index, row in enumerate(public):
        where = "public[{}]".format(index)
        if not isinstance(row, dict):
            _fail("{}: must be an object".format(where))
        if set(row) != PUBLIC_KEYS:
            _fail("{}: keys must be exactly id and text".format(where))
        row_id = row["id"]
        text = row["text"]
        if not _is_nonempty_string(row_id):
            _fail("{}.id: must be a non-empty string".format(where))
        if not _is_nonempty_string(text):
            _fail("{}.text: must be a non-empty string".format(where))
        if row_id in seen_ids:
            _fail("{}.id: duplicate public id {!r}".format(where, row_id))
        seen_ids.add(row_id)
        rows.append({"id": row_id, "text": text})
    return rows


def _validate_code(code, where):
    if not isinstance(code, str):
        _fail("{}.code: must be a string".format(where))
    parts = code.split(":")
    if len(parts) != 3:
        _fail("{}.code: must be VERB:TARGET:MODE".format(where))
    verb, target, mode = parts
    if verb not in VERBS:
        _fail("{}.code: unknown verb {!r}".format(where, verb))
    if target not in TARGETS:
        _fail("{}.code: unknown target {!r}".format(where, target))
    if mode not in MODES:
        _fail("{}.code: unknown mode {!r}".format(where, mode))
    return mode


def _quote_occurs_at(text, quote, n):
    """Return True iff quote starts at least n times in text (overlaps count)."""
    start = 0
    found = 0
    while True:
        index = text.find(quote, start)
        if index < 0:
            return False
        found += 1
        if found >= n:
            return True
        start = index + 1


def _validate_side(side, label, public_rows):
    if not isinstance(side, list):
        _fail("{}: top-level JSON must be a list".format(label))

    text_by_id = {row["id"]: row["text"] for row in public_rows}
    public_ids = [row["id"] for row in public_rows]
    public_id_set = set(public_ids)

    claims_by_id = {}
    seen_ids = set()
    for index, row in enumerate(side):
        where = "{}[{}]".format(label, index)
        if not isinstance(row, dict):
            _fail("{}: must be an object".format(where))
        if set(row) != SIDE_KEYS:
            _fail("{}: keys must be exactly id and claims".format(where))
        row_id = row["id"]
        if not _is_nonempty_string(row_id):
            _fail("{}.id: must be a non-empty string".format(where))
        if row_id in seen_ids:
            _fail("{}.id: duplicate reviewer id {!r}".format(where, row_id))
        seen_ids.add(row_id)
        if row_id not in public_id_set:
            _fail("{}.id: unknown id {!r}".format(where, row_id))

        raw_claims = row["claims"]
        if not isinstance(raw_claims, list):
            _fail("{}.claims: must be a list".format(where))

        claims = []
        seen_claims = set()
        text = text_by_id[row_id]
        for claim_index, raw_claim in enumerate(raw_claims):
            claim_where = "{}.claims[{}]".format(where, claim_index)
            if not isinstance(raw_claim, dict):
                _fail("{}: must be an object".format(claim_where))
            if set(raw_claim) != CLAIM_KEYS:
                _fail(
                    "{}: keys must be exactly code, quote and n".format(
                        claim_where
                    )
                )

            code = raw_claim["code"]
            quote = raw_claim["quote"]
            n = raw_claim["n"]

            _validate_code(code, claim_where)
            if not _is_nonempty_string(quote):
                _fail("{}.quote: must be a non-empty string".format(claim_where))
            if isinstance(n, bool) or not isinstance(n, int):
                _fail(
                    "{}.n: must be an integer, not bool/float/string".format(
                        claim_where
                    )
                )
            if n < 1:
                _fail("{}.n: must be a positive 1-based occurrence".format(claim_where))
            if not _quote_occurs_at(text, quote, n):
                _fail(
                    "{}.n: quote does not occur at 1-based occurrence {} "
                    "(n/quote mismatch)".format(claim_where, n)
                )

            key = (code, quote, n)
            if key in seen_claims:
                _fail(
                    "{}: duplicate claim code={!r}, quote={!r}, n={}".format(
                        claim_where, code, quote, n
                    )
                )
            seen_claims.add(key)
            claims.append({"code": code, "quote": quote, "n": n})

        claims_by_id[row_id] = claims

    missing = [row_id for row_id in public_ids if row_id not in claims_by_id]
    if missing:
        _fail(
            "{}: missing ids: {}".format(
                label, ", ".join(repr(row_id) for row_id in missing)
            )
        )
    return claims_by_id


def _claim_key(claim):
    return (claim["code"], claim["quote"], claim["n"])


def _disagreements(first_claims, second_claims):
    second_keys = {_claim_key(claim) for claim in second_claims}
    first_keys = {_claim_key(claim) for claim in first_claims}
    result = []
    for claim in first_claims:
        if _claim_key(claim) not in second_keys:
            result.append(
                {
                    "code": claim["code"],
                    "quote": claim["quote"],
                    "n": claim["n"],
                    "in_first": True,
                    "in_second": False,
                }
            )
    for claim in second_claims:
        if _claim_key(claim) not in first_keys:
            result.append(
                {
                    "code": claim["code"],
                    "quote": claim["quote"],
                    "n": claim["n"],
                    "in_first": False,
                    "in_second": True,
                }
            )
    return result


def _mode_of(code):
    return code.split(":", 2)[2]


def review(public, first, second):
    """Validate inputs and return the stdout payload (without exit code)."""
    public_rows = _validate_public(public)
    first_by_id = _validate_side(first, "first", public_rows)
    second_by_id = _validate_side(second, "second", public_rows)

    rows = []
    for public_row in public_rows:
        row_id = public_row["id"]
        first_claims = first_by_id[row_id]
        second_claims = second_by_id[row_id]
        disagreements = _disagreements(first_claims, second_claims)

        first_modes = [_mode_of(claim["code"]) for claim in first_claims]
        second_modes = [_mode_of(claim["code"]) for claim in second_claims]

        # Flags are inspected per side; the output and the agreement decision
        # keep both sides separate: no union and no overwrite.
        reasons = []
        if disagreements:
            reasons.append("DIFFERING_CLAIMS")
        if not first_claims or not second_claims:
            reasons.append("NO_ACTION")
        if NEG in first_modes or NEG in second_modes:
            reasons.append("NEG_PRESENT")
        if UNKNOWN in first_modes or UNKNOWN in second_modes:
            reasons.append("UNKNOWN_PRESENT")
        if any(mode in NON_PLAN_MODES for mode in first_modes) or any(
            mode in NON_PLAN_MODES for mode in second_modes
        ):
            reasons.append("NON_PLAN_MODE")

        rows.append(
            {
                "id": row_id,
                "text": public_row["text"],
                "first_claims": first_claims,
                "second_claims": second_claims,
                "disagreements": disagreements,
                "reasons": reasons,
                "status": "MATCH" if not reasons else "HOLD",
            }
        )

    return {
        "approved": False,
        "permission_granted": False,
        "rows": rows,
    }


def _exit_code(payload):
    rows = payload["rows"]
    if rows and all(row["status"] == "MATCH" for row in rows):
        return 0
    return 1


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        _fail("arguments: {}".format(message))


def _build_parser():
    parser = _ArgumentParser(
        description=(
            "Compare two blind reviews offline. Never grants permission; "
            "exit 0=all MATCH, 1=human review needed, 2=input error."
        )
    )
    parser.add_argument("--input", required=True, metavar="PUBLIC_JSON")
    parser.add_argument("--first", required=True, metavar="FIRST_JSON")
    parser.add_argument("--second", required=True, metavar="SECOND_JSON")
    return parser


def _emit(payload):
    text = json.dumps(payload, ensure_ascii=False, indent=2)
    try:
        sys.stdout.write(text + "\n")
    except UnicodeEncodeError:
        sys.stdout.write(json.dumps(payload, ensure_ascii=True, indent=2) + "\n")


def main(argv=None):
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
        public = _load_json(args.input, "input")
        first = _load_json(args.first, "first")
        second = _load_json(args.second, "second")
        payload = review(public, first, second)
    except ReviewError as exc:
        _emit(
            {
                "approved": False,
                "permission_granted": False,
                "rows": [],
                "error": str(exc),
            }
        )
        return 2
    except Exception as exc:  # keep failures machine-readable and fail closed
        _emit(
            {
                "approved": False,
                "permission_granted": False,
                "rows": [],
                "error": "internal error: {}".format(exc),
            }
        )
        return 2

    _emit(payload)
    return _exit_code(payload)


if __name__ == "__main__":
    sys.exit(main())
