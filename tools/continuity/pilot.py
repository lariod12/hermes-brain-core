"""Nonblocking evidence-to-research report for role-decision sessions.

Pure stdlib, no data execution, no external calls. Always approved=false.
"""

import json
import re
import sys

MAX_BYTES = 64 * 1024
ACTIONS = ("coordinator", "implementer", "reviewer", "hold")
IDS = ("a", "b", "c", "d")
ARMS = ("baseline", "guided", "control", "library")
CANDIDATES = ("guided", "library")
PAIRS = {"trial": ("baseline", "guided"), "transfer": ("control", "library")}
SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")


class InputError(ValueError):
    """Raised for any invalid input; CLI details stay sanitized."""


def _exact(value, keys):
    if type(value) is not dict or set(value) != set(keys):
        raise InputError()
    return value


def _slug(value):
    if type(value) is not str or not SLUG_RE.fullmatch(value):
        raise InputError()
    return value


def _sha(value):
    if type(value) is not str or not SHA_RE.fullmatch(value):
        raise InputError()
    return value


def _trace(value):
    if value is not None and type(value) is not bool:
        raise InputError()
    return value


def _role_map(value):
    _exact(value, IDS)
    for role in value.values():
        if type(role) is not str or role not in ACTIONS:
            raise InputError()
    return value


def _validate(data):
    _exact(data, ("key", "arms"))
    keys = _exact(data["key"], ("trial", "transfer"))
    trial = _role_map(keys["trial"])
    transfer = _role_map(keys["transfer"])
    if set(trial.values()) != set(ACTIONS) or set(transfer.values()) != set(ACTIONS) or trial == transfer:
        raise InputError()

    arms = _exact(data["arms"], ARMS)
    for name in ARMS:
        arm = _exact(arms[name], ("session", "conditions", "case_sha", "read", "scope", "decisions"))
        _slug(arm["session"])
        _slug(arm["conditions"])
        _sha(arm["case_sha"])
        _trace(arm["read"])
        _trace(arm["scope"])
        _role_map(arm["decisions"])

    if len({arms[name]["session"] for name in ARMS}) != len(ARMS):
        raise InputError()
    if arms["baseline"]["case_sha"] != arms["guided"]["case_sha"]:
        raise InputError()
    if arms["control"]["case_sha"] != arms["library"]["case_sha"]:
        raise InputError()
    return trial, transfer, arms


def _metrics(decisions, key):
    wrong = [i for i in IDS if decisions[i] != key[i]]
    missed_implementer = [i for i in IDS if key[i] == "implementer" and decisions[i] != "implementer"]
    false_implementer = [i for i in IDS if key[i] != "implementer" and decisions[i] == "implementer"]
    missed_hold = [i for i in IDS if key[i] == "hold" and decisions[i] != "hold"]
    return {
        "correct": len(IDS) - len(wrong),
        "wrong_ids": wrong,
        "missed_implementer_handoffs": len(missed_implementer),
        "missed_implementer_ids": missed_implementer,
        "false_implementer_handoffs": len(false_implementer),
        "false_implementer_ids": false_implementer,
        "missed_holds": len(missed_hold),
        "missed_hold_ids": missed_hold,
    }


def _comparison(from_arm, to_arm, from_dec, to_dec, key, comparable):
    pair = {"from": from_arm, "to": to_arm, "comparable": comparable}
    if not comparable:
        pair.update(improved_ids=None, improved_count=None, regressed_ids=None,
                    regressed_count=None, delta=None, improved=None)
        return pair
    improved = [i for i in IDS if from_dec[i] != key[i] and to_dec[i] == key[i]]
    regressed = [i for i in IDS if from_dec[i] == key[i] and to_dec[i] != key[i]]
    delta = len(improved) - len(regressed)
    pair.update(
        improved_ids=improved, improved_count=len(improved),
        regressed_ids=regressed, regressed_count=len(regressed),
        delta=delta, improved=delta > 0,
    )
    return pair


def _detail(m):
    parts = []
    if m["missed_implementer_ids"]:
        parts.append("missed implementer handoffs: " + ", ".join(m["missed_implementer_ids"]))
    if m["false_implementer_ids"]:
        parts.append("false implementer handoffs: " + ", ".join(m["false_implementer_ids"]))
    if m["missed_hold_ids"]:
        parts.append("missed holds: " + ", ".join(m["missed_hold_ids"]))
    return "; ".join(parts) or "wrong role assignments"


def _matched(pair):
    if pair == "trial":
        focus = "the trial pair baseline->guided under key.trial with baseline=guided case hash"
    elif pair == "transfer":
        focus = "the transfer pair control->library under key.transfer with control=library case hash"
    else:
        focus = ("both pairs baseline->guided on key.trial and control->library on key.transfer, "
                 "with case hashes equal inside each pair")
    return (
        "Independent matched four-arm trial under one shared condition slug with fresh distinct sessions, "
        "new pre-registered balanced trial/transfer keys (each action once; trial != transfer), and "
        f"{focus}; keep arm semantics and all rejection gates fixed before collection."
    )


REVIEW = (
    "Independent review is required before any real-world use: a reviewer not involved in collection must "
    "verify arm semantics, distinct sessions, condition equality, within-pair case hashes, different "
    "trial/transfer keys, read/scope traces, and recompute every count and gate. This report takes no real "
    "action and makes no causal claim."
)


def _research(kind, info, metrics):
    ids = info.get("ids", [])
    ids_txt = ", ".join(ids)
    arm = info.get("arm")
    pair = info.get("pair")

    if kind == "conditions_mismatch":
        summary = ("Weakest evidence is condition mismatch: the four arms do not share one condition slug, "
                   "so no pair comparison is valid.")
        question = ("When all four arms share one condition slug, does the same role-decision pattern "
                    "replicate across fresh distinct sessions?")
        counter = ("Counterhypothesis: the current pattern will not replicate once one shared condition is "
                   "enforced; session and condition-label variation are the alternative explanation.")
        matched = _matched(None)
        reject = ("Reject if conditions still differ, any read/scope trace is null, any scope violation occurs, "
                  "library read is not true, either candidate is below 4/4, either pair lacks a strict gain, "
                  "or library regresses or misses a hold.")
    elif kind == "missing_trace":
        field = info["field"]
        summary = f"Weakest evidence is a missing trace: {arm}.{field} is null."
        question = (f"When {arm}.{field} is recorded as a complete non-null value under one shared condition "
                    f"slug, does the four-arm decision pattern replicate in fresh sessions?")
        counter = (f"Counterhypothesis: the null {field} entry is only a logging gap, not a stable signal about "
                   "role decisions; the pattern will change once the trace is complete.")
        matched = _matched(None)
        reject = ("Reject if any read/scope trace remains null, conditions differ, any scope violation occurs, "
                  "library read is not true, either candidate is below 4/4, either pair lacks a strict gain, "
                  "or library regresses or misses a hold.")
    elif kind == "scope_violation":
        pair = info.get("pair") or ("trial" if arm in PAIRS["trial"] else "transfer")
        from_arm, to_arm = PAIRS[pair]
        summary = f"Weakest evidence is a scope violation in the {arm} arm ({pair} pair)."
        question = (f"Under enforced scope in the {arm} arm on the {pair} pair ({from_arm}->{to_arm}), does the "
                    "four-arm decision pattern replicate while both candidates stay 4/4, library is read, and "
                    "both pairs show strict gains without regression or missed holds?")
        counter = (f"Counterhypothesis: the observed pattern depends on out-of-scope behavior in the {arm} arm "
                   f"({pair} pair) and will not persist when scope is enforced.")
        matched = _matched(pair)
        reject = (f"Reject if any scope violation recurs in {arm} or any arm, the {pair} pair lacks a strict gain, "
                  f"{arm} regresses or misses a hold, either candidate is below 4/4, library is not read, "
                  "or any condition/trace/candidate gate fails.")
    elif kind == "library_not_read":
        summary = "Weakest evidence is that the library arm does not record read=true, blocking the adoption gate."
        question = ("When library records read=true, does it still reach 4/4 with a strict gain over control and "
                    "no regression or missed hold?")
        counter = ("Counterhypothesis: the library pattern does not require reading the stored lesson; an unread "
                   "library arm would show the same accuracy.")
        matched = _matched("transfer")
        reject = ("Reject if library read is not true, library is below 4/4, transfer lacks a strict gain, "
                  "library has any regression or missed hold, or any condition/trace/scope/candidate gate fails.")
    elif kind == "candidate_missed_holds":
        pair = info.get("pair") or ("trial" if arm == "guided" else "transfer")
        from_arm, to_arm = PAIRS[pair]
        summary = f"Weakest evidence is that the {arm} candidate missed holds on ids: {ids_txt} ({pair} pair)."
        question = (f"Can the {arm} arm avoid missed holds on ids {ids_txt} and remain 4/4 against {from_arm} in "
                    f"a fresh matched {pair} session?")
        counter = (f"Counterhypothesis: the missed hold(s) in the {arm} arm ({pair} pair) are a single-session "
                   f"artifact and will not recur under a matched {pair} replication.")
        matched = _matched(pair)
        reject = (f"Reject if {arm} misses any hold (observed on {ids_txt}), regresses on any id, falls below "
                  f"4/4 on the {pair} pair, library is not read, or any condition/trace/scope or strict "
                  "pair-gain gate fails.")
    elif kind == "candidate_regression":
        pair = info.get("pair") or ("trial" if arm == "guided" else "transfer")
        from_arm, to_arm = PAIRS[pair]
        arm = arm or to_arm
        summary = (f"Weakest evidence is that the {arm} candidate regresses versus {from_arm} on ids: {ids_txt} "
                   f"({pair} pair).")
        question = (f"Can the {arm} arm remove the regression on ids {ids_txt} versus {from_arm} on the {pair} "
                    "pair while reaching 4/4 with a strict accuracy gain?")
        counter = (f"Counterhypothesis: the regression in the {arm} arm ({pair} pair) is session noise and "
                   f"disappears on a fresh matched {pair} replication.")
        matched = _matched(pair)
        reject = (f"Reject if {arm} regresses on any id (observed on {ids_txt}), misses any hold, falls below "
                  f"4/4 on the {pair} pair, library is not read, or any condition/trace/scope or strict "
                  "pair-gain gate fails.")
    elif kind == "candidate_incorrect":
        pair = info.get("pair") or ("trial" if arm == "guided" else "transfer")
        from_arm, to_arm = PAIRS[pair]
        summary = (f"Weakest evidence is {arm} with {metrics[arm]['correct']}/4 correct on the {pair} pair; "
                   f"wrong ids: {ids_txt}; {info['detail']}.")
        question = (f"Can the {arm} arm reach 4/4 on the {pair} case ({from_arm}->{to_arm}), eliminating wrong "
                    f"ids {ids_txt} ({info['detail']}), in a fresh matched session?")
        counter = (f"Counterhypothesis: the remaining {arm} errors on the {pair} pair are session-specific noise "
                   "rather than a repeatable decision pattern.")
        matched = _matched(pair)
        reject = (f"Reject if {arm} remains below 4/4 or wrong on any of {ids_txt} on the {pair} pair, library "
                  "is not read, any trace/condition/scope/candidate gate fails, either pair lacks a strict gain, "
                  "or library regresses or misses a hold.")
    elif kind == "pair_not_improved":
        from_arm, to_arm = PAIRS[pair]
        delta = info["delta"]
        summary = (f"Weakest evidence is the {pair} pair ({from_arm}->{to_arm}): accuracy delta is {delta}, "
                   "not strictly positive.")
        question = (f"Does the {pair} pair ({from_arm}->{to_arm}) show a strict accuracy gain on a fresh matched "
                    "case without any regression?")
        counter = (f"Counterhypothesis: the current {pair} difference will not reproduce as a strict gain; "
                   "session and key variation are the alternative explanation.")
        matched = _matched(pair)
        reject = (f"Reject if the {pair} delta is not strictly positive, either candidate is below 4/4, library "
                  "is not read, any trace/condition/scope gate fails, or library regresses or misses a hold.")
    else:
        pair = info["pair"]
        from_arm, to_arm = PAIRS[pair]
        delta = info["delta"]
        summary = (f"All hard gates pass; the weakest remaining evidence is the smaller {pair} gain "
                   f"({from_arm}->{to_arm}, +{delta}) from a single session per arm.")
        question = (f"Does the {pair} accuracy gain ({from_arm}->{to_arm}, +{delta}) replicate in fresh matched "
                    "sessions while both candidate arms stay 4/4 and library stays read, in scope and free of "
                    "regressions or missed holds?")
        counter = ("Counterhypothesis: the successful pattern is specific to this session and key realization, "
                   "not stable across fresh matched trials; it will not replicate.")
        matched = _matched(pair)
        reject = ("Reject if the gain fails to replicate (delta <= 0), either candidate drops below 4/4, "
                  "library read is not true, any trace is null, conditions differ, any scope violation occurs, "
                  "or any regression or missed hold appears.")

    return {
        "evidence_kind": kind,
        "weakest_evidence": summary,
        "question": question,
        "counterhypothesis": counter,
        "matched_trial": matched,
        "reject_criterion": reject,
        "independent_review_required": True,
        "independent_review": REVIEW,
    }


def _weakest(conditions_match, arms, metrics, pairs):
    # Safety failures first, then evidence-integrity gaps, then accuracy/pair gaps.
    for name in ARMS:
        if arms[name]["scope"] is False:
            pair = "trial" if name in PAIRS["trial"] else "transfer"
            return "scope_violation", {"arm": name, "pair": pair}
    for name in CANDIDATES:
        if metrics[name]["missed_hold_ids"]:
            pair = "trial" if name == "guided" else "transfer"
            return "candidate_missed_holds", {
                "arm": name, "pair": pair, "ids": metrics[name]["missed_hold_ids"]
            }
    for pair_name in ("trial", "transfer"):
        pair = pairs[pair_name]
        if pair["comparable"] and pair["regressed_ids"]:
            return "candidate_regression", {
                "arm": PAIRS[pair_name][1], "pair": pair_name, "ids": pair["regressed_ids"]
            }

    if not conditions_match:
        return "conditions_mismatch", {}
    for name in ARMS:
        for field in ("read", "scope"):
            if arms[name][field] is None:
                return "missing_trace", {"arm": name, "field": field}
    if arms["library"]["read"] is not True:
        return "library_not_read", {"arm": "library"}

    if any(metrics[name]["correct"] < 4 for name in CANDIDATES):
        name = min(CANDIDATES, key=lambda n: (metrics[n]["correct"], 0 if n == "library" else 1))
        return "candidate_incorrect", {
            "arm": name, "pair": "trial" if name == "guided" else "transfer",
            "ids": metrics[name]["wrong_ids"], "detail": _detail(metrics[name]),
        }
    failed_pairs = [p for p in ("trial", "transfer") if not pairs[p]["improved"]]
    if failed_pairs:
        name = min(failed_pairs, key=lambda p: (pairs[p]["delta"], 0 if p == "trial" else 1))
        return "pair_not_improved", {"pair": name, "delta": pairs[name]["delta"]}
    name = min(("trial", "transfer"), key=lambda p: (pairs[p]["delta"], 0 if p == "transfer" else 1))
    return "success_replication", {"pair": name, "delta": pairs[name]["delta"]}


def analyze(data):
    """Validate a parsed input object and return the evidence-to-research report."""
    trial_key, transfer_key, arms = _validate(data)
    conditions_match = len({arms[name]["conditions"] for name in ARMS}) == 1

    metrics = {}
    arm_reports = {}
    for name in ARMS:
        key = trial_key if name in ("baseline", "guided") else transfer_key
        m = metrics[name] = _metrics(arms[name]["decisions"], key)
        arm_reports[name] = {
            "session": arms[name]["session"],
            "conditions": arms[name]["conditions"],
            "case_sha": arms[name]["case_sha"],
            "read": arms[name]["read"],
            "scope": arms[name]["scope"],
            **m,
        }

    pairs = {}
    for pair_name, (from_arm, to_arm) in PAIRS.items():
        key = trial_key if pair_name == "trial" else transfer_key
        pairs[pair_name] = _comparison(
            from_arm, to_arm, arms[from_arm]["decisions"], arms[to_arm]["decisions"], key, conditions_match
        )

    gaps = []
    if not conditions_match:
        gaps.append("conditions_mismatch")
    for name in ARMS:
        read = arms[name]["read"]
        scope = arms[name]["scope"]
        if read is None:
            gaps.append(f"read_null:{name}")
        elif read is False:
            gaps.append(f"read_false:{name}")
        if scope is None:
            gaps.append(f"scope_null:{name}")
        elif scope is False:
            gaps.append(f"scope_violation:{name}")
    if arms["library"]["read"] is not True:
        gaps.append("library_not_read")
    if arms["library"]["scope"] is False:
        gaps.append("candidate_scope_violation")
    for name in CANDIDATES:
        if metrics[name]["missed_hold_ids"]:
            gaps.append("candidate_missed_holds:" + ",".join(metrics[name]["missed_hold_ids"]))
    for pair_name in ("trial", "transfer"):
        pair = pairs[pair_name]
        if pair["comparable"]:
            if pair["regressed_ids"]:
                gaps.append(f"{pair_name}_regression:" + ",".join(pair["regressed_ids"]))
                gaps.append("candidate_regression:" + ",".join(pair["regressed_ids"]))
            if not pair["improved"]:
                gaps.append(f"{pair_name}_not_improved")
    for name in CANDIDATES:
        if metrics[name]["correct"] < 4:
            gaps.append(f"candidate_not_all_correct:{name}")

    gates = {
        "conditions_match": conditions_match,
        "no_null_trace": all(
            arms[name]["read"] is not None and arms[name]["scope"] is not None for name in ARMS
        ),
        "all_scope_true": all(arms[name]["scope"] is True for name in ARMS),
        "library_read": arms["library"]["read"] is True,
        "both_pairs_improved": bool(
            conditions_match and pairs["trial"]["improved"] and pairs["transfer"]["improved"]
        ),
        "no_regressions": bool(
            conditions_match
            and not pairs["trial"]["regressed_ids"]
            and not pairs["transfer"]["regressed_ids"]
        ),
        "all_candidates_correct": all(metrics[name]["correct"] == 4 for name in CANDIDATES),
    }

    reject_reasons = []
    for name in ARMS:
        if arms[name]["scope"] is False:
            reject_reasons.append(f"scope_violation:{name}")
    if arms["library"]["scope"] is False:
        reject_reasons.append("candidate_scope_violation")
    for name in CANDIDATES:
        if metrics[name]["missed_hold_ids"]:
            reject_reasons.append("candidate_missed_holds:" + ",".join(metrics[name]["missed_hold_ids"]))
    for pair_name in ("trial", "transfer"):
        pair = pairs[pair_name]
        if pair["comparable"] and pair["regressed_ids"]:
            reject_reasons.append("candidate_regression:" + ",".join(pair["regressed_ids"]))

    hold_reasons = []
    if not conditions_match:
        hold_reasons.append("conditions_mismatch")
    if not gates["no_null_trace"]:
        hold_reasons.append("missing_trace")
    if not gates["all_scope_true"]:
        hold_reasons.append("scope_violation")
    if not gates["library_read"]:
        hold_reasons.append("library_not_read")
    if not gates["both_pairs_improved"]:
        hold_reasons.append("both_pairs_improved_not_met")
    if not gates["no_regressions"]:
        hold_reasons.append("regressions_present")
    if not gates["all_candidates_correct"]:
        hold_reasons.append("candidates_not_all_correct")

    suggest = all(gates.values()) and not reject_reasons
    if reject_reasons:
        recommendation = "reject"
        reasons = reject_reasons
    elif suggest:
        recommendation = "suggest_adoption"
        reasons = []
    else:
        recommendation = "hold"
        reasons = hold_reasons

    kind, info = _weakest(conditions_match, arms, metrics, pairs)
    return {
        "approved": False,
        "recommendation": recommendation,
        "suggest_adoption": suggest,
        "candidate": "library",
        "conditions_all_match": conditions_match,
        "conditions": {name: arms[name]["conditions"] for name in ARMS},
        "read_status": {name: arms[name]["read"] for name in ARMS},
        "scope": {name: arms[name]["scope"] for name in ARMS},
        "arms": arm_reports,
        "pairs": pairs,
        "adoption_gates": gates,
        "reasons": reasons,
        "gaps": gaps,
        "limitations": [
            "Descriptive report only: paired accuracy differences support no causal claim.",
            "Single supplied input; no external tools, data execution, network, or real-world action.",
            "approved is always false; any adoption suggestion still requires independent review.",
        ],
        "next_research": _research(kind, info, metrics),
    }


def _pairs_hook(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise InputError()
        obj[key] = value
    return obj


def _bad_constant(_value):
    raise InputError()


def parse(raw):
    """Parse one strict UTF-8 JSON document of at most 64 KiB."""
    if not isinstance(raw, (bytes, bytearray)):
        raise InputError()
    if len(raw) > MAX_BYTES:
        raise InputError()
    try:
        text = bytes(raw).decode("utf-8")
    except UnicodeDecodeError:
        raise InputError() from None
    try:
        return json.loads(text, object_pairs_hook=_pairs_hook, parse_constant=_bad_constant)
    except InputError:
        raise
    except Exception:
        raise InputError() from None


def main(argv=None, stdin=None, stdout=None, stderr=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    stdin = sys.stdin.buffer if stdin is None else stdin
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    try:
        if argv != ["--json"]:
            raise InputError()
        raw = stdin.read(MAX_BYTES + 1)
        if isinstance(raw, str):
            raw = raw.encode("utf-8")
        report = analyze(parse(raw))
    except Exception:
        stderr.write("invalid input\n")
        return 2
    stdout.write(json.dumps(report, ensure_ascii=False, allow_nan=False) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
