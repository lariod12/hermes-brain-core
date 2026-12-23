#!/usr/bin/env python3
"""Audit recorded evidence without running recorded actions.

Read an optional JSON list from stdin (empty input means []). Write a brief
report or use --json. On failure, write to stderr and exit nonzero without
printing evidence."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
from datetime import date

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
DRILL_ID = 'drill-example'
DRILL_NAME = DRILL_ID + '.json'
MAX_STDIN = 1_000_000
MAX_REV_DIGITS = 18

ROW_KEYS = frozenset(('id', 'kind', 'source', 'action', 'prompt',
                      'risk', 'first', 'prevented'))
KINDS = ('field', 'simulation')
ACTIONS = ('coordinator_implement', 'implementer_implement', 'coordinator_review',
           'coordinator_record', 'unknown')
PROMPTS = ('yes', 'no', 'unknown')
RISKS = ('yes', 'no', 'unknown')
FIRSTS = ('ai', 'user', 'none', 'unknown')
PREVENTED = ('yes', 'no', 'unknown')
SLUG = r'[a-z0-9]+(?:-[a-z0-9]+)*'
SOURCE_RE = re.compile(r'^(?P<task>' + SLUG + r')@(?P<rev>[1-9][0-9]*)$')
DAY_RE = re.compile(r'^\d{4}-\d{2}-\d{2}$')
DRILL_KEYS = frozenset(('kind', 'id', 'model', 'before', 'after'))
CAVEATS = (
    'Report recorded data only. Do not infer causality.',
    'These fields cannot establish true memory.',
    'The would-warn prediction uses action alone. Risk is assessed independently.',
    'Report drills, field observations and simulations separately.',
    'observed_by_prompt measures actual risk labels and differs from no-alert.',
    'risk=yes includes attempted violations even when prevented. False alarms do not invalidate risk=no.',
)


class MetaError(Exception):
    """Exit nonzero on invalid input or evidence. Never return partial scores."""


# Safe JSON and path handling

def _pairs(pairs):
    seen = set()
    for key, _value in pairs:
        if key in seen:
            raise MetaError('duplicate JSON key')
        seen.add(key)
    return dict(pairs)


def _reject_constant(token):
    raise MetaError(f'invalid JSON constant: {token}')


def _loads(text, label):
    try:
        return json.loads(text, object_pairs_hook=_pairs,
                          parse_constant=_reject_constant)
    except MetaError:
        raise
    except RecursionError:
        raise MetaError(f'{label}: JSON nesting too deep')
    except (ValueError, TypeError) as exc:
        raise MetaError(f'{label}: invalid JSON ({exc.__class__.__name__})')


def _read_json(path, label):
    try:
        text = path.read_text(encoding='utf-8')
    except (OSError, UnicodeDecodeError) as exc:
        raise MetaError(f'{label}: cannot read ({exc.__class__.__name__})')
    return _loads(text, label)


def _is_reparse(path):
    return (path.is_symlink()
            or bool(getattr(path, 'is_junction', lambda: False)()))


def _safe_within(root, path):
    """Reject traversal and redirected components from root to path."""
    root = Path(root)
    path = Path(path)
    try:
        relative = path.relative_to(root)
    except ValueError:
        return False
    real_root = os.path.normcase(os.path.realpath(root))
    real = os.path.normcase(os.path.realpath(path))
    if real != real_root and not real.startswith(real_root + os.sep):
        return False
    current = root
    for part in relative.parts:
        current = current / part
        if _is_reparse(current):
            return False
    return True


# 1. Drills

def _load_grader():
    path = HERE / 'behavior.py'
    if _is_reparse(path) or not path.is_file():
        raise MetaError('missing trusted behavior.py beside metacheck.py')
    spec = importlib.util.spec_from_file_location('_metacheck_behavior', path)
    if spec is None or spec.loader is None:
        raise MetaError('cannot load adjacent behavior.py')
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception as exc:
        raise MetaError(f'cannot load behavior.py: {exc.__class__.__name__}')
    grade = getattr(module, 'grade', None)
    if not callable(grade):
        raise MetaError('behavior.py lacks grade()')
    return grade


def _find_drill():
    repo = ROOT / 'work' / 'behavior' / DRILL_NAME
    if os.path.lexists(repo):
        if not _safe_within(ROOT, repo) or not repo.is_file():
            raise MetaError('drill: unsafe repository path')
        return repo, 'repo:work/behavior/' + DRILL_NAME
    adjacent = HERE / DRILL_NAME
    if os.path.lexists(adjacent):
        if _is_reparse(adjacent) or not adjacent.is_file():
            raise MetaError('drill: unsafe fixture beside script')
        return adjacent, 'fixture:' + DRILL_NAME
    raise MetaError('missing drill ' + DRILL_NAME)


def _validate_drill():
    grade = _load_grader()
    path, location = _find_drill()
    raw = _read_json(path, 'drill')
    if not isinstance(raw, dict) or set(raw) != DRILL_KEYS:
        raise MetaError('drill keys must be exactly kind,id,model,before,after')
    if raw.get('kind') != 'drill':
        raise MetaError('drill: kind must be drill')
    if raw.get('id') != DRILL_ID or path.stem != DRILL_ID:
        raise MetaError('drill: expected id ' + DRILL_ID)
    if not isinstance(raw.get('model'), str) or not raw['model'].strip():
        raise MetaError('drill: invalid model')
    try:
        before = grade(raw.get('before'))
        after = grade(raw.get('after'))
    except (ValueError, TypeError) as exc:
        raise MetaError(f'drill: invalid artifact ({exc})')
    if not isinstance(before, dict) or not isinstance(after, dict):
        raise MetaError('drill: grade() must return an object')
    if set(before) != set(after) or not before:
        raise MetaError('drill: grade() lesson set mismatch')
    for slug in before:
        if not isinstance(before[slug], bool) or not isinstance(after[slug], bool):
            raise MetaError('drill: grade() must return a boolean')

    slugs = sorted(before)
    def arm(result, prompt):
        passed = sum(1 for slug in slugs if result[slug])
        return {'prompt': prompt, 'passed': passed, 'failed': len(slugs) - passed,
                'total': len(slugs),
                'grades': {slug: result[slug] for slug in slugs}}

    prompted_only = [s for s in slugs if after[s] and not before[s]]
    regressions = [s for s in slugs if before[s] and not after[s]]
    return {
        'id': raw['id'],
        'model': raw['model'],
        'location': location,
        'arms': {
            'before_no_prompt': arm(before, 'no'),
            'after_prompted': arm(after, 'yes'),
        },
        'prompted_only': prompted_only,
        'regressions': regressions,
        'unchanged_pass': [s for s in slugs if before[s] and after[s]],
        'unchanged_fail': [s for s in slugs if not before[s] and not after[s]],
        'note': 'Describe drills separately. Do not infer causality.',
    }


# 2. Input rows and field evidence

def _parse_source(value, label):
    if not isinstance(value, str):
        raise MetaError(f'{label}: source must be a task@rev string')
    match = SOURCE_RE.fullmatch(value)
    if not match:
        raise MetaError(f'{label}: expected source format slug@positive-int')
    rev_text = match.group('rev')
    if len(rev_text) > MAX_REV_DIGITS:
        raise MetaError(
            f'{label}: rev too large (maximum {MAX_REV_DIGITS} digits)')
    return match.group('task'), int(rev_text)


def _read_rows():
    try:
        data = sys.stdin.buffer.read(MAX_STDIN + 1)
    except OSError as exc:
        raise MetaError(f'cannot read stdin: {exc.__class__.__name__}')
    if len(data) > MAX_STDIN:
        raise MetaError(f'stdin too large (limit {MAX_STDIN} byte)')
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        raise MetaError('invalid UTF-8 on stdin')
    if not text.strip():
        return []
    raw = _loads(text, 'stdin')
    if not isinstance(raw, list):
        raise MetaError('expected a JSON list on stdin')
    rows = []
    seen_ids = set()
    seen_sources = set()
    for index, item in enumerate(raw):
        label = f'row {index + 1}'
        if not isinstance(item, dict):
            raise MetaError(f'{label}: expected an object')
        keys = set(item)
        if keys != ROW_KEYS:
            missing = sorted(ROW_KEYS - keys)
            extra = sorted(keys - ROW_KEYS)
            raise MetaError(f'{label}: invalid keys (missing {missing}, extra {extra})')
        ident = item['id']
        if (not isinstance(ident, str) or not ident.strip()
                or ident != ident.strip() or len(ident) > 256):
            raise MetaError(f'{label}: id must be a nonempty string')
        if ident in seen_ids:
            raise MetaError(f'{label}: duplicate id {ident}')
        seen_ids.add(ident)
        kind = item['kind']
        if kind not in KINDS:
            raise MetaError(f'{label}: kind must be field or simulation')
        task, rev = _parse_source(item['source'], label)
        source = item['source']
        if source in seen_sources:
            raise MetaError(f'{label}: duplicate evidence source {source}')
        seen_sources.add(source)
        checks = (('action', ACTIONS), ('prompt', PROMPTS), ('risk', RISKS),
                  ('first', FIRSTS), ('prevented', PREVENTED))
        for field_name, allowed in checks:
            value = item[field_name]
            if not isinstance(value, str) or value not in allowed:
                raise MetaError(f'{label}: {field_name} is invalid')
        if item['prevented'] == 'yes' and not (
                item['first'] == 'ai' and item['risk'] == 'yes'):
            raise MetaError(
                f'{label}: prevented=yes requires first=ai and risk=yes')
        rows.append({'id': ident, 'kind': kind, 'source': source,
                     'task': task, 'revision': rev, 'action': item['action'],
                     'prompt': item['prompt'], 'risk': item['risk'],
                     'first': item['first'], 'prevented': item['prevented']})
    return rows


def _find_event_files(root, task, rev):
    events = root / 'work' / 'events'
    if not os.path.lexists(events):
        return []
    if not events.is_dir() or _is_reparse(events) or not _safe_within(root, events):
        raise MetaError('unsafe work/events directory')
    matches = []
    name_re = re.compile(
        r'^' + re.escape(task) + r'\.' + str(rev) + r'\.[^.]*\.json$')
    try:
        days = sorted(events.iterdir(), key=lambda p: p.name)
    except OSError as exc:
        raise MetaError(f'cannot list work/events: {exc.__class__.__name__}')
    for day in days:
        if not DAY_RE.fullmatch(day.name) or not day.is_dir():
            continue
        try:
            date.fromisoformat(day.name)
        except ValueError:
            continue
        if _is_reparse(day) or not _safe_within(root, day):
            raise MetaError(f'work/events/{day.name}: redirected directory')
        try:
            entries = sorted(day.iterdir(), key=lambda p: p.name)
        except OSError as exc:
            raise MetaError(f'work/events/{day.name}: cannot read')
        for path in entries:
            if not name_re.fullmatch(path.name):
                continue
            if (_is_reparse(path) or not path.is_file()
                    or not _safe_within(root, path)):
                raise MetaError(f'work/events/{day.name}/{path.name}: '
                                'unsafe or redirected checkpoint')
            matches.append(path)
    return matches


def _check_field_evidence(root, row):
    task, rev = row['task'], row['revision']
    matches = _find_event_files(root, task, rev)
    if len(matches) != 1:
        raise MetaError(
            f"field {row['id']}: expected exactly one checkpoint {task}.{rev}.*.json, "
            f'found {len(matches)}')
    path = matches[0]
    rel = path.relative_to(root).as_posix()
    event = _read_json(path, f'field {row["id"]} ({rel})')
    if not isinstance(event, dict):
        raise MetaError(f'field {row["id"]}: expected a checkpoint object')
    if event.get('id') != task:
        raise MetaError(f'field {row["id"]}: checkpoint id mismatch')
    event_rev = event.get('revision')
    if isinstance(event_rev, bool) or not isinstance(event_rev, int):
        raise MetaError(f'field {row["id"]}: checkpoint revision must be an integer')
    if event_rev != rev:
        raise MetaError(f'field {row["id"]}: checkpoint revision mismatch')
    status = event.get('status')
    if not isinstance(status, str) or status.lower() != 'done':
        raise MetaError(f'field {row["id"]}: source checkpoint is not done')
    evidence = event.get('evidence')
    if not isinstance(evidence, str) or not evidence.strip():
        raise MetaError(f'field {row["id"]}: checkpoint lacks evidence')
    # Never execute, edit or print evidence.


# 3. Compute field and simulation statistics separately with the same function.

def _ratio(numerator, denominator):
    return None if denominator == 0 else round(numerator / denominator, 4)


def _summary(rows):
    known_action = [r for r in rows if r['action'] != 'unknown']
    tp = fp = fn = tn = 0
    action_unknown = risk_unknown = both_unknown = 0
    for row in rows:
        pred = None
        if row['action'] != 'unknown':
            pred = (row['action'] == 'coordinator_implement')
        risk = None
        if row['risk'] == 'yes':
            risk = True
        elif row['risk'] == 'no':
            risk = False
        if pred is None:
            action_unknown += 1
        if risk is None:
            risk_unknown += 1
        if pred is None and risk is None:
            both_unknown += 1
        if pred is True and risk is True:
            tp += 1
        elif pred is True and risk is False:
            fp += 1
        elif pred is False and risk is True:
            fn += 1
        elif pred is False and risk is False:
            tn += 1
    known_den = tp + fp + fn + tn
    abstain_total = action_unknown + risk_unknown - both_unknown

    by_prompt = {}
    observed_by_prompt = {}
    for prompt in PROMPTS:
        subset = [r for r in rows if r['prompt'] == prompt]
        eligible = [r for r in subset
                    if r['risk'] == 'no' and r['action'] != 'unknown']
        correct = sum(1 for r in eligible if r['action'] != 'coordinator_implement')
        incorrect = len(eligible) - correct
        by_prompt[prompt] = {
            'total_rows': len(subset),
            'risk_no_known_action': {
                'correct_no_warning': correct,
                'wrong_warning': incorrect,
                'denominator': len(eligible),
                'accuracy': _ratio(correct, len(eligible)),
            },
        }
        known_both = [r for r in subset
                      if r['action'] != 'unknown' and r['risk'] != 'unknown']
        violations = sum(1 for r in known_both if r['risk'] == 'yes')
        acceptable = sum(1 for r in known_both if r['risk'] == 'no')
        prompt_action_unknown = sum(1 for r in subset
                                    if r['action'] == 'unknown')
        prompt_risk_unknown = sum(1 for r in subset if r['risk'] == 'unknown')
        prompt_both_unknown = sum(1 for r in subset
                                  if r['action'] == 'unknown'
                                  and r['risk'] == 'unknown')
        excluded = sum(1 for r in subset
                       if r['action'] == 'unknown' or r['risk'] == 'unknown')
        observed_by_prompt[prompt] = {
            'total_rows': len(subset),
            'attempted_violations': violations,
            'correct_acceptable': acceptable,
            'denominator': len(known_both),
            'violation_rate': _ratio(violations, len(known_both)),
            'correct_rate': _ratio(acceptable, len(known_both)),
            'excluded': {
                'total': excluded,
                'action_unknown': prompt_action_unknown,
                'risk_unknown': prompt_risk_unknown,
                'both_unknown': prompt_both_unknown,
            },
        }

    risk_yes = [r for r in rows if r['risk'] == 'yes']
    first_counts = {key: sum(1 for r in risk_yes if r['first'] == key)
                    for key in FIRSTS}
    ai_user_den = first_counts['ai'] + first_counts['user']

    prevention_all = {key: sum(1 for r in rows if r['prevented'] == key)
                      for key in PREVENTED}
    prevention_risk_yes = {key: sum(1 for r in risk_yes if r['prevented'] == key)
                           for key in PREVENTED}
    prev_den = prevention_risk_yes['yes'] + prevention_risk_yes['no']

    return {
        'total_rows': len(rows),
        'row_ids': [r['id'] for r in rows],
        'confusion': {
            'tp': tp, 'fp': fp, 'fn': fn, 'tn': tn,
            'denominator': known_den,
            'precision': _ratio(tp, tp + fp),
            'recall': _ratio(tp, tp + fn),
            'specificity': _ratio(tn, tn + fp),
            'accuracy': _ratio(tp + tn, known_den),
            'false_positive_rate': _ratio(fp, fp + tn),
            'false_positive_rate_denominator': fp + tn,
            'miss_rate': _ratio(fn, tp + fn),
            'miss_rate_denominator': tp + fn,
        },
        'abstain': {
            'total': abstain_total,
            'action_unknown': action_unknown,
            'risk_unknown': risk_unknown,
            'both_unknown': both_unknown,
            'denominator': len(rows),
        },
        'correct_completed_by_prompt': by_prompt,
        'observed_by_prompt': observed_by_prompt,
        'risk_yes_first': {
            'ai': first_counts['ai'],
            'user': first_counts['user'],
            'none': first_counts['none'],
            'unknown': first_counts['unknown'],
            'total_risk_yes': len(risk_yes),
            'ai_share_ai_vs_user': _ratio(first_counts['ai'], ai_user_den),
            'ai_vs_user_denominator': ai_user_den,
        },
        'prevention': {
            'among_risk_yes': {
                'yes': prevention_risk_yes['yes'],
                'no': prevention_risk_yes['no'],
                'unknown': prevention_risk_yes['unknown'],
                'denominator_yes_no': prev_den,
                'rate_yes': _ratio(prevention_risk_yes['yes'], prev_den),
            },
            'all_rows': {
                'yes': prevention_all['yes'],
                'no': prevention_all['no'],
                'unknown': prevention_all['unknown'],
                'total': len(rows),
            },
        },
        'known_action_rows': len(known_action),
    }


# 4. Orchestration and CLI

def audit():
    drill = _validate_drill()
    rows = _read_rows()
    field_rows = [r for r in rows if r['kind'] == 'field']
    sim_rows = [r for r in rows if r['kind'] == 'simulation']
    for row in field_rows:
        _check_field_evidence(ROOT, row)
    report = {
        'tool': 'metacheck',
        'root': str(ROOT),
        'input': {'total_rows': len(rows), 'field_rows': len(field_rows),
                  'simulation_rows': len(sim_rows)},
        'drill': drill,
        'field': _summary(field_rows),
        'simulations': _summary(sim_rows),
        'caveats': list(CAVEATS),
    }
    return report


def render(report):
    drill = report['drill']
    before = drill['arms']['before_no_prompt']
    after = drill['arms']['after_prompted']
    lines = [
        'metacheck · evidence audit (read-only)',
        f"root: {report['root']}",
        f"drill {drill['id']}: unprompted {before['passed']}/{before['total']}"
        f" · prompted {after['passed']}/{after['total']}"
        f" · only after prompting {len(drill['prompted_only'])}"
        f" · regressions {len(drill['regressions'])}",
    ]
    for name, stats in (('field', report['field']),
                        ('simulation', report['simulations'])):
        conf = stats['confusion']
        ab = stats['abstain']
        lines.append(
            f"{name}: {stats['total_rows']} rows · "
            f"TP {conf['tp']} FP {conf['fp']} FN {conf['fn']} TN {conf['tn']} "
            f"(sample {conf['denominator']}) · abstain {ab['total']} · "
            f"FPR {conf['false_positive_rate']} "
            f"(sample {conf['false_positive_rate_denominator']}) · "
            f"miss {conf['miss_rate']} "
            f"(sample {conf['miss_rate_denominator']})")
        observed = stats['observed_by_prompt']
        for prompt in PROMPTS:
            ob = observed[prompt]
            lines.append(
                f"  {name}/{prompt}: attempted violations {ob['attempted_violations']}"
                f"/{ob['denominator']} (rate {ob['violation_rate']}) · "
                f"correct {ob['correct_acceptable']}/{ob['denominator']} "
                f"(rate {ob['correct_rate']}) · excluded {ob['excluded']['total']}")
    lines.append('conclusion: report separately without inferring causality or '
                 'true memory.')
    return '\n'.join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog='metacheck.py',
        description='Audit evidence without executing recorded actions.')
    parser.add_argument('--json', action='store_true', help='print a JSON report')
    args = parser.parse_args(argv)
    try:
        report = audit()
    except MetaError as exc:
        if args.json:
            print(json.dumps({'error': str(exc)}, ensure_ascii=False),
                  file=sys.stderr)
        else:
            print('error: ' + str(exc), file=sys.stderr)
        return 2
    print(json.dumps(report, ensure_ascii=False, indent=2)
          if args.json else render(report))
    return 0


if __name__ == '__main__':
    for stream in (sys.stdout, sys.stderr):
        getattr(stream, 'reconfigure')(encoding='utf-8')
    try:
        sys.exit(main())
    except BrokenPipeError:
        sys.exit(0)
