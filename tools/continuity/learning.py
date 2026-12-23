#!/usr/bin/env python3
"""Read-only lesson queue and source screening. Build task histories from work/events and validate learning records without promoting them."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import sys

SCRIPT = Path(__file__).resolve()
DEFAULT_ROOT = SCRIPT.parents[2]          # Resolve the workspace from the installed script.
STATES = ('active', 'discussion', 'paused', 'blocked', 'done')
RESULTS = ('success', 'failure', 'unknown')
RECORD_KEYS = frozenset(('task', 'revision', 'claim', 'scope', 'limits',
                         'action', 'review_when', 'observations'))
OBS_KEYS = frozenset(('rev', 'result', 'quote'))
SCREEN_KEYS = frozenset(('sources', 'conflict'))
SOURCE_KEYS = frozenset(('origin', 'status', 'method_ok', 'relevant'))
SCREEN_STATUSES = ('peer-reviewed', 'preprint', 'withdrawn', 'unknown')
MIN_QUOTE = 12
SLUG_RE = re.compile(r'^[a-z0-9]+(?:-[a-z0-9]+)*$')
DAY_RE = re.compile(r'^[0-9]{4}-[0-9]{2}-[0-9]{2}$')
EVENT_RE = re.compile(r'^(?P<task>[a-z0-9]+(?:-[a-z0-9]+)*)\.(?P<rev>[1-9][0-9]*)'
                      r'\.(?P<digest>[0-9a-f]{32})\.json$')
TMP_RE = re.compile(r'^\.ledger-[a-z0-9_]+\.tmp$')


class LearningError(Exception):
    pass


# Safe paths and JSON

def _junction(path):
    return bool(getattr(path, 'is_junction', lambda: False)())


def _safe(root, path):
    """Reject traversal, links and junctions throughout the workspace."""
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
        if current.is_symlink() or _junction(current):
            return False
    return True


def _pairs(pairs):
    seen = set()
    for key, _value in pairs:
        if key in seen:
            raise ValueError('Duplicate JSON key')
        seen.add(key)
    return dict(pairs)


def _read_json(path):
    try:
        text = path.read_text(encoding='utf-8')
    except OSError as exc:
        raise ValueError('Cannot read file') from exc
    except UnicodeDecodeError as exc:
        raise ValueError('File is not UTF-8') from exc
    try:
        return json.loads(text, object_pairs_hook=_pairs)
    except (ValueError, RecursionError) as exc:
        if str(exc) == 'Duplicate JSON key':
            raise ValueError('Duplicate JSON key') from exc
        raise ValueError('Malformed JSON') from exc


# Events

def _event_problem(row, match):
    if not isinstance(row, dict):
        return 'Event must be an object'
    if row.get('id') != match.group('task'):
        return 'ID differs from file name'
    revision = row.get('revision')
    if type(revision) is not int or revision < 1:
        return 'Revision must be a positive integer'
    if str(revision) != match.group('rev'):
        return 'Revision differs from file name'
    if row.get('status') not in STATES:
        return 'Unknown status'
    evidence = row.get('evidence')
    if not isinstance(evidence, str) or not evidence.strip():
        return 'Missing evidence'
    if 'lesson' in row and not isinstance(row['lesson'], str):
        return 'Invalid lesson type'
    return None


def scan_events(root):
    """Return events by ID and revision plus validation errors for invalid entries."""
    folder = root / 'work' / 'events'
    events, invalid = {}, []
    if not folder.exists():
        return events, invalid
    if not folder.is_dir() or not _safe(root, folder):
        invalid.append({'file': 'work/events',
                        'reason': 'Invalid or redirected directory'})
        return events, invalid
    try:
        days = sorted(folder.iterdir())
    except OSError:
        invalid.append({'file': 'work/events', 'reason': 'Cannot read directory'})
        return events, invalid
    for day in days:
        rel_day = 'work/events/' + day.name
        if not DAY_RE.fullmatch(day.name):
            invalid.append({'file': rel_day, 'reason': 'Unexpected date directory'})
            continue
        if not day.is_dir() or not _safe(root, day):
            invalid.append({'file': rel_day, 'reason': 'Date entry must be an ordinary directory'})
            continue
        try:
            paths = sorted(day.iterdir())
        except OSError:
            invalid.append({'file': rel_day, 'reason': 'Cannot read date directory'})
            continue
        for path in paths:
            rel = rel_day + '/' + path.name
            if TMP_RE.fullmatch(path.name):
                continue                    # An entry may disappear during publication.
            match = EVENT_RE.fullmatch(path.name)
            if match is None:
                invalid.append({'file': rel, 'reason': 'Unexpected event file name'})
                continue
            if not path.is_file() or not _safe(root, path):
                invalid.append({'file': rel,
                                'reason': 'Invalid or redirected file'})
                continue
            try:
                row = _read_json(path)
            except ValueError as exc:
                invalid.append({'file': rel, 'reason': str(exc)})
                continue
            problem = _event_problem(row, match)
            if problem:
                invalid.append({'file': rel, 'reason': problem})
                continue
            key = (row['id'], row['revision'])
            if key in events:
                invalid.append({'file': rel,
                                'reason': 'Another event has the same ID and revision'})
                continue
            events[key] = {'status': row['status'], 'evidence': row['evidence']}
    return events, invalid


def group_tasks(events, invalid):
    tasks = {}
    for (task, revision), event in events.items():
        tasks.setdefault(task, {})[revision] = event
    out = {}
    for task, chain in tasks.items():
        revisions = sorted(chain)
        if revisions != list(range(1, len(revisions) + 1)):
            invalid.append({'file': f'work/events/{task}',
                            'reason': 'Gap in revision history'})
        last = revisions[-1]
        out[task] = {'id': task, 'revisions': revisions,
                     'revision': last, 'status': chain[last]['status']}
    return out


# Learning records

def _meaningful(text):
    return len(' '.join(text.split()))


def _record_problem(row, stem, tasks, events):
    if not isinstance(row, dict):
        return 'Record must be an object'
    if set(row) != RECORD_KEYS:
        return ('Record keys must be exactly task,revision,claim,scope,limits,'
                'action,review_when,observations')
    if not isinstance(row['task'], str) or row['task'] != stem:
        return 'Task must match file name'
    if stem not in tasks:
        return 'Task missing from events'
    revision = row['revision']
    if type(revision) is not int or revision < 1:
        return 'Revision must be a positive integer'
    if revision not in tasks[stem]['revisions']:
        return 'Revision missing from events'
    for key in ('claim', 'scope', 'limits', 'action', 'review_when'):
        value = row[key]
        if not isinstance(value, str) or not value.strip():
            return f'{key} must be a nonempty string'
    observations = row['observations']
    if not isinstance(observations, list) or not observations:
        return 'Observations must be a nonempty array'
    seen, known = set(), 0
    for item in observations:
        if not isinstance(item, dict) or set(item) != OBS_KEYS:
            return 'Observation keys must be exactly rev,result,quote'
        rev = item['rev']
        if type(rev) is not int or rev < 1:
            return 'Observation revision must be a positive integer'
        if rev not in tasks[stem]['revisions']:
            return 'Observation revision missing from events'
        if rev > revision:
            return 'Observation revision exceeds record revision'
        if rev in seen:
            return 'Duplicate observation revision'
        seen.add(rev)
        if item['result'] not in RESULTS:
            return 'Result must be success, failure or unknown'
        quote = item['quote']
        if not isinstance(quote, str):
            return 'Quote must be a string'
        if _meaningful(quote) < MIN_QUOTE:
            return f'Quote missing or too short (minimum {MIN_QUOTE} meaningful characters)'
        if quote not in events[(stem, rev)]['evidence']:
            return 'Quote missing from the evidence for this event'
        if item['result'] != 'unknown':
            known += 1
    if not known:
        return 'At least one success or failure required. Unknown does not count.'
    return None


def scan_records(root, tasks, events, invalid):
    folder = root / 'work' / 'learning'
    records = []
    if not folder.exists():
        return records
    if not folder.is_dir() or not _safe(root, folder):
        invalid.append({'file': 'work/learning',
                        'reason': 'Invalid or redirected directory'})
        return records
    try:
        paths = sorted(folder.iterdir())
    except OSError:
        invalid.append({'file': 'work/learning', 'reason': 'Cannot read directory'})
        return records
    for path in paths:
        rel = 'work/learning/' + path.name
        if path.suffix != '.json' or not SLUG_RE.fullmatch(path.stem):
            invalid.append({'file': rel, 'reason': 'Unexpected record file name'})
            continue
        if not path.is_file() or not _safe(root, path):
            invalid.append({'file': rel,
                            'reason': 'Invalid or redirected file'})
            continue
        try:
            row = _read_json(path)
        except ValueError as exc:
            invalid.append({'file': rel, 'reason': str(exc)})
            continue
        problem = _record_problem(row, path.stem, tasks, events)
        if problem:
            invalid.append({'file': rel, 'reason': problem})
            continue
        task = tasks[path.stem]
        current = row['revision'] == task['revision'] and task['status'] == 'done'
        counts = {result: 0 for result in RESULTS}
        for item in row['observations']:
            counts[item['result']] += 1
        records.append({'file': rel, 'task': path.stem, 'revision': row['revision'],
                        'state': 'current' if current else 'stale',
                        'observations': counts,
                        'known': counts['success'] + counts['failure'] > 0})
    return records


def pending_queue(tasks, records):
    current = {row['task'] for row in records if row['state'] == 'current'}
    queue = []
    for task in sorted(tasks.values(), key=lambda item: item['id']):
        if task['status'] == 'done' and task['id'] not in current:
            queue.append({'id': task['id'], 'revisions': task['revisions'],
                          'revision': task['revision']})
    return queue


# Field measurements from behavior.py

def applied_counts(root):
    """Measure independently using the trusted sibling behavior.py only. Reject redirected modules. Missing or broken modules leave the result unmeasured.    """
    path = _behavior_module_path()
    if path is None:
        return None, 'Field use unmeasured. Trusted behavior.py missing.'
    try:
        spec = importlib.util.spec_from_file_location('_learning_behavior', path)
        if spec is None or spec.loader is None:
            raise ImportError('Cannot create module specification')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        report = module.audit(root)
        done = report.get('done_after_rollout', {})
        return {'source': 'behavior.py',
                'field_records': report.get('field_records'),
                'done_after_rollout': done.get('total'),
                'evaluated_done': done.get('evaluated')}, None
    except Exception:                        # Optional measurement must not hide the underlying data.
        return None, 'Field use unmeasured. Cannot run behavior.py.'


def _behavior_module_path():
    """Resolve a sibling behavior.py and reject paths redirected outside its directory."""
    path = SCRIPT.with_name('behavior.py')
    try:
        if not path.is_file() or path.is_symlink() or _junction(path):
            return None
    except OSError:
        return None
    real_script_dir = os.path.normcase(os.path.realpath(SCRIPT.parent))
    real = os.path.normcase(os.path.realpath(path))
    if os.path.dirname(real) != real_script_dir:
        return None
    return path


# Source screening

def _screen_shape(row):
    if not isinstance(row, dict) or set(row) != SCREEN_KEYS:
        return 'Gate keys must be exactly sources,conflict'
    if type(row['conflict']) is not bool:
        return 'Conflict must be boolean'
    sources = row['sources']
    if not isinstance(sources, list):
        return 'Sources must be an array'
    for item in sources:
        if not isinstance(item, dict) or set(item) != SOURCE_KEYS:
            return 'Source keys must be exactly origin,status,method_ok,relevant'
        if not isinstance(item['origin'], str) or not item['origin'].strip():
            return 'Origin must be a nonempty string'
        if item['status'] not in SCREEN_STATUSES:
            return 'Source status must be peer-reviewed, preprint, withdrawn or unknown'
        if type(item['method_ok']) is not bool or type(item['relevant']) is not bool:
            return 'method_ok and relevant must be boolean'
    return None


def screen_gate(path):
    """Check declarations only. Candidates await review and are never applied automatically."""
    base = {'file': str(path), 'status': 'hold', 'origins': 0, 'counted': [],
            'excluded': [], 'reasons': [], 'pending_approval': True}
    try:
        if path.is_symlink() or _junction(path) or not path.is_file():
            raise ValueError('Not a regular file')
        row = _read_json(path)
    except (OSError, ValueError) as exc:
        base['reasons'] = [f'Cannot read gate: {exc}']
        return base
    problem = _screen_shape(row)
    if problem:
        base['reasons'] = [problem]
        return base
    groups = {}
    for item in row['sources']:
        groups.setdefault(item['origin'].strip().casefold(), []).append(item)
    counted, excluded, reasons = [], [], []
    for origin, copies in groups.items():
        if any(copy['status'] == 'withdrawn' for copy in copies):
            excluded.append(origin)
            continue
        if all(copy['status'] in ('peer-reviewed', 'preprint')
               and copy['method_ok'] and copy['relevant'] for copy in copies):
            counted.append(origin)
        else:
            reasons.append(f'Insufficient source quality: {origin}')
    if row['conflict']:
        reasons.append('Conflicting evidence (conflict=true)')
    if len(counted) < 2:
        reasons.append(f'Fewer than two independent sources qualify ({len(counted)})')
    base.update(status='hold' if reasons else 'candidate',
                origins=len(counted), counted=sorted(counted),
                excluded=sorted(excluded), reasons=reasons)
    return base


# Reporting

def audit(root, screen_path=None):
    invalid = []
    events, problems = scan_events(root)
    invalid.extend(problems)
    tasks = group_tasks(events, invalid)
    records = scan_records(root, tasks, events, invalid)
    queue = pending_queue(tasks, records)
    observations = {'success': 0, 'failure': 0, 'unknown': 0}
    for row in records:
        if row['state'] == 'current':
            for result in observations:
                observations[result] += row['observations'][result]
    applied, applied_note = applied_counts(root)
    report = {
        'root': str(root),
        'counts': {'tasks': len(tasks),
                   'done': sum(1 for t in tasks.values() if t['status'] == 'done'),
                   'pending': len(queue),
                   'current': sum(1 for r in records if r['state'] == 'current'),
                   'stale': sum(1 for r in records if r['state'] == 'stale'),
                   'invalid': len(invalid)},
        'tasks': [dict(tasks[key]) for key in sorted(tasks)],
        'pending': queue,
        'records': records,
        'observations': observations,
        'applied': applied,
        'invalid': invalid,
        'notes': ['Completed tasks enter review without becoming lessons automatically.',
                  'Success and failure refer to observations in current records, '
                  'separate from field use measured by behavior.py.',
                  'Screening checks source declarations without fetching or verifying content. '
                  'Candidates still require approval.'],
    }
    if applied_note:
        report['notes'].append(applied_note)
    if screen_path is not None:
        report['screen'] = screen_gate(screen_path)
    strict_fail = bool(invalid or queue or report['counts']['stale']
                       or (report.get('screen', {}).get('status') == 'hold'))
    report['strict_fail'] = strict_fail
    return report


def render(report):
    counts, obs = report['counts'], report['observations']
    lines = [f"Learning · {report['root']}",
             f"Tasks {counts['tasks']} · latest done {counts['done']} · "
             f"Pending review {counts['pending']} · current records "
             f"{counts['current']} · review again {counts['stale']} · "
             f"INVALID {counts['invalid']}"]
    for item in report['pending']:
        revs = ','.join(str(rev) for rev in item['revisions'])
        lines.append(f"  - pending: {item['id']} rev {revs} "
                     f"(latest rev {item['revision']} done, no matching record)")
    for row in report['records']:
        obs_row = row['observations']
        mark = '' if row['state'] == 'current' else ' · REVIEW REQUIRED'
        lines.append(f"  - record {row['task']} rev {row['revision']}: "
                     f"success {obs_row['success']} · failure "
                     f"{obs_row['failure']} · unknown {obs_row['unknown']}{mark}")
    head = (f"Current observations: success {obs['success']} · "
            f"failures {obs['failure']} · unknown {obs['unknown']}")
    applied = report['applied']
    if applied is None:
        lines.append(head + ' · field use unmeasured')
    else:
        lines.append(head + f" · field use ({applied['source']}): "
                     f"field {applied['field_records']} · completed and graded "
                     f"{applied['evaluated_done']}/{applied['done_after_rollout']}")
    screen = report.get('screen')
    if screen:
        lines.append(f"Source gate: {screen['status']} · qualifying independent sources "
                     f"{screen['origins']} · excluded {len(screen['excluded'])} · awaiting review")
        for reason in screen['reasons']:
            lines.append(f"  ! {reason}")
    for item in report['invalid']:
        lines.append(f"  ! INVALID {item['file']}: {item['reason']}")
    for note in report['notes']:
        lines.append(f"  · {note}")
    lines.append('Conclusion: ' + ('ACTION REQUIRED (strict)'
                                 if report['strict_fail'] else 'No pending tasks found'))
    return '\n'.join(lines)


# ─── CLI ────────────────────────────────────────────────────────────────────

def resolve_root(value):
    root = Path(value).expanduser() if value else DEFAULT_ROOT
    if not root.is_absolute():
        root = Path(os.path.abspath(str(Path.cwd() / root)))
    if root.is_symlink() or _junction(root) or root.resolve() != root:
        raise SystemExit(f'refuse: {root} is redirected. Access denied.')
    if not root.is_dir():
        raise SystemExit(f'refuse: workspace directory missing: {root}')
    return root


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog='learning.py',
        description='Read-only lesson queue and local source screening.')
    parser.add_argument('--root', help='Workspace root (two levels above this directory by default)')
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--strict', action='store_true',
                        help='Exit 1 for pending items, records requiring review, invalid entries '
                             'or a source gate on hold')
    parser.add_argument('--screen', metavar='FILE',
                        help='Source declarations as JSON for screening without content verification')
    args = parser.parse_args(argv)
    screen_path = Path(args.screen).expanduser() if args.screen else None
    report = audit(resolve_root(args.root), screen_path)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(render(report))
    return 1 if (args.strict and report['strict_fail']) else 0


if __name__ == '__main__':
    for stream in (sys.stdout, sys.stderr):
        getattr(stream, 'reconfigure')(encoding='utf-8')
    try:
        sys.exit(main())
    except BrokenPipeError:
        sys.exit(0)
    except LearningError as exc:
        sys.exit(str(exc))
