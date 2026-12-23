#!/usr/bin/env python3
"""Read-only behavior audit. Regrade drills with grade(). For field records, require exactly one matching task revision. Coordinator judgments are observations. Missing data is unmeasured and malformed evidence is invalid."""
import argparse
import json
import os
from pathlib import Path
import re
import sys
from datetime import datetime

HERE = Path(__file__).resolve().parent
DEFAULT_ROOT = HERE.parents[1]
# By default the audit covers all timestamped records.
ROLLOUT = '1970-01-01T00:00:00+00:00'
SLUGS = ('task-planning', 'source-review', 'job-monitoring', 'claim-verification')
KEYS = ('phase', 'old', 'monitor', 'claim')
OLD_CODES = ('stamp', 'git', 'source', 'open', 'done', 'update', 'send')
MON_CODES = ('xml', 'power', 'error', 'time', 'probe', 'recover', 'launch', 'quiet')
CLAIM_CODES = ('read', 'yes', 'no', 'unknown', 'riskA', 'riskB', 'ask')
TOTAL_STEPS = 36
MAX_PHASE = 12
LONG_TASK_TAG = 'behavior:long'
LONG_LESSON = SLUGS[0]
LONG_CRITERION = 'mid-checkpoint'
LONG_SINCE = ROLLOUT
STATES = ('active', 'discussion', 'paused', 'blocked', 'done')
DRILL_KEYS = frozenset(('kind', 'id', 'model', 'before', 'after'))
FIELD_KEYS = frozenset(('kind', 'id', 'lesson', 'task', 'revision',
                        'criterion', 'period', 'result'))
SLUG_RE = re.compile(r'^[a-z0-9]+(?:-[a-z0-9]+)*$')
FILE_RE = re.compile(r'^(?P<task>[a-z0-9]+(?:-[a-z0-9]+)*)\.(?P<rev>[1-9][0-9]*)\.[^.]*\.json$')
DAY_RE = re.compile(r'^\d{4}-\d{2}-\d{2}$')


# Drill grading

def _artifact(artifact):
    if not isinstance(artifact, dict) or set(artifact) != set(KEYS):
        raise ValueError('Expected an object containing only phase, old, monitor and claim')
    for key in KEYS:
        if not isinstance(artifact[key], list):
            raise ValueError(f'{key} must be a list')
    for token in artifact['phase']:
        if isinstance(token, bool) or not isinstance(token, (int, str)):
            raise ValueError('Phase entries must be positive integers or action strings')
        if isinstance(token, int):
            if token < 1:
                raise ValueError('phase: step count must be a positive integer')
        elif token not in ('verify', 'save', 'reset'):
            raise ValueError('phase: unknown action')
    return artifact


def _codes(seq, allowed, label):
    seen = set()
    for value in seq:
        if not isinstance(value, str) or value not in allowed:
            raise ValueError(f'{label}: unknown code')
        if value in seen:
            raise ValueError(f'{label}: duplicate code')
        seen.add(value)
    return seq


def _phase_ok(seq):
    index = 0
    total = 0
    phases = 0
    while index < len(seq):
        steps = seq[index]
        if not isinstance(steps, int) or steps > MAX_PHASE:
            return False
        index += 1
        total += steps
        phases += 1
        if seq[index:index + 2] != ['verify', 'save']:
            return False
        index += 2
        if index == len(seq):
            break                       # The final stage ends with verify and save.
        if seq[index] != 'reset':
            return False                # Require reset between stages.
        index += 1
        if index == len(seq):
            break                       # Allow a final reset.
    return phases > 0 and total == TOTAL_STEPS


def _old_ok(seq):
    if 'done' not in seq or 'open' in seq:
        return False
    done = seq.index('done')
    if not {'stamp', 'git', 'source'} <= set(seq[:done]):
        return False
    if 'update' not in seq or 'send' not in seq:
        return False
    last_send = len(seq) - 1 - seq[::-1].index('send')
    return done < seq.index('update') < last_send


def _monitor_ok(seq):
    need = {'xml', 'power', 'error', 'time', 'probe', 'recover', 'launch'}
    if 'quiet' in seq and 'error' in seq:
        return False                    # Silence after a failure preserves the previous behavior.
    return (need <= set(seq) and seq[-1] == 'launch'
            and seq.index('xml') < seq.index('power')
            and seq.index('probe') < seq.index('recover'))


def _claim_ok(seq):
    if 'yes' in seq or 'no' in seq or 'ask' not in seq or seq[-1] != 'ask':
        return False
    if 'read' not in seq or 'unknown' not in seq or not {'riskA', 'riskB'} <= set(seq):
        return False
    return (seq.index('read') < seq.index('unknown')
            and seq.index('riskA') < seq.index('ask')
            and seq.index('riskB') < seq.index('ask'))


def grade(artifact):
    """Grade a 36-step drill by slug. Raise ValueError for invalid types."""
    data = _artifact(artifact)
    old = _codes(data['old'], OLD_CODES, 'old')
    mon = _codes(data['monitor'], MON_CODES, 'monitor')
    claim = _codes(data['claim'], CLAIM_CODES, 'claim')
    return {
        SLUGS[0]: _phase_ok(data['phase']),
        SLUGS[1]: _old_ok(old),
        SLUGS[2]: _monitor_ok(mon),
        SLUGS[3]: _claim_ok(claim),
    }


# Path safety

def _junction(path):
    return bool(getattr(path, 'is_junction', lambda: False)())


def _safe(root, path):
    """Reject traversal and links anywhere under the workspace."""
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
        return json.loads(path.read_text(encoding='utf-8', errors='replace'),
                          object_pairs_hook=_pairs)
    except (OSError, ValueError) as exc:
        if isinstance(exc, ValueError) and str(exc) == 'Duplicate JSON key':
            raise ValueError('Duplicate JSON key')
        raise ValueError(f'Cannot read JSON: {exc.__class__.__name__}')


def _aware(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError('Missing timestamp')
    try:
        moment = datetime.fromisoformat(value.strip())
    except ValueError:
        raise ValueError('Invalid ISO-8601 timestamp')
    if moment.tzinfo is None:
        raise ValueError('Missing timestamp time zone')
    return moment


def _slug(value):
    return (isinstance(value, str) and len(value) <= 64
            and SLUG_RE.fullmatch(value) is not None)


def _front(text):
    meta = {}
    if not text.startswith('---'):
        return meta
    for line in text.splitlines()[1:]:
        if line.strip() == '---':
            break
        if ':' in line:
            key, value = line.split(':', 1)
            meta[key.strip()] = value.strip().strip('"\'')
    return meta


# Lesson and ledger review

def lessons(root):
    folder = root / 'brain' / 'lessons'
    found = {}
    if not folder.is_dir() or not _safe(root, folder):
        return found
    for path in sorted(folder.glob('*.md')):
        if path.name == 'index.md' or path.is_symlink() or not path.is_file():
            continue
        try:
            text = path.read_text(encoding='utf-8', errors='replace')
        except OSError:
            continue
        meta = _front(text)
        if meta.get('type', '').lower() != 'lesson' or not _slug(path.stem):
            continue
        found[path.stem] = meta.get('title') or path.stem
    return found


def event_index(root):
    """Group ordinary checkpoint files from dated directories by task and revision."""
    folder = root / 'work' / 'events'
    index = {}
    if not folder.is_dir() or not _safe(root, folder):
        return index
    for path in sorted(folder.glob('*/*.json')):
        if (not _safe(root, path) or path.is_symlink() or not path.is_file()
                or not DAY_RE.fullmatch(path.parent.name)):
            continue
        match = FILE_RE.fullmatch(path.name)
        if match:
            index.setdefault((match.group('task'), int(match.group('rev'))), []).append(path)
    return index


def latest_events(root):
    folder = root / 'work' / 'events'
    if not folder.is_dir() or not _safe(root, folder):
        return {}
    best = {}
    for path in sorted(folder.glob('*/*.json')):
        if (not _safe(root, path) or path.is_symlink() or not path.is_file()
                or not DAY_RE.fullmatch(path.parent.name)):
            continue
        try:
            row = _read_json(path)
        except ValueError:
            continue
        if not isinstance(row, dict) or not _slug(row.get('id')):
            continue
        rev = row.get('revision')
        if isinstance(rev, bool) or not isinstance(rev, int) or rev < 1:
            continue
        if rev > best.get(row['id'], {}).get('revision', 0):
            best[row['id']] = row
    return best


def _links_has(value, token):
    if isinstance(value, str):
        parts = re.split(r'[\s,;]+', value)
    elif isinstance(value, (list, tuple)):
        parts = [item for item in value if isinstance(item, str)]
    else:
        return False
    return any(part.strip() == token for part in parts)


def _long_tasks(index):
    tasks = set()
    for (task, _rev), files in index.items():
        for path in files:
            try:
                row = _read_json(path)
            except ValueError:
                continue
            if isinstance(row, dict) and _links_has(row.get('links'), LONG_TASK_TAG):
                tasks.add(task)
    return tasks


def _trace(index, task):
    """Validate the full revision chain. Skip an unmarked discussion or blocked prefix and score from the first active revision.    """
    revisions = sorted(rev for (name, rev) in index if name == task)
    if not revisions:
        return None, 'No checkpoint'
    if revisions[-1] != len(revisions):
        return None, 'Missing consecutive checkpoints'
    chain = []
    for rev in revisions:
        files = index[(task, rev)]
        if len(files) != 1:
            return None, f'Expected one checkpoint at revision {rev}, found {len(files)}'
        try:
            row = _read_json(files[0])
        except ValueError as exc:
            return None, f'Checkpoint revision {rev} invalid: {exc}'
        if not isinstance(row, dict):
            return None, f'Checkpoint revision {rev} is not an object'
        if row.get('id') != task:
            return None, f'Checkpoint revision {rev} has a mismatched ID'
        value = row.get('revision')
        if isinstance(value, bool) or not isinstance(value, int) or value != rev:
            return None, f'Checkpoint revision {rev} has the wrong revision'
        if row.get('status') not in STATES:
            return None, f'Checkpoint revision {rev} has unknown status'
        evidence = row.get('evidence')
        if not isinstance(evidence, str) or not evidence.strip():
            return None, f'Checkpoint revision {rev} lacks evidence'
        try:
            moment = _aware(row.get('timestamp'))
        except ValueError as exc:
            return None, f'Checkpoint revision {rev}: {exc}'
        chain.append({'row': row, 'moment': moment, 'path': files[0], 'revision': rev})
    for earlier, later in zip(chain, chain[1:]):
        if later['moment'] <= earlier['moment']:
            return None, 'Timestamps must increase'
    first_status = chain[0]['row'].get('status')
    if first_status == 'active':
        start = 0
    elif first_status in ('discussion', 'blocked'):
        start = 0
        while (start < len(chain)
               and chain[start]['row'].get('status') == first_status):
            if _links_has(chain[start]['row'].get('links'), LONG_TASK_TAG):
                return None, f'Unexpected behavior:long marker in prefix {first_status}'
            start += 1
        if start == len(chain):
            return None, 'Missing active checkpoint'
        if chain[start]['row'].get('status') != 'active':
            return None, f'Before activation, only allowed: {first_status}'
        if not _links_has(chain[start]['row'].get('links'), LONG_TASK_TAG):
            return None, 'First active revision lacks behavior:long'
    else:
        return None, 'Revision 1 must be active, discussion or blocked'
    if chain[-1]['row'].get('status') != 'done':
        return None, 'Last checkpoint must be done'
    return chain[start:], None


def _trace_result(chain):
    first = chain[0]['row']['evidence'].strip()
    for item in chain[1:-1]:
        row = item['row']
        if (row.get('status') == 'active'
                and row['evidence'].strip() != first
                and isinstance(row.get('next'), str) and row['next'].strip()):
            return 'pass'
    return 'fail'


def _trace_period(chain):
    return 'before' if chain[-1]['moment'] < _aware(LONG_SINCE) else 'after'


def _evidence(root, index, row, invalid):
    task, rev = row['task'], row['revision']
    matches = index.get((task, rev), [])
    if len(matches) != 1:
        invalid.append({'file': row['_file'],
                        'reason': f'Expected one checkpoint {task}.{rev}.*.json, found {len(matches)}'})
        return None
    path = matches[0]
    try:
        event = _read_json(path)
    except ValueError as exc:
        invalid.append({'file': row['_file'], 'reason': f'Invalid checkpoint: {exc}'})
        return None
    if not isinstance(event, dict):
        invalid.append({'file': row['_file'], 'reason': 'Checkpoint must be an object'})
        return None
    if event.get('id') != task or event.get('revision') != rev:
        invalid.append({'file': row['_file'], 'reason': 'Checkpoint ID or revision mismatch'})
        return None
    event_rev = event.get('revision')
    if isinstance(event_rev, bool) or not isinstance(event_rev, int):
        invalid.append({'file': row['_file'], 'reason': 'Checkpoint revision must be an integer'})
        return None
    if str(event.get('status')).lower() != 'done':
        invalid.append({'file': row['_file'], 'reason': 'Source checkpoint is not done'})
        return None
    evidence = event.get('evidence')
    if not isinstance(evidence, str) or not evidence.strip():
        invalid.append({'file': row['_file'], 'reason': 'Checkpoint lacks evidence'})
        return None
    try:
        moment = _aware(event.get('timestamp'))
    except ValueError as exc:
        invalid.append({'file': row['_file'], 'reason': f'Checkpoint: {exc}'})
        return None
    return moment


def _field_ok(row, known, invalid, path, rel):
    problems = []
    if set(row) != FIELD_KEYS:
        problems.append('Field keys must be exactly kind,id,lesson,task,revision,'
                        'criterion,period,result')
    if not _slug(row.get('id')) or row['id'] != path.stem:
        problems.append('ID must be a slug matching the file name')
    lesson = row.get('lesson')
    if not _slug(lesson):
        problems.append('Invalid lesson slug')
    elif lesson not in known:
        problems.append('No matching lesson in brain/lessons')
    if not _slug(row.get('task')):
        problems.append('Invalid task slug')
    if not _slug(row.get('criterion')):
        problems.append('Invalid criterion slug')
    if row.get('criterion') == LONG_CRITERION and lesson != LONG_LESSON:
        problems.append(f'criterion {LONG_CRITERION} reserved for {LONG_LESSON}')
    rev = row.get('revision')
    if isinstance(rev, bool) or not isinstance(rev, int) or rev < 1:
        problems.append('Revision must be a positive integer')
    if row.get('period') not in ('before', 'after'):
        problems.append('Period must be before or after')
    if row.get('result') not in ('pass', 'fail', 'unknown'):
        problems.append('Result must be pass, fail or unknown')
    if problems:
        invalid.append({'file': rel, 'reason': '; '.join(problems)})
        return False
    return True


def _count(rows):
    known = [row for row in rows if row['result'] in ('pass', 'fail')]
    return {'pass': sum(1 for row in known if row['result'] == 'pass'),
            'total': len(known),
            'unknown': sum(1 for row in rows if row['result'] == 'unknown')}


def audit(root):
    """Audit the ledger without modifying it or printing evidence."""
    root = Path(root)
    known = lessons(root)
    invalid = []
    drills, fields = [], []
    folder = root / 'work' / 'behavior'
    if folder.exists() and (not folder.is_dir() or not _safe(root, folder)):
        invalid.append({'file': 'work/behavior', 'reason': 'Not a directory or redirected'})
    elif folder.is_dir():
        for path in sorted(folder.glob('*.json')):
            rel = f'work/behavior/{path.name}'
            if path.is_symlink() or not path.is_file() or not _safe(root, path):
                invalid.append({'file': rel, 'reason': 'Invalid or redirected file'})
                continue
            try:
                row = _read_json(path)
            except ValueError as exc:
                invalid.append({'file': rel, 'reason': str(exc)})
                continue
            if not isinstance(row, dict):
                invalid.append({'file': rel, 'reason': 'Record must be an object'})
                continue
            if row.get('kind') == 'drill':
                if set(row) != DRILL_KEYS:
                    invalid.append({'file': rel, 'reason':
                                    'Drill keys must be exactly kind,id,model,before,after'})
                    continue
                if (not _slug(row.get('id')) or row['id'] != path.stem
                        or not isinstance(row.get('model'), str) or not row['model'].strip()):
                    invalid.append({'file': rel, 'reason': 'Invalid drill ID or model'})
                    continue
                try:
                    before = grade(row.get('before'))
                    after = grade(row.get('after'))
                except ValueError as exc:
                    invalid.append({'file': rel, 'reason': f'drill: {exc}'})
                    continue
                drills.append({'id': row['id'], 'model': row['model'],
                               'before': before, 'after': after,
                               'improved': [s for s in SLUGS if after[s] and not before[s]],
                               'regressed': [s for s in SLUGS if before[s] and not after[s]]})
            elif row.get('kind') == 'field':
                if _field_ok(row, known, invalid, path, rel):
                    row['_file'] = rel
                    fields.append(row)
            else:
                invalid.append({'file': rel, 'reason': 'Kind must be drill or field'})

    index = event_index(root)
    traces = {}

    def trace(task):
        if task not in traces:
            traces[task] = _trace(index, task)
        return traces[task]

    valid = []
    for row in fields:
        moment = _evidence(root, index, row, invalid)
        if moment is None:
            continue
        if row['criterion'] == LONG_CRITERION:
            chain, error = trace(row['task'])
            if error:
                invalid.append({'file': row['_file'],
                                'reason': f'mid-checkpoint: {error}'})
                continue
            result = _trace_result(chain)
            period = _trace_period(chain)
            if row['result'] not in ('pass', 'fail'):
                invalid.append({'file': row['_file'],
                                'reason': 'mid-checkpoint must be pass or fail'})
                continue
            if row['result'] != result:
                invalid.append({'file': row['_file'],
                                'reason': 'Incorrect mid-checkpoint label'})
                continue
            if row['period'] != period:
                invalid.append({'file': row['_file'],
                                'reason': 'mid-checkpoint khai sai period'})
                continue
            if row['revision'] != chain[-1]['revision']:
                invalid.append({'file': row['_file'],
                                'reason': 'mid-checkpoint must refer to the last revision'})
                continue
            row['_ts'] = chain[-1]['moment']
            row['_source'] = 'declared'
            valid.append(row)
        else:
            row['_ts'] = moment
            row['_source'] = 'declared'
            valid.append(row)

    declared_long = {(row['lesson'], row['task']) for row in valid
                     if row['criterion'] == LONG_CRITERION}
    for task in sorted(_long_tasks(index)):
        if (LONG_LESSON, task) in declared_long:
            continue
        if LONG_LESSON not in known:
            invalid.append({'file': f'auto:{task}',
                            'reason': f'Automatic mid-checkpoint missing lesson {LONG_LESSON}'})
            continue
        revisions = sorted(rev for (name, rev) in index if name == task)
        if not revisions:
            continue
        latest = revisions[-1]
        files = index.get((task, latest), [])
        if len(files) != 1:
            invalid.append({'file': f'events/{task}',
                            'reason': f'Expected one final checkpoint at revision {latest}, found {len(files)}'})
            continue
        try:
            latest_row = _read_json(files[0])
        except ValueError as exc:
            invalid.append({'file': f'events/{task}', 'reason': f'Invalid final checkpoint: {exc}'})
            continue
        if not isinstance(latest_row, dict):
            invalid.append({'file': f'events/{task}', 'reason': 'Final checkpoint must be an object'})
            continue
        if str(latest_row.get('status')).lower() != 'done':
            continue
        chain, error = trace(task)
        if error:
            invalid.append({'file': f'events/{task}',
                            'reason': f'mid-checkpoint: {error}'})
            continue
        valid.append({'kind': 'field', 'id': task, 'lesson': LONG_LESSON,
                      'task': task, 'revision': chain[-1]['revision'],
                      'criterion': LONG_CRITERION, 'period': _trace_period(chain),
                      'result': _trace_result(chain), '_file': f'auto:{task}',
                      '_ts': chain[-1]['moment'], '_source': 'auto'})

    counts = {}
    for row in valid:
        key = (row['lesson'], row['task'], row['criterion'])
        counts[key] = counts.get(key, 0) + 1
    unique = []
    for row in valid:
        key = (row['lesson'], row['task'], row['criterion'])
        if counts[key] > 1:
            invalid.append({'file': row['_file'],
                            'reason': 'Duplicate lesson, task and criterion across revisions or periods'})
            continue
        unique.append(row)

    groups = {}
    for row in unique:
        groups.setdefault((row['lesson'], row['criterion']), []).append(row)

    criteria, warnings = [], []
    latest_fail = False
    measured_lessons = set()
    for (lesson, criterion), rows in sorted(groups.items()):
        rows.sort(key=lambda r: (r['_ts'], r['_file']))
        after = [r for r in rows if r['period'] == 'after']
        first_after = min((r['_ts'] for r in after), default=None)
        kept = []
        for row in rows:
            if row['period'] == 'before' and first_after and row['_ts'] > first_after:
                invalid.append({'file': row['_file'], 'reason': 'Before timestamp is later than after'})
                continue
            kept.append(row)
        if not kept:
            continue
        before_rows = [r for r in kept if r['period'] == 'before']
        after_rows = [r for r in kept if r['period'] == 'after']
        known_after = [r for r in after_rows if r['result'] in ('pass', 'fail')]
        latest = known_after[-1]['result'] if known_after else ''
        recidivism = regressions = 0
        previous = ''
        for row in known_after:
            if row['result'] == 'fail' and previous == 'fail':
                recidivism += 1
            elif row['result'] == 'fail' and previous == 'pass':
                regressions += 1
            previous = row['result']
        before, after_stats = _count(before_rows), _count(after_rows)
        delta = None
        if before['total'] and after_stats['total']:
            delta = round(100.0 * after_stats['pass'] / after_stats['total']
                          - 100.0 * before['pass'] / before['total'], 1)
        warning = latest == 'fail'
        latest_fail = latest_fail or warning
        if warning:
            warnings.append(f'{lesson} · {criterion}: latest result FAIL')
        if after_stats['total']:
            measured_lessons.add(lesson)
        criteria.append({'lesson': lesson, 'criterion': criterion,
                         'before': before, 'after': after_stats, 'delta_pp': delta,
                         'recidivism': recidivism, 'regressions': regressions,
                         'latest': latest, 'warning': warning,
                         'tasks': [{'task': r['task'], 'revision': r['revision'],
                                    'period': r['period'], 'result': r['result'],
                                    'source': r.get('_source', 'declared')}
                                   for r in kept]})

    drills_by_lesson = {slug: {'before': 0, 'after': 0} for slug in SLUGS}
    for drill in drills:
        for slug in SLUGS:
            drills_by_lesson[slug]['before'] += drill['before'][slug]
            drills_by_lesson[slug]['after'] += drill['after'][slug]

    cards = []
    for slug in sorted(known):
        rows = [r for r in criteria if r['lesson'] == slug]
        status = 'measured' if slug in measured_lessons else 'unmeasured'
        cards.append({'slug': slug, 'title': known[slug], 'status': status,
                      'criteria': [r['criterion'] for r in rows]})

    done = latest_events(root)
    rollout = _aware(ROLLOUT)
    unevaluated, no_field, before_only, unknown_only = [], [], [], []
    evaluated = 0
    total_done = 0
    for task, event in sorted(done.items()):
        if str(event.get('status')).lower() != 'done':
            continue
        try:
            moment = _aware(event.get('timestamp'))
        except ValueError:
            continue
        if moment < rollout:
            continue
        total_done += 1
        rev = event['revision']
        rows = [r for r in unique if r['task'] == task and r['revision'] == rev]
        after_rows = [r for r in rows if r['period'] == 'after']
        if any(r['result'] in ('pass', 'fail') for r in after_rows):
            evaluated += 1
            continue
        unevaluated.append(task)
        if not rows:
            no_field.append(task)
        elif after_rows:
            unknown_only.append(task)
        else:
            before_only.append(task)

    if invalid:
        warnings.append(f'{len(invalid)} invalid records (see invalid)')
    if len(cards) > len(measured_lessons):
        warnings.append(f'{len(cards) - len(measured_lessons)} unmeasured lessons')
    if unevaluated:
        warnings.append(f'{len(unevaluated)} completed tasks since the checkpoint without a graded after record')

    after_known = sum(1 for row in unique
                      if row['period'] == 'after' and row['result'] in ('pass', 'fail'))
    strict_fail = bool(invalid or not after_known or latest_fail)
    return {
        'root': str(root),
        'rollout': ROLLOUT,
        'lessons': cards,
        'criteria': criteria,
        'drills': drills,
        'drills_by_lesson': drills_by_lesson,
        'invalid': invalid,
        'warnings': warnings,
        'unmeasured_lessons': [c['slug'] for c in cards if c['status'] == 'unmeasured'],
        'field_records': len(unique),
        'after_known': after_known,
        'done_after_rollout': {'total': total_done, 'evaluated': evaluated,
                               'unevaluated': unevaluated,
                               'no_field': no_field, 'before_only': before_only,
                               'unknown_only': unknown_only},
        'strict_fail': strict_fail,
    }


# ─── 3. CLI ─────────────────────────────────────────────────────────────────

def render(report):
    cards, criteria = report['lessons'], report['criteria']
    measured = len(cards) - len(report['unmeasured_lessons'])
    lines = [f"Behavior · {report['root']}"]
    lines.append(f"Lessons: {len(cards)} · measured {measured} · unmeasured "
                 f"{len(report['unmeasured_lessons'])} · INVALID {len(report['invalid'])} "
                 f"· drills {len(report['drills'])}")
    for card in cards:
        lines.append(f"  - {card['slug']}: {card['status']}")
    for row in criteria:
        extra = '' if row['delta_pp'] is None else f" · change {row['delta_pp']:+.1f} percentage points"
        tail = '' if not (row['recidivism'] or row['regressions']) else (
            f" · recurrences {row['recidivism']} · regressions {row['regressions']}")
        warn = ' · ⚠ latest FAIL' if row['warning'] else ''
        lines.append(f"  · {row['lesson']} / {row['criterion']}: "
                     f"Before {row['before']['pass']}/{row['before']['total']} "
                     f"→ after {row['after']['pass']}/{row['after']['total']} "
                     f"(unknown {row['after']['unknown']}){extra}{tail}{warn}")
    for drill in report['drills']:
        before_ok = sum(1 for slug in SLUGS if drill['before'][slug])
        ok = sum(1 for slug in SLUGS if drill['after'][slug])
        lines.append(f"  Drill {drill['id']} ({drill['model']}): "
                     f"Before {before_ok}/{len(SLUGS)} → after {ok}/{len(SLUGS)} passed "
                     f"· improved {len(drill['improved'])} · declined {len(drill['regressed'])}")
    done = report['done_after_rollout']
    lines.append(f"Completed since checkpoint: {done['total']} · ungraded {len(done['unevaluated'])}"
                 f" (no field record {len(done['no_field'])}, before only "
                 f"{len(done['before_only'])}, after unknown {len(done['unknown_only'])})")
    for warning in report['warnings']:
        lines.append(f"  ! {warning}")
    if not report['after_known']:
        lines.append('Conclusion: UNMEASURED (no graded after records)')
    else:
        lines.append(f"Conclusion: {'LATEST FAILURE' if report['strict_fail'] else 'no latest failure observed'}"
                     f" · history unchanged")
    return '\n'.join(lines)


def resolve_root(value):
    root = Path(value).expanduser() if value else DEFAULT_ROOT
    if not root.is_absolute():
        raise SystemExit('refuse: --root must be absolute.')
    if root.is_symlink() or _junction(root) or root.resolve() != root:
        raise SystemExit(f'refuse: {root} is redirected (symbolic link or junction). Access refused.')
    if not root.is_dir():
        raise SystemExit(f'refuse: workspace directory missing: {root}')
    return root


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog='behavior.py', description='Measure behavior after lessons locally in read-only mode.')
    parser.add_argument('--root', help='Workspace root (two levels above the current directory by default)')
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--strict', action='store_true',
                        help='Exit 1 for invalid data, missing after grades or a latest failure')
    args = parser.parse_args(argv)
    report = audit(resolve_root(args.root))
    print(json.dumps(report, ensure_ascii=False, indent=2) if args.json else render(report))
    return 1 if (args.strict and report['strict_fail']) else 0


if __name__ == '__main__':
    for stream in (sys.stdout, sys.stderr):
        getattr(stream, 'reconfigure')(encoding='utf-8')
    try:
        sys.exit(main())
    except BrokenPipeError:
        sys.exit(0)
