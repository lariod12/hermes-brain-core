#!/usr/bin/env python3
"""Read-only review queue and before/after quality assessment.

Load growth.py beside this script, never from --root. Read events via
the trusted learning module. Do not write or approve suggestions."""
import argparse, importlib.util, json, math, os, re, stat, sys, unicodedata
from pathlib import Path

SCRIPT = Path(__file__).resolve()
SCRIPT_DIR = SCRIPT.parent
DEFAULT_ROOT = SCRIPT.parents[2]          # Two levels above the script directory.
MIN_SAMPLE, TREND_PP = 5, 5.0
GROUPS = ('priority', 'routine', 'reuse', 'duplicate_candidate')
GROUP_LABEL = {'priority': 'priority review', 'routine': 'routine', 'reuse': 'reuse', 'duplicate_candidate': 'duplicate content'}
FAIL_SIGNALS = frozenset(('failure', 'repeat-fail', 'failure-word'))
UNCERTAIN_SIGNALS = frozenset(('missing-data', 'lesson-missing', 'lesson-invalid'))
KNOWN_SIGNALS = FAIL_SIGNALS | UNCERTAIN_SIGNALS | frozenset(('routine', 'reuse'))
SUFFICIENT, INSUFFICIENT, UNMEASURED = 'sufficient sample, descriptive only', 'data available, inconclusive', 'not measured'
SLUG_RE = re.compile(r'^[a-z0-9]+(?:-[a-z0-9]+)*$')
TOKEN_RE = re.compile(r'[0-9a-z]+')
# Short generic closing statements are insufficient evidence of duplication.
GENERIC_EVIDENCE = frozenset('xong|da xong|xong roi|done|ok|oke|da lam|da lam xong|hoan thanh|hoan tat|khong co gi|nhu cu|binh thuong|on'.split('|'))
GENERIC_WORDS = frozenset('xong done ok oke roi da lam hoan thanh tat khong co gi on nhu cu binh thuong viec'.split())
LIMITS = ('correlation only. Do not infer causality or pool criteria.',
          'show ids, revisions and labels only. Omit evidence, goals and lessons.',
          'no deletion, approval or automatic closure. Pending items are valid.',
          'Wilson 95%% reflects sampling uncertainty. Require %d samples per period.' % MIN_SAMPLE,
          'before/after uses the declared period without randomization.',
          'preserve input order by timestamp from behavior.py. Never sort across tasks by revision.',
          'detect duplicates within routine only. Skip priority and reuse. Never merge or delete.')
# Compare stop words after folding accents for topic matching.
STOPWORDS = frozenset((
    'la', 'cua', 'va', 'co', 'cho', 'voi', 'trong', 'khi', 'thi', 'ma', 'de',
    'mot', 'nhung', 'cac', 'nay', 'do', 'ra', 'vao', 'da', 'dang', 'se', 'bi',
    'duoc', 'khong', 'the', 'nhu', 'den', 'tu', 'tai', 'theo', 've', 'bang',
    'hay', 'hoac', 'neu', 'vay', 'roi', 'xong', 'gi', 'sao', 'nao', 'toi',
    'ban', 'minh', 'nhe', 'viec', 'lam', 'and', 'or', 'of', 'the', 'to', 'for',
    'in', 'on', 'with', 'is', 'are', 'be', 'this', 'that',
    'chi', 'dung', 'lai', 'cach', 'moi'))
SUGGEST_LIMITS = (
    'only suggest current work/learning records verified by learning. No approvals or writes.',
    'rank by shared Vietnamese keywords with or without accents. Require two meaningful words. Omit events and evidence.',
    'exclude invalid or stale sources. Review the source lesson before applying it manually.')


def fold(text):
    text = unicodedata.normalize('NFD', str(text or '').casefold().replace('đ', 'd'))
    text = ''.join(c for c in text if not unicodedata.combining(c))
    return ' '.join(unicodedata.normalize('NFKC', text).split())


def normalize(text):
    return ' '.join(TOKEN_RE.findall(fold(text)))


def generic(key):
    words = key.split()
    return (not key or len(key) < 16 or len(words) < 3 or key in GENERIC_EVIDENCE
            or all(word in GENERIC_WORDS for word in words))


def wilson(passed, total, z=1.96):
    """Return a 95% Wilson interval for the known sample, or None if empty."""
    if total <= 0:
        return None
    rate, denom = passed / total, 1 + z * z / total
    half = z * math.sqrt(rate * (1 - rate) / total + z * z / (4 * total * total)) / denom
    centre = (rate + z * z / (2 * total)) / denom
    return [round(max(0.0, centre - half), 3), round(min(1.0, centre + half), 3)]


def period_stats(tasks, period):
    rows = [t for t in tasks if t.get('period') == period]
    passed = sum(1 for t in rows if t.get('result') == 'pass')
    failed = sum(1 for t in rows if t.get('result') == 'fail')
    total = passed + failed
    return {'pass': passed, 'fail': failed, 'total': total, 'unknown': sum(1 for t in rows if t.get('result') == 'unknown'),
            'rate': round(passed / total, 3) if total else None, 'ci95': wilson(passed, total)}


def _redirected(path):
    try:
        info = os.lstat(str(path))
    except OSError:
        return True
    reparse = getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0)
    return bool(stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & reparse)


def resolve_root(value):
    root = Path(value).expanduser() if value else DEFAULT_ROOT
    if not root.is_absolute():
        root = Path(os.path.abspath(str(Path.cwd() / root)))
    if _redirected(root) or root.resolve() != root:
        raise SystemExit('refuse: %s is redirected or noncanonical. Read blocked.' % root)
    if not root.is_dir():
        raise SystemExit('refuse: repository directory missing: %s' % root)
    return root


def load_growth():
    """Return (module, status) for the adjacent trusted growth.py only."""
    path = SCRIPT_DIR / 'growth.py'
    if _redirected(path) or not path.is_file():
        return None, 'missing'
    if os.path.normcase(os.path.dirname(os.path.realpath(str(path)))) != os.path.normcase(os.path.realpath(str(SCRIPT_DIR))):
        return None, 'missing'
    try:
        spec = importlib.util.spec_from_file_location('_quality_growth', path)
        if spec is None or spec.loader is None:
            return None, 'error'
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module, 'ok'
    except Exception:
        return None, 'error'


def entry(row, reason):
    return {'id': row['id'], 'revision': row.get('revision'), 'signals': sorted(row.get('signals') or ()),
            'reason': reason, 'duplicate_of': None}


def valid_revision(value):
    """Accept only positive integers. Reject strings and bool, an int subclass."""
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def check_pending(pending):
    """Return valid rows and problems. Reject invalid revisions or evidence revisions without coercion. Invalid rows fail strict mode.    """
    rows, problems = [], []
    for row in pending:
        task = str(row.get('id'))
        revision = row.get('revision')
        if not valid_revision(revision):
            problems.append('pending %s: expected a positive integer revision (got %s) — excluded from queue'
                            % (task, type(revision).__name__))
            continue
        evidence = row.get('evidence_revisions')
        if evidence is not None and (not isinstance(evidence, (list, tuple))
                                     or not all(valid_revision(rev) for rev in evidence)):
            problems.append('pending %s: expected a list of positive integers for evidence_revisions '
                            '— excluded from queue' % task)
            continue
        rows.append(row)
    return rows, problems


def closing_key(row, events):
    """Select the latest closing evidence within a verified task. Never use revisions as timestamps across tasks.    """
    revisions = [rev for rev in (row.get('evidence_revisions') or [row.get('revision')])
                 if valid_revision(rev)]
    for rev in sorted(set(revisions), reverse=True):
        key = normalize(str(((events.get((row['id'], rev)) or {}).get('evidence')) or ''))
        if key and not generic(key):
            return key
    return ''


def partition_queue(pending, events):
    """Partition all pending items into four disjoint groups. Preserve priority and id order and retain duplicate links for inspection.    """
    groups = {name: [] for name in GROUPS}
    duplicates, warnings = [], []
    if pending and not events:
        warnings.append('cannot read checkpoints. Skipping duplicate detection')
    for row in pending:
        signals, labels = set(row.get('signals') or ()), list(row.get('fail_labels') or ())
        unknown = sorted(signals - KNOWN_SIGNALS)
        if signals & FAIL_SIGNALS or labels or row.get('fail_revisions'):
            reason = 'error signal' + (': ' + ', '.join('fail:' + l for l in labels) if labels else '')
            groups['priority'].append(entry(row, reason))
        elif signals & UNCERTAIN_SIGNALS:
            groups['priority'].append(entry(row, 'uncertain or incomplete data: ' + ', '.join(sorted(signals))))
        elif unknown:
            groups['priority'].append(entry(row, 'unrecognized signal: ' + ', '.join(unknown)
                                            + ' — prioritize for review and keep out of routine'))
        elif row.get('lesson_active'):
            groups['reuse'].append(entry(row, 'current source exists: %s' % (row.get('lesson') or '?')))
        elif 'routine' in signals:
            groups['routine'].append(entry(row, 'routine: reason for none supplied and no signals'))
        else:
            groups['priority'].append(entry(row, 'unknown status (missing signals) — prioritize for review, '
                                               'keep out of routine'))
    routine, seen = groups['routine'], {}
    for row in routine:
        key = closing_key(row, events)
        if key:
            seen.setdefault(key, []).append(row)
    dup_rows = []
    for rows in seen.values():
        if len(rows) < 2:
            continue
        canonical = rows[0]
        duplicates.append({'canonical': {'id': canonical['id'], 'revision': canonical.get('revision')},
                           'duplicates': [{'id': r['id'], 'revision': r.get('revision')} for r in rows[1:]],
                           'reason': 'duplicate normalized closing evidence (content omitted)'})
        for row in rows[1:]:
            row['duplicate_of'] = {'id': canonical['id'], 'revision': canonical.get('revision')}
            row['reason'] = ('same normalized evidence as %s rev %s (content omitted)'
                             % (canonical['id'], canonical.get('revision')))
        dup_rows.extend(rows)
    for row in dup_rows:
        routine.remove(row)
    groups['duplicate_candidate'] = dup_rows
    placed = {row['id'] for name in GROUPS for row in groups[name]}
    for row in pending:
        if row['id'] not in placed:
            groups['priority'].append(entry(row, 'unclassified — prioritize for review'))
            warnings.append('cannot classify item %s' % row['id'])
    return groups, duplicates, warnings


def evaluate_criterion(row):
    """Recompute each period from task results. Preserve timestamp and file order from behavior.py even when revisions decrease across tasks.    """
    tasks = [t for t in (row.get('tasks') or []) if isinstance(t, dict)]
    before, after = period_stats(tasks, 'before'), period_stats(tasks, 'after')
    known_after = [t for t in tasks if t.get('period') == 'after' and t.get('result') in ('pass', 'fail')]
    latest = known_after[-1].get('result') if known_after else ''
    recidivism = sum(1 for i in range(1, len(known_after))
                     if known_after[i].get('result') == 'fail' and known_after[i - 1].get('result') == 'fail')
    delta = round(100.0 * (after['rate'] - before['rate']), 1) if before['total'] and after['total'] else None
    measured = after['total'] > 0
    sufficient = before['total'] >= MIN_SAMPLE and after['total'] >= MIN_SAMPLE
    if not measured:
        status, trend = UNMEASURED, None
    elif not sufficient:
        status, trend = INSUFFICIENT, None
    else:
        status, trend = SUFFICIENT, 'description: ' + ('higher after' if delta >= TREND_PP else
                                                 'lower after' if delta <= -TREND_PP else 'largely unchanged')
    basis = {name: ['%s@%s' % (t.get('task'), t.get('revision')) for t in tasks
                    if (t.get('period') == name if name != 'unknown' else t.get('result') == 'unknown')]
             for name in ('before', 'after', 'unknown')}
    before_missing = max(0, MIN_SAMPLE - before['total'])
    after_missing = max(0, MIN_SAMPLE - after['total'])
    if before_missing or after_missing:
        parts = []
        if before_missing:
            parts.append('before needs %d more' % before_missing)
        if after_missing:
            parts.append('after needs %d more' % after_missing)
        sample_suggestion = {
            'min_sample': MIN_SAMPLE, 'before_missing': before_missing,
            'after_missing': after_missing, 'status': 'need_samples',
            'text': ('more samples needed for MIN_SAMPLE=%d (%s). Record real observations only, '
                     'without generating or backdating samples.' % (MIN_SAMPLE, ', '.join(parts))),
            'auto_generate': False, 'retroactive': False}
    else:
        sample_suggestion = {
            'min_sample': MIN_SAMPLE, 'before_missing': 0, 'after_missing': 0,
            'status': 'enough',
            'text': ('MIN_SAMPLE=%d reached. Do not generate or backdate samples.' % MIN_SAMPLE),
            'auto_generate': False, 'retroactive': False}
    return {'lesson': row.get('lesson'), 'criterion': row.get('criterion'), 'before': before, 'after': after,
            'delta_pp': delta, 'status': status, 'trend': trend, 'conclusion': None, 'measured': measured,
            'sufficient': sufficient, 'latest': latest, 'latest_fail': latest == 'fail', 'recidivism': recidivism,
            'missing_side': [n for n, s in (('before', before), ('after', after)) if not s['total']],
            'basis': basis, 'limits': ['no causal inference', 'small sample: wide Wilson interval'],
            'sample_suggestion': sample_suggestion,
            'before_missing': before_missing, 'after_missing': after_missing}


def _keywords(text):
    """Return meaningful words with Vietnamese accents folded."""
    tokens = normalize(text).split()
    return {token for token in tokens if len(token) >= 2 and token not in STOPWORDS}


def _empty_suggest(query, status='not_requested'):
    return {'query': query, 'status': status, 'items': [], 'count': 0,
            'approved': False, 'reason': '', 'warnings': list(),
            'limits': list(SUGGEST_LIMITS)}


def _safe_path(root, learning, path):
    safe = getattr(learning, '_safe', None)
    if callable(safe):
        try:
            return bool(safe(root, path))
        except Exception:
            return False
    try:
        real_root = os.path.normcase(os.path.realpath(str(root)))
        real = os.path.normcase(os.path.realpath(str(path)))
        return real.startswith(real_root + os.sep) and not _redirected(path)
    except OSError:
        return False


def _record_payload(root, learning, record, tasks=None, events=None):
    """Reread a verified current record. Recheck the full schema and quotes via learning._record_problem after scanning. Return the row and evidence revisions or None.    """
    task = record.get('task')
    revision = record.get('revision')
    if not isinstance(task, str) or not SLUG_RE.fullmatch(task) or not valid_revision(revision):
        return None
    if 'file' in record and record.get('file') != 'work/learning/%s.json' % task:
        return None
    path = Path(root) / 'work' / 'learning' / (task + '.json')
    if _redirected(path) or path.is_symlink() or not path.is_file():
        return None
    if not _safe_path(Path(root), learning, path):
        return None
    reader = getattr(learning, '_read_json', None)
    try:
        row = reader(path) if callable(reader) else json.loads(path.read_text(encoding='utf-8'))
    except Exception:
        return None
    if not isinstance(row, dict):
        return None
    if row.get('task') != task or row.get('revision') != revision:
        return None
    checker = getattr(learning, '_record_problem', None)
    if not callable(checker):
        return None
    if not isinstance(tasks, dict) or not isinstance(events, dict):
        scan = getattr(learning, 'scan_events', None)
        group = getattr(learning, 'group_tasks', None)
        if not callable(scan) or not callable(group):
            return None
        try:
            found_events, found_invalid = scan(Path(root))
            tasks = group(found_events, found_invalid) if tasks is None else tasks
            events = found_events if events is None else events
        except Exception:
            return None
    try:
        problem = checker(row, task, tasks, events)
    except Exception:
        return None
    if problem:
        return None
    observations = row.get('observations')
    if not isinstance(observations, list) or not observations:
        return None
    revisions = []
    for item in observations:
        if not isinstance(item, dict) or not valid_revision(item.get('rev')):
            return None
        if item['rev'] > revision:
            return None
        revisions.append(item['rev'])
    if not revisions:
        return None
    return row, sorted(set(revisions))


def _phrase_in_field(text, phrase_tokens):
    """Require contiguous tokens in order within a single verified field."""
    if not phrase_tokens:
        return False
    tokens = normalize(text).split()
    width = len(phrase_tokens)
    return any(tuple(tokens[start:start + width]) == phrase_tokens
               for start in range(len(tokens) - width + 1))


def build_suggest(root, learning, events, invalid, query, require_phrases=None):
    """Suggest verified current lessons without exposing raw events, evidence or quotes. Exclude stale and invalid sources. Never approve suggestions.    """
    report = _empty_suggest(query)
    if not isinstance(query, str):
        report['status'] = 'invalid'
        report['reason'] = 'topic must be a string'
        return report
    query_keywords = _keywords(query)
    if len(query_keywords) < 2:
        report['status'] = 'empty'
        report['reason'] = 'suggestions require two meaningful topic words'
        return report
    requirement = []
    if require_phrases is not None:
        if not isinstance(require_phrases, (list, tuple)):
            report['status'] = 'invalid'
            report['reason'] = 'require_phrases must be a list of phrases'
            return report
        for phrase in require_phrases:
            if not isinstance(phrase, str):
                report['status'] = 'invalid'
                report['reason'] = 'require_phrases accepts strings only'
                return report
            tokens = tuple(normalize(phrase).split())
            if tokens and tokens not in requirement:
                requirement.append(tokens)
        if require_phrases and not requirement:
            report['status'] = 'invalid'
            report['reason'] = 'require_phrases contains no meaningful words'
            return report
    if learning is None:
        report['status'] = 'unavailable'
        report['warnings'].append('missing trusted learning.py. Cannot suggest reuse')
        return report
    scan_records = getattr(learning, 'scan_records', None)
    group_tasks = getattr(learning, 'group_tasks', None)
    if not callable(scan_records) or not callable(group_tasks):
        report['status'] = 'unavailable'
        report['warnings'].append('learning.py lacks scan_records/group_tasks. Cannot suggest reuse')
        return report
    if not events:
        report['status'] = 'empty'
        report['reason'] = 'no recorded events to compare'
        return report
    checker = getattr(learning, '_record_problem', None)
    if not callable(checker):
        report['status'] = 'error'
        report['reason'] = 'learning.py lacks _record_problem. Cannot recheck records'
        report['warnings'].append('cannot recheck record quotes and schema after scanning')
        return report
    try:
        tasks = group_tasks(events, invalid)
        records = scan_records(Path(root), tasks, events, invalid)
    except Exception:
        report['status'] = 'error'
        report['reason'] = 'learning could not read current records for suggestions'
        report['warnings'].append('learning could not read current records for suggestions')
        return report
    if not isinstance(records, list):
        report['status'] = 'error'
        report['reason'] = 'learning.scan_records did not return a list of records'
        report['warnings'].append('learning.scan_records did not return a list of records')
        return report
    items, unsafe = [], []
    for record in records:
        if not isinstance(record, dict):
            continue
        if record.get('state') != 'current' or record.get('known') is False:
            continue
        try:
            payload = _record_payload(root, learning, record, tasks, events)
        except Exception:
            payload = None
        if payload is None:
            unsafe.append(str(record.get('task') or '?'))
            continue
        row, revisions = payload
        fields = [row[key] for key in ('claim', 'scope', 'limits')]
        body = '\n'.join(fields)
        shared = query_keywords & _keywords(body)
        if len(shared) < 2:
            continue
        if requirement and not any(_phrase_in_field(field, phrase)
                                   for field in fields for phrase in requirement):
            continue
        items.append({
            'task': record['task'],
            'revision': record['revision'],
            'evidence_rev': revisions[-1],
            'evidence_revisions': revisions,
            'action': row['action'],
            'limits': row['limits'],
            'score': len(shared),
            'approved': False,
            'source': 'work/learning/%s.json' % record['task'],
        })
    items.sort(key=lambda item: (-item['score'], item['task'], item['revision']))
    report['items'] = items
    report['count'] = len(items)
    if unsafe:
        known = ', '.join(sorted(set(unsafe)))
        report['status'] = 'error'
        report['reason'] = ('record changed or could not be rechecked after scanning (%s): '
                            'excluded from suggestions' % known)
        report['warnings'].append(report['reason'])
    elif items:
        report['status'] = 'ok'
    else:
        report['status'] = 'empty'
        report['reason'] = 'no current source matches at least two meaningful keywords'
    return report


def invalid_rows(items):
    unique, seen = [], set()
    for item in items:
        item = item if isinstance(item, dict) else {'file': '?', 'reason': str(item)}
        key = (str(item.get('file', '')), str(item.get('reason', '')))
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


def run(root, lesson=None, criterion=None, suggest=None, require_phrases=None):
    """Convert unexpected errors from _run into a JSON-compatible strict failure without a traceback."""
    try:
        return _run(root, lesson, criterion, suggest, require_phrases=require_phrases)
    except Exception as exc:
        return failure_report(root, 'internal error: %s — strict failure, traceback omitted' % type(exc).__name__,
                              lesson, criterion, suggest)


def failure_report(root, problem, lesson=None, criterion=None, suggest=None):
    """Return a minimal valid strict failure report if analysis fails."""
    suggest_report = _empty_suggest(suggest if isinstance(suggest, str) else None, 'error')
    suggest_report['reason'] = 'internal error: suggestions unavailable'
    return {'mode': 'quality', 'root': str(root),
            'modules': {'growth': 'error', 'learning': 'error'},
            'data': {'ok': False, 'problems': [problem], 'invalid': [], 'events': 0},
            'queue': {'total': 0, 'groups': {name: [] for name in GROUPS},
                      'counts': {name: 0 for name in GROUPS}, 'duplicates': [],
                      'raw': {'signals': {}, 'fail_rows': 0, 'no_lesson': 0}},
            'criteria': [],
            'selection': {'lesson': lesson, 'criterion': criterion, 'matched': 0, 'status': 'error',
                          'suggestion': 'internal error: filtering and measurement unavailable. See problems. No conclusion.'},
            'suggest': suggest_report, 'suggestions': [],
            'summary': dict({'pending': 0, 'duplicates': 0, 'criteria': 0, 'measured': 0,
                             'insufficient': 0, 'unmeasured': 0, 'latest_fail': 0},
                            **{name: 0 for name in GROUPS}),
            'warnings': [], 'limits': list(LIMITS), 'strict_fail': True,
            'approved': False}


def _run(root, lesson=None, criterion=None, suggest=None, require_phrases=None):
    root = Path(root)
    growth, growth_state = load_growth()
    problems, warnings, base = [], [], None
    if growth is None:
        problems.append('missing trusted adjacent growth.py (%s). Cannot build queue' % growth_state)
    else:
        try:
            base = growth.audit(root)
        except Exception:
            problems.append('growth.audit failed. Cannot build queue')
        if not isinstance(base, dict) or not isinstance(base.get('pending'), list):
            problems = problems or ['invalid data from growth.audit']
            base = None
    events, invalid, learning_state, learning = {}, [], 'missing', None
    if growth is not None:
        try:
            learning, learning_state = growth._load('learning.py')
        except Exception:
            learning_state = 'error'
        if learning is None:
            problems.append('missing trusted adjacent learning.py (%s). Cannot read checkpoints. Skipping duplicate detection' % learning_state)
        else:
            try:
                events, found = learning.scan_events(root)
            except Exception:
                problems.append('learning.scan_events failed. Cannot read checkpoints')
            else:
                invalid.extend(found or [])
    if base is not None:
        invalid.extend(base.get('invalid') or [])
        warnings.extend(base.get('warnings') or [])
        modules = base.get('modules') or {}
        for name in ('learning', 'behavior'):
            if modules.get(name) not in (None, 'ok'):
                problems.append('module %s: %s' % (name, modules.get(name)))
        if not events:
            problems.append('no events in work/events to verify checkpoints')
    if suggest is not None:
        try:
            suggest_report = build_suggest(root, learning, events, invalid, suggest,
                                           require_phrases=require_phrases)
        except Exception:
            suggest_report = _empty_suggest(suggest if isinstance(suggest, str) else None, 'error')
            suggest_report['reason'] = 'internal error suggesting reuse'
            suggest_report['warnings'].append('internal error suggesting reuse')
        status = suggest_report.get('status')
        if status == 'error':
            detail = (suggest_report.get('reason')
                      or '; '.join(suggest_report.get('warnings') or [])
                      or 'unknown')
            problems.append('reuse suggestion failed: %s' % detail)
        elif status == 'unavailable':
            detail = '; '.join(suggest_report.get('warnings') or []) or 'missing learning module'
            problems.append('reuse suggestions unavailable: %s' % detail)
    else:
        suggest_report = _empty_suggest(None)
    invalid = invalid_rows(invalid)
    if invalid:
        problems.append('invalid checkpoint or source data: %d INVALID items' % len(invalid))
    pending = [row for row in (base or {}).get('pending') or [] if isinstance(row, dict) and row.get('id')]
    pending, pending_problems = check_pending(pending)
    problems.extend(pending_problems)
    groups, duplicates, queue_warnings = partition_queue(pending, events)
    warnings.extend(queue_warnings)
    rows = [row for row in (base or {}).get('criteria') or [] if isinstance(row, dict) and row.get('lesson') and row.get('criterion')]
    selection = {'lesson': lesson, 'criterion': criterion, 'matched': len(rows), 'status': 'ok', 'suggestion': ''}
    if lesson is not None or criterion is not None:
        valid = (lesson is not None and SLUG_RE.fullmatch(str(lesson))
                 and (criterion is None or SLUG_RE.fullmatch(str(criterion))))
        rows = [row for row in rows if valid and row['lesson'] == lesson
                and (criterion is None or row['criterion'] == criterion)]
        selection['matched'] = len(rows)
        if not rows:
            selection['status'] = 'unknown'
            selection['suggestion'] = ('no matching lesson/criterion pair. Try one or two measurements '
                                       '(period/result) before comparing again. Inconclusive.')
    criteria = [evaluate_criterion(row) for row in rows]
    summary = {'pending': len(pending), 'duplicates': len(duplicates), 'criteria': len(criteria),
               'measured': sum(1 for row in criteria if row['measured']),
               'insufficient': sum(1 for row in criteria if row['status'] == INSUFFICIENT),
               'unmeasured': sum(1 for row in criteria if row['status'] == UNMEASURED),
               'latest_fail': sum(1 for row in criteria if row['latest_fail'])}
    summary.update({name: len(groups[name]) for name in GROUPS})
    signals = {}
    for row in pending:
        for signal in row.get('signals') or ():
            signals[signal] = signals.get(signal, 0) + 1
    return {'mode': 'quality', 'root': str(root), 'modules': {'growth': growth_state, 'learning': learning_state},
            'data': {'ok': not problems, 'problems': problems, 'invalid': invalid, 'events': len(events)},
            'queue': {'total': len(pending), 'groups': groups, 'counts': {name: len(groups[name]) for name in GROUPS},
                      'duplicates': duplicates,
                      'raw': {'signals': signals,
                              'fail_rows': sum(1 for row in pending if set(row.get('signals') or ()) & FAIL_SIGNALS or row.get('fail_labels')),
                              'no_lesson': sum(1 for row in pending if not row.get('lesson'))}},
            'criteria': criteria, 'selection': selection, 'summary': summary, 'warnings': warnings,
            'suggest': suggest_report, 'suggestions': suggest_report['items'],
            'limits': list(LIMITS), 'strict_fail': bool(problems) or selection['status'] == 'unknown',
            'approved': False}


def _pct(rate):
    return '—' if rate is None else '%.0f%%' % (100.0 * rate)


def render(report):
    queue, summary = report['queue'], report['summary']
    lines = ['quality · %s' % report['root'],
             'queue %d · priority %d · routine %d · reuse %d · duplicates %d'
             % (summary['pending'], summary['priority'], summary['routine'], summary['reuse'], summary['duplicate_candidate']),
             'data: %s · modules growth=%s learning=%s · checkpoints %d · INVALID %d'
             % ('ok' if report['data']['ok'] else 'NOT OK', report['modules']['growth'],
                report['modules']['learning'], report['data']['events'], len(report['data']['invalid']))]
    for name in GROUPS:
        rows = queue['groups'][name]
        if not rows:
            continue
        lines.append('%s (%d):' % (GROUP_LABEL[name], len(rows)))
        for row in rows[:8]:
            tail = (' · duplicate of %s rev %s' % (row['duplicate_of']['id'], row['duplicate_of']['revision'])
                    if row.get('duplicate_of') else '')
            lines.append('  · %s rev %s — %s%s' % (row['id'], row['revision'], row['reason'], tail))
        if len(rows) > 8:
            lines.append('  … %d more items (see --json)' % (len(rows) - 8))
    for link in queue['duplicates']:
        ids = [link['canonical']] + link['duplicates']
        lines.append('  duplicates: ' + ' ↔ '.join('%s rev %s' % (i['id'], i['revision']) for i in ids))
    if report['criteria']:
        lines.append('criteria (calculated separately by task period/result):')
    for row in report['criteria']:
        b, a, ci = row['before'], row['after'], row['after']['ci95']
        lines.append('  · %s/%s: before %d/%d (fail %d, unknown %d) → after %d/%d (fail %d, unknown %d) · %s→%s · %s'
                     % (row['lesson'], row['criterion'], b['pass'], b['total'], b['fail'], b['unknown'],
                        a['pass'], a['total'], a['fail'], a['unknown'], _pct(b['rate']), _pct(a['rate']), row['status']))
        lines.append('    %s · recurrences %d · latest failure %s · evidence before %s · after %s'
                     % ('95%% CI after: %.3f–%.3f' % (ci[0], ci[1]) if ci else 'CI: -', row['recidivism'],
                        'FAIL' if row['latest_fail'] else 'pass/—',
                        ', '.join(row['basis']['before'][:6]) or '-', ', '.join(row['basis']['after'][:6]) or '-'))
        if row['missing_side']:
            lines.append('    sample deficit: %s' % ', '.join(row['missing_side']))
        if row['trend']:
            lines.append('    trend: ' + row['trend'])
        sample = row.get('sample_suggestion') or {}
        if sample.get('status') == 'need_samples':
            lines.append('    next measurement: ' + sample['text'])
    selection = report['selection']
    if selection['lesson'] is not None or selection['criterion'] is not None:
        lines.append('filter: lesson %s · criterion %s → %d pairs · %s'
                     % (selection['lesson'] or '-', selection['criterion'] or '-', selection['matched'], selection['status']))
        if selection['suggestion']:
            lines.append('  suggestion: ' + selection['suggestion'])
    suggest = report.get('suggest') or {}
    if suggest.get('query') is not None:
        lines.append('reuse suggestions for "%s": %d items · %s · no approval'
                     % (suggest.get('query') or '', suggest.get('count', 0), suggest.get('status', '?')))
        for item in (suggest.get('items') or [])[:8]:
            lines.append('  · %s rev %s · evidence rev %s · action: %s · limits: %s · approved=false'
                         % (item['task'], item['revision'], item['evidence_rev'],
                            item['action'], item['limits']))
        if len(suggest.get('items') or []) > 8:
            lines.append('  … %d more items (see --json)' % (len(suggest['items']) - 8))
        if suggest.get('reason'):
            lines.append('  · ' + suggest['reason'])
        for warning in suggest.get('warnings') or []:
            lines.append('  ! ' + warning)
    for problem in report['data']['problems']:
        lines.append('  ! ' + problem)
    for warning in report['warnings']:
        lines.append('  ! ' + warning)
    for item in report['data']['invalid'][:6]:
        lines.append('  ! INVALID %s: %s' % (item.get('file', '?'), item.get('reason', '')))
    lines.append('limits: ' + report['limits'][0])
    lines.append('conclusion: ' + ('FAIL (strict)' if report['strict_fail'] else 'PASS (valid data and matching filter)')
                 + ' · no deletion or approval')
    return '\n'.join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog='quality.py',
        description='Analyze the review queue and before/after results in read-only mode without approving anything.')
    parser.add_argument('--root', help='repository root (default: two levels above the script directory)')
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--strict', action='store_true',
                        help='exit nonzero for invalid data, missing modules or unmatched filters. Queue size alone never fails')
    parser.add_argument('--lesson', metavar='SLUG')
    parser.add_argument('--criterion', metavar='SLUG')
    parser.add_argument('--suggest', metavar='TOPIC',
                        help='suggest current lessons by topic keyword without writing')
    args = parser.parse_args(argv)
    if args.criterion and not args.lesson:
        parser.error('--criterion requires --lesson')
    for name in ('lesson', 'criterion'):
        value = getattr(args, name)
        if value is not None and not SLUG_RE.fullmatch(value):
            parser.error('invalid slug for --%s: %s' % (name, value))
    try:
        root = resolve_root(args.root)
    except SystemExit as exc:
        print(str(exc), file=sys.stderr)
        return 2
    try:
        report = run(root, args.lesson, args.criterion, args.suggest)
        output = json.dumps(report, ensure_ascii=False, indent=2) if args.json else render(report)
    except Exception as exc:
        report = failure_report(root, 'internal error: %s — strict failure, traceback omitted' % type(exc).__name__,
                                args.lesson, args.criterion, args.suggest)
        output = (json.dumps(report, ensure_ascii=False, indent=2) if args.json else
                  'quality · internal error: %s\nconclusion: FAIL (strict) · no deletion or approval'
                  % report['data']['problems'][0])
    sys.stdout.write(output + '\n')
    return 1 if (args.strict and report['strict_fail']) else 0


if __name__ == '__main__':
    for stream in (sys.stdout, sys.stderr):
        getattr(stream, 'reconfigure')(encoding='utf-8')
    try:
        sys.exit(main())
    except BrokenPipeError:
        sys.exit(0)
