#!/usr/bin/env python3
"""Read-only preflight and improvement audit. Report risk signals, count failed revisions and rank lessons for review without granting approval."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys
import unicodedata
from datetime import date

SCRIPT = Path(__file__).resolve()
DEFAULT_ROOT = SCRIPT.parents[2]

STATES = ('active', 'discussion', 'paused', 'blocked', 'done')
MIN_SAMPLE = 3                 # Below this sample size, withhold conclusions.
NOTICE_MAX = 220
BACKLOG_PRIORITY = 5           # Routine and uncertain items rank lower without blocking strict checks.
SLUG_PATTERN = r'[a-z0-9]+(?:-[a-z0-9]+)*'
SLUG_RE = re.compile('^' + SLUG_PATTERN + '$')
# Match a complete label, never a fragment of a longer slug.
LABEL_RE = re.compile(r'(?<![0-9a-z_])fail:(' + SLUG_PATTERN + r')(?![0-9a-z_-])')
LESSON_SRC_RE = re.compile(r'^(?:\[\[)?(?:brain/)?lessons/(' + SLUG_PATTERN + r')'
                           r'(?:\.md)?(?:\]\])?\s*$')
DAY_RE = re.compile(r'^\d{4}-\d{2}-\d{2}$')
TOKEN_RE = re.compile(r'[^\W_]+', re.UNICODE)
INACTIVE_STATUS = ('draft', 'superseded', 'archived', 'obsolete', 'expired',
                   'rejected', 'inactive')
# Several Vietnamese words collapse to the same form after accent removal.
# Allow unaccented error words only when all input is unaccented.
FAIL_TOKENS = frozenset(('lỗi', 'loi', 'hỏng', 'hong', 'sai', 'fail', 'failed',
                         'broken'))
NEG_WORDS = frozenset(('khong', 'chua', 'chang', 'khong-co', 'khong-phai',
                       'ko', 'k', 'chua-co'))
# Generic reminders about prevention or reporting are neutral.
# Inspect the words immediately before the error term.
# This includes references to labels and symptoms.
NEUTRAL_BEFORE = frozenset(('ghi', 'dấu', 'dau', 'chống', 'chong', 'phòng',
                            'phong', 'ngừa', 'ngua', 'label', 'log', 'nhãn',
                            'nhan'))
# Compare two-word neutral phrases after normalization.
NEUTRAL_PAIRS = frozenset((('dau', 'hieu'),))

def _lesson_rules(root):
    """Read bounded, declarative phrase lists without loading code from workspace data."""
    root = Path(root)
    path = root / 'work' / 'lesson-rules.json'
    if not os.path.lexists(path):
        return []
    if not safe_under(root, path) or not path.is_file() or path.stat().st_nlink != 1:
        raise GrowthError('Unsafe lesson rules file')
    with path.open('rb') as stream:
        data = stream.read(65537)
    if len(data) > 65536:
        raise GrowthError('Lesson rules exceed 64 KiB')
    try:
        rules = json.loads(data)
    except ValueError as exc:
        raise GrowthError('Invalid lesson rules JSON') from exc
    if not isinstance(rules, list) or len(rules) > 128:
        raise GrowthError('Expected a list of up to 128 lesson rules')
    for item in rules:
        if not isinstance(item, dict) or set(item) != {'slug', 'label', 'phrases'}:
            raise GrowthError('Expected slug, label and phrases')
        slug, label, phrases = item['slug'], item['label'], item['phrases']
        if not isinstance(slug, str) or len(slug) > 100 or not SLUG_RE.fullmatch(slug):
            raise GrowthError('Invalid lesson identifier')
        if not isinstance(label, str) or not label.strip() or len(label) > 80 or not label.isprintable():
            raise GrowthError('Invalid lesson label')
        if not isinstance(phrases, list) or not 1 <= len(phrases) <= 64:
            raise GrowthError('Expected one to 64 phrases per lesson')
        if not all(isinstance(s, str) and len(s) <= 120 and s.isprintable() and fold(s) for s in phrases):
            raise GrowthError('Invalid lesson phrase')
        item['phrases'] = [fold(s) for s in phrases]
    return rules



class GrowthError(Exception):
    pass


# Vietnamese text normalization and phrase matching

def fold(text):
    """Normalize accented and unaccented Vietnamese for comparison."""
    text = unicodedata.normalize('NFD', str(text or '').casefold().replace('đ', 'd'))
    text = ''.join(c for c in text if not unicodedata.combining(c))
    return ' '.join(unicodedata.normalize('NFKC', text).split())


def _tokens(text):
    """Use NFC and case folding while retaining accents to disambiguate error words."""
    return TOKEN_RE.findall(unicodedata.normalize('NFC', str(text or '')).casefold())


def _phrase_hit(folded, phrase):
    return re.search(r'(?<![0-9a-z])' + re.escape(phrase) + r'(?![0-9a-z])',
                     folded) is not None


def match_situations(text, root=DEFAULT_ROOT):
    """Return each matching slug once, ordered by the longest matching phrase."""
    folded = ' ' + fold(text) + ' '
    hits = []
    for order, item in enumerate(_lesson_rules(root)):
        best = ''
        for phrase in item['phrases']:
            if len(phrase) > len(best) and _phrase_hit(folded, phrase):
                best = phrase
        if best:
            hits.append((-len(best), order, item['slug'], best, item['label']))
    hits.sort()
    seen, out = set(), []
    for _length, _order, slug, phrase, label in hits:
        if slug in seen:
            continue
        seen.add(slug)
        out.append({'slug': slug, 'phrase': phrase, 'label': label})
    return out


def _values(value):
    if isinstance(value, str):
        return [part for part in re.split(r'[\s,;]+', value) if part]
    if isinstance(value, (list, tuple)):
        return [part for part in value if isinstance(part, str)]
    return []


def _short(text, limit=NOTICE_MAX):
    text = ' '.join(str(text or '').split())
    return text if len(text) <= limit else text[:limit - 1] + '…'


# Require ordinary paths throughout

def _junction(path):
    return bool(getattr(path, 'is_junction', lambda: False)())


def _redirected(path):
    """Detect symbolic links, junctions and other reparse points."""
    try:
        info = os.lstat(str(path))
    except OSError:
        return True
    reparse = getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0)
    return bool(stat.S_ISLNK(info.st_mode)
                or getattr(info, 'st_file_attributes', 0) & reparse)


def safe_under(root, path):
    """Require a path inside the workspace without redirected components."""
    root, path = Path(root), Path(path)
    try:
        relative = path.relative_to(root)
    except ValueError:
        return False
    if not relative.parts:
        return False
    real_root = os.path.normcase(os.path.realpath(str(root)))
    real = os.path.normcase(os.path.realpath(str(path)))
    if real != real_root and not real.startswith(real_root + os.sep):
        return False
    current = root
    for part in relative.parts:
        current = current / part
        if _redirected(current):
            return False
    return True


# Validate lesson sources, metadata and expiration

def _front(text):
    meta = {}
    lines = str(text or '').splitlines()
    if not lines or lines[0].strip() != '---':
        return meta
    for line in lines[1:]:
        if line.strip() == '---':
            break
        if ':' in line:
            key, value = line.split(':', 1)
            meta[key.strip().lower()] = value.strip().strip('"\'')
    return meta


def _expiry(meta):
    """Return expiration and date validity flags for supported expiry keys."""
    raw = (meta.get('valid_until') or meta.get('expires')
           or meta.get('expiry') or '').strip()
    if not raw:
        return False, False
    match = re.fullmatch(r'(\d{4}-\d{2}-\d{2})(?:[T ][0-9:.+\-Z]*)?', raw)
    if match is None:
        return False, True
    try:
        when = date.fromisoformat(match.group(1))
    except ValueError:
        return False, True
    return when < date.today(), False


def lesson_source(root, slug):
    """Verify the lesson file, metadata and current validity."""
    info = {'slug': slug, 'path': 'brain/lessons/%s.md' % slug,
            'present': False, 'active': False, 'reason': 'missing source', 'title': ''}
    if not slug or not SLUG_RE.fullmatch(slug):
        return info
    root = Path(root)
    path = root / 'brain' / 'lessons' / (slug + '.md')
    if not safe_under(root, path) or path.is_symlink() or not path.is_file():
        return info
    try:
        text = path.read_text(encoding='utf-8', errors='replace')
    except OSError:
        return info
    info['present'] = True
    meta = _front(text)
    info['title'] = meta.get('title', '') or slug
    status = fold(meta.get('status', ''))
    stale = fold(meta.get('stale', '')) in ('true', 'yes', '1', 'co')
    expired, bad_expiry = _expiry(meta)
    if 'type' not in meta:
        info['reason'] = 'missing metadata (expected type: lesson)'
    elif fold(meta.get('type', '')) != 'lesson':
        info['reason'] = 'unexpected source type (expected lesson)'
    elif status in INACTIVE_STATUS:
        info['reason'] = 'inactive source (%s)' % status
    elif stale:
        info['reason'] = 'source marked stale'
    elif bad_expiry:
        info['reason'] = 'invalid expiration date'
    elif expired:
        info['reason'] = 'expired source'
    else:
        info['active'] = True
        info['reason'] = ''
    return info


def lesson_slug(value):
    """'brain/lessons/x.md' / '[[lessons/x]]' -> 'x'; 'none: ...' -> ''."""
    text = str(value or '').strip()
    if not text or fold(text).startswith('none'):
        return ''
    match = LESSON_SRC_RE.fullmatch(text)
    return match.group(1) if match else ''


# Independent failure labels and non-negated error terms

def failure_labels(text):
    return sorted({match.group(1) for match in LABEL_RE.finditer(str(text or ''))})


def _negated(folded, index):
    """Treat negation and zero counts as absence of a failure."""
    before = folded[max(0, index - 3):index]
    if any(word in NEG_WORDS for word in before):
        return True
    if '0' in before:
        return True
    after = folded[index + 1:index + 3]
    if after and after[0] == '0':
        return True
    if len(after) > 1 and after[0] in ('la', 'bang') and after[1] == '0':
        return True
    return False


CLAUSE_SPLIT_RE = re.compile(r'([,;:.!?…\n\r]+)')
CLAUSE_BREAK_RE = re.compile(r'[,;:.!?…\n\r]+')


def _neutral_before(tokens, folded, clauses, index):
    """Treat references to recording, preventing or naming errors as neutral."""
    if (index and clauses[index - 1] == clauses[index]
            and tokens[index - 1] in NEUTRAL_BEFORE):
        return True
    return (index >= 2 and clauses[index - 2] == clauses[index]
            and (folded[index - 2], folded[index - 1]) in NEUTRAL_PAIRS)


# Neutral context for concepts and past events applies only within
# the same clause as the matching term.
REVIEW_PAIRS = frozenset((
    ('lich', 'su'),        # Historical references do not indicate new incidents.
    ('nhac', 'den'),       # A mention by itself is neutral.
    ('noi', 'den'),
    ('de', 'cap'),
))
# Review and repair exceptions apply only to error nouns.
# A failure verb can describe an actual failed check or repair.
# Keep the signal in these cases.
ACTION_REVIEW_PAIRS = frozenset((
    ('ra', 'soat'),
    ('kiem', 'tra'),
    ('sua', 'lai'),
))
ERROR_NOUNS = frozenset(('lỗi', 'loi'))


def _clause_starts(clauses):
    starts, current, last = {}, None, 0
    for position, clause in enumerate(clauses):
        if clause != current:
            current, last = clause, position
            starts[clause] = position
    return starts


def _review_before(tokens, folded, clauses, index, token=None):
    """Exclude only explicitly neutral mentions in the same clause. Retain failure verbs and independent incidents elsewhere.    """
    same_clause = lambda offset: (index >= offset
                                  and clauses[index - offset] == clauses[index])
    if same_clause(2) and (folded[index - 2], folded[index - 1]) in REVIEW_PAIRS:
        return True
    if token in ERROR_NOUNS:
        if same_clause(1) and folded[index - 1] == 'sua':
            return True
        if (same_clause(2)
                and (folded[index - 2], folded[index - 1]) in ACTION_REVIEW_PAIRS):
            return True
    # Learning from a previous failure does not imply another failure.
    if same_clause(1) and folded[index - 1] == 'tu':
        start = _clause_starts(clauses)[clauses[index]]
        window = folded[max(start, index - 4):index]
        if any(word in ('bai', 'hoc') for word in window):
            return True
    return False


def failure_terms(text):
    """Return evidence of failures after removing negations, generic reminders and accent ambiguities.    """
    tokens, clauses, clause = [], [], 0
    for part in CLAUSE_SPLIT_RE.split(str(text or '')):
        if not part:
            continue
        if CLAUSE_BREAK_RE.fullmatch(part):
            clause += 1
            continue
        for token in _tokens(part):
            tokens.append(token)
            clauses.append(clause)
    folded = [fold(token) for token in tokens]
    found = set()
    for index, token in enumerate(tokens):
        if token not in FAIL_TOKENS or _negated(folded, index):
            continue
        if (_neutral_before(tokens, folded, clauses, index)
                or _review_before(tokens, folded, clauses, index, token)):
            continue
        found.add(token)
    for index in range(len(folded) - 1):
        if (folded[index] == 'that' and folded[index + 1] == 'bai'
                and clauses[index + 1] == clauses[index]):
            if (not _negated(folded, index)
                    and not _neutral_before(tokens, folded, clauses, index)
                    and not _review_before(tokens, folded, clauses, index,
                                           'thất bại')):
                found.add('thất bại')
    return sorted(found)


def failure_signal(text):
    labels = failure_labels(text)
    terms = failure_terms(text)
    return {'labels': labels, 'terms': terms, 'any': bool(labels or terms),
            'label_only': bool(labels)}


# Load trusted code beside this script, never from --root

def _load(name, folder=None):
    """Return the verified sibling module and its availability status."""
    folder = Path(folder) if folder else SCRIPT.parent
    path = folder / name
    try:
        if path.is_symlink() or _junction(path) or not path.is_file():
            return None, 'missing'
    except OSError:
        return None, 'missing'
    real_dir = os.path.normcase(os.path.realpath(folder))
    if os.path.normcase(os.path.dirname(os.path.realpath(path))) != real_dir:
        return None, 'missing'
    try:
        spec = importlib.util.spec_from_file_location('_growth_' + path.stem, path)
        if spec is None or spec.loader is None:
            return None, 'error'
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module, 'ok'
    except Exception:
        return None, 'error'


# One-line reminders for the ledger

def _review_notice(row):
    if isinstance(row, dict) and row.get("status") == "done":
        return "Completed. Check evolution.py for improvements even on success. Do not act without authorization."
    return ""


def notice(row, root=None):
    """Return a short reminder on activation or completion without exposing private content or approving work."""
    try:
        row = row if isinstance(row, dict) else {}
        if str(row.get('status', '')) == 'done':
            return _done_notice(row, root) + ' ' + _review_notice(row)
        return _early_notice(row, root)
    except Exception:
        return 'growth: alert data unavailable. No approval granted.'


def _early_notice(row, root):
    root = Path(root) if root else DEFAULT_ROOT
    text = ' '.join(_values(row.get('goal')) + _values(row.get('links')))
    hits = match_situations(text, root)
    if not hits:
        return _short('early warning: goal and links provide insufficient context. '
                      'Check the workspace lesson rules and describe the task. '
                      'No approval granted.')
    parts, labels = [], set()
    for hit in hits[:2]:
        source = lesson_source(root, hit['slug'])
        label = hit['label'] if hit['label'] not in labels else 'same group'
        labels.add(hit['label'])
        if source['active']:
            parts.append('%s → %s (%s)' % (label, hit['slug'], source['path']))
        else:
            parts.append('%s → %s (source missing or invalid: %s. '
                         'Do not use as guidance.)' % (label, hit['slug'], source['path']))
    return _short('early warning: ' + '; '.join(parts) + '. Read the lesson first. No approval granted.')


def _done_notice(row, root):
    root = Path(root) if root else DEFAULT_ROOT
    signal = failure_signal(row.get('evidence'))
    if signal['labels']:
        return _short('failure signal: %s. Review the related lesson before repeating. '
                      'STOP after two failures with the same method (preflight). No approval granted.'
                      % ', '.join('fail:' + slug for slug in signal['labels']))
    if signal['terms']:
        return _short('Review the evidence. It mentions an error (%s) without a '
                      'fail:SLUG label. Verify before drawing a conclusion. '
                      'No approval granted.' % ', '.join(signal['terms']))
    slug = lesson_slug(row.get('lesson'))
    if slug:
        source = lesson_source(root, slug)
        if source['active']:
            return _short('Reuse candidate: consider applying %s again. '
                          'No approval granted.' % source['path'])
        if source['present']:
            return _short('Lesson %s is invalid (%s). Do not rely on it. '
                          'Derive a new lesson. No approval granted.' % (slug, source['reason']))
        return _short('Missing source: %s is unavailable. Do not rely on it. '
                      'No approval granted.' % source['path'])
    return _short('routine/uncertain: no failure or lesson identified. '
                  'For repeated work, record none: routine. No approval granted.')


# ─── preflight ─────────────────────────────────────────────────────────────

def _broken_events(invalid, task):
    """Invalid entries for this task or the whole event directory make counts unreliable."""
    hits = []
    for item in invalid or ():
        name = str((item or {}).get('file') or '')
        parts = [part for part in name.split('/') if part]
        if name == 'work/events' or (len(parts) == 3 and DAY_RE.fullmatch(parts[-1])):
            hits.append(name)
        elif parts and (parts[-1] == task or parts[-1].startswith(task + '.')):
            hits.append(name)
    return hits


def _count_fails(root, task, method, folder=None):
    """Count revisions for a task and method. Return readable failures for STOP even when gaps make the full count unreliable.    """
    if not (task and method):
        return 0, False, 'Missing --task or --method. Cannot count checkpoints.', []
    if not SLUG_RE.fullmatch(str(task)) or not SLUG_RE.fullmatch(str(method)):
        return 0, False, 'Invalid task or method slug. Cannot count checkpoints.', []
    learning, _state = _load('learning.py', folder)
    if learning is None:
        return 0, False, 'Trusted sibling learning.py unavailable. Cannot count checkpoints.', []
    try:
        events, invalid = learning.scan_events(Path(root))
    except Exception:
        return 0, False, 'learning.scan_events failed. Cannot count checkpoints.', []
    # Only group_tasks checks that revisions form a continuous chain.
    # A gap between activation and a failure must keep the count uncertain.
    # Otherwise a missing revision could incorrectly produce REVIEW.
    breaker = getattr(learning, 'group_tasks', None)
    if not callable(breaker):
        return 0, False, 'learning.py lacks group_tasks. Cannot check continuity.', []
    try:
        breaker(events, invalid)
    except Exception:
        return 0, False, 'learning.group_tasks failed. Cannot count checkpoints.', []
    if not any(name == task for name, _revision in events):
        return 0, False, 'Task %s missing from the ledger. Count unavailable.' % task, []
    revisions = sorted({revision for (name, revision), event in events.items()
                        if name == task
                        and method in failure_labels(event.get('evidence'))})
    broken = _broken_events(invalid, task)
    if broken:
        return len(revisions), False, (
            'Broken history (%d invalid entries). Counts are incomplete and safety is unknown.'
            % len(broken)), revisions
    if not revisions:
        return 0, False, ('No fail:%s label for task %s. Count unavailable.'
                          % (method, task)), []
    return len(revisions), True, '', revisions


def preflight(root, query='', attempts=0, task=None, method=None, folder=None):
    """Stop after two failures with the same method. UNKNOWN does not imply safety."""
    root = Path(root)
    declared = max(int(attempts or 0), 0)
    counted, counted_ok, note, revisions = _count_fails(root, task, method, folder)
    total = max(declared, counted)
    situations, sources = match_situations(query, root), []
    for hit in situations:
        source = lesson_source(root, hit['slug'])
        sources.append(dict(hit, source=source['path'], present=source['present'],
                            active=source['active'], reason=source['reason']))
    if total >= 2:
        status = 'STOP'
    elif total == 1 and counted_ok:
        status = 'REVIEW'
    elif task or method or declared:
        # Never downgrade an unreliable count or broken history to REVIEW.
        status = 'UNKNOWN'
    elif situations:
        status = 'REVIEW'
    else:
        status = 'UNKNOWN'
    where = ''
    if task or method:
        where = ' (task %s, method %s)' % (task or '-', method or '-')
    if status == 'STOP':
        action = ('STOP: %d failures using the same method%s. Do not repeat unchanged. '
                  'Change the method or stop and notify the reviewer.' % (total, where))
    elif status == 'REVIEW':
        action = ('REVIEW: below the STOP threshold. Read the source lesson and check '
                  'assumptions before acting. Record the method for future counts.')
    else:
        action = ('UNKNOWN: insufficient evidence to match the description or count '
                  'the events. Do not assume safety.')
    notes = [note] if note else []
    if counted_ok:
        notes.append('Ledger count: %d revisions with fail:%s for task %s (%s)'
                     % (counted, method, task,
                        ','.join(str(rev) for rev in revisions) or '-'))
    elif counted:
        notes.append('Found %d revisions with fail:%s but the ledger is unreliable: '
                     'inconclusive' % (counted, method))
    return {'mode': 'preflight', 'root': str(root), 'query': str(query or ''),
            'status': status, 'attempts': total, 'declared': declared,
            'counted': counted, 'counted_ok': counted_ok,
            'counted_revisions': revisions, 'task': task, 'method': method,
            'situations': sources, 'action': action, 'notes': notes,
            'safe': False,
            'limits': ['Preflight only counts fail:SLUG labels in the evidence for this '
                       'task and method. It does not infer causes.',
                       'No approval granted. UNKNOWN does not imply safety.']}


# ─── audit ─────────────────────────────────────────────────────────────────

def _lesson_value(root, learning, task, revision):
    """Read one checkpoint lesson field after validation by the learning scanner. Return the value or an error.    """
    pattern = getattr(learning, 'EVENT_RE', None)
    safe = getattr(learning, '_safe', None)
    reader = getattr(learning, '_read_json', None)
    if not (pattern and safe and reader):
        return None, 'Missing checkpoint reader in learning.py'
    root = Path(root)
    folder = root / 'work' / 'events'
    matches = []
    try:
        for day in sorted(folder.iterdir()):
            if not DAY_RE.fullmatch(day.name) or not day.is_dir():
                continue
            for path in sorted(day.iterdir()):
                found = pattern.fullmatch(path.name)
                if (found is None or found.group('task') != task
                        or int(found.group('rev')) != revision):
                    continue
                if path.is_symlink() or not path.is_file() or not safe(root, path):
                    continue
                matches.append(path)
    except OSError:
        return None, 'Cannot read event directory'
    if len(matches) != 1:
        return None, 'Could not locate exactly one checkpoint file'
    try:
        row = reader(matches[0])
    except Exception:
        return None, 'Cannot read checkpoint file'
    if not isinstance(row, dict):
        return None, 'Checkpoint must be an object'
    value = row.get('lesson')
    return (value if isinstance(value, str) else None), ''


def _pending_payload(root, item, events, learning, method=None):
    task = item['id']
    revisions = sorted({int(rev) for rev in item['revisions']})
    evidence = {rev: str((events.get((task, rev)) or {}).get('evidence') or '')
                for rev in revisions}
    labels = {rev: failure_labels(text) for rev, text in evidence.items()}
    if method:
        labels = {rev: [slug for slug in slugs if slug == method]
                  for rev, slugs in labels.items()}
    failed = {rev: slugs for rev, slugs in labels.items() if slugs}
    counts = {}
    for slugs in failed.values():
        for slug in slugs:
            counts[slug] = counts.get(slug, 0) + 1
    repeated = sorted(slug for slug, number in counts.items() if number >= 2)
    term_map = {rev: failure_terms(text) for rev, text in evidence.items()}
    term_revisions = sorted(rev for rev, found in term_map.items() if found)
    terms = sorted({term for found in term_map.values() for term in found})
    routine = (not failed and not terms and len(revisions) >= 2
               and len({fold(text) for text in evidence.values()}) == 1
               and bool(fold(evidence[revisions[-1]])))
    too_short = (not failed and not terms
                 and sum(len(fold(text)) for text in evidence.values()) < 12)

    lesson_raw, lesson_problem = (None, '')
    if revisions:
        lesson_raw, lesson_problem = _lesson_value(root, learning, task, revisions[-1])
    slug = lesson_slug(lesson_raw) if lesson_raw else ''
    none_reason = bool(lesson_raw) and fold(lesson_raw).startswith('none')

    source = lesson_source(root, slug) if slug else None
    signals, reasons = [], []
    signal_revisions = []
    if repeated:
        signals.append('repeat-fail')
        priority = 0
        signal_revisions = sorted(rev for rev, slugs in failed.items()
                                  if repeated[0] in slugs)
        reasons.append('Same fail:%s label in %d checkpoints'
                       % (repeated[0], counts[repeated[0]]))
        action = ('STOP on recurrence: fail:%s appears in %d checkpoints. Change the approach. '
                  'Avoid an identical retry. Run preflight --task %s --method %s.'
                  % (repeated[0], counts[repeated[0]], task, repeated[0]))
    elif failed:
        signals.append('failure')
        priority = 1
        signal_revisions = sorted(failed)
        reasons.append('Found fail:%s in %d checkpoints' % (sorted(counts)[0], len(failed)))
        action = ('Run preflight --task %s --method %s. Read the related lesson '
                  'before retrying.' % (task, sorted(counts)[0]))
    elif terms:
        signals.append('failure-word')
        priority = 2
        signal_revisions = term_revisions
        reasons.append('Error terms in %d checkpoints warrant review '
                       'but do not establish a failure.' % len(term_revisions))
        action = ('Compare the error terms with measured evidence before deciding. '
                  'If a failure is confirmed, record fail:SLUG.')
    elif slug:
        priority = 3
        if source['active']:
            signals.append('reuse')
            reasons.append('Current lesson available: %s' % slug)
            action = 'Reuse %s or derive a new lesson if it is no longer applicable.' % source['path']
        else:
            signals.append('lesson-invalid')
            reasons.append('Lesson %s unusable: %s' % (slug, source['reason']))
            action = 'Derive a new lesson for %s. Ignore stale or invalid versions.' % task
    elif none_reason:
        signals.append('routine')
        priority = 5
        reasons.append('lesson none: routine reason recorded (details omitted)')
        action = 'For repeated tasks, record lesson none: routine. No new lesson needed.'
    elif lesson_raw and not none_reason:
        signals.append('lesson-invalid')
        priority = 3
        reasons.append('Unreadable lesson reference. Do not rely on it.')
        action = 'Record none: routine or brain/lessons/<name>.md.'
    elif routine:
        signals.append('routine')
        priority = 5
        reasons.append('Repeated evidence across checkpoints (routine)')
        action = 'For repeated tasks, record lesson none: routine. No new lesson needed.'
    elif too_short:
        signals.append('missing-data')
        priority = 6
        reasons.append('Evidence too short for review')
        action = ('Add measurable evidence such as a result or fail:SLUG, then review. '
                  'Insufficient data for now.')
    elif lesson_problem:
        signals.append('missing-data')
        priority = 6
        reasons.append('Cannot read lesson metadata: %s' % lesson_problem)
        action = 'Check the record before review. Insufficient data.'
    else:
        signals.append('lesson-missing')
        priority = 4
        reasons.append('Completed without a lesson field (missing metadata)')
        action = 'Extract a lesson for %s with ledger save --lesson and submit for review.' % task
    if routine and 'routine' not in signals:
        signals.append('routine')
    if too_short and 'missing-data' not in signals:
        signals.append('missing-data')
    return {'id': task, 'revision': item['revision'], 'status': item.get('status', ''),
            'evidence_revisions': revisions, 'fail_revisions': sorted(failed),
            'fail_labels': sorted(counts), 'signal_revisions': signal_revisions,
            'method_match': (not method) or bool(failed),
            'signals': sorted(set(signals)), 'priority': priority,
            'reasons': reasons, 'action': action, 'lesson': slug or None,
            'source': source['path'] if slug else None,
            'lesson_active': bool(source and source['active'])}


def _filter_pending(pending, task, method, tasks, events):
    """Filter by task and method while retaining original counts and missing items."""
    info = {'task': task, 'method': method, 'pending_before': len(pending),
            'after_task': len(pending), 'shown': 0, 'excluded': [],
            'ok': True, 'problems': []}
    rows = pending
    if task is not None:
        if not SLUG_RE.fullmatch(str(task)):
            info['problems'].append('Invalid --task slug: %s' % task)
        elif task not in tasks:
            info['problems'].append('No events for --task %s' % task)
        rows = [row for row in rows if row['id'] == task]
    info['after_task'] = len(rows)
    if method is not None:
        if not SLUG_RE.fullmatch(str(method)):
            info['problems'].append('Invalid --method slug: %s' % method)
        else:
            seen = set()
            for _key, event in events.items():
                seen.update(failure_labels(event.get('evidence')))
            if method not in seen:
                info['problems'].append('No fail:%s label found in events'
                                        % method)
        kept = []
        for row in rows:
            if not row['method_match']:
                info['excluded'].append(row['id'])
                continue
            kept.append(row)
        rows = kept
    info['excluded'] = sorted(info['excluded'])
    info['shown'] = len(rows)
    info['ok'] = not info['problems']
    return rows, info


def _empty_measurement():
    return {'raw': {'before_pass': 0, 'before_total': 0,
                    'after_pass': 0, 'after_total': 0},
            'not_progress': True, 'progress_claim': False,
            'comparable': 0, 'cautious': 0, 'after_known': 0,
            'measured': 0, 'unmeasured': 0, 'unmeasured_lessons': 0,
            'insufficient_sample': 0, 'recidivism': 0, 'regressions': 0,
            'drills': 0}


AUDIT_LIMITS = (
    'Correlation alone cannot establish cause. Rankings are for review.',
    'Report labels, revisions and actions only. Omit evidence, goal and lesson bodies.',
    'Audit and preflight cannot approve work or close queues. Backlog alone '
    'does not fail strict checks.',
    'Do not aggregate passes across different criteria. Compare each '
    'criterion only with samples both before and after.',
)


def _failed_report(root, task, method):
    """Return valid output with strict failure if an unexpected error interrupts the audit."""
    return {'mode': 'audit', 'root': str(root),
            'modules': {'learning': 'error', 'behavior': 'error'},
            'counts': {'tasks': 0, 'done': 0, 'pending': 0, 'ranked': 0,
                       'backlog': 0, 'invalid': 0, 'events': 0},
            'pending': [], 'backlog': [], 'criteria': [],
            'measurement': _empty_measurement(), 'unmeasured_lessons': [],
            'invalid': [],
            'filter': {'task': task, 'method': method, 'pending_before': 0,
                       'after_task': 0, 'shown': 0, 'excluded': [], 'ok': False,
                       'problems': ['Unexpected audit error']},
            'warnings': ['Unexpected audit error. Report unavailable and strict checks failed.'],
            'strict_fail': True, 'limits': list(AUDIT_LIMITS)}


def audit(root, task=None, method=None, folder=None):
    """Rank all pending items and count field criteria without changes or approvals."""
    root = Path(root)
    learning, learning_state = _load('learning.py', folder)
    behavior, behavior_state = _load('behavior.py', folder)
    invalid, warnings = [], []
    limits = list(AUDIT_LIMITS)
    counts = {'tasks': 0, 'done': 0, 'pending': 0, 'ranked': 0, 'backlog': 0,
              'invalid': 0, 'events': 0}
    pending, events, tasks = [], {}, {}
    learning_error = behavior_error = False
    if learning is None:
        warnings.append('Trusted learning.py missing. Cannot build the queue.')
        learning_error = True
    else:
        base = None
        try:
            base = learning.audit(root)
        except Exception:
            warnings.append('learning.audit failed. Cannot build the queue.')
            learning_error = True
        try:
            found_events, found_invalid = learning.scan_events(root)
        except Exception:
            warnings.append('learning.scan_events failed. Cannot read checkpoints.')
            learning_error = True
        else:
            events = found_events
            try:
                tasks = learning.group_tasks(events, found_invalid)
            except Exception:
                tasks = {}
                warnings.append('learning.group_tasks failed. Cannot group checkpoints.')
                learning_error = True
            else:
                invalid.extend(found_invalid)
        if not base:
            if not learning_error:
                warnings.append('learning.audit returned no data. Empty audit.')
            learning_error = True
        else:
            counts['tasks'] = base['counts']['tasks']
            counts['done'] = base['counts']['done']
            invalid.extend(base['invalid'])
            for item in base['pending']:
                pending.append(_pending_payload(root, item, events, learning, method))
    rows, filter_info = _filter_pending(pending, task, method, tasks, events)
    rows.sort(key=lambda row: (row['priority'], row['id']))

    counts['pending'] = len(rows)
    counts['ranked'] = len(rows)
    counts['backlog'] = sum(1 for row in rows if row['priority'] >= BACKLOG_PRIORITY)
    counts['events'] = len(events)
    if learning is not None and not events:
        warnings.append('No actual events in work/events. Empty audit, '
                        'strict checks failed')
    for problem in filter_info['problems']:
        warnings.append('Filter: ' + problem)

    criteria, drills, latest_fail = [], 0, False
    after_known = 0
    unmeasured_lessons = []
    if behavior is None:
        warnings.append('Trusted behavior.py missing. Field criteria unavailable.')
        behavior_error = True
    else:
        report = None
        try:
            report = behavior.audit(root)
        except Exception:
            warnings.append('behavior.audit failed. Behavior metrics are unreliable.')
            behavior_error = True
        if not report:
            if not behavior_error:
                warnings.append('behavior.audit returned no data. No measurements available.')
            behavior_error = True
        else:
            invalid.extend(report.get('invalid') or [])
            drills = len(report.get('drills') or [])
            after_known = report.get('after_known', 0)
            unmeasured_lessons = list(report.get('unmeasured_lessons') or [])
            for row in report.get('criteria') or []:
                total_after = row['after']['total']
                comparable = row['before']['total'] > 0 and total_after > 0
                cautious = (comparable and row['before']['total'] >= MIN_SAMPLE
                            and total_after >= MIN_SAMPLE)
                criteria.append({
                    'lesson': row['lesson'], 'criterion': row['criterion'],
                    'before': row['before'], 'after': row['after'],
                    'delta_pp': row['delta_pp'] if comparable else None,
                    'comparable': comparable, 'cautious': cautious,
                    'recidivism': row['recidivism'],
                    'regressions': row['regressions'], 'latest': row['latest'],
                    'warning': row['warning'],
                    'measured': total_after > 0,
                    'sample_ok': total_after >= MIN_SAMPLE,
                    'insufficient_sample': total_after < MIN_SAMPLE,
                    'tasks': row.get('tasks') or []})
                latest_fail = latest_fail or bool(row['warning'])
            for warning in report.get('warnings') or []:
                warnings.append('behavior: ' + warning)

    unique_invalid, seen_invalid = [], set()
    for item in invalid:
        key = (str(item.get('file', '')), str(item.get('reason', '')))
        if key in seen_invalid:
            continue
        seen_invalid.add(key)
        unique_invalid.append(item)

    measured = sum(1 for row in criteria if row['measured'])
    measurement = {
        'raw': {'before_pass': sum(row['before']['pass'] for row in criteria),
                'before_total': sum(row['before']['total'] for row in criteria),
                'after_pass': sum(row['after']['pass'] for row in criteria),
                'after_total': sum(row['after']['total'] for row in criteria)},
        'not_progress': True, 'progress_claim': False,
        'comparable': sum(1 for row in criteria if row['comparable']),
        'cautious': sum(1 for row in criteria if row['cautious']),
        'after_known': after_known, 'measured': measured,
        'unmeasured': len(criteria) - measured,
        'unmeasured_lessons': len(unmeasured_lessons),
        'insufficient_sample': sum(1 for row in criteria if row['insufficient_sample']),
        'recidivism': sum(row['recidivism'] for row in criteria),
        'regressions': sum(row['regressions'] for row in criteria),
        'drills': drills,
    }
    counts['invalid'] = len(unique_invalid)
    strict_fail = bool(unique_invalid or learning is None or behavior is None
                       or learning_error or behavior_error or not events
                       or not filter_info['ok'] or latest_fail)
    return {'mode': 'audit', 'root': str(root),
            'modules': {'learning': learning_state, 'behavior': behavior_state},
            'counts': counts, 'pending': rows,
            'backlog': [row['id'] for row in rows
                        if row['priority'] >= BACKLOG_PRIORITY],
            'criteria': criteria, 'measurement': measurement,
            'filter': filter_info,
            'unmeasured_lessons': unmeasured_lessons,
            'invalid': unique_invalid,
            'warnings': warnings, 'strict_fail': strict_fail, 'limits': limits}


# Report formatting

def render(report):
    if report.get('mode') == 'preflight':
        return _render_preflight(report)
    counts, modules = report['counts'], report['modules']
    lines = ['Growth · %s' % report['root'],
             'Pending %d (ranked %d · backlog %d) · invalid %d · checkpoints %d · '
             'module learning=%s behavior=%s'
             % (counts['pending'], counts['ranked'], counts['backlog'],
                counts['invalid'], counts.get('events', 0),
                modules['learning'], modules['behavior'])]
    info = report.get('filter') or {}
    if info.get('task') or info.get('method') or info.get('pending_before') != counts['pending']:
        lines.append('Filter: total %d → after --task %d → visible %d (excluded %d) · ok=%s'
                     % (info.get('pending_before', 0), info.get('after_task', 0),
                        info.get('shown', 0), len(info.get('excluded') or []),
                        'yes' if info.get('ok') else 'NO'))
    for index, row in enumerate(report['pending'][:12], 1):
        revs = ','.join(str(rev) for rev in row['signal_revisions']) or '-'
        lines.append('  %d. %s rev %d · signal at rev %s · %s'
                     % (index, row['id'], row['revision'], revs, row['signals'][0]))
        lines.append('     → ' + row['action'])
    if len(report['pending']) > 12:
        lines.append('  … %d more (see --json)' % (len(report['pending']) - 12))
    measure = report['measurement']
    lines.append('Behavior criteria: %d · measured %d · unmeasured %d · insufficient samples %d · '
                 'comparable with caution %d/%d · recurrences %d · drills %d '
                 '(no combined progress score)'
                 % (len(report['criteria']), measure['measured'],
                    measure['unmeasured'], measure['insufficient_sample'],
                    measure['comparable'], measure['cautious'],
                    measure['recidivism'], measure['drills']))
    for row in report['criteria']:
        tail = ''
        if not row['comparable']:
            tail += ' · MISSING COMPARISON SAMPLE'
        if row['insufficient_sample']:
            tail += ' · SMALL SAMPLE'
        if row['warning']:
            tail += ' · LATEST FAILURE'
        lines.append('  · %s/%s: before %d/%d → after %d/%d%s'
                     % (row['lesson'], row['criterion'], row['before']['pass'],
                        row['before']['total'], row['after']['pass'],
                        row['after']['total'], tail))
    for warning in report['warnings']:
        lines.append('  ! ' + warning)
    for item in report['invalid'][:6]:
        lines.append('  ! INVALID %s: %s' % (item.get('file', '?'), item.get('reason', '')))
    lines.append('Conclusion: ' + ('DATA OR BEHAVIOR REVIEW REQUIRED (strict)'
                                 if report['strict_fail']
                                 else 'No data errors or latest failures'))
    lines.append('Limits: ' + report['limits'][0])
    return '\n'.join(lines)


def _render_preflight(report):
    lines = ['preflight · %s' % report['root'],
             '%s · same-method failures %d (reported %d · recorded %d%s) · task %s · method %s'
             % (report['status'], report['attempts'], report['declared'],
                report['counted'], '' if report['counted_ok'] else ' COUNT UNAVAILABLE',
                report['task'] or '-', report['method'] or '-')]
    for item in report['situations']:
        tail = 'valid source' if item['active'] else \
            'Source missing or invalid. Do not use as guidance.'
        lines.append('  · %s → %s (%s; %s)'
                     % (item['label'], item['slug'], item['source'], tail))
    for note in report['notes']:
        lines.append('  ! ' + note)
    lines.append('Action: ' + report['action'])
    lines.append('Preflight grants no approval. UNKNOWN does not imply safety.')
    return '\n'.join(lines)


# ─── CLI ───────────────────────────────────────────────────────────────────

def resolve_root(value):
    root = Path(value).expanduser() if value else DEFAULT_ROOT
    if not root.is_absolute():
        root = Path(os.path.abspath(str(Path.cwd() / root)))
    if root.is_symlink() or _junction(root) or _redirected(root):
        raise SystemExit('refuse: %s is redirected. Access denied.' % root)
    if root.resolve() != root:
        raise SystemExit('refuse: %s is not canonical. Access denied.' % root)
    if not root.is_dir():
        raise SystemExit('refuse: workspace directory missing: %s' % root)
    return root


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog='growth.py',
        description='Early warnings and growth audit (read-only, no approval).')
    parser.add_argument('--root', help='Workspace root (two levels above this directory by default)')
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--strict', action='store_true',
                        help='Exit nonzero for data errors, missing modules, no '
                             'real records, unreliable filter counts, a latest failure '
                             'or UNKNOWN preflight status')
    parser.add_argument('--preflight', metavar='QUERY',
                        help='Describe the planned work for preflight (STOP exits with code 2)')
    parser.add_argument('--attempts', type=int, default=0,
                        help='Previous failures with the same method (default 0)')
    parser.add_argument('--task', metavar='ID')
    parser.add_argument('--method', metavar='ID')
    args = parser.parse_args(argv)
    if args.attempts < 0:
        parser.error('--attempts must be at least 0')
    root = resolve_root(args.root)
    if args.preflight is not None:
        report = preflight(root, args.preflight, attempts=args.attempts,
                           task=args.task, method=args.method)
        print(json.dumps(report, ensure_ascii=False, indent=2) if args.json
              else render(report))
        if report['status'] == 'STOP':
            return 2
        if args.strict and report['status'] == 'UNKNOWN':
            return 1
        return 0
    try:
        report = audit(root, task=args.task, method=args.method)
    except Exception:
        report = _failed_report(root, args.task, args.method)
    print(json.dumps(report, ensure_ascii=False, indent=2) if args.json
          else render(report))
    return 1 if (args.strict and report['strict_fail']) else 0


if __name__ == '__main__':
    for stream in (sys.stdout, sys.stderr):
        getattr(stream, 'reconfigure')(encoding='utf-8')
    try:
        sys.exit(main())
    except BrokenPipeError:
        sys.exit(0)
    except GrowthError as exc:
        sys.exit(str(exc))
