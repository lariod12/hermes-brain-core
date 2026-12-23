"""OpenCode: local recall before a turn and review-only handoff after tool use."""
import importlib.util
import json
import os
import re
import runpy
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
context = runpy.run_path(str(HERE / 'context.py'))
brain = runpy.run_path(str(HERE.parent / 'continuity' / 'brain.py'))
SLUG = re.compile(r'[a-z0-9]+(?:-[a-z0-9]+)*')
COUNTERS = ('success', 'failed', 'checks', 'changes', 'checked_after_change')


def _load_working():
    path = HERE.parent / 'continuity' / 'working.py'
    try:
        if not path.is_file() or path.is_symlink():
            return None
        spec = importlib.util.spec_from_file_location('_assistant_working', path.resolve(strict=True))
        if spec is None or spec.loader is None:
            return None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        return None


def _read_working_note(root, task):
    mod = _load_working()
    if mod is None or not task:
        return ''
    try:
        rec = mod.load_task(Path(root).resolve(strict=True), task, allow_last=False)
        if not rec:
            return ''
        parts = [f"rev={rec.get('rev', 1)} ({rec.get('status', 'in_progress')})"]
        if rec.get('open_state'):
            parts.append(compact(rec['open_state'], 120))
        if rec.get('next_step'):
            parts.append('Next: ' + compact(rec['next_step'], 100))
        return ' · '.join(parts)
    except Exception:
        return ''


def _sync_working(root, record, counts, outcome, next_step):
    mod = _load_working()
    if mod is None:
        return
    try:
        task = record.get('task') or ''
        if not task and not any(counts.values()) and outcome == 'succeeded':
            return
        tid = task if task else '_last-opencode'
        status = 'interrupted' if outcome in ('failed', 'interrupted') else 'in_progress'
        summary = (f"OpenCode {outcome}: ok={counts['success']} fail={counts['failed']} "
                   f"edit={counts['changes']} check={counts['checks']}")
        mod.save_task(
            Path(root).resolve(strict=True),
            tid,
            status=status,
            agent='opencode',
            open_state=summary,
            next_step=next_step,
            allow_last=True,
        )
    except Exception:
        pass


def call(op, query='', **kwargs):
    return json.loads(brain['dispatch'](op, query=query, root=ROOT, **kwargs))


def compact(value, size):
    text = ' '.join(context['redact'](value).split())
    return text if len(text) <= size else text[:size - 1] + '…'


def focus(message):
    """Prefer a quoted search or exact task id to a project mentioned in passing."""
    folded = context['_fold'](message)
    quoted = re.search(r'["`“]([^"”`\n]{3,90})["`”]', message)
    if quoted:
        return quoted[1]
    if SLUG.fullmatch(message.lower()):
        return message.lower()
    projects = ROOT / 'brain' / 'projects'
    names = sorted((p.stem for p in projects.glob('*.md') if SLUG.fullmatch(p.stem)),
                   key=len, reverse=True)
    for name in names:
        if context['_fold'](name) in folded:
            return name
    if folded.startswith((' tiep tuc ', ' lam tiep ', ' resume ')):
        return re.sub(r'^(tiep tuc|lam tiep|resume) ', '', folded.strip())
    return message


def prepare(data):
    message = compact(data.get('prompt', ''), 500)
    directory = compact(data.get('directory', ''), 90)
    lines = context['_recommendations'](message)
    folded = context['_fold'](message).strip()
    follow = folded in ('ok', 'tiep tuc', 'lam tiep', 'resume', 'ok lam di', 'lam di')
    previous = data.get('previous', '')
    query = focus(message)
    if follow:
        query = previous if SLUG.fullmatch(previous) else directory
    if query.lower() in ('working', 'admin', 'hello', 'hi', 'xin chào'):
        query = ''
    notes = call('recall', query, limit=3) if query else {}
    rows = notes.get('results', [])
    if not rows and query and directory and query != directory and not follow and directory.lower() not in ('working', 'admin'):
        rows = call('recall', directory, limit=3).get('results', [])
    # Only pass references and short, redacted public fields, never the raw prompt.
    task, revision = '', 0
    matches = [r for r in rows if r.get('kind') == 'work']
    if len(matches) > 1:
        lines.append('Multiple tasks match. Identify the task ID before continuing.')
    for row in rows:
        if row.get('kind') == 'work':
            if len(matches) == 1:
                task = row['task']
                revision = row['revision']
            lines.append('Checkpoint: ' + compact(row['snippet'], 220))
        elif row.get('path', '').startswith('brain/'):
            lines.append(f"{row['path']}:{row['line']} " + compact(row['snippet'], 140))
    if task:
        draft = latest_draft(ROOT, task, revision)
        if draft:
            lines.append('Unapproved local draft: ' + draft)
        working_note = _read_working_note(ROOT, task)
        if working_note:
            lines.append('Work in progress (work/working): ' + working_note)
    experience = ''
    if re.search(r'\b(loi|retry|timeout|kinh nghiem|bai hoc|rui ro|deploy|release|migration|su co|that bai)\b', folded):
        topic = re.sub(r'\b(kiem tra|hay|giup|toi|ban|vui long|cho minh)\b', ' ',
                       context['_fold'](message)).strip()
        report = call('experience', topic, limit=1) if len(topic.split()) >= 2 else {}
        items = report.get('experience', {}).get('items', [])
        if items:
            item = items[0]
            experience = item.get('task', '')
            lines.append(f"Experience ({experience}, unapproved): " +
                         compact(item['action'], 160) + ' · Limits: ' + compact(item['limits'], 110))
        elif report.get('status') == 'error':
            lines.append('Could not verify experience. Check the source directly.')
    core = context['_read'](ROOT, 'brain/continuity/cognitive-core.md')
    if core:
        sections = [s for s in core.split('\n\n') if s.startswith(('Việc rõ,', 'Thử trên mẫu nhỏ,'))]
        lines.append('Reasoning guide: ' + compact(' '.join(sections), 650))
    notes = [r['path'][6:-3] for r in rows if r.get('path', '').startswith('brain/')
             and r['path'].endswith('.md')]
    return {'task': task, 'revision': revision, 'experience': experience, 'notes': notes,
            'text': 'For reference only. No grants. Check the sources and task record before acting.\n' +
                    '\n'.join(lines)}


def draft_dir(root, create=False):
    folder = root
    for part in ('work', 'local', 'opencode'):
        folder = folder / part
        if create:
            folder.mkdir(exist_ok=True)
        if folder.is_symlink() or getattr(folder, 'is_junction', lambda: False)() or folder.resolve() != folder:
            raise ValueError('unsafe draft directory')
    return folder


def records(root):
    cutoff = datetime.now(timezone.utc) - timedelta(days=30)
    for path in sorted(draft_dir(root).glob('*.json'), reverse=True):
        try:
            info = path.lstat()
            if path.is_symlink() or not path.is_file() or info.st_nlink != 1 or info.st_size > 4096:
                continue
            record = json.loads(path.read_text(encoding='utf8'))
            if (isinstance(record, dict) and record.get('approved') is False
                    and record.get('execution') != 'running'
                    and datetime.fromisoformat(record['time']) >= cutoff):
                yield record
        except (KeyError, TypeError, OSError, ValueError):
            continue


def next_action(outcome, counts):
    if counts['failed'] or outcome != 'succeeded':
        return 'Check the partial outcome and cause before retrying.'
    if counts['changes'] and not counts['checked_after_change']:
        return 'No check observed after the edit. Verify the result directly.'
    return 'Compare the result with the acceptance criteria before closing.'


def latest_draft(root, task, revision):
    try:
        for i, record in enumerate(records(root)):
            if i >= 80:
                break
            if record.get('task') == task and record.get('revision_seen') == revision:
                return next_action(record['execution'], record['tools'])
    except (KeyError, OSError, ValueError, TypeError):
        pass
    return ''


def report(root=ROOT):
    """Observed checks by suggestion exposure. No inference of adoption or causality."""
    groups = {key: {'edits': 0, 'checked': 0} for key in ('suggested', 'no_suggestion')}
    for record in records(root):
        tools = record.get('tools')
        if not isinstance(tools, dict) or not tools.get('changes'):
            continue
        group = groups['suggested' if record.get('experience') else 'no_suggestion']
        group['edits'] += 1
        group['checked'] += int(bool(tools.get('checked_after_change')))
    return groups


def save_activity(record, data, root):
    # One ephemeral random key per turn, unrelated to the OpenCode session ID.
    ident = data.get('turn') or (datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S%f-') + uuid4().hex)
    if not re.fullmatch(r'\d{17,20}-[a-f0-9]{32}', ident):
        raise ValueError('turn')
    record['notes'] = [s for s in data.get('notes', [])[:3] if isinstance(s, str)
                       and len(s) <= 150 and re.fullmatch(r'[a-z0-9-]+(?:/[a-z0-9-]+)*', s)]
    folder = draft_dir(root, create=True)
    destination = folder / (ident + '.json')
    tmp = folder / (uuid4().hex + '.tmp')
    with tmp.open('x', encoding='utf8') as stream:
        json.dump(record, stream, ensure_ascii=False, indent=2)
    try:
        os.replace(tmp, destination)
    finally:
        tmp.unlink(missing_ok=True)


def finish(data, root=ROOT):
    """Persist a schema of observations only. Never store chat, tool arguments or output."""
    outcome = data['outcome']
    if outcome not in ('running', 'succeeded', 'failed', 'interrupted'):
        raise ValueError('outcome')
    counts = {k: data.get(k, 0) for k in COUNTERS}
    if any(type(n) is not int or not 0 <= n <= 100000 for n in counts.values()):
        raise ValueError('counts')
    if not data.get('turn') and not any(counts.values()) and outcome == 'succeeded':
        return {'saved': False}
    record = {'approved': False, 'execution': outcome, 'tools': counts,
              'time': datetime.now(timezone.utc).isoformat()}
    for key in ('task', 'experience'):
        value = data.get(key, '')
        if value and len(value) <= 128 and SLUG.fullmatch(value):
            record[key] = value
    if 'task' in record and type(data.get('revision')) is int:
        record['revision_seen'] = data['revision']
    if outcome == 'running':
        save_activity(record, data, root)
        return {'saved': True}
    next_step = next_action(outcome, counts)
    record['next'] = next_step
    if counts['failed']:
        record['lesson_candidate'] = 'Compare the failure and retest before reusing the approach.'
    elif counts['changes'] and not counts['checked_after_change']:
        record['lesson_candidate'] = 'Verify the final edit and save evidence.'
    record['effect'] = 'unknown'
    save_activity(record, data, root)
    _sync_working(root, record, counts, outcome, next_step)
    return {'saved': True, 'next': next_step}


if __name__ == '__main__' and sys.argv[1:] == ['report']:
    print(json.dumps(report()))
elif __name__ == '__main__':
    data = json.load(sys.stdin)
    operation = {'prompt': prepare, 'stop': finish}[sys.argv[1]]
    if (sys.argv[1] == 'prompt' and 'observe_local' in context
            and os.environ.get('HERMES_BRAIN_DRAFTS') != '0'):
        context['observe_local'](ROOT, 'opencode', 'prompt', data)
    print(json.dumps(operation(data), ensure_ascii=False))
