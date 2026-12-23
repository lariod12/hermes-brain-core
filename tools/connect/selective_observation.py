"""Seven-day, opt-in local counters. No notes, prompts, IDs or grants."""
import datetime as dt
import json
from contextlib import closing
from pathlib import Path
import re
import runpy
import sqlite3
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
DURATION = 7 * 86400
DB = 'selective-observation.sqlite3'
ERROR = 'selective-observation.error'


def location(root):
    local = root / 'work' / 'local'
    if local.resolve(strict=True) != local:
        raise ValueError('unexpected local directory')
    path = local / DB
    for suffix in ('', '-journal', '-wal', '-shm'):
        item = local / (DB + suffix)
        if item.is_symlink() or (item.exists() and (not item.is_file() or
                item.resolve(strict=True) != item or item.stat().st_nlink != 1)):
            raise ValueError('unsafe observer path')
    return path


def connect(path, mode):
    return sqlite3.connect(path.as_uri() + '?mode=' + mode, uri=True, timeout=0.15)


def start(root, now):
    path = location(root)
    path.touch(exist_ok=False)
    with closing(connect(path, 'rw')) as db, db:
        db.execute('CREATE TABLE window(start INTEGER, stop INTEGER)')
        db.execute('INSERT INTO window VALUES(?,?)', (now, now + DURATION))
        db.execute('''CREATE TABLE totals(
            day INTEGER, app TEXT, source TEXT, label TEXT, signal TEXT, has_task INTEGER,
            n INTEGER, PRIMARY KEY(day, app, source, label, signal, has_task))''')
    return report(root, now)


def window(db):
    (start_at, stop_at), = db.execute('SELECT start, stop FROM window').fetchall()
    if type(start_at) is not int or stop_at != start_at + DURATION:
        raise ValueError('invalid observation window')
    return start_at, stop_at


def report(root, now):
    path = location(root)
    with closing(connect(path, 'ro')) as db:
        begin, end = window(db)
        db.row_factory = sqlite3.Row
        counts = [dict(row) for row in db.execute('SELECT * FROM totals ORDER BY day, app, source, label')]
    return dict(active=begin <= now < end,
                start=dt.datetime.fromtimestamp(begin).astimezone().isoformat(),
                stop=dt.datetime.fromtimestamp(end).astimezone().isoformat(),
                error_marker=(path.parent / ERROR).exists(), events=sum(r['n'] for r in counts),
                counts=counts)


def samples(app, event, data):
    if app == 'antigravity' and event == 'stop':
        yield 'user', data.get('lastUserInput') or data.get('prompt')
    if event == 'prompt' or (app == 'codex' and event == 'checkpoint'
                             and data.get('hook_event_name') == 'UserPromptSubmit'):
        yield 'user', data.get('prompt') or data.get('user_prompt')
    elif event == 'stop' or (app == 'opencode' and event == 'checkpoint'
                              and data.get('hook_event_name') == 'Stop'):
        yield 'assistant', next((data.get(k) for k in ('last_assistant_message', 'summary', 'text')
                                 if isinstance(data.get(k), str) and data[k].strip()), None)


def record(root, app, event, data, load_working, now=None):
    if app not in ('codex', 'antigravity', 'opencode'):
        return
    now = int(time.time()) if now is None else now
    with closing(connect(location(root), 'rw')) as db, db:
        begin, end = window(db)
        if not begin <= now < end:
            return
        module = root / 'tools' / 'continuity' / 'selective.py'
        if module.resolve(strict=True) != module:
            raise ValueError('unexpected classifier location')
        classify = runpy.run_path(str(module))['classify']
        task = data.get('task_id') or data.get('task')
        has_task = int(isinstance(task, str) and bool(re.fullmatch(r'[a-z0-9][a-z0-9-]{0,63}', task)))
        for source, text in samples(app, event, data):
            label, signal = 'missing', 'none'
            if isinstance(text, str) and text.strip():
                if len(text) > 2048:
                    label = 'oversize'
                else:
                    note = classify(text, source)
                    label = note.kind
                    if set(note.topics).intersection(note.limits):
                        signal = 'mixed_scope'
                # Compare with the existing extractor in memory. Do not retain any extracted values.
                if source == 'assistant' and app == 'codex' and len(text) <= 16000:
                    working = load_working(root)
                    if working is None:
                        signal = 'comparison_unavailable'
                    elif working.parse_handoff(text).get('decisions'):
                        signal = 'legacy_decision_candidate'
                elif source == 'assistant' and len(text) > 16000:
                    signal = 'comparison_skipped'
            db.execute('''INSERT INTO totals VALUES(?,?,?,?,?,?,1)
                ON CONFLICT(day,app,source,label,signal,has_task) DO UPDATE SET n=n+1''',
                       (1 + (now-begin)//86400, app, source, label, signal, has_task))


if __name__ == '__main__':
    if sys.argv[1:] == ['report']:
        output = report(ROOT, int(time.time()))
    elif sys.argv[1:] == ['start']:
        output = start(ROOT, int(time.time()))
    else:
        raise SystemExit('selective_observation.py report | start')
    print(json.dumps(output, ensure_ascii=False))
