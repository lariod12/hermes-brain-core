"""Print a local, metadata-only map. No Hermes or ledger imports."""
import getopt
import json
from pathlib import Path
import stat
import sys

ROOT = Path(__file__).resolve().parents[2]
PATHS = ('AGENTS.md', 'brain/index.md', 'brain/rules.md',
         'brain/continuity/index.md', 'brain/continuity/capabilities.md',
         'work/NOW.md', 'work/START.md', 'work/manual/', 'work/events/',
         'work/FORM.md', 'work/machines/')


def metadata(path, directory):
    info = path.lstat()
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    if not expected(info.st_mode) or (getattr(info, 'st_file_attributes', 0)
                                      & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise OSError('Unexpected path type')
    return info


def probe(name):
    path = ROOT
    try:
        for part in Path(name).parts[:-1]:
            path /= part
            metadata(path, True)
        target = ROOT / name
        metadata(target, name.endswith('/'))
        if name in ('work/manual/', 'work/events/'):
            return 'nonempty' if any(target.iterdir()) else 'empty'
    except FileNotFoundError:
        return 'missing'
    except OSError:
        return 'unknown'
    return 'present'


def cache_hint(paths):
    now, events = paths['work/NOW.md'], paths['work/events/']
    if now == 'missing':
        return 'now_missing'
    if 'unknown' in (now, events):
        return 'unverified'
    if events in ('missing', 'empty'):
        return 'no_events_seen'
    try:
        stamp = metadata(ROOT / 'work/NOW.md', False).st_mtime_ns
        seen = False
        for day in (ROOT / 'work/events').iterdir():
            metadata(day, True)
            for event in day.iterdir():
                if event.suffix == '.json':
                    seen = True
                    if metadata(event, False).st_mtime_ns > stamp:
                        return 'newer_event_mtime'
        return 'unverified' if seen else 'no_events_seen'
    except OSError:
        return 'unverified'


def declarations(args):
    names = ('client', 'model', 'role', 'capabilities')
    usage = ('start.py [--client NAME] [--model NAME] [--role coordinator|worker|unknown] '
             '[--capabilities NAME,NAME,...]')
    if args in (['-h'], ['--help']):
        print(usage)
        sys.exit(0)
    try:
        options, rest = getopt.getopt(args, '', [key + '=' for key in names])
    except getopt.GetoptError:
        options, rest = [], args
    labels = dict.fromkeys(names, 'unknown')
    for flag, value in options:
        labels[flag[2:]] = value.strip()
    if (rest or labels['role'] not in ('unknown', 'coordinator', 'worker') or
            any(not v or len(v) > 256 or not v.isprintable() for v in labels.values())):
        print(usage, file=sys.stderr)
        sys.exit(2)
    raw = labels['capabilities']
    if raw == 'unknown':
        return labels
    capabilities = [v.strip() for v in raw.split(',') if v.strip()]
    return {**labels, 'capabilities': capabilities or 'unknown'}


def main():
    declared = declarations(sys.argv[1:])
    paths = {name: probe(name) for name in PATHS}
    work = next((name for name in ('work/NOW.md', 'work/START.md')
                 if paths[name] == 'present'), None)
    report = {
        'entry': 'AGENTS.md', 'paths': paths, 'work': work,
        'cache_hint': cache_hint(paths),
        'declared': declared,
        'grants': [],
        'verify': ['permissions', 'team', 'host', 'workspace', 'project_revision',
                   'dependencies', 'task_id', 'manual', 'events', 'outputs', 'backup'],
    }
    line = json.dumps(report, ensure_ascii=False, separators=(',', ':'))
    sys.stdout.buffer.write((line + '\n').encode('utf-8'))


if __name__ == '__main__':
    main()
