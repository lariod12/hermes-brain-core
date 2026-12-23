"""Local continuity checks. Only `record` may publish a snapshot."""
import argparse
import ctypes
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import socket
import stat
import subprocess
import sys
import tempfile

BRAIN = Path(__file__).resolve().parents[2]
MANIFESTS = (
    'requirements.txt', 'requirements-dev.txt', 'pyproject.toml', 'poetry.lock',
    'uv.lock', 'Pipfile', 'Pipfile.lock', 'package.json', 'package-lock.json',
    'pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'Cargo.toml', 'Cargo.lock',
    'go.mod', 'go.sum', 'composer.json', 'composer.lock', 'pom.xml',
)
SKILLS = ()  # No installation-specific skill checks by default.


def digest(value):
    return hashlib.sha256(value.encode('utf-8', 'surrogatepass')).hexdigest()[:12]


def label(project):
    try:
        return '~/' + project.relative_to(Path.home().resolve()).as_posix()
    except (RuntimeError, ValueError, OSError):
        return '<outside-home>/' + project.name


def linked(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, 'st_file_attributes', 0) & 0x400)


def manifests(project):
    result = {}
    for name in MANIFESTS:
        path = project / name
        try:
            info = path.lstat()
            if linked(path) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError
            sha = hashlib.sha256()
            with path.open('rb') as stream:
                for chunk in iter(lambda: stream.read(65536), b''):
                    sha.update(chunk)
            result[name] = sha.hexdigest()
        except FileNotFoundError:
            continue
        except (OSError, ValueError):
            result[name] = None

    return result


def memory():
    try:
        if os.name == 'nt':
            # MEMORYSTATUSEX: two DWORDs followed by seven DWORDLONGs.
            block = (ctypes.c_ulonglong * 8)()
            block[0] = ctypes.sizeof(block)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(block)):
                return block[1]
        else:
            size = os.sysconf('SC_PAGE_SIZE') * os.sysconf('SC_PHYS_PAGES')
            return size if size > 0 else None
    except (OSError, ValueError, AttributeError):
        return None


def windows_gpus():
    class Display(ctypes.Structure):
        _fields_ = [('size', ctypes.c_uint32), ('name', ctypes.c_wchar * 32),
                    ('model', ctypes.c_wchar * 128), ('flags', ctypes.c_uint32),
                    ('unused', ctypes.c_wchar * 256)]
    device = Display()
    device.size = ctypes.sizeof(device)
    models = set()
    for i in range(32):
        if not ctypes.windll.user32.EnumDisplayDevicesW(None, i, ctypes.byref(device), 0):
            break
        if device.model and not device.flags & 8:
            models.add(device.model)
    return sorted(models) or None


def machine():
    shell = Path(os.getenv('SHELL') or os.getenv('COMSPEC', '')).stem.lower()
    if shell not in {'bash', 'sh', 'cmd', 'powershell', 'pwsh', 'zsh', 'fish', 'dash', 'ksh'}:
        shell = None
    try:
        hostname = socket.gethostname()
    except OSError:
        hostname = ''
    cpu = {'arch': platform.machine() or None, 'logical': os.cpu_count(), 'model': None}
    gpu = None
    if os.name == 'nt':
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                r'HARDWARE\DESCRIPTION\System\CentralProcessor\0') as key:
                cpu['model'] = winreg.QueryValueEx(key, 'ProcessorNameString')[0].strip()
        except OSError:
            pass
        try:
            gpu = windows_gpus()
        except (OSError, AttributeError):
            pass
    return {'alias': 'host-' + digest(hostname.casefold()) if hostname else None,
            'os': f'{platform.system()} {platform.release()} {platform.version()}',
            'cpu': cpu, 'ram_bytes': memory(), 'gpu': gpu, 'shell': shell,
            'timezone': datetime.now().astimezone().strftime('%Z %z')}


def missing(data, prefix=''):
    for key, value in data.items():
        field = prefix + key
        if isinstance(value, dict):
            yield from missing(value, field + '.')
        elif value is None:
            yield field


def outside(path, project):
    return all(root != path and root not in path.parents for root in (project, BRAIN))


def probe(project, command, *args):
    # Use absolute trusted PATH entries, never look up commands in the project or cwd.
    paths = []
    exe = None
    for entry in os.get_exec_path():
        directory = Path(entry.strip('"'))
        if not directory.is_absolute() or entry.startswith(('\\\\', '//')):
            continue
        try:
            directory = directory.resolve()
            if not outside(directory, project):
                continue
            paths.append(str(directory))
            if exe is None:
                binary = directory / (command + ('.exe' if os.name == 'nt' else ''))
                if binary.is_file() and os.access(binary, os.X_OK) and outside(binary.resolve(), project):
                    exe = str(binary)
        except (OSError, RuntimeError):
            continue
    if not exe:
        return None
    keys = ('SystemRoot', 'USERPROFILE', 'LOCALAPPDATA', 'APPDATA', 'HOME',
            'HERMES_HOME', 'TEMP', 'TMP', 'PATHEXT', 'LANG')
    child = {key: os.environ[key] for key in keys if key in os.environ}
    child.update(PATH=os.pathsep.join(paths), PYTHONUTF8='1', PYTHONDONTWRITEBYTECODE='1',
                 NO_COLOR='1', GIT_OPTIONAL_LOCKS='0', GIT_CONFIG_NOSYSTEM='1',
                 GIT_CONFIG_GLOBAL=os.devnull, GIT_ALLOW_PROTOCOL='', GIT_NO_LAZY_FETCH='1',
                 GIT_TERMINAL_PROMPT='0', GIT_NO_REPLACE_OBJECTS='1')
    try:
        result = subprocess.run([exe, *args], cwd=Path(exe).parent, env=child,
                                stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, timeout=12, check=True)
        return result.stdout.decode('utf-8', 'replace')
    except (OSError, subprocess.SubprocessError):
        return None


def profiles(table):
    rows = re.sub(r'\x1b\[[0-9;]*m', '', table or '').splitlines()
    names = set()
    started = False
    for row in rows:
        if not started:
            started = bool(re.match(r'^\s*Profile\s+Model\b', row))
        elif not row.strip() and names:
            break
        elif re.match(r'^\s*[─-]{2,}', row) or not row.strip():
            continue
        else:
            match = re.match(r'^\s*[◆*●]?\s*([A-Za-z0-9_][A-Za-z0-9_-]{0,63})\s{2,}', row)
            if not match:
                return None  # Never interpret an unrecognized report as profile names.
            names.add(match[1])
    return sorted(names) or None


def skills():
    home = os.getenv('HERMES_HOME')
    if not home:
        local = os.getenv('LOCALAPPDATA') if os.name == 'nt' else None
        home = Path(local) / 'hermes' if local else Path.home() / '.hermes'
    base = Path(home)
    result = {}
    for skill in SKILLS:
        path = base / 'skills' / skill / 'SKILL.md'
        try:
            if not base.is_absolute() or any(linked(p) for p in (*reversed(tuple(path.parents)[:4]), path)):
                raise ValueError
            result[Path(skill).name] = path.is_file()
        except (OSError, ValueError):
            result[Path(skill).name] = None
    return result


def version(output):
    match = re.search(r'(?im)^(?:git version |Hermes(?: Agent)? )?v?(\d+\.\d+[\w.+-]*)\b', output or '')
    return match[1] if match else None


def working_changes(project, listing):
    # Compare only cached size and timestamp. Unlike git status this cannot run
    # a clean filter or open source files to recompute their object IDs.
    if listing is None:
        return None
    records = re.compile(r'([^\0]+)\0  ctime: [^\n]+\n  mtime: (\d+):(\d+)\n'
                         r'  dev: [^\n]+\n  uid: [^\n]+\n  size: (\d+)\tflags: [^\n]+\n')
    offset = 0
    while offset < len(listing):
        row = records.match(listing, offset)
        if not row or '\ufffd' in row[1]:
            return None
        offset = row.end()
        path = project / row[1]
        if project not in path.parents or '..' in path.parts:
            return None
        try:
            parent = project
            for part in path.relative_to(project).parts[:-1]:
                parent = parent / part
                if linked(parent):
                    return None
            info = path.lstat()
        except FileNotFoundError:
            return True
        except OSError:
            return None
        if stat.S_ISDIR(info.st_mode):  # submodule
            continue
        if info.st_size != int(row[4]) or info.st_mtime_ns != int(row[2]) * 10**9 + int(row[3]):
            return True
    return False


def git_state(project):
    gitdir = project / '.git'
    if linked(gitdir) or not gitdir.is_dir():
        return None  # no upward search, linked worktree or external gitdir

    def git(*args):
        return probe(project, 'git', '--git-dir=' + str(gitdir), '--work-tree=' + str(project),
                     '-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=' + os.devnull,
                     '-c', 'core.untrackedCache=false', *args)

    ref = git('symbolic-ref', '--quiet', 'HEAD')
    oid = (git('rev-parse', '--verify', 'HEAD') or '').strip()
    head = oid if re.fullmatch(r'[a-f0-9]{40}|[a-f0-9]{64}', oid) else None
    branch = ref.strip()[11:] if ref and ref.startswith('refs/heads/') else None
    if head and not branch:
        branch = '(detached)'
    exclude = [':(exclude,top)work/machines'] if project == BRAIN else []
    other = git('ls-files', '--others', '--directory', '--exclude-standard', '-z', '--', *exclude)
    staged = (git('diff-index', '--cached', '--no-ext-diff', '--no-textconv', '--no-renames',
                  '--ignore-submodules=all', '--name-only', '-z', 'HEAD', '--', *exclude)
              if head else git('ls-files', '--cached', '-z', '--', *exclude))
    if other or staged:
        dirty = True
    elif None in (other, staged) or not branch:
        dirty = None
    else:
        dirty = working_changes(project, git('ls-files', '--debug', '-z', '--', *exclude))
    return {'branch': branch, 'head': head, 'dirty': dirty}


def scan(project):
    unchecked = ['hermes.messaging', 'skills.activation']
    git = version(probe(project, 'git', '--version'))
    node = version(probe(project, 'node', '--version'))
    hermes = version(probe(project, 'hermes', '--version'))
    names = profiles(probe(project, 'hermes', 'profile', 'list'))
    state = git_state(project) if git else None
    if state is not None:
        unchecked.extend(['project.git.content', 'project.git.submodules'])
    data = {'schema': 1, 'machine': machine(),
            'versions': {'python': platform.python_version(), 'git': git, 'node': node},
            'hermes': {'available': bool(hermes or names), 'version': hermes, 'profiles': names},
            'skills': skills(),
            'project': {'root': label(project), 'git': state,
                        'manifests': manifests(project)}}
    data['unchecked'] = sorted(set(unchecked).union(missing(data)))
    return data


def history(project):
    folder = BRAIN / 'work' / 'machines'
    if linked(folder.parent) or linked(folder):
        raise ValueError('unsafe snapshot folder')
    identity = label(project)
    if not identity.startswith('~/'):
        identity = project.as_posix()
    key = 'brain' if project == BRAIN else 'project-' + digest(os.path.normcase(identity))
    return folder, key


def record(project, data):
    folder, key = history(project)
    folder.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)
    prefix = key + '-' + now.strftime('%Y%m%dT%H%M%S%fZ') + '-'
    stream = tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', prefix=prefix,
                                         suffix='.tmp', dir=folder, delete=False)
    tmp = Path(stream.name)
    target = tmp.with_suffix('.json')
    try:
        with stream:
            json.dump(dict(data, recorded_at=now.isoformat()), stream, indent=2, sort_keys=True)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        if target.exists():
            raise FileExistsError
        os.replace(tmp, target)
    finally:
        tmp.unlink(missing_ok=True)
    return target.relative_to(BRAIN).as_posix()


def latest(project):
    folder, key = history(project)
    if not folder.exists():
        return None
    pattern = re.compile(key + r'-\d{8}T\d{12}Z-[a-z0-9_]+\.json')
    path = max((p for p in folder.iterdir() if pattern.fullmatch(p.name)), default=None)
    if path is None:
        return None
    info = path.lstat()
    if linked(path) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 262144:
        raise ValueError('unsafe snapshot')
    with path.open(encoding='utf-8') as stream:
        data = json.load(stream)
    if not (isinstance(data, dict) and data.get('schema') == 1 and data.get('recorded_at')
            and all(isinstance(data.get(k), dict) for k in ('machine', 'versions', 'project', 'hermes', 'skills'))
            and isinstance(data.get('unchecked'), list) and all(isinstance(s, str) for s in data['unchecked'])):
        raise ValueError('invalid snapshot')
    return data


def changes(old, new, prefix=''):
    for key in sorted(old.keys() | new.keys()):
        if not prefix and key in ('recorded_at', 'unchecked', 'schema'):
            continue
        name = prefix + key
        a, b = old.get(key), new.get(key)
        if isinstance(a, dict) and isinstance(b, dict):
            yield from changes(a, b, name + '.')
        elif a != b or key not in old or key not in new:
            yield f'{name}: {json.dumps(a)} -> {json.dumps(b)}'


def compare(project, data):
    status = 0
    try:
        old = latest(project)
        if old is None:
            print('No record for this project yet.')
        else:
            print('UTC checkpoint:', old['recorded_at'])
            print('\n'.join(changes(old, data)) or 'No differences detected in the checked fields.')
            if old['unchecked']:
                print('Not checked in the earlier snapshot:', ', '.join(old['unchecked']))
    except (ValueError, OSError, RecursionError):
        print('Cannot compare against an unreadable or invalid latest snapshot.')
        status = 2
    print('Not checked now:', ', '.join(data['unchecked']) or '—')
    return status


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['scan', 'compare', 'record'])
    parser.add_argument('--project', type=Path, default=BRAIN)
    args = parser.parse_args()
    try:
        if str(args.project).startswith(('\\\\', '//')):
            parser.error('local project required')
        project = args.project.expanduser().resolve()
        if not project.is_dir():
            parser.error('project directory not found')
    except (RuntimeError, OSError, ValueError):
        parser.error('invalid project directory')
    data = scan(project)
    if args.action == 'compare':
        return compare(project, data)
    if args.action == 'record':
        try:
            print(record(project, data))
        except (ValueError, OSError):
            parser.error('cannot publish snapshot safely')
    else:
        print(json.dumps(data, sort_keys=True, indent=2))
    return 0


if __name__ == '__main__':
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(encoding='utf-8')
    sys.exit(main())
