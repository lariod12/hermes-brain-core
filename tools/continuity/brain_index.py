#!/usr/bin/env python3
"""Use SQLite FTS5 to shortlist candidates and recall.rank to score them. Cache parsed JSON by file signature, recheck the top source and fall back to direct lookup on failure."""
import json
import os
import stat
from datetime import date
from pathlib import Path

import recall

try:
    import sqlite3
except Exception:  # Allow import without SQLite and use direct lookup.
    sqlite3 = None

SCHEMA_VERSION = '2'
DB_PARTS = ('work', 'local', 'brain-index.db')
META_CACHE_KEYS = ('schema', 'as_of', 'rules', 'df_by_area', 'counts')


class _CacheError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _today():
    """Return the date used for expiration checks."""
    return date.today()


def _redirected(path):
    """Detect links and reparse points. Missing paths return False."""
    try:
        info = os.lstat(str(path))
    except FileNotFoundError:
        return False
    except OSError:
        return True
    reparse = getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0)
    return bool(stat.S_ISLNK(info.st_mode)
                or (getattr(info, 'st_file_attributes', 0) & reparse))


def _hardlinked(path):
    """Check whether an existing regular file has multiple links."""
    try:
        info = os.lstat(str(path))
    except FileNotFoundError:
        return False
    except OSError:
        return True
    if not stat.S_ISREG(info.st_mode):
        return False
    return getattr(info, 'st_nlink', 1) > 1


def _unsafe_existing_file(path):
    """Reject redirects, hard links and special files before writing."""
    try:
        info = os.lstat(str(path))
    except FileNotFoundError:
        return False
    except OSError:
        return True
    reparse = getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return True
    if getattr(info, 'st_file_attributes', 0) & reparse:
        return True
    return getattr(info, 'st_nlink', 1) > 1


def _safe_cache_path(root):
    """Return a cache path only if every parent is safe."""
    try:
        if not isinstance(root, Path):
            root = Path(root)
        if _redirected(root) or not root.is_dir():
            return None
        root_real = os.path.normcase(os.path.realpath(str(root)))
        cur = root
        for name in DB_PARTS[:-1]:
            cur = cur / name
            if os.path.lexists(str(cur)):
                if _redirected(cur) or not cur.is_dir():
                    return None
            else:
                try:
                    cur.mkdir()
                except OSError:
                    return None
            if _redirected(cur):
                return None
            real = os.path.normcase(os.path.realpath(str(cur)))
            if real != root_real and not real.startswith(root_real.rstrip(os.sep) + os.sep):
                return None
        db_path = cur / DB_PARTS[-1]
        if os.path.lexists(str(db_path)):
            if _redirected(db_path) or not db_path.is_file() or _hardlinked(db_path):
                return None
        return db_path
    except OSError:
        return None


def _signature(path):
    info = path.stat()
    return '%d:%d:%d' % (info.st_mtime_ns, info.st_size, info.st_ctime_ns)


def _topics_sig(path):
    if not path:
        return ''
    try:
        info = path.stat()
        return '%d:%d' % (info.st_mtime_ns, info.st_size)
    except OSError:
        return ''


def _safe_source(path, root, root_real):
    """Require a plain file under the workspace with no redirects or hard links."""
    try:
        info = os.lstat(str(path))
    except OSError:
        return False
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return False
    reparse = getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0)
    if getattr(info, 'st_file_attributes', 0) & reparse:
        return False
    if getattr(info, 'st_nlink', 1) > 1:
        return False
    try:
        real = os.path.normcase(os.path.realpath(str(path)))
    except OSError:
        return False
    if real != root_real and not real.startswith(root_real.rstrip(os.sep) + os.sep):
        return False
    try:
        rel = path.relative_to(root)
    except ValueError:
        return False
    if any(part.lower() in recall.BLOCKED_DIRS for part in rel.parts):
        return False
    cur = path.parent
    while True:
        try:
            if _redirected(cur):
                return False
            if os.path.normcase(os.path.realpath(str(cur))) == root_real:
                break
            if cur == cur.parent:
                return False
            cur = cur.parent
        except OSError:
            return False
    return True


def _iter_sources(root):
    """Enumerate safe sources in recall.load_docs order without reading Markdown."""
    try:
        root_real = os.path.normcase(os.path.realpath(str(root)))
    except OSError:
        return []
    sources = []

    def keep(path):
        return _safe_source(path, root, root_real)

    lessons = root / recall.LESSONS
    if lessons.is_dir():
        for path in recall._iter_files(sorted(lessons.glob('*.md')), root):
            if keep(path):
                sources.append((path, recall.load_lesson, (root,)))
    jobs = root / recall.JOBS
    if jobs.is_dir():
        for path in recall._iter_files(sorted(jobs.rglob('*.md')), root):
            if keep(path):
                sources.append((path, recall.load_job, (root,)))
    skills = root / 'skills'
    if skills.is_dir():
        pattern = recall.SKILL_GLOB.replace('skills/**/', '**/')
        for path in recall._iter_files(sorted(skills.glob(pattern)), root):
            if keep(path):
                sources.append((path, recall.load_skill, (root,)))
    for folder, kind in recall.CONTEXT_DIRS:
        base = root / folder
        if base.is_dir():
            for path in recall._iter_files(sorted(base.glob('*.md')), root):
                if keep(path):
                    sources.append((path, recall.load_context_doc, (root, kind)))
    for name, kind in recall.CONTEXT_FILES:
        path = root / name
        if os.path.lexists(str(path)) and keep(path):
            sources.append((path, recall.load_context_doc, (root, kind)))
    return sources


def _load_file(path, loader, args, as_of):
    result = loader(path, *args, as_of)
    if result is None:
        return []
    if isinstance(result, dict):
        return [result]
    if isinstance(result, list):
        return [doc for doc in result if isinstance(doc, dict)]
    return []


def _doc_text(doc):
    parts = []
    for key in ('title', 'doc_title', 'tags', 'triggers', 'symptom', 'body', 'section'):
        value = doc.get(key)
        if isinstance(value, (list, tuple)):
            parts.extend(str(item) for item in value if item)
        elif value:
            parts.append(str(value))
    for item in doc.get('lines') or []:
        if isinstance(item, (list, tuple)) and len(item) >= 2:
            parts.append(str(item[1]))
    return ' '.join(parts)


def _folded_tokens(text):
    """Tokenize normalized content using recall."""
    return recall.analyze(recall.fold(text))[0]


def _fts_tokens(docs):
    ordered, seen = [], set()
    for doc in docs:
        for token in _folded_tokens(_doc_text(doc)):
            if token not in seen:
                seen.add(token)
                ordered.append(token)
    return ' '.join(ordered)


def _or_match(tokens):
    unique, seen = [], set()
    for token in tokens:
        if token not in seen:
            seen.add(token)
            unique.append(token)
    return ' OR '.join('"' + token + '"' for token in unique)


def _valid_stored(docs, rel_path):
    if not isinstance(docs, list):
        return False
    for doc in docs:
        if not isinstance(doc, dict) or doc.get('path') != rel_path:
            return False
        if not isinstance(doc.get('title'), str) or not isinstance(doc.get('body'), str):
            return False
        for key in ('tags', 'triggers', 'applies_to'):
            if not isinstance(doc.get(key, []), list):
                return False
        if not isinstance(doc.get('stale'), bool) or not isinstance(doc.get('line'), int):
            return False
        if not isinstance(doc.get('proof'), int):
            return False
        if not isinstance(doc.get('lines', []), list):
            return False
        for item in doc.get('lines') or []:
            if (not isinstance(item, (list, tuple)) or len(item) != 2
                    or not isinstance(item[0], int) or not isinstance(item[1], str)):
                return False
        for key in ('kind', 'area', 'confidence', 'updated', 'last_used',
                    'symptom', 'avoid', 'section', 'job'):
            if key in doc and not isinstance(doc[key], str):
                return False
    return True


def _decode_docs(text, rel_path):
    try:
        docs = json.loads(text)
    except (TypeError, ValueError):
        return None
    return docs if _valid_stored(docs, rel_path) else None


def _encode_docs(docs):
    return json.dumps(docs, ensure_ascii=False, separators=(',', ':'), sort_keys=True)


def _file_df_info(docs):
    """Return the effective document count and file terms for recall.build_df."""
    active = [doc for doc in docs if isinstance(doc, dict) and not doc.get('stale')]
    if not active:
        return ('', 0, '')
    area = str(active[0].get('area', 'lessons'))
    token_set = set()
    for doc in active:
        text = ' '.join([str(doc.get('title', '')), ' '.join(doc.get('tags') or []),
                         ' '.join(doc.get('triggers') or []),
                         str(doc.get('symptom', '')), str(doc.get('body', ''))])
        token_set |= recall.tokens(text)
    return (area, len(active), ' '.join(sorted(token_set)))


def _df_from_file_rows(rows):
    """Reconstruct recall.build_df statistics from file metadata."""
    df = {}
    for area, docs_count, tokens_text in rows:
        if not isinstance(area, str) or not area:
            continue
        if not isinstance(docs_count, int) or isinstance(docs_count, bool) or docs_count <= 0:
            continue
        table = df.setdefault(area, {})
        table['__n__'] = table.get('__n__', 0) + docs_count
        if isinstance(tokens_text, str):
            for token in tokens_text.split():
                if token:
                    table[token] = 1
    return df


def _valid_df(value):
    if not isinstance(value, dict):
        return False
    for area, table in value.items():
        if not isinstance(area, str) or not isinstance(table, dict):
            return False
        if not isinstance(table.get('__n__'), int) or isinstance(table.get('__n__'), bool):
            return False
        for token, count in table.items():
            if not isinstance(token, str):
                return False
            if not isinstance(count, int) or isinstance(count, bool):
                return False
    return True


def _valid_counts(value):
    if not isinstance(value, dict):
        return False
    if not isinstance(value.get('docs'), int) or isinstance(value.get('docs'), bool):
        return False
    if not isinstance(value.get('files'), int) or isinstance(value.get('files'), bool):
        return False
    areas = value.get('areas')
    if not isinstance(areas, dict):
        return False
    for area, count in areas.items():
        if not isinstance(area, str):
            return False
        if not isinstance(count, int) or isinstance(count, bool):
            return False
    return True


def _load_df_meta(meta):
    raw = meta.get('df_by_area')
    if not isinstance(raw, str):
        return None
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        return None
    return value if _valid_df(value) else None


def _load_counts_meta(meta):
    raw = meta.get('counts')
    if not isinstance(raw, str):
        return None
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        return None
    return value if _valid_counts(value) else None


def _connect_db(path):
    if sqlite3 is None:
        raise _CacheError('sqlite_missing')
    return sqlite3.connect(str(path), timeout=2.0)


def _table_columns(conn, name):
    try:
        return {row[1] for row in conn.execute('PRAGMA table_info("%s")' % name)}
    except sqlite3.Error:
        return set()


def _table_sql(conn, name):
    row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE name=?", (name,)).fetchone()
    return str(row[0]) if row and row[0] else ''


def _quarantine_table(conn, name):
    """Rename an unexpected table to preserve existing user data."""
    suffix = 1
    while True:
        target = '%s_legacy%s' % (name, '' if suffix == 1 else '_%d' % suffix)
        exists = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE name=?", (target,)).fetchone()
        if not exists:
            conn.execute('ALTER TABLE "%s" RENAME TO "%s"' % (name, target))
            return
        suffix += 1


def _ensure_schema(conn):
    """Create missing tables without dropping existing user data."""
    conn.execute('CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)')
    meta = {str(key): str(value) for key, value in conn.execute('SELECT key, value FROM meta')}
    tables = {str(row[0]) for row in conn.execute(
        "SELECT name FROM sqlite_master WHERE type IN ('table','view')")}
    previous = meta.get('schema')
    schema_changed = previous not in (None, SCHEMA_VERSION)
    if previous is None and any(name in tables for name in ('files', 'files_fts', 'file_df')):
        schema_changed = True
    if schema_changed:
        expected = {
            'files': {'rel_path', 'sig', 'docs_json'},
            'file_df': {'rel_path', 'area', 'docs', 'tokens'},
        }
        for name, cols in expected.items():
            if name in tables:
                if _table_columns(conn, name) == cols:
                    conn.execute('DELETE FROM "%s"' % name)
                else:
                    _quarantine_table(conn, name)
        if 'files_fts' in tables:
            sql = _table_sql(conn, 'files_fts').lower()
            if 'fts5' in sql and 'rel_path' in sql and 'tokens' in sql:
                conn.execute('DROP TABLE IF EXISTS files_fts')
            else:
                _quarantine_table(conn, 'files_fts')
        # Only clear index-owned keys. Preserve other metadata.
        for key in META_CACHE_KEYS:
            meta.pop(key, None)
            conn.execute('DELETE FROM meta WHERE key=?', (key,))
    conn.execute('CREATE TABLE IF NOT EXISTS files ('
                 'rel_path TEXT PRIMARY KEY, sig TEXT NOT NULL, docs_json TEXT NOT NULL)')
    conn.execute("CREATE VIRTUAL TABLE IF NOT EXISTS files_fts USING fts5("
                 "rel_path UNINDEXED, tokens, tokenize='unicode61')")
    conn.execute('CREATE TABLE IF NOT EXISTS file_df ('
                 'rel_path TEXT PRIMARY KEY, area TEXT NOT NULL, '
                 'docs INTEGER NOT NULL, tokens TEXT NOT NULL)')
    return meta, schema_changed


def _set_meta(conn, key, value):
    conn.execute('INSERT OR REPLACE INTO meta(key, value) VALUES (?,?)', (key, value))


def _fts_candidate_paths(conn, tokens, current_rels):
    """List paths matching any term and allow fallback on FTS errors."""
    if not tokens:
        return set()
    try:
        fts_rels = {row[0] for row in conn.execute('SELECT rel_path FROM files_fts')
                    if isinstance(row[0], str)}
    except sqlite3.Error:
        return set(current_rels)
    if fts_rels != set(current_rels):
        return set(current_rels)
    match = _or_match(tokens)
    if not match:
        return set()
    try:
        found = conn.execute(
            'SELECT DISTINCT rel_path FROM files_fts WHERE files_fts MATCH ?',
            (match,)).fetchall()
        return {row[0] for row in found if isinstance(row[0], str)}
    except sqlite3.Error:
        pass
    try:
        wanted = set(tokens)
        found = set()
        for rel, toks in conn.execute('SELECT rel_path, tokens FROM files_fts'):
            if (isinstance(rel, str) and isinstance(toks, str)
                    and (set(toks.split()) & wanted)):
                found.add(rel)
        return found
    except sqlite3.Error:
        return set(current_rels)


def _parse_source_docs(path, root, kind, raw, as_of):
    """Reparse one source with the original loader for verification."""
    meta, body, body_start = recall.split_front_offset(raw)
    if kind == 'lesson':
        doc_type = recall.fold(meta.get('type', ''))
        if doc_type in recall.SKIP_TYPES or (doc_type and doc_type != 'lesson'):
            return []
        if recall.is_inactive(meta, as_of):
            return []
        return [recall._doc(path, root, 'lesson', 'lessons', meta, body, body_start)]
    if kind == 'skill':
        if recall.is_inactive(meta, as_of):
            return []
        doc = recall._doc(path, root, 'skill', 'skills', meta, body, body_start)
        doc['title'] = (meta.get('name') or '').strip() or path.parent.name
        return [doc]
    if kind == 'job':
        doc_type = recall.fold(meta.get('type', ''))
        if doc_type in recall.SKIP_TYPES or 'index' in path.name.lower():
            return []
        if recall.is_inactive(meta, as_of):
            return []
        doc = recall._doc(path, root, 'job', 'jobs', meta, body, body_start)
        if not doc['job']:
            parts = doc['path'].split('/')
            if len(parts) > 3:
                doc['job'] = parts[2]
        return [doc]
    if recall.is_inactive(meta, as_of):
        return []
    title = (meta.get('title') or '').strip() or recall.first_heading(body) or path.stem
    docs = []
    for section in recall.parse_sections(body, body_start):
        heading = section['heading']
        lead = ' '.join(text for _number, text in section['lines'])[:recall.SECTION_CHARS]
        if not heading and not lead:
            continue
        doc = recall._doc(path, root, kind, 'brain', meta, body, body_start)
        doc.update({
            'title': heading or title,
            'doc_title': title,
            'symptom': '',
            'tags': meta.get('tags', []),
            'triggers': [],
            'body': lead,
            'line': section['line'],
            'lines': section['lines'] or [(section['line'], heading)],
            'section': heading,
        })
        docs.append(doc)
    return docs


def _canon_docs(docs):
    return json.dumps(docs, ensure_ascii=False, separators=(',', ':'), sort_keys=True)


def _verify_top_source(root, rel, cached_docs, as_of):
    """Compare the top candidate against its source and fall back on mismatch."""
    path = root / rel
    try:
        root_real = os.path.normcase(os.path.realpath(str(root)))
    except OSError:
        raise _CacheError('source_blocked')
    if not _safe_source(path, root, root_real):
        raise _CacheError('source_blocked')
    if not cached_docs or not isinstance(cached_docs[0], dict):
        raise _CacheError('cache_corrupt')
    kind = cached_docs[0].get('kind')
    if not isinstance(kind, str) or not kind:
        raise _CacheError('cache_corrupt')
    try:
        with open(str(path), 'r', encoding='utf-8', errors='replace') as handle:
            raw = handle.read()
    except OSError:
        raise _CacheError('source_unreadable')
    fresh = _parse_source_docs(path, root, kind, raw, as_of)
    if _canon_docs(fresh) != _canon_docs(cached_docs):
        raise _CacheError('source_mismatch')


def _lookup_indexed(root, query_text, limit, db_path, today, topics, rules_sig):
    if os.path.lexists(str(db_path)):
        if _unsafe_existing_file(db_path):
            raise _CacheError('cache_blocked')
        try:
            with open(db_path, 'r+b'):
                pass
        except OSError:
            raise _CacheError('cache_readonly')
    for suffix in ('-journal', '-wal', '-shm'):
        side = Path(str(db_path) + suffix)
        if os.path.lexists(str(side)):
            if _unsafe_existing_file(side):
                raise _CacheError('cache_blocked')
    conn = _connect_db(db_path)
    try:
        conn.execute('BEGIN IMMEDIATE')
        meta, schema_changed = _ensure_schema(conn)
        first_build = schema_changed or meta.get('schema') != SCHEMA_VERSION
        rules_changed = (not first_build) and meta.get('rules', '') != rules_sig

        as_of_text = today.isoformat()
        force = meta.get('as_of') != as_of_text
        df_loaded = None if (first_build or force) else _load_df_meta(meta)
        counts_loaded = None if (first_build or force) else _load_counts_meta(meta)
        if df_loaded is None or counts_loaded is None:
            force = True  # Rebuild missing or invalid metadata.

        existing = {}
        for rel, sig in conn.execute('SELECT rel_path, sig FROM files'):
            if isinstance(rel, str) and isinstance(sig, str):
                existing[rel] = sig

        current = []
        seen_rel = set()
        for path, loader, args in _iter_sources(root):
            try:
                rel = path.relative_to(root).as_posix()
                sig = _signature(path)
            except (OSError, ValueError):
                continue
            if rel in seen_rel:
                continue
            seen_rel.add(rel)
            current.append((rel, path, loader, args, sig))
        current_rels = {item[0] for item in current}

        refreshed = 0
        if rules_changed:
            refreshed += 1
        updates = []
        docs_cache = {}
        reloaded_rels = set()
        for rel, path, loader, args, sig in current:
            old_sig = existing.get(rel)
            if old_sig is not None and not force and old_sig == sig:
                continue
            docs = _load_file(path, loader, args, today)
            docs_cache[rel] = docs
            reloaded_rels.add(rel)
            info = _file_df_info(docs)
            updates.append((rel, sig, _encode_docs(docs), _fts_tokens(docs), info))
            refreshed += 1

        removed = [rel for rel in existing if rel not in current_rels]
        for rel in removed:
            conn.execute('DELETE FROM files WHERE rel_path=?', (rel,))
            conn.execute('DELETE FROM files_fts WHERE rel_path=?', (rel,))
            conn.execute('DELETE FROM file_df WHERE rel_path=?', (rel,))
            refreshed += 1

        for rel, sig, docs_json, tokens, info in updates:
            conn.execute('DELETE FROM files WHERE rel_path=?', (rel,))
            conn.execute('DELETE FROM files_fts WHERE rel_path=?', (rel,))
            conn.execute('INSERT INTO files(rel_path, sig, docs_json) VALUES (?,?,?)',
                         (rel, sig, docs_json))
            conn.execute('INSERT INTO files_fts(rel_path, tokens) VALUES (?,?)',
                         (rel, tokens))
            conn.execute('DELETE FROM file_df WHERE rel_path=?', (rel,))
            conn.execute('INSERT INTO file_df(rel_path, area, docs, tokens) VALUES (?,?,?,?)',
                         (rel, info[0], info[1], info[2]))

        need_df_rebuild = (first_build or schema_changed or force
                           or bool(updates) or bool(removed)
                           or df_loaded is None or counts_loaded is None)
        if need_df_rebuild:
            rows = conn.execute(
                'SELECT rel_path, area, docs, tokens FROM file_df').fetchall()
            if {row[0] for row in rows} != current_rels:
                raise _CacheError('cache_incomplete')
            df_by_area = _df_from_file_rows(
                (row[1], row[2], row[3]) for row in rows)
            counts = {
                'docs': sum(int(row[2]) for row in rows
                            if isinstance(row[2], int) and not isinstance(row[2], bool)),
                'files': len(current),
                'areas': {area: table.get('__n__', 0)
                          for area, table in df_by_area.items()},
            }
        else:
            df_by_area = df_loaded
            counts = counts_loaded

        meta_dirty = (first_build or schema_changed or force or rules_changed
                      or refreshed or need_df_rebuild
                      or meta.get('schema') != SCHEMA_VERSION
                      or meta.get('as_of') != as_of_text
                      or meta.get('rules') != rules_sig
                      or meta.get('df_by_area') is None
                      or meta.get('counts') is None)
        if meta_dirty:
            _set_meta(conn, 'schema', SCHEMA_VERSION)
            _set_meta(conn, 'as_of', as_of_text)
            _set_meta(conn, 'rules', rules_sig)
            _set_meta(conn, 'df_by_area',
                      json.dumps(df_by_area, ensure_ascii=False,
                                 separators=(',', ':'), sort_keys=True))
            _set_meta(conn, 'counts',
                      json.dumps(counts, ensure_ascii=False,
                                 separators=(',', ':'), sort_keys=True))
        conn.commit()

        q = recall.Query(query_text, df_by_area)
        blocked = []
        blocked.extend(recall.denied_routes(query_text))
        blocked.extend(recall.negated_route_prefixes(query_text))
        routed = recall.resolve_routes(query_text, topics, True)
        fts_paths, route_paths = set(), set()
        selected = set()
        if q.tokens:
            if routed:
                prefixes = [str(prefix) for topic in routed
                            for prefix in (topic.get('route') or [])]
                for rel in current_rels:
                    if (any(rel.startswith(prefix) for prefix in prefixes)
                            and not any(rel.startswith(prefix) for prefix in blocked)):
                        route_paths.add(rel)
                selected = set(route_paths)
            else:
                fts_paths = _fts_candidate_paths(conn, q.tokens, current_rels)
                selected = {rel for rel in fts_paths
                            if rel in current_rels
                            and not any(rel.startswith(prefix) for prefix in blocked)}
        selected &= current_rels

        needed = [rel for rel, *_rest in current
                  if rel in selected and rel not in docs_cache]
        fetched = {}
        for start in range(0, len(needed), 400):
            batch = needed[start:start + 400]
            marks = ','.join('?' for _ in batch)
            for rel, docs_json in conn.execute(
                    'SELECT rel_path, docs_json FROM files WHERE rel_path IN (%s)' % marks,
                    batch):
                docs = _decode_docs(docs_json, rel)
                if docs is None:
                    raise _CacheError('cache_corrupt')
                fetched[rel] = docs
                docs_cache[rel] = docs
        for rel in needed:
            if rel not in fetched and rel not in docs_cache:
                raise _CacheError('cache_incomplete')

        candidate_docs = []
        for rel, *_rest in current:
            if rel not in selected:
                continue
            docs = docs_cache.get(rel)
            if docs is None:
                raise _CacheError('cache_incomplete')
            for doc in docs:
                if isinstance(doc, dict) and not doc.get('stale'):
                    candidate_docs.append(doc)

        results = recall.rank(candidate_docs, query_text, limit, job=None,
                              min_ratio=recall.DEFAULT_MIN_RATIO, topics=topics,
                              df_by_area=df_by_area, builtin=True)
        if results:
            top_doc = results[0][1]
            top_rel = top_doc.get('path')
            if isinstance(top_rel, str) and top_rel not in reloaded_rels:
                cached_full = docs_cache.get(top_rel)
                if cached_full is None:
                    raise _CacheError('cache_corrupt')
                _verify_top_source(root, top_rel, cached_full, today)

        reason = '' if results else ('empty_query' if not q.token_set
                                     else 'insufficient_evidence')
        experience = recall.experience_report(root, query_text, results, topics, True,
                                              allow_current=True)
        payload = json.loads(recall.render_json(
            q, results, refused=not results, reason=reason, topics=topics,
            builtin=True, experience=experience))
        loaded_files = len(reloaded_rels)
        payload['index'] = {
            'mode': 'fts5',
            'refreshed': refreshed,
            'candidates': len(candidate_docs),
            'fts_matches': len(fts_paths),
            'routed': len(route_paths),
            'docs': int(counts.get('docs', 0)),
            'files': len(current),
            'as_of': today.isoformat(),
            'loaded': loaded_files,
            'loads': loaded_files,
            'loaded_docs': len(candidate_docs),
        }
        return payload
    except BaseException:
        try:
            conn.rollback()
        except Exception:
            pass
        raise
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _safe_docs(root, as_of):
    docs = []
    for path, loader, args in _iter_sources(root):
        docs.extend(_load_file(path, loader, args, as_of))
    return [doc for doc in docs if isinstance(doc, dict) and not doc.get('stale')]


def _direct(root, query_text, limit, today, code):
    """Run direct recall on safe sources when the cache is unavailable."""
    docs = _safe_docs(root, today)
    topics = recall.load_topics(recall.resolve_topics(root))
    df_by_area = recall.build_df(docs)
    q = recall.Query(query_text, df_by_area)
    results = recall.rank(docs, query_text, limit, job=None,
                          min_ratio=recall.DEFAULT_MIN_RATIO, topics=topics,
                          df_by_area=df_by_area, builtin=True)
    reason = '' if results else ('empty_query' if not q.token_set
                                 else 'insufficient_evidence')
    experience = recall.experience_report(root, query_text, results, topics, True,
                                          allow_current=True)
    payload = json.loads(recall.render_json(
        q, results, refused=not results, reason=reason, topics=topics,
        builtin=True, experience=experience))
    payload['index'] = {
        'mode': 'fallback',
        'refreshed': 0,
        'candidates': len(docs),
        'docs': len(docs),
        'loaded': len(docs),
        'loads': len(docs),
        'loaded_docs': len(docs),
        'reason': code,
    }
    return payload


def work_rank(terms, row, project_key):
    """Match all query words against the latest checkpoint, without persisting it."""
    identity = set(_folded_tokens(row['id'] + ' ' + row['project']))
    words = identity | set(_folded_tokens(' '.join(
        row[key] for key in ('goal', 'evidence', 'next', 'files'))))
    direct = bool(terms and terms <= words)
    if not direct and not (project_key and project_key == recall.fold(row['project'])):
        return None
    return (direct, len(terms & identity), row['status'] != 'done', row['timestamp'])


def work_hit(row, path):
    text = f"{row['id']} · {row['status']} · rev={row['revision']} · Next: {row['next']}"
    snippet = recall._safe_snippet(text)
    return {'kind': 'work', 'path': path, 'line': 1, 'task': row['id'],
            'status': row['status'], 'revision': row['revision'],
            'snippet': snippet, 'truncated': snippet != ' '.join(text.split())}


def lookup(root, query, limit=5):
    """Return the recall JSON structure with index diagnostics."""
    root_path = root if isinstance(root, Path) else Path(root)
    query_text = str(query or '')
    try:
        limit_value = int(limit)
    except (TypeError, ValueError):
        limit_value = 0
    today = _today()
    try:
        if sqlite3 is None:
            raise _CacheError('sqlite_missing')
        cache_path = _safe_cache_path(root_path)
        if cache_path is None:
            raise _CacheError('cache_blocked')
        topics_path = recall.resolve_topics(root_path)
        topics = recall.load_topics(topics_path)
        rules_sig = _topics_sig(topics_path)
        return _lookup_indexed(root_path, query_text, limit_value, cache_path,
                               today, topics, rules_sig)
    except _CacheError as exc:
        code = exc.code
    except Exception:
        code = 'cache_error'
    return _direct(root_path, query_text, limit_value, today, code)
