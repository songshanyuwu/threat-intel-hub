"""统一存储层：SQLite 表 items / source_runs / notify_log 的读写。"""

import json
import sqlite3
from pathlib import Path

from hub.util import normalize_severity, utc_now

SCHEMA = """
CREATE TABLE IF NOT EXISTS items (
  id TEXT PRIMARY KEY,
  source_id TEXT NOT NULL,
  source TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT '',
  key TEXT NOT NULL DEFAULT '',
  display_id TEXT NOT NULL DEFAULT '',
  cve TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL,
  summary TEXT NOT NULL DEFAULT '',
  url TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'unknown',
  published TEXT NOT NULL DEFAULT '',
  metadata TEXT NOT NULL DEFAULT '{}',
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_items_published ON items(published);
CREATE INDEX IF NOT EXISTS idx_items_source ON items(source_id);
CREATE INDEX IF NOT EXISTS idx_items_severity ON items(severity);

CREATE TABLE IF NOT EXISTS source_runs (
  source_id TEXT PRIMARY KEY,
  source TEXT NOT NULL,
  ok INTEGER NOT NULL DEFAULT 0,
  count INTEGER NOT NULL DEFAULT 0,
  new_count INTEGER NOT NULL DEFAULT 0,
  error TEXT NOT NULL DEFAULT '',
  last_run TEXT NOT NULL DEFAULT '',
  last_success TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS notify_log (
  item_id TEXT NOT NULL,
  channel TEXT NOT NULL,
  sent_at TEXT NOT NULL,
  PRIMARY KEY (item_id, channel)
);
"""

COLUMNS = ('id', 'source_id', 'source', 'kind', 'key', 'display_id', 'cve', 'title',
           'summary', 'url', 'severity', 'published', 'metadata', 'first_seen', 'last_seen')


class Store:
    """对统一记录做幂等写入；同 id 视为同一条，更新内容但保留 first_seen。"""

    def __init__(self, path):
        path = str(path)
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)

    def close(self):
        self.conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def count(self):
        return self.conn.execute('SELECT COUNT(*) FROM items').fetchone()[0]

    def upsert_items(self, records, seen=None):
        """写入统一记录列表，返回本轮新增的 id 列表。"""
        seen = seen or utc_now()
        new_ids = []
        with self.conn:
            for r in records:
                metadata = r.get('metadata')
                if not isinstance(metadata, str):
                    metadata = json.dumps(metadata or {}, ensure_ascii=False, separators=(',', ':'))
                values = (
                    r['id'], r['source_id'], r['source'], r.get('kind', ''), r.get('key', ''),
                    r.get('display_id', ''), r.get('cve', ''), r['title'], r.get('summary', ''),
                    r.get('url', ''), normalize_severity(r.get('severity')), r.get('published', ''),
                    metadata,
                )
                exists = self.conn.execute('SELECT 1 FROM items WHERE id = ?', (r['id'],)).fetchone()
                if exists:
                    self.conn.execute(
                        'UPDATE items SET source_id=?, source=?, kind=?, key=?, display_id=?, cve=?, '
                        'title=?, summary=?, url=?, severity=?, published=?, metadata=?, last_seen=? '
                        'WHERE id=?', (*values[1:], seen, values[0]))
                else:
                    self.conn.execute(
                        'INSERT INTO items (id, source_id, source, kind, key, display_id, cve, title, '
                        'summary, url, severity, published, metadata, first_seen, last_seen) '
                        'VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)', (*values, seen, seen))
                    new_ids.append(values[0])
        return new_ids

    def save_source_run(self, source_id, source, ok, count, new_count, error='', when=None):
        when = when or utc_now()
        previous = self.conn.execute(
            'SELECT last_success FROM source_runs WHERE source_id = ?', (source_id,)).fetchone()
        last_success = when if (ok and count) else (previous['last_success'] if previous else '')
        with self.conn:
            self.conn.execute(
                'INSERT INTO source_runs (source_id, source, ok, count, new_count, error, last_run, last_success) '
                'VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(source_id) DO UPDATE SET '
                'source=excluded.source, ok=excluded.ok, count=excluded.count, new_count=excluded.new_count, '
                'error=excluded.error, last_run=excluded.last_run, last_success=excluded.last_success',
                (source_id, source, 1 if ok else 0, count, new_count, error[:500], when, last_success))

    def source_runs(self):
        return [dict(row) for row in self.conn.execute(
            'SELECT * FROM source_runs ORDER BY source_id').fetchall()]

    def items_by_source(self, source_id):
        return [self._row(row) for row in self.conn.execute(
            'SELECT * FROM items WHERE source_id = ? ORDER BY published DESC', (source_id,)).fetchall()]

    @staticmethod
    def _row(row):
        record = dict(row)
        try:
            record['metadata'] = json.loads(record.get('metadata') or '{}')
        except (TypeError, ValueError):
            record['metadata'] = {}
        return record

    def records_since(self, since, source_ids=None):
        sql = "SELECT * FROM items WHERE published >= ? AND published != ''"
        params = [since]
        if source_ids:
            sql += ' AND source_id IN (%s)' % ','.join('?' for _ in source_ids)
            params.extend(source_ids)
        sql += ' ORDER BY published DESC, id'
        return [self._row(row) for row in self.conn.execute(sql, params).fetchall()]

    def all_records(self):
        return [self._row(row) for row in self.conn.execute(
            'SELECT * FROM items ORDER BY published, id').fetchall()]

    def get_items(self, ids):
        if not ids:
            return []
        rows = []
        for index in range(0, len(ids), 500):
            chunk = ids[index:index + 500]
            rows.extend(self.conn.execute(
                'SELECT * FROM items WHERE id IN (%s)' % ','.join('?' for _ in chunk), chunk).fetchall())
        return [self._row(row) for row in rows]

    def search(self, query='', source_id='', severity='', days=0, limit=20, ids=None):
        clauses, params = [], []
        if query:
            like = '%' + query.strip() + '%'
            clauses.append('(title LIKE ? OR cve LIKE ? OR summary LIKE ? OR url LIKE ? OR source LIKE ?)')
            params.extend([like] * 5)
        if source_id:
            clauses.append('source_id = ?')
            params.append(source_id)
        if severity:
            clauses.append('severity = ?')
            params.append(normalize_severity(severity))
        if days:
            clauses.append("published >= datetime('now', ?)")
            params.append('-%d days' % int(days))
        if ids is not None:
            if not ids:
                return []
            clauses.append('id IN (%s)' % ','.join('?' for _ in ids))
            params.extend(ids)
        sql = 'SELECT * FROM items'
        if clauses:
            sql += ' WHERE ' + ' AND '.join(clauses)
        sql += ' ORDER BY published DESC, id LIMIT ?'
        params.append(int(limit))
        return [self._row(row) for row in self.conn.execute(sql, params).fetchall()]

    def mark_notified(self, item_ids, channel):
        when = utc_now()
        with self.conn:
            self.conn.executemany(
                'INSERT OR IGNORE INTO notify_log (item_id, channel, sent_at) VALUES (?,?,?)',
                [(item_id, channel, when) for item_id in item_ids])

    def notified_ids(self, channel, item_ids):
        if not item_ids:
            return set()
        rows = self.conn.execute(
            'SELECT item_id FROM notify_log WHERE channel = ? AND item_id IN (%s)'
            % ','.join('?' for _ in item_ids), [channel, *item_ids]).fetchall()
        return {row['item_id'] for row in rows}
