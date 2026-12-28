"""月度 gzip 归档：把全量记录持久化在 docs/data/archives，供 Actions 在无 SQLite 时恢复。"""

import gzip
import json
from pathlib import Path

ARCHIVE_FIELDS = ('id', 'source_id', 'source', 'kind', 'key', 'display_id', 'cve', 'title',
                  'summary', 'url', 'severity', 'published', 'metadata')


def seed_from_archives(store, archives_dir):
    """把归档文件重新灌入空库，返回导入条数。"""
    total = 0
    for path in sorted(Path(archives_dir).glob('*.json.gz')):
        try:
            with gzip.open(path, 'rt', encoding='utf-8') as handle:
                data = json.load(handle)
        except (OSError, ValueError):
            continue
        records = data.get('records', []) if isinstance(data, dict) else []
        cleaned = [record for record in records
                   if isinstance(record, dict) and record.get('id') and record.get('source_id')
                   and record.get('title')]
        if cleaned:
            total += len(store.upsert_items(cleaned))
    return total


def export_archives(store, archives_dir):
    """按发布月份导出全量归档；内容未变化时不重写文件，返回写入的文件名。"""
    archives_dir = Path(archives_dir)
    archives_dir.mkdir(parents=True, exist_ok=True)
    buckets = {}
    for record in store.all_records():
        month = record['published'][:7] if record['published'] else 'unknown'
        buckets.setdefault(month, []).append({key: record.get(key) for key in ARCHIVE_FIELDS})
    written = []
    for month, records in buckets.items():
        records.sort(key=lambda item: (item['published'], item['id']))
        payload = json.dumps({'month': month, 'count': len(records), 'records': records},
                             ensure_ascii=False, separators=(',', ':')).encode('utf-8')
        data = gzip.compress(payload, compresslevel=6, mtime=0)
        path = archives_dir / ('%s.json.gz' % month)
        if not path.exists() or path.read_bytes() != data:
            path.write_bytes(data)
            written.append(path.name)
    return written
