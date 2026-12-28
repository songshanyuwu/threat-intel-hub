#!/usr/bin/env python3
"""威胁情报聚合主入口：采集 → 入库 → 月度归档 → 静态看板 → 多渠道推送。"""

import argparse
import json
import sqlite3
import sys
from pathlib import Path

from hub.archive import export_archives, seed_from_archives
from hub.config import ROOT, settings
from hub import notify, site
from hub.sources import SOURCES, run_collect
from hub.store import Store
from hub.util import cve_ids, make_id, norm_time, normalize_severity, utc_now

# 旧 threat-broadcast 的 s_src 名称到新 source_id 的映射；未列出的历史停更来源不迁移。
LEGACY_SOURCE_MAP = {
    '绿盟': 'nsfocus',
    'Tenable (Nessus)': 'tenable',
    '美国国家漏洞数据库（NVD）': 'nvd',
    'AISLE（AI 发现）': 'aisle',
    'Mozilla（AI 发现）': 'mozilla',
    'Vulnerability-Wiki-PoC': 'vulnwiki',
    'Palo Alto Networks': 'paloalto',
    'Fortinet': 'fortinet',
    'ZDI': 'zdi',
    'Microsoft MSRC': 'msrc',
    'Red Hat': 'redhat',
    'Cisco': 'cisco',
    '斗象': 'tophant',
}


def migrate_legacy(store, db_path):
    """把旧 threat-broadcast 的历史记录迁入新库，返回迁移条数。

    对 EXP 系来源沿用旧 s_md5 作为 key，使窗口内记录与新采集器的同一条目自然去重；
    NVD 在新项目改用 AegisOps 的 CVE 编号作为 key；旧斗象数据并入新版斗象源但保留旧 key。
    """
    conn = sqlite3.connect('file:%s?mode=ro' % Path(db_path).resolve(), uri=True)
    conn.row_factory = sqlite3.Row
    rows = conn.execute('SELECT s_md5, s_src, s_cves, s_title, s_time, s_info, s_url, s_severity, s_metadata '
                        'FROM t_cves').fetchall()
    conn.close()
    records = []
    for row in rows:
        source_id = LEGACY_SOURCE_MAP.get(row['s_src'])
        if not source_id:
            continue
        published = norm_time(row['s_time'])
        if not published:
            continue
        meta = SOURCES[source_id]
        legacy_md5 = row['s_md5'] or ''
        cves = cve_ids(row['s_cves'] or '')
        if source_id == 'nvd' and len(cves) == 1:
            key = cves[0]
        elif source_id == 'tophant':
            key = 'legacy:' + legacy_md5
        else:
            key = legacy_md5
        try:
            metadata = json.loads(row['s_metadata'] or '{}')
        except ValueError:
            metadata = {}
        records.append({
            'id': make_id(source_id, key),
            'source_id': source_id,
            'source': meta['name'],
            'kind': meta['kind'],
            'key': key,
            'display_id': row['s_cves'] or '',
            'cve': ', '.join(cves),
            'title': (row['s_title'] or '').strip() or '(无标题)',
            'summary': row['s_info'] or '',
            'url': row['s_url'] or '',
            'severity': normalize_severity(row['s_severity']),
            'published': published,
            'metadata': metadata if isinstance(metadata, dict) else {},
        })
    migrated = 0
    for index in range(0, len(records), 3000):
        migrated += len(store.upsert_items(records[index:index + 3000]))
    print('旧库迁移：候选 %d 条，实际写入 %d 条' % (len(records), migrated))
    return migrated


def print_summary(statuses, new_by_source):
    print('\n采集结果（%s）' % utc_now())
    for source_id, meta in SOURCES.items():
        status = statuses.get(source_id)
        if not status:
            continue
        flag = 'OK  ' if status.get('ok') else 'FAIL'
        detail = status.get('error') or ''
        print('  [%s] %-24s 共 %-5d 新增 %-4d %s' % (
            flag, meta['name'], status.get('count', 0), len(new_by_source.get(source_id, [])), detail))


def main(argv=None):
    parser = argparse.ArgumentParser(description='Threat Intel Hub：威胁情报聚合采集、看板与推送')
    parser.add_argument('--no-notify', action='store_true', help='不发送通知')
    parser.add_argument('--site-only', action='store_true', help='不联网采集，仅重新生成看板与归档')
    parser.add_argument('--migrate-legacy', default='', help='导入旧 threat-broadcast 的 data/cves.db 历史记录')
    args = parser.parse_args(argv)

    store = Store(settings.database['dbpath'])
    exit_code = 0
    try:
        if store.count() == 0 and not args.migrate_legacy:
            seeded = seed_from_archives(store, Path(ROOT) / 'docs' / 'data' / 'archives')
            if seeded:
                print('从月度归档恢复 %d 条记录' % seeded)
        if args.migrate_legacy:
            migrate_legacy(store, args.migrate_legacy)

        new_ids = []
        if not args.site_only:
            disabled = settings.crawler.get('disabled_sources') or []
            statuses, new_by_source = run_collect(store, disabled)
            print_summary(statuses, new_by_source)
            new_ids = [item_id for ids in new_by_source.values() for item_id in ids]
            failed = [sid for sid, status in statuses.items() if not status.get('ok')]
            print('共 %d 个来源：成功 %d，失败 %d；本轮新增 %d 条' % (
                len(statuses), len(statuses) - len(failed), len(failed), len(new_ids)))
            if statuses and len(failed) == len(statuses):
                print('所有来源均失败，请检查网络或来源配置', file=sys.stderr)
                exit_code = 1

        written = export_archives(store, Path(ROOT) / 'docs' / 'data' / 'archives')
        info = site.render(store)
        print('看板已生成：窗口内 %d 条，活跃来源 %d 个；更新归档 %d 个文件' % (
            info['records'], info['sources'], len(written)))
        print('数据文件：docs/data/latest.json（%d 条）' % info['records'])

        if not args.no_notify and new_ids:
            results = notify.notify_new(store, new_ids)
            for result in results:
                print('通知 %s：%s%s' % (
                    result['channel'], '成功' if result['ok'] else '失败',
                    '' if result['ok'] else ' %s' % result['error']))
    finally:
        store.close()
    return exit_code


if __name__ == '__main__':
    raise SystemExit(main())
