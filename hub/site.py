"""静态看板生成：docs/index.html、docs/data/latest.json、docs/data/sources.json。"""

import hashlib
import json
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from html import escape
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape

from hub.config import ROOT, settings
from hub.sources import DOMESTIC_SOURCE_IDS, KIND_LABELS, SOURCES
from hub.util import SEVERITY_LABELS

SEVERITY_KEYS = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'NONE', 'UNKNOWN')

TABLE_TPL = """<table id="vulnerability-table" class="dataintable intelligence-table">
  <thead><tr><th scope="col">漏洞编号</th><th scope="col">漏洞描述</th><th scope="col">漏洞等级</th><th scope="col">来源</th><th scope="col">披露时间 <span aria-hidden="true">↓</span></th><th scope="col"><span class="sr-only">原始披露</span></th></tr></thead>
  <tbody id="vulnerability-rows">%(rows)s</tbody>
</table>"""

ROW_TPL = """<tr>
  <td class="cve-id">%(id)s</td>
  <td class="vuln-title">%(title)s</td>
  <td><span class="severity severity-%(severity_class)s">%(severity)s</span></td>
  <td><span class="source-name">%(source)s</span></td>
  <td class="disclosed-at">%(time)s</td>
  <td>%(link)s</td>
</tr>"""


def page_record(record):
    """把内部记录转换为前端看板使用的字段结构。"""
    severity = (record.get('severity') or 'unknown').upper()
    if severity not in SEVERITY_KEYS:
        severity = 'UNKNOWN'
    return {
        'id': record.get('display_id') or '',
        'md5': record['id'],
        'cve': record.get('cve') or '',
        'title': record.get('title') or '',
        'source': record.get('source') or '',
        'source_id': record.get('source_id') or '',
        'kind': record.get('kind') or '',
        'kind_label': KIND_LABELS.get(record.get('kind') or '', ''),
        'region': 'domestic' if record.get('source_id') in DOMESTIC_SOURCE_IDS else 'overseas',
        'time': record.get('published') or '',
        'url': record.get('url') or '',
        'severity': severity,
        'summary': record.get('summary') or '',
        'metadata': record.get('metadata') or {},
    }


def _asset_version(relative_path):
    return hashlib.sha256(Path(ROOT, 'docs', relative_path).read_bytes()).hexdigest()[:12]


FEED_LIMIT = 100


def _rss_date(value):
    try:
        dt = datetime.strptime((value or '')[:19], '%Y-%m-%d %H:%M:%S').replace(tzinfo=timezone.utc)
        return format_datetime(dt, usegmt=True)
    except (TypeError, ValueError):
        return ''


def _rss_feed(records, now, base_url, title, limit=FEED_LIMIT):
    """生成 RSS 2.0 订阅源，取最新 limit 条记录。"""
    base = (base_url or '').rstrip('/') + '/'
    feed_url = base + 'feed.xml'
    parts = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">',
        '<channel>',
        '<title>%s</title>' % xml_escape(title),
        '<link>%s</link>' % xml_escape(base),
        '<description>公开漏洞情报聚合：漏洞库、厂商通告、AI 发现与安全资讯，每 3 小时自动更新。</description>',
        '<language>zh-CN</language>',
        '<lastBuildDate>%s</lastBuildDate>' % format_datetime(now, usegmt=True),
        '<atom:link href="%s" rel="self" type="application/rss+xml"/>' % xml_escape(feed_url),
    ]
    for record in records[:limit]:
        url = record.get('url') or ''
        link = url if url.startswith(('http://', 'https://')) else base
        title_text = record.get('title') or record.get('id') or '未命名情报'
        severity = SEVERITY_LABELS.get((record.get('severity') or 'unknown').lower(), '未知')
        desc = ' · '.join(x for x in (record.get('source'), record.get('kind_label'), severity) if x)
        if record.get('summary'):
            desc += '\n' + record['summary']
        parts.extend([
            '<item>',
            '<title>%s</title>' % xml_escape(title_text),
            '<link>%s</link>' % xml_escape(link),
            '<guid isPermaLink="false">%s</guid>' % xml_escape(record.get('md5') or record.get('id') or link),
        ])
        pub = _rss_date(record.get('time'))
        if pub:
            parts.append('<pubDate>%s</pubDate>' % pub)
        if record.get('kind_label'):
            parts.append('<category>%s</category>' % xml_escape(record['kind_label']))
        if record.get('source'):
            parts.append('<category>%s</category>' % xml_escape(record['source']))
        parts.extend([
            '<description>%s</description>' % xml_escape(desc),
            '</item>',
        ])
    parts.extend(['</channel>', '</rss>', ''])
    return '\n'.join(parts)


def _row_html(record):
    values = {
        'id': escape(record['id'] or '未编号'),
        'title': escape(record['title']),
        'severity': SEVERITY_LABELS[record['severity'].lower()],
        'severity_class': record['severity'].lower(),
        'source': escape(record['source']),
        'time': escape(record['time'][:10] if record['time'] else ''),
        'link': '',
    }
    if record['url'].startswith(('http://', 'https://')):
        values['link'] = ('<a class="detail-link" target="_blank" rel="noopener noreferrer" '
                          'href="%s" aria-label="查看原始披露">详情 ↗</a>' % escape(record['url']))
    return ROW_TPL % values


def _source_status_html(runs, disabled):
    rows = []
    by_id = {run['source_id']: run for run in runs}
    for source_id in disabled:
        meta = SOURCES.get(source_id)
        if meta:
            rows.append('<li>%s：已在配置中停用</li>' % escape(meta['name']))
    for source_id, meta in SOURCES.items():
        run = by_id.get(source_id)
        if run and not run['ok'] and source_id not in disabled:
            rows.append('<li>%s：%s</li>' % (escape(meta['name']), escape(run['error'] or '采集失败')))
    if not rows:
        return ''
    return ('<details open><summary>来源状态（异常 %d 项）</summary><ul>%s</ul></details>'
            % (len(rows), ''.join(rows)))


def render(store, docs_dir=None):
    """生成看板与数据接口文件，返回概览信息。"""
    docs_dir = Path(docs_dir or Path(ROOT) / 'docs')
    data_dir = docs_dir / 'data'
    data_dir.mkdir(parents=True, exist_ok=True)
    window_days = int(settings.site.get('window_days', 90))
    top_limit = int(settings.site.get('top_limit', 30))
    disabled = list(settings.crawler.get('disabled_sources') or [])
    active = [sid for sid in SOURCES if sid not in disabled]

    now = datetime.now(timezone.utc)
    since = (now - timedelta(days=window_days)).strftime('%Y-%m-%d %H:%M:%S')
    records = [page_record(row) for row in store.records_since(since, active)]
    records.sort(key=lambda item: (item['time'], item['md5']), reverse=True)

    runs = store.source_runs()
    run_by_id = {run['source_id']: run for run in runs}
    sources_payload = {
        'generated_at': now.strftime('%Y-%m-%d %H:%M:%S'),
        'generated_iso': now.isoformat(),
        'window_days': window_days,
        'sources': [{
            'id': sid, 'name': meta['name'], 'kind': meta['kind'],
            'kind_label': KIND_LABELS.get(meta['kind'], ''),
            'disabled': sid in disabled,
            'ok': bool(run_by_id.get(sid, {}).get('ok')),
            'count': run_by_id.get(sid, {}).get('count', 0),
            'new_count': run_by_id.get(sid, {}).get('new_count', 0),
            'error': run_by_id.get(sid, {}).get('error', ''),
            'last_run': run_by_id.get(sid, {}).get('last_run', ''),
            'last_success': run_by_id.get(sid, {}).get('last_success', ''),
        } for sid, meta in SOURCES.items()],
    }
    latest_payload = {
        'generated_at': now.strftime('%Y-%m-%d %H:%M:%S'),
        'generated_iso': now.isoformat(),
        'window_days': window_days,
        'total_count': len(records),
        'records': records,
    }
    (data_dir / 'latest.json').write_text(
        json.dumps(latest_payload, ensure_ascii=False, separators=(',', ':')), encoding='utf-8')
    (data_dir / 'sources.json').write_text(
        json.dumps(sources_payload, ensure_ascii=False, indent=1), encoding='utf-8')
    (docs_dir / 'feed.xml').write_text(
        _rss_feed(records, now, settings.site.get('base_url', ''),
                  settings.site.get('title', 'Threat Intel Hub')),
        encoding='utf-8')

    # 服务端首屏与前端默认筛选一致：威胁情报 + 国内来源。
    default_records = [record for record in records
                       if record['kind'] == 'intel' and record['region'] == 'domestic']
    initial = default_records[:top_limit]
    rows_html = '\n'.join(_row_html(record) for record in initial)

    # 来源筛选状态在前端统一为“选中的具体 source_id 集合”，地区按钮只是批量全选/取消。
    region_names = {'domestic': '国内来源', 'overseas': '国外来源'}
    region_sources = {
        'domestic': [sid for sid in active if sid in DOMESTIC_SOURCE_IDS],
        'overseas': [sid for sid in active if sid not in DOMESTIC_SOURCE_IDS],
    }
    region_buttons = ''.join(
        '<button type="button" role="option" class="region-option" data-value="%s" data-label="%s" '
        'aria-selected="false" data-partial="false" tabindex="-1">'
        '<span class="option-mark" aria-hidden="true"></span>'
        '<span class="option-label">%s</span>'
        '<span class="region-count" aria-hidden="true">%d</span></button>'
        % (region, escape(region_names[region]), escape(region_names[region]), len(region_sources[region]))
        for region in ('domestic', 'overseas') if region_sources[region])
    source_options = ''.join(
        '<button type="button" role="option" data-value="%s" data-label="%s" data-region="%s" '
        'aria-selected="false" tabindex="-1" title="%s">'
        '<span class="option-mark" aria-hidden="true"></span>'
        '<span class="option-label">%s</span></button>'
        % (escape(sid), escape(meta['name']),
           'domestic' if sid in DOMESTIC_SOURCE_IDS else 'overseas',
           escape(meta['name']), escape(meta['name']))
        for sid, meta in SOURCES.items() if sid not in disabled)
    kind_totals = {}
    for record in records:
        kind_totals[record['kind']] = kind_totals.get(record['kind'], 0) + 1
    kind_buttons = ''.join(
        '<button type="button" role="option" data-value="%s" data-label="%s" aria-selected="false" tabindex="-1">'
        '<span class="option-mark" aria-hidden="true"></span>'
        '<span class="option-label">%s</span>'
        '<span class="option-count" aria-hidden="true">%s</span></button>'
        % (kind, escape(label), escape(label),
           ('{:,}'.format(kind_totals.get(kind, 0)) if kind in kind_totals else ''))
        for kind, label in KIND_LABELS.items()
        if kind in kind_totals or kind in {meta['kind'] for meta in SOURCES.values()})
    high_count = sum(record['severity'] in ('CRITICAL', 'HIGH') for record in records)

    template = (Path(ROOT) / 'hub' / 'templates' / 'index.html').read_text('utf-8')
    html = template % {
        'brand_title': escape(settings.site.get('title', 'Threat Intel Hub')),
        'repo': escape(settings.site.get('repo', 'songshanyuwu/threat-intel-hub')),
        'datetime': now.strftime('%Y-%m-%d %H:%M:%S'),
        'generated_iso': now.isoformat(),
        'window_days': window_days,
        'total_count': len(records),
        'high_count': high_count,
        'source_count': len({record['source_id'] for record in records}),
        'region_buttons': region_buttons,
        'source_options': source_options,
        'region_map': escape(json.dumps(region_sources, separators=(',', ':'))),
        'kind_buttons': kind_buttons,
        'default_count': len(default_records),
        'top_limit': top_limit,
        'rows': rows_html,
        'table': TABLE_TPL % {'rows': rows_html},
        'source_status': _source_status_html(runs, disabled),
        'css_version': _asset_version('css/intelligence.css'),
        'js_version': _asset_version('js/app.js'),
    }
    (docs_dir / 'index.html').write_text(html, encoding='utf-8')
    return {'records': len(records), 'sources': len({record['source_id'] for record in records}),
            'generated_at': now.isoformat()}
