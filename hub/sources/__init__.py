"""来源注册表与统一采集调度：合并 EXP/threat-broadcast 与 AegisOps 两边的 21 个来源。"""

import asyncio
import logging
import re
from concurrent.futures import ThreadPoolExecutor

from hub.sources import cn
from hub.sources.exp.ai_discoveries import AISLE, MozillaAI
from hub.sources.exp.base import CVEInfo
from hub.sources.exp.nsfocus import Nsfocus
from hub.sources.exp.tenable import Tenable
from hub.sources.exp.vendor_advisories import Cisco, Fortinet, MSRC, PaloAlto, RedHat, ZDI
from hub.sources.exp.vulnerability_wiki import VulnerabilityWiki
from hub.util import cve_ids, make_id, norm_time, normalize_severity, utc_now

log = logging.getLogger('hub.sources')

KIND_LABELS = {
    'vuln': '漏洞库',
    'vendor': '厂商通告',
    'ai': 'AI 发现',
    'intel': '威胁情报',
    'kev': '已知利用',
    'wiki': '漏洞 Wiki',
    'news': '安全资讯',
}

# source_id -> 名称 / 类型 / 采集适配器。顺序即看板来源下拉顺序。
SOURCES = {
    'nvd': {'name': 'NVD', 'kind': 'vuln', 'adapter': 'cn'},
    'threatbook': {'name': '微步在线', 'kind': 'intel', 'adapter': 'cn'},
    'aliyun': {'name': '阿里云漏洞库', 'kind': 'vuln', 'adapter': 'cn'},
    'tophant': {'name': '斗象漏洞情报', 'kind': 'intel', 'adapter': 'cn'},
    'chaitin': {'name': '长亭漏洞库', 'kind': 'vuln', 'adapter': 'cn'},
    'nsfocus': {'name': '绿盟', 'kind': 'vuln', 'adapter': 'exp', 'factory': Nsfocus},
    'tenable': {'name': 'Tenable (Nessus)', 'kind': 'vuln', 'adapter': 'exp', 'factory': Tenable},
    'msrc': {'name': 'Microsoft MSRC', 'kind': 'vendor', 'adapter': 'exp', 'factory': MSRC},
    'redhat': {'name': 'Red Hat', 'kind': 'vendor', 'adapter': 'exp', 'factory': RedHat},
    'cisco': {'name': 'Cisco', 'kind': 'vendor', 'adapter': 'exp', 'factory': Cisco},
    'paloalto': {'name': 'Palo Alto Networks', 'kind': 'vendor', 'adapter': 'exp', 'factory': PaloAlto},
    'fortinet': {'name': 'Fortinet', 'kind': 'vendor', 'adapter': 'exp', 'factory': Fortinet},
    'zdi': {'name': 'ZDI', 'kind': 'vendor', 'adapter': 'exp', 'factory': ZDI},
    'cisa': {'name': 'CISA KEV', 'kind': 'kev', 'adapter': 'cn'},
    'aisle': {'name': 'AISLE（AI 发现）', 'kind': 'ai', 'adapter': 'exp', 'factory': AISLE},
    'mozilla': {'name': 'Mozilla（AI 发现）', 'kind': 'ai', 'adapter': 'exp', 'factory': MozillaAI},
    'vulnwiki': {'name': 'Vulnerability-Wiki-PoC', 'kind': 'wiki', 'adapter': 'exp',
                 'factory': VulnerabilityWiki},
    'antimalware': {'name': 'Anti-Malware.ru', 'kind': 'news', 'adapter': 'cn'},
    'techradar': {'name': 'TechRadar 安全', 'kind': 'news', 'adapter': 'cn'},
    'hookphish': {'name': 'HookPhish', 'kind': 'news', 'adapter': 'cn'},
    'infostealers': {'name': 'Infostealers', 'kind': 'news', 'adapter': 'cn'},
}

# 国内来源（中国境内机构运营的公开情报源），用于看板「国内来源 / 国外来源」分组筛选。
DOMESTIC_SOURCE_IDS = frozenset({'threatbook', 'aliyun', 'tophant', 'chaitin', 'nsfocus'})

# 北京时间口径的来源（其余 cn 来源按 UTC；日期字符串本身不受影响）
CN_BEIJING_SOURCES = {'threatbook', 'aliyun', 'tophant', 'chaitin', 'antimalware',
                      'techradar', 'hookphish', 'infostealers'}

_HEX32 = re.compile(r'^[0-9a-f]{32}$')


def _clean_text(value, limit=None):
    text = ' '.join(str(value or '').split())
    return text[:limit] if limit else text


def exp_to_record(source_id, cve):
    meta = SOURCES[source_id]
    key = cve.MD5()
    identifier = cve.id or ''
    return {
        'id': make_id(source_id, key),
        'source_id': source_id,
        'source': meta['name'],
        'kind': meta['kind'],
        'key': key,
        'display_id': identifier,
        'cve': ', '.join(cve_ids(identifier)),
        'title': _clean_text(cve.title) or '(无标题)',
        'summary': str(cve.info or '').strip(),
        'url': str(cve.url or '').strip(),
        'severity': normalize_severity(cve.severity),
        'published': norm_time(cve.time),
        'metadata': cve.metadata if isinstance(cve.metadata, dict) else {},
    }


def cn_to_record(row):
    source_id = row['source_id']
    meta = SOURCES[source_id]
    key = str(row.get('key') or '')
    identifier = (row.get('cve') or '').strip()
    display_id = identifier or (key if key and not _HEX32.match(key) else '')
    assume = 'Asia/Shanghai' if source_id in CN_BEIJING_SOURCES else 'UTC'
    metadata = {'publisher': row.get('source') or meta['name'], 'source_key': key}
    return {
        'id': make_id(source_id, key),
        'source_id': source_id,
        'source': meta['name'],
        'kind': meta['kind'],
        'key': key,
        'display_id': display_id,
        'cve': ', '.join(cve_ids(identifier)),
        'title': _clean_text(row.get('title'), 500) or '(无标题)',
        'summary': str(row.get('info') or '').strip(),
        'url': str(row.get('url') or '').strip(),
        'severity': normalize_severity(row.get('severity')),
        'published': norm_time(row.get('published'), assume=assume),
        'metadata': metadata,
    }


def _aisle_archive(store):
    """把已归档的 AISLE 记录还原成 CVEInfo，供采集器跳过已抓过的详情页。"""
    archived = {}
    for record in store.items_by_source('aisle'):
        cve = CVEInfo()
        cve.src = record['source']
        cve.id = record['cve'] or record['display_id']
        cve.title = record['title']
        cve.time = record['published']
        cve.info = record['summary']
        cve.url = record['url']
        cve.severity = record['severity'].upper() if record['severity'] != 'unknown' else ''
        if record['url']:
            archived[record['url']] = cve
    return archived


def _run_exp(source_id, archived):
    """执行单个 EXP 源，返回 (source_id, records, status)；不抛出异常。"""
    meta = SOURCES[source_id]
    started = utc_now()
    started_ts = utc_now()
    try:
        if meta['factory'] is AISLE:
            crawler = AISLE(archived=archived)
        else:
            crawler = meta['factory']()
        cves = crawler.fetch_cves()
        records = [exp_to_record(source_id, cve) for cve in cves if (cve.title or '').strip()]
        return source_id, records, {'ok': True, 'count': len(records), 'error': '', 'attempted': started_ts}
    except Exception as exc:  # noqa: BLE001 采集源异常需隔离，单源失败不拖垮全局
        log.warning('来源 %s 采集失败：%s: %s', source_id, type(exc).__name__, exc)
        return source_id, [], {'ok': False, 'count': 0, 'error': '%s: %s' % (type(exc).__name__, exc),
                               'attempted': started_ts}


def run_collect(store, disabled=()):
    """采集所有启用来源并写入 store；返回 {source_id: status}。"""
    disabled = set(disabled or ())
    statuses = {}
    upserted = []
    started = utc_now()

    exp_ids = [sid for sid, meta in SOURCES.items()
               if meta['adapter'] == 'exp' and sid not in disabled]
    archived = _aisle_archive(store) if 'aisle' in exp_ids else {}

    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = [pool.submit(_run_exp, sid, archived) for sid in exp_ids]
        for future in futures:
            sid, records, status = future.result()
            statuses[sid] = status
            upserted.append((sid, records))

    cn_ids = {sid for sid, meta in SOURCES.items() if meta['adapter'] == 'cn' and sid not in disabled}
    if cn_ids:
        try:
            rows, cn_status = asyncio.run(cn.collect_all())
            grouped = {}
            for row in rows:
                if row.get('source_id') in cn_ids:
                    grouped.setdefault(row['source_id'], []).append(cn_to_record(row))
            for sid in cn_ids:
                state = cn_status.get(sid, {'ok': False, 'count': 0, 'error': '未执行'})
                statuses[sid] = {
                    'ok': bool(state.get('ok')),
                    'count': len(grouped.get(sid, [])),
                    'error': state.get('error') or '',
                }
                upserted.append((sid, grouped.get(sid, [])))
        except Exception as exc:  # noqa: BLE001
            log.warning('CN 来源批次失败：%s', exc)
            for sid in cn_ids:
                statuses[sid] = {'ok': False, 'count': 0, 'error': '%s: %s' % (type(exc).__name__, exc)}
                upserted.append((sid, []))

    seen = utc_now()
    new_by_source = {}
    for sid, records in upserted:
        new_by_source[sid] = store.upsert_items(records, seen=seen) if records else []

    for sid, status in statuses.items():
        store.save_source_run(sid, SOURCES[sid]['name'], status['ok'], status['count'],
                              len(new_by_source.get(sid, [])), status.get('error', ''), when=started)
    return statuses, new_by_source
