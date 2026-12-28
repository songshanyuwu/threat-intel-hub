"""零依赖的 MCP stdio 服务，把威胁情报库暴露为工具供 AI 客户端调用。

启动：python mcp_server.py [--db data/intel.db] [--latest docs/data/latest.json]
协议：MCP JSON-RPC 2.0 over stdio（每行一个 JSON 消息）。
"""

import argparse
import json
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from hub.config import ROOT, settings
from hub.sources import KIND_LABELS, SOURCES
from hub.util import SEVERITY_LABELS, SEVERITY_ORDER, normalize_severity, severity_rank

SERVER_INFO = {'name': 'threat-intel-hub', 'version': '1.0.0'}
DEFAULT_PROTOCOL = '2024-11-05'

INSTRUCTIONS = (
    '威胁情报检索工具。数据来自 21 个公开来源（国内外漏洞库、厂商通告、AI 发现、安全资讯），'
    '收录近 90 天及历史归档；按发布时间（UTC）倒序返回。'
)


def _brief(record):
    return {
        'id': record.get('display_id') or '',
        'cve': record.get('cve') or '',
        'title': record.get('title') or '',
        'source': record.get('source') or '',
        'source_id': record.get('source_id') or '',
        'kind': record.get('kind') or '',
        'severity': record.get('severity') or 'unknown',
        'published': record.get('published') or '',
        'url': record.get('url') or '',
        'summary': (record.get('summary') or '')[:260],
    }


def _full(record):
    item = _brief(record)
    item['summary'] = record.get('summary') or ''
    item['metadata'] = record.get('metadata') or {}
    return item


class DataSource:
    """优先读取 SQLite；本地没有建库时回退到仓库自带的 docs/data/latest.json。"""

    def __init__(self, db_path=None, latest_path=None):
        self.records = []
        self.runs = {}
        self.origin = ''
        db = Path(db_path or settings.database['dbpath'])
        latest = Path(latest_path or Path(ROOT) / 'docs' / 'data' / 'latest.json')
        if db.exists():
            self._load_db(db)
        elif latest.exists():
            self._load_latest(latest)

    def _load_db(self, path):
        uri = path.resolve().as_uri() + '?mode=ro'
        try:
            conn = sqlite3.connect(uri, uri=True)
        except sqlite3.Error:
            conn = sqlite3.connect(str(path))
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute('SELECT * FROM items').fetchall()
        except sqlite3.Error:
            conn.close()
            self.records = []
            self.origin = 'empty'
            return
        records = []
        for row in rows:
            record = dict(row)
            try:
                record['metadata'] = json.loads(record.get('metadata') or '{}')
            except (TypeError, ValueError):
                record['metadata'] = {}
            record['display_id'] = record.get('display_id') or ''
            records.append(record)
        self.records = records
        try:
            self.runs = {row['source_id']: dict(row) for row in
                         conn.execute('SELECT * FROM source_runs').fetchall()}
        except sqlite3.Error:
            self.runs = {}
        conn.close()
        self.origin = str(path)

    def _load_latest(self, path):
        try:
            data = json.loads(path.read_text('utf-8'))
        except (OSError, ValueError):
            return
        for item in data.get('records', []):
            severity = normalize_severity(item.get('severity'))
            self.records.append({
                'id': item.get('md5') or '',
                'source_id': item.get('source_id') or '',
                'source': item.get('source') or '',
                'kind': item.get('kind') or '',
                'display_id': item.get('id') or '',
                'cve': item.get('cve') or '',
                'title': item.get('title') or '',
                'summary': item.get('summary') or '',
                'url': item.get('url') or '',
                'severity': severity,
                'published': item.get('time') or '',
                'metadata': item.get('metadata') or {},
            })
        self.origin = str(path)

    def source_names(self):
        mapping = {sid: meta['name'] for sid, meta in SOURCES.items()}
        for record in self.records:
            if record.get('source_id'):
                mapping.setdefault(record['source_id'], record.get('source') or record['source_id'])
        return mapping

    def resolve_source(self, value):
        value = str(value or '').strip()
        if not value:
            return ''
        lowered = value.lower()
        for sid, name in self.source_names().items():
            if value in (sid, name) or lowered == sid.lower() or lowered == name.lower():
                return sid
        return '__none__'

    def search(self, query='', source='', severity='', days=0, limit=20):
        source_id = self.resolve_source(source)
        severity = normalize_severity(severity) if severity else ''
        cutoff = ''
        if int(days or 0) > 0:
            cutoff = (datetime.now(timezone.utc) - timedelta(days=int(days))).strftime('%Y-%m-%d %H:%M:%S')
        query = str(query or '').strip().lower()
        result = []
        for record in self.records:
            if source_id and record.get('source_id') != source_id:
                continue
            if severity and normalize_severity(record.get('severity')) != severity:
                continue
            if cutoff and (record.get('published') or '') < cutoff:
                continue
            if query:
                haystack = ' '.join(str(record.get(key) or '') for key in
                                    ('display_id', 'cve', 'title', 'summary', 'url', 'source')).lower()
                if query not in haystack:
                    continue
            result.append(record)
        result.sort(key=lambda r: (r.get('published') or '', r.get('id') or ''), reverse=True)
        return result[:max(1, min(int(limit or 20), 100))]

    def by_identifier(self, identifier):
        key = str(identifier or '').strip()
        if not key:
            return []
        upper = key.upper()
        exact, cve_match = [], []
        for record in self.records:
            ids = (record.get('display_id') or '').upper()
            cves = (record.get('cve') or '').upper()
            if record.get('id') == key or ids == upper:
                exact.append(record)
            elif upper in cves.split(', ') or upper in cves:
                cve_match.append(record)
        result = exact or cve_match
        result.sort(key=lambda r: (r.get('published') or '', r.get('id') or ''), reverse=True)
        return result[:30]

    def stats(self, days=0):
        cutoff = ''
        if int(days or 0) > 0:
            cutoff = (datetime.now(timezone.utc) - timedelta(days=int(days))).strftime('%Y-%m-%d %H:%M:%S')
        total = 0
        by_severity = {level: 0 for level in SEVERITY_ORDER}
        by_source, by_kind = {}, {}
        for record in self.records:
            if cutoff and (record.get('published') or '') < cutoff:
                continue
            total += 1
            by_severity[normalize_severity(record.get('severity'))] += 1
            name = record.get('source') or record.get('source_id') or '未知'
            by_source[name] = by_source.get(name, 0) + 1
            kind = KIND_LABELS.get(record.get('kind') or '', record.get('kind') or '其他')
            by_kind[kind] = by_kind.get(kind, 0) + 1
        return {'total': total, 'by_severity': by_severity, 'by_source': by_source, 'by_kind': by_kind,
                'min_severity_label': {k: SEVERITY_LABELS[k] for k in SEVERITY_ORDER}}


TOOLS = [
    {
        'name': 'search_intel',
        'description': '按关键词、来源、严重等级、最近天数检索威胁情报（标题、CVE、摘要、来源）。',
        'inputSchema': {
            'type': 'object',
            'properties': {
                'query': {'type': 'string', 'description': '关键词，例如 CVE-2026-1234、Apache、RCE'},
                'source': {'type': 'string', 'description': '来源 id 或名称，例如 nvd、微步在线'},
                'severity': {'type': 'string', 'enum': list(SEVERITY_ORDER),
                             'description': '严重等级：critical/high/medium/low/none/unknown'},
                'days': {'type': 'integer', 'minimum': 0, 'description': '仅返回最近 N 天发布的情报，0 为不限'},
                'limit': {'type': 'integer', 'minimum': 1, 'maximum': 100, 'description': '返回条数，默认 20'},
            },
        },
    },
    {
        'name': 'get_intel',
        'description': '按 CVE 编号、情报编号或记录 id 查询详情，返回所有来源的对应记录。',
        'inputSchema': {
            'type': 'object',
            'required': ['identifier'],
            'properties': {'identifier': {'type': 'string', 'description': 'CVE 编号或情报编号'}},
        },
    },
    {
        'name': 'latest_intel',
        'description': '获取最新发布的情报列表，可按等级或来源过滤。',
        'inputSchema': {
            'type': 'object',
            'properties': {
                'limit': {'type': 'integer', 'minimum': 1, 'maximum': 100, 'description': '返回条数，默认 20'},
                'severity': {'type': 'string', 'enum': list(SEVERITY_ORDER)},
                'source': {'type': 'string', 'description': '来源 id 或名称'},
            },
        },
    },
    {
        'name': 'list_sources',
        'description': '列出所有情报来源、类型、最近一次采集状态与错误信息。',
        'inputSchema': {'type': 'object', 'properties': {}},
    },
    {
        'name': 'intel_stats',
        'description': '统计情报数量：按严重等级、来源、类型分布。',
        'inputSchema': {
            'type': 'object',
            'properties': {'days': {'type': 'integer', 'minimum': 0, 'description': '仅统计最近 N 天，0 为全部'}},
        },
    },
]


def call_tool(data, name, arguments):
    arguments = arguments or {}
    if name == 'search_intel':
        rows = data.search(arguments.get('query', ''), arguments.get('source', ''),
                           arguments.get('severity', ''), arguments.get('days', 0),
                           arguments.get('limit', 20))
        return {'total_returned': len(rows), 'records': [_brief(r) for r in rows]}
    if name == 'latest_intel':
        rows = data.search('', arguments.get('source', ''), arguments.get('severity', ''), 0,
                           arguments.get('limit', 20))
        return {'total_returned': len(rows), 'records': [_brief(r) for r in rows]}
    if name == 'get_intel':
        rows = data.by_identifier(arguments.get('identifier', ''))
        if not rows:
            return {'found': False, 'records': [],
                    'message': '未找到该编号的记录（可能超出本地收录范围）'}
        return {'found': True, 'records': [_full(r) for r in rows]}
    if name == 'list_sources':
        result = []
        for sid, meta in SOURCES.items():
            run = data.runs.get(sid, {})
            result.append({
                'id': sid, 'name': meta['name'], 'kind': meta['kind'],
                'kind_label': KIND_LABELS.get(meta['kind'], ''),
                'ok': bool(run.get('ok')), 'count': run.get('count', 0),
                'new_count': run.get('new_count', 0), 'error': run.get('error', ''),
                'last_run': run.get('last_run', ''), 'last_success': run.get('last_success', ''),
            })
        return {'sources': result}
    if name == 'intel_stats':
        return data.stats(arguments.get('days', 0))
    return {'error': '未知工具：%s' % name}


def handle(message, data, protocol=DEFAULT_PROTOCOL):
    """处理单条 JSON-RPC 消息，返回响应 dict；通知类消息返回 None。"""
    if not isinstance(message, dict):
        return {'jsonrpc': '2.0', 'id': None, 'error': {'code': -32600, 'message': 'Invalid Request'}}
    method = message.get('method')
    msg_id = message.get('id')
    is_notification = 'id' not in message
    if method == 'initialize':
        requested = (message.get('params') or {}).get('protocolVersion') or DEFAULT_PROTOCOL
        result = {
            'protocolVersion': requested,
            'capabilities': {'tools': {}},
            'serverInfo': SERVER_INFO,
            'instructions': INSTRUCTIONS,
        }
        return None if is_notification else {'jsonrpc': '2.0', 'id': msg_id, 'result': result}
    if method in ('notifications/initialized', 'initialized', 'notifications/cancelled'):
        return None
    if method == 'ping':
        return {'jsonrpc': '2.0', 'id': msg_id, 'result': {}}
    if method == 'tools/list':
        return {'jsonrpc': '2.0', 'id': msg_id, 'result': {'tools': TOOLS}}
    if method == 'tools/call':
        params = message.get('params') or {}
        name = params.get('name')
        try:
            payload = call_tool(data, name, params.get('arguments') or {})
            text = json.dumps(payload, ensure_ascii=False)
            result = {'content': [{'type': 'text', 'text': text}], 'isError': False}
        except Exception as exc:  # noqa: BLE001
            result = {'content': [{'type': 'text', 'text': '工具执行失败：%s' % exc}], 'isError': True}
        return {'jsonrpc': '2.0', 'id': msg_id, 'result': result}
    if is_notification:
        return None
    return {'jsonrpc': '2.0', 'id': msg_id,
            'error': {'code': -32601, 'message': 'Method not found: %s' % method}}


def serve(data, stdin=None, stdout=None):
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except ValueError:
            response = {'jsonrpc': '2.0', 'id': None,
                        'error': {'code': -32700, 'message': 'Parse error'}}
        else:
            response = handle(message, data)
        if response is not None:
            stdout.write(json.dumps(response, ensure_ascii=False) + '\n')
            stdout.flush()


def main(argv=None):
    parser = argparse.ArgumentParser(description='Threat Intel Hub MCP stdio server')
    parser.add_argument('--db', default=None, help='SQLite 路径，默认 data/intel.db')
    parser.add_argument('--latest', default=None, help='无 SQLite 时回退的 latest.json 路径')
    args = parser.parse_args(argv)
    data = DataSource(args.db, args.latest)
    if not data.records:
        sys.stderr.write('警告：未加载到情报数据，请先运行 python main.py 或检查 docs/data/latest.json\n')
    serve(data)


if __name__ == '__main__':
    main()
