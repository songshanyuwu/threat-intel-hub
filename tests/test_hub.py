import gzip
import hashlib
import hmac
import base64
import html as hm
import json
import os
import re
import sqlite3
import tempfile
import unittest
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from hub import archive, mcp_server, notify, site
from hub.sources import DOMESTIC_SOURCE_IDS, SOURCES, cn, cn_to_record, exp_to_record
from hub.sources.exp.base import CVEInfo
from hub.store import Store
from hub.util import (cve_ids, make_id, norm_time, normalize_severity, utc_now)


def record(source_id='nvd', key='CVE-2026-0001', severity='high', published=None, **extra):
    meta = SOURCES[source_id]
    published = utc_now() if published is None else published
    item = {
        'id': make_id(source_id, key),
        'source_id': source_id,
        'source': meta['name'],
        'kind': meta['kind'],
        'key': key,
        'display_id': extra.pop('display_id', 'CVE-2026-0001'),
        'cve': extra.pop('cve', 'CVE-2026-0001'),
        'title': extra.pop('title', '测试漏洞'),
        'summary': extra.pop('summary', '测试摘要'),
        'url': extra.pop('url', 'https://example.com/' + key),
        'severity': severity,
        'published': published,
        'metadata': extra.pop('metadata', {}),
    }
    item.update(extra)
    return item


class UtilTests(unittest.TestCase):
    def test_severity_aliases_and_unknown(self):
        self.assertEqual(normalize_severity('CRITICAL'), 'critical')
        self.assertEqual(normalize_severity('重要'), 'high')
        self.assertEqual(normalize_severity('Moderate'), 'medium')
        self.assertEqual(normalize_severity('低危'), 'low')
        self.assertEqual(normalize_severity(''), 'unknown')
        self.assertEqual(normalize_severity('待定'), 'unknown')

    def test_norm_time_utc_and_beijing(self):
        self.assertEqual(norm_time('2026-12-28 08:00:00', assume='Asia/Shanghai'), '2026-12-28 00:00:00')
        self.assertEqual(norm_time('2026-12-28T08:00:00+08:00'), '2026-12-28 00:00:00')
        self.assertEqual(norm_time('2026-12-28'), '2026-12-28 00:00:00')
        self.assertEqual(norm_time('2026-12-28T01:02:03.1234567Z'), '2026-12-28 01:02:03')
        self.assertEqual(norm_time('yt'), '')
        self.assertEqual(norm_time('Mon, 28 Dec 2026 01:02:03 GMT'), '2026-12-28 01:02:03')

    def test_cve_ids_dedup_upper(self):
        self.assertEqual(cve_ids('cve-2026-1234 和 CVE-2026-1234, CVE-2026-5678'),
                         ['CVE-2026-1234', 'CVE-2026-5678'])


class SourceRegistryTests(unittest.TestCase):
    def test_source_registry_covers_both_projects(self):
        self.assertEqual(len(SOURCES), 21)
        self.assertEqual(len({meta['name'] for meta in SOURCES.values()}), 21)
        self.assertEqual(len({meta['kind'] for meta in SOURCES.values()}), 7)
        exp_ids = {sid for sid, meta in SOURCES.items() if meta['adapter'] == 'exp'}
        cn_ids = {sid for sid, meta in SOURCES.items() if meta['adapter'] == 'cn'}
        self.assertEqual(len(exp_ids), 11)
        self.assertEqual(len(cn_ids), 10)
        self.assertTrue(cn_ids <= set(cn.SOURCES), 'CN 源必须都在 AegisOps 采集器的 SOURCES 中')
        self.assertIn('tenable', exp_ids)
        self.assertNotIn('tenable', cn_ids)

    def test_exp_record_conversion(self):
        cve = CVEInfo()
        cve.id, cve.src, cve.title = 'CVE-2026-9999', 'NVD', '  Vulnerability  title  '
        cve.time, cve.url, cve.severity = '2026-12-28 01:00:00', 'https://example.com/1', 'CRITICAL'
        cve.info, cve.metadata = '描述', {'publisher': 'NVD'}
        rec = exp_to_record('nvd', cve)
        self.assertEqual(rec['severity'], 'critical')
        self.assertEqual(rec['title'], 'Vulnerability title')
        self.assertEqual(rec['published'], '2026-12-28 01:00:00')
        self.assertEqual(rec['cve'], 'CVE-2026-9999')
        self.assertEqual(rec['kind'], 'vuln')

    def test_cn_record_timezone_and_display_id(self):
        row = {'source_id': 'threatbook', 'key': 'XVE-2026-1', 'source': '微步在线',
               'cve': '', 'title': '微步情报', 'published': '2026-12-28 08:00:00',
               'info': 'info', 'url': 'https://x.threatbook.com/1', 'severity': 'high'}
        rec = cn_to_record(row)
        self.assertEqual(rec['published'], '2026-12-28 00:00:00')
        self.assertEqual(rec['display_id'], 'XVE-2026-1')
        self.assertEqual(rec['severity'], 'high')
        nvd_row = dict(row, source_id='nvd', key='CVE-2026-1', cve='CVE-2026-1',
                       published='2026-12-28T08:00:00', title='NVD title')
        self.assertEqual(cn_to_record(nvd_row)['published'], '2026-12-28 08:00:00')


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / 'intel.db')

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_upsert_is_idempotent_and_returns_new(self):
        first = self.store.upsert_items([record(), record(key='CVE-2026-0002')])
        self.assertEqual(len(first), 2)
        updated = record(title='更新后的标题')
        second = self.store.upsert_items([updated])
        self.assertEqual(second, [])
        self.assertEqual(self.store.count(), 2)
        self.assertEqual(self.store.get_items([updated['id']])[0]['title'], '更新后的标题')

    def test_search_filters_and_limit(self):
        self.store.upsert_items([
            record(key='CVE-2026-0001', severity='critical', title='Apache RCE'),
            record(source_id='threatbook', key='XVE-1', display_id='XVE-1', cve='',
                   severity='medium', title='某厂商漏洞'),
            record(source_id='nsfocus', key='CVE-2026-0002', display_id='CVE-2026-0002',
                   severity='high', title='Linux 提权', published='2020-01-01 00:00:00'),
        ])
        self.assertEqual(len(self.store.search('apache')), 1)
        self.assertEqual(len(self.store.search('', severity='medium')), 1)
        self.assertEqual(len(self.store.search('', source_id='nsfocus')), 1)
        self.assertEqual(len(self.store.search('', severity='high', days=7)), 0)
        self.assertEqual(len(self.store.search('', limit=1)), 1)

    def test_source_runs_keep_last_success(self):
        self.store.save_source_run('nvd', 'NVD', True, 10, 2)
        run = self.store.source_runs()[0]
        self.assertEqual(run['last_success'], run['last_run'])
        self.store.save_source_run('nvd', 'NVD', False, 0, 0, 'boom')
        run = self.store.source_runs()[0]
        self.assertEqual(run['ok'], 0)
        self.assertTrue(run['last_success'], '失败时不能清空上次成功时间')

    def test_notify_log_dedupe(self):
        self.store.mark_notified(['a', 'b'], 'dingtalk')
        self.assertEqual(self.store.notified_ids('dingtalk', ['a', 'b', 'c']), {'a', 'b'})
        self.assertEqual(self.store.notified_ids('wecom', ['a']), set())


class ArchiveTests(unittest.TestCase):
    def test_export_and_seed_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp) / 'a.db')
            store.upsert_items([
                record(key='CVE-2026-0001', published='2026-12-28 00:00:00', severity='critical'),
                record(key='CVE-2026-0002', published='2026-11-15 10:00:00', severity='low'),
                record(key='CVE-2026-0003', published='', severity='unknown'),
            ])
            archives_dir = Path(tmp) / 'archives'
            written = archive.export_archives(store, archives_dir)
            self.assertEqual(sorted(written), ['2026-11.json.gz', '2026-12.json.gz', 'unknown.json.gz'])
            self.assertEqual(archive.export_archives(store, archives_dir), [])
            with gzip.open(archives_dir / '2026-12.json.gz', 'rt', encoding='utf-8') as handle:
                payload = json.load(handle)
            self.assertEqual(payload['count'], 1)
            self.assertEqual(payload['records'][0]['severity'], 'critical')

            restored = Store(Path(tmp) / 'b.db')
            self.assertEqual(archive.seed_from_archives(restored, archives_dir), 3)
            self.assertEqual(restored.count(), 3)
            self.assertEqual(restored.search('', severity='critical')[0]['id'], record()['id'])
            restored.close()
            store.close()


class SiteTests(unittest.TestCase):
    def test_render_outputs_json_and_html(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp) / 'intel.db')
            store.upsert_items([
                record(source_id='threatbook', key='XVE-2026-0001', display_id='XVE-2026-0001', cve='',
                       severity='critical', title='Apache <script>alert(1)</script>',
                       published='2026-12-28 01:00:00'),
                record(source_id='nvd', key='CVE-2026-0002', display_id='CVE-2026-0002',
                       severity='low', title='默认视图应过滤的国外漏洞',
                       published='2026-12-28 02:00:00'),
            ])
            store.save_source_run('nvd', 'NVD', True, 1, 1)
            docs = Path(tmp) / 'docs'
            (docs / 'css').mkdir(parents=True)
            (docs / 'js').mkdir(parents=True)
            (docs / 'css' / 'intelligence.css').write_text('body{}', 'utf-8')
            (docs / 'js' / 'app.js').write_text('void 0;', 'utf-8')
            info = site.render(store, docs)
            self.assertEqual(info['records'], 2)
            latest = json.loads((docs / 'data' / 'latest.json').read_text('utf-8'))
            self.assertEqual(latest['total_count'], 2)
            by_title = {item['title']: item for item in latest['records']}
            domestic = by_title['Apache <script>alert(1)</script>']
            self.assertEqual(domestic['severity'], 'CRITICAL')
            self.assertEqual(domestic['md5'], record(source_id='threatbook', key='XVE-2026-0001')['id'])
            self.assertEqual(domestic['region'], 'domestic')
            self.assertEqual(by_title['默认视图应过滤的国外漏洞']['region'], 'overseas')
            html = (docs / 'index.html').read_text('utf-8')
            self.assertIn('Apache &lt;script&gt;alert(1)&lt;/script&gt;', html)
            self.assertNotIn('Apache <script>', html, '服务端首屏必须转义标题')
            self.assertNotIn('默认视图应过滤的国外漏洞', html, '首屏默认只渲染威胁情报与国内来源')
            self.assertIn('命中 1 条 / 共 2 条', html)
            self.assertIn('data-value="intel"', html)
            self.assertIn('data-value="domestic"', html)
            self.assertIn('data-value="overseas"', html)
            self.assertIn('class="region-option"', html, '来源弹层需提供地区批量按钮')
            self.assertIn('class="option-mark"', html, '所有多选选项统一用复选标记结构')
            self.assertIn('data-region="domestic"', html)
            self.assertIn('data-region="overseas"', html)
            self.assertEqual(html.count('class="region-option"'), 2)
            disabled = list(site.settings.crawler.get('disabled_sources') or [])
            self.assertEqual(html.count('data-region="'), len([s for s in SOURCES if s not in disabled]),
                             '具体来源选项应覆盖全部启用来源')
            match = re.search(r'data-regions="([^"]+)"', html)
            self.assertIsNotNone(match, '来源弹层需输出地区到具体来源的映射')
            regions = json.loads(hm.unescape(match.group(1)))
            self.assertEqual(set(regions['domestic']), set(DOMESTIC_SOURCE_IDS) - set(disabled))
            self.assertEqual(set(regions['domestic']) | set(regions['overseas']),
                             set(SOURCES) - set(disabled), '地区映射必须与启用的具体来源完全一致')
            self.assertNotIn('%(', html, '模板占位符必须全部替换')
            self.assertIn('data/latest.json', html)
            self.assertIn('application/rss+xml', html)
            self.assertIn('feed.xml', html)
            feed = (docs / 'feed.xml').read_text('utf-8')
            self.assertIn('<rss version="2.0"', feed)
            self.assertIn('Apache &lt;script&gt;alert(1)&lt;/script&gt;', feed)
            self.assertIn('https://example.com/CVE-2026-0002', feed)
            sources = json.loads((docs / 'data' / 'sources.json').read_text('utf-8'))
            self.assertEqual(len(sources['sources']), len(SOURCES))
            store.close()


class NotifyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / 'intel.db')
        self.cfg = {
            'enabled': True, 'min_severity': 'high', 'window_hours': 24, 'max_items': 2,
            'channels': {
                'dingtalk': {'webhook_env': 'T_DING', 'secret_env': 'T_DING_SECRET'},
                'wecom': {'webhook_env': 'T_WECOM'},
                'serverchan': {'sendkey_env': 'T_SCT'},
                'email': {'host_env': 'T_SMTP_HOST', 'port_env': 'T_SMTP_PORT', 'user_env': 'T_SMTP_USER',
                          'pass_env': 'T_SMTP_PASS', 'to_env': 'T_MAIL_TO', 'from_env': 'T_MAIL_FROM'},
            },
        }

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_select_records_threshold_window_and_limit(self):
        now = datetime.now(timezone.utc)
        recent_high = (now - timedelta(hours=1)).strftime('%Y-%m-%d %H:%M:%S')
        recent_critical = (now - timedelta(hours=2)).strftime('%Y-%m-%d %H:%M:%S')
        older_high = (now - timedelta(hours=3)).strftime('%Y-%m-%d %H:%M:%S')
        old_high = (now - timedelta(hours=30)).strftime('%Y-%m-%d %H:%M:%S')
        ids = self.store.upsert_items([
            record(key='a', severity='high', published=recent_high),
            record(key='b', severity='critical', published=recent_critical),
            record(key='c', severity='medium', published=recent_high),
            record(key='d', severity='high', published=old_high),
            record(key='e', severity='high', published=older_high),
        ])
        selected = notify.select_records(self.store, ids, self.cfg, now=now)
        self.assertEqual([r['key'] for r in selected], ['b', 'a'], '严重优先、同级别新优先、最多 max_items 条')

    def test_build_message_contains_links_and_severity(self):
        title, markdown, plain = notify.build_message(
            [{'display_id': 'CVE-2026-1', 'title': '示例漏洞', 'severity': 'high', 'source': 'NVD',
              'url': 'https://example.com/1'}], 'https://site/', 24)
        self.assertIn('1 条', title)
        self.assertIn('CVE-2026-1', markdown)
        self.assertIn('https://example.com/1', markdown)
        self.assertIn('https://site/', markdown)
        self.assertIn('高危', plain)

    def test_dingtalk_signature_and_payload(self):
        captured = {}

        def fake_post(url, json=None, timeout=None):
            captured.update(url=url, json=json)
            response = mock.Mock()
            response.raise_for_status = mock.Mock()
            response.json.return_value = {'errcode': 0}
            return response

        with mock.patch.object(notify.requests, 'post', side_effect=fake_post), \
                mock.patch.object(notify.time, 'time', return_value=1700000000.0):
            notify.send_dingtalk('https://oapi.dingtalk.com/robot/send?access_token=x', 'SECxxx', '标题', '正文')
        expected = urllib.parse.quote_plus(base64.b64encode(hmac.new(
            b'SECxxx', b'1700000000000\nSECxxx', hashlib.sha256).digest()))
        self.assertIn('timestamp=1700000000000', captured['url'])
        self.assertIn('sign=' + expected, captured['url'])
        self.assertEqual(captured['json']['msgtype'], 'markdown')
        self.assertEqual(captured['json']['markdown']['title'], '标题')

    def test_notify_new_channels_and_marking(self):
        ids = self.store.upsert_items([record(key='a', severity='high')])
        env = {'T_DING': 'https://ding', 'T_WECOM': 'https://wecom', 'T_SCT': 'SCTKEY',
               'T_SMTP_HOST': 'smtp.example.com', 'T_SMTP_PORT': '465', 'T_SMTP_USER': 'u@example.com',
               'T_SMTP_PASS': 'pwd', 'T_MAIL_TO': 'a@example.com, b@example.com', 'T_MAIL_FROM': 'u@example.com'}
        calls = []

        def fake_post(url, json=None, data=None, timeout=None):
            calls.append((url, json or data))
            response = mock.Mock()
            response.raise_for_status = mock.Mock()
            response.json.return_value = {'errcode': 0, 'code': 0}
            return response

        smtp = mock.Mock()
        smtp_cls = mock.Mock(return_value=smtp)
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(notify.requests, 'post', side_effect=fake_post), \
                mock.patch.object(notify.smtplib, 'SMTP_SSL', smtp_cls):
            results = notify.notify_new(self.store, ids, self.cfg)
        self.assertEqual([r['channel'] for r in results], ['dingtalk', 'wecom', 'serverchan', 'email'])
        self.assertTrue(all(r['ok'] for r in results))
        self.assertEqual(len(calls), 3)
        self.assertIn('SCTKEY', calls[2][0])
        smtp.login.assert_called_once_with('u@example.com', 'pwd')
        smtp.sendmail.assert_called_once()
        self.assertTrue(self.store.notified_ids('dingtalk', ids) == set(ids))

    def test_notify_new_skips_unconfigured_and_not_duplicate(self):
        ids = self.store.upsert_items([record(key='a', severity='high')])
        with mock.patch.dict(os.environ, {}, clear=True):
            results = notify.notify_new(self.store, ids, self.cfg)
        self.assertEqual(results, [])
        self.assertEqual(self.store.notified_ids('dingtalk', ids), set())

    def test_notify_new_failure_does_not_mark(self):
        ids = self.store.upsert_items([record(key='a', severity='high')])
        env = {'T_WECOM': 'https://wecom'}
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(notify.requests, 'post', side_effect=RuntimeError('network down')):
            results = notify.notify_new(self.store, ids, self.cfg)
        self.assertEqual(len(results), 1)
        self.assertFalse(results[0]['ok'])
        self.assertEqual(self.store.notified_ids('wecom', ids), set())


class McpTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / 'intel.db'
        self.store = Store(self.db)
        self.store.upsert_items([
            record(key='CVE-2026-0001', severity='critical', title='Apache RCE'),
            record(source_id='threatbook', key='XVE-1', display_id='XVE-1', cve='',
                   severity='high', title='微步情报'),
        ])
        self.store.save_source_run('nvd', 'NVD', True, 1, 1)
        self.data = mcp_server.DataSource(db_path=self.db, latest_path=Path(self.tmp.name) / 'none.json')

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def call(self, name, arguments=None):
        response = mcp_server.handle({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                                      'params': {'name': name, 'arguments': arguments or {}}}, self.data)
        self.assertFalse(response['result']['isError'], response)
        return json.loads(response['result']['content'][0]['text'])

    def test_initialize_and_tools_list(self):
        response = mcp_server.handle({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize',
                                      'params': {'protocolVersion': '2025-03-26'}}, self.data)
        self.assertEqual(response['result']['protocolVersion'], '2025-03-26')
        self.assertIn('tools', response['result']['capabilities'])
        tools = mcp_server.handle({'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list'}, self.data)
        names = {tool['name'] for tool in tools['result']['tools']}
        self.assertEqual(names, {'search_intel', 'get_intel', 'latest_intel', 'list_sources', 'intel_stats'})

    def test_search_and_filters(self):
        payload = self.call('search_intel', {'query': 'apache'})
        self.assertEqual(payload['total_returned'], 1)
        self.assertEqual(payload['records'][0]['severity'], 'critical')
        self.assertEqual(self.call('search_intel', {'source': '微步在线'})['total_returned'], 1)
        self.assertEqual(self.call('search_intel', {'severity': 'medium'})['total_returned'], 0)

    def test_get_intel_by_cve_and_unknown(self):
        payload = self.call('get_intel', {'identifier': 'CVE-2026-0001'})
        self.assertTrue(payload['found'])
        self.assertIn('metadata', payload['records'][0])
        self.assertFalse(self.call('get_intel', {'identifier': 'CVE-1999-0000'})['found'])

    def test_sources_and_stats(self):
        sources = self.call('list_sources')['sources']
        self.assertEqual(len(sources), len(SOURCES))
        nvd = next(item for item in sources if item['id'] == 'nvd')
        self.assertTrue(nvd['ok'])
        stats = self.call('intel_stats', {})
        self.assertEqual(stats['total'], 2)
        self.assertEqual(stats['by_severity']['critical'], 1)

    def test_notification_and_unknown_method(self):
        self.assertIsNone(mcp_server.handle({'jsonrpc': '2.0', 'method': 'notifications/initialized'}, self.data))
        response = mcp_server.handle({'jsonrpc': '2.0', 'id': 9, 'method': 'foo/bar'}, self.data)
        self.assertEqual(response['error']['code'], -32601)

    def test_latest_json_fallback(self):
        latest = Path(self.tmp.name) / 'latest.json'
        latest.write_text(json.dumps({'records': [{
            'id': 'CVE-2026-7777', 'md5': 'x', 'cve': 'CVE-2026-7777', 'title': '回退标题',
            'source': 'NVD', 'source_id': 'nvd', 'kind': 'vuln', 'time': '2026-12-28 00:00:00',
            'url': 'https://example.com', 'severity': 'HIGH', 'summary': '', 'metadata': {}}]}), 'utf-8')
        data = mcp_server.DataSource(db_path=Path(self.tmp.name) / 'missing.db', latest_path=latest)
        self.assertEqual(len(data.search('回退')), 1)
        self.assertEqual(data.search('回退')[0]['severity'], 'high')

    def test_serve_line_protocol(self):
        import io
        lines = '\n'.join([
            json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {}}),
            'not json',
            json.dumps({'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list'}),
        ])
        out = io.StringIO()
        mcp_server.serve(self.data, stdin=io.StringIO(lines), stdout=out)
        responses = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertEqual(len(responses), 3)
        self.assertEqual(responses[1]['error']['code'], -32700)
        self.assertIn('tools', responses[2]['result'])


class LegacyMigrationTests(unittest.TestCase):
    def test_migrate_legacy_imports_only_old_mapped_records(self):
        import main as entry
        with tempfile.TemporaryDirectory() as tmp:
            legacy = Path(tmp) / 'cves.db'
            conn = sqlite3.connect(legacy)
            conn.execute('CREATE TABLE t_cves (s_md5 TEXT, s_src TEXT, s_cves TEXT, s_title TEXT, s_time TEXT, '
                         's_info TEXT, s_url TEXT, s_severity TEXT, s_metadata TEXT)')
            conn.executemany('INSERT INTO t_cves VALUES (?,?,?,?,?,?,?,?,?)', [
                ('a' * 32, '绿盟', 'CVE-2020-0001', '旧绿盟漏洞', '2020-01-01 00:00:00', 'desc', 'https://x', 'HIGH', '{}'),
                ('b' * 32, '绿盟', 'CVE-2026-0001', '窗口内漏洞', utc_now(), 'desc', 'https://y', 'HIGH', '{}'),
                ('c' * 32, '安全客', 'CVE-2020-0002', '停更来源', '2020-01-01 00:00:00', 'desc', 'https://z', 'LOW', '{}'),
                ('d' * 32, '美国国家漏洞数据库（NVD）', 'CVE-2020-3333', '旧 NVD', '2020-02-02 00:00:00', 'desc', 'https://n', 'CRITICAL', '{}'),
                ('e' * 32, '绿盟', '', '无时间记录', 'yt', 'desc', 'https://t', 'HIGH', '{}'),
            ])
            conn.commit()
            conn.close()
            store = Store(Path(tmp) / 'intel.db')
            migrated = entry.migrate_legacy(store, legacy)
            self.assertEqual(migrated, 3)
            by_title = {r['title']: r for r in store.all_records()}
            self.assertEqual(by_title['旧绿盟漏洞']['key'], 'a' * 32)
            self.assertEqual(by_title['旧绿盟漏洞']['source_id'], 'nsfocus')
            self.assertEqual(by_title['旧绿盟漏洞']['severity'], 'high')
            self.assertEqual(by_title['旧 NVD']['key'], 'CVE-2020-3333', 'NVD 用 CVE 编号对齐新采集器 key')
            self.assertEqual(by_title['旧 NVD']['id'], make_id('nvd', 'CVE-2020-3333'))
            self.assertNotIn('停更来源', by_title)
            self.assertNotIn('无时间记录', by_title)
            store.close()


if __name__ == '__main__':
    unittest.main()
