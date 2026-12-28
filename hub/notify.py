"""多渠道推送：钉钉群机器人、企业微信群机器人、Server酱（个人微信）、SMTP 邮箱。

所有密钥都从环境变量读取；未配置的渠道自动跳过。发送成功后写入 notify_log 去重。
"""

import base64
import hashlib
import hmac
import logging
import os
import smtplib
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from email.mime.text import MIMEText
from email.utils import formataddr

import requests

from hub.config import settings
from hub.util import SEVERITY_LABELS, SEVERITY_RANK, normalize_severity

log = logging.getLogger('hub.notify')

CHANNEL_LABELS = {
    'dingtalk': '钉钉',
    'wecom': '企业微信',
    'serverchan': '微信（Server酱）',
    'email': '邮箱',
}


def select_records(store, new_ids, notify_cfg=None, now=None):
    """从本轮新增里筛选需要推送的记录：达到等级门槛、发布时间在窗口内、未推送过。"""
    notify_cfg = notify_cfg or settings.notify
    now = now or datetime.now(timezone.utc)
    min_rank = SEVERITY_RANK.get(normalize_severity(notify_cfg.get('min_severity', 'high')), 1)
    window = int(notify_cfg.get('window_hours', 24))
    since = (now - timedelta(hours=window)).strftime('%Y-%m-%d %H:%M:%S')
    records = [r for r in store.get_items(list(new_ids)) if r.get('published') and r['published'] >= since]
    records = [r for r in records if SEVERITY_RANK.get(r['severity'], 5) <= min_rank]
    # 严重优先；同等级内按发布时间从新到旧（依赖稳定排序）
    records.sort(key=lambda r: r['published'], reverse=True)
    records.sort(key=lambda r: SEVERITY_RANK.get(r['severity'], 5))
    return records[:int(notify_cfg.get('max_items', 15))]


def build_message(records, site_url='', window_hours=24):
    title = '[威胁情报] 新增 %d 条高关注情报' % len(records)
    markdown = ['### 威胁情报速报（近 %s 小时新增）' % window_hours, '']
    for record in records:
        label = SEVERITY_LABELS.get(record['severity'], '未知')
        identifier = record.get('display_id') or ''
        prefix = '**[%s]** ' % identifier if identifier else ''
        link = record.get('url') or ''
        line = '- %s%s · %s · %s' % (prefix, record['title'], label, record['source'])
        if link:
            line += '  \n  [查看原文](%s)' % link
        markdown.append(line)
    markdown.append('')
    footer = '> 完整清单与筛选见威胁情报看板'
    if site_url:
        footer += '：%s' % site_url
    markdown.append(footer)
    md = '\n'.join(markdown)
    plain = '\n'.join([
        title, '',
        *['- %s%s [%s] %s %s' % (('[%s] ' % r['display_id']) if r.get('display_id') else '',
                                 r['title'], SEVERITY_LABELS.get(r['severity'], '未知'),
                                 r['source'], r.get('url') or '') for r in records],
        '', footer,
    ])
    return title, md, plain


def _post_json(url, payload, timeout=15):
    response = requests.post(url, json=payload, timeout=timeout)
    response.raise_for_status()
    try:
        return response.json()
    except ValueError:
        return {'raw': response.text[:200]}


def send_dingtalk(webhook, secret, title, markdown):
    if secret:
        timestamp = str(round(time.time() * 1000))
        string_to_sign = '%s\n%s' % (timestamp, secret)
        digest = hmac.new(secret.encode('utf-8'), string_to_sign.encode('utf-8'), hashlib.sha256).digest()
        sign = urllib.parse.quote_plus(base64.b64encode(digest))
        webhook += '&timestamp=%s&sign=%s' % (timestamp, sign)
    data = _post_json(webhook, {'msgtype': 'markdown', 'markdown': {'title': title, 'text': markdown}})
    if data.get('errcode') not in (0, None):
        raise RuntimeError('钉钉返回 errcode=%s %s' % (data.get('errcode'), data.get('errmsg', '')))


def send_wecom(webhook, title, markdown):
    data = _post_json(webhook, {'msgtype': 'markdown', 'markdown': {'content': markdown}})
    if data.get('errcode') not in (0, None):
        raise RuntimeError('企业微信返回 errcode=%s %s' % (data.get('errcode'), data.get('errmsg', '')))


def send_serverchan(sendkey, title, markdown):
    url = 'https://sctapi.ftqq.com/%s.send' % sendkey
    response = requests.post(url, data={'title': title, 'desp': markdown}, timeout=15)
    response.raise_for_status()
    try:
        data = response.json()
    except ValueError:
        data = {}
    if data.get('code') not in (0, None):
        raise RuntimeError('Server酱返回 code=%s %s' % (data.get('code'), data.get('message', '')))


def send_email(host, port, user, password, mail_from, mail_to, title, plain):
    recipients = [item.strip() for item in str(mail_to).split(',') if item.strip()]
    message = MIMEText(plain, 'plain', 'utf-8')
    message['Subject'] = title
    message['From'] = formataddr(('Threat Intel Hub', mail_from or user))
    message['To'] = ', '.join(recipients)
    if int(port) == 465:
        server = smtplib.SMTP_SSL(host, int(port), timeout=20)
    else:
        server = smtplib.SMTP(host, int(port), timeout=20)
        server.starttls()
    try:
        if user:
            server.login(user, password)
        server.sendmail(mail_from or user, recipients, message.as_string())
    finally:
        try:
            server.quit()
        except Exception:  # noqa: BLE001
            pass


def notify_new(store, new_ids, notify_cfg=None):
    """对新增记录执行推送，返回各渠道结果列表。"""
    notify_cfg = notify_cfg or settings.notify
    if not notify_cfg.get('enabled', True) or not new_ids:
        return []
    records = select_records(store, new_ids, notify_cfg)
    if not records:
        return []
    title, markdown, plain = build_message(records, settings.site.get('base_url', ''),
                                            notify_cfg.get('window_hours', 24))
    channels = notify_cfg.get('channels') or {}
    results = []

    def env(name):
        return os.environ.get(name, '').strip()

    def attempt(channel, fn):
        try:
            fn()
            store.mark_notified([r['id'] for r in records], channel)
            results.append({'channel': channel, 'ok': True, 'count': len(records), 'error': ''})
            log.info('推送 %s 成功：%d 条', CHANNEL_LABELS.get(channel, channel), len(records))
        except Exception as exc:  # noqa: BLE001 单渠道失败不影响其他渠道
            results.append({'channel': channel, 'ok': False, 'count': 0, 'error': '%s: %s' % (
                type(exc).__name__, exc)})
            log.warning('推送 %s 失败：%s', CHANNEL_LABELS.get(channel, channel), exc)

    cfg = channels.get('dingtalk') or {}
    webhook = env(cfg.get('webhook_env', 'DINGTALK_WEBHOOK'))
    if webhook:
        attempt('dingtalk', lambda: send_dingtalk(webhook, env(cfg.get('secret_env', 'DINGTALK_SECRET')),
                                                 title, markdown))

    cfg = channels.get('wecom') or {}
    webhook = env(cfg.get('webhook_env', 'WECOM_WEBHOOK'))
    if webhook:
        attempt('wecom', lambda: send_wecom(webhook, title, markdown))

    cfg = channels.get('serverchan') or {}
    sendkey = env(cfg.get('sendkey_env', 'SERVERCHAN_SENDKEY'))
    if sendkey:
        attempt('serverchan', lambda: send_serverchan(sendkey, title, markdown))

    cfg = channels.get('email') or {}
    host = env(cfg.get('host_env', 'SMTP_HOST'))
    mail_to = env(cfg.get('to_env', 'MAIL_TO'))
    if host and mail_to:
        attempt('email', lambda: send_email(
            host, env(cfg.get('port_env', 'SMTP_PORT')) or '465', env(cfg.get('user_env', 'SMTP_USER')),
            env(cfg.get('pass_env', 'SMTP_PASS')), env(cfg.get('from_env', 'MAIL_FROM')) or
            env(cfg.get('user_env', 'SMTP_USER')), mail_to, title, plain))
    if not results:
        log.info('通知渠道均未配置，跳过推送')
    return results
