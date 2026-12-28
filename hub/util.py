"""公共工具：严重等级归一化、时间归一化、记录标识与日志。"""

import hashlib
import re
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

SEVERITY_ORDER = ('critical', 'high', 'medium', 'low', 'none', 'unknown')
SEVERITY_LABELS = {
    'critical': '严重', 'high': '高危', 'medium': '中危',
    'low': '低危', 'none': '无危害', 'unknown': '未知',
}
SEVERITY_RANK = {level: index for index, level in enumerate(SEVERITY_ORDER)}

_ALIASES = {
    'critical': 'critical', '严重': 'critical', '超危': 'critical', 'serious': 'critical',
    'high': 'high', '高危': 'high', '高风险': 'high', 'important': 'high', '重要': 'high',
    'medium': 'medium', '中危': 'medium', '中风险': 'medium', 'moderate': 'medium',
    'low': 'low', '低危': 'low', '低风险': 'low',
    'none': 'none', '无危害': 'none', '无': 'none',
}

CVE_RE = re.compile(r'\bCVE-\d{4}-\d{4,}\b', re.I)
BEIJING = timezone(timedelta(hours=8))


def normalize_severity(value):
    """统一为 critical/high/medium/low/none/unknown 小写；无法识别一律 unknown。"""
    text = str(value or '').strip().lower()
    if text in _ALIASES:
        return _ALIASES[text]
    for key, level in (('critical', 'critical'), ('严重', 'critical'), ('高危', 'high'),
                       ('中危', 'medium'), ('低危', 'low')):
        if key in text:
            return level
    return 'unknown'


def severity_rank(level):
    return SEVERITY_RANK.get(normalize_severity(level), len(SEVERITY_ORDER))


def cve_ids(value):
    return list(dict.fromkeys(item.upper() for item in CVE_RE.findall(str(value or ''))))


def utc_now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')


def norm_time(value, assume='UTC'):
    """把各种日期格式统一成 UTC 'YYYY-MM-DD HH:MM:SS'；失败返回空串。

    纯日期按 UTC 零点处理（避免跨日偏移）；带时间且无时区的字符串按 assume 时区解释，
    国内来源传 assume='Asia/Shanghai'。
    """
    text = str(value or '').strip()
    if not text:
        return ''
    if re.fullmatch(r'\d{4}-\d{2}-\d{2}', text):
        return text + ' 00:00:00'
    text = re.sub(r'\s+', ' ', text)
    text = re.sub(r'(\.)(\d+)(?=Z|[+-]\d{2}:?\d{2}$|$)',
                  lambda match: '.' + match[2][:6].ljust(6, '0'), text)
    try:
        moment = datetime.fromisoformat(text.replace('Z', '+00:00').replace('z', '+00:00'))
    except ValueError:
        try:
            moment = parsedate_to_datetime(text)
        except (TypeError, ValueError, IndexError):
            return ''
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=BEIJING if assume == 'Asia/Shanghai' else timezone.utc)
    return moment.astimezone(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')


def make_id(source_id, key):
    return hashlib.md5(('%s|%s' % (source_id, key)).encode('utf-8')).hexdigest()
