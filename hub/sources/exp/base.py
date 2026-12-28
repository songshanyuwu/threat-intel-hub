"""移植自 EXP-Tools/threat-broadcast 的公共基类与数据模型。"""

import hashlib
import logging
from datetime import datetime, timezone

from hub.sources.exp import config

log = logging.getLogger('hub.sources.exp')


class CVEInfo:
    """源记录模型，字段与原项目保持一致，便于直接复用各采集器。"""

    def __init__(self):
        self.id = ''
        self.src = ''
        self.url = ''
        self.time = ''
        self.title = ''
        self.info = ''
        self.md5 = ''
        self.severity = ''
        self.metadata = {}

    def is_vaild(self):
        return not not self.title

    def MD5(self):
        if not self.md5:
            data = '%s%s%s' % (self.id, self.title, self.url)
            self.md5 = hashlib.md5(data.encode(encoding='UTF-8')).hexdigest()
        return self.md5

    def __str__(self):
        return self.__repr__()

    def __repr__(self):
        return '\n'.join([
            "\n==============================================",
            "[ TITLE ] %s" % self.title,
            "[ TIME  ] %s" % self.time,
            "[ CVE   ] %s" % self.id,
            "[ SRC   ] %s" % self.src,
            "[ URL   ] %s" % self.url,
            "[ INFO  ] %s" % self.info,
        ])


class BaseCrawler:
    """只保留 fetch_cves 的获取与停更校验；入库由统一存储层负责。"""

    def __init__(self, timeout=None, charset=None):
        self.timeout = timeout or config.settings.crawler.get('timeout', 20)
        self.charset = charset or config.CHARSET
        self.last_error = None

    def NAME_CH(self):
        return '未知'

    def NAME_EN(self):
        return 'unknown'

    def HOME_PAGE(self):
        return ''

    def headers(self):
        return {
            'Accept': '*/*',
            'Accept-Encoding': 'gzip, deflate',
            'Accept-Language': 'zh-CN,zh;q=0.9',
            'Connection': 'keep-alive',
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
                          '(KHTML, like Gecko) Chrome/98.0.4758.102 Safari/537.36',
        }

    def fetch_cves(self):
        cves = self.get_cves()
        if not cves:
            raise ValueError('未获取到有效情报，请检查数据接口或解析规则')
        max_age = config.settings.crawler.get('max_age_days', 90)
        if cves and max_age:
            latest = max(datetime.fromisoformat(str(cve.time).replace('Z', '+00:00')).date()
                         for cve in cves)
            if (datetime.now(timezone.utc).date() - latest).days > max_age:
                raise ValueError('来源疑似停更：最新情报日期 %s，超过 %s 天' % (latest, max_age))
        return cves

    def get_cves(self):
        return []
