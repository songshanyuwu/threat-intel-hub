"""新项目配置：读取项目根目录 config.yml，敏感项由环境变量注入。"""

from pathlib import Path
from types import SimpleNamespace

import yaml

ROOT = Path(__file__).resolve().parents[1]

DEFAULT_SITE = {
    'title': 'Threat Intel Hub',
    'repo': 'songshanyuwu/threat-intel-hub',
    'base_url': '',
    'window_days': 90,
    'top_limit': 30,
}
DEFAULT_CRAWLER = {
    'timeout': 20,
    'max_age_days': 90,
    'vendor_limit': 100,
    'disabled_sources': [],
}
DEFAULT_NOTIFY = {
    'enabled': True,
    'min_severity': 'high',
    'window_hours': 24,
    'max_items': 15,
    'channels': {},
}


def _load():
    raw = {}
    path = ROOT / 'config.yml'
    if path.exists():
        raw = yaml.safe_load(path.read_text('utf-8')) or {}
    return SimpleNamespace(
        root_dir=str(ROOT),
        site={**DEFAULT_SITE, **(raw.get('site') or {})},
        crawler={**DEFAULT_CRAWLER, **(raw.get('crawler') or {})},
        notify={**DEFAULT_NOTIFY, **(raw.get('notify') or {})},
        database={'dbpath': str(ROOT / 'data' / 'intel.db')},
    )


settings = _load()
