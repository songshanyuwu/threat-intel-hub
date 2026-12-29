# Threat Intel Hub · 威胁情报聚合

[![CI](https://github.com/songshanyuwu/threat-intel-hub/actions/workflows/crawl.yml/badge.svg)](https://github.com/songshanyuwu/threat-intel-hub/actions/workflows/crawl.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

**[在线看板](https://songshanyuwu.github.io/threat-intel-hub/)** · [RSS 订阅](https://songshanyuwu.github.io/threat-intel-hub/feed.xml) · [采集与验证任务](https://github.com/songshanyuwu/threat-intel-hub/actions/workflows/crawl.yml) · [数据接口](docs/data/latest.json)

把 `EXP-Tools/threat-broadcast` 与 `AegisOps` 威胁情报模块两边的采集源合并到一个项目：21 个公开来源统一采集，输出类 EXP 的静态看板，支持钉钉、企业微信、个人微信（Server酱）与邮箱推送，并提供 MCP stdio 服务供 AI 客户端查询；GitHub Actions 每 3 小时自动采集、生成看板并提交。

## 功能

- **21 个来源**：国内外漏洞库、官方厂商通告、AI 发现漏洞、已知利用目录、漏洞 Wiki 与安全资讯。
- **静态看板**：纯 HTML/CSS/JS，托管在 GitHub Pages；默认展示「威胁情报 + 国内来源」，情报类型、情报来源（国内/国外/具体来源）、等级均支持多选，另有时间范围筛选与分页，无后端与第三方 CDN。
- **多渠道推送**：钉钉群机器人（支持加签）、企业微信群机器人、Server酱（个人微信）、SMTP 邮箱；按等级门槛与时间窗口筛选新增条目，逐渠道去重，未配置的渠道自动跳过。
- **MCP 服务**：零第三方依赖的 stdio MCP server，提供 `search_intel`、`get_intel`、`latest_intel`、`list_sources`、`intel_stats` 五个工具。
- **持续运行**：GitHub Actions 每 3 小时拉取一次；月度 gzip 归档以增量文件入库持久化历史；静态页从 `master/docs` 发布。

## 情报来源（21）

时间均为来源提供的披露或更新时间，统一换算为 UTC 存储；等级缺失时显示“未知”，不推测。来源口径详细说明见各采集器模块。

| # | 来源 | source_id | 类型 | 采集口径 | 等级依据 |
|---|---|---|---|---|---|
| 1 | NVD | `nvd` | 漏洞库 | 官方 CVE API 2.0 `recent.json.gz` | CVSS 4.0 / 3.1 / 3.0 / 2.0，同版本优先 Primary |
| 2 | 微步在线 | `threatbook` | 威胁情报 | X 情报中心公开漏洞公告（6 页 × 10 条） | 来源风险等级 |
| 3 | 阿里云漏洞库 | `aliyun` | 漏洞库 | AVD 高危列表 2 页，官网首页最新作兜底 | 来源等级 |
| 4 | 斗象漏洞情报 | `tophant` | 威胁情报 | 公开漏洞列表接口 60 条 | riskLevel |
| 5 | 长亭漏洞库 | `chaitin` | 漏洞库 | 公开漏洞列表接口（4 页 × 15 条） | severity |
| 6 | 绿盟 | `nsfocus` | 漏洞库 | 官网 JSON 接口最新漏洞 | 来源 severity |
| 7 | Tenable (Nessus) | `tenable` | 漏洞库 | 官方 CVE RSS 最新 10 条 | RSS 明示 Severity |
| 8 | Microsoft MSRC | `msrc` | 厂商通告 | CVRF v3 API 近 90 天月度文档，单次最多 100 | 产品严重性，缺失用 CVSS |
| 9 | Red Hat | `redhat` | 厂商通告 | Security Data API 近期 CVE 与详情，单次最多 100 | threat severity、CVSS3 |
| 10 | Cisco | `cisco` | 厂商通告 | PSIRT RSS 与 CSAF 单 CVE 解析 | CSAF CVSS，失败保留 RSS 等级 |
| 11 | Palo Alto Networks | `paloalto` | 厂商通告 | 官方 `/json` 通告 | baseSeverity / baseScore |
| 12 | Fortinet | `fortinet` | 厂商通告 | PSIRT RSS 与详情页 | 官方严重性及 CVSSv3 |
| 13 | ZDI | `zdi` | 厂商通告 | Published Advisories RSS 与详情页 | 详情 CVSS |
| 14 | CISA KEV | `cisa` | 已知利用 | 已知被利用漏洞目录 JSON | 目录不提供 CVSS |
| 15 | AISLE（AI 发现） | `aisle` | AI 发现 | 官方 CVE 目录与详情 JSON-LD | 目录原始等级；仅署名 AI 引擎发现 |
| 16 | Mozilla（AI 发现） | `mozilla` | AI 发现 | 官方通告 YAML，报告者明确署名 AI 工具 | impact |
| 17 | Vulnerability-Wiki-PoC | `vulnwiki` | 漏洞 Wiki | GitHub 仓库近 90 天新增漏洞文档标题与链接，不执行 PoC | 未提供 |
| 18 | Anti-Malware.ru | `antimalware` | 安全资讯 | RSS `/news/` 栏目 | 无 |
| 19 | TechRadar 安全 | `techradar` | 安全资讯 | RSS `/pro/security/` | 无 |
| 20 | HookPhish | `hookphish` | 安全资讯 | RSS `/blog/` | 无 |
| 21 | Infostealers | `infostealers` | 安全资讯 | RSS `/article/`、`/report/` | 无 |

说明：

- 21 个来源中，NVD 与 Tenable 两边项目原本都采，各保留一份实现：NVD 用 AegisOps 的全量 recent feed，Tenable 用 EXP 的 RSS 解析（AegisOps 原解析因实体声明校验失败）。
- 四个安全资讯 RSS 是媒体报道，不带可靠 CVE 编号与等级，页面以“安全资讯”类型区分。
- MSRC / Red Hat / Cisco / Fortinet / ZDI 等厂商来源单次上限 100 条，属近期增量跟踪，不承诺全量镜像。
- 阿里云漏洞库可能触发源站浏览器验证导致失败，失败会记录在 `docs/data/sources.json` 与看板底部“来源状态”。

## 架构与数据流

```
21 来源采集器（hub/sources/）
   ├─ exp/  移植自 EXP-Tools/threat-broadcast（11 源）
   └─ cn.py 移植自 AegisOps 威胁情报模块（10 源）
        ↓
  统一记录模型 → SQLite data/intel.db（本地运行缓存，不提交）
        ↓
  docs/data/archives/YYYY-MM.json.gz（月度全量归档，提交到仓库，作持久化）
  docs/data/latest.json（近 90 天看板数据）
  docs/data/sources.json（来源状态）
  docs/feed.xml（RSS 2.0 订阅源，最新 100 条）
  docs/index.html（静态看板）
        ↓
  通知（钉钉 / 企业微信 / Server酱 / 邮箱）  +  MCP stdio 服务（mcp_server.py）
```

- Actions 每次运行从月度归档恢复 SQLite，再增量采集；新数据按月份重写对应归档文件，未变化不重写。
- 看板 HTML 不再内嵌全部记录，改为加载 `docs/data/latest.json`，体积从十几 MB 降到百 KB 级。

## 快速开始

```bash
python3 -m pip install -r requirements.txt

python3 main.py                 # 采集 → 归档 → 看板 → 推送
python3 main.py --no-notify     # 不推送
python3 main.py --site-only     # 不联网，仅按当前库重建归档与看板
python3 main.py --migrate-legacy ../threat-broadcast/data/cves.db  # 导入旧库历史
python3 -m unittest discover -s tests -v   # 运行单元测试
```

首次运行没有 `data/intel.db` 时，会从 `docs/data/archives/` 恢复历史；仓库已包含旧项目迁移的历史归档，克隆即可离线启动 MCP 与看板生成。

## 推送配置

推送规则在 `config.yml` 的 `notify` 段：默认只推送本轮新增、发布时间在 24 小时内、等级为 `high` 及以上的条目，最多 15 条；每个渠道发送成功后记入 `notify_log` 避免重复。密钥全部走环境变量或 GitHub Secrets。

| 渠道 | 必填环境变量 | 可选环境变量 | 说明 |
|---|---|---|---|
| 钉钉群机器人 | `DINGTALK_WEBHOOK` | `DINGTALK_SECRET` | Markdown 消息；配置加签密钥时按钉钉规则签名 |
| 企业微信群机器人 | `WECOM_WEBHOOK` | | Markdown 消息 |
| 个人微信（Server酱） | `SERVERCHAN_SENDKEY` | | Server酱 Turbo 接口 |
| 邮箱 | `SMTP_HOST`、`MAIL_TO` | `SMTP_PORT`（默认 465）、`SMTP_USER`、`SMTP_PASS`、`MAIL_FROM` | 465 走 SSL，其他端口走 STARTTLS |

在仓库 `Settings → Secrets and variables → Actions` 配置对应 Secret 即可；未配置的渠道自动跳过。

## MCP 服务

`mcp_server.py` 基于标准输入输出实现 MCP JSON-RPC（支持 `initialize`、`tools/list`、`tools/call`），无额外依赖。默认读取 `data/intel.db`，本地未建库时自动回退读取 `docs/data/latest.json`。

在 WorkBuddy / Claude Desktop / Cursor 等客户端的 MCP 配置中加入：

```json
{
  "mcpServers": {
    "threat-intel-hub": {
      "command": "python3",
      "args": ["/absolute/path/to/threat-intel-hub/mcp_server.py"]
    }
  }
}
```

提供的工具：

| 工具 | 作用 | 主要参数 |
|---|---|---|
| `search_intel` | 关键词、来源、等级、最近天数检索 | `query`、`source`、`severity`、`days`、`limit` |
| `get_intel` | 按 CVE 编号或情报编号取详情，返回多来源记录 | `identifier` |
| `latest_intel` | 最新发布的情报 | `limit`、`severity`、`source` |
| `list_sources` | 来源清单与最近一次采集状态 | 无 |
| `intel_stats` | 按等级、来源、类型统计 | `days` |

## GitHub Actions 与 Pages

- 工作流 `.github/workflows/crawl.yml`：`schedule` 每 3 小时（`0 0/3 * * *`），也支持手动 `workflow_dispatch`。先跑单元测试，再采集并提交 `docs/`。
- Pages 设置：`Settings → Pages → Source: Deploy from a branch → master / docs`。
- 工作流使用 `GTK: ${{ secrets.GTK || github.token }}` 调用 GitHub API（Mozilla 与 Wiki 源需要）；如限流可单独配置 `GTK` Secret。
- 数据持久化通过提交 `docs/data/archives/*.json.gz` 完成，`data/` 在 `.gitignore` 中，不提交 SQLite。

## 目录结构

```
threat-intel-hub/
├── main.py                     # 入口：迁移 / 采集 / 归档 / 看板 / 通知
├── mcp_server.py               # MCP stdio 入口
├── config.yml                  # 看板窗口、来源开关、推送规则
├── hub/
│   ├── config.py  util.py      # 配置与等级/时间归一化
│   ├── store.py                # SQLite 表 items / source_runs / notify_log
│   ├── archive.py              # 月度 gzip 归档的导出与恢复
│   ├── site.py                 # 看板 HTML、latest.json、sources.json 生成
│   ├── notify.py               # 钉钉 / 企业微信 / Server酱 / 邮箱
│   ├── mcp_server.py           # MCP 协议与五个工具
│   ├── templates/index.html    # 看板模板
│   └── sources/
│       ├── __init__.py         # 21 源注册表、统一采集调度
│       ├── cn.py               # AegisOps 来源采集器（10 源）
│       └── exp/                # EXP 来源采集器（11 源）及归一化工具
├── docs/                       # GitHub Pages：index.html、css、js、data
├── tests/test_hub.py           # 单元测试
└── .github/workflows/crawl.yml
```

## 来源与参考项目

本项目是对以下项目的采集思路、来源协议与前端样式的整合重做，特此注明：

1. **[EXP-Tools/threat-broadcast](https://github.com/EXP-Tools/threat-broadcast)**（GPL-3.0）
   - 移植：`src/crawler` 中绿盟、Tenable、Palo Alto、Fortinet、ZDI、MSRC、Red Hat、Cisco、AISLE、Mozilla AI、Vulnerability-Wiki-PoC 的采集实现与 `severity` 等级归一化工具；看板视觉样式与前端筛选交互基于其 `docs/css/intelligence.css`、`docs/js/app.js` 改写（增加情报类型筛选与外置 JSON 加载）。
   - 本项目保留 GPL-3.0 许可证以符合其派生要求。
2. **[AegisOps（御枢）VulnOps 场景威胁情报模块](https://github.com/knot07/AegisOps)**
   - 参考并移植：`aegis_scenes/intelligence_collectors.py` 中微步在线、阿里云漏洞库、斗象漏洞情报、长亭漏洞库、NVD、CISA KEV 与 Anti-Malware.ru、TechRadar、HookPhish、Infostealers 四个安全资讯 RSS 的公开协议采集器（见 `hub/sources/cn.py`）。这些来源的协议按公开接口独立实现，本项目只取采集层并改造成统一记录格式，未包含 AegisOps 的资产影响、产品版本、翻译与整改闭环逻辑。
3. **[songshanyuwu/threat-broadcast](https://github.com/songshanyuwu/threat-broadcast)**
   - 上游快照与本地修复的历史仓库；其历史数据（约 8 万条窗口内外记录）已通过 `--migrate-legacy` 迁入本项目归档，旧仓库可以被本项目替代。

## 已知限制

- 阿里云漏洞库在部分网络环境要求浏览器验证，会持续失败并在来源状态中展示。
- 四个资讯 RSS 为媒体报道，含 CVE 编号不保证完整，已用“安全资讯”类型与漏洞来源区分。
- 时间统一按 UTC 存储与判断，看板时间列显示 UTC 日期。
- 单次采集耗时约 2 至 3 分钟，工作流超时设为 30 分钟。

## 许可证

[GPL-3.0](LICENSE)（因移植 EXP-Tools/threat-broadcast 的 GPL 代码）。
