# Node Toolkit 🧰 — One CLI for All Your Proxy Nodes

**Your nodes live in five incompatible formats. This turns them into one.**

A Shadowrocket base64 subscription here. A Clash YAML there. A sing-box
JSON somewhere else. And a notes app full of `ss://`, `vmess://`,
`vless://`, `trojan://`, `hysteria2://` and `tuic://` links you pasted
at 2 a.m. and never cleaned up — duplicates, dead endpoints, names like
`节点-最终版-真的最终版-3`.

Node Toolkit is the boring, useful middle layer: **parse everything into
one structured model, convert between formats, de-duplicate, rename
with region flags, filter, validate, and health-check your own nodes**
with latency statistics — in **pure Python standard library, zero
dependencies, no `pip install`, ever.**

> **Honest scope up front:** this manages nodes *you already own* (a
> provider you pay for, or servers you run). It is **not a VPN service**
> and ships **no free nodes** — every demo/example node is fictional
> (`*.example.com`, placeholder credentials, connects to nothing). No
> scraping, no fingerprint spoofing, no bypass tutorials.

```bash
python3 main.py demo        # full offline tour, fictional nodes, no network
```

```text
=== Node Toolkit demo (fictional nodes, no network) ===

[2] Dedupe: 8 -> 7 (removed 1 duplicate(s): SG backup (duplicate))

[3] Renamed with region flags:
7 node(s)
  🇭🇰 Hong Kong 01        vless      hk1.example.com:443   net=tcp tls=yes
  🇯🇵 Tokyo Japan 01      vmess      jp1.example.com:443   net=ws  tls=yes
  🇸🇬 Singapore 01        ss         sg1.example.com:8388  net=tcp tls=no
  🇺🇸 Los Angeles US 01   hysteria2  us1.example.com:443   net=tcp tls=yes
  ...

[5] Format conversion sizes:
    clash       2206 chars -> re-parsed 7 node(s)
    singbox     3548 chars -> re-parsed 7 node(s)
    base64      1929 chars -> re-parsed 7 node(s)
    plain       1445 chars -> re-parsed 7 node(s)

[6] Health report (fictional latencies):  7/7 reachable · median 39 ms · p95 171 ms
```

---

## ✨ Features

| Area | What you get |
|---|---|
| **Parse** | `ss://` (SIP002 + legacy base64), `vmess://` (base64 JSON), `vless://` (incl. REALITY `pbk/sid/flow`), `trojan://`, `hysteria2://`/`hy2://` (obfs), `tuic://` (UUID + password, congestion control) |
| **Import** | Clash / Mihomo YAML `proxies:` (block, nested `ws-opts`/`grpc-opts`/`reality-opts`, inline flow maps), sing-box JSON `outbounds`, Shadowrocket-style base64 subscriptions, plain link lists — with **auto format detection** |
| **Export** | Clash YAML (+ select group + rules), sing-box JSON (+ selector + urltest + direct), base64 subscription, plain share-link list |
| **Clean** | De-duplicate by endpoint + credential, rename with region flag emoji (57 regions, English + 中文 keywords: `香港` → 🇭🇰, `Tokyo` → 🇯🇵), fix duplicate display names |
| **Filter & sort** | By protocol, keyword, exclude-keyword, region code, TLS-only; sort by name / protocol / region / server / latency |
| **Validate** | Missing fields, bad ports, non-UUID credentials, REALITY without public key, unknown SS ciphers, SS2022 key length, missing SNI, placeholder/fictional node detection, duplicate names |
| **Health-check** | Concurrent TCP-connect latency to *your* endpoints: min / median / mean / **p95 / jitter / stdev**, per-node success rate, human grades (excellent → unreachable) |
| **Report** | Markdown table, JSON, or CSV health reports you can diff, commit (redacted!), or paste into an issue |
| **Safety** | Credentials masked in summaries/logs, `mask_link()` helper, `.gitignore` that keeps real subscriptions out of git |
| **Zero deps** | One file, Python 3.9+ stdlib only. Copy it anywhere and run. 53 offline tests included. |

## 🔀 Format conversion matrix

Every input parses into the same `Node` model, so every cell works:

| From ↓ \ To → | Clash YAML | sing-box JSON | Base64 subscription | Plain links |
|---|:---:|:---:|:---:|:---:|
| Share links (`ss/vmess/vless/trojan/hy2/tuic`) | ✅ | ✅ | ✅ | ✅ |
| Base64 subscription (Shadowrocket-style) | ✅ | ✅ | ✅ | ✅ |
| Clash YAML `proxies:` | ✅ | ✅ | ✅ | ✅ |
| sing-box JSON `outbounds` | ✅ | ✅ | ✅ | ✅ |

Round-trips are covered by tests: export → re-parse → same nodes,
including REALITY keys, ws Host/path, tuic passwords and hysteria2 obfs.

## 🚀 Quickstart

No install. Clone (or copy `main.py`) and go:

```bash
git clone <your-fork-url> node-toolkit
cd node-toolkit

python3 main.py demo                                   # offline tour first
python3 main.py parse   examples/sample-subscription.txt
python3 main.py parse   examples/sample-clash.yaml --validate
python3 main.py convert examples/sample-clash.yaml --to singbox
python3 main.py convert examples/sample-singbox.json --to clash -o clean.yaml
python3 main.py dedupe  my-subscription.txt --rename --to clash -o clean.yaml
python3 main.py filter  my-subscription.txt --region HK --region JP --protocol vless
python3 main.py check   my-subscription.txt --timeout 3 --attempts 3
python3 main.py report  my-subscription.txt --format markdown -o health.md
```

Input format is auto-detected; force it with `--from clash|singbox|subscription|links`.
Use `-` as the input path to read from stdin, so it pipes nicely:

```bash
cat my-links.txt | python3 main.py convert - --to base64
```

### Commands

| Command | Purpose |
|---|---|
| `demo` | Offline end-to-end tour on fictional nodes (parse → dedupe → rename → convert → report) |
| `parse` | Summarise a file with credentials masked; `--json`, `--validate` |
| `convert` | Convert between clash / singbox / base64 / plain; `--dedupe --rename --sort` |
| `dedupe` | Drop duplicate endpoints, report how many were removed |
| `filter` | Keep nodes by `--protocol`, `--keyword`, `--exclude`, `--region`, `--tls-only` |
| `check` | TCP health-check your nodes, fastest first, with grades |
| `report` | Same check, full `--format markdown\|json\|csv` report to stdout or `-o file` |

## 🩺 What the health check does (and doesn't) prove

`check` / `report` open plain TCP connections to the host:port of nodes
**you supplied** and time the handshake. That proves reachability and
gives a rough latency ranking. It does **not** prove the proxy
protocol, credentials, or routing work, and it is **not a speed test**.
UDP-based protocols (hysteria2, tuic) may not answer TCP at all — the
report says so instead of declaring them dead. Keep `--workers` modest;
this is a health check for your own list, not a scanner.

## 🔐 Security notes — read this before sharing anything

- **Share links and subscriptions embed credentials.** Anyone holding
  the link holds the node. Never paste a real subscription into an
  issue, gist, screenshot, or chat.
- The included `.gitignore` ignores `*.subscription*`, `my-*`,
  `private/`, `secrets/` and friends — but check `git status` before
  every commit anyway. The only node files meant for git are the
  fictional ones under `examples/`.
- `parse` output masks credentials by default. Exported files
  (Clash/sing-box/base64/plain) necessarily contain them — treat
  exports like passwords.
- Validation flags `allowInsecure` / `skip-cert-verify` nodes: only
  acceptable for your own self-signed server, never a provider default
  you should silently accept.

## 🧱 沙盒隔离：节点库、美股量化库、数字货币量化库为什么必须分开

> 一句话结论：**三个库只共享「方法」，不共享任何密钥、订阅和账户。**
> 节点订阅/密钥绝不进任何仓库；量化不走代理节点下单；银行、证券
> 直连，不走节点。这一节是本仓库的安全边界，不是可选建议。

### 为什么要隔开

这三件事的风险类型完全不同，混在一起会互相放大：

| 库 | 里面应该有什么 | 最怕泄露什么 | 一旦泄露的后果 |
|---|---|---|---|
| 节点工具（本库） | 解析、转换、去重、重命名、过滤、健康检查的代码；`*.example.com` 虚构示例 | 真实订阅链接、节点 UUID/密码、服务器地址 | 订阅被盗用刷流量、节点被封、出口 IP 信誉被拖垮、服务商封号 |
| 美股量化 | 策略、回测、模拟（paper）代码；合成/公开行情示例 | 券商 API 密钥、账户号、真实持仓与下单通道 | 账户被冒用下单、资金损失、券商风控冻结 |
| 数字货币量化 | 策略、回测、模拟代码；合成/公开行情示例 | 交易所 API 密钥、提现权限、私钥/助记词 | 资产被转走，且链上转账基本不可逆 |

隔离的本质是**缩小爆炸半径**：任何一个库被公开、被 fork、被截图
分享，或者某台机器、某个账号出问题时，损失只停留在那一个格子里，
不会顺着一条订阅链接或一把 API 密钥蔓延到资金账户。

### 怎么隔开（硬规则）

1. **节点订阅/密钥绝不进任何仓库。** 不进本库，也不进两个量化库，
   更不进 issue、PR、gist、截图和聊天记录。分享链接里内嵌了凭据——
   谁拿到链接，谁就拿到节点（见上文 Security notes）。
2. **真实订阅只存本地，且被 `.gitignore` 忽略。** 本仓库的
   `.gitignore` 已忽略 `*.subscription*`、`*subscription*.txt`、
   `my-*.txt/yaml/yml/json`、`private/`、`secrets/`、`*.local.*`、
   导出产物 `clean.yaml` / `health.md|json|csv` 以及 `.env`、`*.key`、
   `*.pem`。但 `.gitignore` 只是第一道闸：每次提交前仍要看一眼
   `git status`，确认待提交文件里没有真实节点文件。唯一允许进 git
   的节点文件是 `examples/` 下的虚构示例（`*.example.com` + 占位
   凭据，连不上任何东西）。
3. **导出文件按密码对待。** `convert` / `dedupe` 导出的 Clash、
   sing-box、base64、plain 文件必然含完整凭据；`parse` 的摘要输出
   默认打码，就是为了让你能安全地贴日志、提 issue。健康报告
   （Markdown/JSON/CSV）可以分享的前提也是先脱敏——报告里有服务器
   地址时同样不要公开。
4. **量化库与节点库互不引用。** 量化代码里不写节点订阅、不内置
   代理地址、不把「先连上某国节点再请求行情/下单」写成默认路径；
   节点工具里不放任何券商/交易所密钥、不放账户信息。两个量化库
   默认只做回测与模拟，示例数据为合成或公开数据；真实交易（如果
   将来做）走券商/交易所官方通道，由人明确授权，不经过本工具。
5. **银行、证券直连，不走节点。** 登录银行、券商、税务等账户时
   使用直连网络。原因有三：一是出口 IP 突然跳到另一个国家、且是
   机房 IP 段，极易触发风控、二次验证甚至临时冻结；二是节点出口
   可能与陌生人共用同一 IP，他人的行为会污染这个 IP 的信誉，连累
   你的账号；三是多一层转发就多一层会话被窥探、被劫持的面。节点
   适合看流媒体、查资料、整理自己的节点清单，不适合承载资金账户
   的登录与下单。
6. **量化不走代理节点下单。** 同理，下单通道要求稳定、低延迟、
   可审计；代理节点延迟抖动、出口漂移、偶发断连，都会让订单状态
   变得不可控（发没发出去、成交没有，都说不清）。行情阅读、文档
   查阅走不走节点是个人选择；**下单与资金操作不走**，这是红线。
7. **账号与密钥分仓存放。** 订阅、券商密钥、交易所密钥分别存放、
   分别轮换，绝不共用同一个密码，也绝不把三者的备份放在同一个
   明文文件里。任何一处疑似泄露，只轮换那一处，不必全盘停摆。

### 串了会怎样

| 串法 | 直接后果 | 后续麻烦 |
|---|---|---|
| 真实订阅提交进公开仓库 | 被爬虫分钟级扫到，节点被盗用刷流量 | 流量超额扣费、服务商以「共享/滥用」封号、出口 IP 被各站拉黑；删提交没用，git 历史、fork、缓存里都还在，必须重置订阅/UUID/密码 |
| 订阅贴进 issue / 截图 / 聊天 | 同上，且传播范围不可控 | 同上；截图里的二维码、链接片段同样算泄露 |
| 量化库里硬编码节点订阅或券商密钥 | 一个库泄露 = 节点 + 资金通道一起泄露 | 冒用下单、账户冻结、追责时说不清哪笔单是谁下的 |
| 用节点登录银行/证券 | IP 国家跳变 + 机房 IP 触发风控 | 锁户、要求补充居住/税务证明、严重时关户；申诉周期以周计 |
| 经节点下单 | 延迟与断连导致订单状态不明 | 重复下单、错过止损、成交回报对不上账 |
| 三库共用密码/备份 | 一处撞库，三处全开 | 节点、美股、数字货币同时失守，没有隔离可言 |

### 提交前 30 秒自检清单

- [ ] `git status` 里只有代码、文档、`examples/` 虚构示例？
- [ ] 全文搜一遍：没有真实域名（只有 `example.com`）、没有真实
      UUID/密码、没有订阅链接、没有 API 密钥？
- [ ] 截图/日志用的是 `parse` 的打码输出，而不是导出文件原文？
- [ ] 新加的示例节点是虚构的（`*.example.com` + 占位凭据）？
- [ ] 量化相关的改动没有引入节点地址、券商/交易所密钥？

### 万一已经泄露

不要只删文件或改历史——**先轮换，再清理**：在服务商后台重置订阅
链接、更换节点 UUID/密码；涉及量化密钥的，立即在券商/交易所撤销
并重发 API 密钥、检查异常订单与提现记录；涉及银行/证券登录的，
改密码、查登录设备与会话。轮换完成后，再清理仓库历史与公开帖子。

---

## 🌍 节点国家专节：八个常用出口怎么选、工具怎么认

> 先说清边界：本工具**只管理你自己的节点**（你付费的服务商、或你
> 自己运行的服务器）。它**不提供免费节点、不抓取公开节点、不绕
> 风控、不伪装居住地**。下面的「用途」指的是整理和选择自己已有
> 节点的参考；账号地区、税务居民、银行开户资格等，以各机构的
> 真实居住与合规要求为准，节点出口国家不等于、也不能冒充这些
> 身份。延迟为**从香港出发的经验量级，不是实测承诺**：实际数值
> 取决于服务商线路、绕路程度、时段拥堵和你的本地网络，请用
> `python3 main.py check <你的订阅> --timeout 3 --attempts 3`
> 对自己的节点实测（TCP 延迟的含义与局限见上文健康检查一节）。

### 总览（经验量级，从香港出发）

| 国家 | 代码 | 经验延迟量级 | 一句话定位 |
|---|---|---|---|
| 🇯🇵 日本 Japan | `JP` | 约 30–60 ms | 亚洲低延迟，流媒体/游戏 |
| 🇸🇬 新加坡 Singapore | `SG` | 约 30–50 ms | 东南亚枢纽，低延迟多用途 |
| 🇺🇸 美国 United States | `US` | 西岸约 130–180 ms；东岸约 200–260 ms | 美区内容与服务，东西岸差别大 |
| 🇩🇪 德国 Germany | `DE` | 约 170–220 ms | 欧盟/法兰克福枢纽，隐私法规强 |
| 🇬🇧 英国 United Kingdom | `GB` | 约 180–230 ms | 英区内容，伦敦金融与英文服务 |
| 🇪🇸 西班牙 Spain | `ES` | 约 190–240 ms | 西语内容与欧盟出口 |
| 🇮🇹 意大利 Italy | `IT` | 约 170–220 ms | 意语内容，米兰节点常见 |
| 🇧🇷 巴西 Brazil | `BR` | 约 280–380 ms 以上 | 南美出口，延迟高、只适合特定用途 |

### 🇺🇸 美国 United States（US）

- **常见用途**：美区流媒体与英文内容、美国站点与开发服务、按地区
  区分的账号界面语言/内容库。
- **延迟**：先分东西岸。洛杉矶、圣何塞、西雅图等西岸节点从香港
  出发约 130–180 ms；纽约、阿什本、芝加哥、达拉斯等东/中部
  约 200–260 ms。选节点时看城市名，别只看国旗。
- **注意事项**：机房 IP 很容易被流媒体和账号风控识别为代理出口，
  能否解锁某服务取决于服务商 IP 质量，本工具不保证、也不提供
  绕过方法。美区出口不等于美国税务居民或美国地址；银行、证券、
  税务类账户直连并如实申报（见沙盒隔离一节）。

### 🇩🇪 德国 Germany（DE）

- **常见用途**：欧盟区服务、法兰克福（欧洲网络枢纽）出口、德语
  内容；对数据保护要求高的日常浏览。
- **延迟**：约 170–220 ms，法兰克福通常优于柏林（枢纽地位）。
- **注意事项**：德国与欧盟隐私法规（GDPR 等）对服务商的数据
  处理约束较强，这是选德国节点的常见理由；但「法规强」不等于
  「匿名」——服务商仍可能按其政策与法律要求记录连接元数据，
  选自建还是付费服务商时要看清其日志政策。版权执法在德国相对
  严格，不要用自己的节点做侵权分发。

### 🇯🇵 日本 Japan（JP）

- **常见用途**：日区流媒体、动漫与游戏（低延迟优势明显）、日本
  站点与服务。
- **延迟**：约 30–60 ms，东京、大阪都是成熟枢纽，是亚洲方向
  性价比最高的低延迟出口之一。
- **注意事项**：部分日本服务对海外支付方式、手机号验证有额外
  要求，节点解决的是网络出口、不是账号资格。游戏延迟还受
  游戏服务器位置影响，节点在日本但服务器在别处时优势会打折。

### 🇸🇬 新加坡 Singapore（SG）

- **常见用途**：东南亚枢纽出口、英文/华语内容、开发与云服务
  （大量云厂商在此设区）、亚洲低延迟备选。
- **延迟**：约 30–50 ms，与日本同属从香港出发的低延迟档。
- **注意事项**：新加坡是金融中心，但这不改变沙盒规则——银行、
  证券账户仍然直连、不走节点。新加坡法规对网络内容有其本地
  要求，使用时遵守当地与服务商规则。

### 🇬🇧 英国 United Kingdom（GB）

- **常见用途**：英区流媒体（BBC 等）、英文内容、伦敦的金融与
  商业服务站点。
- **延迟**：约 180–230 ms，伦敦为主要枢纽。
- **注意事项**：国家代码是 `GB`，但节点名里常写 `UK`——本工具
  两者都认（见下文识别规则），过滤时用 `--region GB`。英区
  流媒体对代理 IP 的识别较严，解锁与否看 IP 质量，不做保证。

### 🇪🇸 西班牙 Spain（ES）

- **常见用途**：西语流媒体与内容、西班牙语学习环境、欧盟出口
  备选（马德里为主）。
- **延迟**：约 190–240 ms，属欧洲档的偏远端，日常浏览与视频
  可用，不适合对延迟敏感的游戏。
- **注意事项**：欧盟法规框架与德国一节相同（GDPR、日志政策看
  服务商）。西班牙出口不等于西班牙居留或税务身份，涉及 NIE、
  银行、税务时按真实情况办理。

### 🇮🇹 意大利 Italy（IT）

- **常见用途**：意语流媒体与内容、意大利站点、欧盟出口备选
  （米兰为常见节点城市）。
- **延迟**：约 170–220 ms，米兰通常是意大利方向的最优选择。
- **注意事项**：同为欧盟框架；部分意大利服务对本地支付/身份
  验证要求较多，节点只解决出口问题。节点名写 `Milan`/`米兰`/
  `Italy`/`意大利` 都能被识别。

### 🇧🇷 巴西 Brazil（BR）

- **常见用途**：南美出口、葡语内容、巴西本地站点与服务（圣保罗
  为主要枢纽）。
- **延迟**：约 280–380 ms 以上，且常经美国或欧洲绕路，是八国
  里延迟最高、抖动最大的；只适合「必须南美出口」的场景，
  不适合游戏、实时行情，更不适合任何下单操作。
- **注意事项**：巴西出口不等于巴西居住、CPF 税务身份或本地
  银行资格；涉及 Pix、银行、税务时以真实身份与机构规则为准，
  不要用节点冒充本地居民。选巴西节点前先用 `check` 实测抖动
  （p95 与 jitter），单看最低延迟会骗人。

### 本工具如何识别、重命名、过滤这些国家的节点

识别是**纯名称匹配**（`detect_region()`，共 57 个地区），不做
GeoIP 查询、不联网验证真实出口——节点名写什么，工具就信什么；
名字撒谎，识别就跟着错。匹配顺序为：

1. **已有旗帜 emoji 优先**：名字里已有 🇺🇸 等旗帜，直接按旗帜
   定地区（服务商已经告诉我们了）。
2. **长关键词**：中英文国名、城市名，长匹配优先。例如
   `Los Angeles`/`洛杉矶`/`美国` → US，`Frankfurt`/`法兰克福`/
   `德国` → DE，`Tokyo`/`东京`/`日本` → JP，`Singapore`/
   `新加坡`/`狮城` → SG，`London`/`伦敦`/`英国` → GB，
   `Madrid`/`马德里`/`西班牙` → ES，`Milan`/`米兰`/`意大利`
   → IT，`Sao Paulo`/`São Paulo`/`圣保罗`/`巴西` → BR。
3. **裸代码**：`US`/`USA`、`DE`、`JP`、`SG`、`UK`/`GB`、`ES`、
   `IT`、`BR` 只在词边界上匹配，避免 `Premium-01` 这类名字被
   误判；认不出的节点（如 `Premium-01`）保持无旗帜，不猜。

在此之上的三个动作：

- **重命名** `rename_with_flags()`（CLI：`dedupe/convert --rename`）：
  给名字加旗帜，三种样式 `🇯🇵 Tokyo 01`、`🇯🇵 JP · Tokyo 01`、
  `JP · Tokyo 01`；重复运行幂等（先剥旧旗帜），同名自动加
  ` #2`、` #3` 后缀，避免 Clash/sing-box 以名字为键时冲突。
- **过滤** `filter_nodes()`（CLI：`filter --region`，可重复传）：
  按代码留节点，并可与 `--protocol`、`--keyword`、`--exclude`、
  `--tls-only` 组合。例如只留日本+新加坡节点（再叠 `--protocol vless` 可继续收窄）：
  `python3 main.py filter my-subscription.txt --region JP --region SG`；
  只留欧洲四国：`--region DE --region GB --region ES --region IT`。
- **排序与统计**：`--sort region` 按地区排；`parse` 摘要会给出
  各地区节点数（如 `regions: DE×1, JP×1, SG×1, US×1`），方便
  一眼看出自己八国节点各有几个、缺哪个。

再次强调：识别与过滤只是**整理自己清单**的工具。它们不验证
出口真实性、不提供节点、不绕任何服务的地区或风控策略；名字
里没有地区信息的节点，请先在服务商处确认后再手动改名，
不要靠猜。

---

## 🧩 Use it as a library

```python
import main

nodes = main.parse_any(open("my-subscription.txt").read())
nodes, dupes = main.dedupe_nodes(nodes)
nodes = main.rename_with_flags(nodes)                 # 🇭🇰 🇯🇵 🇸🇬 …
hk = main.filter_nodes(nodes, regions=["HK"], protocols=["vless", "trojan"])
issues = main.validate_nodes(nodes)
results = main.check_nodes(nodes, timeout=3, attempts=3)
print(main.health_report_markdown(results, issues=issues))
open("clean.yaml", "w").write(main.export_clash(nodes))
```

## 📁 Examples (fictional)

| File | Contents |
|---|---|
| `examples/sample-links.txt` | Plain share-link list, 6 protocols |
| `examples/sample-subscription.txt` | Same nodes as a base64 subscription |
| `examples/sample-clash.yaml` | Same nodes as Clash YAML |
| `examples/sample-singbox.json` | Same nodes as sing-box JSON |

All hosts are `*.example.com` with placeholder credentials. They exist
so you can run every command before trusting the tool with your real
list — and so tests have stable fixtures.

## ⚠️ Honest limits

- **Not a VPN, no free nodes, no accounts.** If you don't already have
  nodes, this tool gives you an empty list and a clear conscience.
- **Clash YAML parser is a subset** (proxies section, nested maps, flow
  maps). Anchors/aliases and exotic YAML are out of scope — it's a
  node importer, not PyYAML. That trade keeps it dependency-free.
- **TCP latency ≠ proxy quality.** See the health-check section above.
- **Region detection is name-based.** `Hong Kong 01` → 🇭🇰; a node
  named `Premium-01` stays unflagged rather than guessing. Rename
  first if your provider's names are cryptic.
- Protocol coverage is the six above. WireGuard/OpenVPN configs,
  ShadowsocksR and provider-specific APIs are not parsed (yet — PRs
  with fictional fixtures welcome).

## 🧪 Tests

```bash
python3 -m unittest test_main -v   # 53 tests, fully offline
```

Network tests use a localhost listening socket or an injected fake
probe — the suite never touches the external network, and every
fixture credential is fictional.

## 🗺️ Roadmap ideas

- [ ] WireGuard `.conf` import/export
- [ ] Latency history file + "what changed since yesterday" diff
- [ ] Per-region fastest-node picker emitting a ready Clash group
- [ ] QR-code export for single links (still stdlib-only if possible)

## 🤝 Contributing

Issues and PRs welcome. Two hard rules: **fictional fixtures only**
(`*.example.com`, placeholder credentials — real nodes in a PR will be
closed and you should rotate those credentials), and **stdlib only**
(no new dependencies). Add a test for every parser/exporter change.

## 📄 License

MIT — see [LICENSE](LICENSE).

---

*Built for people who run Shadowrocket on their phone, Clash Verge on
their desktop, and sing-box on a server — and are tired of converting
the same nodes by hand.*
