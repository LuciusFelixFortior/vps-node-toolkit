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
