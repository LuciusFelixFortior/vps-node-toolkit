# Node toolkit simulation report 节点工具模拟报告

- Date / 日期: 2026-12-21
- Data / 数据: FICTIONAL demo nodes (example.com placeholders, fictional latencies, no network) 虚构演示节点，非真实节点、非实时测速
- Run / 运行: offline demo — parse, dedupe, rename, validate, convert, health-report format 纯离线演示

```
=== Node Toolkit demo (fictional nodes, no network) ===

[1] Demo nodes as parsed:
8 node(s)
protocols: hysteria2×1, ss×2, trojan×1, tuic×1, vless×2, vmess×1
regions:   DE×1, HK×2, JP×1, SG×2, TW×1, US×1
  🇭🇰 Hong Kong 01                 vless      hk1.example.com:443  net=tcp tls=yes cred=11…55 (36 chars)
  🇭🇰 Hong Kong 02                 trojan     hk2.example.com:443  net=tcp tls=yes cred=de…hk (16 chars)
  🇯🇵 Tokyo Japan 01               vmess      jp1.example.com:443  net=ws tls=yes cred=11…55 (36 chars)
  🇸🇬 Singapore 01                 ss         sg1.example.com:8388  net=tcp tls=no cred=de…sg (16 chars)
  🇺🇸 Los Angeles US 01            hysteria2  us1.example.com:443  net=tcp tls=yes cred=de…us (16 chars)
  🇩🇪 Frankfurt Germany 01         tuic       de1.example.com:443  net=tcp tls=yes cred=11…55 (36 chars)
  🇹🇼 Taipei Taiwan 01             vless      tw1.example.com:8443  net=ws tls=yes cred=11…55 (36 chars)
  🇸🇬 SG backup (duplicate)        ss         sg1.example.com:8388  net=tcp tls=no cred=de…sg (16 chars)

[2] Dedupe: 8 -> 7 (removed 1 duplicate(s): SG backup (duplicate))

[3] Renamed with region flags:
7 node(s)
protocols: hysteria2×1, ss×1, trojan×1, tuic×1, vless×2, vmess×1
regions:   DE×1, HK×2, JP×1, SG×1, TW×1, US×1
  🇭🇰 Hong Kong 01                 vless      hk1.example.com:443  net=tcp tls=yes cred=11…55 (36 chars)
  🇭🇰 Hong Kong 02                 trojan     hk2.example.com:443  net=tcp tls=yes cred=de…hk (16 chars)
  🇯🇵 Tokyo Japan 01               vmess      jp1.example.com:443  net=ws tls=yes cred=11…55 (36 chars)
  🇸🇬 Singapore 01                 ss         sg1.example.com:8388  net=tcp tls=no cred=de…sg (16 chars)
  🇺🇸 Los Angeles US 01            hysteria2  us1.example.com:443  net=tcp tls=yes cred=de…us (16 chars)
  🇩🇪 Frankfurt Germany 01         tuic       de1.example.com:443  net=tcp tls=yes cred=11…55 (36 chars)
  🇹🇼 Taipei Taiwan 01             vless      tw1.example.com:8443  net=ws tls=yes cred=11…55 (36 chars)

[4] Validation: 7 issue(s) (placeholder warnings are expected in the demo)
    [warning] 🇭🇰 Hong Kong 01: looks like a fictional/placeholder node (example host or placeholder credential) — it will not connect
    [warning] 🇭🇰 Hong Kong 02: looks like a fictional/placeholder node (example host or placeholder credential) — it will not connect
    [warning] 🇯🇵 Tokyo Japan 01: looks like a fictional/placeholder node (example host or placeholder credential) — it will not connect
    [warning] 🇸🇬 Singapore 01: looks like a fictional/placeholder node (example host or placeholder credential) — it will not connect
    [warning] 🇺🇸 Los Angeles US 01: looks like a fictional/placeholder node (example host or placeholder credential) — it will not connect
    [warning] 🇩🇪 Frankfurt Germany 01: looks like a fictional/placeholder node (example host or placeholder credential) — it will not connect
    [warning] 🇹🇼 Taipei Taiwan 01: looks like a fictional/placeholder node (example host or placeholder credential) — it will not connect

[5] Format conversion sizes:
    clash      2206 chars -> re-parsed 7 node(s)
    singbox    3548 chars -> re-parsed 7 node(s)
    base64     1929 chars -> re-parsed 7 node(s)
    plain      1445 chars -> re-parsed 7 node(s)

[6] Health report (fictional latencies):

# Demo health report

- Nodes: **7/7 reachable** (100%) · attempts 21/21 ok
- Latency (all successful attempts): min 18 ms · median 39 ms · p95 171 ms · max 175 ms · jitter 18 ms
- Fastest: **🇭🇰 Hong Kong 01**

| # | Node | Proto | Region | Median ms | Best ms | Success | Grade |
|---|---|---|---|---:|---:|---:|---|
| 1 | 🇭🇰 Hong Kong 01 | vless | HK | 19 | 18 | 100% | excellent |
| 2 | 🇭🇰 Hong Kong 02 | trojan | HK | 25 | 24 | 100% | excellent |
| 3 | 🇹🇼 Taipei Taiwan 01 | vless | TW | 34 | 33 | 100% | excellent |
| 4 | 🇸🇬 Singapore 01 | ss | SG | 39 | 38 | 100% | excellent |
| 5 | 🇯🇵 Tokyo Japan 01 | vmess | JP | 49 | 46 | 100% | excellent |
| 6 | 🇺🇸 Los Angeles US 01 | hysteria2 | US | 148 | 142 | 100% | usable |
| 7 | 🇩🇪 Frankfurt Germany 01 | tuic | DE | 171 | 168 | 100% | usable |

_TCP-connect latency to your own endpoints only; not a throughput or protocol test._

Next: python3 main.py parse <your-file>  |  convert / dedupe / filter / check / report --help
```

Demo nodes will not connect. Use your own nodes for a real health check; never commit real subscription links or keys. 演示节点连不上；真实测速用自己的节点，真实订阅/密钥绝不入库。
