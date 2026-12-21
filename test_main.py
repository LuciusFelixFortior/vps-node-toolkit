#!/usr/bin/env python3
"""Tests for node-toolkit. Offline only: network tests use a localhost
listening socket or an injected fake probe. All nodes fictional."""
import base64
import json
import socket
import threading
import unittest

import main
from main import Node, ParseError

UUID = "11111111-2222-3333-4444-555555555555"


def b64(text):
    return base64.b64encode(text.encode()).decode()


class TestShareLinks(unittest.TestCase):
    def test_ss_sip002(self):
        link = f"ss://{b64('aes-256-gcm:demo-pass')}@sg1.example.com:8388#Singapore%2001"
        n = main.parse_share_link(link)
        self.assertEqual((n.protocol, n.server, n.port), ("ss", "sg1.example.com", 8388))
        self.assertEqual((n.method, n.credential, n.name),
                         ("aes-256-gcm", "demo-pass", "Singapore 01"))

    def test_ss_legacy_fully_base64(self):
        link = "ss://" + b64("chacha20-ietf-poly1305:pw@jp1.example.com:443") + "#Tokyo"
        n = main.parse_share_link(link)
        self.assertEqual(n.method, "chacha20-ietf-poly1305")
        self.assertEqual(n.server, "jp1.example.com")

    def test_ss_plugin_query_kept(self):
        link = (f"ss://{b64('aes-128-gcm:pw')}@hk1.example.com:8388"
                "?plugin=obfs-local%3Bobfs%3Dhttp#HK")
        self.assertIn("obfs-local", main.parse_share_link(link).extra["plugin"])

    def test_vmess_ws_tls(self):
        payload = {"v": "2", "ps": "Tokyo Japan 01", "add": "jp1.example.com",
                   "port": "443", "id": UUID, "aid": "0", "scy": "auto",
                   "net": "ws", "type": "none", "host": "jp1.example.com",
                   "path": "/ws", "tls": "tls", "sni": "jp1.example.com"}
        n = main.parse_share_link("vmess://" + b64(json.dumps(payload)))
        self.assertEqual((n.protocol, n.network, n.tls, n.path),
                         ("vmess", "ws", True, "/ws"))
        self.assertEqual(n.credential, UUID)

    def test_vmess_bad_payload_raises(self):
        with self.assertRaises(ParseError):
            main.parse_share_link("vmess://" + b64("not json"))

    def test_vless_reality(self):
        link = (f"vless://{UUID}@hk1.example.com:443?encryption=none"
                "&security=reality&type=tcp&flow=xtls-rprx-vision"
                "&sni=hk1.example.com&pbk=AAAABBBB&sid=abcd#Hong%20Kong%2001")
        n = main.parse_share_link(link)
        self.assertEqual((n.security, n.flow, n.tls), ("reality", "xtls-rprx-vision", True))
        self.assertEqual(n.extra["pbk"], "AAAABBBB")

    def test_trojan(self):
        n = main.parse_share_link(
            "trojan://demo-pass@hk2.example.com:443?sni=hk2.example.com#HK%2002")
        self.assertEqual((n.protocol, n.credential, n.sni),
                         ("trojan", "demo-pass", "hk2.example.com"))
        self.assertTrue(n.tls)

    def test_hysteria2_and_hy2_alias(self):
        n = main.parse_share_link(
            "hy2://demo-pass@us1.example.com:443?sni=us1.example.com"
            "&obfs=salamander&obfs-password=demo#US")
        self.assertEqual(n.protocol, "hysteria2")
        self.assertEqual(n.extra["obfs"], "salamander")

    def test_tuic_uuid_and_password(self):
        n = main.parse_share_link(
            f"tuic://{UUID}:demo-pass@de1.example.com:443"
            "?congestion_control=bbr&sni=de1.example.com#DE")
        self.assertEqual((n.credential, n.password), (UUID, "demo-pass"))
        self.assertEqual(n.extra["congestion_control"], "bbr")

    def test_ipv6_host(self):
        n = main.parse_share_link(f"vless://{UUID}@[2001:db8::1]:443?security=tls#v6")
        self.assertEqual(n.server, "2001:db8::1")
        self.assertIn("[2001:db8::1]:443", main.node_to_link(n))

    def test_unknown_scheme_raises(self):
        with self.assertRaises(ParseError):
            main.parse_share_link("socks5://127.0.0.1:1080#local")

    def test_not_a_link_raises(self):
        with self.assertRaises(ParseError):
            main.parse_share_link("hello world")


class TestSubscriptionsAndFormats(unittest.TestCase):
    def setUp(self):
        self.nodes, _ = main.dedupe_nodes(main.demo_nodes())

    def test_plain_list_roundtrip(self):
        again = main.parse_subscription(main.export_plain_list(self.nodes))
        self.assertEqual(len(again), len(self.nodes))
        self.assertEqual([n.protocol for n in again],
                         [n.protocol for n in self.nodes])

    def test_base64_subscription_roundtrip(self):
        text = main.export_base64_subscription(self.nodes)
        self.assertEqual(main.detect_format(text), "subscription")
        self.assertEqual(len(main.parse_any(text)), len(self.nodes))

    def test_subscription_skips_bad_lines(self):
        text = main.export_plain_list(self.nodes[:2]) + "garbage line\n# comment\n"
        self.assertEqual(len(main.parse_subscription(text)), 2)

    def test_subscription_strict_raises(self):
        with self.assertRaises(ParseError):
            main.parse_subscription("vmess://!!!bad!!!", strict=True)

    def test_empty_input(self):
        self.assertEqual(main.parse_any(""), [])
        self.assertEqual(main.detect_format("  "), "empty")

    def test_clash_roundtrip(self):
        text = main.export_clash(self.nodes)
        self.assertEqual(main.detect_format(text), "clash")
        again = main.parse_clash_yaml(text)
        self.assertEqual(len(again), len(self.nodes))
        by_name = {n.name: n for n in again}
        self.assertEqual(by_name["Hong Kong 01"].extra["pbk"],
                         self.nodes[0].extra["pbk"])
        self.assertEqual(by_name["Tokyo Japan 01"].network, "ws")
        self.assertEqual(by_name["Frankfurt Germany 01"].password,
                         "demo-password-de")

    def test_clash_flow_mapping_and_nested(self):
        text = (
            "proxies:\n"
            "  - {name: HK flow, type: trojan, server: hk.example.com, "
            "port: 443, password: demo, sni: hk.example.com}\n"
            "  - name: JP ws\n"
            "    type: vmess\n"
            "    server: jp.example.com\n"
            "    port: 443\n"
            "    uuid: " + UUID + "\n"
            "    alterId: 0\n"
            "    cipher: auto\n"
            "    network: ws\n"
            "    tls: true\n"
            "    ws-opts:\n"
            "      path: /ws\n"
            "      headers:\n"
            "        Host: jp.example.com\n"
            "proxy-groups:\n"
            "  - name: PROXY\n")
        nodes = main.parse_clash_yaml(text)
        self.assertEqual(len(nodes), 2)
        self.assertEqual(nodes[0].name, "HK flow")
        self.assertEqual((nodes[1].path, nodes[1].host), ("/ws", "jp.example.com"))

    def test_clash_missing_section_raises(self):
        with self.assertRaises(ParseError):
            main.parse_clash_yaml("port: 7890\nrules:\n  - MATCH,DIRECT\n")

    def test_singbox_roundtrip(self):
        text = main.export_singbox(self.nodes)
        self.assertEqual(main.detect_format(text), "singbox")
        again = main.parse_singbox_json(text)
        self.assertEqual(len(again), len(self.nodes))  # selector/direct skipped
        self.assertEqual({n.protocol for n in again},
                         {"vless", "trojan", "vmess", "ss", "hysteria2", "tuic"})

    def test_singbox_bad_json_raises(self):
        with self.assertRaises(ParseError):
            main.parse_singbox_json("{not json")

    def test_link_roundtrip_each_protocol(self):
        for node in self.nodes:
            again = main.parse_share_link(main.node_to_link(node))
            self.assertEqual(again.dedupe_key(), node.dedupe_key(),
                             node.protocol)

    def test_export_unknown_format_raises(self):
        with self.assertRaises(ParseError):
            main.export_nodes(self.nodes, "wireguard")


class TestCleaning(unittest.TestCase):
    def test_dedupe_removes_same_endpoint(self):
        unique, dups = main.dedupe_nodes(main.demo_nodes())
        self.assertEqual((len(unique), len(dups)), (7, 1))

    def test_dedupe_keeps_different_credential(self):
        a = Node("A", "ss", "h.example.com", 8388, credential="p1", method="aes-256-gcm")
        b = Node("B", "ss", "h.example.com", 8388, credential="p2", method="aes-256-gcm")
        unique, _ = main.dedupe_nodes([a, b])
        self.assertEqual(len(unique), 2)

    def test_detect_region_keywords(self):
        self.assertEqual(main.detect_region("Hong Kong 01")[0], "HK")
        self.assertEqual(main.detect_region("香港-优化线路")[0], "HK")
        self.assertEqual(main.detect_region("Tokyo premium")[0], "JP")
        self.assertEqual(main.detect_region("🇸🇬 whatever")[0], "SG")

    def test_detect_region_bare_code_word_boundary(self):
        self.assertEqual(main.detect_region("HK-01")[0], "HK")
        self.assertIsNone(main.detect_region("Premium-01"))

    def test_rename_with_flags_idempotent(self):
        once = main.rename_with_flags(main.demo_nodes()[:3])
        twice = main.rename_with_flags(once)
        self.assertEqual([n.name for n in once], [n.name for n in twice])
        self.assertTrue(once[0].name.startswith("🇭🇰 "))

    def test_rename_dedupes_names(self):
        nodes = [Node("HK 01", "ss", "a.example.com", 1, credential="x"),
                 Node("HK 01", "ss", "b.example.com", 2, credential="y")]
        renamed = main.rename_with_flags(nodes)
        self.assertEqual(len({n.name for n in renamed}), 2)

    def test_filter_by_protocol_and_region(self):
        nodes = main.demo_nodes()
        self.assertEqual(len(main.filter_nodes(nodes, regions=["HK"])), 2)
        self.assertTrue(all(n.protocol == "ss" for n in
                            main.filter_nodes(nodes, protocols=["ss"])))
        self.assertEqual(len(main.filter_nodes(nodes, keyword="hong")), 2)
        self.assertEqual(len(main.filter_nodes(
            nodes, exclude_keyword="hong")), len(nodes) - 2)

    def test_sort_by_region_and_protocol(self):
        nodes = main.sort_nodes(main.demo_nodes(), by="region")
        self.assertEqual(nodes[0].region, "DE")
        nodes = main.sort_nodes(main.demo_nodes(), by="protocol")
        self.assertEqual(nodes[0].protocol, "hysteria2")
        with self.assertRaises(ParseError):
            main.sort_nodes(nodes, by="bogus")


class TestValidation(unittest.TestCase):
    def messages(self, node):
        return " | ".join(i.message for i in main.validate_node(node))

    def test_good_node_only_placeholder_warning(self):
        node = Node("HK", "vless", "hk.example.com", 443, credential=UUID,
                    tls=True, sni="hk.example.com", security="tls")
        issues = main.validate_node(node)
        self.assertFalse(any(i.level == "error" for i in issues))

    def test_bad_port_is_error(self):
        node = Node("X", "ss", "h.example.com", 99999, credential="p",
                    method="aes-256-gcm")
        self.assertIn("port out of range", self.messages(node))

    def test_missing_credential_is_error(self):
        node = Node("X", "trojan", "h.example.com", 443, sni="h.example.com")
        self.assertIn("missing credential", self.messages(node))

    def test_non_uuid_credential_warns(self):
        node = Node("X", "vless", "h.example.com", 443, credential="not-a-uuid")
        self.assertIn("not UUID-shaped", self.messages(node))

    def test_reality_without_pbk_is_error(self):
        node = Node("X", "vless", "h.example.com", 443, credential=UUID,
                    security="reality", tls=True, sni="h.example.com")
        self.assertIn("reality", self.messages(node))

    def test_unknown_ss_cipher_warns(self):
        node = Node("X", "ss", "h.example.com", 8388, credential="p",
                    method="rot13")
        self.assertIn("unrecognised ss cipher", self.messages(node))

    def test_duplicate_names_warn_once(self):
        nodes = [Node("HK", "ss", "a.example.com", 1, credential="x",
                      method="aes-256-gcm"),
                 Node("HK", "ss", "b.example.com", 2, credential="y",
                      method="aes-256-gcm")]
        dup = [i for i in main.validate_nodes(nodes)
               if "duplicate display name" in i.message]
        self.assertEqual(len(dup), 1)


class TestLatencyAndReports(unittest.TestCase):
    def fake_probe(self, host, port, timeout):
        table = {"fast.example.com": 10.0, "slow.example.com": 300.0}
        if host in table:
            return table[host]
        raise OSError("connection refused (fake)")

    def make_results(self):
        nodes = [Node("Hong Kong fast", "vless", "fast.example.com", 443,
                      credential=UUID),
                 Node("Germany slow", "trojan", "slow.example.com", 443,
                      credential="demo"),
                 Node("Japan dead", "ss", "dead.example.com", 8388,
                      credential="demo", method="aes-256-gcm")]
        return main.check_nodes(nodes, attempts=3, probe=self.fake_probe)

    def test_check_nodes_with_fake_probe(self):
        results = self.make_results()
        self.assertEqual([r.ok for r in results], [True, True, False])
        self.assertEqual(results[0].median_ms, 10.0)
        self.assertIn("refused", results[2].error)

    def test_latency_stats(self):
        stats = main.latency_stats(self.make_results())
        self.assertEqual((stats["nodes_ok"], stats["nodes_total"]), (2, 3))
        self.assertEqual(stats["min_ms"], 10.0)
        self.assertEqual(stats["max_ms"], 300.0)
        self.assertEqual(stats["fastest"], "Hong Kong fast")

    def test_percentile_and_jitter(self):
        self.assertEqual(main.percentile([10, 20, 30, 40], 95), 40)
        self.assertIsNone(main.percentile([], 95))
        self.assertEqual(main.jitter([10.0, 14.0, 11.0]), 3.5)
        self.assertIsNone(main.jitter([10.0]))

    def test_grade_latency(self):
        self.assertEqual(main.grade_latency(20), "excellent")
        self.assertEqual(main.grade_latency(400), "slow")
        self.assertEqual(main.grade_latency(None), "unreachable")

    def test_reports_render(self):
        results = self.make_results()
        md = main.health_report_markdown(results)
        self.assertIn("Hong Kong fast", md)
        self.assertIn("Unreachable", md)
        payload = json.loads(main.health_report_json(results))
        self.assertEqual(payload["stats"]["nodes_ok"], 2)
        csv_text = main.health_report_csv(results)
        self.assertIn("name,protocol,server", csv_text)
        self.assertEqual(len(csv_text.strip().splitlines()), 4)

    def test_tcp_latency_localhost(self):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]

        def accept_once():
            conn, _ = server.accept()
            conn.close()
            server.close()

        thread = threading.Thread(target=accept_once, daemon=True)
        thread.start()
        ms = main.tcp_latency("127.0.0.1", port, timeout=2.0)
        thread.join(timeout=2)
        self.assertGreaterEqual(ms, 0)

    def test_tcp_latency_refused_localhost(self):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()  # nothing listening now
        with self.assertRaises(OSError):
            main.tcp_latency("127.0.0.1", port, timeout=2.0)


class TestDemoAndCli(unittest.TestCase):
    def test_demo_nodes_are_fictional(self):
        for node in main.demo_nodes():
            self.assertTrue(node.server.endswith("example.com"), node.server)

    def test_run_demo_offline(self):
        text = main.run_demo()
        self.assertIn("fictional", text)
        self.assertIn("Dedupe: 8 -> 7", text)
        self.assertIn("Demo health report", text)

    def test_cli_demo_exit_zero(self):
        self.assertEqual(main.main(["demo"]), 0)

    def test_cli_parse_examples(self):
        for path in ("examples/sample-subscription.txt",
                     "examples/sample-clash.yaml",
                     "examples/sample-singbox.json",
                     "examples/sample-links.txt"):
            self.assertEqual(main.main(["parse", path]), 0, path)

    def test_cli_convert_and_filter(self):
        self.assertEqual(main.main(
            ["convert", "examples/sample-clash.yaml", "--to", "singbox"]), 0)
        self.assertEqual(main.main(
            ["filter", "examples/sample-links.txt", "--region", "HK"]), 0)
        self.assertEqual(main.main(
            ["dedupe", "examples/sample-links.txt"]), 0)

    def test_masked_summary_hides_credential(self):
        node = main.demo_nodes()[1]
        summary = json.dumps(node.summary())
        self.assertNotIn(node.credential, summary)

    def test_mask_link(self):
        masked = main.mask_link("trojan://secretpw@hk.example.com:443#HK")
        self.assertNotIn("secretpw", masked)


if __name__ == "__main__":
    unittest.main(verbosity=2)
