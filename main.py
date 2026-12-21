#!/usr/bin/env python3
"""
Node Toolkit — manage *your own* proxy nodes, in pure Python stdlib.

What this tool does
-------------------
You already have nodes (from a provider you pay for, or servers you run
yourself). They arrive in incompatible shapes: a Shadowrocket / base64
subscription here, a Clash YAML there, a sing-box JSON somewhere else,
and a pile of ``ss://`` / ``vmess://`` / ``vless://`` / ``trojan://`` /
``hysteria2://`` / ``tuic://`` share links in a notes app.

This toolkit is the boring, useful middle layer:

* **Parse** all of those formats into one structured ``Node`` model.
* **Convert** between Clash YAML, sing-box JSON, base64 subscriptions
  and plain share-link lists.
* **Clean** a list: de-duplicate, rename with region flags, filter by
  protocol / keyword / region, sort.
* **Validate** configs before you import them (missing fields, bad
  ports, malformed UUIDs, weak / placeholder credentials).
* **Health-check your own nodes** with plain TCP connects and report
  latency statistics (min / median / p95 / jitter / success rate) as
  Markdown, JSON or CSV.

What this tool does *not* do
----------------------------
* It is **not a VPN service** and ships **no free nodes**. Every node
  in the demo and examples is fictional (``*.example.com`` hosts,
  placeholder credentials that connect to nothing).
* It does not scrape public node lists, spoof fingerprints, or teach
  anyone how to evade detection. It manages nodes you already own.
* A TCP connect succeeding only proves a host:port answers. It does
  not prove the proxy protocol, credentials, or routing work. Treat
  latency numbers as a first filter, not a speed test.

Zero dependencies. Python 3.9+ standard library only.

Quick start
-----------
    python3 main.py demo
    python3 main.py parse   examples/sample-subscription.txt
    python3 main.py convert examples/sample-clash.yaml --to singbox
    python3 main.py dedupe  my-subscription.txt --to clash -o clean.yaml
    python3 main.py filter  my-subscription.txt --region HK --protocol vless
    python3 main.py check   my-subscription.txt --timeout 3
    python3 main.py report  my-subscription.txt --format markdown

Keep real subscriptions out of git — see ``.gitignore``. Share links
embed credentials; anyone holding the link holds the node.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import csv
import io
import json
import math
import re
import socket
import statistics
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import parse_qs, quote, unquote, urlparse

__version__ = "1.0.0"
__all__ = [
    "Node", "LatencyResult", "ParseError",
    "parse_share_link", "parse_subscription", "parse_clash_yaml",
    "parse_singbox_json", "parse_any", "detect_format",
    "node_to_link", "export_clash", "export_singbox",
    "export_base64_subscription", "export_plain_list",
    "dedupe_nodes", "detect_region", "rename_with_flags",
    "filter_nodes", "sort_nodes", "validate_node", "validate_nodes",
    "tcp_latency", "check_nodes", "latency_stats",
    "health_report_markdown", "health_report_json", "health_report_csv",
    "demo_nodes", "main",
]

SUPPORTED_PROTOCOLS = ("ss", "vmess", "vless", "trojan", "hysteria2", "tuic")
# Aliases seen in the wild, normalised to the canonical protocol name.
PROTOCOL_ALIASES = {
    "shadowsocks": "ss",
    "hy2": "hysteria2",
    "hysteria": "hysteria2",
}
DEFAULT_PORTS = {
    "ss": 8388, "vmess": 443, "vless": 443,
    "trojan": 443, "hysteria2": 443, "tuic": 443,
}
# Protocols whose credential is expected to be a UUID.
UUID_PROTOCOLS = ("vmess", "vless", "tuic")
# Protocols that normally run over TLS / QUIC; missing SNI is a warning.
TLS_PROTOCOLS = ("trojan", "hysteria2", "tuic")
KNOWN_SS_METHODS = {
    "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305", "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
    "aes-128-cfb", "aes-256-cfb", "aes-128-ctr", "aes-256-ctr",
    "rc4-md5", "none",
}
PLACEHOLDER_MARKERS = (
    "example.com", "example.org", "example.net", "your-", "your_",
    "placeholder", "changeme", "change-me", "xxxx", "00000000-0000",
    "password123", "letmein",
)
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
FLAG_RE = re.compile(
    "[\U0001F1E6-\U0001F1FF]{2}"          # regional-indicator flag pairs
    "|[\U0001F3F4][\U000E0062-\U000E007A]+"  # subdivision flags (rare)
)


class ParseError(ValueError):
    """Raised when a link / document cannot be parsed into nodes."""


# --------------------------------------------------------------------------
# Region detection table
# --------------------------------------------------------------------------
# (code, flag, keywords...) — matched case-insensitively against the node
# name. Longer / more specific keywords are checked first within a row,
# and rows are ordered so that e.g. "Hong Kong" wins over a bare "HK"
# substring that might appear inside another word. Bare two-letter codes
# are matched on word boundaries only (see detect_region).
REGIONS: List[Tuple[str, str, Tuple[str, ...]]] = [
    ("HK", "🇭🇰", ("hong kong", "hongkong", "香港", "港", "hk")),
    ("TW", "🇹🇼", ("taiwan", "taipei", "台湾", "臺灣", "台北", "tw")),
    ("JP", "🇯🇵", ("japan", "tokyo", "osaka", "日本", "东京", "東京", "大阪", "jp")),
    ("SG", "🇸🇬", ("singapore", "新加坡", "狮城", "sg")),
    ("KR", "🇰🇷", ("south korea", "korea", "seoul", "韩国", "首尔", "kr")),
    ("US", "🇺🇸", ("united states", "america", "los angeles", "san jose",
                   "seattle", "new york", "dallas", "chicago", "ashburn",
                   "美国", "洛杉矶", "西雅图", "纽约", "us", "usa")),
    ("GB", "🇬🇧", ("united kingdom", "london", "英国", "伦敦", "uk", "gb")),
    ("DE", "🇩🇪", ("germany", "frankfurt", "berlin", "德国", "法兰克福", "de")),
    ("FR", "🇫🇷", ("france", "paris", "法国", "巴黎", "fr")),
    ("NL", "🇳🇱", ("netherlands", "amsterdam", "荷兰", "阿姆斯特丹", "nl")),
    ("AU", "🇦🇺", ("australia", "sydney", "澳大利亚", "澳洲", "悉尼", "au")),
    ("CA", "🇨🇦", ("canada", "toronto", "vancouver", "加拿大", "多伦多", "ca")),
    ("IN", "🇮🇳", ("india", "mumbai", "印度", "孟买", "in")),
    ("TH", "🇹🇭", ("thailand", "bangkok", "泰国", "曼谷", "th")),
    ("VN", "🇻🇳", ("vietnam", "hanoi", "越南", "河内", "vn")),
    ("MY", "🇲🇾", ("malaysia", "kuala lumpur", "马来西亚", "吉隆坡", "my")),
    ("ID", "🇮🇩", ("indonesia", "jakarta", "印度尼西亚", "印尼", "雅加达", "id")),
    ("PH", "🇵🇭", ("philippines", "manila", "菲律宾", "马尼拉", "ph")),
    ("CN", "🇨🇳", ("china", "shanghai", "beijing", "shenzhen", "中国",
                   "上海", "北京", "深圳", "cn")),
    ("RU", "🇷🇺", ("russia", "moscow", "俄罗斯", "莫斯科", "ru")),
    ("TR", "🇹🇷", ("turkey", "türkiye", "istanbul", "土耳其", "伊斯坦布尔", "tr")),
    ("AE", "🇦🇪", ("united arab emirates", "dubai", "迪拜", "阿联酋", "ae")),
    ("BR", "🇧🇷", ("brazil", "sao paulo", "são paulo", "巴西", "圣保罗", "br")),
    ("ES", "🇪🇸", ("spain", "madrid", "西班牙", "马德里", "es")),
    ("IT", "🇮🇹", ("italy", "milan", "意大利", "米兰", "it")),
    ("CH", "🇨🇭", ("switzerland", "zurich", "瑞士", "苏黎世", "ch")),
    ("SE", "🇸🇪", ("sweden", "stockholm", "瑞典", "斯德哥尔摩", "se")),
    ("PL", "🇵🇱", ("poland", "warsaw", "波兰", "华沙", "pl")),
    ("UA", "🇺🇦", ("ukraine", "kyiv", "乌克兰", "基辅", "ua")),
    ("AR", "🇦🇷", ("argentina", "buenos aires", "阿根廷", "ar")),
    ("MX", "🇲🇽", ("mexico", "墨西哥", "mx")),
    ("ZA", "🇿🇦", ("south africa", "johannesburg", "南非", "za")),
    ("NZ", "🇳🇿", ("new zealand", "auckland", "新西兰", "nz")),
    ("IE", "🇮🇪", ("ireland", "dublin", "爱尔兰", "都柏林", "ie")),
    ("FI", "🇫🇮", ("finland", "helsinki", "芬兰", "赫尔辛基", "fi")),
    ("NO", "🇳🇴", ("norway", "oslo", "挪威", "奥斯陆", "no")),
    ("DK", "🇩🇰", ("denmark", "copenhagen", "丹麦", "哥本哈根", "dk")),
    ("AT", "🇦🇹", ("austria", "vienna", "奥地利", "维也纳", "at")),
    ("BE", "🇧🇪", ("belgium", "brussels", "比利时", "布鲁塞尔", "be")),
    ("PT", "🇵🇹", ("portugal", "lisbon", "葡萄牙", "里斯本", "pt")),
    ("GR", "🇬🇷", ("greece", "athens", "希腊", "雅典", "gr")),
    ("CZ", "🇨🇿", ("czechia", "czech", "prague", "捷克", "布拉格", "cz")),
    ("HU", "🇭🇺", ("hungary", "budapest", "匈牙利", "布达佩斯", "hu")),
    ("RO", "🇷🇴", ("romania", "bucharest", "罗马尼亚", "布加勒斯特", "ro")),
    ("BG", "🇧🇬", ("bulgaria", "sofia", "保加利亚", "索菲亚", "bg")),
    ("HR", "🇭🇷", ("croatia", "zagreb", "克罗地亚", "hr")),
    ("RS", "🇷🇸", ("serbia", "belgrade", "塞尔维亚", "rs")),
    ("IL", "🇮🇱", ("israel", "tel aviv", "以色列", "il")),
    ("EG", "🇪🇬", ("egypt", "cairo", "埃及", "开罗", "eg")),
    ("NG", "🇳🇬", ("nigeria", "lagos", "尼日利亚", "ng")),
    ("KE", "🇰🇪", ("kenya", "nairobi", "肯尼亚", "ke")),
    ("CL", "🇨🇱", ("chile", "santiago", "智利", "cl")),
    ("CO", "🇨🇴", ("colombia", "bogota", "哥伦比亚", "co")),
    ("PE", "🇵🇪", ("peru", "lima", "秘鲁", "pe")),
    ("KZ", "🇰🇿", ("kazakhstan", "almaty", "哈萨克斯坦", "kz")),
    ("GE", "🇬🇪", ("georgia", "tbilisi", "格鲁吉亚", "ge")),
    ("MO", "🇲🇴", ("macau", "macao", "澳门", "澳門", "mo")),
]
REGION_BY_CODE = {code: (code, flag, kws) for code, flag, kws in REGIONS}
FLAG_TO_CODE = {flag: code for code, flag, _ in REGIONS}


# --------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------
@dataclass
class Node:
    """One proxy node, normalised across every input format.

    ``credential`` holds the UUID (vmess/vless/tuic) or password
    (ss/trojan/hysteria2). ``password`` is only separate for tuic,
    which carries both a UUID and a password. Everything format-
    specific that does not fit a named field lands in ``extra`` so a
    round-trip does not silently drop it.
    """

    name: str
    protocol: str
    server: str
    port: int
    credential: str = ""
    password: str = ""
    method: str = ""            # ss cipher / vmess security
    network: str = "tcp"        # tcp | ws | grpc | h2 | quic | udp ...
    tls: bool = False
    sni: str = ""
    host: str = ""              # ws Host header / http host
    path: str = ""              # ws / h2 / grpc path or service name
    flow: str = ""              # vless flow, e.g. xtls-rprx-vision
    alter_id: int = 0           # vmess alterId (legacy)
    security: str = ""          # reality | tls | none | auto ...
    extra: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.protocol = PROTOCOL_ALIASES.get(
            str(self.protocol).strip().lower(),
            str(self.protocol).strip().lower(),
        )
        self.name = str(self.name).strip() or self.default_name()
        self.server = str(self.server).strip()
        try:
            self.port = int(self.port)
        except (TypeError, ValueError):
            self.port = 0
        self.network = (self.network or "tcp").strip().lower()
        if self.network in ("websocket",):
            self.network = "ws"
        if self.network in ("http", "http2"):
            self.network = "h2"

    def default_name(self) -> str:
        return f"{self.protocol}-{self.server}-{self.port}"

    @property
    def region(self) -> Optional[str]:
        found = detect_region(self.name)
        return found[0] if found else None

    @property
    def flag(self) -> str:
        found = detect_region(self.name)
        return found[1] if found else "🏳️"

    def dedupe_key(self) -> Tuple[str, str, int, str, str]:
        """Identity for de-duplication: same endpoint + same credential.

        Name, SNI cosmetics and transport tweaks do not make two entries
        different nodes; a different credential on the same host does.
        """
        return (self.protocol, self.server.lower(), self.port,
                self.credential, self.password)

    def masked_credential(self) -> str:
        cred = self.credential or self.password
        if not cred:
            return "(none)"
        if len(cred) <= 4:
            return "****"
        return cred[:2] + "…" + cred[-2:] + f" ({len(cred)} chars)"

    def summary(self) -> Dict[str, Any]:
        """JSON-safe summary with the credential masked. Safe to print."""
        return {
            "name": self.name,
            "protocol": self.protocol,
            "server": self.server,
            "port": self.port,
            "region": self.region,
            "flag": self.flag,
            "network": self.network,
            "tls": self.tls,
            "sni": self.sni or None,
            "credential": self.masked_credential(),
        }

    def to_dict(self) -> Dict[str, Any]:
        """Full dict *including* credentials — for your own files only."""
        return {
            "name": self.name, "protocol": self.protocol,
            "server": self.server, "port": self.port,
            "credential": self.credential, "password": self.password,
            "method": self.method, "network": self.network,
            "tls": self.tls, "sni": self.sni, "host": self.host,
            "path": self.path, "flow": self.flow,
            "alter_id": self.alter_id, "security": self.security,
            "extra": dict(self.extra),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Node":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        kwargs = {k: v for k, v in data.items() if k in known}
        kwargs.setdefault("name", "")
        kwargs.setdefault("protocol", "")
        kwargs.setdefault("server", "")
        kwargs.setdefault("port", 0)
        return cls(**kwargs)


@dataclass
class LatencyResult:
    """Outcome of probing one node (one or more TCP attempts)."""

    node: Node
    attempts_ms: List[Optional[float]] = field(default_factory=list)
    error: str = ""

    @property
    def successes(self) -> List[float]:
        return [a for a in self.attempts_ms if a is not None]

    @property
    def ok(self) -> bool:
        return bool(self.successes)

    @property
    def best_ms(self) -> Optional[float]:
        return min(self.successes) if self.successes else None

    @property
    def median_ms(self) -> Optional[float]:
        return statistics.median(self.successes) if self.successes else None

    @property
    def success_rate(self) -> float:
        if not self.attempts_ms:
            return 0.0
        return len(self.successes) / len(self.attempts_ms)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.node.name, "protocol": self.node.protocol,
            "server": self.node.server, "port": self.node.port,
            "region": self.node.region, "ok": self.ok,
            "best_ms": _round_or_none(self.best_ms),
            "median_ms": _round_or_none(self.median_ms),
            "success_rate": round(self.success_rate, 3),
            "attempts": len(self.attempts_ms),
            "error": self.error or None,
        }


def _round_or_none(value: Optional[float], digits: int = 1) -> Optional[float]:
    return round(value, digits) if value is not None else None


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------
def b64_decode_loose(text: str) -> bytes:
    """Decode base64 / base64url, tolerating missing padding & whitespace."""
    cleaned = re.sub(r"\s+", "", text.strip())
    cleaned = cleaned.replace("-", "+").replace("_", "/")
    padding = (-len(cleaned)) % 4
    if padding:
        cleaned += "=" * padding
    try:
        return base64.b64decode(cleaned, validate=False)
    except (binascii.Error, ValueError) as exc:
        raise ParseError(f"invalid base64: {exc}") from exc


def b64_encode_text(text: str, urlsafe: bool = False) -> str:
    raw = base64.b64encode(text.encode("utf-8")).decode("ascii")
    if urlsafe:
        raw = raw.replace("+", "-").replace("/", "_").rstrip("=")
    return raw


def looks_like_base64(text: str) -> bool:
    stripped = re.sub(r"\s+", "", text.strip())
    if len(stripped) < 16 or "://" in stripped:
        return False
    if not re.fullmatch(r"[A-Za-z0-9+/=_-]+", stripped):
        return False
    try:
        decoded = b64_decode_loose(stripped).decode("utf-8", "strict")
    except (ParseError, UnicodeDecodeError):
        return False
    return "://" in decoded


def safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    return str(value).strip().lower() in ("1", "true", "yes", "on", "tls")


def first_query(query: Dict[str, List[str]], *keys: str, default: str = "") -> str:
    for key in keys:
        values = query.get(key)
        if values and values[0] != "":
            return values[0]
    return default


def split_host_port(authority: str, default_port: int = 0) -> Tuple[str, int]:
    """Split ``host:port`` / ``[ipv6]:port`` / bare ``host``."""
    authority = authority.strip()
    if authority.startswith("["):
        end = authority.find("]")
        if end == -1:
            raise ParseError(f"bad IPv6 authority: {authority!r}")
        host = authority[1:end]
        rest = authority[end + 1:]
        port = safe_int(rest[1:], default_port) if rest.startswith(":") else default_port
        return host, port
    if ":" in authority:
        host, _, port_text = authority.rpartition(":")
        return host, safe_int(port_text, default_port)
    return authority, default_port


def format_host_port(host: str, port: int) -> str:
    if ":" in host and not host.startswith("["):
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def strip_flags(name: str) -> str:
    return re.sub(r"\s+", " ", FLAG_RE.sub("", name)).strip(" -|·")


def yaml_quote(value: Any) -> str:
    """Quote a scalar for the small YAML subset we emit."""
    text = str(value)
    if text == "":
        return "''"
    if re.fullmatch(r"[A-Za-z0-9._\-/ ]+", text) and not re.fullmatch(
            r"(true|false|null|yes|no|on|off|\d+(\.\d+)?)", text, re.I):
        return text
    return "'" + text.replace("'", "''") + "'"


def mask_link(link: str) -> str:
    """Mask credentials inside a share link for safe display/logging."""
    return re.sub(r"(://)[^@/]+@", r"\1***@", link)


# --------------------------------------------------------------------------
# Region detection / renaming
# --------------------------------------------------------------------------
def detect_region(name: str) -> Optional[Tuple[str, str]]:
    """Detect ``(code, flag)`` from a node name, or ``None``.

    Order of evidence: an existing flag emoji first (the provider
    already told us), then long keywords (``Hong Kong``, ``香港``,
    ``Tokyo``), then bare two-letter codes on word boundaries so that
    e.g. "Premium-01" does not become Romania via the ``-r`` + ``om``.
    """
    if not name:
        return None
    flag_match = FLAG_RE.search(name)
    if flag_match and flag_match.group(0) in FLAG_TO_CODE:
        code = FLAG_TO_CODE[flag_match.group(0)]
        return code, flag_match.group(0)
    lowered = name.lower()
    # Long keywords first, across all regions, longest match wins.
    best: Optional[Tuple[int, str, str]] = None
    for code, flag, keywords in REGIONS:
        for keyword in keywords:
            if len(keyword) <= 2 and keyword.isascii():
                continue  # bare codes handled below
            if keyword in lowered or keyword in name:
                if best is None or len(keyword) > best[0]:
                    best = (len(keyword), code, flag)
    if best is not None:
        return best[1], best[2]
    for code, flag, keywords in REGIONS:
        for keyword in keywords:
            if len(keyword) <= 3 and keyword.isascii():
                if re.search(r"(?<![a-z])" + re.escape(keyword) + r"(?![a-z])",
                             lowered):
                    return code, flag
    return None


def rename_with_flags(nodes: Sequence[Node], style: str = "flag-name",
                      dedupe_names: bool = True) -> List[Node]:
    """Return copies renamed with region flags.

    Styles: ``flag-name`` (🇭🇰 Hong Kong 01), ``flag-code-name``
    (🇭🇰 HK · Hong Kong 01), ``code-name`` (HK · Hong Kong 01).
    Existing flags are stripped first so re-running is idempotent.
    Duplicate display names get `` #2``, `` #3`` … suffixes because
    Clash/sing-box treat the name/tag as a unique key.
    """
    renamed: List[Node] = []
    seen: Counter = Counter()
    for node in nodes:
        base = strip_flags(node.name) or node.default_name()
        found = detect_region(node.name)
        if found:
            code, flag = found
            if style == "flag-code-name":
                new_name = f"{flag} {code} · {base}"
            elif style == "code-name":
                new_name = f"{code} · {base}"
            else:
                new_name = f"{flag} {base}"
        else:
            new_name = base
        if dedupe_names:
            seen[new_name] += 1
            if seen[new_name] > 1:
                new_name = f"{new_name} #{seen[new_name]}"
        renamed.append(replace(node, name=new_name, extra=dict(node.extra)))
    return renamed


# --------------------------------------------------------------------------
# Share-link parsing
# --------------------------------------------------------------------------
def parse_share_link(link: str) -> Node:
    """Parse one ``ss://``/``vmess://``/``vless://``/``trojan://``/
    ``hysteria2://``/``tuic://`` link into a :class:`Node`.

    Raises :class:`ParseError` with a human reason on bad input —
    callers that parse lists should catch it per line (see
    :func:`parse_subscription`) so one rotten link cannot kill a
    200-node subscription import.
    """
    link = link.strip()
    if not link or "://" not in link:
        raise ParseError(f"not a share link: {link[:60]!r}")
    scheme = link.split("://", 1)[0].lower()
    scheme = PROTOCOL_ALIASES.get(scheme, scheme)
    if scheme == "ss":
        return _parse_ss(link)
    if scheme == "vmess":
        return _parse_vmess(link)
    if scheme in ("vless", "trojan", "hysteria2", "tuic"):
        return _parse_url_style(link, scheme)
    raise ParseError(f"unsupported protocol scheme: {scheme!r}")


def _parse_ss(link: str) -> Node:
    """Shadowsocks: SIP002 ``ss://b64(method:password)@host:port#name``
    and the legacy fully-base64 ``ss://b64(method:password@host:port)``.
    """
    body = link[len("ss://"):]
    name = ""
    if "#" in body:
        body, _, fragment = body.partition("#")
        name = unquote(fragment)
    query: Dict[str, List[str]] = {}
    if "?" in body:
        body, _, query_text = body.partition("?")
        query = parse_qs(query_text)
    if "@" in body:
        userinfo, _, authority = body.rpartition("@")
        if ":" in unquote(userinfo) and not _is_b64ish(userinfo):
            method, _, password = unquote(userinfo).partition(":")
        else:
            decoded = b64_decode_loose(unquote(userinfo)).decode(
                "utf-8", "replace")
            method, _, password = decoded.partition(":")
        host, port = split_host_port(unquote(authority), DEFAULT_PORTS["ss"])
    else:
        decoded = b64_decode_loose(body).decode("utf-8", "replace")
        if "@" not in decoded:
            raise ParseError("legacy ss link missing @host:port")
        userinfo, _, authority = decoded.rpartition("@")
        method, _, password = userinfo.partition(":")
        host, port = split_host_port(authority, DEFAULT_PORTS["ss"])
    if not host:
        raise ParseError("ss link missing server host")
    extra: Dict[str, Any] = {}
    plugin = first_query(query, "plugin")
    if plugin:
        extra["plugin"] = plugin
    return Node(name=name or f"ss-{host}", protocol="ss", server=host,
                port=port, credential=password, method=method, extra=extra)


def _is_b64ish(text: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9+/=_-]+", text)) and ":" not in text


def _parse_vmess(link: str) -> Node:
    """VMess: ``vmess://base64(JSON)`` (v2rayN / Shadowrocket flavour)."""
    body = link[len("vmess://"):].strip()
    if "#" in body:  # some clients append a fragment; JSON wins if present
        body = body.split("#", 1)[0]
    try:
        payload = json.loads(b64_decode_loose(body).decode("utf-8"))
    except (ParseError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ParseError(f"bad vmess payload: {exc}") from exc
    if not isinstance(payload, dict):
        raise ParseError("vmess payload is not a JSON object")
    host = str(payload.get("add") or payload.get("host") or "")
    if not host:
        raise ParseError("vmess link missing server address (add)")
    tls_value = str(payload.get("tls") or "").lower()
    extra = {k: v for k, v in payload.items()
             if k not in ("v", "ps", "add", "port", "id", "aid", "scy",
                          "net", "type", "host", "path", "tls", "sni")}
    if payload.get("type") and payload.get("type") != "none":
        extra["header_type"] = payload["type"]
    return Node(
        name=str(payload.get("ps") or f"vmess-{host}"),
        protocol="vmess", server=host,
        port=safe_int(payload.get("port"), DEFAULT_PORTS["vmess"]),
        credential=str(payload.get("id") or ""),
        method=str(payload.get("scy") or "auto"),
        network=str(payload.get("net") or "tcp"),
        tls=tls_value in ("tls", "true", "1"),
        sni=str(payload.get("sni") or ""),
        host=str(payload.get("host") or ""),
        path=str(payload.get("path") or ""),
        alter_id=safe_int(payload.get("aid"), 0),
        security="tls" if tls_value == "tls" else "",
        extra=extra,
    )


def _parse_url_style(link: str, protocol: str) -> Node:
    """vless / trojan / hysteria2 / tuic share the URL shape:
    ``scheme://credential@host:port?params#name`` (tuic packs
    ``uuid:password`` into the userinfo)."""
    parsed = urlparse(link)
    host = parsed.hostname or ""
    if not host:
        raise ParseError(f"{protocol} link missing server host")
    try:
        port = parsed.port or DEFAULT_PORTS[protocol]
    except ValueError as exc:
        raise ParseError(f"{protocol} link has bad port: {exc}") from exc
    query = parse_qs(parsed.query)
    userinfo = unquote(parsed.username or "")
    password_part = unquote(parsed.password or "")
    name = unquote(parsed.fragment) if parsed.fragment else f"{protocol}-{host}"
    security = first_query(query, "security").lower()
    network = first_query(query, "type", "network", default="tcp").lower()
    sni = first_query(query, "sni", "peer", "servername")
    tls = security in ("tls", "reality") or protocol in TLS_PROTOCOLS
    if first_query(query, "allowInsecure", "insecure") in ("1", "true"):
        tls = True
    extra: Dict[str, Any] = {}
    for key in ("pbk", "sid", "spx", "fp", "alpn", "obfs", "obfs-password",
                "congestion_control", "udp_relay_mode", "encryption",
                "headerType", "serviceName", "mode", "pinSHA256"):
        value = first_query(query, key)
        if value:
            extra[key] = value
    if first_query(query, "allowInsecure", "insecure") in ("1", "true"):
        extra["allow_insecure"] = True
    credential, password = userinfo, ""
    if protocol == "tuic":
        credential, password = userinfo, password_part
    elif protocol in ("trojan", "hysteria2"):
        # Password may itself contain ':' — urlparse splits on the
        # first one, so re-join when a password part exists.
        credential = userinfo + (":" + password_part if password_part else "")
    return Node(
        name=name, protocol=protocol, server=host, port=port,
        credential=credential, password=password,
        network=network, tls=tls, sni=sni,
        host=first_query(query, "host"),
        path=first_query(query, "path", "serviceName"),
        flow=first_query(query, "flow"),
        security=security, extra=extra,
    )


def parse_subscription(text: str, strict: bool = False) -> List[Node]:
    """Parse a Shadowrocket-style subscription or a plain link list.

    Accepts: whole-document base64, one link per line, links mixed
    with blank lines / ``#`` comments. Bad lines are skipped unless
    ``strict`` — real subscriptions routinely contain one stale entry.
    """
    text = text.strip()
    if not text:
        return []
    if looks_like_base64(text):
        text = b64_decode_loose(text).decode("utf-8", "replace")
    nodes: List[Node] = []
    errors: List[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") and "://" not in line:
            continue
        # A line may contain several whitespace-separated links.
        for token in line.split():
            if "://" not in token:
                continue
            try:
                nodes.append(parse_share_link(token))
            except ParseError as exc:
                if strict:
                    raise
                errors.append(f"{mask_link(token)[:60]}: {exc}")
    if strict and errors:
        raise ParseError("; ".join(errors))
    return nodes


# --------------------------------------------------------------------------
# Clash YAML parsing (small, honest subset)
# --------------------------------------------------------------------------
def _yaml_scalar(text: str) -> Any:
    text = text.strip()
    if text == "" or text in ("~", "null", "Null", "NULL"):
        return None
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        inner = text[1:-1]
        return inner.replace("''", "'") if text[0] == "'" else inner
    lowered = text.lower()
    if lowered in ("true", "yes", "on"):
        return True
    if lowered in ("false", "no", "off"):
        return False
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    if re.fullmatch(r"-?\d+\.\d+", text):
        return float(text)
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [_yaml_scalar(part) for part in inner.split(",")]
    return text


def _parse_clash_proxy_block(lines: List[str]) -> List[Dict[str, Any]]:
    """Parse the ``proxies:`` list. Supports block mappings, nested
    mappings (ws-opts -> headers -> Host) and inline ``{key: value}``
    flow mappings. Anchors/aliases and multi-line scalars are out of
    scope — this is a node importer, not PyYAML."""
    proxies: List[Dict[str, Any]] = []
    current: Optional[Dict[str, Any]] = None
    # Stack of (indent, mapping) for nested maps; root sits at base.
    stack: List[Tuple[int, Dict[str, Any]]] = []
    base_indent: Optional[int] = None
    for raw in lines:
        if not raw.strip() or raw.strip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        stripped = raw.strip()
        if stripped.startswith("- ") or stripped == "-":
            if base_indent is None:
                base_indent = indent
            if indent != base_indent:
                continue  # nested list item (e.g. alpn:) — skipped
            current = {}
            proxies.append(current)
            stack = [(base_indent, current)]
            stripped = stripped[1:].strip()
            if not stripped:
                continue
            if stripped.startswith("{"):
                current.update(_parse_flow_mapping(stripped))
                continue
            indent = base_indent + 2  # "- name: X" carries first key
        if current is None or ":" not in stripped:
            continue
        key, _, value = stripped.partition(":")
        key, value = key.strip().strip("'\""), value.strip()
        while len(stack) > 1 and stack[-1][0] >= indent:
            stack.pop()
        parent = stack[-1][1]
        if value == "":
            child: Dict[str, Any] = {}
            parent[key] = child
            stack.append((indent, child))
        elif value.startswith("{"):
            parent[key] = _parse_flow_mapping(value)
        else:
            parent[key] = _yaml_scalar(value)
    return proxies


def _parse_flow_mapping(text: str) -> Dict[str, Any]:
    text = text.strip()
    if text.startswith("{") and text.endswith("}"):
        text = text[1:-1]
    result: Dict[str, Any] = {}
    parts, depth, buf = [], 0, ""
    for char in text:
        if char in "{[":
            depth += 1
        elif char in "}]":
            depth -= 1
        if char == "," and depth == 0:
            parts.append(buf)
            buf = ""
        else:
            buf += char
    if buf.strip():
        parts.append(buf)
    for part in parts:
        if ":" not in part:
            continue
        key, _, value = part.partition(":")
        value = value.strip()
        result[key.strip().strip("'\"")] = (
            _parse_flow_mapping(value) if value.startswith("{")
            else _yaml_scalar(value))
    return result


def clash_dict_to_node(data: Dict[str, Any]) -> Node:
    protocol = PROTOCOL_ALIASES.get(
        str(data.get("type") or "").lower(),
        str(data.get("type") or "").lower())
    ws_opts = data.get("ws-opts") or {}
    grpc_opts = data.get("grpc-opts") or {}
    h2_opts = data.get("h2-opts") or {}
    reality = data.get("reality-opts") or {}
    headers = {}
    if isinstance(ws_opts, dict):
        headers = ws_opts.get("headers") or {}
    credential = str(data.get("uuid") or data.get("password") or "")
    password = ""
    if protocol == "tuic":
        credential = str(data.get("uuid") or "")
        password = str(data.get("password") or "")
    extra: Dict[str, Any] = {}
    known = {"name", "type", "server", "port", "uuid", "password",
             "cipher", "network", "tls", "servername", "sni", "flow",
             "alterId", "ws-opts", "grpc-opts", "h2-opts",
             "reality-opts", "skip-cert-verify", "udp", "alpn",
             "client-fingerprint", "obfs", "obfs-password",
             "congestion-controller", "udp-relay-mode"}
    for key, value in data.items():
        if key not in known:
            extra[key] = value
    if reality:
        extra["pbk"] = str(reality.get("public-key") or "")
        extra["sid"] = str(reality.get("short-id") or "")
    if data.get("skip-cert-verify"):
        extra["allow_insecure"] = True
    if data.get("client-fingerprint"):
        extra["fp"] = str(data["client-fingerprint"])
    if data.get("obfs"):
        extra["obfs"] = str(data["obfs"])
    if data.get("obfs-password"):
        extra["obfs-password"] = str(data["obfs-password"])
    if data.get("congestion-controller"):
        extra["congestion_control"] = str(data["congestion-controller"])
    if data.get("udp-relay-mode"):
        extra["udp_relay_mode"] = str(data["udp-relay-mode"])
    if data.get("alpn"):
        alpn = data["alpn"]
        extra["alpn"] = ",".join(map(str, alpn)) if isinstance(alpn, list) else str(alpn)
    path = ""
    host = ""
    if isinstance(ws_opts, dict):
        path = str(ws_opts.get("path") or "")
        if isinstance(headers, dict):
            host = str(headers.get("Host") or headers.get("host") or "")
    if isinstance(grpc_opts, dict) and grpc_opts.get("grpc-service-name"):
        path = str(grpc_opts["grpc-service-name"])
    if isinstance(h2_opts, dict):
        path = str(h2_opts.get("path") or path)
        hosts = h2_opts.get("host") or []
        if isinstance(hosts, list) and hosts:
            host = str(hosts[0])
    return Node(
        name=str(data.get("name") or ""),
        protocol=protocol,
        server=str(data.get("server") or ""),
        port=safe_int(data.get("port"), DEFAULT_PORTS.get(protocol, 443)),
        credential=credential, password=password,
        method=str(data.get("cipher") or ""),
        network=str(data.get("network") or "tcp"),
        tls=truthy(data.get("tls")) or bool(reality)
            or protocol in TLS_PROTOCOLS,
        sni=str(data.get("servername") or data.get("sni") or ""),
        host=host, path=path,
        flow=str(data.get("flow") or ""),
        alter_id=safe_int(data.get("alterId"), 0),
        security="reality" if reality else ("tls" if truthy(data.get("tls")) else ""),
        extra=extra,
    )


def parse_clash_yaml(text: str) -> List[Node]:
    """Extract nodes from the ``proxies:`` section of a Clash config."""
    lines = text.splitlines()
    start = None
    for index, line in enumerate(lines):
        if re.match(r"^proxies\s*:\s*$", line.strip()) and not line.startswith((" ", "\t")):
            start = index + 1
            break
        if re.match(r"^proxies\s*:\s*\[", line.strip()):
            return []  # empty inline list
    if start is None:
        raise ParseError("no top-level 'proxies:' section found")
    block: List[str] = []
    for line in lines[start:]:
        if line and not line.startswith((" ", "\t", "-")) and ":" in line:
            break  # next top-level key (proxy-groups:, rules:, ...)
        block.append(line)
    dicts = _parse_clash_proxy_block(block)
    nodes = [clash_dict_to_node(d) for d in dicts if d.get("type") or d.get("server")]
    return nodes


# --------------------------------------------------------------------------
# sing-box JSON parsing
# --------------------------------------------------------------------------
def singbox_dict_to_node(data: Dict[str, Any]) -> Optional[Node]:
    protocol = PROTOCOL_ALIASES.get(
        str(data.get("type") or "").lower(),
        str(data.get("type") or "").lower())
    if protocol not in SUPPORTED_PROTOCOLS:
        return None  # direct / block / dns / selector / urltest ...
    tls_cfg = data.get("tls") or {}
    transport = data.get("transport") or {}
    credential = str(data.get("uuid") or data.get("password") or "")
    password = ""
    if protocol == "tuic":
        credential = str(data.get("uuid") or "")
        password = str(data.get("password") or "")
    extra: Dict[str, Any] = {}
    reality = tls_cfg.get("reality") if isinstance(tls_cfg, dict) else None
    if isinstance(reality, dict) and reality.get("enabled"):
        extra["pbk"] = str(reality.get("public_key") or "")
        extra["sid"] = str(reality.get("short_id") or "")
    if isinstance(tls_cfg, dict) and tls_cfg.get("insecure"):
        extra["allow_insecure"] = True
    if isinstance(tls_cfg, dict) and tls_cfg.get("alpn"):
        alpn = tls_cfg["alpn"]
        extra["alpn"] = ",".join(map(str, alpn)) if isinstance(alpn, list) else str(alpn)
    if data.get("obfs"):
        obfs = data["obfs"]
        if isinstance(obfs, dict):
            extra["obfs"] = str(obfs.get("type") or "")
            extra["obfs-password"] = str(obfs.get("password") or "")
        else:
            extra["obfs"] = str(obfs)
    if data.get("congestion_control"):
        extra["congestion_control"] = str(data["congestion_control"])
    if data.get("udp_relay_mode"):
        extra["udp_relay_mode"] = str(data["udp_relay_mode"])
    headers = transport.get("headers") or {} if isinstance(transport, dict) else {}
    return Node(
        name=str(data.get("tag") or ""),
        protocol=protocol,
        server=str(data.get("server") or ""),
        port=safe_int(data.get("server_port"), DEFAULT_PORTS.get(protocol, 443)),
        credential=credential, password=password,
        method=str(data.get("method") or data.get("security") or ""),
        network=str(transport.get("type") or "tcp") if isinstance(transport, dict) else "tcp",
        tls=bool(tls_cfg.get("enabled")) if isinstance(tls_cfg, dict)
            else protocol in TLS_PROTOCOLS,
        sni=str(tls_cfg.get("server_name") or "") if isinstance(tls_cfg, dict) else "",
        host=str(headers.get("Host") or headers.get("host") or "")
            if isinstance(headers, dict) else "",
        path=str(transport.get("path") or transport.get("service_name") or "")
            if isinstance(transport, dict) else "",
        flow=str(data.get("flow") or ""),
        alter_id=safe_int(data.get("alter_id"), 0),
        security="reality" if extra.get("pbk") else "",
        extra=extra,
    )


def parse_singbox_json(text: str) -> List[Node]:
    """Extract nodes from sing-box ``outbounds`` (or a bare list)."""
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ParseError(f"invalid JSON: {exc}") from exc
    if isinstance(payload, dict):
        outbounds = payload.get("outbounds")
        if outbounds is None and payload.get("type"):
            outbounds = [payload]
        if not isinstance(outbounds, list):
            raise ParseError("sing-box JSON has no 'outbounds' list")
    elif isinstance(payload, list):
        outbounds = payload
    else:
        raise ParseError("sing-box JSON must be an object or list")
    nodes: List[Node] = []
    for item in outbounds:
        if isinstance(item, dict):
            node = singbox_dict_to_node(item)
            if node is not None:
                nodes.append(node)
    return nodes


def detect_format(text: str) -> str:
    """Best-effort format sniff: clash | singbox | subscription | links."""
    stripped = text.strip()
    if not stripped:
        return "empty"
    if stripped.startswith("{") or stripped.startswith("["):
        return "singbox"
    if re.search(r"(?m)^proxies\s*:", stripped):
        return "clash"
    if looks_like_base64(stripped):
        return "subscription"
    if "://" in stripped:
        return "links"
    return "unknown"


def parse_any(text: str, fmt: str = "auto") -> List[Node]:
    """Parse any supported document; ``fmt='auto'`` sniffs the shape."""
    chosen = detect_format(text) if fmt == "auto" else fmt
    if chosen == "clash":
        return parse_clash_yaml(text)
    if chosen == "singbox":
        return parse_singbox_json(text)
    if chosen in ("subscription", "links", "base64", "plain"):
        return parse_subscription(text)
    if chosen == "empty":
        return []
    raise ParseError(f"cannot detect input format (got {chosen!r}); "
                     "pass --from clash|singbox|subscription|links")


# --------------------------------------------------------------------------
# Export: share links
# --------------------------------------------------------------------------
def node_to_link(node: Node) -> str:
    """Serialise one node back to its canonical share link."""
    name = quote(node.name, safe="")
    authority = format_host_port(node.server, node.port)
    if node.protocol == "ss":
        userinfo = b64_encode_text(f"{node.method or 'aes-256-gcm'}:"
                                   f"{node.credential}", urlsafe=True)
        link = f"ss://{userinfo}@{authority}"
        if node.extra.get("plugin"):
            link += "?plugin=" + quote(str(node.extra["plugin"]), safe="")
        return f"{link}#{name}"
    if node.protocol == "vmess":
        payload = {
            "v": "2", "ps": node.name, "add": node.server,
            "port": str(node.port), "id": node.credential,
            "aid": str(node.alter_id), "scy": node.method or "auto",
            "net": node.network, "type": node.extra.get("header_type", "none"),
            "host": node.host, "path": node.path,
            "tls": "tls" if node.tls else "", "sni": node.sni,
        }
        return "vmess://" + b64_encode_text(
            json.dumps(payload, ensure_ascii=False))
    params: List[Tuple[str, str]] = []
    if node.protocol == "vless":
        params.append(("encryption", str(node.extra.get("encryption", "none"))))
        params.append(("security", node.security or ("tls" if node.tls else "none")))
        params.append(("type", node.network))
        if node.flow:
            params.append(("flow", node.flow))
    elif node.protocol == "trojan":
        params.append(("security", "tls"))
        params.append(("type", node.network))
    elif node.protocol == "hysteria2":
        if node.extra.get("obfs"):
            params.append(("obfs", str(node.extra["obfs"])))
        if node.extra.get("obfs-password"):
            params.append(("obfs-password", str(node.extra["obfs-password"])))
    elif node.protocol == "tuic":
        if node.extra.get("congestion_control"):
            params.append(("congestion_control",
                           str(node.extra["congestion_control"])))
        if node.extra.get("udp_relay_mode"):
            params.append(("udp_relay_mode", str(node.extra["udp_relay_mode"])))
    if node.sni:
        params.append(("sni", node.sni))
    if node.host and node.network in ("ws", "h2"):
        params.append(("host", node.host))
    if node.path and node.network in ("ws", "h2", "grpc"):
        key = "serviceName" if node.network == "grpc" else "path"
        params.append((key, node.path))
    for key in ("pbk", "sid", "spx", "fp", "alpn", "pinSHA256"):
        if node.extra.get(key):
            params.append((key, str(node.extra[key])))
    if node.extra.get("allow_insecure"):
        params.append(("allowInsecure", "1"))
    if node.protocol == "tuic":
        userinfo = f"{quote(node.credential, safe='')}:{quote(node.password, safe='')}"
    else:
        userinfo = quote(node.credential, safe="")
    query = "&".join(f"{k}={quote(v, safe='')}" for k, v in params if v != "")
    link = f"{node.protocol}://{userinfo}@{authority}"
    if query:
        link += "?" + query
    return f"{link}#{name}"


def export_plain_list(nodes: Sequence[Node]) -> str:
    """One share link per line — paste-able into most clients."""
    return "\n".join(node_to_link(n) for n in nodes) + ("\n" if nodes else "")


def export_base64_subscription(nodes: Sequence[Node]) -> str:
    """Shadowrocket-style whole-document base64 subscription."""
    return b64_encode_text(export_plain_list(nodes).strip()) + "\n"


# --------------------------------------------------------------------------
# Export: Clash YAML
# --------------------------------------------------------------------------
def node_to_clash_dict(node: Node) -> Dict[str, Any]:
    data: Dict[str, Any] = {
        "name": node.name, "type": node.protocol,
        "server": node.server, "port": node.port,
    }
    if node.protocol == "ss":
        data["cipher"] = node.method or "aes-256-gcm"
        data["password"] = node.credential
        if node.extra.get("plugin"):
            data["plugin"] = str(node.extra["plugin"]).split(";")[0]
    elif node.protocol == "vmess":
        data["uuid"] = node.credential
        data["alterId"] = node.alter_id
        data["cipher"] = node.method or "auto"
        data["network"] = node.network
        data["tls"] = node.tls
        if node.sni:
            data["servername"] = node.sni
    elif node.protocol == "vless":
        data["uuid"] = node.credential
        data["network"] = node.network
        data["tls"] = node.tls or node.security in ("tls", "reality")
        if node.flow:
            data["flow"] = node.flow
        if node.sni:
            data["servername"] = node.sni
        if node.extra.get("pbk"):
            data["reality-opts"] = {
                "public-key": str(node.extra["pbk"]),
                "short-id": str(node.extra.get("sid", "")),
            }
        if node.extra.get("fp"):
            data["client-fingerprint"] = str(node.extra["fp"])
    elif node.protocol == "trojan":
        data["password"] = node.credential
        if node.sni:
            data["sni"] = node.sni
        if node.network != "tcp":
            data["network"] = node.network
    elif node.protocol == "hysteria2":
        data["password"] = node.credential
        if node.sni:
            data["sni"] = node.sni
        if node.extra.get("obfs"):
            data["obfs"] = str(node.extra["obfs"])
        if node.extra.get("obfs-password"):
            data["obfs-password"] = str(node.extra["obfs-password"])
    elif node.protocol == "tuic":
        data["uuid"] = node.credential
        data["password"] = node.password
        if node.sni:
            data["sni"] = node.sni
        if node.extra.get("congestion_control"):
            data["congestion-controller"] = str(node.extra["congestion_control"])
        if node.extra.get("udp_relay_mode"):
            data["udp-relay-mode"] = str(node.extra["udp_relay_mode"])
    if node.network == "ws" and node.protocol in ("vmess", "vless", "trojan"):
        ws_opts: Dict[str, Any] = {"path": node.path or "/"}
        if node.host:
            ws_opts["headers"] = {"Host": node.host}
        data["ws-opts"] = ws_opts
    if node.network == "grpc" and node.protocol in ("vmess", "vless", "trojan"):
        data["grpc-opts"] = {"grpc-service-name": node.path}
    if node.extra.get("allow_insecure"):
        data["skip-cert-verify"] = True
    if node.extra.get("alpn"):
        data["alpn"] = [p.strip() for p in str(node.extra["alpn"]).split(",")
                        if p.strip()]
    data["udp"] = True
    return data


def _clash_yaml_lines(data: Dict[str, Any], indent: int) -> List[str]:
    lines: List[str] = []
    pad = " " * indent
    for key, value in data.items():
        if isinstance(value, dict):
            lines.append(f"{pad}{key}:")
            lines.extend(_clash_yaml_lines(value, indent + 2))
        elif isinstance(value, list):
            joined = ", ".join(yaml_quote(v) for v in value)
            lines.append(f"{pad}{key}: [{joined}]")
        elif isinstance(value, bool):
            lines.append(f"{pad}{key}: {'true' if value else 'false'}")
        elif isinstance(value, (int, float)):
            lines.append(f"{pad}{key}: {value}")
        else:
            lines.append(f"{pad}{key}: {yaml_quote(value)}")
    return lines


def export_clash(nodes: Sequence[Node], with_groups: bool = True) -> str:
    """Clash / Mihomo YAML with a minimal usable proxy-group + rules.

    The group/rules tail is deliberately tiny (one select group,
    MATCH,DIRECT) so the file imports cleanly; merge the ``proxies:``
    section into your real config for anything fancier.
    """
    lines = ["# Generated by node-toolkit — contains YOUR node credentials.",
             "# Keep this file out of git and do not share it.",
             "proxies:"]
    if not nodes:
        lines = ["proxies: []"]
    for node in nodes:
        data = node_to_clash_dict(node)
        first = True
        for line in _clash_yaml_lines(data, 4):
            if first:
                lines.append("  - " + line.strip())
                first = False
            else:
                lines.append(line)
    if with_groups and nodes:
        lines += ["", "proxy-groups:", "  - name: PROXY", "    type: select",
                  "    proxies:"]
        lines += [f"      - {yaml_quote(n.name)}" for n in nodes]
        lines += ["      - DIRECT", "", "rules:", "  - MATCH,PROXY", ""]
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# Export: sing-box JSON
# --------------------------------------------------------------------------
def node_to_singbox_dict(node: Node) -> Dict[str, Any]:
    data: Dict[str, Any] = {
        "type": node.protocol, "tag": node.name,
        "server": node.server, "server_port": node.port,
    }
    if node.protocol == "ss":
        data["method"] = node.method or "aes-256-gcm"
        data["password"] = node.credential
    elif node.protocol == "vmess":
        data["uuid"] = node.credential
        data["security"] = node.method or "auto"
        data["alter_id"] = node.alter_id
    elif node.protocol == "vless":
        data["uuid"] = node.credential
        if node.flow:
            data["flow"] = node.flow
    elif node.protocol in ("trojan", "hysteria2"):
        data["password"] = node.credential
    elif node.protocol == "tuic":
        data["uuid"] = node.credential
        data["password"] = node.password
        if node.extra.get("congestion_control"):
            data["congestion_control"] = str(node.extra["congestion_control"])
        if node.extra.get("udp_relay_mode"):
            data["udp_relay_mode"] = str(node.extra["udp_relay_mode"])
    if node.protocol == "hysteria2" and node.extra.get("obfs"):
        data["obfs"] = {"type": str(node.extra["obfs"]),
                        "password": str(node.extra.get("obfs-password", ""))}
    needs_tls = node.tls or node.protocol in TLS_PROTOCOLS \
        or node.security in ("tls", "reality")
    if needs_tls and node.protocol != "ss":
        tls_cfg: Dict[str, Any] = {"enabled": True}
        if node.sni:
            tls_cfg["server_name"] = node.sni
        if node.extra.get("allow_insecure"):
            tls_cfg["insecure"] = True
        if node.extra.get("alpn"):
            tls_cfg["alpn"] = [p.strip() for p in
                               str(node.extra["alpn"]).split(",") if p.strip()]
        if node.extra.get("pbk"):
            tls_cfg["reality"] = {
                "enabled": True,
                "public_key": str(node.extra["pbk"]),
                "short_id": str(node.extra.get("sid", "")),
            }
            if node.extra.get("fp"):
                tls_cfg["utls"] = {"enabled": True,
                                   "fingerprint": str(node.extra["fp"])}
        data["tls"] = tls_cfg
    if node.network in ("ws", "grpc", "h2") and node.protocol in (
            "vmess", "vless", "trojan"):
        transport: Dict[str, Any] = {"type": node.network}
        if node.network == "grpc":
            transport["service_name"] = node.path
        else:
            transport["path"] = node.path or "/"
            if node.host:
                transport["headers"] = {"Host": node.host}
        data["transport"] = transport
    return data


def export_singbox(nodes: Sequence[Node], with_selector: bool = True) -> str:
    """sing-box JSON: one outbound per node + selector/urltest + direct."""
    outbounds: List[Dict[str, Any]] = [node_to_singbox_dict(n) for n in nodes]
    if with_selector and nodes:
        tags = [n.name for n in nodes]
        outbounds.append({"type": "selector", "tag": "proxy",
                          "outbounds": tags + ["direct"], "default": tags[0]})
        outbounds.append({"type": "urltest", "tag": "auto",
                          "outbounds": tags,
                          "url": "https://www.gstatic.com/generate_204",
                          "interval": "3m", "tolerance": 50})
    outbounds.append({"type": "direct", "tag": "direct"})
    payload = {
        "log": {"level": "info"},
        "outbounds": outbounds,
        "route": {"final": "proxy" if nodes else "direct"},
    }
    return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"


EXPORTERS = {
    "clash": export_clash,
    "singbox": export_singbox,
    "base64": export_base64_subscription,
    "subscription": export_base64_subscription,
    "plain": export_plain_list,
    "links": export_plain_list,
}


def export_nodes(nodes: Sequence[Node], fmt: str) -> str:
    try:
        return EXPORTERS[fmt](nodes)
    except KeyError:
        raise ParseError(f"unknown export format {fmt!r}; "
                         f"choose from {sorted(set(EXPORTERS))}") from None


# --------------------------------------------------------------------------
# Cleaning: dedupe / filter / sort
# --------------------------------------------------------------------------
def dedupe_nodes(nodes: Sequence[Node],
                 keep: str = "first") -> Tuple[List[Node], List[Node]]:
    """Split into (unique, duplicates). ``keep='last'`` keeps the
    later occurrence's name/metadata instead of the first."""
    seen: Dict[Tuple[str, str, int, str, str], Node] = {}
    order: List[Tuple[str, str, int, str, str]] = []
    duplicates: List[Node] = []
    for node in nodes:
        key = node.dedupe_key()
        if key in seen:
            duplicates.append(seen[key] if keep == "last" else node)
            if keep == "last":
                seen[key] = node
            continue
        seen[key] = node
        order.append(key)
    return [seen[k] for k in order], duplicates


def filter_nodes(nodes: Sequence[Node],
                 protocols: Optional[Iterable[str]] = None,
                 keyword: str = "",
                 exclude_keyword: str = "",
                 regions: Optional[Iterable[str]] = None,
                 tls_only: bool = False) -> List[Node]:
    """Filter by protocol set, name keyword, region code, TLS flag."""
    wanted_protocols = None
    if protocols:
        wanted_protocols = {
            PROTOCOL_ALIASES.get(p.strip().lower(), p.strip().lower())
            for p in protocols if p.strip()
        }
    wanted_regions = None
    if regions:
        wanted_regions = {r.strip().upper() for r in regions if r.strip()}
    result: List[Node] = []
    for node in nodes:
        if wanted_protocols and node.protocol not in wanted_protocols:
            continue
        if keyword and keyword.lower() not in node.name.lower():
            continue
        if exclude_keyword and exclude_keyword.lower() in node.name.lower():
            continue
        if wanted_regions and node.region not in wanted_regions:
            continue
        if tls_only and not node.tls:
            continue
        result.append(node)
    return result


def sort_nodes(nodes: Sequence[Node], by: str = "name",
               latency: Optional[Dict[str, float]] = None) -> List[Node]:
    """Sort by name | protocol | region | server. Latency sorting is
    done on LatencyResult lists (see sort_results) because a bare
    Node has no measurement attached."""
    if by == "name":
        key = lambda n: n.name.lower()  # noqa: E731
    elif by == "protocol":
        key = lambda n: (n.protocol, n.name.lower())  # noqa: E731
    elif by == "region":
        key = lambda n: (n.region or "ZZ", n.name.lower())  # noqa: E731
    elif by == "server":
        key = lambda n: (n.server.lower(), n.port)  # noqa: E731
    elif by == "latency" and latency is not None:
        key = lambda n: latency.get(n.name, math.inf)  # noqa: E731
    else:
        raise ParseError(f"unknown sort key {by!r}; "
                         "use name|protocol|region|server|latency")
    return sorted(nodes, key=key)


def sort_results(results: Sequence[LatencyResult],
                 fastest_first: bool = True) -> List[LatencyResult]:
    def key(result: LatencyResult) -> Tuple[int, float]:
        if result.median_ms is None:
            return (1, math.inf)
        return (0, result.median_ms if fastest_first else -result.median_ms)
    return sorted(results, key=key)


def protocol_counts(nodes: Sequence[Node]) -> Dict[str, int]:
    return dict(sorted(Counter(n.protocol for n in nodes).items()))


def region_counts(nodes: Sequence[Node]) -> Dict[str, int]:
    return dict(sorted(Counter(n.region or "??" for n in nodes).items()))


# --------------------------------------------------------------------------
# Validation
# --------------------------------------------------------------------------
@dataclass
class ValidationIssue:
    node_name: str
    level: str      # error | warning
    message: str

    def __str__(self) -> str:
        return f"[{self.level}] {self.node_name}: {self.message}"


def validate_node(node: Node) -> List[ValidationIssue]:
    """Static checks that catch the usual import-killers before a
    client silently drops or misroutes a node. Errors mean the node
    almost certainly cannot work; warnings mean "check this"."""
    issues: List[ValidationIssue] = []

    def error(message: str) -> None:
        issues.append(ValidationIssue(node.name, "error", message))

    def warn(message: str) -> None:
        issues.append(ValidationIssue(node.name, "warning", message))

    if node.protocol not in SUPPORTED_PROTOCOLS:
        error(f"unsupported protocol {node.protocol!r}")
    if not node.server:
        error("missing server host")
    elif " " in node.server or "://" in node.server:
        error(f"server looks malformed: {node.server!r}")
    elif node.server in ("localhost", "127.0.0.1", "::1"):
        warn("server is localhost — fine for a local test node, "
             "useless as a remote node")
    if not (1 <= node.port <= 65535):
        error(f"port out of range: {node.port}")
    elif node.port < 1024 and node.port not in (80, 443, 53):
        warn(f"unusual low port {node.port} — double-check it is intended")
    if not node.credential:
        error("missing credential (UUID/password)")
    if node.protocol in UUID_PROTOCOLS and node.credential \
            and not UUID_RE.match(node.credential):
        warn("credential is not UUID-shaped; most cores will reject it")
    if node.protocol == "tuic" and not node.password:
        warn("tuic node without password — many servers require one")
    if node.protocol == "ss":
        if not node.method:
            warn("ss node without cipher method; exporters default to aes-256-gcm")
        elif node.method.lower() not in KNOWN_SS_METHODS:
            warn(f"unrecognised ss cipher {node.method!r}")
        if node.method.lower().startswith("2022-") and node.credential:
            try:
                raw = b64_decode_loose(node.credential)
                if len(raw) not in (16, 32):
                    warn("SS2022 key should base64-decode to 16 or 32 bytes")
            except ParseError:
                warn("SS2022 key is not valid base64")
    if node.protocol in TLS_PROTOCOLS and not node.sni:
        warn("no SNI set; certificate validation may fail or fall back "
             "to the server host")
    if node.security == "reality" and not node.extra.get("pbk"):
        error("reality security without public key (pbk)")
    if node.flow and node.protocol != "vless":
        warn(f"flow {node.flow!r} set on non-vless node (ignored)")
    if node.flow and node.network != "tcp":
        warn("vless flow normally requires raw TCP transport")
    if node.network == "ws" and not node.path:
        warn("websocket transport without path; clients default to /")
    if node.alter_id and node.protocol == "vmess":
        warn(f"vmess alterId={node.alter_id} is legacy; AEAD (0) is preferred")
    haystack = f"{node.server} {node.credential} {node.password}".lower()
    if any(marker in haystack for marker in PLACEHOLDER_MARKERS):
        warn("looks like a fictional/placeholder node (example host or "
             "placeholder credential) — it will not connect")
    if node.extra.get("allow_insecure"):
        warn("certificate verification disabled (allowInsecure) — "
             "only acceptable for your own self-signed server")
    return issues


def validate_nodes(nodes: Sequence[Node]) -> List[ValidationIssue]:
    issues: List[ValidationIssue] = []
    names = Counter(n.name for n in nodes)
    for node in nodes:
        issues.extend(validate_node(node))
        if names[node.name] > 1:
            issues.append(ValidationIssue(
                node.name, "warning",
                f"duplicate display name x{names[node.name]} — "
                "Clash/sing-box need unique names/tags"))
    # De-duplicate the duplicate-name warnings themselves.
    seen, unique = set(), []
    for issue in issues:
        key = (issue.node_name, issue.level, issue.message)
        if key not in seen:
            seen.add(key)
            unique.append(issue)
    return unique


# --------------------------------------------------------------------------
# Health checks (TCP connect latency)
# --------------------------------------------------------------------------
def tcp_latency(host: str, port: int, timeout: float = 3.0) -> float:
    """Time one TCP connect in milliseconds. Raises OSError on failure.

    This measures reachability + handshake RTT to *your* node endpoint.
    It says nothing about proxy throughput or whether credentials work.
    UDP-based protocols (hysteria2/tuic) may not answer TCP at all —
    a failure there is expected noise, not proof the node is dead.
    """
    start = time.perf_counter()
    with socket.create_connection((host, port), timeout=timeout):
        pass
    return (time.perf_counter() - start) * 1000.0


def check_node(node: Node, timeout: float = 3.0, attempts: int = 3,
               probe=None) -> LatencyResult:
    """Probe one node ``attempts`` times. ``probe(host, port, timeout)``
    is injectable so tests (and the offline demo) never touch a network."""
    probe = probe or tcp_latency
    result = LatencyResult(node=node)
    errors: List[str] = []
    for _ in range(max(1, attempts)):
        try:
            result.attempts_ms.append(float(probe(node.server, node.port, timeout)))
        except (OSError, ValueError) as exc:
            result.attempts_ms.append(None)
            errors.append(str(exc) or exc.__class__.__name__)
    if errors and not result.ok:
        result.error = errors[-1]
    elif errors:
        result.error = f"{len(errors)} failed attempt(s): {errors[-1]}"
    return result


def check_nodes(nodes: Sequence[Node], timeout: float = 3.0,
                attempts: int = 3, workers: int = 16,
                probe=None) -> List[LatencyResult]:
    """Concurrently probe nodes, preserving input order in the output.

    Concurrency is capped and each probe is a single short TCP connect
    to an endpoint you supplied — keep ``workers`` modest; this is a
    health check for your own list, not a port scanner.
    """
    if not nodes:
        return []
    workers = max(1, min(workers, len(nodes), 64))
    results: List[Optional[LatencyResult]] = [None] * len(nodes)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(check_node, node, timeout, attempts, probe): i
                   for i, node in enumerate(nodes)}
        for future in as_completed(futures):
            results[futures[future]] = future.result()
    return [r for r in results if r is not None]


def percentile(values: Sequence[float], pct: float) -> Optional[float]:
    """Nearest-rank percentile (p95 of a handful of samples is coarse;
    that coarseness is honest — use more attempts for finer tails)."""
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = math.ceil(pct / 100.0 * len(ordered))
    index = min(max(rank - 1, 0), len(ordered) - 1)
    return ordered[index]


def jitter(values: Sequence[float]) -> Optional[float]:
    """Mean absolute difference between consecutive samples (ms)."""
    if len(values) < 2:
        return None
    diffs = [abs(b - a) for a, b in zip(values, values[1:])]
    return sum(diffs) / len(diffs)


def latency_stats(results: Sequence[LatencyResult]) -> Dict[str, Any]:
    """Aggregate stats over every successful attempt of every node."""
    all_ms: List[float] = []
    for result in results:
        all_ms.extend(result.successes)
    total_attempts = sum(len(r.attempts_ms) for r in results)
    nodes_ok = sum(1 for r in results if r.ok)
    stats: Dict[str, Any] = {
        "nodes_total": len(results),
        "nodes_ok": nodes_ok,
        "nodes_failed": len(results) - nodes_ok,
        "node_success_rate": round(nodes_ok / len(results), 3) if results else 0.0,
        "attempts_total": total_attempts,
        "attempts_ok": len(all_ms),
        "attempt_success_rate": round(len(all_ms) / total_attempts, 3)
        if total_attempts else 0.0,
        "min_ms": _round_or_none(min(all_ms)) if all_ms else None,
        "median_ms": _round_or_none(statistics.median(all_ms)) if all_ms else None,
        "mean_ms": _round_or_none(statistics.fmean(all_ms)) if all_ms else None,
        "p95_ms": _round_or_none(percentile(all_ms, 95)),
        "max_ms": _round_or_none(max(all_ms)) if all_ms else None,
        "jitter_ms": _round_or_none(jitter(all_ms)),
        "stdev_ms": _round_or_none(statistics.pstdev(all_ms))
        if len(all_ms) > 1 else None,
    }
    fastest = sort_results(results)
    stats["fastest"] = fastest[0].node.name if fastest and fastest[0].ok else None
    stats["slowest_ok"] = None
    for result in reversed(fastest):
        if result.ok:
            stats["slowest_ok"] = result.node.name
            break
    return stats


def grade_latency(median_ms: Optional[float]) -> str:
    """Rough human grade for a median TCP-connect latency."""
    if median_ms is None:
        return "unreachable"
    if median_ms < 50:
        return "excellent"
    if median_ms < 120:
        return "good"
    if median_ms < 250:
        return "usable"
    if median_ms < 500:
        return "slow"
    return "very slow"


# --------------------------------------------------------------------------
# Reports
# --------------------------------------------------------------------------
def _fmt_ms(value: Optional[float]) -> str:
    return f"{value:.0f}" if value is not None else "—"


def health_report_markdown(results: Sequence[LatencyResult],
                           title: str = "Node health report",
                           issues: Optional[Sequence[ValidationIssue]] = None
                           ) -> str:
    stats = latency_stats(results)
    ordered = sort_results(results)
    lines = [
        f"# {title}", "",
        f"- Nodes: **{stats['nodes_ok']}/{stats['nodes_total']} reachable** "
        f"({stats['node_success_rate']:.0%}) · attempts "
        f"{stats['attempts_ok']}/{stats['attempts_total']} ok",
        f"- Latency (all successful attempts): min {_fmt_ms(stats['min_ms'])} ms · "
        f"median {_fmt_ms(stats['median_ms'])} ms · "
        f"p95 {_fmt_ms(stats['p95_ms'])} ms · "
        f"max {_fmt_ms(stats['max_ms'])} ms · "
        f"jitter {_fmt_ms(stats['jitter_ms'])} ms",
        f"- Fastest: **{stats['fastest'] or '—'}**", "",
        "| # | Node | Proto | Region | Median ms | Best ms | Success | Grade |",
        "|---|---|---|---|---:|---:|---:|---|",
    ]
    for index, result in enumerate(ordered, 1):
        node = result.node
        lines.append(
            f"| {index} | {node.flag} {strip_flags(node.name)} | "
            f"{node.protocol} | {node.region or '??'} | "
            f"{_fmt_ms(result.median_ms)} | {_fmt_ms(result.best_ms)} | "
            f"{result.success_rate:.0%} | {grade_latency(result.median_ms)} |")
    failed = [r for r in ordered if not r.ok]
    if failed:
        lines += ["", "## Unreachable", ""]
        for result in failed:
            lines.append(f"- {result.node.name} "
                         f"({result.node.server}:{result.node.port}) — "
                         f"{result.error or 'no successful attempt'}")
        lines.append("")
        lines.append("> UDP-based protocols (hysteria2/tuic) may not answer "
                     "TCP connects; treat their failure here as inconclusive.")
    if issues:
        lines += ["", "## Validation issues", ""]
        lines += [f"- {issue}" for issue in issues]
    lines += ["", "_TCP-connect latency to your own endpoints only; "
              "not a throughput or protocol test._", ""]
    return "\n".join(lines)


def health_report_json(results: Sequence[LatencyResult],
                       issues: Optional[Sequence[ValidationIssue]] = None
                       ) -> str:
    payload = {
        "generated_by": f"node-toolkit {__version__}",
        "stats": latency_stats(results),
        "nodes": [r.to_dict() for r in sort_results(results)],
        "validation": [
            {"node": i.node_name, "level": i.level, "message": i.message}
            for i in (issues or [])
        ],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"


def health_report_csv(results: Sequence[LatencyResult]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["name", "protocol", "server", "port", "region",
                     "ok", "best_ms", "median_ms", "success_rate",
                     "attempts", "grade", "error"])
    for result in sort_results(results):
        node = result.node
        writer.writerow([
            node.name, node.protocol, node.server, node.port,
            node.region or "", str(result.ok).lower(),
            _round_or_none(result.best_ms) or "",
            _round_or_none(result.median_ms) or "",
            round(result.success_rate, 3), len(result.attempts_ms),
            grade_latency(result.median_ms), result.error,
        ])
    return buffer.getvalue()


REPORT_FORMATS = {
    "markdown": health_report_markdown,
    "md": health_report_markdown,
    "json": health_report_json,
    "csv": lambda results, issues=None: health_report_csv(results),
}


def summarise_nodes(nodes: Sequence[Node]) -> str:
    """Short human summary used by ``parse`` / ``demo``."""
    lines = [f"{len(nodes)} node(s)"]
    if nodes:
        lines.append("protocols: " + ", ".join(
            f"{k}×{v}" for k, v in protocol_counts(nodes).items()))
        lines.append("regions:   " + ", ".join(
            f"{k}×{v}" for k, v in region_counts(nodes).items()))
    for node in nodes:
        lines.append(
            f"  {node.flag} {strip_flags(node.name):<28} {node.protocol:<10} "
            f"{node.server}:{node.port}  net={node.network} "
            f"tls={'yes' if node.tls else 'no'} cred={node.masked_credential()}")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Demo (fictional nodes, fully offline)
# --------------------------------------------------------------------------
DEMO_UUID = "11111111-2222-3333-4444-555555555555"  # fictional placeholder


def demo_nodes() -> List[Node]:
    """Fictional nodes for the offline demo. Hosts are ``*.example.com``
    and credentials are placeholders — nothing here can connect."""
    return [
        Node("Hong Kong 01", "vless", "hk1.example.com", 443,
             credential=DEMO_UUID, network="tcp", tls=True,
             sni="hk1.example.com", flow="xtls-rprx-vision",
             security="reality",
             extra={"pbk": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "sid": "abcd1234", "fp": "chrome"}),
        Node("Hong Kong 02", "trojan", "hk2.example.com", 443,
             credential="demo-password-hk", tls=True,
             sni="hk2.example.com"),
        Node("Tokyo Japan 01", "vmess", "jp1.example.com", 443,
             credential=DEMO_UUID, method="auto", network="ws",
             tls=True, sni="jp1.example.com", host="jp1.example.com",
             path="/ws-demo"),
        Node("Singapore 01", "ss", "sg1.example.com", 8388,
             credential="demo-password-sg", method="aes-256-gcm"),
        Node("Los Angeles US 01", "hysteria2", "us1.example.com", 443,
             credential="demo-password-us", tls=True,
             sni="us1.example.com",
             extra={"obfs": "salamander", "obfs-password": "demo-obfs"}),
        Node("Frankfurt Germany 01", "tuic", "de1.example.com", 443,
             credential=DEMO_UUID, password="demo-password-de",
             tls=True, sni="de1.example.com",
             extra={"congestion_control": "bbr",
                    "udp_relay_mode": "native"}),
        Node("Taipei Taiwan 01", "vless", "tw1.example.com", 8443,
             credential=DEMO_UUID, network="ws", tls=True,
             sni="tw1.example.com", host="tw1.example.com",
             path="/vless-demo", security="tls"),
        # Deliberate duplicate of Singapore 01 under another name, so
        # the demo can show dedupe actually removing something.
        Node("SG backup (duplicate)", "ss", "sg1.example.com", 8388,
             credential="demo-password-sg", method="aes-256-gcm"),
    ]


# Deterministic fictional latencies (ms) keyed by host, demo only.
_DEMO_LATENCY = {
    "hk1.example.com": [18.0, 21.0, 19.0],
    "hk2.example.com": [24.0, 27.0, 25.0],
    "jp1.example.com": [46.0, 52.0, 49.0],
    "sg1.example.com": [38.0, 41.0, 39.0],
    "us1.example.com": [142.0, 155.0, 148.0],
    "de1.example.com": [168.0, 175.0, 171.0],
    "tw1.example.com": [33.0, 36.0, 34.0],
}


def demo_probe_factory():
    """A probe returning canned fictional latencies — no network."""
    counters: Counter = Counter()

    def probe(host: str, port: int, timeout: float) -> float:
        samples = _DEMO_LATENCY.get(host)
        if not samples:
            raise OSError(f"demo: no fictional route to {host}")
        index = counters[host] % len(samples)
        counters[host] += 1
        return samples[index]

    return probe


def run_demo() -> str:
    """Full offline tour: parse → dedupe → rename → convert → report."""
    nodes = demo_nodes()
    out: List[str] = []
    out.append("=== Node Toolkit demo (fictional nodes, no network) ===")
    out.append("")
    out.append("[1] Demo nodes as parsed:")
    out.append(summarise_nodes(nodes))
    unique, duplicates = dedupe_nodes(nodes)
    out.append("")
    out.append(f"[2] Dedupe: {len(nodes)} -> {len(unique)} "
               f"(removed {len(duplicates)} duplicate(s): "
               + ", ".join(d.name for d in duplicates) + ")")
    renamed = rename_with_flags(unique)
    out.append("")
    out.append("[3] Renamed with region flags:")
    out.append(summarise_nodes(renamed))
    issues = validate_nodes(renamed)
    out.append("")
    out.append(f"[4] Validation: {len(issues)} issue(s) "
               "(placeholder warnings are expected in the demo)")
    for issue in issues:
        out.append(f"    {issue}")
    out.append("")
    out.append("[5] Format conversion sizes:")
    for fmt in ("clash", "singbox", "base64", "plain"):
        rendered = export_nodes(renamed, fmt)
        roundtrip = parse_any(rendered)
        out.append(f"    {fmt:<8} {len(rendered):>6} chars -> "
                   f"re-parsed {len(roundtrip)} node(s)")
    results = check_nodes(renamed, attempts=3, probe=demo_probe_factory())
    out.append("")
    out.append("[6] Health report (fictional latencies):")
    out.append("")
    out.append(health_report_markdown(results, title="Demo health report"))
    out.append("Next: python3 main.py parse <your-file>  |  "
               "convert / dedupe / filter / check / report --help")
    return "\n".join(out)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def _read_input(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    return Path(path).read_text(encoding="utf-8", errors="replace")


def _write_output(text: str, path: Optional[str]) -> None:
    if path:
        Path(path).write_text(text, encoding="utf-8")
        print(f"wrote {len(text)} chars to {path}", file=sys.stderr)
    else:
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")


def _load_nodes(args: argparse.Namespace) -> List[Node]:
    text = _read_input(args.input)
    nodes = parse_any(text, fmt=getattr(args, "from_fmt", "auto"))
    if not nodes:
        print("warning: no nodes parsed from input", file=sys.stderr)
    return nodes


def _apply_common(nodes: List[Node], args: argparse.Namespace) -> List[Node]:
    if getattr(args, "dedupe", False):
        nodes, _ = dedupe_nodes(nodes)
    if getattr(args, "rename", False):
        nodes = rename_with_flags(nodes)
    sort_by = getattr(args, "sort", None)
    if sort_by:
        nodes = sort_nodes(nodes, by=sort_by)
    return nodes


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="node-toolkit",
        description="Parse, convert, clean and health-check your own "
                    "proxy nodes. No free nodes, not a VPN service.")
    parser.add_argument("--version", action="version",
                        version=f"node-toolkit {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_input(p: argparse.ArgumentParser) -> None:
        p.add_argument("input", help="input file, or - for stdin")
        p.add_argument("--from", dest="from_fmt", default="auto",
                       choices=["auto", "clash", "singbox", "subscription",
                                "links"],
                       help="input format (default: auto-detect)")

    def add_transform(p: argparse.ArgumentParser) -> None:
        p.add_argument("--dedupe", action="store_true",
                       help="drop duplicate endpoints first")
        p.add_argument("--rename", action="store_true",
                       help="rename with region flag emoji")
        p.add_argument("--sort", choices=["name", "protocol", "region",
                                          "server"],
                       help="sort nodes before output")

    def add_output(p: argparse.ArgumentParser,
                   default_fmt: str = "clash") -> None:
        p.add_argument("--to", dest="to_fmt", default=default_fmt,
                       choices=["clash", "singbox", "base64", "plain"],
                       help=f"output format (default: {default_fmt})")
        p.add_argument("-o", "--output", help="write to file instead of stdout")

    p = sub.add_parser("demo", help="offline demo with fictional nodes")
    p.set_defaults(func=_cmd_demo)

    p = sub.add_parser("parse", help="parse and summarise (credentials masked)")
    add_input(p)
    p.add_argument("--json", action="store_true",
                   help="emit masked JSON summaries")
    p.add_argument("--validate", action="store_true",
                   help="also run config validation")
    p.set_defaults(func=_cmd_parse)

    p = sub.add_parser("convert", help="convert between formats")
    add_input(p)
    add_transform(p)
    add_output(p)
    p.set_defaults(func=_cmd_convert)

    p = sub.add_parser("dedupe", help="remove duplicate nodes")
    add_input(p)
    p.add_argument("--rename", action="store_true")
    p.add_argument("--sort", choices=["name", "protocol", "region", "server"])
    add_output(p, default_fmt="plain")
    p.set_defaults(func=_cmd_dedupe)

    p = sub.add_parser("filter", help="filter by protocol/keyword/region")
    add_input(p)
    p.add_argument("--protocol", action="append", default=[],
                   help="keep protocol (repeatable): ss vmess vless "
                        "trojan hysteria2 tuic")
    p.add_argument("--keyword", default="", help="name must contain this")
    p.add_argument("--exclude", default="", help="name must not contain this")
    p.add_argument("--region", action="append", default=[],
                   help="keep region code (repeatable): HK JP US SG ...")
    p.add_argument("--tls-only", action="store_true")
    add_transform(p)
    add_output(p, default_fmt="plain")
    p.set_defaults(func=_cmd_filter)

    for name, help_text in (
            ("check", "TCP health-check your nodes (prints summary)"),
            ("report", "health-check + full Markdown/JSON/CSV report")):
        p = sub.add_parser(name, help=help_text)
        add_input(p)
        p.add_argument("--timeout", type=float, default=3.0,
                       help="per-connect timeout seconds (default 3)")
        p.add_argument("--attempts", type=int, default=3,
                       help="connect attempts per node (default 3)")
        p.add_argument("--workers", type=int, default=16,
                       help="concurrent probes, capped at 64 (default 16)")
        if name == "report":
            p.add_argument("--format", dest="report_format",
                           default="markdown",
                           choices=["markdown", "md", "json", "csv"])
            p.add_argument("-o", "--output",
                           help="write report to file instead of stdout")
            p.set_defaults(func=_cmd_report)
        else:
            p.set_defaults(func=_cmd_check)
    return parser


def _cmd_demo(args: argparse.Namespace) -> int:
    print(run_demo())
    return 0


def _cmd_parse(args: argparse.Namespace) -> int:
    nodes = _load_nodes(args)
    if args.json:
        print(json.dumps([n.summary() for n in nodes],
                         ensure_ascii=False, indent=2))
    else:
        print(summarise_nodes(nodes))
    if args.validate:
        issues = validate_nodes(nodes)
        print(f"\nvalidation: {len(issues)} issue(s)")
        for issue in issues:
            print(f"  {issue}")
        if any(i.level == "error" for i in issues):
            return 2
    return 0


def _cmd_convert(args: argparse.Namespace) -> int:
    nodes = _apply_common(_load_nodes(args), args)
    _write_output(export_nodes(nodes, args.to_fmt), args.output)
    return 0


def _cmd_dedupe(args: argparse.Namespace) -> int:
    nodes = _load_nodes(args)
    unique, duplicates = dedupe_nodes(nodes)
    print(f"dedupe: {len(nodes)} -> {len(unique)} "
          f"(removed {len(duplicates)})", file=sys.stderr)
    unique = _apply_common(unique, args)
    _write_output(export_nodes(unique, args.to_fmt), args.output)
    return 0


def _cmd_filter(args: argparse.Namespace) -> int:
    nodes = _load_nodes(args)
    kept = filter_nodes(nodes, protocols=args.protocol or None,
                        keyword=args.keyword,
                        exclude_keyword=args.exclude,
                        regions=args.region or None,
                        tls_only=args.tls_only)
    print(f"filter: kept {len(kept)}/{len(nodes)}", file=sys.stderr)
    kept = _apply_common(kept, args)
    _write_output(export_nodes(kept, args.to_fmt), args.output)
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    nodes = _load_nodes(args)
    results = check_nodes(nodes, timeout=args.timeout,
                          attempts=args.attempts, workers=args.workers)
    stats = latency_stats(results)
    for result in sort_results(results):
        status = (f"{_fmt_ms(result.median_ms)} ms median, "
                  f"{result.success_rate:.0%} ok, "
                  f"{grade_latency(result.median_ms)}") if result.ok \
            else f"UNREACHABLE ({result.error})"
        print(f"{result.node.flag} {strip_flags(result.node.name):<28} "
              f"{result.node.protocol:<10} {status}")
    print(f"\n{stats['nodes_ok']}/{stats['nodes_total']} reachable · "
          f"median {_fmt_ms(stats['median_ms'])} ms · "
          f"p95 {_fmt_ms(stats['p95_ms'])} ms · "
          f"jitter {_fmt_ms(stats['jitter_ms'])} ms")
    return 0 if stats["nodes_ok"] else 1


def _cmd_report(args: argparse.Namespace) -> int:
    nodes = _load_nodes(args)
    results = check_nodes(nodes, timeout=args.timeout,
                          attempts=args.attempts, workers=args.workers)
    issues = validate_nodes(nodes)
    renderer = REPORT_FORMATS[args.report_format]
    _write_output(renderer(results, issues=issues), args.output)
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except ParseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except FileNotFoundError as exc:
        print(f"error: file not found: {exc.filename}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
