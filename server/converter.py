"""Universal subscription parser and multi-client config generator (Python stdlib only).

Full parity with the JS frontend engine:
- Inputs: Share URIs (VLESS, VMess, Shadowrocket VMess, Trojan, SS, SSR, Hysteria2,
  Hysteria, TUIC, WireGuard, SOCKS5, HTTP, AnyTLS), Base64, Clash/Mihomo YAML,
  sing-box JSON, Surge/Shadowrocket/Loon .conf, Quantumult X.
- Outputs (nodes + complete config): Clash/Mihomo, sing-box, Surge, Shadowrocket,
  Loon, Quantumult X, plus URI & Base64 node exports.
"""

import base64
import json
import re
from urllib.parse import parse_qs, quote, unquote, urlsplit

from simple_yaml import YamlError, dump_yaml, load_yaml

MAX_BYTES = 2 * 1024 * 1024
MAX_NODES = 2000
MAX_SOURCES = 16
DEFAULT_GROUP = "节点选择"
AUTO_GROUP = "自动选择"
FALLBACK_GROUP = "故障转移"

TARGETS = {
    "clash": {"id": "clash", "name": "Clash / Mihomo", "ext": "yaml", "mime": "application/yaml; charset=utf-8"},
    "singbox": {"id": "singbox", "name": "sing-box", "ext": "json", "mime": "application/json; charset=utf-8"},
    "surge": {"id": "surge", "name": "Surge", "ext": "conf", "mime": "text/plain; charset=utf-8"},
    "shadowrocket": {"id": "shadowrocket", "name": "Shadowrocket", "ext": "conf", "mime": "text/plain; charset=utf-8"},
    "loon": {"id": "loon", "name": "Loon", "ext": "conf", "mime": "text/plain; charset=utf-8"},
    "qx": {"id": "qx", "name": "Quantumult X", "ext": "conf", "mime": "text/plain; charset=utf-8"},
    "base64": {"id": "base64", "name": "Base64", "ext": "txt", "mime": "text/plain; charset=utf-8"},
    "uri": {"id": "uri", "name": "URI", "ext": "txt", "mime": "text/plain; charset=utf-8"},
}

TARGET_ALIASES = {
    "clash": "clash",
    "mihomo": "clash",
    "clashmeta": "clash",
    "clash-meta": "clash",
    "stash": "clash",
    "yaml": "clash",
    "singbox": "singbox",
    "sing-box": "singbox",
    "sb": "singbox",
    "json": "singbox",
    "surge": "surge",
    "shadowrocket": "shadowrocket",
    "rocket": "shadowrocket",
    "sr": "shadowrocket",
    "loon": "loon",
    "qx": "qx",
    "quanx": "qx",
    "quantumultx": "qx",
    "quantumult-x": "qx",
    "base64": "base64",
    "v2ray": "base64",
    "sub": "base64",
    "uri": "uri",
    "raw": "uri",
}

REGION_GROUPS = [
    {"name": "香港节点", "emoji": "🇭🇰", "pattern": r"香港|🇭🇰|Hong\s*Kong|(^|[^a-z])HK([^a-z]|$)"},
    {"name": "台湾节点", "emoji": "🇹🇼", "pattern": r"台湾|台灣|臺灣|台北|臺北|🇹🇼|Taiwan|Taipei|(^|[^a-z])TW([^a-z]|$)"},
    {"name": "日本节点", "emoji": "🇯🇵", "pattern": r"日本|东京|東京|大阪|埼玉|🇯🇵|Japan|Tokyo|Osaka|(^|[^a-z])JP([^a-z]|$)"},
    {"name": "新加坡节点", "emoji": "🇸🇬", "pattern": r"新加坡|狮城|獅城|坡县|🇸🇬|Singapore|(^|[^a-z])SG([^a-z]|$)"},
    {
        "name": "美国节点",
        "emoji": "🇺🇸",
        "pattern": r"美国|美國|洛杉矶|洛杉磯|圣何塞|聖何塞|西雅图|西雅圖|纽约|紐約|芝加哥|硅谷|🇺🇸|United\s*States|America|Los\s*Angeles|San\s*Jose|Seattle|New\s*York|(^|[^a-z])(US|USA|LAX|SJC|SEA|NYC)([^a-z]|$)",
    },
    {
        "name": "欧洲节点",
        "emoji": "🇪🇺",
        "pattern": r"英国|英國|德国|德國|法国|法國|荷兰|荷蘭|瑞士|瑞典|意大利|西班牙|爱尔兰|芬兰|波兰|伦敦|法兰克福|阿姆斯特丹|巴黎|🇬🇧|🇩🇪|🇫🇷|🇳🇱|🇪🇺|UK|United\s*Kingdom|London|Germany|Frankfurt|France|Paris|Netherlands|Amsterdam|Europe|(^|[^a-z])(DE|FR|NL|GB|EU)([^a-z]|$)",
    },
]

SERVICE_GROUPS = [
    {"name": "AI 服务", "parent": None, "direct": False},
    {"name": "OpenAI", "parent": "AI 服务", "direct": False},
    {"name": "Claude", "parent": "AI 服务", "direct": False},
    {"name": "Gemini", "parent": "AI 服务", "direct": False},
    {"name": "视频流媒体", "parent": None, "direct": False},
    {"name": "YouTube", "parent": "视频流媒体", "direct": False},
    {"name": "Netflix", "parent": "视频流媒体", "direct": False},
    {"name": "Disney+", "parent": "视频流媒体", "direct": False},
    {"name": "社交媒体", "parent": None, "direct": False},
    {"name": "Telegram", "parent": "社交媒体", "direct": False},
    {"name": "Google", "parent": None, "direct": False},
    {"name": "GitHub", "parent": None, "direct": False},
    {"name": "Apple", "parent": None, "direct": True},
    {"name": "Microsoft", "parent": None, "direct": True},
]

SERVICE_DOMAINS = [
    ("OpenAI", ["openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "sora.com"]),
    ("Claude", ["anthropic.com", "claude.ai", "claude.com"]),
    ("Gemini", ["gemini.google.com", "aistudio.google.com", "generativelanguage.googleapis.com", "ai.google.dev", "deepmind.google"]),
    ("AI 服务", ["perplexity.ai", "poe.com", "cursor.sh", "cursor.com", "x.ai", "grok.com", "copilot.microsoft.com"]),
    ("YouTube", ["youtube.com", "youtu.be", "youtube-nocookie.com", "ytimg.com", "googlevideo.com"]),
    ("Netflix", ["netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net"]),
    ("Disney+", ["disneyplus.com", "disney-plus.net", "dssott.com", "bamgrid.com"]),
    ("视频流媒体", ["tiktok.com", "tiktokcdn.com", "twitch.tv", "ttvnw.net", "spotify.com", "scdn.co"]),
    ("Telegram", ["telegram.org", "t.me", "telegram.me", "telegra.ph", "tdesktop.com"]),
    ("社交媒体", ["x.com", "twitter.com", "twimg.com", "facebook.com", "fbcdn.net", "instagram.com", "cdninstagram.com", "reddit.com", "redd.it", "discord.com", "discord.gg", "discordapp.com"]),
    ("Google", ["google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "gmail.com", "ggpht.com"]),
    ("GitHub", ["github.com", "githubusercontent.com", "githubassets.com", "github.io", "ghcr.io"]),
    ("Apple", ["apple.com", "icloud.com", "mzstatic.com", "apple-cloudkit.com", "cdn-apple.com"]),
    ("Microsoft", ["microsoft.com", "microsoftonline.com", "windows.com", "office.com", "office.net", "live.com", "outlook.com", "azure.com", "msftconnecttest.com"]),
]

LOCAL_CIDR_RULES = [
    {"type": "IP-CIDR", "value": "127.0.0.0/8", "policy": "DIRECT", "noResolve": True},
    {"type": "IP-CIDR", "value": "10.0.0.0/8", "policy": "DIRECT", "noResolve": True},
    {"type": "IP-CIDR", "value": "172.16.0.0/12", "policy": "DIRECT", "noResolve": True},
    {"type": "IP-CIDR", "value": "192.168.0.0/16", "policy": "DIRECT", "noResolve": True},
    {"type": "IP-CIDR", "value": "100.64.0.0/10", "policy": "DIRECT", "noResolve": True},
    {"type": "IP-CIDR6", "value": "::1/128", "policy": "DIRECT", "noResolve": True},
    {"type": "IP-CIDR6", "value": "fc00::/7", "policy": "DIRECT", "noResolve": True},
    {"type": "IP-CIDR6", "value": "fe80::/10", "policy": "DIRECT", "noResolve": True},
]

TELEGRAM_CIDR_RULES = [
    {"type": "IP-CIDR", "value": "91.108.4.0/22", "policy": "Telegram", "noResolve": True},
    {"type": "IP-CIDR", "value": "91.108.8.0/22", "policy": "Telegram", "noResolve": True},
    {"type": "IP-CIDR", "value": "91.108.12.0/22", "policy": "Telegram", "noResolve": True},
    {"type": "IP-CIDR", "value": "91.108.16.0/22", "policy": "Telegram", "noResolve": True},
    {"type": "IP-CIDR", "value": "91.108.56.0/22", "policy": "Telegram", "noResolve": True},
    {"type": "IP-CIDR", "value": "149.154.160.0/20", "policy": "Telegram", "noResolve": True},
]

RESERVED_POLICIES = {"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL"}
SUPPORTED_PROTOCOLS = {
    "vless", "vmess", "trojan", "ss", "ssr", "hysteria2", "hysteria",
    "tuic", "wireguard", "socks5", "http", "anytls", "snell",
}
URI_SCHEME_RE = re.compile(
    r"^(vless|vmess|trojan|ss|ssr|hy2|hysteria2|hysteria|tuic|wireguard|wg|socks5|socks|anytls|http|https)://",
    re.IGNORECASE,
)


class ConvertError(ValueError):
    """Raised when conversion or parsing fails."""


def normalize_target(raw):
    key = str(raw or "").strip().lower()
    return TARGET_ALIASES.get(key)


def detect_target_from_ua(user_agent):
    ua = str(user_agent or "").lower()
    if any(k in ua for k in ("sing-box", "singbox", "sfi", "sfa", "sfm", "hiddify", "karing")):
        return "singbox"
    if "shadowrocket" in ua:
        return "shadowrocket"
    if "surge" in ua:
        return "surge"
    if "loon" in ua:
        return "loon"
    if "quantumult" in ua:
        return "qx"
    if any(k in ua for k in ("clash", "mihomo", "stash", "flclash", "verge", "openclash")):
        return "clash"
    if any(k in ua for k in ("v2rayn", "v2rayng", "nekobox", "nekoray")):
        return "base64"
    return "clash"


def _b64_decode(val):
    cleaned = re.sub(r"\s+", "", str(val or "")).replace("-", "+").replace("_", "/")
    if not cleaned or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", cleaned):
        raise ConvertError("Base64 格式无效")
    stripped = cleaned.rstrip("=")
    if len(stripped) % 4 == 1:
        raise ConvertError("Base64 长度无效")
    padded = stripped + "=" * ((4 - len(stripped) % 4) % 4)
    return base64.b64decode(padded).decode("utf-8", errors="strict")


def _b64_encode(val):
    return base64.b64encode(str(val).encode("utf-8")).decode("ascii")


def _truth(val):
    if isinstance(val, bool):
        return val
    return str(val or "").strip().lower() in ("1", "true", "yes", "on")


def _sanitize_name(raw, fallback="Node"):
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", " ", str(raw or "")).strip()
    cleaned = re.sub(r"\s+", " ", cleaned) or fallback
    return cleaned[:160].strip()


def _parse_port(val):
    s = str(val or "").strip()
    if not s.isdigit():
        raise ConvertError("端口无效")
    n = int(s)
    if n < 1 or n > 65535:
        raise ConvertError("端口超出范围")
    return n


def _clean_host(val):
    host = str(val or "").strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not host or len(host) > 253 or re.search(r"[\s/?#@]", host):
        raise ConvertError("服务器地址无效")
    return host


def _fmt_host_uri(host):
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


def _qget(qs, key, default=""):
    vals = qs.get(key)
    return vals[0] if vals else default


def _create_node(name, proto, server, port, udp=True, tfo=False, auth=None, tls=None, transport=None, extra=None):
    p = str(proto or "").lower()
    if p not in SUPPORTED_PROTOCOLS:
        raise ConvertError(f"暂不支持的节点协议：{proto}")
    tls = tls or {}
    transport = transport or {}
    reality = tls.get("reality")
    if isinstance(reality, dict) and reality.get("publicKey"):
        reality_clean = {"publicKey": str(reality["publicKey"]), "shortId": str(reality.get("shortId") or "")}
    else:
        reality_clean = None
    return {
        "name": _sanitize_name(name, p.upper()),
        "type": p,
        "server": _clean_host(server),
        "port": _parse_port(port),
        "udp": bool(udp),
        "tfo": bool(tfo),
        "auth": dict(auth or {}),
        "tls": {
            "enabled": bool(tls.get("enabled")),
            "sni": str(tls.get("sni") or ""),
            "alpn": [str(x) for x in (tls.get("alpn") or []) if str(x)],
            "fp": str(tls.get("fp") or ""),
            "skipCertVerify": bool(tls.get("skipCertVerify")),
            "reality": reality_clean,
        },
        "transport": {
            "type": str(transport.get("type") or "tcp").lower(),
            "path": str(transport.get("path") or ""),
            "host": str(transport.get("host") or ""),
            "headers": dict(transport.get("headers") or {}),
            "serviceName": str(transport.get("serviceName") or ""),
            "mode": str(transport.get("mode") or ""),
        },
        "extra": dict(extra or {}),
    }


def _parse_plugin(raw):
    if not raw:
        return "", {}
    parts = raw.split(";")
    plugin = parts[0].strip()
    opts = {}
    for seg in parts[1:]:
        seg = seg.strip()
        if not seg:
            continue
        if "=" in seg:
            k, v = seg.split("=", 1)
            opts[k.strip()] = v.strip()
        else:
            opts[seg] = True
    lower = plugin.lower()
    if lower in ("obfs-local", "simple-obfs", "obfs"):
        return "obfs", {"mode": opts.get("obfs") or opts.get("mode") or "http", "host": opts.get("obfs-host") or opts.get("host") or ""}
    if lower == "v2ray-plugin":
        return "v2ray-plugin", {
            "mode": opts.get("mode") or "websocket",
            "tls": bool(opts.get("tls")),
            "host": opts.get("host") or "",
            "path": opts.get("path") or "/",
            "mux": bool(opts.get("mux")),
        }
    return plugin, opts


def _parse_shared_tls_transport(qs, default_tls=False, required_tls=False):
    raw_sec = _qget(qs, "security").lower()
    security = raw_sec or ("tls" if (default_tls or required_tls) else "none")
    if required_tls and security == "none":
        raise ConvertError("该协议必须启用 TLS")
    tls_enabled = security in ("tls", "reality", "xtls") or default_tls
    sni = _qget(qs, "sni") or _qget(qs, "peer") or _qget(qs, "servername")
    alpn = [x.strip() for x in _qget(qs, "alpn").split(",") if x.strip()]
    fp = _qget(qs, "fp") or _qget(qs, "fingerprint")
    skip_cert = (
        _truth(_qget(qs, "allowInsecure"))
        or _truth(_qget(qs, "allow_insecure"))
        or _truth(_qget(qs, "insecure"))
        or _truth(_qget(qs, "skip-cert-verify"))
    )
    reality = None
    if security == "reality":
        pbk = _qget(qs, "pbk")
        if not pbk:
            raise ConvertError("REALITY 节点缺少 pbk 公钥")
        reality = {"publicKey": pbk, "shortId": _qget(qs, "sid")}

    net = (_qget(qs, "type") or _qget(qs, "net") or "tcp").lower()
    if net == "websocket":
        net = "ws"
    elif net == "splithttp":
        net = "xhttp"
    if net == "tcp" and _qget(qs, "headerType").lower() == "http":
        net = "http"

    path = _qget(qs, "path")
    host = _qget(qs, "host")
    service_name = _qget(qs, "serviceName") or _qget(qs, "service_name")
    headers = {}
    if net == "ws":
        if not path:
            path = "/"
        if host:
            headers["Host"] = host
    elif net == "grpc":
        if not service_name and path:
            service_name = path.lstrip("/")
    elif net in ("h2", "http", "xhttp", "httpupgrade") and not path:
        path = "/"

    return (
        {"enabled": tls_enabled, "sni": sni, "alpn": alpn, "fp": fp, "skipCertVerify": skip_cert, "reality": reality},
        {"type": net, "path": path, "host": host, "headers": headers, "serviceName": service_name, "mode": _qget(qs, "mode")},
    )


def _parse_vmess_uri(uri):
    body = uri[8:]
    if "?" not in body and "@" not in body:
        raw = _b64_decode(body.split("#", 1)[0])
        if raw.strip().startswith("{"):
            obj = json.loads(raw)
            if not isinstance(obj, dict):
                raise ConvertError("VMess JSON 无效")
            net = str(obj.get("net") or "tcp").lower()
            hdr_type = str(obj.get("type") or "").lower()
            if net == "tcp" and hdr_type == "http":
                net = "http"
            elif net == "websocket":
                net = "ws"
            tls_enabled = str(obj.get("tls") or "").lower() == "tls" or obj.get("tls") is True
            alpn_raw = obj.get("alpn")
            alpn = [s.strip() for s in alpn_raw.split(",") if s.strip()] if isinstance(alpn_raw, str) else list(alpn_raw or [])
            host = str(obj.get("host") or "")
            path = str(obj.get("path") or "")
            skip_cert = (
                _truth(obj.get("allowInsecure"))
                or _truth(obj.get("insecure"))
                or _truth(obj.get("skip-cert-verify"))
                or obj.get("verify_cert") is False
            )
            try:
                aid = max(0, int(obj.get("aid") or 0))
            except (TypeError, ValueError):
                aid = 0
            return _create_node(
                obj.get("ps") or obj.get("remark") or "VMess",
                "vmess",
                obj.get("add"),
                obj.get("port"),
                auth={"uuid": str(obj.get("id") or ""), "alterId": aid, "cipher": str(obj.get("scy") or obj.get("security") or "auto")},
                tls={"enabled": tls_enabled, "sni": str(obj.get("sni") or (host if tls_enabled else "")), "alpn": alpn, "fp": str(obj.get("fp") or ""), "skipCertVerify": skip_cert},
                transport={
                    "type": net,
                    "path": path or ("/" if net in ("ws", "h2", "http", "httpupgrade") else ""),
                    "host": host,
                    "headers": {"Host": host} if (net == "ws" and host) else {},
                    "serviceName": str(obj.get("serviceName") or path.lstrip("/")) if net == "grpc" else "",
                },
            )

    # Shadowrocket VMess format
    q_idx = body.find("?")
    h_idx = body.find("#")
    end = min([i for i in (q_idx, h_idx) if i >= 0] or [len(body)])
    decoded = _b64_decode(unquote(body[:end]))
    if "@" not in decoded:
        raise ConvertError("Shadowrocket VMess URI 无效")
    cred, hp = decoded.rsplit("@", 1)
    if ":" not in cred:
        raise ConvertError("Shadowrocket VMess 凭据缺失")
    cipher, uuid = cred.split(":", 1)
    fake = urlsplit("http://" + hp)
    q_str = body[q_idx + 1 : h_idx if h_idx >= 0 else None] if q_idx >= 0 else ""
    qs = parse_qs(q_str, keep_blank_values=True)
    obfs = _qget(qs, "obfs", "none").lower()
    net = "ws" if obfs in ("websocket", "ws") else obfs if obfs in ("grpc", "http") else "tcp"
    host = _qget(qs, "obfsParam") or _qget(qs, "host")
    path = _qget(qs, "path") or ("/" if net == "ws" else "")
    tls_enabled = _truth(_qget(qs, "tls")) or _qget(qs, "tls") == "tls"
    name = _qget(qs, "remarks") or (unquote(body[h_idx + 1 :]) if h_idx >= 0 else "VMess")
    return _create_node(
        name,
        "vmess",
        fake.hostname,
        fake.port,
        tfo=_truth(_qget(qs, "tfo")),
        auth={"uuid": uuid, "alterId": int(_qget(qs, "alterId", "0") or 0), "cipher": cipher or "auto"},
        tls={"enabled": tls_enabled, "sni": _qget(qs, "peer") or _qget(qs, "sni") or host, "skipCertVerify": _truth(_qget(qs, "allowInsecure"))},
        transport={"type": net, "path": path, "host": host, "headers": {"Host": host} if (net == "ws" and host) else {}, "serviceName": path.lstrip("/") if net == "grpc" else ""},
    )


def _parse_ss_uri(uri):
    hash_idx = uri.find("#")
    body = uri[5:hash_idx] if hash_idx >= 0 else uri[5:]
    name = unquote(uri[hash_idx + 1 :]) if hash_idx >= 0 else "Shadowsocks"
    q_str = ""
    if "?" in body:
        body, q_str = body.split("?", 1)
    body = body.rstrip("/")
    if "@" not in body:
        body = _b64_decode(unquote(body))
    if "@" not in body:
        raise ConvertError("SS URI 无效")
    userinfo, hp = body.rsplit("@", 1)
    userinfo = unquote(userinfo)
    if ":" not in userinfo:
        userinfo = _b64_decode(userinfo)
    if ":" not in userinfo:
        raise ConvertError("SS 凭据缺失")
    cipher, password = userinfo.split(":", 1)
    fake = urlsplit("http://" + hp)
    qs = parse_qs(q_str, keep_blank_values=True)
    plugin, plugin_opts = _parse_plugin(_qget(qs, "plugin"))
    extra = {"plugin": plugin, "pluginOpts": plugin_opts} if plugin else {}
    return _create_node(name or "Shadowsocks", "ss", fake.hostname, fake.port, tfo=_truth(_qget(qs, "tfo")), auth={"cipher": cipher, "password": password}, extra=extra)


def _parse_ssr_uri(uri):
    decoded = _b64_decode(unquote(uri[6:].split("#", 1)[0]))
    if "/?" in decoded:
        main, q_str = decoded.split("/?", 1)
    else:
        main, q_str = decoded, ""
    qs = parse_qs(q_str, keep_blank_values=True)
    fields = main.split(":")
    if len(fields) < 6:
        raise ConvertError("SSR URI 字段不完整")
    server = ":".join(fields[:-5])
    port, proto, cipher, obfs, enc_pwd = fields[-5:]
    pwd = _b64_decode(enc_pwd)
    remarks = _b64_decode(_qget(qs, "remarks")) if _qget(qs, "remarks") else "SSR"
    return _create_node(
        remarks,
        "ssr",
        server,
        port,
        auth={
            "cipher": cipher,
            "password": pwd,
            "protocol": proto,
            "protocolParam": _b64_decode(_qget(qs, "protoparam")) if _qget(qs, "protoparam") else "",
            "obfs": obfs,
            "obfsParam": _b64_decode(_qget(qs, "obfsparam")) if _qget(qs, "obfsparam") else "",
        },
    )


def parse_uri(raw_uri):
    uri = str(raw_uri or "").strip()
    if "://" not in uri:
        raise ConvertError("无效的节点 URI")
    scheme = uri.split("://", 1)[0].lower()
    if scheme == "vmess":
        return _parse_vmess_uri(uri)
    if scheme == "ss":
        return _parse_ss_uri(uri)
    if scheme == "ssr":
        return _parse_ssr_uri(uri)

    if scheme in ("socks", "socks5") and ":" not in uri.split("://", 1)[1]:
        rest = uri.split("://", 1)[1]
        h_idx = rest.find("#")
        q_idx = rest.find("?")
        end = min([i for i in (h_idx, q_idx) if i >= 0] or [len(rest)])
        try:
            dec = _b64_decode(rest[:end])
            if ":" in dec:
                return parse_uri(f"socks5://{dec}{rest[h_idx:] if h_idx >= 0 else ''}")
        except Exception:
            pass

    u = urlsplit(uri)
    qs = parse_qs(u.query, keep_blank_values=True)
    name = unquote(u.fragment) or _qget(qs, "remarks") or scheme.upper()

    if scheme == "vless":
        uuid = unquote(u.username or "")
        if not uuid:
            raise ConvertError("VLESS 缺少 UUID")
        tls, tr = _parse_shared_tls_transport(qs, default_tls=False)
        return _create_node(
            name, "vless", u.hostname, u.port or 443, tfo=_truth(_qget(qs, "tfo")),
            auth={"uuid": uuid, "flow": _qget(qs, "flow"), "encryption": _qget(qs, "encryption", "none")},
            tls=tls, transport=tr,
        )

    if scheme == "trojan":
        pwd = unquote(u.username or "") + (":" + unquote(u.password) if u.password else "")
        if not pwd:
            raise ConvertError("Trojan 缺少密码")
        tls, tr = _parse_shared_tls_transport(qs, default_tls=True, required_tls=True)
        return _create_node(name, "trojan", u.hostname, u.port or 443, tfo=_truth(_qget(qs, "tfo")), auth={"password": pwd}, tls=tls, transport=tr)

    if scheme in ("hy2", "hysteria2"):
        sec = _qget(qs, "security").lower()
        if sec and sec != "tls":
            raise ConvertError("Hysteria2 仅支持 TLS")
        pwd = unquote(u.username or "") + (":" + unquote(u.password) if u.password else "")
        if not pwd:
            raise ConvertError("Hysteria2 缺少密码")
        extra = {}
        if _qget(qs, "mport") or _qget(qs, "ports"):
            extra["ports"] = _qget(qs, "mport") or _qget(qs, "ports")
        if _qget(qs, "upmbps") or _qget(qs, "up"):
            extra["upMbps"] = _qget(qs, "upmbps") or _qget(qs, "up")
        if _qget(qs, "downmbps") or _qget(qs, "down"):
            extra["downMbps"] = _qget(qs, "downmbps") or _qget(qs, "down")
        if _qget(qs, "pinSHA256"):
            extra["pinSHA256"] = _qget(qs, "pinSHA256")
        return _create_node(
            name, "hysteria2", u.hostname, u.port or 443,
            tfo=_truth(_qget(qs, "fastopen")) or _truth(_qget(qs, "tfo")),
            auth={"password": pwd, "obfs": _qget(qs, "obfs"), "obfsPassword": _qget(qs, "obfs-password")},
            tls={
                "enabled": True,
                "sni": _qget(qs, "sni") or _qget(qs, "peer"),
                "alpn": [s.strip() for s in _qget(qs, "alpn").split(",") if s.strip()],
                "skipCertVerify": _truth(_qget(qs, "insecure")) or _truth(_qget(qs, "allowInsecure")),
            },
            extra=extra,
        )

    if scheme == "hysteria":
        return _create_node(
            name, "hysteria", u.hostname, u.port or 443,
            auth={"password": _qget(qs, "auth") or unquote(u.username or ""), "obfs": _qget(qs, "obfs"), "obfsParam": _qget(qs, "obfsParam")},
            tls={
                "enabled": True,
                "sni": _qget(qs, "peer") or _qget(qs, "sni"),
                "alpn": [s.strip() for s in _qget(qs, "alpn").split(",") if s.strip()],
                "skipCertVerify": _truth(_qget(qs, "insecure")) or _truth(_qget(qs, "allowInsecure")),
            },
            extra={"protocol": _qget(qs, "protocol", "udp"), "upMbps": _qget(qs, "upmbps", "50"), "downMbps": _qget(qs, "downmbps", "100")},
        )

    if scheme == "tuic":
        auth = {}
        if u.password:
            auth["uuid"] = unquote(u.username or "")
            auth["password"] = unquote(u.password)
        elif u.username:
            auth["token"] = unquote(u.username)
        else:
            raise ConvertError("TUIC 缺少认证信息")
        return _create_node(
            name, "tuic", u.hostname, u.port or 443,
            auth=auth,
            tls={
                "enabled": True,
                "sni": _qget(qs, "sni"),
                "alpn": [s.strip() for s in _qget(qs, "alpn").split(",") if s.strip()],
                "skipCertVerify": _truth(_qget(qs, "allow_insecure")) or _truth(_qget(qs, "allowInsecure")) or _truth(_qget(qs, "insecure")),
            },
            extra={
                "congestionController": _qget(qs, "congestion_control") or _qget(qs, "congestion-controller") or "bbr",
                "udpRelayMode": _qget(qs, "udp_relay_mode") or _qget(qs, "udp-relay-mode") or "native",
                "reduceRtt": _truth(_qget(qs, "reduce_rtt")) or _truth(_qget(qs, "reduce-rtt")),
                "disableSni": _truth(_qget(qs, "disable_sni")) or _truth(_qget(qs, "disable-sni")),
            },
        )

    if scheme == "anytls":
        pwd = unquote(u.username or "") + (":" + unquote(u.password) if u.password else "")
        if not pwd:
            raise ConvertError("AnyTLS 缺少密码")
        return _create_node(
            name, "anytls", u.hostname, u.port or 443,
            auth={"password": pwd},
            tls={
                "enabled": True,
                "sni": _qget(qs, "sni"),
                "alpn": [s.strip() for s in _qget(qs, "alpn").split(",") if s.strip()],
                "fp": _qget(qs, "fp"),
                "skipCertVerify": _truth(_qget(qs, "insecure")) or _truth(_qget(qs, "allowInsecure")),
            },
        )

    if scheme in ("wireguard", "wg"):
        priv = unquote(u.username or "")
        pub = _qget(qs, "publickey") or _qget(qs, "publicKey") or _qget(qs, "peer-public-key")
        if not priv or not pub:
            raise ConvertError("WireGuard 缺少密钥")
        addrs = [a.strip() for a in (_qget(qs, "address") or _qget(qs, "ip")).split(",") if a.strip()]
        ipv4 = next((a for a in addrs if ":" not in a), "")
        ipv6 = next((a for a in addrs if ":" in a), "")
        res = [int(x.strip()) for x in _qget(qs, "reserved").split(",") if x.strip().isdigit()]
        auth = {"privateKey": priv, "publicKey": pub, "presharedKey": _qget(qs, "presharedkey") or _qget(qs, "presharedKey"), "ip": ipv4, "ipv6": ipv6, "mtu": int(_qget(qs, "mtu", "1280") or 1280)}
        if len(res) == 3:
            auth["reserved"] = res
        return _create_node(name, "wireguard", u.hostname, u.port or 51820, auth=auth)

    if scheme in ("socks", "socks5"):
        return _create_node(
            name, "socks5", u.hostname, u.port or 1080,
            auth={"username": unquote(u.username or ""), "password": unquote(u.password or "")},
            tls={"enabled": _truth(_qget(qs, "tls")), "skipCertVerify": _truth(_qget(qs, "insecure")) or _truth(_qget(qs, "allowInsecure"))},
        )

    if scheme in ("http", "https"):
        # A subscription/download URL is not an HTTP proxy address. Never
        # discard its path/token and silently create an unusable proxy.
        if u.path not in ("", "/") or set(qs) - {"sni", "insecure", "allowInsecure", "remarks"}:
            raise ConvertError("这是订阅或网页地址，请粘贴到第一个「原始订阅链接」输入框")
        if not (u.port or u.username or u.password or u.fragment):
            raise ConvertError("这是普通网页或订阅地址；HTTP 代理节点需明确端口、认证或节点名称")
        return _create_node(
            name, "http", u.hostname, u.port or (443 if scheme == "https" else 80), udp=False,
            auth={"username": unquote(u.username or ""), "password": unquote(u.password or "")},
            tls={"enabled": scheme == "https", "sni": _qget(qs, "sni"), "skipCertVerify": _truth(_qget(qs, "insecure")) or _truth(_qget(qs, "allowInsecure"))},
        )

    raise ConvertError(f"暂不支持的 URI 协议：{scheme}")


def _parse_clash_proxy(p):
    if not isinstance(p, dict):
        raise ConvertError("Clash 节点格式错误")
    raw_type = str(p.get("type") or "").lower()
    proto = "hysteria2" if raw_type == "hy2" else raw_type
    net = str(p.get("network") or "tcp").lower()
    ws_opts = p.get("ws-opts") if isinstance(p.get("ws-opts"), dict) else {}
    grpc_opts = p.get("grpc-opts") if isinstance(p.get("grpc-opts"), dict) else {}
    h2_opts = p.get("h2-opts") if isinstance(p.get("h2-opts"), dict) else {}
    http_opts = p.get("http-opts") if isinstance(p.get("http-opts"), dict) else {}
    xhttp_opts = p.get("xhttp-opts") if isinstance(p.get("xhttp-opts"), dict) else {}
    reality_opts = p.get("reality-opts") if isinstance(p.get("reality-opts"), dict) else None

    path, host, headers, service_name, mode = "", "", {}, "", ""
    if net == "ws":
        path = str(ws_opts.get("path") or "/")
        headers = dict(ws_opts.get("headers") or {}) if isinstance(ws_opts.get("headers"), dict) else {}
        host = str(headers.get("Host") or headers.get("host") or "")
    elif net == "grpc":
        service_name = str(grpc_opts.get("grpc-service-name") or "")
    elif net == "h2":
        path = str(h2_opts.get("path") or "/")
        h = h2_opts.get("host")
        host = str(h[0]) if isinstance(h, list) and h else str(h or "")
    elif net == "http":
        hp = http_opts.get("path")
        path = str(hp[0]) if isinstance(hp, list) and hp else str(hp or "/")
        headers = dict(http_opts.get("headers") or {}) if isinstance(http_opts.get("headers"), dict) else {}
        hv = headers.get("Host") or headers.get("host")
        host = str(hv[0]) if isinstance(hv, list) and hv else str(hv or "")
    elif net == "xhttp":
        path = str(xhttp_opts.get("path") or "/")
        host = str(xhttp_opts.get("host") or "")
        mode = str(xhttp_opts.get("mode") or "")

    tls_enabled = True if proto in ("trojan", "hysteria2", "hysteria", "tuic", "anytls") else bool(p.get("tls"))
    auth = {}
    for src_k, dst_k in (
        ("uuid", "uuid"), ("password", "password"), ("cipher", "cipher"), ("flow", "flow"),
        ("username", "username"), ("token", "token"), ("protocol", "protocol"),
        ("protocol-param", "protocolParam"), ("obfs", "obfs"), ("obfs-param", "obfsParam"),
        ("obfs-password", "obfsPassword"), ("private-key", "privateKey"), ("public-key", "publicKey"),
        ("pre-shared-key", "presharedKey"), ("ip", "ip"), ("ipv6", "ipv6"), ("psk", "psk"),
    ):
        if p.get(src_k) is not None and p.get(src_k) != "":
            auth[dst_k] = str(p[src_k])
    if "alterId" in p:
        auth["alterId"] = int(p.get("alterId") or 0)
    if isinstance(p.get("reserved"), list):
        auth["reserved"] = p["reserved"]
    if p.get("mtu"):
        auth["mtu"] = int(p["mtu"])
    if p.get("version"):
        auth["version"] = int(p["version"])

    extra = {}
    for src_k, dst_k in (
        ("ports", "ports"), ("up", "upMbps"), ("down", "downMbps"),
        ("congestion-controller", "congestionController"), ("udp-relay-mode", "udpRelayMode"),
    ):
        if p.get(src_k):
            extra[dst_k] = str(p[src_k])
    if p.get("reduce-rtt"):
        extra["reduceRtt"] = True
    if p.get("disable-sni"):
        extra["disableSni"] = True
    if p.get("plugin"):
        extra["plugin"] = str(p["plugin"])
        if isinstance(p.get("plugin-opts"), dict):
            extra["pluginOpts"] = dict(p["plugin-opts"])

    reality = None
    if reality_opts and reality_opts.get("public-key"):
        reality = {"publicKey": str(reality_opts["public-key"]), "shortId": str(reality_opts.get("short-id") or "")}

    return _create_node(
        p.get("name"), proto, p.get("server"), p.get("port"),
        udp=p.get("udp", True) is not False,
        tfo=bool(p.get("tfo")),
        auth=auth,
        tls={
            "enabled": tls_enabled,
            "sni": str(p.get("sni") or p.get("servername") or ""),
            "alpn": [str(x) for x in (p.get("alpn") or [])] if isinstance(p.get("alpn"), list) else [],
            "fp": str(p.get("client-fingerprint") or ""),
            "skipCertVerify": bool(p.get("skip-cert-verify")),
            "reality": reality,
        },
        transport={"type": net, "path": path, "host": host, "headers": headers, "serviceName": service_name, "mode": mode},
        extra=extra,
    )


def _parse_singbox_outbound(o):
    if not isinstance(o, dict):
        return None
    mapping = {
        "shadowsocks": "ss", "vmess": "vmess", "vless": "vless", "trojan": "trojan",
        "hysteria2": "hysteria2", "hysteria": "hysteria", "tuic": "tuic",
        "wireguard": "wireguard", "socks": "socks5", "http": "http", "anytls": "anytls",
    }
    proto = mapping.get(str(o.get("type") or "").lower())
    if not proto:
        return None
    tls_obj = o.get("tls") if isinstance(o.get("tls"), dict) else {}
    real_obj = tls_obj.get("reality") if isinstance(tls_obj.get("reality"), dict) else {}
    utls_obj = tls_obj.get("utls") if isinstance(tls_obj.get("utls"), dict) else {}
    tr_obj = o.get("transport") if isinstance(o.get("transport"), dict) else {}
    tr_type = str(tr_obj.get("type") or "tcp").lower()

    headers = dict(tr_obj.get("headers") or {}) if isinstance(tr_obj.get("headers"), dict) else {}
    host = ""
    if headers:
        hv = headers.get("Host") or headers.get("host")
        host = str(hv[0]) if isinstance(hv, list) and hv else str(hv or "")
    elif isinstance(tr_obj.get("host"), list) and tr_obj["host"]:
        host = str(tr_obj["host"][0])
    elif isinstance(tr_obj.get("host"), str):
        host = tr_obj["host"]

    auth = {}
    if o.get("uuid"):
        auth["uuid"] = str(o["uuid"])
    if o.get("password"):
        auth["password"] = str(o["password"])
    if o.get("method") or o.get("security"):
        auth["cipher"] = str(o.get("method") or o.get("security"))
    if "alter_id" in o:
        auth["alterId"] = int(o.get("alter_id") or 0)
    if o.get("flow"):
        auth["flow"] = str(o["flow"])
    if o.get("username"):
        auth["username"] = str(o["username"])
    if isinstance(o.get("obfs"), dict):
        auth["obfs"] = str(o["obfs"].get("type") or "")
        auth["obfsPassword"] = str(o["obfs"].get("password") or "")
    if o.get("private_key"):
        auth["privateKey"] = str(o["private_key"])
    if o.get("peer_public_key"):
        auth["publicKey"] = str(o["peer_public_key"])
    if o.get("pre_shared_key"):
        auth["presharedKey"] = str(o["pre_shared_key"])
    if isinstance(o.get("local_address"), list):
        auth["ip"] = next((a for a in o["local_address"] if ":" not in str(a)), "")
        auth["ipv6"] = next((a for a in o["local_address"] if ":" in str(a)), "")
    if o.get("mtu"):
        auth["mtu"] = int(o["mtu"])

    extra = {}
    if o.get("up_mbps"):
        extra["upMbps"] = str(o["up_mbps"])
    if o.get("down_mbps"):
        extra["downMbps"] = str(o["down_mbps"])
    if o.get("congestion_control"):
        extra["congestionController"] = str(o["congestion_control"])
    if o.get("udp_relay_mode"):
        extra["udpRelayMode"] = str(o["udp_relay_mode"])
    if o.get("zero_rtt_handshake"):
        extra["reduceRtt"] = True

    reality = {"publicKey": str(real_obj["public_key"]), "shortId": str(real_obj.get("short_id") or "")} if real_obj.get("enabled") and real_obj.get("public_key") else None

    return _create_node(
        o.get("tag") or proto.upper(), proto, o.get("server"), o.get("server_port"),
        udp=o.get("network") != "tcp",
        tfo=bool(o.get("tcp_fast_open")),
        auth=auth,
        tls={
            "enabled": bool(tls_obj.get("enabled")),
            "sni": str(tls_obj.get("server_name") or ""),
            "alpn": [str(x) for x in (tls_obj.get("alpn") or [])],
            "fp": str(utls_obj.get("fingerprint") or "") if utls_obj.get("enabled") else "",
            "skipCertVerify": bool(tls_obj.get("insecure")),
            "reality": reality,
        },
        transport={"type": tr_type, "path": str(tr_obj.get("path") or ""), "host": host, "headers": headers, "serviceName": str(tr_obj.get("service_name") or "")},
        extra=extra,
    )


def _parse_ini_proxy_line(line):
    if "=" not in line:
        return None
    name, rhs = line.split("=", 1)
    name = name.strip()
    parts = [p.strip() for p in rhs.split(",") if p.strip()]
    if len(parts) < 3:
        return None
    proto = parts[0].lower()
    if proto in ("direct", "reject", "reject-tinygif", "select", "url-test", "fallback", "load-balance"):
        return None
    server, port = parts[1], parts[2]
    kv, pos = {}, []
    for item in parts[3:]:
        if "=" in item:
            k, v = item.split("=", 1)
            kv[k.strip().lower()] = v.strip().strip('"')
        else:
            pos.append(item.strip('"'))

    tls_on = _truth(kv.get("tls")) or proto in ("trojan", "hysteria2", "hy2", "tuic", "tuic-v5", "https")
    skip_cert = _truth(kv.get("skip-cert-verify"))
    sni = kv.get("sni", "")
    ws = _truth(kv.get("ws")) or kv.get("transport", "").lower() == "ws"
    ws_path = kv.get("ws-path") or kv.get("path") or "/"
    ws_host = kv.get("ws-host", "")
    if not ws_host and kv.get("ws-headers"):
        m = re.search(r"Host\s*:\s*([^|]+)", kv["ws-headers"], re.I)
        if m:
            ws_host = m.group(1).strip()
    tr = {"type": "ws", "path": ws_path, "host": ws_host, "headers": {"Host": ws_host} if ws_host else {}} if ws else {"type": "tcp"}

    if proto in ("ss", "shadowsocks"):
        extra = {"plugin": "obfs", "pluginOpts": {"mode": kv["obfs"], "host": kv.get("obfs-host", "")}} if kv.get("obfs") else {}
        return _create_node(name, "ss", server, port, udp=kv.get("udp-relay") != "false", tfo=_truth(kv.get("tfo")), auth={"cipher": kv.get("encrypt-method") or (pos[0] if pos else ""), "password": kv.get("password") or (pos[1] if len(pos) > 1 else "")}, extra=extra)
    if proto == "vmess":
        return _create_node(name, "vmess", server, port, udp=kv.get("udp-relay") != "false", tfo=_truth(kv.get("tfo")), auth={"uuid": kv.get("username") or kv.get("uuid") or (pos[1] if len(pos) > 1 else ""), "cipher": kv.get("encrypt-method") or (pos[0] if pos else "auto"), "alterId": 0}, tls={"enabled": tls_on, "sni": sni, "skipCertVerify": skip_cert}, transport=tr)
    if proto == "vless":
        pbk = kv.get("reality-base64-pubkey") or kv.get("public-key")
        reality = {"publicKey": pbk, "shortId": kv.get("reality-hex-shortid") or kv.get("short-id", "")} if pbk else None
        return _create_node(name, "vless", server, port, udp=kv.get("udp-relay") != "false", tfo=_truth(kv.get("tfo")), auth={"uuid": kv.get("username") or kv.get("uuid") or (pos[0] if pos else ""), "flow": kv.get("flow", ""), "encryption": "none"}, tls={"enabled": tls_on or bool(reality), "sni": sni, "skipCertVerify": skip_cert, "reality": reality}, transport=tr)
    if proto == "trojan":
        return _create_node(name, "trojan", server, port, udp=kv.get("udp-relay") != "false", tfo=_truth(kv.get("tfo")), auth={"password": kv.get("password") or (pos[0] if pos else "")}, tls={"enabled": True, "sni": sni, "skipCertVerify": skip_cert}, transport=tr)
    if proto in ("hysteria2", "hy2"):
        return _create_node(name, "hysteria2", server, port, auth={"password": kv.get("password") or (pos[0] if pos else ""), "obfs": kv.get("obfs", ""), "obfsPassword": kv.get("obfs-password", "")}, tls={"enabled": True, "sni": sni, "skipCertVerify": skip_cert}, extra={"downMbps": kv.get("download-bandwidth", "")})
    if proto in ("tuic", "tuic-v5"):
        auth = {"uuid": kv["uuid"], "password": kv.get("password", "")} if kv.get("uuid") else {"token": kv.get("token") or kv.get("password", "")}
        return _create_node(name, "tuic", server, port, auth=auth, tls={"enabled": True, "sni": sni, "skipCertVerify": skip_cert})
    if proto == "snell":
        return _create_node(name, "snell", server, port, auth={"psk": kv.get("psk", ""), "version": int(kv.get("version", "4") or 4)})
    if proto in ("socks5", "socks5-tls"):
        return _create_node(name, "socks5", server, port, auth={"username": kv.get("username", ""), "password": kv.get("password", "")}, tls={"enabled": proto == "socks5-tls" or _truth(kv.get("tls")), "sni": sni, "skipCertVerify": skip_cert})
    if proto in ("http", "https"):
        return _create_node(name, "http", server, port, udp=False, auth={"username": kv.get("username", ""), "password": kv.get("password", "")}, tls={"enabled": proto == "https" or _truth(kv.get("tls")), "sni": sni, "skipCertVerify": skip_cert})
    return None


def _parse_qx_line(line):
    m = re.match(r"^(shadowsocks|vmess|trojan|vless|http)\s*=\s*(.+)$", line, re.I)
    if not m:
        return None
    proto = m.group(1).lower()
    parts = [p.strip() for p in m.group(2).split(",") if p.strip()]
    if len(parts) < 2:
        return None
    fake = urlsplit("http://" + parts[0])
    kv = {}
    for item in parts[1:]:
        if "=" in item:
            k, v = item.split("=", 1)
            kv[k.strip().lower()] = v.strip()
    name = kv.get("tag") or proto.upper()
    obfs = kv.get("obfs", "").lower()
    tls_on = proto == "trojan" or obfs in ("over-tls", "wss")
    ws = obfs in ("ws", "wss")
    host = kv.get("obfs-host") or kv.get("tls-host") or ""
    path = kv.get("obfs-uri", "/")
    skip_cert = kv.get("tls-verification") == "false"
    tr = {"type": "ws", "path": path, "host": host, "headers": {"Host": host} if host else {}} if ws else {"type": "tcp"}

    if proto == "shadowsocks":
        return _create_node(name, "ss", fake.hostname, fake.port, udp=_truth(kv.get("udp-relay", "true")), auth={"cipher": kv.get("method", ""), "password": kv.get("password", "")})
    if proto == "vmess":
        return _create_node(name, "vmess", fake.hostname, fake.port, udp=_truth(kv.get("udp-relay", "true")), auth={"uuid": kv.get("password", ""), "cipher": kv.get("method", "auto"), "alterId": 0}, tls={"enabled": tls_on, "sni": host, "skipCertVerify": skip_cert}, transport=tr)
    if proto == "trojan":
        return _create_node(name, "trojan", fake.hostname, fake.port, udp=_truth(kv.get("udp-relay", "true")), auth={"password": kv.get("password", "")}, tls={"enabled": True, "sni": host, "skipCertVerify": skip_cert}, transport=tr)
    if proto == "vless":
        return _create_node(name, "vless", fake.hostname, fake.port, udp=_truth(kv.get("udp-relay", "true")), auth={"uuid": kv.get("password", ""), "encryption": "none"}, tls={"enabled": tls_on, "sni": host, "skipCertVerify": skip_cert}, transport=tr)
    if proto == "http":
        return _create_node(name, "http", fake.hostname, fake.port, udp=False, auth={"username": kv.get("username", ""), "password": kv.get("password", "")}, tls={"enabled": obfs == "over-tls", "sni": host, "skipCertVerify": skip_cert})
    return None


def parse_source(raw_text):
    if not isinstance(raw_text, str) or len(raw_text.encode("utf-8")) > MAX_BYTES:
        raise ConvertError("输入超过 2 MiB 限制")
    src = raw_text.lstrip("\ufeff").strip()
    if not src:
        raise ConvertError("未提供订阅或节点内容")

    fmt = "URI"
    if (
        "://" not in src
        and not re.search(r"^[-\s]*proxies\s*:", src, re.M)
        and not src.startswith("{")
        and not re.search(r"^\[Proxy\]", src, re.I | re.M)
        and not re.search(r"^\[server_local\]", src, re.I | re.M)
        and re.fullmatch(r"[A-Za-z0-9+/_=\s-]+", src)
    ):
        try:
            decoded = _b64_decode(src).lstrip("\ufeff").strip()
            if (
                "://" in decoded
                or "proxies:" in decoded
                or decoded.startswith("{")
                or re.search(r"^\[Proxy\]", decoded, re.I | re.M)
                or re.search(r"^(shadowsocks|vmess|trojan|vless)\s*=", decoded, re.I | re.M)
            ):
                src = decoded
                fmt = "Base64"
        except Exception:
            pass

    nodes, issues = [], []

    # 1. sing-box JSON
    if src.startswith("{"):
        try:
            parsed = json.loads(src)
        except json.JSONDecodeError as exc:
            raise ConvertError("JSON 格式无效") from exc
        if isinstance(parsed, dict) and isinstance(parsed.get("outbounds"), list):
            for idx, item in enumerate(parsed["outbounds"]):
                try:
                    n = _parse_singbox_outbound(item)
                    if n:
                        nodes.append(n)
                except Exception as exc:
                    issues.append(f"第 {idx + 1} 个 outbound 解析失败：{exc}")
            return {"format": "sing-box JSON", "nodes": nodes[:MAX_NODES], "issues": issues}
        raise ConvertError("JSON 中未找到 outbounds 数组")

    # 2. Surge / Shadowrocket / Loon .conf
    if re.search(r"^\[Proxy\]", src, re.I | re.M):
        in_proxy = False
        for idx, raw_line in enumerate(src.splitlines()):
            line = raw_line.strip()
            if not line or line.startswith(("#", ";", "//")):
                continue
            if re.fullmatch(r"\[.+\]", line):
                in_proxy = line.lower() == "[proxy]"
                continue
            if not in_proxy:
                continue
            try:
                n = _parse_ini_proxy_line(line)
                if n:
                    nodes.append(n)
            except Exception as exc:
                issues.append(f"第 {idx + 1} 行节点解析失败：{exc}")
        return {"format": "Surge / Shadowrocket / Loon", "nodes": nodes[:MAX_NODES], "issues": issues}

    # 3. Quantumult X
    if re.search(r"^\[server_local\]", src, re.I | re.M) or re.search(r"^(shadowsocks|vmess|trojan|vless)\s*=", src, re.I | re.M):
        in_srv = not re.search(r"^\[", src, re.M)
        for idx, raw_line in enumerate(src.splitlines()):
            line = raw_line.strip()
            if not line or line.startswith(("#", ";", "//")):
                continue
            if re.fullmatch(r"\[.+\]", line):
                in_srv = line.lower() == "[server_local]"
                continue
            if not in_srv:
                continue
            try:
                n = _parse_qx_line(line)
                if n:
                    nodes.append(n)
            except Exception as exc:
                issues.append(f"第 {idx + 1} 行 QX 节点解析失败：{exc}")
        return {"format": "Quantumult X", "nodes": nodes[:MAX_NODES], "issues": issues}

    # 4. Share URIs
    non_empty = [l.strip() for l in src.splitlines() if l.strip() and not l.strip().startswith(("#", "//"))]
    uri_lines = [l for l in non_empty if URI_SCHEME_RE.match(l)]
    if uri_lines and not re.search(r"^[-\s]*proxies\s*:", src, re.M):
        if len(uri_lines) > MAX_NODES:
            raise ConvertError(f"节点数超过 {MAX_NODES} 上限")
        for idx, line in enumerate(non_empty):
            if not URI_SCHEME_RE.match(line):
                if "://" in line:
                    issues.append(f"第 {idx + 1} 行协议暂不支持")
                continue
            try:
                nodes.append(parse_uri(line))
            except Exception as exc:
                issues.append(f"第 {idx + 1} 行 URI 解析失败：{exc}")
        return {"format": fmt, "nodes": nodes, "issues": issues}

    # 5. Clash / Mihomo YAML
    try:
        doc = load_yaml(src)
    except YamlError as exc:
        raise ConvertError(f"YAML 解析失败：{exc}") from exc
    if isinstance(doc, dict) and isinstance(doc.get("proxies"), list):
        if len(doc["proxies"]) > MAX_NODES:
            raise ConvertError(f"节点数超过 {MAX_NODES} 上限")
        for idx, item in enumerate(doc["proxies"]):
            try:
                nodes.append(_parse_clash_proxy(item))
            except Exception as exc:
                issues.append(f"第 {idx + 1} 个 Clash 节点解析失败：{exc}")
        return {"format": "Clash / Mihomo YAML", "nodes": nodes, "issues": issues}

    raise ConvertError("未能识别订阅格式")


def _split_terms(text):
    return [x.strip() for x in re.split(r"[,，\n]", str(text or "")) if x.strip()]


def _match_node_name(name, include="", exclude=""):
    lower = name.lower()
    inc = [t.lower() for t in _split_terms(include)]
    exc = [t.lower() for t in _split_terms(exclude)]
    if inc and not any(t in lower for t in inc):
        return False
    if any(t in lower for t in exc):
        return False
    return True


def _add_emoji(name):
    if re.search(r"[\U0001F1E6-\U0001F1FF]{2}", name):
        return name
    for region in REGION_GROUPS:
        if re.search(region["pattern"], name, re.I):
            return f"{region['emoji']} {name}"
    return name


def _node_identity(node):
    rest = {k: v for k, v in node.items() if k != "name"}
    return json.dumps(rest, sort_keys=True, ensure_ascii=False)


def process_nodes(nodes, include="", exclude="", dedupe=True, add_emoji=False, force_udp=None, skip_cert_verify=None):
    used = set(RESERVED_POLICIES)
    seen = set()
    out = []
    duplicates = 0
    filtered_out = 0

    for raw in nodes:
        if not _match_node_name(raw["name"], include, exclude):
            filtered_out += 1
            continue
        node = json.loads(json.dumps(raw))
        if isinstance(force_udp, bool):
            node["udp"] = force_udp
        if isinstance(skip_cert_verify, bool):
            node["tls"]["skipCertVerify"] = skip_cert_verify
        if dedupe:
            ident = _node_identity(node)
            if ident in seen:
                duplicates += 1
                continue
            seen.add(ident)
        base_name = _add_emoji(node["name"]) if add_emoji else node["name"]
        final_name = base_name
        suffix = 2
        while final_name in used:
            final_name = f"{base_name} ({suffix})"
            suffix += 1
        used.add(final_name)
        node["name"] = final_name
        out.append(node)

    return {"nodes": out, "duplicates": duplicates, "filteredOut": filtered_out}


def _build_group_topology(nodes, rule_mode="smart", group_name=DEFAULT_GROUP):
    node_names = [n["name"] for n in nodes]
    use_services = rule_mode == "smart"

    active_regions = []
    matched_set = set()
    for region in REGION_GROUPS:
        matched = [n["name"] for n in nodes if re.search(region["pattern"], n["name"], re.I)]
        if matched:
            active_regions.append({"name": region["name"], "nodes": matched})
            matched_set.update(matched)
    others = [n for n in node_names if n not in matched_set]
    if active_regions and others:
        active_regions.append({"name": "其他地区", "nodes": others})

    region_names = [r["name"] for r in active_regions]
    groups = []

    main_proxies = ([AUTO_GROUP, FALLBACK_GROUP] if len(node_names) > 1 else []) + region_names + node_names + ["DIRECT"]
    groups.append({"name": group_name, "type": "select", "proxies": main_proxies})

    if len(node_names) > 1:
        groups.append({"name": AUTO_GROUP, "type": "url-test", "proxies": list(node_names), "url": "https://www.gstatic.com/generate_204", "interval": 300, "tolerance": 50})
        groups.append({"name": FALLBACK_GROUP, "type": "fallback", "proxies": list(node_names), "url": "https://www.gstatic.com/generate_204", "interval": 300})

    if use_services:
        for svc in SERVICE_GROUPS:
            base = svc["parent"] or group_name
            auto = [AUTO_GROUP] if len(node_names) > 1 else []
            choices = (["DIRECT", base] + auto + region_names) if svc["direct"] else ([base] + auto + region_names + ["DIRECT"])
            deduped = list(dict.fromkeys(choices))
            groups.append({"name": svc["name"], "type": "select", "proxies": deduped})

    for region in active_regions:
        g = {"name": region["name"], "type": "url-test" if len(region["nodes"]) > 1 else "select", "proxies": list(region["nodes"])}
        if len(region["nodes"]) > 1:
            g["url"] = "https://www.gstatic.com/generate_204"
            g["interval"] = 300
            g["tolerance"] = 50
        groups.append(g)
    return groups


def _parse_custom_rules(custom_text, group_name=DEFAULT_GROUP, valid_policies=None):
    lines = [l.strip() for l in str(custom_text or "").splitlines() if l.strip() and not l.strip().startswith(("#", "//", ";"))]
    if not lines:
        return []
    rules = []
    has_match = False
    valid_types = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6", "GEOIP", "GEOSITE", "RULE-SET", "MATCH"}
    for idx, line in enumerate(lines):
        parts = [p.strip() for p in line.split(",")]
        kind = parts[0].upper()
        kind = {"HOST": "DOMAIN", "HOST-SUFFIX": "DOMAIN-SUFFIX", "HOST-KEYWORD": "DOMAIN-KEYWORD", "IP6-CIDR": "IP-CIDR6", "FINAL": "MATCH"}.get(kind, kind)
        if kind not in valid_types:
            raise ConvertError(f"第 {idx + 1} 行规则类型不受支持：{parts[0]}")
        if kind == "MATCH":
            if len(parts) < 2 or idx != len(lines) - 1:
                raise ConvertError("MATCH 必须是最后一条规则")
            pol = parts[1].upper() if parts[1].upper() in ("DIRECT", "REJECT", "REJECT-DROP") else parts[1]
            if valid_policies and pol not in valid_policies:
                raise ConvertError(f"目标策略无效：{parts[1]}")
            rules.append({"type": "MATCH", "value": "", "policy": pol, "noResolve": False})
            has_match = True
            continue
        if len(parts) < 3 or len(parts) > 4:
            raise ConvertError(f"第 {idx + 1} 行规则格式无效")
        pol = parts[2].upper() if parts[2].upper() in ("DIRECT", "REJECT", "REJECT-DROP") else parts[2]
        if valid_policies and pol not in valid_policies:
            raise ConvertError(f"目标策略无效：{parts[2]}")
        no_res = len(parts) == 4 and parts[3].lower() == "no-resolve"
        rules.append({"type": kind, "value": parts[1], "policy": pol, "noResolve": no_res})
    if not has_match:
        rules.append({"type": "MATCH", "value": "", "policy": group_name, "noResolve": False})
    return rules


def _build_rules(rule_mode="smart", custom_rules="", group_name=DEFAULT_GROUP, block_ads=False, valid_policies=None):
    has_custom = any(l.strip() and not l.strip().startswith(("#", "//", ";")) for l in str(custom_rules or "").splitlines())
    mode = "smart" if (rule_mode == "template" or (rule_mode == "custom" and not has_custom)) else rule_mode
    if mode == "custom":
        return mode, _parse_custom_rules(custom_rules, group_name, valid_policies)
    if mode == "global":
        return mode, list(LOCAL_CIDR_RULES) + [{"type": "MATCH", "value": "", "policy": group_name, "noResolve": False}]
    if mode == "direct_cn":
        rules = list(LOCAL_CIDR_RULES)
        if block_ads:
            rules.append({"type": "GEOSITE", "value": "category-ads-all", "policy": "REJECT", "noResolve": False})
        rules += [
            {"type": "GEOSITE", "value": "cn", "policy": "DIRECT", "noResolve": False},
            {"type": "GEOIP", "value": "CN", "policy": "DIRECT", "noResolve": True},
            {"type": "MATCH", "value": "", "policy": group_name, "noResolve": False},
        ]
        return mode, rules
    rules = list(LOCAL_CIDR_RULES)
    if block_ads:
        rules.append({"type": "GEOSITE", "value": "category-ads-all", "policy": "REJECT", "noResolve": False})
    for policy, domains in SERVICE_DOMAINS:
        for domain in domains:
            rules.append({"type": "DOMAIN-SUFFIX", "value": domain, "policy": policy, "noResolve": False})
    rules += list(TELEGRAM_CIDR_RULES)
    rules += [
        {"type": "GEOSITE", "value": "cn", "policy": "DIRECT", "noResolve": False},
        {"type": "GEOIP", "value": "CN", "policy": "DIRECT", "noResolve": True},
        {"type": "MATCH", "value": "", "policy": group_name, "noResolve": False},
    ]
    return "smart", rules


def _fmt_clash_rule(r):
    if r["type"] == "MATCH":
        return f"MATCH,{r['policy']}"
    parts = [r["type"], r["value"], r["policy"]]
    if r.get("noResolve") and r["type"] in ("IP-CIDR", "IP-CIDR6", "GEOIP"):
        parts.append("no-resolve")
    return ",".join(parts)


def _node_to_clash(node):
    base = {"name": node["name"], "type": node["type"], "server": node["server"], "port": node["port"], "udp": node["udp"]}
    if node.get("tfo"):
        base["tfo"] = True
    auth, tls, tr, extra = node["auth"], node["tls"], node["transport"], node["extra"]

    def add_tr():
        net = tr.get("type") or "tcp"
        if net != "tcp":
            base["network"] = net
        if net == "ws":
            opts = {"path": tr.get("path") or "/"}
            hdrs = dict(tr.get("headers") or {})
            if tr.get("host") and "Host" not in hdrs:
                hdrs["Host"] = tr["host"]
            if hdrs:
                opts["headers"] = hdrs
            base["ws-opts"] = opts
        elif net == "grpc":
            base["grpc-opts"] = {"grpc-service-name": tr.get("serviceName") or ""}
        elif net == "h2":
            opts = {"path": tr.get("path") or "/"}
            if tr.get("host"):
                opts["host"] = [tr["host"]]
            base["h2-opts"] = opts
        elif net == "http":
            opts = {"path": [tr.get("path") or "/"]}
            if tr.get("host"):
                opts["headers"] = {"Host": [tr["host"]]}
            base["http-opts"] = opts
        elif net == "xhttp":
            opts = {"path": tr.get("path") or "/"}
            if tr.get("host"):
                opts["host"] = tr["host"]
            if tr.get("mode"):
                opts["mode"] = tr["mode"]
            base["xhttp-opts"] = opts
        elif net == "httpupgrade":
            base["network"] = "ws"
            opts = {"path": tr.get("path") or "/", "v2ray-http-upgrade": True}
            if tr.get("host"):
                opts["headers"] = {"Host": tr["host"]}
            base["ws-opts"] = opts

    def add_tls(sni_key="servername", set_tls=True):
        if set_tls and tls.get("enabled"):
            base["tls"] = True
        if tls.get("sni"):
            base[sni_key] = tls["sni"]
        if tls.get("fp"):
            base["client-fingerprint"] = tls["fp"]
        if tls.get("alpn"):
            base["alpn"] = list(tls["alpn"])
        if tls.get("skipCertVerify"):
            base["skip-cert-verify"] = True
        if tls.get("reality") and tls["reality"].get("publicKey"):
            ro = {"public-key": tls["reality"]["publicKey"]}
            if tls["reality"].get("shortId"):
                ro["short-id"] = tls["reality"]["shortId"]
            base["reality-opts"] = ro

    t = node["type"]
    if t == "vless":
        base["uuid"] = auth.get("uuid", "")
        if auth.get("flow"):
            base["flow"] = auth["flow"]
        add_tls("servername", True)
        add_tr()
        return base
    if t == "vmess":
        base["uuid"] = auth.get("uuid", "")
        base["alterId"] = int(auth.get("alterId") or 0)
        base["cipher"] = auth.get("cipher") or "auto"
        add_tls("servername", True)
        add_tr()
        return base
    if t == "trojan":
        base["password"] = auth.get("password", "")
        add_tls("sni", False)
        add_tr()
        return base
    if t == "ss":
        base["cipher"] = auth.get("cipher", "")
        base["password"] = auth.get("password", "")
        if extra.get("plugin"):
            base["plugin"] = extra["plugin"]
            if extra.get("pluginOpts"):
                base["plugin-opts"] = extra["pluginOpts"]
        return base
    if t == "ssr":
        base["cipher"] = auth.get("cipher", "")
        base["password"] = auth.get("password", "")
        base["protocol"] = auth.get("protocol", "")
        base["obfs"] = auth.get("obfs", "")
        if auth.get("protocolParam"):
            base["protocol-param"] = auth["protocolParam"]
        if auth.get("obfsParam"):
            base["obfs-param"] = auth["obfsParam"]
        return base
    if t == "hysteria2":
        base["password"] = auth.get("password", "")
        if extra.get("ports"):
            base["ports"] = str(extra["ports"])
        if extra.get("upMbps"):
            base["up"] = str(extra["upMbps"])
        if extra.get("downMbps"):
            base["down"] = str(extra["downMbps"])
        if auth.get("obfs"):
            base["obfs"] = auth["obfs"]
            if auth.get("obfsPassword"):
                base["obfs-password"] = auth["obfsPassword"]
        if extra.get("pinSHA256"):
            base["fingerprint"] = extra["pinSHA256"]
        add_tls("sni", False)
        return base
    if t == "hysteria":
        base["auth-str"] = auth.get("password", "")
        base["protocol"] = extra.get("protocol") or "udp"
        base["up"] = str(extra.get("upMbps") or "50")
        base["down"] = str(extra.get("downMbps") or "100")
        if auth.get("obfs"):
            base["obfs"] = auth["obfs"]
        add_tls("sni", False)
        return base
    if t == "tuic":
        if auth.get("uuid"):
            base["uuid"] = auth["uuid"]
            base["password"] = auth.get("password", "")
        else:
            base["token"] = auth.get("token", "")
        if extra.get("congestionController"):
            base["congestion-controller"] = extra["congestionController"]
        if extra.get("udpRelayMode"):
            base["udp-relay-mode"] = extra["udpRelayMode"]
        if extra.get("reduceRtt"):
            base["reduce-rtt"] = True
        if extra.get("disableSni"):
            base["disable-sni"] = True
        add_tls("sni", False)
        return base
    if t == "anytls":
        base["password"] = auth.get("password", "")
        add_tls("sni", False)
        return base
    if t == "wireguard":
        base["private-key"] = auth.get("privateKey", "")
        base["public-key"] = auth.get("publicKey", "")
        if auth.get("presharedKey"):
            base["pre-shared-key"] = auth["presharedKey"]
        if auth.get("ip"):
            base["ip"] = auth["ip"]
        if auth.get("ipv6"):
            base["ipv6"] = auth["ipv6"]
        if auth.get("reserved"):
            base["reserved"] = auth["reserved"]
        if auth.get("mtu"):
            base["mtu"] = auth["mtu"]
        return base
    if t == "snell":
        base["psk"] = auth.get("psk", "")
        base["version"] = auth.get("version") or 4
        return base
    if t in ("socks5", "http"):
        if auth.get("username"):
            base["username"] = auth["username"]
        if auth.get("password"):
            base["password"] = auth["password"]
        if tls.get("enabled"):
            base["tls"] = True
            if tls.get("sni"):
                base["sni"] = tls["sni"]
            if tls.get("skipCertVerify"):
                base["skip-cert-verify"] = True
        return base
    return None


def _clash_dns():
    return {
        "enable": True,
        "ipv6": True,
        "enhanced-mode": "fake-ip",
        "fake-ip-range": "198.18.0.1/16",
        "fake-ip-filter": ["*.lan", "*.local", "localhost.ptlogin2.qq.com", "+.msftconnecttest.com", "+.msftncsi.com"],
        "default-nameserver": ["223.5.5.5", "119.29.29.29"],
        "nameserver": ["https://doh.pub/dns-query", "https://dns.alidns.com/dns-query"],
        "fallback": ["https://1.1.1.1/dns-query", "https://dns.google/dns-query"],
        "fallback-filter": {"geoip": True, "geoip-code": "CN", "ipcidr": ["240.0.0.0/4"]},
    }


def generate_clash(nodes, options):
    group_name = options.get("groupName") or DEFAULT_GROUP
    rule_mode = options.get("ruleMode") or "smart"
    custom_rules = options.get("customRules") or ""
    block_ads = bool(options.get("blockAds"))
    enable_dns = options.get("enableDns", True)
    custom_template = options.get("customTemplate") or ""

    compatible, proxies, warnings = [], [], []
    for n in nodes:
        c = _node_to_clash(n)
        if c:
            compatible.append(n)
            proxies.append(c)
        else:
            warnings.append(f"Clash 跳过不支持的节点「{n['name']}」({n['type']})")
    if not proxies:
        raise ConvertError("没有可导出到 Clash / Mihomo 的有效节点")

    if rule_mode == "template" and custom_template.strip():
        doc = load_yaml(custom_template)
        if not isinstance(doc, dict) or not isinstance(doc.get("proxy-groups"), list):
            raise ConvertError("自定义 Clash 模板必须包含 proxy-groups")
        doc.setdefault("proxies", [])
        target_g = next((g for g in doc["proxy-groups"] if isinstance(g, dict) and g.get("name") == group_name), None)
        if not target_g:
            raise ConvertError(f"自定义模板未找到策略组「{group_name}」")
        doc["proxies"].extend(proxies)
        target_g.setdefault("proxies", []).extend([p["name"] for p in proxies])
        return {"content": dump_yaml(doc) + "\n", "nodeCount": len(proxies), "warnings": warnings}

    groups = _build_group_topology(compatible, rule_mode=rule_mode, group_name=group_name)
    valid_pol = set(RESERVED_POLICIES) | {g["name"] for g in groups} | {p["name"] for p in proxies}
    _, rules = _build_rules(rule_mode, custom_rules, group_name, block_ads, valid_pol)

    doc = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "warning",
        "ipv6": True,
        "unified-delay": True,
        "tcp-concurrent": True,
    }
    if enable_dns:
        doc["dns"] = _clash_dns()
    doc["proxies"] = proxies
    doc["proxy-groups"] = groups
    doc["rules"] = [_fmt_clash_rule(r) for r in rules]
    return {"content": dump_yaml(doc) + "\n", "nodeCount": len(proxies), "warnings": warnings}


def _node_to_singbox(node):
    auth, tls, tr, extra = node["auth"], node["tls"], node["transport"], node["extra"]
    out = {"tag": node["name"], "server": node["server"], "server_port": node["port"]}
    if node.get("tfo"):
        out["tcp_fast_open"] = True

    def mk_tls(force=False):
        if not (force or tls.get("enabled")):
            return None
        obj = {"enabled": True}
        if tls.get("sni"):
            obj["server_name"] = tls["sni"]
        if tls.get("alpn"):
            obj["alpn"] = list(tls["alpn"])
        if tls.get("skipCertVerify"):
            obj["insecure"] = True
        if tls.get("fp"):
            obj["utls"] = {"enabled": True, "fingerprint": tls["fp"]}
        if tls.get("reality") and tls["reality"].get("publicKey"):
            ro = {"enabled": True, "public_key": tls["reality"]["publicKey"]}
            if tls["reality"].get("shortId"):
                ro["short_id"] = tls["reality"]["shortId"]
            obj["reality"] = ro
            if "utls" not in obj:
                obj["utls"] = {"enabled": True, "fingerprint": "chrome"}
        return obj

    def mk_tr():
        net = tr.get("type") or "tcp"
        if net == "tcp":
            return None, True
        if net == "ws":
            t = {"type": "ws", "path": tr.get("path") or "/"}
            hdrs = dict(tr.get("headers") or {})
            if tr.get("host") and "Host" not in hdrs:
                hdrs["Host"] = tr["host"]
            if hdrs:
                t["headers"] = hdrs
            return t, True
        if net == "grpc":
            return {"type": "grpc", "service_name": tr.get("serviceName") or ""}, True
        if net in ("http", "h2"):
            t = {"type": "http", "path": tr.get("path") or "/"}
            if tr.get("host"):
                t["host"] = [tr["host"]]
            return t, True
        if net == "httpupgrade":
            t = {"type": "httpupgrade", "path": tr.get("path") or "/"}
            if tr.get("host"):
                t["host"] = tr["host"]
            return t, True
        return None, False

    t = node["type"]
    if t == "vless":
        tr_cfg, ok = mk_tr()
        if not ok:
            return None
        out["type"] = "vless"
        out["uuid"] = auth.get("uuid", "")
        if auth.get("flow"):
            out["flow"] = auth["flow"]
        tc = mk_tls(False)
        if tc:
            out["tls"] = tc
        if tr_cfg:
            out["transport"] = tr_cfg
        return out
    if t == "vmess":
        tr_cfg, ok = mk_tr()
        if not ok:
            return None
        out["type"] = "vmess"
        out["uuid"] = auth.get("uuid", "")
        out["security"] = auth.get("cipher") or "auto"
        out["alter_id"] = int(auth.get("alterId") or 0)
        tc = mk_tls(False)
        if tc:
            out["tls"] = tc
        if tr_cfg:
            out["transport"] = tr_cfg
        return out
    if t == "trojan":
        tr_cfg, ok = mk_tr()
        if not ok:
            return None
        out["type"] = "trojan"
        out["password"] = auth.get("password", "")
        out["tls"] = mk_tls(True)
        if tr_cfg:
            out["transport"] = tr_cfg
        return out
    if t == "ss":
        out["type"] = "shadowsocks"
        out["method"] = auth.get("cipher", "")
        out["password"] = auth.get("password", "")
        if extra.get("plugin"):
            out["plugin"] = "obfs-local" if extra["plugin"] == "obfs" else extra["plugin"]
            if isinstance(extra.get("pluginOpts"), dict):
                out["plugin_opts"] = ";".join(
                    k if v is True else f"{k}={v}"
                    for k, v in extra["pluginOpts"].items()
                    if v not in ("", False, None)
                )
        return out
    if t == "hysteria2":
        out["type"] = "hysteria2"
        out["password"] = auth.get("password", "")
        if extra.get("upMbps") and str(extra["upMbps"]).isdigit():
            out["up_mbps"] = int(extra["upMbps"])
        if extra.get("downMbps") and str(extra["downMbps"]).isdigit():
            out["down_mbps"] = int(extra["downMbps"])
        if auth.get("obfs"):
            out["obfs"] = {"type": auth["obfs"], "password": auth.get("obfsPassword", "")}
        out["tls"] = mk_tls(True)
        return out
    if t == "hysteria":
        out["type"] = "hysteria"
        out["auth_str"] = auth.get("password", "")
        out["up_mbps"] = int(re.sub(r"\D", "", str(extra.get("upMbps") or "50")) or 50)
        out["down_mbps"] = int(re.sub(r"\D", "", str(extra.get("downMbps") or "100")) or 100)
        if auth.get("obfs"):
            out["obfs"] = auth["obfs"]
        out["tls"] = mk_tls(True)
        return out
    if t == "tuic":
        if not auth.get("uuid"):
            return None
        out["type"] = "tuic"
        out["uuid"] = auth["uuid"]
        out["password"] = auth.get("password", "")
        out["congestion_control"] = extra.get("congestionController") or "bbr"
        out["udp_relay_mode"] = extra.get("udpRelayMode") or "native"
        if extra.get("reduceRtt"):
            out["zero_rtt_handshake"] = True
        out["tls"] = mk_tls(True)
        return out
    if t == "anytls":
        out["type"] = "anytls"
        out["password"] = auth.get("password", "")
        out["tls"] = mk_tls(True)
        return out
    if t == "wireguard":
        out["type"] = "wireguard"
        out["private_key"] = auth.get("privateKey", "")
        out["peer_public_key"] = auth.get("publicKey", "")
        if auth.get("presharedKey"):
            out["pre_shared_key"] = auth["presharedKey"]
        addrs = []
        for a in (auth.get("ip"), auth.get("ipv6")):
            if a:
                addrs.append(a if "/" in a else (f"{a}/128" if ":" in a else f"{a}/32"))
        if addrs:
            out["local_address"] = addrs
        if auth.get("reserved"):
            out["reserved"] = auth["reserved"]
        if auth.get("mtu"):
            out["mtu"] = auth["mtu"]
        return out
    if t == "socks5":
        out["type"] = "socks"
        out["version"] = "5"
        if auth.get("username"):
            out["username"] = auth["username"]
        if auth.get("password"):
            out["password"] = auth["password"]
        return out
    if t == "http":
        out["type"] = "http"
        if auth.get("username"):
            out["username"] = auth["username"]
        if auth.get("password"):
            out["password"] = auth["password"]
        tc = mk_tls(False)
        if tc:
            out["tls"] = tc
        return out
    return None


def generate_singbox(nodes, options):
    group_name = options.get("groupName") or DEFAULT_GROUP
    rule_mode = options.get("ruleMode") or "smart"
    custom_rules = options.get("customRules") or ""
    block_ads = bool(options.get("blockAds"))
    enable_dns = options.get("enableDns", True)

    compatible, node_outs, warnings = [], [], []
    for n in nodes:
        o = _node_to_singbox(n)
        if o:
            compatible.append(n)
            node_outs.append(o)
        else:
            warnings.append(f"sing-box 跳过不支持的节点「{n['name']}」({n['type']})")
    if not node_outs:
        raise ConvertError("没有可导出到 sing-box 的有效节点")

    def map_pol(p):
        if p == "DIRECT":
            return "direct"
        if p in ("REJECT", "REJECT-DROP"):
            return "__REJECT__"
        return p

    groups = _build_group_topology(compatible, rule_mode=rule_mode, group_name=group_name)
    valid_pol = set(RESERVED_POLICIES) | {g["name"] for g in groups} | {n["name"] for n in compatible}
    _, rules = _build_rules(rule_mode, custom_rules, group_name, block_ads, valid_pol)

    group_outs = []
    for g in groups:
        members = [map_pol(x) for x in g["proxies"] if map_pol(x) != "__REJECT__"]
        if g["type"] in ("url-test", "fallback"):
            group_outs.append({"type": "urltest", "tag": g["name"], "outbounds": members, "url": g.get("url") or "https://www.gstatic.com/generate_204", "interval": "5m", "tolerance": g.get("tolerance") or 50})
        else:
            group_outs.append({"type": "selector", "tag": g["name"], "outbounds": members, "default": members[0]})

    route_rules = [{"action": "sniff"}, {"protocol": "dns", "action": "hijack-dns"}, {"ip_is_private": True, "outbound": "direct"}]
    rule_sets = {}
    final_out = group_name
    private_cidrs = {r["value"] for r in LOCAL_CIDR_RULES}

    batch = None

    def flush():
        nonlocal batch
        if not batch:
            return
        entry = {batch["field"]: batch["values"]}
        if batch["policy"] == "__REJECT__":
            entry["action"] = "reject"
        else:
            entry["outbound"] = batch["policy"]
        route_rules.append(entry)
        batch = None

    for r in rules:
        if r["type"] == "MATCH":
            flush()
            mp = map_pol(r["policy"])
            final_out = "direct" if mp == "__REJECT__" else mp
            continue
        if r["type"] in ("IP-CIDR", "IP-CIDR6") and r["policy"] == "DIRECT" and r["value"] in private_cidrs:
            continue
        mp = map_pol(r["policy"])
        field, val = None, r["value"]
        if r["type"] == "DOMAIN":
            field = "domain"
        elif r["type"] == "DOMAIN-SUFFIX":
            field = "domain_suffix"
        elif r["type"] == "DOMAIN-KEYWORD":
            field = "domain_keyword"
        elif r["type"] in ("IP-CIDR", "IP-CIDR6"):
            field = "ip_cidr"
        elif r["type"] == "GEOSITE":
            code = r["value"].lower()
            tag = f"geosite-{code}"
            rule_sets.setdefault(tag, {"tag": tag, "type": "remote", "format": "binary", "url": f"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/{code}.srs", "download_detour": group_name})
            field, val = "rule_set", tag
        elif r["type"] == "GEOIP":
            code = r["value"].lower()
            tag = f"geoip-{code}"
            rule_sets.setdefault(tag, {"tag": tag, "type": "remote", "format": "binary", "url": f"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geoip/{code}.srs", "download_detour": group_name})
            field, val = "rule_set", tag
        if not field:
            continue
        if batch and batch["field"] == field and batch["policy"] == mp:
            if val not in batch["values"]:
                batch["values"].append(val)
        else:
            flush()
            batch = {"field": field, "policy": mp, "values": [val]}
    flush()

    cfg = {"log": {"level": "warn", "timestamp": True}}
    if enable_dns:
        dns_rules = [{"outbound": "any", "server": "ali"}]
        if "geosite-cn" in rule_sets:
            dns_rules.append({"rule_set": "geosite-cn", "server": "ali"})
        cfg["dns"] = {
            "servers": [
                {"tag": "google", "address": "https://dns.google/dns-query", "detour": group_name},
                {"tag": "ali", "address": "https://223.5.5.5/dns-query", "detour": "direct"},
                {"tag": "local", "address": "local", "detour": "direct"},
            ],
            "rules": dns_rules,
            "final": "google",
            "strategy": "prefer_ipv4",
        }
    cfg["inbounds"] = [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 7890}]
    cfg["outbounds"] = group_outs + node_outs + [{"type": "direct", "tag": "direct"}]
    route_obj = {"auto_detect_interface": True, "final": final_out, "rules": route_rules}
    if rule_sets:
        route_obj["rule_set"] = list(rule_sets.values())
    cfg["route"] = route_obj
    cfg["experimental"] = {"cache_file": {"enabled": True}}

    return {"content": json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", "nodeCount": len(node_outs), "warnings": warnings}


def _clean_ini_name(name):
    return re.sub(r"\s+", " ", re.sub(r"[=,;\r\n]", " ", str(name))).strip() or "Node"


def _node_to_ini(node, dialect):
    name = _clean_ini_name(node["name"])
    auth, tls, tr, extra = node["auth"], node["tls"], node["transport"], node["extra"]
    parts = []
    t = node["type"]

    def add_ws():
        if tr.get("type") == "ws":
            parts.extend(["ws=true", f"ws-path={tr.get('path') or '/'}"])
            if tr.get("host"):
                parts.append(f"ws-headers=Host:{tr['host']}")

    def add_tls(flag=True):
        if flag and tls.get("enabled"):
            parts.append("tls=true")
        if tls.get("sni"):
            parts.append(f"sni={tls['sni']}")
        if tls.get("skipCertVerify"):
            parts.append("skip-cert-verify=true")

    if t == "ss":
        parts.extend(["ss", node["server"], str(node["port"]), f"encrypt-method={auth.get('cipher', '')}", f"password={auth.get('password', '')}"])
        if node.get("udp"):
            parts.append("udp-relay=true")
        if node.get("tfo"):
            parts.append("tfo=true")
        if extra.get("plugin") == "obfs" and isinstance(extra.get("pluginOpts"), dict):
            parts.append(f"obfs={extra['pluginOpts'].get('mode') or 'http'}")
            if extra["pluginOpts"].get("host"):
                parts.append(f"obfs-host={extra['pluginOpts']['host']}")
        return f"{name} = {', '.join(parts)}"

    if t == "ssr":
        if dialect == "surge":
            return None
        if dialect == "loon":
            parts.extend(["ShadowsocksR", node["server"], str(node["port"]), auth.get("cipher", ""), f'"{auth.get("password", "")}"', f"protocol={auth.get('protocol', '')}", f"obfs={auth.get('obfs', '')}"])
        else:
            parts.extend(["ssr", node["server"], str(node["port"]), f"encrypt-method={auth.get('cipher', '')}", f"password={auth.get('password', '')}", f"protocol={auth.get('protocol', '')}", f"obfs={auth.get('obfs', '')}"])
        if auth.get("protocolParam"):
            parts.append(f"protocol-param={auth['protocolParam']}")
        if auth.get("obfsParam"):
            parts.append(f"obfs-param={auth['obfsParam']}")
        if node.get("udp"):
            parts.append("udp-relay=true")
        return f"{name} = {', '.join(parts)}"

    if t == "vmess":
        if tr.get("type") not in ("tcp", "ws"):
            return None
        if dialect == "loon":
            parts.extend(["vmess", node["server"], str(node["port"]), auth.get("cipher") or "auto", f'"{auth.get("uuid", "")}"', f"transport={tr.get('type', 'tcp')}"])
            if tr.get("type") == "ws":
                parts.append(f"path={tr.get('path') or '/'}")
                if tr.get("host"):
                    parts.append(f"host={tr['host']}")
            if tls.get("enabled"):
                parts.append("over-tls=true")
            if tls.get("sni"):
                parts.append(f"sni={tls['sni']}")
            if tls.get("skipCertVerify"):
                parts.append("skip-cert-verify=true")
        else:
            parts.extend(["vmess", node["server"], str(node["port"]), f"username={auth.get('uuid', '')}", f"encrypt-method={auth.get('cipher') or 'auto'}"])
            if int(auth.get("alterId") or 0) == 0:
                parts.append("vmess-aead=true")
            add_tls(True)
            add_ws()
            if node.get("udp"):
                parts.append("udp-relay=true")
        return f"{name} = {', '.join(parts)}"

    if t == "vless":
        if dialect == "surge" or tr.get("type") not in ("tcp", "ws", "grpc"):
            return None
        if dialect == "loon":
            parts.extend(["VLESS", node["server"], str(node["port"]), f'"{auth.get("uuid", "")}"', f"transport={tr.get('type', 'tcp')}"])
            if auth.get("flow"):
                parts.append(f"flow={auth['flow']}")
            if tr.get("type") == "ws":
                parts.append(f"path={tr.get('path') or '/'}")
                if tr.get("host"):
                    parts.append(f"host={tr['host']}")
            if tls.get("enabled"):
                parts.append("over-tls=true")
            if tls.get("sni"):
                parts.append(f"sni={tls['sni']}")
            if tls.get("skipCertVerify"):
                parts.append("skip-cert-verify=true")
            if tls.get("reality") and tls["reality"].get("publicKey"):
                parts.append(f'public-key="{tls["reality"]["publicKey"]}"')
                if tls["reality"].get("shortId"):
                    parts.append(f"short-id={tls['reality']['shortId']}")
            if node.get("udp"):
                parts.append("udp=true")
        else:
            parts.extend(["vless", node["server"], str(node["port"]), f"username={auth.get('uuid', '')}"])
            if auth.get("flow"):
                parts.append(f"flow={auth['flow']}")
            add_tls(True)
            if tls.get("reality") and tls["reality"].get("publicKey"):
                parts.append(f"reality-base64-pubkey={tls['reality']['publicKey']}")
                if tls["reality"].get("shortId"):
                    parts.append(f"reality-hex-shortid={tls['reality']['shortId']}")
            add_ws()
            if tr.get("type") == "grpc":
                parts.append("grpc=true")
                if tr.get("serviceName"):
                    parts.append(f"grpc-service-name={tr['serviceName']}")
            if node.get("udp"):
                parts.append("udp-relay=true")
        return f"{name} = {', '.join(parts)}"

    if t == "trojan":
        if tr.get("type") not in ("tcp", "ws"):
            return None
        if dialect == "loon":
            parts.extend(["trojan", node["server"], str(node["port"]), f'"{auth.get("password", "")}"'])
            if tls.get("sni"):
                parts.append(f"tls-name={tls['sni']}")
            if tls.get("skipCertVerify"):
                parts.append("skip-cert-verify=true")
            if tr.get("type") == "ws":
                parts.extend(["transport=ws", f"path={tr.get('path') or '/'}"])
                if tr.get("host"):
                    parts.append(f"host={tr['host']}")
            if node.get("udp"):
                parts.append("udp=true")
        else:
            parts.extend(["trojan", node["server"], str(node["port"]), f"password={auth.get('password', '')}"])
            add_tls(False)
            add_ws()
            if node.get("udp"):
                parts.append("udp-relay=true")
        return f"{name} = {', '.join(parts)}"

    if t == "hysteria2":
        if dialect == "loon":
            parts.extend(["Hysteria2", node["server"], str(node["port"]), f'"{auth.get("password", "")}"'])
            if tls.get("sni"):
                parts.append(f"sni={tls['sni']}")
            if tls.get("skipCertVerify"):
                parts.append("skip-cert-verify=true")
            if auth.get("obfs") == "salamander" and auth.get("obfsPassword"):
                parts.append(f"salamander-password={auth['obfsPassword']}")
        else:
            parts.extend(["hysteria2", node["server"], str(node["port"]), f"password={auth.get('password', '')}"])
            if tls.get("sni"):
                parts.append(f"sni={tls['sni']}")
            if tls.get("skipCertVerify"):
                parts.append("skip-cert-verify=true")
            if auth.get("obfs"):
                parts.append(f"obfs={auth['obfs']}")
                if auth.get("obfsPassword"):
                    parts.append(f"obfs-password={auth['obfsPassword']}")
        return f"{name} = {', '.join(parts)}"

    if t == "tuic":
        if not auth.get("uuid") and dialect == "surge":
            return None
        if dialect == "surge":
            parts.extend(["tuic-v5", node["server"], str(node["port"]), f"password={auth.get('password', '')}", f"uuid={auth['uuid']}"])
        elif dialect == "loon":
            parts.extend(["TUIC", node["server"], str(node["port"]), f"uuid={auth.get('uuid', '')}", f"password={auth.get('password') or auth.get('token', '')}", "version=5"])
        else:
            parts.extend(["tuic", node["server"], str(node["port"])] + ([f"uuid={auth['uuid']}", f"password={auth.get('password', '')}"] if auth.get("uuid") else [f"token={auth.get('token', '')}"]))
        if tls.get("sni"):
            parts.append(f"sni={tls['sni']}")
        if tls.get("skipCertVerify"):
            parts.append("skip-cert-verify=true")
        return f"{name} = {', '.join(parts)}"

    if t == "snell" and dialect in ("surge", "shadowrocket"):
        return f"{name} = snell, {node['server']}, {node['port']}, psk={auth.get('psk', '')}, version={auth.get('version') or 4}"

    if t == "socks5":
        parts.extend(["socks5-tls" if tls.get("enabled") else "socks5", node["server"], str(node["port"])])
        if auth.get("username"):
            parts.append(f"username={auth['username']}")
        if auth.get("password"):
            parts.append(f"password={auth['password']}")
        if tls.get("enabled"):
            add_tls(False)
        return f"{name} = {', '.join(parts)}"

    if t == "http":
        parts.extend(["https" if tls.get("enabled") else "http", node["server"], str(node["port"])])
        if auth.get("username"):
            parts.append(f"username={auth['username']}")
        if auth.get("password"):
            parts.append(f"password={auth['password']}")
        if tls.get("enabled"):
            add_tls(False)
        return f"{name} = {', '.join(parts)}"

    return None


def generate_ini_client(nodes, options, dialect):
    group_name = options.get("groupName") or DEFAULT_GROUP
    rule_mode = options.get("ruleMode") or "smart"
    custom_rules = options.get("customRules") or ""
    block_ads = bool(options.get("blockAds"))
    self_url = options.get("selfUrl") or ""
    interval = max(900, int(options.get("interval") or 86400))

    label = {"surge": "Surge", "loon": "Loon", "shadowrocket": "Shadowrocket"}[dialect]
    compatible, lines, warnings = [], [], []
    for n in nodes:
        rn = dict(n, name=_clean_ini_name(n["name"]))
        line = _node_to_ini(rn, dialect)
        if line:
            compatible.append(rn)
            lines.append(line)
        else:
            warnings.append(f"{label} 跳过不支持的节点「{n['name']}」({n['type']})")
    if not lines:
        raise ConvertError(f"没有可导出到 {label} 的有效节点")

    groups = _build_group_topology(compatible, rule_mode=rule_mode, group_name=group_name)
    valid_pol = set(RESERVED_POLICIES) | {g["name"] for g in groups} | {n["name"] for n in compatible}
    _, rules = _build_rules(rule_mode, custom_rules, group_name, block_ads, valid_pol)

    out = []
    if dialect == "surge" and self_url:
        out.extend([f"#!MANAGED-CONFIG {self_url} interval={interval} strict=false", ""])

    out.append("[General]")
    if dialect == "surge":
        out.extend([
            "loglevel = notify",
            "ipv6 = true",
            "dns-server = 223.5.5.5, 119.29.29.29, system",
            "skip-proxy = 127.0.0.1, 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 100.64.0.0/10, localhost, *.local",
            "internet-test-url = http://www.gstatic.com/generate_204",
            "proxy-test-url = http://www.gstatic.com/generate_204",
            "test-timeout = 5",
        ])
    elif dialect == "shadowrocket":
        out.extend([
            "bypass-system = true",
            "skip-proxy = 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, localhost, *.local, captive.apple.com",
            "bypass-tun = 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4",
            "dns-server = 223.5.5.5, 119.29.29.29, system",
            "ipv6 = true",
            "prefer-ipv6 = false",
        ])
    else:
        out.extend([
            "ipv6 = true",
            "dns-server = 223.5.5.5, 119.29.29.29, system",
            "skip-proxy = 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, localhost, *.local",
            "proxy-test-url = http://www.gstatic.com/generate_204",
            "test-timeout = 5",
        ])

    out.extend(["", "[Proxy]"])
    if dialect == "surge":
        out.extend(["DIRECT = direct", "REJECT = reject"])
    out.extend(lines)

    out.extend(["", "[Proxy Group]"])
    for g in groups:
        members = ", ".join(g["proxies"])
        if g["type"] == "url-test":
            out.append(f"{g['name']} = url-test, {members}, url={g.get('url') or 'http://www.gstatic.com/generate_204'}, interval={g.get('interval') or 300}, tolerance={g.get('tolerance') or 50}")
        elif g["type"] == "fallback":
            out.append(f"{g['name']} = fallback, {members}, url={g.get('url') or 'http://www.gstatic.com/generate_204'}, interval={g.get('interval') or 300}")
        else:
            out.append(f"{g['name']} = select, {members}")

    out.extend(["", "[Rule]"])
    for r in rules:
        if r["type"] == "MATCH":
            out.append(f"FINAL,{r['policy']},dns-failed" if dialect == "surge" else f"FINAL,{r['policy']}")
        elif r["type"] != "GEOSITE":
            parts = [r["type"], r["value"], r["policy"]]
            if r.get("noResolve") and r["type"] in ("IP-CIDR", "IP-CIDR6", "GEOIP"):
                parts.append("no-resolve")
            out.append(",".join(parts))

    return {"content": "\n".join(out) + "\n", "nodeCount": len(lines), "warnings": warnings}


def _node_to_qx(node):
    tag = _clean_ini_name(node["name"])
    auth, tls, tr, extra = node["auth"], node["tls"], node["transport"], node["extra"]
    hp = f"{_fmt_host_uri(node['server'])}:{node['port']}"
    t = node["type"]

    if t == "ss":
        parts = [f"shadowsocks={hp}", f"method={auth.get('cipher', '')}", f"password={auth.get('password', '')}"]
        if extra.get("plugin") == "obfs" and isinstance(extra.get("pluginOpts"), dict):
            parts.append(f"obfs={extra['pluginOpts'].get('mode') or 'http'}")
            if extra["pluginOpts"].get("host"):
                parts.append(f"obfs-host={extra['pluginOpts']['host']}")
        parts.append(f"udp-relay={'true' if node.get('udp') else 'false'}")
        parts.append(f"tag={tag}")
        return ", ".join(parts)

    if t == "vmess" and tr.get("type") in ("tcp", "ws"):
        cipher = "chacha20-poly1305" if auth.get("cipher") in ("auto", "", None) else auth["cipher"]
        parts = [f"vmess={hp}", f"method={cipher}", f"password={auth.get('uuid', '')}"]
        if tr.get("type") == "ws":
            parts.extend([f"obfs={'wss' if tls.get('enabled') else 'ws'}", f"obfs-uri={tr.get('path') or '/'}"])
            if tr.get("host") or tls.get("sni"):
                parts.append(f"obfs-host={tr.get('host') or tls.get('sni')}")
        elif tls.get("enabled"):
            parts.append("obfs=over-tls")
            if tls.get("sni"):
                parts.append(f"obfs-host={tls['sni']}")
        if tls.get("enabled"):
            parts.append(f"tls-verification={'false' if tls.get('skipCertVerify') else 'true'}")
        if int(auth.get("alterId") or 0) == 0:
            parts.append("aead=true")
        parts.extend([f"udp-relay={'true' if node.get('udp') else 'false'}", f"tag={tag}"])
        return ", ".join(parts)

    if t == "trojan" and tr.get("type") in ("tcp", "ws"):
        parts = [f"trojan={hp}", f"password={auth.get('password', '')}"]
        if tr.get("type") == "ws":
            parts.extend(["obfs=wss", f"obfs-uri={tr.get('path') or '/'}"])
            if tr.get("host") or tls.get("sni"):
                parts.append(f"obfs-host={tr.get('host') or tls.get('sni')}")
        else:
            parts.append("over-tls=true")
            if tls.get("sni"):
                parts.append(f"tls-host={tls['sni']}")
        parts.extend([f"tls-verification={'false' if tls.get('skipCertVerify') else 'true'}", f"udp-relay={'true' if node.get('udp') else 'false'}", f"tag={tag}"])
        return ", ".join(parts)

    if t == "vless" and not tls.get("reality") and tr.get("type") in ("tcp", "ws"):
        parts = [f"vless={hp}", "method=none", f"password={auth.get('uuid', '')}"]
        if tr.get("type") == "ws":
            parts.extend([f"obfs={'wss' if tls.get('enabled') else 'ws'}", f"obfs-uri={tr.get('path') or '/'}"])
            if tr.get("host") or tls.get("sni"):
                parts.append(f"obfs-host={tr.get('host') or tls.get('sni')}")
        elif tls.get("enabled"):
            parts.append("obfs=over-tls")
            if tls.get("sni"):
                parts.append(f"obfs-host={tls['sni']}")
        if tls.get("enabled"):
            parts.append(f"tls-verification={'false' if tls.get('skipCertVerify') else 'true'}")
        parts.extend([f"udp-relay={'true' if node.get('udp') else 'false'}", f"tag={tag}"])
        return ", ".join(parts)

    if t == "http":
        parts = [f"http={hp}"]
        if auth.get("username"):
            parts.append(f"username={auth['username']}")
        if auth.get("password"):
            parts.append(f"password={auth['password']}")
        if tls.get("enabled"):
            parts.append("over-tls=true")
            if tls.get("sni"):
                parts.append(f"tls-host={tls['sni']}")
            parts.append(f"tls-verification={'false' if tls.get('skipCertVerify') else 'true'}")
        parts.append(f"tag={tag}")
        return ", ".join(parts)

    return None


def generate_qx(nodes, options):
    group_name = options.get("groupName") or DEFAULT_GROUP
    rule_mode = options.get("ruleMode") or "smart"
    custom_rules = options.get("customRules") or ""
    block_ads = bool(options.get("blockAds"))

    compatible, lines, warnings = [], [], []
    for n in nodes:
        rn = dict(n, name=_clean_ini_name(n["name"]))
        line = _node_to_qx(rn)
        if line:
            compatible.append(rn)
            lines.append(line)
        else:
            warnings.append(f"Quantumult X 跳过不支持的节点「{n['name']}」({n['type']})")
    if not lines:
        raise ConvertError("没有可导出到 Quantumult X 的有效节点")

    def mp(p):
        return "direct" if p == "DIRECT" else "reject" if p in ("REJECT", "REJECT-DROP") else p

    groups = _build_group_topology(compatible, rule_mode=rule_mode, group_name=group_name)
    valid_pol = set(RESERVED_POLICIES) | {g["name"] for g in groups} | {n["name"] for n in compatible}
    _, rules = _build_rules(rule_mode, custom_rules, group_name, block_ads, valid_pol)

    out = [
        "[general]",
        "server_check_url=http://www.gstatic.com/generate_204",
        "geo_location_checker=http://ip-api.com/json/?lang=zh-CN",
        "",
        "[dns]",
        "server=223.5.5.5",
        "server=119.29.29.29",
        "server=1.1.1.1",
        "",
        "[policy]",
    ]
    for g in groups:
        members = ", ".join(mp(x) for x in g["proxies"])
        if g["type"] == "url-test":
            out.append(f"url-latency-benchmark={g['name']}, {members}, check-interval={g.get('interval') or 300}, tolerance={g.get('tolerance') or 50}")
        elif g["type"] == "fallback":
            out.append(f"available={g['name']}, {members}")
        else:
            out.append(f"static={g['name']}, {members}")

    out.extend(["", "[server_local]"] + lines + ["", "[filter_local]"])
    for r in rules:
        pol = mp(r["policy"])
        if r["type"] == "MATCH":
            out.append(f"final, {pol}")
        elif r["type"] == "DOMAIN":
            out.append(f"host, {r['value']}, {pol}")
        elif r["type"] == "DOMAIN-SUFFIX":
            out.append(f"host-suffix, {r['value']}, {pol}")
        elif r["type"] == "DOMAIN-KEYWORD":
            out.append(f"host-keyword, {r['value']}, {pol}")
        elif r["type"] == "IP-CIDR":
            out.append(f"ip-cidr, {r['value']}, {pol}")
        elif r["type"] == "IP-CIDR6":
            out.append(f"ip6-cidr, {r['value']}, {pol}")
        elif r["type"] == "GEOIP":
            out.append(f"geoip, {r['value'].lower()}, {pol}")

    return {"content": "\n".join(out) + "\n", "nodeCount": len(lines), "warnings": warnings}


def node_to_uri(node):
    auth, tls, tr, extra = node["auth"], node["tls"], node["transport"], node["extra"]
    host = _fmt_host_uri(node["server"])
    frag = quote(node["name"], safe="")
    t = node["type"]

    def qs(pairs):
        return "&".join(f"{quote(str(k), safe='')}={quote(str(v), safe='')}" for k, v in pairs if v not in ("", None))

    if t == "vless":
        params = [("encryption", auth.get("encryption") or "none"), ("flow", auth.get("flow")), ("type", tr.get("type") or "tcp")]
        if tls.get("reality") and tls["reality"].get("publicKey"):
            params += [("security", "reality"), ("pbk", tls["reality"]["publicKey"]), ("sid", tls["reality"].get("shortId"))]
        elif tls.get("enabled"):
            params.append(("security", "tls"))
        else:
            params.append(("security", "none"))
        params += [("sni", tls.get("sni")), ("fp", tls.get("fp")), ("alpn", ",".join(tls.get("alpn") or [])), ("allowInsecure", "1" if tls.get("skipCertVerify") else ""), ("path", tr.get("path")), ("host", tr.get("host")), ("serviceName", tr.get("serviceName")), ("mode", tr.get("mode"))]
        return f"vless://{quote(auth.get('uuid', ''), safe='')}@{host}:{node['port']}?{qs(params)}#{frag}"

    if t == "vmess":
        payload = {
            "v": "2", "ps": node["name"], "add": node["server"], "port": str(node["port"]),
            "id": auth.get("uuid", ""), "aid": str(auth.get("alterId") or 0), "scy": auth.get("cipher") or "auto",
            "net": tr.get("type") or "tcp", "type": "none", "host": tr.get("host", ""),
            "path": tr.get("path") or (tr.get("serviceName", "") if tr.get("type") == "grpc" else ""),
            "tls": "tls" if tls.get("enabled") else "", "sni": tls.get("sni", ""),
            "alpn": ",".join(tls.get("alpn") or []), "fp": tls.get("fp", ""),
        }
        if tls.get("skipCertVerify"):
            payload["allowInsecure"] = 1
        return "vmess://" + _b64_encode(json.dumps(payload, ensure_ascii=False))

    if t == "trojan":
        params = [("security", "tls"), ("type", tr.get("type") or "tcp"), ("sni", tls.get("sni")), ("fp", tls.get("fp")), ("alpn", ",".join(tls.get("alpn") or [])), ("allowInsecure", "1" if tls.get("skipCertVerify") else ""), ("path", tr.get("path")), ("host", tr.get("host")), ("serviceName", tr.get("serviceName"))]
        return f"trojan://{quote(auth.get('password', ''), safe='')}@{host}:{node['port']}?{qs(params)}#{frag}"

    if t == "ss":
        userinfo = _b64_encode(f"{auth.get('cipher', '')}:{auth.get('password', '')}")
        query = ""
        if extra.get("plugin"):
            p_name = "obfs-local" if extra["plugin"] == "obfs" else extra["plugin"]
            segs = [p_name] + [k if v is True else f"{k}={v}" for k, v in (extra.get("pluginOpts") or {}).items()]
            query = "?plugin=" + quote(";".join(segs), safe="")
        return f"ss://{userinfo}@{host}:{node['port']}{query}#{frag}"

    if t == "ssr":
        base = f"{node['server']}:{node['port']}:{auth.get('protocol', '')}:{auth.get('cipher', '')}:{auth.get('obfs', '')}:{_b64_encode(auth.get('password', ''))}"
        params = [("remarks", _b64_encode(node["name"]))]
        if auth.get("obfsParam"):
            params.append(("obfsparam", _b64_encode(auth["obfsParam"])))
        if auth.get("protocolParam"):
            params.append(("protoparam", _b64_encode(auth["protocolParam"])))
        return "ssr://" + _b64_encode(f"{base}/?{qs(params)}")

    if t == "hysteria2":
        params = [("sni", tls.get("sni")), ("alpn", ",".join(tls.get("alpn") or [])), ("insecure", "1" if tls.get("skipCertVerify") else ""), ("obfs", auth.get("obfs")), ("obfs-password", auth.get("obfsPassword")), ("mport", extra.get("ports"))]
        q = qs(params)
        return f"hysteria2://{quote(auth.get('password', ''), safe='')}@{host}:{node['port']}{('?' + q) if q else ''}#{frag}"

    if t == "hysteria":
        params = [("auth", auth.get("password")), ("peer", tls.get("sni")), ("insecure", "1" if tls.get("skipCertVerify") else ""), ("upmbps", extra.get("upMbps")), ("downmbps", extra.get("downMbps")), ("obfs", auth.get("obfs"))]
        return f"hysteria://{host}:{node['port']}?{qs(params)}#{frag}"

    if t == "tuic":
        params = [("sni", tls.get("sni")), ("alpn", ",".join(tls.get("alpn") or [])), ("allow_insecure", "1" if tls.get("skipCertVerify") else ""), ("congestion_control", extra.get("congestionController")), ("udp_relay_mode", extra.get("udpRelayMode"))]
        cred = f"{quote(auth['uuid'], safe='')}:{quote(auth.get('password', ''), safe='')}" if auth.get("uuid") else quote(auth.get("token", ""), safe="")
        q = qs(params)
        return f"tuic://{cred}@{host}:{node['port']}{('?' + q) if q else ''}#{frag}"

    if t == "anytls":
        params = [("sni", tls.get("sni")), ("fp", tls.get("fp")), ("insecure", "1" if tls.get("skipCertVerify") else "")]
        q = qs(params)
        return f"anytls://{quote(auth.get('password', ''), safe='')}@{host}:{node['port']}{('?' + q) if q else ''}#{frag}"

    if t == "wireguard":
        addrs = ",".join([a for a in (auth.get("ip"), auth.get("ipv6")) if a])
        res = ",".join(str(x) for x in (auth.get("reserved") or []))
        params = [("publickey", auth.get("publicKey")), ("presharedkey", auth.get("presharedKey")), ("address", addrs), ("reserved", res), ("mtu", str(auth.get("mtu") or ""))]
        return f"wireguard://{quote(auth.get('privateKey', ''), safe='')}@{host}:{node['port']}?{qs(params)}#{frag}"

    if t == "socks5":
        cred = f"{quote(auth['username'], safe='')}:{quote(auth.get('password', ''), safe='')}@" if auth.get("username") else ""
        return f"socks5://{cred}{host}:{node['port']}#{frag}"

    if t == "http":
        sch = "https" if tls.get("enabled") else "http"
        cred = f"{quote(auth['username'], safe='')}:{quote(auth.get('password', ''), safe='')}@" if auth.get("username") else ""
        return f"{sch}://{cred}{host}:{node['port']}#{frag}"

    return None


def generate_target(target_id, nodes, options=None):
    options = options or {}
    tid = normalize_target(target_id)
    if not tid:
        raise ConvertError(f"不支持的目标客户端：{target_id}")
    if tid == "clash":
        return generate_clash(nodes, options)
    if tid == "singbox":
        return generate_singbox(nodes, options)
    if tid == "surge":
        return generate_ini_client(nodes, options, "surge")
    if tid == "shadowrocket":
        return generate_ini_client(nodes, options, "shadowrocket")
    if tid == "loon":
        return generate_ini_client(nodes, options, "loon")
    if tid == "qx":
        return generate_qx(nodes, options)
    if tid in ("uri", "base64"):
        uris, warnings = [], []
        for n in nodes:
            u = node_to_uri(n)
            if u:
                uris.append(u)
            else:
                warnings.append(f"URI 模式跳过节点「{n['name']}」({n['type']})")
        if not uris:
            raise ConvertError("没有可导出为 URI 的有效节点")
        text = "\n".join(uris) + "\n"
        return {"content": _b64_encode(text.strip()) if tid == "base64" else text, "nodeCount": len(uris), "warnings": warnings}
    raise ConvertError(f"不支持的目标客户端：{target_id}")


def summarize_nodes(nodes):
    protocols = {}
    regions = {}
    insecure = 0
    for n in nodes:
        protocols[n["type"]] = protocols.get(n["type"], 0) + 1
        if n["tls"].get("skipCertVerify"):
            insecure += 1
    for r in REGION_GROUPS:
        cnt = sum(1 for n in nodes if re.search(r["pattern"], n["name"], re.I))
        if cnt > 0:
            regions[r["name"]] = cnt
    return {"count": len(nodes), "protocols": protocols, "regions": regions, "insecure": insecure}
