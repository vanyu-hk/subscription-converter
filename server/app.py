#!/usr/bin/env python3
"""Universal private subscription converter & multi-client hosting server.

Python 3 standard library + SQLite only. Zero third-party dependencies.
Serves the unified Web UI, authenticated management/conversion API, and
per-client subscription endpoints (/s/<token>?target=...) containing both
nodes and client configuration.
"""

import argparse
import base64
import contextlib
import datetime
import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import sqlite3
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, quote, urlsplit

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from converter import (
    ConvertError,
    DEFAULT_GROUP,
    MAX_BYTES,
    MAX_NODES,
    MAX_SOURCES,
    TARGETS,
    detect_target_from_ua,
    generate_target,
    normalize_target,
    parse_source,
    process_nodes,
    summarize_nodes,
)
from fetcher import FetchError, fetch_upstream, validate_upstream_url

MAX_CONFIG = MAX_BYTES
MAX_BODY = 3 * 1024 * 1024
MAX_PROFILES = 50
MAX_PUBLIC_PROFILES = 10
MAX_PUBLIC_BODY = 512 * 1024
TOKEN_PATTERN = re.compile(r"^[A-Za-z0-9_-]{43}$")
ID_PATTERN = r"[0-9a-f]{24}"
CSP = (
    "default-src 'none'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self' https:; "
    "form-action 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'; "
    "object-src 'none'"
)

STATIC_ROOT = ROOT / "dist"
if not (STATIC_ROOT / "index.html").exists() and (ROOT.parent / "dist" / "index.html").exists():
    STATIC_ROOT = ROOT.parent / "dist"

SCHEMA = """
CREATE TABLE IF NOT EXISTS profiles (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    config_json TEXT NOT NULL,
    cached_nodes_json TEXT NOT NULL DEFAULT '[]',
    userinfo TEXT NOT NULL DEFAULT '',
    cached_at TEXT NOT NULL DEFAULT '',
    updated TEXT NOT NULL,
    public_created INTEGER NOT NULL DEFAULT 0
);
"""


def hash_token(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc_epoch(iso_str):
    if not iso_str:
        return 0.0
    try:
        dt = datetime.datetime.strptime(iso_str, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
        return dt.timestamp()
    except ValueError:
        return 0.0


def normalize_base(url):
    p = urlsplit(url)
    if p.scheme != "https" or not p.netloc or p.username or p.password or p.query or p.fragment:
        raise ValueError("Set a verified HTTPS public base URL.")
    if not re.fullmatch(r"(?:/[A-Za-z0-9_-]+)*/?", p.path):
        raise ValueError("Invalid reverse proxy prefix.")
    return url.rstrip("/"), p.scheme + "://" + p.netloc


def build_links(base, token):
    root = f"{base}/s/{token}"
    return {
        "auto": root,
        "clash": f"{root}?target=clash",
        "singbox": f"{root}?target=singbox",
        "surge": f"{root}?target=surge",
        "shadowrocket": f"{root}?target=shadowrocket",
        "loon": f"{root}?target=loon",
        "qx": f"{root}?target=qx",
        "base64": f"{root}?target=base64",
        "uri": f"{root}?target=uri",
    }


def sanitize_profile_name(raw):
    name = str(raw or "").strip()
    if not name or len(name) > 80 or any(ord(c) < 32 or ord(c) == 127 for c in name):
        raise ValueError("配置名称无效（1-80 字符）")
    return name


def sanitize_options(raw_opts):
    opts = raw_opts if isinstance(raw_opts, dict) else {}
    rule_mode = str(opts.get("ruleMode") or "smart").lower()
    if rule_mode not in ("smart", "direct_cn", "global", "custom", "template"):
        rule_mode = "smart"
    try:
        refresh_interval = int(opts.get("refreshInterval") or 1800)
    except (TypeError, ValueError):
        refresh_interval = 1800
    refresh_interval = max(300, min(86400 * 7, refresh_interval))

    return {
        "groupName": str(opts.get("groupName") or DEFAULT_GROUP).strip()[:64] or DEFAULT_GROUP,
        "ruleMode": rule_mode,
        "customRules": str(opts.get("customRules") or "")[:65536],
        "customTemplate": str(opts.get("customTemplate") or "")[:262144],
        "blockAds": bool(opts.get("blockAds", False)),
        "enableDns": bool(opts.get("enableDns", True)),
        "include": str(opts.get("include") or "")[:500],
        "exclude": str(opts.get("exclude") or "")[:500],
        "dedupe": bool(opts.get("dedupe", True)),
        "addEmoji": bool(opts.get("addEmoji", False)),
        "forceUdp": opts.get("forceUdp") if isinstance(opts.get("forceUdp"), bool) else None,
        "skipCertVerify": opts.get("skipCertVerify") if isinstance(opts.get("skipCertVerify"), bool) else None,
        "refreshInterval": refresh_interval,
    }


class Store:
    def __init__(self, path):
        self.path = str(path)
        self.lock = threading.Lock()
        with contextlib.closing(self.connect()) as con:
            self._init_or_migrate(con)
            con.commit()
        os.chmod(self.path, 0o600)

    def connect(self):
        conn = sqlite3.connect(self.path, timeout=5)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA secure_delete=ON")
        return conn

    def _init_or_migrate(self, con):
        con.execute(SCHEMA)
        cols = {row["name"] for row in con.execute("PRAGMA table_info(profiles)")}
        if "config_json" not in cols and "yaml" in cols:
            # In-place transparent migration from v1 schema
            old_rows = list(con.execute("SELECT id, name, token_hash, yaml, updated FROM profiles"))
            con.execute("ALTER TABLE profiles RENAME TO profiles_v1_backup")
            con.execute(SCHEMA)
            for r in old_rows:
                yaml_text = r["yaml"].decode("utf-8", errors="replace") if isinstance(r["yaml"], (bytes, bytearray)) else str(r["yaml"])
                nodes = []
                try:
                    nodes = parse_source(yaml_text)["nodes"]
                except Exception:
                    pass
                cfg = {"sources": [], "inlineContent": "", "options": sanitize_options({}), "legacyYaml": yaml_text}
                con.execute(
                    "INSERT INTO profiles (id, name, token_hash, config_json, cached_nodes_json, userinfo, cached_at, updated) VALUES (?,?,?,?,?,?,?,?)",
                    (r["id"], r["name"], r["token_hash"], json.dumps(cfg, ensure_ascii=False), json.dumps(nodes, ensure_ascii=False), "", r["updated"], r["updated"]),
                )
            con.execute("DROP TABLE profiles_v1_backup")
        if "public_created" not in {row["name"] for row in con.execute("PRAGMA table_info(profiles)")}:
            con.execute("ALTER TABLE profiles ADD COLUMN public_created INTEGER NOT NULL DEFAULT 0")

    def list(self):
        with contextlib.closing(self.connect()) as con:
            rows = con.execute("SELECT id, name, config_json, cached_nodes_json, cached_at, updated FROM profiles ORDER BY updated DESC").fetchall()
            result = []
            for row in rows:
                cfg = json.loads(row["config_json"])
                nodes = json.loads(row["cached_nodes_json"])
                opts = cfg.get("options") or {}
                sources = cfg.get("sources") or []
                result.append({
                    "id": row["id"],
                    "name": row["name"],
                    "updated": row["updated"],
                    "cachedAt": row["cached_at"],
                    "sourceCount": len(sources),
                    "hasUpstream": bool(sources),
                    "nodeCount": len(nodes),
                    "ruleMode": opts.get("ruleMode", "smart"),
                    "legacy": bool(cfg.get("legacyYaml")) and not sources and not cfg.get("inlineContent"),
                })
            return result

    def get_by_id(self, ident):
        with contextlib.closing(self.connect()) as con:
            row = con.execute("SELECT id, name, config_json, cached_nodes_json, userinfo, cached_at, updated FROM profiles WHERE id=?", (ident,)).fetchone()
            return dict(row) if row else None

    def get_by_token(self, token):
        with contextlib.closing(self.connect()) as con:
            row = con.execute(
                "SELECT id, name, config_json, cached_nodes_json, userinfo, cached_at, updated FROM profiles WHERE token_hash=?",
                (hash_token(token),),
            ).fetchone()
            return dict(row) if row else None

    def create(self, name, config_obj, nodes, userinfo="", public=False):
        with self.lock, contextlib.closing(self.connect()) as con:
            if con.execute("SELECT count(*) FROM profiles WHERE public_created=0").fetchone()[0] >= MAX_PROFILES and not public:
                raise OverflowError()
            if public and con.execute("SELECT count(*) FROM profiles WHERE public_created=1").fetchone()[0] >= MAX_PUBLIC_PROFILES:
                raise OverflowError()
            ident, token = secrets.token_hex(12), secrets.token_urlsafe(32)
            now = utc_now()
            con.execute(
                "INSERT INTO profiles (id, name, token_hash, config_json, cached_nodes_json, userinfo, cached_at, updated, public_created) VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    ident,
                    name,
                    hash_token(token),
                    json.dumps(config_obj, ensure_ascii=False),
                    json.dumps(nodes, ensure_ascii=False),
                    userinfo or "",
                    now if nodes else "",
                    now,
                    int(public),
                ),
            )
            con.commit()
            return ident, token

    def replace(self, ident, name, config_obj, nodes, userinfo=""):
        with self.lock, contextlib.closing(self.connect()) as con:
            now = utc_now()
            cur = con.execute(
                "UPDATE profiles SET name=?, config_json=?, cached_nodes_json=?, userinfo=?, cached_at=?, updated=? WHERE id=?",
                (
                    name,
                    json.dumps(config_obj, ensure_ascii=False),
                    json.dumps(nodes, ensure_ascii=False),
                    userinfo or "",
                    now if nodes else "",
                    now,
                    ident,
                ),
            )
            con.commit()
            return bool(cur.rowcount)

    def update_cache(self, ident, nodes, userinfo=""):
        with self.lock, contextlib.closing(self.connect()) as con:
            now = utc_now()
            con.execute(
                "UPDATE profiles SET cached_nodes_json=?, userinfo=?, cached_at=? WHERE id=?",
                (json.dumps(nodes, ensure_ascii=False), userinfo or "", now, ident),
            )
            con.commit()

    def rotate(self, ident):
        with self.lock, contextlib.closing(self.connect()) as con:
            token = secrets.token_urlsafe(32)
            cur = con.execute("UPDATE profiles SET token_hash=?, updated=? WHERE id=?", (hash_token(token), utc_now(), ident))
            con.commit()
            return token if cur.rowcount else None

    def delete(self, ident):
        with self.lock, contextlib.closing(self.connect()) as con:
            cur = con.execute("DELETE FROM profiles WHERE id=?", (ident,))
            con.commit()
            return bool(cur.rowcount)


def collect_nodes(sources, inline_content, options, fetcher=fetch_upstream):
    """Fetch upstream URLs (safely) + parse inline content -> normalized, filtered IR nodes."""
    raw_texts = []
    total_bytes = 0
    deadline = time.monotonic() + 30
    warnings = []
    userinfo = ""

    for idx, url in enumerate(sources or []):
        if time.monotonic() >= deadline:
            warnings.append("上游拉取总时限已达")
            break
        try:
            body, uinfo = fetcher(url)
            total_bytes += len(body.encode("utf-8"))
            if total_bytes > 2 * MAX_BYTES:
                warnings.append("订阅总数据量超过限制")
                break
            raw_texts.append(body)
            if uinfo and not userinfo:
                userinfo = uinfo
        except FetchError as exc:
            warnings.append(f"上游订阅 {idx + 1} 拉取失败：{exc}")

    if inline_content and inline_content.strip():
        if total_bytes + len(inline_content.encode("utf-8")) <= 2 * MAX_BYTES:
            raw_texts.append(inline_content)
        else:
            warnings.append("订阅总数据量超过限制")

    all_nodes = []
    issues = []
    for idx, text in enumerate(raw_texts):
        try:
            parsed = parse_source(text)
            all_nodes.extend(parsed["nodes"])
            for msg in parsed["issues"][:20]:
                issues.append(f"来源 {idx + 1}：{msg}" if len(raw_texts) > 1 else msg)
        except ConvertError as exc:
            warnings.append(f"来源 {idx + 1} 解析失败：{exc}")

    if len(all_nodes) > MAX_NODES:
        all_nodes = all_nodes[:MAX_NODES]
        warnings.append(f"节点总数超过 {MAX_NODES}，已截断")

    processed = process_nodes(
        all_nodes,
        include=options.get("include", ""),
        exclude=options.get("exclude", ""),
        dedupe=options.get("dedupe", True),
        add_emoji=options.get("addEmoji", False),
        force_udp=options.get("forceUdp"),
        skip_cert_verify=options.get("skipCertVerify"),
    )
    return processed["nodes"], userinfo, issues, warnings, processed["duplicates"], processed["filteredOut"]


class BoundedServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    request_queue_size = 24
    allow_reuse_address = True
    slots = None

    def __init__(self, addr, handler, store, admin, base, fetcher=None):
        if addr[0] != "127.0.0.1":
            raise ValueError("Loopback bind required.")
        self.store = store
        self.admin = admin.encode("ascii")
        self.base, self.origin = normalize_base(base)
        self.fetcher = fetcher or fetch_upstream
        self.slots = threading.BoundedSemaphore(4)
        self.refresh_lock = threading.Lock()
        self.refresh_attempts = {}
        self.public_create_lock = threading.Lock()
        self.public_create_times = []
        super().__init__(addr, handler)

    def process_request(self, request, address):
        if not self.slots.acquire(False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()

    def get_request(self):
        request, addr = super().get_request()
        request.settimeout(20)
        return request, addr

    def handle_error(self, request, client_address):
        # Never log request URLs, headers, credentials, or bodies.
        return


class Handler(BaseHTTPRequestHandler):
    server_version = "VanyuSubscriptionConverter"
    sys_version = ""
    protocol_version = "HTTP/1.0"

    def log_message(self, fmt, *args):
        return

    def send_bytes(self, status, body, typ="application/json; charset=utf-8", headers=None):
        self.send_response(status)
        self.send_header("Content-Type", typ)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "private, no-store, max-age=0")
        self.send_header("Pragma", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Robots-Tag", "noindex, nofollow, noarchive")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Connection", "close")
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def reply(self, status, value):
        self.send_bytes(status, json.dumps(value, ensure_ascii=False).encode("utf-8"))

    def error(self, status, detail=None):
        defaults = {
            400: "Invalid request",
            401: "Unauthorized",
            403: "Forbidden",
            404: "Not found",
            405: "Method not allowed",
            413: "Too large",
            415: "Unsupported content type",
            429: "Profile quota reached",
            500: "Server error",
            502: "Upstream fetch failed",
        }
        self.reply(status, {"error": detail or defaults.get(status, "Request failed")})

    def authorized(self):
        origin = self.headers.get("Origin")
        if origin is not None and origin != self.server.origin:
            self.error(403)
            return False
        token = self.headers.get("Authorization", "").encode("utf-8")
        if not hmac.compare_digest(token, b"Bearer " + self.server.admin):
            self.error(401)
            return False
        return True

    def read_json_body(self, limit=MAX_BODY):
        if self.headers.get("Transfer-Encoding"):
            self.error(400)
            return None
        if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
            self.error(415)
            return None
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self.error(400)
            return None
        if length < 1 or length > limit:
            self.error(413)
            return None
        try:
            data = json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeError, socket.timeout):
            self.error(400)
            return None
        if not isinstance(data, dict):
            self.error(400)
            return None
        return data

    def validate_source(self, url):
        parsed, port = validate_upstream_url(url)
        own = urlsplit(self.server.base)
        if parsed.hostname == own.hostname and port == (own.port or 443):
            raise ValueError("请使用原始机场或 3x-ui 订阅地址，不要再次输入本转换器生成的链接")
        return parsed, port

    def parse_profile_payload(self, data):
        name = sanitize_profile_name(data.get("name"))

        # Legacy payload: {"name": "...", "yaml": "..."}
        if "yaml" in data and "sources" not in data and "inlineContent" not in data:
            yaml_text = data.get("yaml")
            if not isinstance(yaml_text, str) or not yaml_text.strip() or "\x00" in yaml_text:
                raise ValueError("YAML 内容为空或无效")
            if len(yaml_text.encode("utf-8")) > MAX_CONFIG:
                raise MemoryError()
            options = sanitize_options(data.get("options"))
            nodes = []
            try:
                parsed = parse_source(yaml_text)
                nodes = process_nodes(parsed["nodes"])["nodes"]
            except Exception:
                pass
            cfg = {"sources": [], "inlineContent": "", "options": options, "legacyYaml": yaml_text}
            return name, cfg, nodes, "", [], []

        raw_sources = data.get("sources") or []
        if not isinstance(raw_sources, list) or len(raw_sources) > MAX_SOURCES:
            raise ValueError(f"订阅链接数量不能超过 {MAX_SOURCES} 个")
        sources = []
        seen = set()
        for item in raw_sources:
            u = str(item or "").strip()
            if not u:
                continue
            self.validate_source(u)
            if u not in seen:
                seen.add(u)
                sources.append(u)

        inline_content = str(data.get("inlineContent") or "")
        if "\x00" in inline_content:
            raise ValueError("内联内容含非法空字节")
        if len(inline_content.encode("utf-8")) > MAX_CONFIG:
            raise MemoryError()

        if not sources and not inline_content.strip():
            raise ValueError("请至少提供一个上游订阅链接或内联节点内容")

        options = sanitize_options(data.get("options"))
        nodes, userinfo, issues, warnings, _dups, _filt = collect_nodes(
            sources, inline_content, options, fetcher=self.server.fetcher
        )
        if not nodes:
            detail = warnings[0] if warnings else (issues[0] if issues else "未能解析出任何有效节点")
            raise ValueError(detail)

        cfg = {"sources": sources, "inlineContent": inline_content, "options": options, "legacyYaml": None}
        return name, cfg, nodes, userinfo, issues, warnings

    def static(self, path, typ):
        try:
            data = path.read_bytes()
        except OSError:
            self.error(404)
            return
        self.send_bytes(200, data, typ)

    def serve_subscription(self, token, ext_hint=None, query_params=None):
        row = self.server.store.get_by_token(token)
        if not row:
            self.error(404)
            return

        cfg = json.loads(row["config_json"])
        options = sanitize_options(cfg.get("options"))
        sources = cfg.get("sources") or []
        inline_content = cfg.get("inlineContent") or ""
        legacy_yaml = cfg.get("legacyYaml")

        q = query_params or {}
        raw_target = (q.get("target") or [""])[0]
        # A reader credential is not permission to bypass TTL; authenticated manager has a refresh endpoint.

        if raw_target:
            target_id = normalize_target(raw_target)
            if not target_id:
                self.error(400, f"不支持的目标客户端：{raw_target}")
                return
        elif ext_hint:
            target_id = normalize_target(ext_hint) or detect_target_from_ua(self.headers.get("User-Agent", ""))
        else:
            target_id = detect_target_from_ua(self.headers.get("User-Agent", ""))

        nodes = json.loads(row["cached_nodes_json"] or "[]")
        userinfo = row["userinfo"] or ""

        # Respect refresh TTL, serialize public refreshes, and preserve last complete cache on partial failure.
        if sources and self.command == "GET":
            age = time.time() - parse_utc_epoch(row["cached_at"])
            if (not nodes or age >= options["refreshInterval"]) and self.server.refresh_lock.acquire(False):
                try:
                    now = time.monotonic()
                    attempts = self.server.refresh_attempts
                    for ident, attempted in list(attempts.items()):
                        if now - attempted >= 300:
                            attempts.pop(ident, None)
                    if row["id"] not in attempts:
                        current = self.server.store.get_by_id(row["id"])
                        if current and current["config_json"] == row["config_json"]:
                            current_age = time.time() - parse_utc_epoch(current["cached_at"])
                            if current["cached_at"] != row["cached_at"]:
                                nodes = json.loads(current["cached_nodes_json"] or "[]")
                                userinfo = current["userinfo"] or userinfo
                            if not nodes or current_age >= options["refreshInterval"]:
                                attempts[row["id"]] = now
                                fresh_nodes, fresh_uinfo, issues, warns, _d, _f = collect_nodes(
                                    sources, inline_content, options, fetcher=self.server.fetcher
                                )
                                latest = self.server.store.get_by_id(row["id"])
                                if fresh_nodes and not warns and not issues and latest and latest["config_json"] == row["config_json"]:
                                    nodes = fresh_nodes
                                    userinfo = fresh_uinfo or userinfo
                                    self.server.store.update_cache(row["id"], nodes, userinfo)
                finally:
                    self.server.refresh_lock.release()

        # Serve legacy raw YAML verbatim when requested as clash and no parsed nodes exist (e.g. proxy-provider YAML)
        if legacy_yaml and target_id == "clash" and not sources and not inline_content:
            content = legacy_yaml
        else:
            if not nodes:
                self.error(502, "当前配置无可用节点")
                return
            render_opts = dict(options)
            render_opts["selfUrl"] = f"{self.server.base}/s/{token}?target={target_id}"
            try:
                rendered = generate_target(target_id, nodes, render_opts)
            except ConvertError as exc:
                self.error(400, str(exc))
                return
            content = rendered["content"]

        tinfo = TARGETS[target_id]
        safe_fn = quote(f"{row['name']}.{tinfo['ext']}", safe="")
        hours = max(1, round(options["refreshInterval"] / 3600))
        extra_headers = {
            "Content-Disposition": f"attachment; filename=\"profile.{tinfo['ext']}\"; filename*=UTF-8''{safe_fn}",
            "profile-update-interval": str(hours),
            "profile-title": "base64:" + base64.b64encode(row["name"].encode("utf-8")).decode("ascii"),
        }
        if userinfo:
            extra_headers["subscription-userinfo"] = userinfo
        self.send_bytes(200, content.encode("utf-8"), tinfo["mime"], headers=extra_headers)

    def dispatch(self):
        parsed = urlsplit(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query, keep_blank_values=False)
        method = self.command

        if method in ("GET", "HEAD"):
            if path in ("/healthz", "/api/healthz"):
                self.reply(200, {"ok": True})
                return
            if path == "/api/info":
                self.reply(200, {"hosted": True, "targets": list(TARGETS.keys()), "maxProfiles": MAX_PROFILES})
                return
            if path in ("/", "/index.html"):
                self.static(STATIC_ROOT / "index.html", "text/html; charset=utf-8")
                return
            if path == "/admin.html":
                self.static(STATIC_ROOT / "admin.html", "text/html; charset=utf-8")
                return
            if path in ("/admin", "/admin/"):
                self.send_bytes(302, b"", headers={"Location": self.server.base + "/admin.html"})
                return
            if path in ("/convert", "/convert/"):
                self.send_bytes(302, b"", headers={"Location": self.server.base + "/"})
                return
            asset_match = re.fullmatch(r"/(?:convert/)?assets/([A-Za-z0-9_.-]+\.(js|css|svg|png|woff2))", path)
            if asset_match:
                ext = asset_match.group(2)
                mime_map = {
                    "js": "text/javascript; charset=utf-8",
                    "css": "text/css; charset=utf-8",
                    "svg": "image/svg+xml",
                    "png": "image/png",
                    "woff2": "font/woff2",
                }
                self.static(STATIC_ROOT / "assets" / asset_match.group(1), mime_map[ext])
                return

            # Multi-client subscription routes:
            # /s/<token>
            # /s/<token>.yaml | .json | .conf | .txt
            # /s/<token>/<target>.<ext>
            sub_match = re.fullmatch(r"/s/([A-Za-z0-9_-]{43})(?:\.(yaml|json|conf|txt)|/([a-z0-9_-]+)(?:\.[a-z0-9]+)?)?", path)
            if sub_match:
                token = sub_match.group(1)
                ext_hint = sub_match.group(3) or sub_match.group(2)
                self.serve_subscription(token, ext_hint=ext_hint, query_params=qs)
                return

        if path == "/api/public/profiles":
            if method != "POST":
                self.error(405)
                return
            if self.headers.get("Origin") != self.server.origin:
                self.error(403)
                return
            # Global, not spoofable per-IP quota (the origin is behind a tunnel).
            # Only one anonymous creation may fetch upstream subscriptions at a time.
            if not self.server.public_create_lock.acquire(False):
                self.error(429, "公开创建服务繁忙，请稍后重试")
                return
            try:
                now = time.monotonic()
                self.server.public_create_times = [t for t in self.server.public_create_times if now - t < 60]
                if len(self.server.public_create_times) >= 2:
                    self.error(429, "公开创建频率受限，请一分钟后重试")
                    return
                self.server.public_create_times.append(now)
                with contextlib.closing(self.server.store.connect()) as con:
                    if con.execute("SELECT count(*) FROM profiles WHERE public_created=1").fetchone()[0] >= MAX_PUBLIC_PROFILES:
                        self.error(429, "公开托管配额已满，可继续使用本地转换")
                        return
                data = self.read_json_body(MAX_PUBLIC_BODY)
                if data is None:
                    return
                if "yaml" in data or not isinstance(data.get("sources", []), list) or len(data.get("sources", [])) > 3:
                    self.error(400, "公开托管每份最多支持三个上游订阅源")
                    return
                try:
                    name, cfg, nodes, userinfo, issues, warnings = self.parse_profile_payload(data)
                    if len(nodes) > 500:
                        raise ValueError("公开托管每份最多支持 500 个节点")
                    _, token = self.server.store.create(name, cfg, nodes, userinfo, public=True)
                except MemoryError:
                    self.error(413)
                    return
                except OverflowError:
                    self.error(429, "公开托管配额已满")
                    return
                except (ValueError, FetchError, ConvertError) as exc:
                    self.error(400, str(exc))
                    return
                self.reply(201, {"links": build_links(self.server.base, token), "stats": summarize_nodes(nodes), "warnings": warnings})
            finally:
                self.server.public_create_lock.release()
            return

        if path.startswith("/api/"):
            if not self.authorized():
                return

            if path == "/api/convert":
                if method != "POST":
                    self.error(405)
                    return
                data = self.read_json_body()
                if data is None:
                    return
                try:
                    raw_sources = data.get("sources") or []
                    if not isinstance(raw_sources, list) or len(raw_sources) > MAX_SOURCES:
                        raise ValueError(f"订阅链接最多 {MAX_SOURCES} 个")
                    sources = []
                    for item in raw_sources:
                        u = str(item or "").strip()
                        if u:
                            self.validate_source(u)
                            sources.append(u)
                    inline_content = str(data.get("inlineContent") or "")
                    options = sanitize_options(data.get("options"))
                    target_id = normalize_target(data.get("target") or "clash")
                    if not target_id:
                        raise ValueError("不支持的目标客户端")
                    nodes, userinfo, issues, fetch_warns, dups, filt = collect_nodes(
                        sources, inline_content, options, fetcher=self.server.fetcher
                    )
                    if not nodes:
                        raise ValueError(fetch_warns[0] if fetch_warns else (issues[0] if issues else "未能解析出任何有效节点"))
                    rendered = generate_target(target_id, nodes, options)
                    stats = summarize_nodes(nodes)
                    stats.update({"exported": rendered["nodeCount"], "duplicates": dups, "filteredOut": filt})
                    self.reply(200, {
                        "target": TARGETS[target_id],
                        "content": rendered["content"],
                        "stats": stats,
                        "issues": issues,
                        "warnings": fetch_warns + rendered["warnings"],
                        "userinfo": userinfo,
                    })
                except (ValueError, FetchError, ConvertError) as exc:
                    self.error(400, str(exc))
                return

            if path == "/api/profiles":
                if method == "GET":
                    self.reply(200, {"profiles": self.server.store.list(), "publicBase": self.server.base})
                    return
                if method == "POST":
                    data = self.read_json_body()
                    if data is None:
                        return
                    try:
                        name, cfg, nodes, userinfo, issues, warnings = self.parse_profile_payload(data)
                    except MemoryError:
                        self.error(413)
                        return
                    except (ValueError, FetchError, ConvertError) as exc:
                        self.error(400, str(exc))
                        return
                    try:
                        ident, token = self.server.store.create(name, cfg, nodes, userinfo)
                    except OverflowError:
                        self.error(429)
                        return
                    links = build_links(self.server.base, token)
                    self.reply(201, {
                        "id": ident,
                        "url": links["auto"],
                        "links": links,
                        "stats": summarize_nodes(nodes),
                        "issues": issues,
                        "warnings": warnings,
                    })
                    return
                self.error(405)
                return

            match = re.fullmatch(r"/api/profiles/(" + ID_PATTERN + r")(/(rotate|refresh))?", path)
            if match:
                ident = match.group(1)
                action = match.group(3)
                if action == "rotate" and method == "POST":
                    token = self.server.store.rotate(ident)
                    if token is None:
                        self.error(404)
                    else:
                        links = build_links(self.server.base, token)
                        self.reply(200, {"url": links["auto"], "links": links})
                    return
                if action == "refresh" and method == "POST":
                    row = self.server.store.get_by_id(ident)
                    if not row:
                        self.error(404)
                        return
                    cfg = json.loads(row["config_json"])
                    options = sanitize_options(cfg.get("options"))
                    nodes, userinfo, issues, warnings, _d, _f = collect_nodes(
                        cfg.get("sources") or [], cfg.get("inlineContent") or "", options, fetcher=self.server.fetcher
                    )
                    if not nodes or warnings or issues:
                        self.error(502, "刷新未完整成功，已保留上次有效缓存")
                        return
                    self.server.store.update_cache(ident, nodes, userinfo)
                    self.reply(200, {"ok": True, "stats": summarize_nodes(nodes), "issues": issues, "warnings": warnings})
                    return
                if not action and method == "GET":
                    row = self.server.store.get_by_id(ident)
                    if not row:
                        self.error(404)
                        return
                    cfg = json.loads(row["config_json"])
                    nodes = json.loads(row["cached_nodes_json"] or "[]")
                    self.reply(200, {
                        "id": row["id"],
                        "name": row["name"],
                        "sources": cfg.get("sources") or [],
                        "inlineContent": cfg.get("inlineContent") or "",
                        "options": cfg.get("options") or {},
                        "legacyYaml": cfg.get("legacyYaml"),
                        "stats": summarize_nodes(nodes),
                        "updated": row["updated"],
                        "cachedAt": row["cached_at"],
                        "userinfo": row["userinfo"],
                    })
                    return
                if not action and method == "PUT":
                    data = self.read_json_body()
                    if data is None:
                        return
                    try:
                        name, cfg, nodes, userinfo, issues, warnings = self.parse_profile_payload(data)
                    except MemoryError:
                        self.error(413)
                        return
                    except (ValueError, FetchError, ConvertError) as exc:
                        self.error(400, str(exc))
                        return
                    if self.server.store.replace(ident, name, cfg, nodes, userinfo):
                        self.reply(200, {"ok": True, "stats": summarize_nodes(nodes), "issues": issues, "warnings": warnings})
                    else:
                        self.error(404)
                    return
                if not action and method == "DELETE":
                    if self.server.store.delete(ident):
                        self.reply(200, {"ok": True})
                    else:
                        self.error(404)
                    return
                self.error(405)
                return

            self.error(404)
            return

        self.error(404)

    def safe_dispatch(self):
        try:
            self.dispatch()
        except (BrokenPipeError, ConnectionError, socket.timeout):
            return
        except Exception:
            try:
                self.error(500)
            except Exception:
                return

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = safe_dispatch


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description="Vanyu universal subscription converter server")
    parser.add_argument("--port", type=int, default=27891)
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--token-file", required=True)
    parser.add_argument("--public-base", required=True)
    args = parser.parse_args()

    admin = Path(args.token_file).read_text(encoding="utf-8").strip()
    if not TOKEN_PATTERN.fullmatch(admin):
        raise ValueError("Administrator token must be a random 32-byte URL-safe token.")
    state = Path(args.state_dir)
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    if state.stat().st_mode & 0o077:
        raise ValueError("State directory permissions are too broad.")

    server = BoundedServer(("127.0.0.1", args.port), Handler, Store(state / "profiles.sqlite"), admin, args.public_base)
    server.serve_forever(poll_interval=0.5)


if __name__ == "__main__":
    main()
