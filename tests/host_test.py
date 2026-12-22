"""Comprehensive tests for Python converter, YAML parser, SSRF fetcher, and multi-client HTTP server."""

import base64
import gzip
import zlib
import http.client
import json
import secrets
import socket
import sqlite3
import sys
import tempfile
import threading
import unittest
from pathlib import Path

SERVER_DIR = Path(__file__).resolve().parents[1] / "server"
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

import app as host
import converter
import fetcher
import simple_yaml

SAMPLE_URIS = "\n".join([
    "vless://00000000-0000-4000-8000-000000000001@us.example.invalid:443?type=tcp&security=reality&flow=xtls-rprx-vision&sni=www.example.invalid&fp=chrome&pbk=DEMO_PBK&sid=ab12&encryption=none#🇺🇸 美国 01",
    "hysteria2://demo-pass@jp.example.invalid:443?sni=jp.example.invalid&alpn=h3&security=tls#🇯🇵 日本 01",
    "trojan://demo-pass@hk.example.invalid:443?sni=hk.example.invalid&type=ws&path=%2Fws&host=hk.example.invalid#🇭🇰 香港 01",
    "vmess://" + base64.b64encode(json.dumps({
        "v": "2", "ps": "🇹🇼 台湾 01", "add": "tw.example.invalid", "port": "443",
        "id": "00000000-0000-4000-8000-000000000002", "aid": "0", "scy": "auto",
        "net": "ws", "type": "none", "host": "tw.example.invalid", "path": "/vmess", "tls": "tls",
    }).encode()).decode(),
    "ss://" + base64.b64encode(b"aes-256-gcm:demo-ss-pass").decode() + "@sg.example.invalid:8388#🇸🇬 新加坡 01",
    "tuic://00000000-0000-4000-8000-000000000003:demo-tuic@eu.example.invalid:443?sni=eu.example.invalid#🇩🇪 德国 01",
])

LEGACY_YAML = "proxies:\n  - {name: HK Legacy, type: trojan, server: hk.example.invalid, port: 443, password: demo}\nproxy-groups:\n  - name: 节点选择\n    type: select\n    proxies: [HK Legacy]\nrules:\n  - MATCH,节点选择\n"


class TestFetcherSSRF(unittest.TestCase):
    def test_blocks_non_public_ips(self):
        for bad_ip in ("127.0.0.1", "10.0.0.1", "172.16.5.4", "192.168.1.1", "169.254.169.254", "100.64.0.5", "::1", "fc00::1", "fe80::1", "::ffff:127.0.0.1"):
            with self.assertRaises(fetcher.FetchError):
                fetcher.validate_public_ip(bad_ip)
        self.assertEqual(fetcher.validate_public_ip("1.1.1.1"), "1.1.1.1")
        self.assertEqual(fetcher.validate_public_ip("2606:4700:4700::1111"), "2606:4700:4700::1111")

    def test_bounded_decompression(self):
        data = b"demo subscriptions"
        self.assertEqual(fetcher._decode_body(gzip.compress(data), "gzip", 64), data.decode())
        self.assertEqual(fetcher._decode_body(zlib.compress(data), "deflate", 64), data.decode())
        for enc, compressed in (("gzip", gzip.compress(b"A"*65536)), ("deflate", zlib.compress(b"A"*65536))):
            with self.assertRaises(fetcher.FetchError):
                fetcher._decode_body(compressed, enc, 1024)
        for bad_ip in ("64:ff9b::a00:1", "2002:7f00:1::", "2001::1"):
            with self.assertRaises(fetcher.FetchError):
                fetcher.validate_public_ip(bad_ip)

    def test_blocks_bad_schemes_and_private_resolution(self):
        with self.assertRaises(fetcher.FetchError):
            fetcher.validate_upstream_url("http://example.invalid/sub")
        with self.assertRaises(fetcher.FetchError):
            fetcher.validate_upstream_url("https://user:pass@example.invalid/sub")
        fake_resolver = lambda h, p, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", p))]
        with self.assertRaises(fetcher.FetchError):
            fetcher.resolve_public_ips("metadata.example.invalid", 443, resolver=fake_resolver)


class TestPythonConverter(unittest.TestCase):
    def test_subscription_urls_are_not_http_proxies(self):
        for url in ("https://demo.example.invalid/sub?token=DEMO", "http://demo.example.invalid/api"):
            with self.assertRaisesRegex(converter.ConvertError, "原始订阅链接"):
                converter.parse_uri(url)
            self.assertEqual(converter.parse_source(url)["nodes"], [])
        self.assertEqual(converter.parse_uri("https://proxy.example.invalid:443#demo")["type"], "http")

    def test_all_targets_and_roundtrips(self):
        parsed = converter.parse_source(SAMPLE_URIS)
        self.assertEqual(len(parsed["nodes"]), 6)

        for tid in converter.TARGETS:
            out = converter.generate_target(tid, parsed["nodes"], {"ruleMode": "smart", "blockAds": True, "selfUrl": "https://own.example.invalid/s/tok?target=" + tid})
            self.assertGreater(out["nodeCount"], 0)
            reparsed = converter.parse_source(out["content"])
            self.assertEqual(len(reparsed["nodes"]), out["nodeCount"], f"roundtrip failed for {tid}")

    def test_ua_detection(self):
        self.assertEqual(converter.detect_target_from_ua("clash-verge/v2.0.0"), "clash")
        self.assertEqual(converter.detect_target_from_ua("SFI/1.11.0 (sing-box)"), "singbox")
        self.assertEqual(converter.detect_target_from_ua("Surge iOS/3200"), "surge")
        self.assertEqual(converter.detect_target_from_ua("Shadowrocket/2100 CFNetwork"), "shadowrocket")
        self.assertEqual(converter.detect_target_from_ua("Loon/612 CFNetwork"), "loon")
        self.assertEqual(converter.detect_target_from_ua("Quantumult%20X/1.4.0"), "qx")
        self.assertEqual(converter.detect_target_from_ua("v2rayN/7.0"), "base64")
        self.assertEqual(converter.detect_target_from_ua("curl/8.5"), "clash")

    def test_yaml_roundtrip(self):
        parsed = converter.parse_source(SAMPLE_URIS)
        clash = converter.generate_target("clash", parsed["nodes"], {"ruleMode": "smart", "enableDns": True})
        doc = simple_yaml.load_yaml(clash["content"])
        self.assertEqual(len(doc["proxies"]), 6)
        self.assertTrue(doc["dns"]["enable"])
        for g in doc["proxy-groups"]:
            self.assertTrue(len(g["proxies"]) > 0)


class TestMultiClientHost(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.upstream_calls = 0

        def fake_fetcher(url):
            self.upstream_calls += 1
            if "fail.example.invalid" in url:
                raise fetcher.FetchError("Simulated upstream outage")
            return SAMPLE_URIS, "upload=100; download=200; total=10000; expire=1900000000"

        self.store = host.Store(Path(self.tmp.name) / "db.sqlite")
        self.server = host.BoundedServer(
            ("127.0.0.1", 0),
            host.Handler,
            self.store,
            secrets.token_urlsafe(32),
            "https://own.example.invalid/private-subs",
            fetcher=fake_fetcher,
        )
        self.admin = self.server.admin.decode()
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.tmp.cleanup()

    def req(self, method, path, auth=False, obj=None, headers=None):
        hdr = dict(headers or {})
        if auth:
            hdr["Authorization"] = "Bearer " + self.admin
        body = None
        if obj is not None:
            body = json.dumps(obj).encode("utf-8")
            hdr["Content-Type"] = "application/json"
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        try:
            conn.request(method, path, body=body, headers=hdr)
            r = conn.getresponse()
            return r.status, r.read(), {k.lower(): v for k, v in r.getheaders()}
        finally:
            conn.close()

    def test_wrong_inline_and_self_source_rejected(self):
        headers = {"Origin": self.server.origin}
        wrong_inline = {"name": "bad", "inlineContent": "https://example.invalid/sub?token=DEMO", "sources": []}
        status, body, _ = self.req("POST", "/api/public/profiles", obj=wrong_inline, headers=headers)
        self.assertEqual(status, 400)
        self.assertIn("原始订阅链接", json.loads(body)["error"])
        self.server.public_create_times.clear()
        self_source = {"name": "bad", "sources": [self.server.base + "/s/" + "a"*43]}
        status, body, _ = self.req("POST", "/api/public/profiles", obj=self_source, headers=headers)
        self.assertEqual(status, 400)
        self.assertIn("原始机场", json.loads(body)["error"])
        self.assertEqual(len(self.store.list()), 0)

    def test_public_creation_isolated_from_admin(self):
        if (host.STATIC_ROOT / "admin.html").exists():
            status, page, _ = self.req("GET", "/")
            self.assertEqual(status, 200)
            self.assertNotIn(b'id="tab-links"', page)
            self.assertNotIn(b'id="admin-token"', page)
            status, page, _ = self.req("GET", "/admin.html")
            self.assertEqual(status, 200)
            self.assertIn(b'id="admin-token"', page)
        self.assertEqual(self.req("GET", "/api/profiles")[0], 401)
        data = {"name": "Public demo", "inlineContent": SAMPLE_URIS, "sources": []}
        self.assertEqual(self.req("POST", "/api/public/profiles", obj=data)[0], 403)
        self.assertEqual(self.req("GET", "/api/public/profiles")[0], 405)
        headers = {"Origin": self.server.origin}
        status, body, _ = self.req("POST", "/api/public/profiles", obj=data, headers=headers)
        self.assertEqual(status, 201)
        links = json.loads(body)["links"]
        token_path = "/" + links["clash"].split("/s/", 1)[1]
        status, content, _ = self.req("GET", "/s" + token_path)
        self.assertEqual(status, 200)
        self.assertEqual(len(simple_yaml.load_yaml(content.decode())["proxies"]), 6)
        self.assertEqual(self.req("GET", "/api/profiles")[0], 401)
        self.assertEqual(self.store.list()[0]["name"], "Public demo")
        self.assertEqual(self.req("POST", "/api/public/profiles", obj=data, headers=headers)[0], 201)
        self.assertEqual(self.req("POST", "/api/public/profiles", obj=data, headers=headers)[0], 429)
        for _ in range(host.MAX_PUBLIC_PROFILES - 2):
            self.store.create("Public quota", {}, [], public=True)
        self.server.public_create_times.clear()
        self.assertEqual(self.req("POST", "/api/public/profiles", obj=data, headers=headers)[0], 429)
        self.assertEqual(self.req("POST", "/api/profiles", auth=True, obj=data)[0], 201)

    def test_multi_client_subscription_lifecycle(self):
        self.assertEqual(self.req("GET", "/healthz")[0], 200)
        self.assertEqual(self.req("GET", "/api/info")[0], 200)
        self.assertEqual(self.req("GET", "/api/profiles")[0], 401)
        self.assertEqual(self.req("POST", "/api/profiles", True, {"name": "x", "inlineContent": SAMPLE_URIS}, {"Origin": "https://evil.invalid"})[0], 403)

        # Create multi-client profile with upstream URL
        st, body, _ = self.req("POST", "/api/profiles", True, {
            "name": "主力多端",
            "sources": ["https://upstream.example.invalid/sub"],
            "options": {"ruleMode": "smart", "enableDns": True, "refreshInterval": 1800},
        })
        self.assertEqual(st, 201)
        data = json.loads(body)
        ident = data["id"]
        links = data["links"]
        self.assertEqual(data["stats"]["count"], 6)
        base_path = links["auto"].split("/private-subs", 1)[1]

        # 1. Explicit target=clash
        st, body, hdr = self.req("GET", base_path + "?target=clash")
        self.assertEqual(st, 200)
        self.assertIn("yaml", hdr["content-type"])
        self.assertIn("upload=100", hdr["subscription-userinfo"])
        self.assertIn("no-store", hdr["cache-control"])
        self.assertEqual(hdr["referrer-policy"], "no-referrer")
        self.assertIn("proxies:", body.decode())
        self.assertIn("proxy-groups:", body.decode())
        self.assertIn("rules:", body.decode())

        # 2. Explicit target=singbox
        st, body, hdr = self.req("GET", base_path + "?target=singbox")
        self.assertEqual(st, 200)
        self.assertIn("json", hdr["content-type"])
        sb = json.loads(body.decode())
        self.assertIn("outbounds", sb)
        self.assertIn("route", sb)

        # 3. Explicit target=surge (contains #!MANAGED-CONFIG)
        st, body, _ = self.req("GET", base_path + "?target=surge")
        self.assertEqual(st, 200)
        self.assertIn("#!MANAGED-CONFIG https://own.example.invalid/private-subs", body.decode())
        self.assertIn("[Proxy Group]", body.decode())

        # 4. Explicit target=shadowrocket, loon, qx, base64
        for target_name, marker in (
            ("shadowrocket", "reality-base64-pubkey="),
            ("loon", "Hysteria2,"),
            ("qx", "[filter_local]"),
            ("base64", ""),
        ):
            st, body, _ = self.req("GET", f"{base_path}?target={target_name}")
            self.assertEqual(st, 200)
            if marker:
                self.assertIn(marker, body.decode())

        # 5. User-Agent auto-detection on bare /s/<token>
        st, body, hdr = self.req("GET", base_path, headers={"User-Agent": "SFI/1.11.0 sing-box"})
        self.assertEqual(st, 200)
        self.assertIn("json", hdr["content-type"])

        st, body, _ = self.req("GET", base_path, headers={"User-Agent": "Shadowrocket/2100"})
        self.assertEqual(st, 200)
        self.assertIn("[General]", body.decode())

        # 6. Backwards-compatible .yaml extension
        st, body, _ = self.req("GET", base_path + ".yaml")
        self.assertEqual(st, 200)
        self.assertIn("proxies:", body.decode())

        # 7. Server-side preview conversion API
        st, body, _ = self.req("POST", "/api/convert", True, {
            "target": "singbox",
            "sources": ["https://upstream.example.invalid/sub"],
            "options": {"ruleMode": "direct_cn"},
        })
        self.assertEqual(st, 200)
        conv = json.loads(body)
        self.assertEqual(conv["stats"]["exported"], 6)

        # 8. Profile detail fetch, update (keeps link), refresh, rotate, delete
        st, body, _ = self.req("GET", f"/api/profiles/{ident}", True)
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)["name"], "主力多端")

        st, _, _ = self.req("PUT", f"/api/profiles/{ident}", True, {
            "name": "主力多端 v2",
            "inlineContent": SAMPLE_URIS,
            "options": {"ruleMode": "global"},
        })
        self.assertEqual(st, 200)
        st, body, _ = self.req("GET", base_path + "?target=clash")
        self.assertEqual(st, 200)
        self.assertNotIn("GEOSITE,cn,DIRECT", body.decode())

        st, body, _ = self.req("POST", f"/api/profiles/{ident}/rotate", True)
        self.assertEqual(st, 200)
        new_base = json.loads(body)["links"]["auto"].split("/private-subs", 1)[1]
        self.assertEqual(self.req("GET", base_path)[0], 404)
        self.assertEqual(self.req("GET", new_base)[0], 200)

        # Verify raw token is never stored in sqlite DB
        raw_token = new_base.rsplit("/", 1)[1]
        self.assertNotIn(raw_token.encode(), Path(self.store.path).read_bytes())

        # Delete revokes immediately
        self.assertEqual(self.req("DELETE", f"/api/profiles/{ident}", True)[0], 200)
        self.assertEqual(self.req("GET", new_base)[0], 404)

    def test_read_link_cannot_bypass_refresh_ttl(self):
        st, body, _ = self.req("POST", "/api/profiles", True, {
            "name": "TTL", "sources": ["https://upstream.example.invalid/sub"],
            "options": {"refreshInterval": 1800}
        })
        self.assertEqual(st, 201)
        path = json.loads(body)["links"]["auto"].split("/private-subs", 1)[1]
        calls = self.upstream_calls
        self.assertEqual(self.req("GET", path + "?target=clash&refresh=1")[0], 200)
        self.assertEqual(self.req("HEAD", path + "?target=clash&refresh=1")[0], 200)
        self.assertEqual(self.upstream_calls, calls)

    def test_v1_database_migration_and_legacy_payload(self):
        # Create a v1 SQLite database and ensure Store migrates it cleanly
        v1_path = Path(self.tmp.name) / "v1.sqlite"
        tok = secrets.token_urlsafe(32)
        with sqlite3.connect(str(v1_path)) as con:
            con.execute("CREATE TABLE profiles (id TEXT PRIMARY KEY, name TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, yaml BLOB NOT NULL, updated TEXT NOT NULL)")
            con.execute("INSERT INTO profiles VALUES (?,?,?,?,?)", ("0" * 24, "Old", host.hash_token(tok), LEGACY_YAML.encode(), "2026-01-01T00:00:00Z"))
            con.commit()
        migrated = host.Store(v1_path)
        row = migrated.get_by_token(tok)
        self.assertIsNotNone(row)
        self.assertEqual(len(json.loads(row["cached_nodes_json"])), 1)

        # Legacy POST {"name", "yaml"} still works and serves both clash and singbox!
        st, body, _ = self.req("POST", "/api/profiles", True, {"name": "Legacy", "yaml": LEGACY_YAML})
        self.assertEqual(st, 201)
        path = json.loads(body)["links"]["auto"].split("/private-subs", 1)[1]
        self.assertEqual(self.req("GET", path + "?target=clash")[0], 200)
        st, sb_body, _ = self.req("GET", path + "?target=singbox")
        self.assertEqual(st, 200)
        self.assertIn("HK Legacy", sb_body.decode())

    def test_security_boundaries(self):
        self.assertEqual(self.req("GET", "/fetch?url=https://example.invalid")[0], 404)
        self.assertEqual(self.req("GET", "/assets/../../app.py")[0], 404)
        self.assertEqual(self.req("POST", "/api/profiles", True, {"name": "x", "yaml": "a" * (host.MAX_CONFIG + 1)})[0], 413)
        self.assertEqual(self.req("POST", "/api/profiles", True, {"name": "x", "yaml": ""})[0], 400)
        with self.assertRaises(ValueError):
            host.BoundedServer(("0.0.0.0", 0), host.Handler, self.store, self.admin, "https://own.example.invalid")


if __name__ == "__main__":
    unittest.main(verbosity=2)
