#!/usr/bin/env python3
"""Private YAML hosting only. No remote fetching, no account data/logging."""
import argparse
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
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from pathlib import Path
from urllib.parse import urlsplit

MAX_CONFIG = 1024 * 1024
MAX_BODY = 2 * MAX_CONFIG
MAX_PROFILES = 20
TOKEN_PATTERN = re.compile(r"^[A-Za-z0-9_-]{43}$")
ID_PATTERN = r"[0-9a-f]{24}"
CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'"
ROOT = Path(__file__).resolve().parent
STATIC_ROOT = ROOT / "dist"
SCHEMA = """CREATE TABLE IF NOT EXISTS profiles (
  id TEXT PRIMARY KEY, name TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE, yaml BLOB NOT NULL,
  updated TEXT NOT NULL
);"""

def hash_token(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()

def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def normalize_base(url):
    p = urlsplit(url)
    if p.scheme != "https" or not p.netloc or p.username or p.password or p.query or p.fragment:
        raise ValueError("Set a verified HTTPS public base URL.")
    if not re.fullmatch(r"(?:/[A-Za-z0-9_-]+)*/?", p.path):
        raise ValueError("Invalid reverse proxy prefix.")
    return url.rstrip("/"), p.scheme + "://" + p.netloc

class Store:
    def __init__(self, path):
        self.path = str(path)
        self.lock = threading.Lock()
        with contextlib.closing(self.connect()) as con:
            con.execute(SCHEMA)
            con.commit()
        os.chmod(self.path, 0o600)

    def connect(self):
        conn = sqlite3.connect(self.path, timeout=5)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA secure_delete=ON")
        return conn

    def list(self):
        with contextlib.closing(self.connect()) as con:
            return [dict(row) for row in con.execute("SELECT id,name,updated FROM profiles ORDER BY updated DESC")]

    def create(self, name, config):
        with self.lock, contextlib.closing(self.connect()) as con:
            if con.execute("SELECT count(*) FROM profiles").fetchone()[0] >= MAX_PROFILES:
                raise OverflowError()
            ident, token = secrets.token_hex(12), secrets.token_urlsafe(32)
            con.execute("INSERT INTO profiles VALUES (?,?,?,?,?)", (ident,name,hash_token(token),config,utc_now()))
            con.commit()
            return ident,token

    def read(self, token):
        with contextlib.closing(self.connect()) as con:
            row=con.execute("SELECT yaml FROM profiles WHERE token_hash=?", (hash_token(token),)).fetchone()
            return row["yaml"] if row else None

    def replace(self, ident, name, config):
        with self.lock, contextlib.closing(self.connect()) as con:
            c=con.execute("UPDATE profiles SET name=?,yaml=?,updated=? WHERE id=?", (name,config,utc_now(),ident))
            con.commit()
            return bool(c.rowcount)

    def rotate(self, ident):
        with self.lock, contextlib.closing(self.connect()) as con:
            token=secrets.token_urlsafe(32)
            c=con.execute("UPDATE profiles SET token_hash=?,updated=? WHERE id=?", (hash_token(token),utc_now(),ident))
            con.commit()
            return token if c.rowcount else None

    def delete(self, ident):
        with self.lock, contextlib.closing(self.connect()) as con:
            c=con.execute("DELETE FROM profiles WHERE id=?", (ident,))
            con.commit()
            return bool(c.rowcount)

class BoundedServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    request_queue_size = 24
    allow_reuse_address = True
    slots = None

    def __init__(self, addr, handler, store, admin, base):
        if addr[0] != "127.0.0.1":
            raise ValueError("Loopback bind required.")
        self.store, self.admin = store, admin.encode("ascii")
        self.base,self.origin = normalize_base(base)
        self.slots=threading.BoundedSemaphore(8)
        super().__init__(addr,handler)

    def process_request(self, request, address):
        if not self.slots.acquire(False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request,address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request,address):
        try:
            super().process_request_thread(request,address)
        finally:
            self.slots.release()

    def get_request(self):
        request,addr=super().get_request()
        request.settimeout(12)
        return request,addr

    def handle_error(self, request, client_address):
        # Deliberately avoid logging request URL, headers, credentials or body.
        return

class Handler(BaseHTTPRequestHandler):
    server_version = "VanyuSubscriptionHost"
    sys_version = ""
    protocol_version = "HTTP/1.0"

    def log_message(self, fmt, *args):
        return

    def send_bytes(self, status, body, typ="application/json; charset=utf-8", headers=None):
        self.send_response(status)
        self.send_header("Content-Type",typ)
        self.send_header("Content-Length",str(len(body)))
        self.send_header("Cache-Control","private, no-store, max-age=0")
        self.send_header("Pragma","no-cache")
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("Referrer-Policy","no-referrer")
        self.send_header("Content-Security-Policy", CSP.replace("connect-src 'self';", "connect-src 'self' https:;") if urlsplit(self.path).path.startswith("/convert/") else CSP)
        self.send_header("X-Frame-Options","DENY")
        self.send_header("X-Robots-Tag","noindex, nofollow, noarchive")
        self.send_header("Permissions-Policy","camera=(), microphone=(), geolocation=()")
        self.send_header("Connection","close")
        if headers:
            for k,v in headers.items(): self.send_header(k,v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def reply(self, status, value):
        self.send_bytes(status,json.dumps(value,ensure_ascii=False).encode("utf-8"))

    def error(self, status):
        self.reply(status,{"error":{400:"Invalid request",401:"Unauthorized",403:"Forbidden",404:"Not found",405:"Method not allowed",413:"Too large",415:"Unsupported content type",429:"Profile quota reached",500:"Server error"}.get(status,"Request failed")})

    def authorized(self):
        origin=self.headers.get("Origin")
        if origin is not None and origin!=self.server.origin:
            self.error(403);return False
        token = self.headers.get("Authorization","").encode("utf-8")
        if not hmac.compare_digest(token,b"Bearer "+self.server.admin):
            self.error(401);return False
        return True

    def read_profile(self):
        if self.headers.get("Transfer-Encoding"):
            self.error(400);return None
        if self.headers.get("Content-Type","").split(";")[0].strip().lower() != "application/json":
            self.error(415);return None
        try: n=int(self.headers.get("Content-Length",""))
        except ValueError: self.error(400);return None
        if n<1 or n>MAX_BODY: self.error(413);return None
        try:
            data=json.loads(self.rfile.read(n).decode("utf-8"))
            if not isinstance(data,dict) or set(data)!={"name","yaml"}:
                raise ValueError()
            name=data["name"].strip();text=data["yaml"]
            if not name or len(name)>80 or any(ord(c)<32 or ord(c)==127 for c in name):
                raise ValueError()
            if not isinstance(text,str) or not text.strip() or "\x00" in text:
                raise ValueError()
            content=text.encode("utf-8")
            if len(content)>MAX_CONFIG:
                self.error(413);return None
            return name,content
        except (ValueError,AttributeError,UnicodeError,TypeError,KeyError,RecursionError,socket.timeout):
            self.error(400);return None

    def static(self, path, typ):
        try:
            data=path.read_bytes()
        except OSError:
            self.error(404);return
        self.send_bytes(200,data,typ)

    def dispatch(self):
        path=urlsplit(self.path).path
        method=self.command
        if method in ("GET","HEAD"):
            if path=="/healthz":
                self.reply(200,{"ok":True});return
            if path in ("/","/index.html"):
                self.static(ROOT/"dashboard.html","text/html; charset=utf-8");return
            if path=="/dashboard.js":
                self.static(ROOT/"dashboard.js","text/javascript; charset=utf-8");return
            if path=="/dashboard.css":
                self.static(ROOT/"dashboard.css","text/css; charset=utf-8");return
            if path in ("/convert","/convert/"):
                if path=="/convert":
                    self.send_bytes(302,b"",headers={"Location":self.server.base+"/convert/"});return
                self.static(STATIC_ROOT/"index.html","text/html; charset=utf-8");return
            match=re.fullmatch(r"/convert/assets/([A-Za-z0-9_.-]+\.(js|css))",path)
            if match:
                self.static(STATIC_ROOT/"assets"/match.group(1), "text/javascript; charset=utf-8" if match.group(2)=="js" else "text/css; charset=utf-8");return
            match=re.fullmatch(r"/s/([A-Za-z0-9_-]{43})\.yaml",path)
            if match:
                config=self.server.store.read(match.group(1))
                if config is None: self.error(404)
                else: self.send_bytes(200,config,"application/yaml; charset=utf-8")
                return
        if path.startswith("/api/"):
            if not self.authorized(): return
            if path=="/api/profiles":
                if method=="GET":
                    self.reply(200,{"profiles":self.server.store.list()});return
                if method=="POST":
                    pair=self.read_profile()
                    if pair is None:return
                    try: ident,token=self.server.store.create(*pair)
                    except OverflowError: self.error(429);return
                    self.reply(201,{"id":ident,"url":self.server.base+"/s/"+token+".yaml"});return
                self.error(405);return
            match=re.fullmatch(r"/api/profiles/("+ID_PATTERN+r")(/rotate)?",path)
            if match:
                ident=match.group(1)
                if match.group(2) and method=="POST":
                    token=self.server.store.rotate(ident)
                    if token is None:self.error(404)
                    else:self.reply(200,{"url":self.server.base+"/s/"+token+".yaml"})
                    return
                if not match.group(2) and method=="PUT":
                    pair=self.read_profile()
                    if pair is None:return
                    if self.server.store.replace(ident,*pair):self.reply(200,{"ok":True})
                    else:self.error(404)
                    return
                if not match.group(2) and method=="DELETE":
                    if self.server.store.delete(ident):self.reply(200,{"ok":True})
                    else:self.error(404)
                    return
                self.error(405);return
            self.error(404);return
        self.error(404)

    def safe_dispatch(self):
        try:self.dispatch()
        except (BrokenPipeError,ConnectionError,socket.timeout):return
        except Exception:
            try:self.error(500)
            except Exception:return

    do_GET=do_HEAD=do_POST=do_PUT=do_DELETE=safe_dispatch

def main():
    os.umask(0o077)
    parser=argparse.ArgumentParser()
    parser.add_argument("--port",type=int,default=27891)
    parser.add_argument("--state-dir",required=True)
    parser.add_argument("--token-file",required=True)
    parser.add_argument("--public-base",required=True)
    args=parser.parse_args()
    admin=Path(args.token_file).read_text(encoding="utf-8").strip()
    if not TOKEN_PATTERN.fullmatch(admin):
        raise ValueError("Administrator token must be a random 32-byte URL-safe token.")
    state=Path(args.state_dir)
    state.mkdir(mode=0o700,parents=True,exist_ok=True)
    if state.stat().st_mode & 0o077:
        raise ValueError("State directory permissions are too broad.")
    server=BoundedServer(("127.0.0.1",args.port),Handler,Store(state/"profiles.sqlite"),admin,args.public_base)
    server.serve_forever(poll_interval=0.5)

if __name__=="__main__":
    main()
