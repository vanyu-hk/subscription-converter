"""SSRF-hardened HTTPS upstream subscription fetcher (Python stdlib only)."""

import http.client
import ipaddress
import socket
import ssl
import time
import zlib
from urllib.parse import urljoin, urlsplit

MAX_FETCH_BYTES = 2 * 1024 * 1024
MAX_REDIRECTS = 3
DEFAULT_TIMEOUT = 12
DEFAULT_USER_AGENT = "clash-verge/v2.0.0"

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_IPV6_TRANSITION_NETS = tuple(ipaddress.ip_network(n) for n in
    ("64:ff9b::/96","64:ff9b:1::/48","2002::/16","2001::/32"))


class FetchError(Exception):
    """Raised when an upstream subscription cannot be safely fetched."""


def validate_public_ip(ip_str):
    """Ensure the resolved IP address is globally routable (block SSRF targets)."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError as exc:
        raise FetchError("Invalid resolved IP address") from exc

    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    if (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or (isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET)
        or (isinstance(ip, ipaddress.IPv6Address) and any(ip in net for net in _IPV6_TRANSITION_NETS))
    ):
        raise FetchError("Blocked non-public upstream IP address")
    return str(ip)


def validate_upstream_url(raw_url):
    """Validate an upstream subscription URL before resolving or connecting."""
    text = str(raw_url or "").strip()
    if not text or len(text) > 8192:
        raise FetchError("Invalid upstream URL length")
    parsed = urlsplit(text)
    if parsed.scheme != "https":
        raise FetchError("Only HTTPS upstream URLs are allowed")
    if not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        raise FetchError("Upstream URL must not contain credentials or fragments")
    port = parsed.port or 443
    if port < 1 or port > 65535:
        raise FetchError("Invalid upstream port")
    return parsed, port


def resolve_public_ips(hostname, port, resolver=None):
    """Resolve hostname and verify every returned IP is public."""
    getaddr = resolver or socket.getaddrinfo
    try:
        infos = getaddr(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise FetchError("Unable to resolve upstream host") from exc
    if not infos:
        raise FetchError("No IP addresses resolved for upstream host")

    validated = []
    for family, _socktype, _proto, _canon, sockaddr in infos:
        ip_str = validate_public_ip(sockaddr[0])
        if (family, ip_str) not in validated:
            validated.append((family, ip_str))
    return validated


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that connects to a pre-validated IP while verifying TLS against hostname."""

    def __init__(self, resolved_ip, hostname, port, timeout, context):
        super().__init__(hostname, port=port, timeout=timeout, context=context)
        self._resolved_ip = resolved_ip
        self._sni_hostname = hostname

    def connect(self):
        sock = socket.create_connection((self._resolved_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self._sni_hostname)


def _decode_body(raw_bytes, content_encoding, max_bytes=MAX_FETCH_BYTES):
    enc = (content_encoding or "").lower().strip()
    if len(raw_bytes) > max_bytes:
        raise FetchError("Upstream body exceeds limit")
    def inflate(wbits):
        decoder = zlib.decompressobj(wbits)
        out = decoder.decompress(raw_bytes, max_bytes + 1)
        if len(out) > max_bytes or decoder.unconsumed_tail:
            raise FetchError("Decompressed upstream response exceeds limit")
        if not decoder.eof or decoder.unused_data:
            raise FetchError("Invalid or concatenated compressed response")
        return out
    try:
        if enc == "gzip":
            raw_bytes = inflate(16 + zlib.MAX_WBITS)
        elif enc == "deflate":
            try:
                raw_bytes = inflate(zlib.MAX_WBITS)
            except zlib.error:
                raw_bytes = inflate(-zlib.MAX_WBITS)
        elif enc not in ("", "identity"):
            raise FetchError("Unsupported upstream compression")
    except zlib.error as exc:
        raise FetchError("Invalid compressed upstream response") from exc
    return raw_bytes.decode("utf-8", errors="replace")


def fetch_upstream(raw_url, *, timeout=DEFAULT_TIMEOUT, max_bytes=MAX_FETCH_BYTES, resolver=None, user_agent=DEFAULT_USER_AGENT):
    """Safely fetch an HTTPS subscription URL with SSRF & redirect protection.

    Returns (text_content, subscription_userinfo_or_empty_str).
    """
    current_url = str(raw_url or "").strip()
    ssl_ctx = ssl.create_default_context()
    deadline = time.monotonic() + timeout

    for _hop in range(MAX_REDIRECTS + 1):
        if time.monotonic() >= deadline:
            raise FetchError("Upstream fetch timeout")
        parsed, port = validate_upstream_url(current_url)
        ips = resolve_public_ips(parsed.hostname, port, resolver=resolver)
        target_ip = ips[0][1]

        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        conn = _PinnedHTTPSConnection(target_ip, parsed.hostname, port, timeout=max(0.1, deadline-time.monotonic()), context=ssl_ctx)
        try:
            headers = {
                "Host": parsed.netloc,
                "User-Agent": user_agent,
                "Accept": "*/*",
                "Accept-Encoding": "gzip, deflate",
                "Connection": "close",
            }
            conn.request("GET", path, headers=headers)
            resp = conn.getresponse()

            if resp.status in (301, 302, 303, 307, 308):
                location = resp.getheader("Location")
                resp.read(1024)
                if not location:
                    raise FetchError("Redirect missing Location header")
                current_url = urljoin(current_url, location)
                continue

            if resp.status != 200:
                raise FetchError(f"Upstream returned HTTP {resp.status}")

            cl = resp.getheader("Content-Length")
            if cl and cl.isdigit() and int(cl) > max_bytes:
                raise FetchError("Upstream response exceeds 2 MiB limit")

            chunks = []
            total = 0
            while True:
                if time.monotonic() >= deadline:
                    raise FetchError("Upstream fetch timeout")
                chunk = resp.read1(32768)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise FetchError("Upstream response exceeds 2 MiB limit")
                chunks.append(chunk)

            raw_bytes = b"".join(chunks)
            userinfo = (resp.getheader("subscription-userinfo") or "").strip()
            encoding = resp.getheader("Content-Encoding") or ""
            if len(userinfo) > 1024 or not all(32 <= ord(c) < 127 for c in userinfo):
                userinfo = ""
            return _decode_body(raw_bytes, encoding, max_bytes), userinfo
        except FetchError:
            raise
        except Exception as exc:
            raise FetchError("Failed to fetch upstream subscription") from exc
        finally:
            try:
                conn.close()
            except Exception:
                pass

    raise FetchError("Too many upstream redirects")
