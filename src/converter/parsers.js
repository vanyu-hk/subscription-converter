/**
 * Multi-format subscription & proxy parsers normalizing into Canonical Node IR.
 * Supports: Share URIs (VLESS, VMess, Shadowrocket VMess, Trojan, SS, SSR,
 * Hysteria2, Hysteria1, TUIC, WireGuard, SOCKS5, HTTP, AnyTLS), Base64,
 * Clash/Mihomo YAML, sing-box JSON, Surge/Shadowrocket/Loon .conf, and Quantumult X.
 */

import { parseDocument } from 'yaml';
import {
  MAX_NODES,
  base64Decode,
  boundedText,
  cleanHost,
  copySafe,
  createNodeIR,
  fail,
  isPlainObject,
  parsePort,
  parseTruth,
  safeDecodeURIComponent,
  sanitizeName,
} from './ir.js';

export function readYaml(text) {
  try {
    const doc = parseDocument(boundedText(text), {
      schema: 'core',
      strict: false,
      uniqueKeys: false,
    });
    if (doc.errors.length) {
      fail('YAML 语法错误');
    }
    return copySafe(doc.toJS({ maxAliasCount: 100 }));
  } catch (err) {
    if (err instanceof Error && err.message.includes('不安全')) throw err;
    fail('YAML 格式无效或超出安全限制');
  }
}

function parsePluginString(pluginRaw) {
  if (!pluginRaw) return { plugin: '', pluginOpts: {} };
  const parts = pluginRaw.split(';');
  const plugin = parts[0].trim();
  const pluginOpts = {};
  for (let i = 1; i < parts.length; i++) {
    const seg = parts[i].trim();
    if (!seg) continue;
    const eq = seg.indexOf('=');
    if (eq < 0) {
      pluginOpts[seg] = true;
    } else {
      pluginOpts[seg.slice(0, eq).trim()] = seg.slice(eq + 1).trim();
    }
  }
  return { plugin, pluginOpts };
}

function normalizePluginToClash(plugin, pluginOpts) {
  if (!plugin) return {};
  const lower = plugin.toLowerCase();
  if (lower === 'obfs-local' || lower === 'simple-obfs' || lower === 'obfs') {
    return {
      plugin: 'obfs',
      pluginOpts: {
        mode: pluginOpts.obfs || pluginOpts.mode || 'http',
        host: pluginOpts['obfs-host'] || pluginOpts.host || '',
      },
    };
  }
  if (lower === 'v2ray-plugin') {
    return {
      plugin: 'v2ray-plugin',
      pluginOpts: {
        mode: pluginOpts.mode || 'websocket',
        tls: Boolean(pluginOpts.tls),
        host: pluginOpts.host || '',
        path: pluginOpts.path || '/',
        mux: Boolean(pluginOpts.mux),
      },
    };
  }
  return { plugin, pluginOpts };
}

function parseSharedTlsAndTransport(q, { defaultTls = false, requiredTls = false } = {}) {
  const rawSec = (q.get('security') || '').toLowerCase();
  const security = rawSec || (defaultTls || requiredTls ? 'tls' : 'none');
  if (requiredTls && security === 'none') {
    fail('该协议必须启用 TLS');
  }
  const tlsEnabled = security === 'tls' || security === 'reality' || security === 'xtls' || defaultTls;
  const sni = q.get('sni') || q.get('peer') || q.get('servername') || '';
  const alpn = (q.get('alpn') || '').split(',').map((s) => s.trim()).filter(Boolean);
  const fp = q.get('fp') || q.get('fingerprint') || '';
  const skipCertVerify =
    parseTruth(q.get('allowInsecure')) ||
    parseTruth(q.get('allow_insecure')) ||
    parseTruth(q.get('insecure')) ||
    parseTruth(q.get('skip-cert-verify'));

  let reality = null;
  if (security === 'reality') {
    const pbk = q.get('pbk') || '';
    if (!pbk) fail('REALITY 节点缺少 pbk 公钥');
    reality = {
      publicKey: pbk,
      shortId: q.get('sid') || '',
    };
  }

  let net = (q.get('type') || q.get('net') || 'tcp').toLowerCase();
  if (net === 'websocket') net = 'ws';
  if (net === 'splithttp') net = 'xhttp';
  const headerType = (q.get('headerType') || '').toLowerCase();
  if (net === 'tcp' && headerType === 'http') {
    net = 'http';
  }

  const transport = {
    type: net,
    path: q.get('path') || '',
    host: q.get('host') || '',
    headers: {},
    serviceName: q.get('serviceName') || q.get('service_name') || '',
    mode: q.get('mode') || '',
  };

  if (net === 'ws') {
    if (!transport.path) transport.path = '/';
    if (transport.host) transport.headers.Host = transport.host;
  } else if (net === 'grpc') {
    if (!transport.serviceName && transport.path) {
      transport.serviceName = transport.path.replace(/^\/+/, '');
    }
  } else if (net === 'h2' || net === 'http' || net === 'xhttp' || net === 'httpupgrade') {
    if (!transport.path) transport.path = '/';
  }

  return {
    tls: {
      enabled: tlsEnabled,
      sni,
      alpn,
      fp,
      skipCertVerify,
      reality,
    },
    transport,
  };
}

function parseVmessUri(uri) {
  const body = uri.slice(8);
  // 1. Standard V2RayN JSON Base64
  if (!body.includes('?') && !body.includes('@')) {
    let raw;
    try {
      raw = base64Decode(body.split('#')[0]);
    } catch {
      fail('VMess Base64 解码失败');
    }
    if (raw.trim().startsWith('{')) {
      let obj;
      try {
        obj = JSON.parse(raw);
      } catch {
        fail('VMess JSON 无效');
      }
      if (!isPlainObject(obj)) fail('VMess JSON 必须是对象');
      const net = String(obj.net || 'tcp').toLowerCase();
      const headerType = String(obj.type || '').toLowerCase();
      const effectiveNet = net === 'tcp' && headerType === 'http' ? 'http' : net === 'websocket' ? 'ws' : net;
      const tlsEnabled = String(obj.tls || '').toLowerCase() === 'tls' || obj.tls === true;
      const alpn = typeof obj.alpn === 'string'
        ? obj.alpn.split(',').map((s) => s.trim()).filter(Boolean)
        : Array.isArray(obj.alpn)
          ? obj.alpn.map(String).filter(Boolean)
          : [];
      const host = String(obj.host || '');
      const path = String(obj.path || '');
      const skipCertVerify =
        parseTruth(obj.allowInsecure) ||
        parseTruth(obj.insecure) ||
        parseTruth(obj['skip-cert-verify']) ||
        (obj.verify_cert === false);

      return createNodeIR({
        name: obj.ps || obj.remark || 'VMess',
        type: 'vmess',
        server: obj.add,
        port: obj.port,
        udp: true,
        auth: {
          uuid: String(obj.id || ''),
          alterId: Number.isFinite(Number(obj.aid)) ? Math.max(0, Math.trunc(Number(obj.aid || 0))) : 0,
          cipher: String(obj.scy || obj.security || 'auto'),
        },
        tls: {
          enabled: tlsEnabled,
          sni: String(obj.sni || (tlsEnabled && host ? host : '')),
          alpn,
          fp: String(obj.fp || ''),
          skipCertVerify,
        },
        transport: {
          type: effectiveNet,
          path: path || (['ws', 'h2', 'http', 'httpupgrade'].includes(effectiveNet) ? '/' : ''),
          host,
          headers: effectiveNet === 'ws' && host ? { Host: host } : {},
          serviceName: effectiveNet === 'grpc' ? (obj.serviceName || path.replace(/^\/+/, '')) : '',
        },
      });
    }
  }

  // 2. Shadowrocket VMess format: vmess://base64(cipher:uuid@server:port)?remarks=...&obfs=websocket&path=...&obfsParam=...&tls=1
  const qIdx = body.indexOf('?');
  const hashIdx = body.indexOf('#');
  const mainEnd = qIdx >= 0 ? qIdx : hashIdx >= 0 ? hashIdx : body.length;
  const decoded = base64Decode(safeDecodeURIComponent(body.slice(0, mainEnd)));
  const at = decoded.lastIndexOf('@');
  if (at < 0) fail('Shadowrocket VMess URI 无效');
  const cred = decoded.slice(0, at);
  const hostPort = decoded.slice(at + 1);
  const colon = cred.indexOf(':');
  if (colon < 0) fail('Shadowrocket VMess 凭据缺失');
  const cipher = cred.slice(0, colon) || 'auto';
  const uuid = cred.slice(colon + 1);
  const fakeUrl = new URL('http://' + hostPort);
  const queryStr = qIdx >= 0 ? body.slice(qIdx + 1, hashIdx >= 0 ? hashIdx : undefined) : '';
  const q = new URLSearchParams(queryStr);
  const obfs = (q.get('obfs') || 'none').toLowerCase();
  const net = obfs === 'websocket' || obfs === 'ws' ? 'ws' : obfs === 'grpc' ? 'grpc' : obfs === 'http' ? 'http' : 'tcp';
  const host = q.get('obfsParam') || q.get('host') || '';
  const path = q.get('path') || (net === 'ws' ? '/' : '');
  const tlsEnabled = parseTruth(q.get('tls')) || q.get('tls') === 'tls';
  const name = q.get('remarks') || (hashIdx >= 0 ? safeDecodeURIComponent(body.slice(hashIdx + 1)) : 'VMess');

  return createNodeIR({
    name,
    type: 'vmess',
    server: fakeUrl.hostname,
    port: fakeUrl.port,
    udp: true,
    tfo: parseTruth(q.get('tfo')),
    auth: {
      uuid,
      alterId: Number(q.get('alterId') || 0) || 0,
      cipher,
    },
    tls: {
      enabled: tlsEnabled,
      sni: q.get('peer') || q.get('sni') || host,
      skipCertVerify: parseTruth(q.get('allowInsecure')),
    },
    transport: {
      type: net,
      path,
      host,
      headers: net === 'ws' && host ? { Host: host } : {},
      serviceName: net === 'grpc' ? path.replace(/^\/+/, '') : '',
    },
  });
}

function parseSSUri(uri) {
  const hashIdx = uri.indexOf('#');
  let body = hashIdx >= 0 ? uri.slice(5, hashIdx) : uri.slice(5);
  const name = safeDecodeURIComponent(hashIdx >= 0 ? uri.slice(hashIdx + 1) : '') || 'Shadowsocks';

  let queryStr = '';
  const qIdx = body.indexOf('?');
  if (qIdx >= 0) {
    queryStr = body.slice(qIdx + 1);
    body = body.slice(0, qIdx);
  }
  body = body.replace(/\/$/, '');

  if (!body.includes('@')) {
    body = base64Decode(safeDecodeURIComponent(body));
  }
  const at = body.lastIndexOf('@');
  if (at < 0) fail('Shadowsocks URI 缺少 @ 分隔符');

  let userinfo = safeDecodeURIComponent(body.slice(0, at));
  if (!userinfo.includes(':')) {
    userinfo = base64Decode(userinfo);
  }
  const colon = userinfo.indexOf(':');
  if (colon < 1 || colon === userinfo.length - 1) {
    fail('Shadowsocks 加密方式或密码缺失');
  }
  const cipher = userinfo.slice(0, colon);
  const password = userinfo.slice(colon + 1);

  const hostPart = body.slice(at + 1);
  const fakeUrl = new URL('http://' + hostPart);

  const q = new URLSearchParams(queryStr);
  const pluginParsed = normalizePluginToClash(...Object.values(parsePluginString(q.get('plugin') || '')));
  const extra = {};
  if (pluginParsed.plugin) {
    extra.plugin = pluginParsed.plugin;
    extra.pluginOpts = pluginParsed.pluginOpts;
  }

  return createNodeIR({
    name,
    type: 'ss',
    server: fakeUrl.hostname,
    port: fakeUrl.port,
    udp: true,
    tfo: parseTruth(q.get('tfo')),
    auth: { cipher, password },
    extra,
  });
}

function parseSSRUri(uri) {
  const decoded = base64Decode(safeDecodeURIComponent(uri.slice(6).split('#')[0]));
  const sep = decoded.indexOf('/?');
  const mainPart = sep < 0 ? decoded : decoded.slice(0, sep);
  const q = new URLSearchParams(sep < 0 ? '' : decoded.slice(sep + 2));

  const fields = mainPart.split(':');
  if (fields.length < 6) fail('SSR URI 字段不完整');
  const [serverPort, protocol, cipher, obfs, encodedPwd] = fields.splice(-5);
  const server = fields.join(':');
  const password = base64Decode(encodedPwd);
  const remarks = q.get('remarks') ? base64Decode(q.get('remarks')) : 'SSR';

  return createNodeIR({
    name: remarks,
    type: 'ssr',
    server,
    port: serverPort,
    udp: true,
    auth: {
      cipher,
      password,
      protocol,
      protocolParam: q.get('protoparam') ? base64Decode(q.get('protoparam')) : '',
      obfs,
      obfsParam: q.get('obfsparam') ? base64Decode(q.get('obfsparam')) : '',
    },
  });
}

export function parseURI(rawUri) {
  const uri = String(rawUri ?? '').trim();
  const schemeEnd = uri.indexOf('://');
  if (schemeEnd < 1) fail('无效的节点 URI');
  const scheme = uri.slice(0, schemeEnd).toLowerCase();

  if (scheme === 'vmess') return parseVmessUri(uri);
  if (scheme === 'ss') return parseSSUri(uri);
  if (scheme === 'ssr') return parseSSRUri(uri);

  // Special handling for Shadowrocket Base64 socks://
  if ((scheme === 'socks' || scheme === 'socks5') && !uri.slice(schemeEnd + 3).includes(':')) {
    const rest = uri.slice(schemeEnd + 3);
    const hashIdx = rest.indexOf('#');
    const qIdx = rest.indexOf('?');
    const mainEnd = qIdx >= 0 ? qIdx : hashIdx >= 0 ? hashIdx : rest.length;
    try {
      const decoded = base64Decode(rest.slice(0, mainEnd));
      if (decoded.includes(':')) {
        const rebuilt = `socks5://${decoded}${hashIdx >= 0 ? rest.slice(hashIdx) : ''}`;
        return parseURI(rebuilt);
      }
    } catch {
      // fall through to standard URL parsing
    }
  }

  let u;
  try {
    u = new URL(uri);
  } catch {
    fail(`无法解析 ${scheme} URI`);
  }
  const q = u.searchParams;
  const name = safeDecodeURIComponent(u.hash.slice(1)) || q.get('remarks') || scheme.toUpperCase();

  if (scheme === 'vless') {
    const uuid = safeDecodeURIComponent(u.username);
    if (!uuid) fail('VLESS 缺少 UUID');
    const { tls, transport } = parseSharedTlsAndTransport(q, { defaultTls: false });
    return createNodeIR({
      name,
      type: 'vless',
      server: u.hostname,
      port: u.port || 443,
      udp: true,
      tfo: parseTruth(q.get('tfo')),
      auth: {
        uuid,
        flow: q.get('flow') || '',
        encryption: q.get('encryption') || 'none',
      },
      tls,
      transport,
    });
  }

  if (scheme === 'trojan') {
    const password = safeDecodeURIComponent(u.username) + (u.password ? ':' + safeDecodeURIComponent(u.password) : '');
    if (!password) fail('Trojan 缺少密码');
    const { tls, transport } = parseSharedTlsAndTransport(q, { defaultTls: true, requiredTls: true });
    return createNodeIR({
      name,
      type: 'trojan',
      server: u.hostname,
      port: u.port || 443,
      udp: true,
      tfo: parseTruth(q.get('tfo')),
      auth: { password },
      tls,
      transport,
    });
  }

  if (scheme === 'hy2' || scheme === 'hysteria2') {
    const sec = (q.get('security') || '').toLowerCase();
    if (sec && sec !== 'tls') fail('Hysteria2 仅支持 TLS');
    const password = safeDecodeURIComponent(u.username) + (u.password ? ':' + safeDecodeURIComponent(u.password) : '');
    if (!password) fail('Hysteria2 缺少密码');
    const extra = {};
    if (q.get('mport') || q.get('ports')) extra.ports = q.get('mport') || q.get('ports');
    if (q.get('upmbps') || q.get('up')) extra.upMbps = q.get('upmbps') || q.get('up');
    if (q.get('downmbps') || q.get('down')) extra.downMbps = q.get('downmbps') || q.get('down');
    if (q.get('pinSHA256')) extra.pinSHA256 = q.get('pinSHA256');
    return createNodeIR({
      name,
      type: 'hysteria2',
      server: u.hostname,
      port: u.port || 443,
      udp: true,
      tfo: parseTruth(q.get('fastopen')) || parseTruth(q.get('tfo')),
      auth: {
        password,
        obfs: q.get('obfs') || '',
        obfsPassword: q.get('obfs-password') || '',
      },
      tls: {
        enabled: true,
        sni: q.get('sni') || q.get('peer') || '',
        alpn: (q.get('alpn') || '').split(',').map((s) => s.trim()).filter(Boolean),
        skipCertVerify: parseTruth(q.get('insecure')) || parseTruth(q.get('allowInsecure')),
      },
      extra,
    });
  }

  if (scheme === 'hysteria') {
    return createNodeIR({
      name,
      type: 'hysteria',
      server: u.hostname,
      port: u.port || 443,
      udp: true,
      auth: {
        password: q.get('auth') || safeDecodeURIComponent(u.username) || '',
        obfs: q.get('obfs') || '',
        obfsParam: q.get('obfsParam') || '',
      },
      tls: {
        enabled: true,
        sni: q.get('peer') || q.get('sni') || '',
        alpn: (q.get('alpn') || '').split(',').map((s) => s.trim()).filter(Boolean),
        skipCertVerify: parseTruth(q.get('insecure')) || parseTruth(q.get('allowInsecure')),
      },
      extra: {
        protocol: q.get('protocol') || 'udp',
        upMbps: q.get('upmbps') || '50',
        downMbps: q.get('downmbps') || '100',
      },
    });
  }

  if (scheme === 'tuic') {
    const auth = {};
    if (u.password) {
      auth.uuid = safeDecodeURIComponent(u.username);
      auth.password = safeDecodeURIComponent(u.password);
    } else if (u.username) {
      auth.token = safeDecodeURIComponent(u.username);
    } else {
      fail('TUIC 缺少认证信息');
    }
    const congestion = q.get('congestion_control') || q.get('congestion-controller') || 'bbr';
    const relay = q.get('udp_relay_mode') || q.get('udp-relay-mode') || 'native';
    return createNodeIR({
      name,
      type: 'tuic',
      server: u.hostname,
      port: u.port || 443,
      udp: true,
      auth,
      tls: {
        enabled: true,
        sni: q.get('sni') || '',
        alpn: (q.get('alpn') || '').split(',').map((s) => s.trim()).filter(Boolean),
        skipCertVerify:
          parseTruth(q.get('allow_insecure')) ||
          parseTruth(q.get('allowInsecure')) ||
          parseTruth(q.get('insecure')),
      },
      extra: {
        congestionController: congestion,
        udpRelayMode: relay,
        reduceRtt: parseTruth(q.get('reduce_rtt')) || parseTruth(q.get('reduce-rtt')),
        disableSni: parseTruth(q.get('disable_sni')) || parseTruth(q.get('disable-sni')),
      },
    });
  }

  if (scheme === 'anytls') {
    const password = safeDecodeURIComponent(u.username) + (u.password ? ':' + safeDecodeURIComponent(u.password) : '');
    if (!password) fail('AnyTLS 缺少密码');
    return createNodeIR({
      name,
      type: 'anytls',
      server: u.hostname,
      port: u.port || 443,
      udp: true,
      auth: { password },
      tls: {
        enabled: true,
        sni: q.get('sni') || '',
        alpn: (q.get('alpn') || '').split(',').map((s) => s.trim()).filter(Boolean),
        fp: q.get('fp') || '',
        skipCertVerify: parseTruth(q.get('insecure')) || parseTruth(q.get('allowInsecure')),
      },
    });
  }

  if (scheme === 'wireguard' || scheme === 'wg') {
    const privateKey = safeDecodeURIComponent(u.username);
    const publicKey = q.get('publickey') || q.get('publicKey') || q.get('peer-public-key') || '';
    if (!privateKey || !publicKey) fail('WireGuard 缺少密钥');
    const addrList = (q.get('address') || q.get('ip') || '').split(',').map((s) => s.trim()).filter(Boolean);
    const ipv4 = addrList.find((a) => !a.includes(':')) || '';
    const ipv6 = addrList.find((a) => a.includes(':')) || '';
    const reserved = (q.get('reserved') || '')
      .split(',')
      .map((s) => Number(s.trim()))
      .filter((n) => Number.isInteger(n) && n >= 0 && n <= 255);
    return createNodeIR({
      name,
      type: 'wireguard',
      server: u.hostname,
      port: u.port || 51820,
      udp: true,
      auth: {
        privateKey,
        publicKey,
        presharedKey: q.get('presharedkey') || q.get('presharedKey') || '',
        ip: ipv4,
        ipv6,
        reserved: reserved.length === 3 ? reserved : undefined,
        mtu: Number(q.get('mtu') || 1280) || 1280,
      },
    });
  }

  if (scheme === 'socks' || scheme === 'socks5') {
    return createNodeIR({
      name,
      type: 'socks5',
      server: u.hostname,
      port: u.port || 1080,
      udp: true,
      auth: {
        username: safeDecodeURIComponent(u.username),
        password: safeDecodeURIComponent(u.password),
      },
      tls: {
        enabled: parseTruth(q.get('tls')),
        skipCertVerify: parseTruth(q.get('insecure')) || parseTruth(q.get('allowInsecure')),
      },
    });
  }

  if (scheme === 'http' || scheme === 'https') {
    const allowedQuery = new Set(['sni', 'insecure', 'allowInsecure', 'remarks']);
    if (u.pathname !== '/' && u.pathname !== '' || [...q.keys()].some((k) => !allowedQuery.has(k))) {
      fail('这是订阅或网页地址，请粘贴到第一个「原始订阅链接」输入框');
    }
    const authority = uri.slice(schemeEnd + 3).split(/[/?#]/, 1)[0];
    const explicitPort = /:\d+$/.test(authority);
    if (!explicitPort && !u.username && !u.password && !u.hash) {
      fail('这是普通网页或订阅地址；HTTP 代理节点需明确端口、认证或节点名称');
    }
    return createNodeIR({
      name,
      type: 'http',
      server: u.hostname,
      port: u.port || (scheme === 'https' ? 443 : 80),
      udp: false,
      auth: {
        username: safeDecodeURIComponent(u.username),
        password: safeDecodeURIComponent(u.password),
      },
      tls: {
        enabled: scheme === 'https',
        sni: q.get('sni') || '',
        skipCertVerify: parseTruth(q.get('insecure')) || parseTruth(q.get('allowInsecure')),
      },
    });
  }

  fail(`暂不支持的 URI 协议：${scheme}`);
}

export function parseClashProxy(p) {
  if (!isPlainObject(p)) fail('Clash 节点格式错误');
  const rawType = String(p.type || '').toLowerCase();
  const type = rawType === 'hy2' ? 'hysteria2' : rawType;

  const net = String(p.network || 'tcp').toLowerCase();
  const wsOpts = isPlainObject(p['ws-opts']) ? p['ws-opts'] : {};
  const grpcOpts = isPlainObject(p['grpc-opts']) ? p['grpc-opts'] : {};
  const h2Opts = isPlainObject(p['h2-opts']) ? p['h2-opts'] : {};
  const httpOpts = isPlainObject(p['http-opts']) ? p['http-opts'] : {};
  const xhttpOpts = isPlainObject(p['xhttp-opts']) ? p['xhttp-opts'] : {};
  const realityOpts = isPlainObject(p['reality-opts']) ? p['reality-opts'] : null;

  let path = '';
  let host = '';
  let headers = {};
  let serviceName = '';
  let mode = '';

  if (net === 'ws') {
    path = String(wsOpts.path || '/');
    headers = isPlainObject(wsOpts.headers) ? copySafe(wsOpts.headers) : {};
    host = String(headers.Host || headers.host || '');
  } else if (net === 'grpc') {
    serviceName = String(grpcOpts['grpc-service-name'] || '');
  } else if (net === 'h2') {
    path = String(h2Opts.path || '/');
    host = Array.isArray(h2Opts.host) ? String(h2Opts.host[0] || '') : String(h2Opts.host || '');
  } else if (net === 'http') {
    path = Array.isArray(httpOpts.path) ? String(httpOpts.path[0] || '/') : String(httpOpts.path || '/');
    headers = isPlainObject(httpOpts.headers) ? copySafe(httpOpts.headers) : {};
    const hVal = headers.Host || headers.host;
    host = Array.isArray(hVal) ? String(hVal[0] || '') : String(hVal || '');
  } else if (net === 'xhttp') {
    path = String(xhttpOpts.path || '/');
    host = String(xhttpOpts.host || '');
    mode = String(xhttpOpts.mode || '');
  }

  const tlsEnabled =
    type === 'trojan' || type === 'hysteria2' || type === 'hysteria' || type === 'tuic' || type === 'anytls'
      ? true
      : Boolean(p.tls);

  const auth = {};
  if (p.uuid) auth.uuid = String(p.uuid);
  if (p.password !== undefined) auth.password = String(p.password);
  if (p.cipher) auth.cipher = String(p.cipher);
  if (p.alterId !== undefined) auth.alterId = Number(p.alterId) || 0;
  if (p.flow) auth.flow = String(p.flow);
  if (p.username) auth.username = String(p.username);
  if (p.token) auth.token = String(p.token);
  if (p.protocol) auth.protocol = String(p.protocol);
  if (p['protocol-param']) auth.protocolParam = String(p['protocol-param']);
  if (p.obfs) auth.obfs = String(p.obfs);
  if (p['obfs-param']) auth.obfsParam = String(p['obfs-param']);
  if (p['obfs-password']) auth.obfsPassword = String(p['obfs-password']);
  if (p['private-key']) auth.privateKey = String(p['private-key']);
  if (p['public-key']) auth.publicKey = String(p['public-key']);
  if (p['pre-shared-key']) auth.presharedKey = String(p['pre-shared-key']);
  if (p.ip) auth.ip = String(p.ip);
  if (p.ipv6) auth.ipv6 = String(p.ipv6);
  if (Array.isArray(p.reserved)) auth.reserved = p.reserved;
  if (p.mtu) auth.mtu = Number(p.mtu);
  if (p.psk) auth.psk = String(p.psk);
  if (p.version) auth.version = Number(p.version);

  const extra = {};
  if (p.ports) extra.ports = String(p.ports);
  if (p.up) extra.upMbps = String(p.up);
  if (p.down) extra.downMbps = String(p.down);
  if (p['congestion-controller']) extra.congestionController = String(p['congestion-controller']);
  if (p['udp-relay-mode']) extra.udpRelayMode = String(p['udp-relay-mode']);
  if (p['reduce-rtt'] !== undefined) extra.reduceRtt = Boolean(p['reduce-rtt']);
  if (p['disable-sni'] !== undefined) extra.disableSni = Boolean(p['disable-sni']);
  if (p.plugin) {
    extra.plugin = String(p.plugin);
    if (isPlainObject(p['plugin-opts'])) extra.pluginOpts = copySafe(p['plugin-opts']);
  }

  return createNodeIR({
    name: p.name,
    type,
    server: p.server,
    port: p.port,
    udp: p.udp !== false,
    tfo: Boolean(p.tfo),
    auth,
    tls: {
      enabled: tlsEnabled,
      sni: String(p.sni || p.servername || ''),
      alpn: Array.isArray(p.alpn) ? p.alpn.map(String) : [],
      fp: String(p['client-fingerprint'] || ''),
      skipCertVerify: Boolean(p['skip-cert-verify']),
      reality: realityOpts && realityOpts['public-key']
        ? {
            publicKey: String(realityOpts['public-key']),
            shortId: String(realityOpts['short-id'] || ''),
          }
        : null,
    },
    transport: {
      type: net,
      path,
      host,
      headers,
      serviceName,
      mode,
    },
    extra,
  });
}

export function parseSingboxOutbound(o) {
  if (!isPlainObject(o)) fail('sing-box outbound 格式错误');
  const rawType = String(o.type || '').toLowerCase();
  const typeMap = {
    shadowsocks: 'ss',
    vmess: 'vmess',
    vless: 'vless',
    trojan: 'trojan',
    hysteria2: 'hysteria2',
    hysteria: 'hysteria',
    tuic: 'tuic',
    wireguard: 'wireguard',
    socks: 'socks5',
    http: 'http',
    anytls: 'anytls',
  };
  const type = typeMap[rawType];
  if (!type) return null; // skip selector/urltest/direct/block/dns

  const tlsObj = isPlainObject(o.tls) ? o.tls : {};
  const realityObj = isPlainObject(tlsObj.reality) ? tlsObj.reality : null;
  const utlsObj = isPlainObject(tlsObj.utls) ? tlsObj.utls : null;
  const transObj = isPlainObject(o.transport) ? o.transport : {};
  const transType = String(transObj.type || 'tcp').toLowerCase();

  let host = '';
  let headers = {};
  if (isPlainObject(transObj.headers)) {
    headers = copySafe(transObj.headers);
    const hVal = headers.Host || headers.host;
    host = Array.isArray(hVal) ? String(hVal[0] || '') : String(hVal || '');
  } else if (Array.isArray(transObj.host)) {
    host = String(transObj.host[0] || '');
  } else if (typeof transObj.host === 'string') {
    host = transObj.host;
  }

  const auth = {};
  if (o.uuid) auth.uuid = String(o.uuid);
  if (o.password) auth.password = String(o.password);
  if (o.method || o.security) auth.cipher = String(o.method || o.security);
  if (o.alter_id !== undefined) auth.alterId = Number(o.alter_id) || 0;
  if (o.flow) auth.flow = String(o.flow);
  if (o.username) auth.username = String(o.username);
  if (isPlainObject(o.obfs)) {
    auth.obfs = String(o.obfs.type || '');
    auth.obfsPassword = String(o.obfs.password || '');
  }
  if (o.private_key) auth.privateKey = String(o.private_key);
  if (o.peer_public_key) auth.publicKey = String(o.peer_public_key);
  if (o.pre_shared_key) auth.presharedKey = String(o.pre_shared_key);
  if (Array.isArray(o.local_address)) {
    auth.ip = o.local_address.find((a) => !a.includes(':')) || '';
    auth.ipv6 = o.local_address.find((a) => a.includes(':')) || '';
  }
  if (o.mtu) auth.mtu = Number(o.mtu);

  const extra = {};
  if (o.up_mbps) extra.upMbps = String(o.up_mbps);
  if (o.down_mbps) extra.downMbps = String(o.down_mbps);
  if (o.congestion_control) extra.congestionController = String(o.congestion_control);
  if (o.udp_relay_mode) extra.udpRelayMode = String(o.udp_relay_mode);
  if (o.zero_rtt_handshake) extra.reduceRtt = true;
  if (o.plugin) {
    extra.plugin = String(o.plugin);
    if (o.plugin_opts) extra.pluginOpts = parsePluginString(`${o.plugin};${o.plugin_opts}`).pluginOpts;
  }

  return createNodeIR({
    name: o.tag || type.toUpperCase(),
    type,
    server: o.server,
    port: o.server_port,
    udp: o.network !== 'tcp',
    tfo: Boolean(o.tcp_fast_open),
    auth,
    tls: {
      enabled: Boolean(tlsObj.enabled),
      sni: String(tlsObj.server_name || ''),
      alpn: Array.isArray(tlsObj.alpn) ? tlsObj.alpn.map(String) : [],
      fp: utlsObj && utlsObj.enabled ? String(utlsObj.fingerprint || '') : '',
      skipCertVerify: Boolean(tlsObj.insecure),
      reality: realityObj && realityObj.enabled && realityObj.public_key
        ? {
            publicKey: String(realityObj.public_key),
            shortId: String(realityObj.short_id || ''),
          }
        : null,
    },
    transport: {
      type: transType,
      path: String(transObj.path || ''),
      host,
      headers,
      serviceName: String(transObj.service_name || ''),
    },
    extra,
  });
}

function parseIniProxyLine(line) {
  const eq = line.indexOf('=');
  if (eq < 1) return null;
  const name = line.slice(0, eq).trim();
  const rhs = line.slice(eq + 1).trim();
  const parts = rhs.split(',').map((s) => s.trim()).filter(Boolean);
  if (parts.length < 3) return null;

  const rawProto = parts[0].toLowerCase();
  if (['direct', 'reject', 'reject-tinygif', 'select', 'url-test', 'fallback', 'load-balance'].includes(rawProto)) {
    return null;
  }

  const server = parts[1];
  const port = parts[2];
  const kv = {};
  const positional = [];
  for (let i = 3; i < parts.length; i++) {
    const idx = parts[i].indexOf('=');
    if (idx > 0) {
      kv[parts[i].slice(0, idx).trim().toLowerCase()] = parts[i].slice(idx + 1).trim().replace(/^"|"$/g, '');
    } else {
      positional.push(parts[i].replace(/^"|"$/g, ''));
    }
  }

  const tlsEnabled = parseTruth(kv.tls) || ['trojan', 'hysteria2', 'hy2', 'tuic', 'tuic-v5', 'https'].includes(rawProto);
  const skipCertVerify = parseTruth(kv['skip-cert-verify']);
  const sni = kv.sni || '';
  const ws = parseTruth(kv.ws) || (kv.transport || '').toLowerCase() === 'ws';
  const wsPath = kv['ws-path'] || kv.path || '/';
  let wsHost = kv['ws-host'] || '';
  if (!wsHost && kv['ws-headers']) {
    const m = kv['ws-headers'].match(/Host\s*:\s*([^|]+)/i);
    if (m) wsHost = m[1].trim();
  }
  const transport = ws
    ? { type: 'ws', path: wsPath, host: wsHost, headers: wsHost ? { Host: wsHost } : {} }
    : { type: 'tcp' };

  if (rawProto === 'ss' || rawProto === 'shadowsocks') {
    const cipher = kv['encrypt-method'] || positional[0] || '';
    const password = kv.password || positional[1] || '';
    const extra = {};
    if (kv.obfs) {
      extra.plugin = 'obfs';
      extra.pluginOpts = { mode: kv.obfs, host: kv['obfs-host'] || '' };
    }
    return createNodeIR({
      name,
      type: 'ss',
      server,
      port,
      udp: kv['udp-relay'] !== 'false',
      tfo: parseTruth(kv.tfo),
      auth: { cipher, password },
      extra,
    });
  }

  if (rawProto === 'vmess') {
    return createNodeIR({
      name,
      type: 'vmess',
      server,
      port,
      udp: kv['udp-relay'] !== 'false',
      tfo: parseTruth(kv.tfo),
      auth: {
        uuid: kv.username || kv.uuid || positional[1] || '',
        cipher: kv['encrypt-method'] || positional[0] || 'auto',
        alterId: kv['vmess-aead'] === 'false' ? 1 : 0,
      },
      tls: { enabled: tlsEnabled, sni, skipCertVerify },
      transport,
    });
  }

  if (rawProto === 'vless') {
    const reality = kv['reality-base64-pubkey'] || kv['public-key']
      ? {
          publicKey: kv['reality-base64-pubkey'] || kv['public-key'],
          shortId: kv['reality-hex-shortid'] || kv['short-id'] || '',
        }
      : null;
    return createNodeIR({
      name,
      type: 'vless',
      server,
      port,
      udp: kv['udp-relay'] !== 'false',
      tfo: parseTruth(kv.tfo),
      auth: {
        uuid: kv.username || kv.uuid || positional[0] || '',
        flow: kv.flow || '',
        encryption: 'none',
      },
      tls: { enabled: tlsEnabled || Boolean(reality), sni, skipCertVerify, reality },
      transport,
    });
  }

  if (rawProto === 'trojan') {
    return createNodeIR({
      name,
      type: 'trojan',
      server,
      port,
      udp: kv['udp-relay'] !== 'false',
      tfo: parseTruth(kv.tfo),
      auth: { password: kv.password || positional[0] || '' },
      tls: { enabled: true, sni, skipCertVerify },
      transport,
    });
  }

  if (rawProto === 'hysteria2' || rawProto === 'hy2') {
    return createNodeIR({
      name,
      type: 'hysteria2',
      server,
      port,
      udp: true,
      auth: {
        password: kv.password || positional[0] || '',
        obfs: kv.obfs || '',
        obfsPassword: kv['obfs-password'] || '',
      },
      tls: { enabled: true, sni, skipCertVerify },
      extra: { downMbps: kv['download-bandwidth'] || '' },
    });
  }

  if (rawProto === 'tuic' || rawProto === 'tuic-v5') {
    const auth = kv.uuid
      ? { uuid: kv.uuid, password: kv.password || '' }
      : { token: kv.token || kv.password || '' };
    return createNodeIR({
      name,
      type: 'tuic',
      server,
      port,
      udp: true,
      auth,
      tls: { enabled: true, sni, skipCertVerify },
      extra: {
        congestionController: kv['congestion-controller'] || 'bbr',
        udpRelayMode: kv['udp-relay-mode'] || 'native',
      },
    });
  }

  if (rawProto === 'snell') {
    return createNodeIR({
      name,
      type: 'snell',
      server,
      port,
      udp: true,
      auth: { psk: kv.psk || '', version: Number(kv.version || 4) || 4 },
    });
  }

  if (rawProto === 'socks5' || rawProto === 'socks5-tls') {
    return createNodeIR({
      name,
      type: 'socks5',
      server,
      port,
      udp: kv['udp-relay'] !== 'false',
      auth: { username: kv.username || positional[0] || '', password: kv.password || positional[1] || '' },
      tls: { enabled: rawProto === 'socks5-tls' || parseTruth(kv.tls), sni, skipCertVerify },
    });
  }

  if (rawProto === 'http' || rawProto === 'https') {
    return createNodeIR({
      name,
      type: 'http',
      server,
      port,
      udp: false,
      auth: { username: kv.username || positional[0] || '', password: kv.password || positional[1] || '' },
      tls: { enabled: rawProto === 'https' || parseTruth(kv.tls), sni, skipCertVerify },
    });
  }

  return null;
}

function parseQxLine(line) {
  const m = line.match(/^(shadowsocks|vmess|trojan|vless|http)\s*=\s*(.+)$/i);
  if (!m) return null;
  const proto = m[1].toLowerCase();
  const parts = m[2].split(',').map((s) => s.trim()).filter(Boolean);
  if (parts.length < 2) return null;

  const hp = parts[0];
  const fakeUrl = new URL('http://' + hp);
  const kv = {};
  for (let i = 1; i < parts.length; i++) {
    const idx = parts[i].indexOf('=');
    if (idx > 0) {
      kv[parts[i].slice(0, idx).trim().toLowerCase()] = parts[i].slice(idx + 1).trim();
    }
  }
  const name = kv.tag || proto.toUpperCase();
  const obfs = (kv.obfs || '').toLowerCase();
  const tlsEnabled = proto === 'trojan' || obfs === 'over-tls' || obfs === 'wss';
  const ws = obfs === 'ws' || obfs === 'wss';
  const host = kv['obfs-host'] || kv['tls-host'] || '';
  const path = kv['obfs-uri'] || '/';
  const skipCertVerify = kv['tls-verification'] === 'false';

  const transport = ws
    ? { type: 'ws', path, host, headers: host ? { Host: host } : {} }
    : { type: 'tcp' };

  if (proto === 'shadowsocks') {
    return createNodeIR({
      name,
      type: 'ss',
      server: fakeUrl.hostname,
      port: fakeUrl.port,
      udp: parseTruth(kv['udp-relay'] ?? true),
      auth: { cipher: kv.method || '', password: kv.password || '' },
    });
  }
  if (proto === 'vmess') {
    return createNodeIR({
      name,
      type: 'vmess',
      server: fakeUrl.hostname,
      port: fakeUrl.port,
      udp: parseTruth(kv['udp-relay'] ?? true),
      auth: { uuid: kv.password || '', cipher: kv.method || 'auto', alterId: 0 },
      tls: { enabled: tlsEnabled, sni: host, skipCertVerify },
      transport,
    });
  }
  if (proto === 'trojan') {
    return createNodeIR({
      name,
      type: 'trojan',
      server: fakeUrl.hostname,
      port: fakeUrl.port,
      udp: parseTruth(kv['udp-relay'] ?? true),
      auth: { password: kv.password || '' },
      tls: { enabled: true, sni: host, skipCertVerify },
      transport,
    });
  }
  if (proto === 'vless') {
    return createNodeIR({
      name,
      type: 'vless',
      server: fakeUrl.hostname,
      port: fakeUrl.port,
      udp: parseTruth(kv['udp-relay'] ?? true),
      auth: { uuid: kv.password || '', encryption: 'none' },
      tls: { enabled: tlsEnabled, sni: host, skipCertVerify },
      transport,
    });
  }
  if (proto === 'http') {
    return createNodeIR({
      name,
      type: 'http',
      server: fakeUrl.hostname,
      port: fakeUrl.port,
      udp: false,
      auth: { username: kv.username || '', password: kv.password || '' },
      tls: { enabled: obfs === 'over-tls', sni: host, skipCertVerify },
    });
  }
  return null;
}

const URI_SCHEME_RE = /^(vless|vmess|trojan|ss|ssr|hy2|hysteria2|hysteria|tuic|wireguard|wg|socks5|socks|anytls|http|https):\/\//i;

export function parseSource(rawText) {
  const original = boundedText(rawText);
  if (!original) fail('未提供订阅或节点内容');

  let src = original;
  let format = 'URI';

  // Try Base64 decoding if input looks like Base64 payload
  if (
    !src.includes('://') &&
    !/^[-\s]*proxies\s*:/m.test(src) &&
    !src.startsWith('{') &&
    !/^\[Proxy\]/im.test(src) &&
    !/^\[server_local\]/im.test(src) &&
    /^[A-Za-z0-9+/_=\s-]+$/.test(src)
  ) {
    try {
      const decoded = boundedText(base64Decode(src));
      if (
        decoded.includes('://') ||
        decoded.includes('proxies:') ||
        decoded.startsWith('{') ||
        /^\[Proxy\]/im.test(decoded) ||
        /^(shadowsocks|vmess|trojan|vless)=/im.test(decoded)
      ) {
        src = decoded;
        format = 'Base64';
      }
    } catch {
      // keep original and try structured parsers
    }
  }

  const nodes = [];
  const issues = [];

  // 1. sing-box JSON
  if (src.startsWith('{')) {
    let parsed;
    try {
      parsed = copySafe(JSON.parse(src));
    } catch {
      fail('JSON 格式无效');
    }
    if (isPlainObject(parsed) && Array.isArray(parsed.outbounds)) {
      format = format === 'Base64' ? 'Base64 (sing-box)' : 'sing-box JSON';
      if (parsed.outbounds.length > MAX_NODES * 2) fail(`节点数超过 ${MAX_NODES} 上限`);
      parsed.outbounds.forEach((out, idx) => {
        try {
          const node = parseSingboxOutbound(out);
          if (node) nodes.push(node);
        } catch (err) {
          issues.push(`第 ${idx + 1} 个 outbound 解析失败：${err.message}`);
        }
      });
      return { format, nodes, issues };
    }
    fail('JSON 中未找到 sing-box 的 outbounds 数组');
  }

  // 2. Surge / Shadowrocket / Loon .conf ([Proxy] section)
  if (/^\[Proxy\]/im.test(src)) {
    format = 'Surge / Shadowrocket / Loon';
    let inProxy = false;
    const lines = src.split(/\r?\n/);
    lines.forEach((rawLine, idx) => {
      const line = rawLine.trim();
      if (!line || line.startsWith('#') || line.startsWith(';') || line.startsWith('//')) return;
      if (/^\[.+\]$/.test(line)) {
        inProxy = line.toLowerCase() === '[proxy]';
        return;
      }
      if (!inProxy) return;
      try {
        const node = parseIniProxyLine(line);
        if (node) nodes.push(node);
      } catch (err) {
        issues.push(`第 ${idx + 1} 行节点解析失败：${err.message}`);
      }
    });
    if (nodes.length > MAX_NODES) fail(`节点数超过 ${MAX_NODES} 上限`);
    return { format, nodes, issues };
  }

  // 3. Quantumult X ([server_local] or direct QX lines)
  if (/^\[server_local\]/im.test(src) || /^(shadowsocks|vmess|trojan|vless)\s*=/im.test(src)) {
    format = 'Quantumult X';
    let inServer = !/^\[/m.test(src);
    const lines = src.split(/\r?\n/);
    lines.forEach((rawLine, idx) => {
      const line = rawLine.trim();
      if (!line || line.startsWith('#') || line.startsWith(';') || line.startsWith('//')) return;
      if (/^\[.+\]$/.test(line)) {
        inServer = line.toLowerCase() === '[server_local]';
        return;
      }
      if (!inServer) return;
      try {
        const node = parseQxLine(line);
        if (node) nodes.push(node);
      } catch (err) {
        issues.push(`第 ${idx + 1} 行 QX 节点解析失败：${err.message}`);
      }
    });
    if (nodes.length > MAX_NODES) fail(`节点数超过 ${MAX_NODES} 上限`);
    return { format, nodes, issues };
  }

  // 4. Share URIs (supports pure URI lists or text with URI lines)
  const nonEmptyLines = src
    .split(/\r?\n/)
    .map((x) => x.trim())
    .filter((x) => x && !x.startsWith('#') && !x.startsWith('//'));

  const uriLines = nonEmptyLines.filter((line) => URI_SCHEME_RE.test(line));
  if (uriLines.length > 0 && !/^[-\s]*proxies\s*:/m.test(src)) {
    if (uriLines.length > MAX_NODES) fail(`节点数超过 ${MAX_NODES} 上限`);
    nonEmptyLines.forEach((line, idx) => {
      if (!URI_SCHEME_RE.test(line)) {
        if (line.includes('://')) {
          issues.push(`第 ${idx + 1} 行协议暂不支持`);
        }
        return;
      }
      try {
        nodes.push(parseURI(line));
      } catch (err) {
        issues.push(`第 ${idx + 1} 行 URI 解析失败：${err.message}`);
      }
    });
    return { format, nodes, issues };
  }

  // 5. Clash / Mihomo YAML
  const yamlObj = readYaml(src);
  if (isPlainObject(yamlObj) && Array.isArray(yamlObj.proxies)) {
    format = format === 'Base64' ? 'Base64 (Clash YAML)' : 'Clash / Mihomo YAML';
    if (yamlObj.proxies.length > MAX_NODES) fail(`节点数超过 ${MAX_NODES} 上限`);
    yamlObj.proxies.forEach((item, idx) => {
      try {
        nodes.push(parseClashProxy(item));
      } catch (err) {
        issues.push(`第 ${idx + 1} 个 Clash 节点解析失败：${err.message}`);
      }
    });
    return { format, nodes, issues };
  }

  fail('未能识别订阅格式（支持 URI / Base64 / Clash YAML / sing-box JSON / Surge / Shadowrocket / Loon / Quantumult X）');
}
