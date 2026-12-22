/**
 * Canonical Intermediate Representation (IR), constants, routing presets,
 * region matchers, and validation helpers for the universal subscription converter.
 */

export const MAX_BYTES = 2 * 1024 * 1024; // 2 MiB
export const MAX_NODES = 2000;
export const MAX_SOURCES = 16;
export const DEFAULT_GROUP = '节点选择';
export const AUTO_GROUP = '自动选择';
export const FALLBACK_GROUP = '故障转移';

export const TARGETS = [
  {
    id: 'clash',
    name: 'Clash / Mihomo',
    ext: 'yaml',
    mime: 'application/yaml; charset=utf-8',
    hasConfig: true,
    description: 'Clash Verge Rev / Mihomo Party / FlClash / Stash / OpenClash 完整配置（含节点与分流）',
  },
  {
    id: 'singbox',
    name: 'sing-box',
    ext: 'json',
    mime: 'application/json; charset=utf-8',
    hasConfig: true,
    description: 'sing-box 1.11+ / SFI / SFA / SFM / Hiddify 完整 JSON 配置（含出站与路由）',
  },
  {
    id: 'surge',
    name: 'Surge',
    ext: 'conf',
    mime: 'text/plain; charset=utf-8',
    hasConfig: true,
    description: 'Surge 5 iOS / macOS 托管配置（含 #!MANAGED-CONFIG、节点、策略组与规则）',
  },
  {
    id: 'shadowrocket',
    name: 'Shadowrocket',
    ext: 'conf',
    mime: 'text/plain; charset=utf-8',
    hasConfig: true,
    description: 'Shadowrocket 小火箭完整配置（含 VLESS/HY2/Trojan/VMess/SS 节点与分流规则）',
  },
  {
    id: 'loon',
    name: 'Loon',
    ext: 'conf',
    mime: 'text/plain; charset=utf-8',
    hasConfig: true,
    description: 'Loon 完整配置（含节点、策略组与分流规则）',
  },
  {
    id: 'qx',
    name: 'Quantumult X',
    ext: 'conf',
    mime: 'text/plain; charset=utf-8',
    hasConfig: true,
    description: 'Quantumult X 完整配置（含 [server_local]、[policy] 与 [filter_local]）',
  },
  {
    id: 'base64',
    name: 'Base64 通用订阅',
    ext: 'txt',
    mime: 'text/plain; charset=utf-8',
    hasConfig: false,
    description: 'Base64 编码的通用分享链接列表（适合 V2RayN / Nekoray / 客户端节点源）',
  },
  {
    id: 'uri',
    name: '明文 URI 节点列表',
    ext: 'txt',
    mime: 'text/plain; charset=utf-8',
    hasConfig: false,
    description: '逐行明文分享链接（vless:// / vmess:// / trojan:// / ss:// / hy2:// 等）',
  },
];

export const TARGET_MAP = Object.fromEntries(TARGETS.map((t) => [t.id, t]));

export const RULE_MODES = [
  {
    id: 'smart',
    name: '智能分流（推荐）',
    description: '含自动测速、地区分组、AI/流媒体/社交/常见服务分流、局域网与国内直连。',
  },
  {
    id: 'direct_cn',
    name: '简洁绕过大陆',
    description: '仅保留节点选择、自动测速与地区组；局域网和国内直连，其余走代理。',
  },
  {
    id: 'global',
    name: '全局代理',
    description: '仅局域网直连，其余全部走代理，不依赖 GeoIP/GeoSite 规则集。',
  },
  {
    id: 'custom',
    name: '自定义规则',
    description: '使用标准规则逐行编写，自动转译到所有目标客户端（空白则回退智能分流）。',
  },
  {
    id: 'template',
    name: 'Clash 自定义模板',
    description: '仅对 Clash/Mihomo 生效：保留自定义基础 YAML 的规则与策略组；其他客户端自动回退智能分流。',
  },
];

export const REGION_GROUPS = [
  {
    name: '香港节点',
    emoji: '🇭🇰',
    pattern: '香港|🇭🇰|Hong\\s*Kong|(^|[^a-z])HK([^a-z]|$)',
  },
  {
    name: '台湾节点',
    emoji: '🇹🇼',
    pattern: '台湾|台灣|臺灣|台北|臺北|🇹🇼|Taiwan|Taipei|(^|[^a-z])TW([^a-z]|$)',
  },
  {
    name: '日本节点',
    emoji: '🇯🇵',
    pattern: '日本|东京|東京|大阪|埼玉|🇯🇵|Japan|Tokyo|Osaka|(^|[^a-z])JP([^a-z]|$)',
  },
  {
    name: '新加坡节点',
    emoji: '🇸🇬',
    pattern: '新加坡|狮城|獅城|坡县|🇸🇬|Singapore|(^|[^a-z])SG([^a-z]|$)',
  },
  {
    name: '美国节点',
    emoji: '🇺🇸',
    pattern: '美国|美國|洛杉矶|洛杉磯|圣何塞|聖何塞|西雅图|西雅圖|纽约|紐約|芝加哥|硅谷|🇺🇸|United\\s*States|America|Los\\s*Angeles|San\\s*Jose|Seattle|New\\s*York|(^|[^a-z])(US|USA|LAX|SJC|SEA|NYC)([^a-z]|$)',
  },
  {
    name: '欧洲节点',
    emoji: '🇪🇺',
    pattern: '英国|英國|德国|德國|法国|法國|荷兰|荷蘭|瑞士|瑞典|意大利|西班牙|爱尔兰|芬兰|波兰|伦敦|法兰克福|阿姆斯特丹|巴黎|🇬🇧|🇩🇪|🇫🇷|🇳🇱|🇪🇺|UK|United\\s*Kingdom|London|Germany|Frankfurt|France|Paris|Netherlands|Amsterdam|Europe|(^|[^a-z])(DE|FR|NL|GB|EU)([^a-z]|$)',
  },
];

export const SERVICE_GROUPS = [
  { name: 'AI 服务', parent: null, direct: false },
  { name: 'OpenAI', parent: 'AI 服务', direct: false },
  { name: 'Claude', parent: 'AI 服务', direct: false },
  { name: 'Gemini', parent: 'AI 服务', direct: false },
  { name: '视频流媒体', parent: null, direct: false },
  { name: 'YouTube', parent: '视频流媒体', direct: false },
  { name: 'Netflix', parent: '视频流媒体', direct: false },
  { name: 'Disney+', parent: '视频流媒体', direct: false },
  { name: '社交媒体', parent: null, direct: false },
  { name: 'Telegram', parent: '社交媒体', direct: false },
  { name: 'Google', parent: null, direct: false },
  { name: 'GitHub', parent: null, direct: false },
  { name: 'Apple', parent: null, direct: true },
  { name: 'Microsoft', parent: null, direct: true },
];

export const SERVICE_DOMAINS = [
  ['OpenAI', ['openai.com', 'chatgpt.com', 'oaistatic.com', 'oaiusercontent.com', 'sora.com']],
  ['Claude', ['anthropic.com', 'claude.ai', 'claude.com']],
  ['Gemini', ['gemini.google.com', 'aistudio.google.com', 'generativelanguage.googleapis.com', 'ai.google.dev', 'deepmind.google']],
  ['AI 服务', ['perplexity.ai', 'poe.com', 'cursor.sh', 'cursor.com', 'x.ai', 'grok.com', 'copilot.microsoft.com']],
  ['YouTube', ['youtube.com', 'youtu.be', 'youtube-nocookie.com', 'ytimg.com', 'googlevideo.com']],
  ['Netflix', ['netflix.com', 'nflxvideo.net', 'nflximg.net', 'nflxext.com', 'nflxso.net']],
  ['Disney+', ['disneyplus.com', 'disney-plus.net', 'dssott.com', 'bamgrid.com']],
  ['视频流媒体', ['tiktok.com', 'tiktokcdn.com', 'twitch.tv', 'ttvnw.net', 'spotify.com', 'scdn.co']],
  ['Telegram', ['telegram.org', 't.me', 'telegram.me', 'telegra.ph', 'tdesktop.com']],
  ['社交媒体', ['x.com', 'twitter.com', 'twimg.com', 'facebook.com', 'fbcdn.net', 'instagram.com', 'cdninstagram.com', 'reddit.com', 'redd.it', 'discord.com', 'discord.gg', 'discordapp.com']],
  ['Google', ['google.com', 'googleapis.com', 'gstatic.com', 'googleusercontent.com', 'gmail.com', 'ggpht.com']],
  ['GitHub', ['github.com', 'githubusercontent.com', 'githubassets.com', 'github.io', 'ghcr.io']],
  ['Apple', ['apple.com', 'icloud.com', 'mzstatic.com', 'apple-cloudkit.com', 'cdn-apple.com']],
  ['Microsoft', ['microsoft.com', 'microsoftonline.com', 'windows.com', 'office.com', 'office.net', 'live.com', 'outlook.com', 'azure.com', 'msftconnecttest.com']],
];

export const LOCAL_CIDR_RULES = [
  { type: 'IP-CIDR', value: '127.0.0.0/8', policy: 'DIRECT', noResolve: true },
  { type: 'IP-CIDR', value: '10.0.0.0/8', policy: 'DIRECT', noResolve: true },
  { type: 'IP-CIDR', value: '172.16.0.0/12', policy: 'DIRECT', noResolve: true },
  { type: 'IP-CIDR', value: '192.168.0.0/16', policy: 'DIRECT', noResolve: true },
  { type: 'IP-CIDR', value: '100.64.0.0/10', policy: 'DIRECT', noResolve: true },
  { type: 'IP-CIDR6', value: '::1/128', policy: 'DIRECT', noResolve: true },
  { type: 'IP-CIDR6', value: 'fc00::/7', policy: 'DIRECT', noResolve: true },
  { type: 'IP-CIDR6', value: 'fe80::/10', policy: 'DIRECT', noResolve: true },
];

export const TELEGRAM_CIDR_RULES = [
  { type: 'IP-CIDR', value: '91.108.4.0/22', policy: 'Telegram', noResolve: true },
  { type: 'IP-CIDR', value: '91.108.8.0/22', policy: 'Telegram', noResolve: true },
  { type: 'IP-CIDR', value: '91.108.12.0/22', policy: 'Telegram', noResolve: true },
  { type: 'IP-CIDR', value: '91.108.16.0/22', policy: 'Telegram', noResolve: true },
  { type: 'IP-CIDR', value: '91.108.56.0/22', policy: 'Telegram', noResolve: true },
  { type: 'IP-CIDR', value: '149.154.160.0/20', policy: 'Telegram', noResolve: true },
];

export const RESERVED_POLICIES = new Set([
  'DIRECT',
  'REJECT',
  'REJECT-DROP',
  'PASS',
  'COMPATIBLE',
  'GLOBAL',
]);

export const SUPPORTED_PROTOCOLS = new Set([
  'vless',
  'vmess',
  'trojan',
  'ss',
  'ssr',
  'hysteria2',
  'hysteria',
  'tuic',
  'wireguard',
  'socks5',
  'http',
  'anytls',
  'snell',
]);

export const SAMPLE = [
  'vless://00000000-0000-4000-8000-000000000001@us.example.invalid:443?type=tcp&security=reality&flow=xtls-rprx-vision&sni=www.example.invalid&fp=chrome&pbk=DEMO_PUBLIC_KEY_NOT_REAL&sid=ab12&encryption=none#🇺🇸 美国 01 · Reality',
  'hysteria2://example-only-password@jp.example.invalid:443?sni=jp.example.invalid&alpn=h3&security=tls#🇯🇵 日本 01 · HY2',
  'trojan://example-only-password@hk.example.invalid:443?sni=hk.example.invalid&type=ws&path=%2Fws&host=hk.example.invalid#🇭🇰 香港 01 · Trojan',
  'vmess://' + base64Encode(JSON.stringify({
    v: '2',
    ps: '🇹🇼 台湾 01 · VMess',
    add: 'tw.example.invalid',
    port: '443',
    id: '00000000-0000-4000-8000-000000000002',
    aid: '0',
    scy: 'auto',
    net: 'ws',
    type: 'none',
    host: 'tw.example.invalid',
    path: '/vmess',
    tls: 'tls',
    sni: 'tw.example.invalid',
  })),
  'ss://' + base64Encode('aes-256-gcm:example-ss-password') + '@sg.example.invalid:8388#🇸🇬 新加坡 01 · SS',
  'tuic://00000000-0000-4000-8000-000000000003:example-tuic-pass@eu.example.invalid:443?sni=eu.example.invalid&congestion_control=bbr&udp_relay_mode=native#🇩🇪 德国 01 · TUIC',
].join('\n');

export function fail(message) {
  throw new Error(message);
}

export function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

export function byteLength(str) {
  return new TextEncoder().encode(str).length;
}

export function boundedText(text) {
  if (typeof text !== 'string') fail('输入内容必须是文本');
  if (byteLength(text) > MAX_BYTES) fail(`输入超过 ${MAX_BYTES / 1024 / 1024} MiB 限制`);
  return text.replace(/^\uFEFF/, '').trim();
}

export function safeDecodeURIComponent(value) {
  if (!value) return '';
  try {
    return decodeURIComponent(value);
  } catch {
    try {
      return decodeURIComponent(value.replace(/%(?![0-9A-Fa-f]{2})/g, '%25'));
    } catch {
      return value;
    }
  }
}

export function base64Decode(value) {
  const cleaned = String(value || '').replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  if (!cleaned || !/^[A-Za-z0-9+/]+={0,2}$/.test(cleaned)) {
    fail('Base64 格式无效');
  }
  const stripped = cleaned.replace(/=+$/, '');
  if (stripped.length % 4 === 1) fail('Base64 长度无效');
  const padded = stripped.padEnd(Math.ceil(stripped.length / 4) * 4, '=');
  const binary = atob(padded);
  const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
  return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
}

export function base64Encode(text) {
  const bytes = new TextEncoder().encode(String(text));
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function sanitizeName(raw, fallback = 'Node') {
  const cleaned = String(raw ?? '')
    .replace(/[\x00-\x1f\x7f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  const base = cleaned || fallback;
  return base.length > 160 ? base.slice(0, 160).trim() : base;
}

export function parsePort(value) {
  const s = String(value ?? '').trim();
  if (!/^\d+$/.test(s)) fail('端口无效');
  const num = Number(s);
  if (num < 1 || num > 65535) fail('端口超出范围');
  return num;
}

export function cleanHost(value) {
  const host = String(value ?? '').trim().replace(/^\[(.*)\]$/, '$1');
  if (!host || host.length > 253 || /[\s/?#@]/.test(host)) {
    fail('服务器地址无效');
  }
  return host;
}

export function formatHostForUri(host) {
  return host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
}

export function parseTruth(value) {
  if (typeof value === 'boolean') return value;
  const s = String(value ?? '').trim().toLowerCase();
  return s === '1' || s === 'true' || s === 'yes' || s === 'on';
}

export function copySafe(value, depth = 0, counter = { n: 0 }) {
  if (++counter.n > 60000 || depth > 32) fail('数据结构过于复杂');
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return value;
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (Array.isArray(value)) return value.map((item) => copySafe(item, depth + 1, counter));
  if (!isPlainObject(value)) fail('不支持的数据类型');
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    if (k === '__proto__' || k === 'prototype' || k === 'constructor') {
      fail('包含不安全的原型字段');
    }
    out[k] = copySafe(v, depth + 1, counter);
  }
  return out;
}

export function validateUrl(raw) {
  let url;
  try {
    url = new URL(String(raw ?? '').trim());
  } catch {
    fail('请输入有效的 HTTPS 订阅链接');
  }
  if (url.protocol !== 'https:' || url.username || url.password || url.hash) {
    fail('仅支持不含用户名、密码和 # 片段的 HTTPS 订阅链接');
  }
  if (url.href.length > 8192) fail('订阅链接过长');
  return url.href;
}

export function urlList(text) {
  const lines = String(text ?? '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith('#'));
  const urls = [...new Set(lines.map(validateUrl))];
  if (urls.length > MAX_SOURCES) fail(`每次最多支持 ${MAX_SOURCES} 个订阅链接`);
  return urls;
}

export function splitTerms(text) {
  const list = String(text ?? '')
    .split(/[,，\n]/)
    .map((x) => x.trim())
    .filter(Boolean);
  if (list.length > 50 || list.some((x) => x.length > 120)) {
    fail('筛选关键词过多或过长');
  }
  return list;
}

export function escapeRegex(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function buildFilterPattern(text) {
  const list = splitTerms(text);
  return list.length ? `(?i)(${list.map(escapeRegex).join('|')})` : null;
}

export function matchNodeName(name, include = '', exclude = '') {
  const lower = name.toLowerCase();
  const inc = splitTerms(include).map((x) => x.toLowerCase());
  const exc = splitTerms(exclude).map((x) => x.toLowerCase());
  if (inc.length && !inc.some((term) => lower.includes(term))) return false;
  if (exc.some((term) => lower.includes(term))) return false;
  return true;
}

export function createNodeIR({
  name,
  type,
  server,
  port,
  udp = true,
  tfo = false,
  auth = {},
  tls = {},
  transport = {},
  extra = {},
}) {
  const normalizedType = String(type || '').toLowerCase();
  if (!SUPPORTED_PROTOCOLS.has(normalizedType)) {
    fail(`暂不支持的节点协议：${type}`);
  }
  return {
    name: sanitizeName(name, normalizedType.toUpperCase()),
    type: normalizedType,
    server: cleanHost(server),
    port: parsePort(port),
    udp: Boolean(udp),
    tfo: Boolean(tfo),
    auth: copySafe(auth),
    tls: {
      enabled: Boolean(tls.enabled),
      sni: tls.sni ? String(tls.sni) : '',
      alpn: Array.isArray(tls.alpn) ? tls.alpn.map(String).filter(Boolean) : [],
      fp: tls.fp ? String(tls.fp) : '',
      skipCertVerify: Boolean(tls.skipCertVerify),
      reality: tls.reality && tls.reality.publicKey
        ? {
            publicKey: String(tls.reality.publicKey),
            shortId: tls.reality.shortId ? String(tls.reality.shortId) : '',
          }
        : null,
    },
    transport: {
      type: String(transport.type || 'tcp').toLowerCase(),
      path: transport.path ? String(transport.path) : '',
      host: transport.host ? String(transport.host) : '',
      headers: isPlainObject(transport.headers) ? copySafe(transport.headers) : {},
      serviceName: transport.serviceName ? String(transport.serviceName) : '',
      mode: transport.mode ? String(transport.mode) : '',
    },
    extra: copySafe(extra),
  };
}

function canonicalize(value) {
  if (Array.isArray(value)) return value.map(canonicalize);
  if (isPlainObject(value)) {
    return Object.fromEntries(
      Object.keys(value)
        .sort()
        .map((k) => [k, canonicalize(value[k])])
    );
  }
  return value;
}

export function nodeIdentity(node) {
  const { name: _ignored, ...rest } = node;
  return JSON.stringify(canonicalize(rest));
}

export function addRegionEmoji(name) {
  if (/[\u{1F1E6}-\u{1F1FF}]{2}/u.test(name)) return name;
  for (const region of REGION_GROUPS) {
    if (new RegExp(region.pattern, 'i').test(name)) {
      return `${region.emoji} ${name}`;
    }
  }
  return name;
}

export function processNodes(nodes, {
  include = '',
  exclude = '',
  dedupe = true,
  addEmoji = false,
  forceUdp = null,
  skipCertVerify = null,
  reservedNames = new Set(),
} = {}) {
  const usedNames = new Set([...RESERVED_POLICIES, ...reservedNames]);
  const seenIds = new Set();
  const output = [];
  let duplicates = 0;
  let filteredOut = 0;

  for (const rawNode of nodes) {
    if (!matchNodeName(rawNode.name, include, exclude)) {
      filteredOut++;
      continue;
    }
    const node = copySafe(rawNode);
    if (typeof forceUdp === 'boolean') node.udp = forceUdp;
    if (typeof skipCertVerify === 'boolean') node.tls.skipCertVerify = skipCertVerify;

    if (dedupe) {
      const id = nodeIdentity(node);
      if (seenIds.has(id)) {
        duplicates++;
        continue;
      }
      seenIds.add(id);
    }

    let baseName = addEmoji ? addRegionEmoji(node.name) : node.name;
    let finalName = baseName;
    let suffix = 2;
    while (usedNames.has(finalName)) {
      finalName = `${baseName} (${suffix++})`;
    }
    usedNames.add(finalName);
    node.name = finalName;
    output.push(node);
  }

  return { nodes: output, duplicates, filteredOut };
}

export function matchRegionNodes(nodes, region) {
  const re = new RegExp(region.pattern, 'i');
  return nodes.filter((n) => re.test(n.name));
}

const VALID_RULE_TYPES = new Set([
  'DOMAIN',
  'DOMAIN-SUFFIX',
  'DOMAIN-KEYWORD',
  'IP-CIDR',
  'IP-CIDR6',
  'GEOIP',
  'GEOSITE',
  'RULE-SET',
  'MATCH',
  'FINAL',
]);

export function parseCustomRules(customText, defaultGroup = DEFAULT_GROUP, validPolicies = null) {
  const lines = String(customText ?? '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith('#') && !line.startsWith('//') && !line.startsWith(';'));

  if (!lines.length) return [];
  if (lines.length > 500) fail('自定义规则最多支持 500 条');

  const rules = [];
  let hasMatch = false;

  lines.forEach((line, index) => {
    if (line.length > 1000 || /[\x00-\x1f\x7f]/.test(line)) {
      fail(`第 ${index + 1} 行自定义规则包含非法字符或过长`);
    }
    const parts = line.split(',').map((p) => p.trim());
    let type = parts[0].toUpperCase();
    // Accept Quantumult X / Surge aliases smoothly
    if (type === 'HOST') type = 'DOMAIN';
    if (type === 'HOST-SUFFIX') type = 'DOMAIN-SUFFIX';
    if (type === 'HOST-KEYWORD') type = 'DOMAIN-KEYWORD';
    if (type === 'IP6-CIDR') type = 'IP-CIDR6';
    if (type === 'FINAL') type = 'MATCH';

    if (!VALID_RULE_TYPES.has(type)) {
      fail(`第 ${index + 1} 行规则类型不受支持：${parts[0]}`);
    }

    if (type === 'MATCH') {
      if (parts.length < 2 || index !== lines.length - 1) {
        fail(`第 ${index + 1} 行 MATCH/FINAL 必须是最后一条且包含目标策略`);
      }
      const policy = normalizePolicyName(parts[1]);
      if (validPolicies && !validPolicies.has(policy)) {
        fail(`第 ${index + 1} 行目标策略无效：${parts[1]}`);
      }
      rules.push({ type: 'MATCH', value: '', policy, noResolve: false });
      hasMatch = true;
      return;
    }

    if (parts.length < 3 || parts.length > 4 || !parts[1] || !parts[2]) {
      fail(`第 ${index + 1} 行规则格式无效：${line}`);
    }
    const policy = normalizePolicyName(parts[2]);
    if (validPolicies && !validPolicies.has(policy)) {
      fail(`第 ${index + 1} 行目标策略无效：${parts[2]}`);
    }
    const noResolve = parts.length === 4 && parts[3].toLowerCase() === 'no-resolve';
    if (parts.length === 4 && !noResolve) {
      fail(`第 ${index + 1} 行仅支持 no-resolve 附加参数`);
    }
    rules.push({ type, value: parts[1], policy, noResolve });
  });

  if (!hasMatch) {
    rules.push({ type: 'MATCH', value: '', policy: defaultGroup, noResolve: false });
  }
  return rules;
}

function normalizePolicyName(raw) {
  const upper = raw.toUpperCase();
  if (upper === 'DIRECT' || upper === 'REJECT' || upper === 'REJECT-DROP') return upper;
  return raw;
}

export function buildCanonicalRules({
  ruleMode = 'smart',
  customRules = '',
  groupName = DEFAULT_GROUP,
  blockAds = false,
  validPolicies = null,
} = {}) {
  const effectiveMode =
    ruleMode === 'custom' && !parseCustomRulesSafeHasLines(customRules)
      ? 'smart'
      : ruleMode === 'template'
        ? 'smart'
        : ruleMode;

  if (effectiveMode === 'custom') {
    return {
      mode: 'custom',
      rules: parseCustomRules(customRules, groupName, validPolicies),
    };
  }

  if (effectiveMode === 'global') {
    return {
      mode: 'global',
      rules: [
        ...LOCAL_CIDR_RULES,
        { type: 'MATCH', value: '', policy: groupName, noResolve: false },
      ],
    };
  }

  if (effectiveMode === 'direct_cn') {
    const rules = [...LOCAL_CIDR_RULES];
    if (blockAds) {
      rules.push({ type: 'GEOSITE', value: 'category-ads-all', policy: 'REJECT', noResolve: false });
    }
    rules.push(
      { type: 'GEOSITE', value: 'cn', policy: 'DIRECT', noResolve: false },
      { type: 'GEOIP', value: 'CN', policy: 'DIRECT', noResolve: true },
      { type: 'MATCH', value: '', policy: groupName, noResolve: false }
    );
    return { mode: 'direct_cn', rules };
  }

  // Default: 'smart'
  const rules = [...LOCAL_CIDR_RULES];
  if (blockAds) {
    rules.push({ type: 'GEOSITE', value: 'category-ads-all', policy: 'REJECT', noResolve: false });
  }
  for (const [policy, domains] of SERVICE_DOMAINS) {
    for (const domain of domains) {
      rules.push({ type: 'DOMAIN-SUFFIX', value: domain, policy, noResolve: false });
    }
  }
  rules.push(...TELEGRAM_CIDR_RULES);
  rules.push(
    { type: 'GEOSITE', value: 'cn', policy: 'DIRECT', noResolve: false },
    { type: 'GEOIP', value: 'CN', policy: 'DIRECT', noResolve: true },
    { type: 'MATCH', value: '', policy: groupName, noResolve: false }
  );
  return { mode: 'smart', rules };
}

function parseCustomRulesSafeHasLines(customText) {
  return String(customText ?? '')
    .split(/\r?\n/)
    .some((line) => {
      const t = line.trim();
      return t && !t.startsWith('#') && !t.startsWith('//') && !t.startsWith(';');
    });
}

export function buildGroupTopology(nodes, {
  ruleMode = 'smart',
  groupName = DEFAULT_GROUP,
  includeServiceGroups = null,
} = {}) {
  const nodeNames = nodes.map((n) => n.name);
  const useServices = includeServiceGroups !== null ? includeServiceGroups : ruleMode === 'smart';

  // Only keep region groups that actually have matching nodes!
  // This prevents empty proxy groups that crash Mihomo/sing-box/Surge.
  const activeRegions = [];
  const matchedSet = new Set();
  for (const region of REGION_GROUPS) {
    const matched = matchRegionNodes(nodes, region).map((n) => n.name);
    if (matched.length > 0) {
      activeRegions.push({ name: region.name, nodes: matched });
      matched.forEach((n) => matchedSet.add(n));
    }
  }
  const otherNodes = nodeNames.filter((n) => !matchedSet.has(n));
  if (activeRegions.length > 0 && otherNodes.length > 0) {
    activeRegions.push({ name: '其他地区', nodes: otherNodes });
  }

  const regionNames = activeRegions.map((r) => r.name);
  const groups = [];

  // 1. Main manual selector
  const mainProxies = [];
  if (nodeNames.length > 1) {
    mainProxies.push(AUTO_GROUP, FALLBACK_GROUP);
  }
  mainProxies.push(...regionNames, ...nodeNames, 'DIRECT');
  groups.push({
    name: groupName,
    type: 'select',
    proxies: mainProxies,
  });

  // 2. Auto url-test & Fallback (only when >1 node)
  if (nodeNames.length > 1) {
    groups.push({
      name: AUTO_GROUP,
      type: 'url-test',
      proxies: [...nodeNames],
      url: 'https://www.gstatic.com/generate_204',
      interval: 300,
      tolerance: 50,
    });
    groups.push({
      name: FALLBACK_GROUP,
      type: 'fallback',
      proxies: [...nodeNames],
      url: 'https://www.gstatic.com/generate_204',
      interval: 300,
    });
  }

  // 3. Service groups (clean hierarchy: parent/main + auto + active regions + DIRECT)
  if (useServices) {
    for (const svc of SERVICE_GROUPS) {
      const baseChoice = svc.parent || groupName;
      const choices = svc.direct
        ? ['DIRECT', baseChoice, ...(nodeNames.length > 1 ? [AUTO_GROUP] : []), ...regionNames]
        : [baseChoice, ...(nodeNames.length > 1 ? [AUTO_GROUP] : []), ...regionNames, 'DIRECT'];
      groups.push({
        name: svc.name,
        type: 'select',
        proxies: [...new Set(choices)],
      });
    }
  }

  // 4. Active region groups (url-test when multiple nodes? select with auto is best; let's use url-test for regions or select!)
  for (const region of activeRegions) {
    groups.push({
      name: region.name,
      type: region.nodes.length > 1 ? 'url-test' : 'select',
      proxies: [...region.nodes],
      ...(region.nodes.length > 1
        ? { url: 'https://www.gstatic.com/generate_204', interval: 300, tolerance: 50 }
        : {}),
    });
  }

  return groups;
}
