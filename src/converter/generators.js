/**
 * Multi-client full configuration generators.
 * Each client target emits BOTH proxy nodes AND full routing/group/DNS configuration.
 */

import { stringify as stringifyYaml } from 'yaml';
import {
  DEFAULT_GROUP,
  MAX_BYTES,
  REGION_GROUPS,
  RESERVED_POLICIES,
  SERVICE_GROUPS,
  base64Encode,
  buildCanonicalRules,
  buildFilterPattern,
  buildGroupTopology,
  fail,
  formatHostForUri,
  isPlainObject,
  sanitizeName,
  validateUrl,
} from './ir.js';
import { readYaml } from './parsers.js';

function cleanNameForIni(name) {
  return String(name).replace(/[=,;\r\n]/g, ' ').replace(/\s+/g, ' ').trim() || 'Node';
}

function cleanNameForQx(name) {
  return String(name).replace(/[=,;\r\n]/g, ' ').replace(/\s+/g, ' ').trim() || 'Node';
}

function formatClashRule(rule) {
  if (rule.type === 'MATCH') return `MATCH,${rule.policy}`;
  const parts = [rule.type, rule.value, rule.policy];
  if (rule.noResolve && (rule.type === 'IP-CIDR' || rule.type === 'IP-CIDR6' || rule.type === 'GEOIP')) {
    parts.push('no-resolve');
  }
  return parts.join(',');
}

// ---------------------------------------------------------------------------
// 1. Clash / Mihomo Generator
// ---------------------------------------------------------------------------

export function nodeToClashProxy(node) {
  const base = {
    name: node.name,
    type: node.type,
    server: node.server,
    port: node.port,
    udp: node.udp,
  };
  if (node.tfo) base.tfo = true;

  const { auth, tls, transport, extra } = node;

  const attachTransport = () => {
    const net = transport.type || 'tcp';
    if (net && net !== 'tcp') base.network = net;
    if (net === 'ws') {
      base['ws-opts'] = { path: transport.path || '/' };
      const headers = { ...(transport.headers || {}) };
      if (transport.host && !headers.Host) headers.Host = transport.host;
      if (Object.keys(headers).length) base['ws-opts'].headers = headers;
    } else if (net === 'grpc') {
      base['grpc-opts'] = { 'grpc-service-name': transport.serviceName || '' };
    } else if (net === 'h2') {
      base['h2-opts'] = { path: transport.path || '/' };
      if (transport.host) base['h2-opts'].host = [transport.host];
    } else if (net === 'http') {
      base['http-opts'] = { path: [transport.path || '/'] };
      if (transport.host) base['http-opts'].headers = { Host: [transport.host] };
    } else if (net === 'xhttp') {
      base['xhttp-opts'] = { path: transport.path || '/' };
      if (transport.host) base['xhttp-opts'].host = transport.host;
      if (transport.mode) base['xhttp-opts'].mode = transport.mode;
    } else if (net === 'httpupgrade') {
      base.network = 'ws';
      base['ws-opts'] = { path: transport.path || '/', 'v2ray-http-upgrade': true };
      if (transport.host) base['ws-opts'].headers = { Host: transport.host };
    }
  };

  const attachCommonTls = (sniKey = 'servername', forceTlsField = true) => {
    if (forceTlsField && tls.enabled) base.tls = true;
    if (tls.sni) base[sniKey] = tls.sni;
    if (tls.fp) base['client-fingerprint'] = tls.fp;
    if (tls.alpn && tls.alpn.length) base.alpn = [...tls.alpn];
    if (tls.skipCertVerify) base['skip-cert-verify'] = true;
    if (tls.reality && tls.reality.publicKey) {
      base['reality-opts'] = { 'public-key': tls.reality.publicKey };
      if (tls.reality.shortId) base['reality-opts']['short-id'] = tls.reality.shortId;
    }
  };

  switch (node.type) {
    case 'vless':
      base.uuid = auth.uuid;
      if (auth.flow) base.flow = auth.flow;
      attachCommonTls('servername', true);
      attachTransport();
      return base;

    case 'vmess':
      base.uuid = auth.uuid;
      base.alterId = Number(auth.alterId || 0);
      base.cipher = auth.cipher || 'auto';
      attachCommonTls('servername', true);
      attachTransport();
      return base;

    case 'trojan':
      base.password = auth.password;
      attachCommonTls('sni', false);
      attachTransport();
      return base;

    case 'ss':
      base.cipher = auth.cipher;
      base.password = auth.password;
      if (extra.plugin) {
        base.plugin = extra.plugin;
        if (isPlainObject(extra.pluginOpts) && Object.keys(extra.pluginOpts).length) {
          base['plugin-opts'] = extra.pluginOpts;
        }
      }
      return base;

    case 'ssr':
      base.cipher = auth.cipher;
      base.password = auth.password;
      base.protocol = auth.protocol;
      base.obfs = auth.obfs;
      if (auth.protocolParam) base['protocol-param'] = auth.protocolParam;
      if (auth.obfsParam) base['obfs-param'] = auth.obfsParam;
      return base;

    case 'hysteria2':
      base.password = auth.password;
      if (extra.ports) base.ports = String(extra.ports);
      if (extra.upMbps) base.up = String(extra.upMbps);
      if (extra.downMbps) base.down = String(extra.downMbps);
      if (auth.obfs) {
        base.obfs = auth.obfs;
        if (auth.obfsPassword) base['obfs-password'] = auth.obfsPassword;
      }
      if (extra.pinSHA256) base.fingerprint = extra.pinSHA256;
      attachCommonTls('sni', false);
      return base;

    case 'hysteria':
      base['auth-str'] = auth.password;
      base.protocol = extra.protocol || 'udp';
      base.up = String(extra.upMbps || '50');
      base.down = String(extra.downMbps || '100');
      if (auth.obfs) base.obfs = auth.obfs;
      attachCommonTls('sni', false);
      return base;

    case 'tuic':
      if (auth.uuid) {
        base.uuid = auth.uuid;
        base.password = auth.password || '';
      } else {
        base.token = auth.token || '';
      }
      if (extra.congestionController) base['congestion-controller'] = extra.congestionController;
      if (extra.udpRelayMode) base['udp-relay-mode'] = extra.udpRelayMode;
      if (extra.reduceRtt) base['reduce-rtt'] = true;
      if (extra.disableSni) base['disable-sni'] = true;
      attachCommonTls('sni', false);
      return base;

    case 'anytls':
      base.password = auth.password;
      attachCommonTls('sni', false);
      return base;

    case 'wireguard':
      base['private-key'] = auth.privateKey;
      base['public-key'] = auth.publicKey;
      if (auth.presharedKey) base['pre-shared-key'] = auth.presharedKey;
      if (auth.ip) base.ip = auth.ip;
      if (auth.ipv6) base.ipv6 = auth.ipv6;
      if (Array.isArray(auth.reserved)) base.reserved = auth.reserved;
      if (auth.mtu) base.mtu = auth.mtu;
      return base;

    case 'snell':
      base.psk = auth.psk;
      base.version = auth.version || 4;
      return base;

    case 'socks5':
    case 'http':
      if (auth.username) base.username = auth.username;
      if (auth.password) base.password = auth.password;
      if (tls.enabled) {
        base.tls = true;
        if (tls.sni) base.sni = tls.sni;
        if (tls.skipCertVerify) base['skip-cert-verify'] = true;
      }
      return base;

    default:
      return null;
  }
}

export function buildClashDns() {
  return {
    enable: true,
    ipv6: true,
    'enhanced-mode': 'fake-ip',
    'fake-ip-range': '198.18.0.1/16',
    'fake-ip-filter': [
      '*.lan',
      '*.local',
      'localhost.ptlogin2.qq.com',
      '+.msftconnecttest.com',
      '+.msftncsi.com',
    ],
    'default-nameserver': ['223.5.5.5', '119.29.29.29'],
    nameserver: ['https://doh.pub/dns-query', 'https://dns.alidns.com/dns-query'],
    fallback: ['https://1.1.1.1/dns-query', 'https://dns.google/dns-query'],
    'fallback-filter': {
      geoip: true,
      'geoip-code': 'CN',
      ipcidr: ['240.0.0.0/4'],
    },
  };
}

export function generateClash(nodes, options = {}) {
  const {
    groupName = DEFAULT_GROUP,
    ruleMode = 'smart',
    customRules = '',
    blockAds = false,
    enableDns = true,
    customTemplate = '',
    providerUrls = [],
    include = '',
    exclude = '',
    interval = 3600,
    clashProviderMode = false,
  } = options;

  // Custom Clash YAML template mode
  if (ruleMode === 'template' && customTemplate && customTemplate.trim()) {
    const doc = readYaml(customTemplate);
    if (!isPlainObject(doc) || !Array.isArray(doc['proxy-groups'])) {
      fail('自定义 Clash 模板必须包含 proxy-groups 数组');
    }
    doc.proxies = Array.isArray(doc.proxies) ? doc.proxies : [];
    doc.rules = Array.isArray(doc.rules) ? doc.rules : [];
    const targetGroup = doc['proxy-groups'].find((g) => isPlainObject(g) && g.name === groupName);
    if (!targetGroup) fail(`自定义模板中未找到名为「${groupName}」的策略组`);

    if (clashProviderMode && providerUrls.length) {
      doc['proxy-providers'] = isPlainObject(doc['proxy-providers']) ? doc['proxy-providers'] : {};
      targetGroup.use = Array.isArray(targetGroup.use) ? targetGroup.use : [];
      const used = new Set(Object.keys(doc['proxy-providers']));
      let idx = 1;
      for (const raw of new Set(providerUrls.map(validateUrl))) {
        let pName;
        do {
          pName = `Provider-${idx++}`;
        } while (used.has(pName));
        used.add(pName);
        const entry = {
          type: 'http',
          url: raw,
          interval: Math.max(900, Math.min(604800, Number(interval) || 3600)),
          path: `./providers/${pName}.yaml`,
          'size-limit': MAX_BYTES,
        };
        const incPat = buildFilterPattern(include);
        const excPat = buildFilterPattern(exclude);
        if (incPat) entry.filter = incPat;
        if (excPat) entry['exclude-filter'] = excPat;
        doc['proxy-providers'][pName] = entry;
        targetGroup.use.push(pName);
      }
      return {
        content: stringifyYaml(doc, { lineWidth: 0, aliasDuplicateObjects: false }),
        nodeCount: 0,
        providerCount: new Set(providerUrls).size,
        warnings: [],
      };
    }

    const clashProxies = [];
    const warnings = [];
    for (const node of nodes) {
      const converted = nodeToClashProxy(node);
      if (converted) clashProxies.push(converted);
      else warnings.push(`Clash 不支持节点「${node.name}」(${node.type})`);
    }
    if (!clashProxies.length) fail('没有可导出到 Clash 的有效节点');
    doc.proxies.push(...clashProxies);
    targetGroup.proxies = Array.isArray(targetGroup.proxies) ? targetGroup.proxies : [];
    targetGroup.proxies.push(...clashProxies.map((p) => p.name));
    return {
      content: stringifyYaml(doc, { lineWidth: 0, aliasDuplicateObjects: false }),
      nodeCount: clashProxies.length,
      warnings,
    };
  }

  // Provider mode (Mihomo proxy-providers without inline nodes)
  if (clashProviderMode && providerUrls.length) {
    const seconds = Number(interval) || 3600;
    if (!Number.isInteger(seconds) || seconds < 900 || seconds > 604800) {
      fail('自动更新间隔需在 900–604800 秒之间');
    }
    const providers = {};
    const providerNames = [];
    let idx = 1;
    for (const raw of new Set(providerUrls.map(validateUrl))) {
      const pName = `Sub-${idx++}`;
      providerNames.push(pName);
      const entry = {
        type: 'http',
        url: raw,
        interval: seconds,
        path: `./providers/${pName}.yaml`,
        'size-limit': MAX_BYTES,
      };
      const incPat = buildFilterPattern(include);
      const excPat = buildFilterPattern(exclude);
      if (incPat) entry.filter = incPat;
      if (excPat) entry['exclude-filter'] = excPat;
      providers[pName] = entry;
    }

    const useServices = ruleMode === 'smart' || (ruleMode === 'custom' && !customRules.trim());
    const regionNames = REGION_GROUPS.map((r) => r.name);
    const groups = [
      {
        name: groupName,
        type: 'select',
        proxies: ['自动选择', '故障转移', ...regionNames, 'DIRECT'],
        use: [...providerNames],
      },
      {
        name: '自动选择',
        type: 'url-test',
        use: [...providerNames],
        url: 'https://www.gstatic.com/generate_204',
        interval: 300,
        tolerance: 50,
      },
      {
        name: '故障转移',
        type: 'fallback',
        use: [...providerNames],
        url: 'https://www.gstatic.com/generate_204',
        interval: 300,
      },
    ];
    if (useServices) {
      for (const svc of SERVICE_GROUPS) {
        const base = svc.parent || groupName;
        groups.push({
          name: svc.name,
          type: 'select',
          proxies: svc.direct
            ? ['DIRECT', base, '自动选择', ...regionNames]
            : [base, '自动选择', ...regionNames, 'DIRECT'],
        });
      }
    }
    for (const r of REGION_GROUPS) {
      groups.push({
        name: r.name,
        type: 'url-test',
        use: [...providerNames],
        filter: `(?i)(${r.pattern})`,
        url: 'https://www.gstatic.com/generate_204',
        interval: 300,
        tolerance: 50,
      });
    }

    const validPolicies = new Set([...RESERVED_POLICIES, ...groups.map((g) => g.name)]);
    const { rules } = buildCanonicalRules({ ruleMode, customRules, groupName, blockAds, validPolicies });

    const doc = {
      'mixed-port': 7890,
      'allow-lan': false,
      mode: 'rule',
      'log-level': 'warning',
      ipv6: true,
      'unified-delay': true,
      'tcp-concurrent': true,
      ...(enableDns ? { dns: buildClashDns() } : {}),
      'proxy-providers': providers,
      'proxy-groups': groups,
      rules: rules.map(formatClashRule),
    };
    return {
      content: stringifyYaml(doc, { lineWidth: 0, aliasDuplicateObjects: false }),
      nodeCount: 0,
      providerCount: providerNames.length,
      warnings: [],
    };
  }

  // Standard Full Inline Mode (Nodes + Config in one file/link)
  const compatible = [];
  const clashProxies = [];
  const warnings = [];
  for (const node of nodes) {
    const converted = nodeToClashProxy(node);
    if (converted) {
      compatible.push(node);
      clashProxies.push(converted);
    } else {
      warnings.push(`Clash 跳过不支持的节点「${node.name}」(${node.type})`);
    }
  }
  if (!clashProxies.length) fail('没有可导出到 Clash / Mihomo 的有效节点');

  const groups = buildGroupTopology(compatible, { ruleMode, groupName });
  const validPolicies = new Set([...RESERVED_POLICIES, ...groups.map((g) => g.name), ...clashProxies.map((p) => p.name)]);
  const { rules } = buildCanonicalRules({ ruleMode, customRules, groupName, blockAds, validPolicies });

  const doc = {
    'mixed-port': 7890,
    'allow-lan': false,
    mode: 'rule',
    'log-level': 'warning',
    ipv6: true,
    'unified-delay': true,
    'tcp-concurrent': true,
    ...(enableDns ? { dns: buildClashDns() } : {}),
    proxies: clashProxies,
    'proxy-groups': groups,
    rules: rules.map(formatClashRule),
  };

  return {
    content: stringifyYaml(doc, { lineWidth: 0, aliasDuplicateObjects: false }),
    nodeCount: clashProxies.length,
    warnings,
  };
}

// ---------------------------------------------------------------------------
// 2. sing-box JSON Generator (1.11+ / 1.12+ clean schema)
// ---------------------------------------------------------------------------

function nodeToSingboxOutbound(node) {
  const { auth, tls, transport, extra } = node;
  const out = { tag: node.name, server: node.server, server_port: node.port };

  const buildTls = (forceEnabled = false) => {
    const enabled = forceEnabled || tls.enabled;
    if (!enabled) return undefined;
    const obj = { enabled: true };
    if (tls.sni) obj.server_name = tls.sni;
    if (tls.alpn && tls.alpn.length) obj.alpn = [...tls.alpn];
    if (tls.skipCertVerify) obj.insecure = true;
    if (tls.fp) obj.utls = { enabled: true, fingerprint: tls.fp };
    if (tls.reality && tls.reality.publicKey) {
      obj.reality = {
        enabled: true,
        public_key: tls.reality.publicKey,
        ...(tls.reality.shortId ? { short_id: tls.reality.shortId } : {}),
      };
      if (!obj.utls) obj.utls = { enabled: true, fingerprint: 'chrome' };
    }
    return obj;
  };

  const buildTransport = () => {
    const net = transport.type || 'tcp';
    if (net === 'tcp') return undefined;
    if (net === 'ws') {
      const t = { type: 'ws', path: transport.path || '/' };
      const headers = { ...(transport.headers || {}) };
      if (transport.host && !headers.Host) headers.Host = transport.host;
      if (Object.keys(headers).length) t.headers = headers;
      return t;
    }
    if (net === 'grpc') {
      return { type: 'grpc', service_name: transport.serviceName || '' };
    }
    if (net === 'http' || net === 'h2') {
      const t = { type: 'http', path: transport.path || '/' };
      if (transport.host) t.host = [transport.host];
      return t;
    }
    if (net === 'httpupgrade') {
      const t = { type: 'httpupgrade', path: transport.path || '/' };
      if (transport.host) t.host = transport.host;
      return t;
    }
    return null; // unsupported transport in sing-box (e.g. xhttp)
  };

  if (node.tfo) out.tcp_fast_open = true;

  switch (node.type) {
    case 'vless': {
      const tr = buildTransport();
      if (tr === null) return null;
      out.type = 'vless';
      out.uuid = auth.uuid;
      if (auth.flow) out.flow = auth.flow;
      const t = buildTls(false);
      if (t) out.tls = t;
      if (tr) out.transport = tr;
      return out;
    }
    case 'vmess': {
      const tr = buildTransport();
      if (tr === null) return null;
      out.type = 'vmess';
      out.uuid = auth.uuid;
      out.security = auth.cipher || 'auto';
      out.alter_id = Number(auth.alterId || 0);
      const t = buildTls(false);
      if (t) out.tls = t;
      if (tr) out.transport = tr;
      return out;
    }
    case 'trojan': {
      const tr = buildTransport();
      if (tr === null) return null;
      out.type = 'trojan';
      out.password = auth.password;
      out.tls = buildTls(true);
      if (tr) out.transport = tr;
      return out;
    }
    case 'ss': {
      out.type = 'shadowsocks';
      out.method = auth.cipher;
      out.password = auth.password;
      if (extra.plugin) {
        out.plugin = extra.plugin === 'obfs' ? 'obfs-local' : extra.plugin;
        if (isPlainObject(extra.pluginOpts)) {
          out.plugin_opts = Object.entries(extra.pluginOpts)
            .filter(([, v]) => v !== '' && v !== false && v !== undefined)
            .map(([k, v]) => (v === true ? k : `${k}=${v}`))
            .join(';');
        }
      }
      return out;
    }
    case 'hysteria2': {
      out.type = 'hysteria2';
      out.password = auth.password;
      if (extra.upMbps) out.up_mbps = parseInt(extra.upMbps, 10) || undefined;
      if (extra.downMbps) out.down_mbps = parseInt(extra.downMbps, 10) || undefined;
      if (auth.obfs) {
        out.obfs = { type: auth.obfs, password: auth.obfsPassword || '' };
      }
      out.tls = buildTls(true);
      return out;
    }
    case 'hysteria': {
      out.type = 'hysteria';
      out.auth_str = auth.password;
      out.up_mbps = parseInt(extra.upMbps, 10) || 50;
      out.down_mbps = parseInt(extra.downMbps, 10) || 100;
      if (auth.obfs) out.obfs = auth.obfs;
      out.tls = buildTls(true);
      return out;
    }
    case 'tuic': {
      if (!auth.uuid) return null; // sing-box supports TUIC v5 cleanly
      out.type = 'tuic';
      out.uuid = auth.uuid;
      out.password = auth.password || '';
      out.congestion_control = extra.congestionController || 'bbr';
      out.udp_relay_mode = extra.udpRelayMode || 'native';
      if (extra.reduceRtt) out.zero_rtt_handshake = true;
      out.tls = buildTls(true);
      return out;
    }
    case 'anytls': {
      out.type = 'anytls';
      out.password = auth.password;
      out.tls = buildTls(true);
      return out;
    }
    case 'wireguard': {
      out.type = 'wireguard';
      out.private_key = auth.privateKey;
      out.peer_public_key = auth.publicKey;
      if (auth.presharedKey) out.pre_shared_key = auth.presharedKey;
      const addrs = [auth.ip, auth.ipv6].filter(Boolean).map((a) => (a.includes('/') ? a : a.includes(':') ? `${a}/128` : `${a}/32`));
      if (addrs.length) out.local_address = addrs;
      if (Array.isArray(auth.reserved)) out.reserved = auth.reserved;
      if (auth.mtu) out.mtu = auth.mtu;
      return out;
    }
    case 'socks5': {
      out.type = 'socks';
      out.version = '5';
      if (auth.username) out.username = auth.username;
      if (auth.password) out.password = auth.password;
      return out;
    }
    case 'http': {
      out.type = 'http';
      if (auth.username) out.username = auth.username;
      if (auth.password) out.password = auth.password;
      const t = buildTls(false);
      if (t) out.tls = t;
      return out;
    }
    default:
      return null;
  }
}

export function generateSingbox(nodes, options = {}) {
  const {
    groupName = DEFAULT_GROUP,
    ruleMode = 'smart',
    customRules = '',
    blockAds = false,
    enableDns = true,
  } = options;

  const compatible = [];
  const nodeOutbounds = [];
  const warnings = [];

  for (const node of nodes) {
    const out = nodeToSingboxOutbound(node);
    if (out) {
      compatible.push(node);
      nodeOutbounds.push(out);
    } else {
      warnings.push(`sing-box 跳过不支持的节点「${node.name}」(${node.type}${node.transport.type !== 'tcp' ? '/' + node.transport.type : ''})`);
    }
  }
  if (!nodeOutbounds.length) fail('没有可导出到 sing-box 的有效节点');

  const mapPolicy = (p) => {
    if (p === 'DIRECT') return 'direct';
    if (p === 'REJECT' || p === 'REJECT-DROP') return '__REJECT__';
    return p;
  };

  const groups = buildGroupTopology(compatible, { ruleMode, groupName });
  const validPolicies = new Set([...RESERVED_POLICIES, ...groups.map((g) => g.name), ...compatible.map((n) => n.name)]);
  const { rules } = buildCanonicalRules({ ruleMode, customRules, groupName, blockAds, validPolicies });

  const groupOutbounds = groups.map((g) => {
    const members = g.proxies.map(mapPolicy).filter((x) => x !== '__REJECT__');
    if (g.type === 'url-test' || g.type === 'fallback') {
      return {
        type: 'urltest',
        tag: g.name,
        outbounds: members,
        url: g.url || 'https://www.gstatic.com/generate_204',
        interval: '5m',
        tolerance: g.tolerance || 50,
      };
    }
    return {
      type: 'selector',
      tag: g.name,
      outbounds: members,
      default: members[0],
    };
  });

  // Build route rules & remote SRS rule-sets
  const routeRules = [
    { action: 'sniff' },
    { protocol: 'dns', action: 'hijack-dns' },
    { ip_is_private: true, outbound: 'direct' },
  ];
  const ruleSets = new Map();
  let finalOutbound = groupName;

  const ensureSrs = (tag, url) => {
    if (!ruleSets.has(tag)) {
      ruleSets.set(tag, {
        tag,
        type: 'remote',
        format: 'binary',
        url,
        download_detour: groupName,
      });
    }
  };

  // Preserve rule order while batching adjacent identical (policy, field) entries cleanly
  const flushBatch = (batch) => {
    if (!batch) return;
    const entry = { [batch.field]: batch.values };
    if (batch.policy === '__REJECT__') entry.action = 'reject';
    else entry.outbound = batch.policy;
    routeRules.push(entry);
  };

  let currentBatch = null;
  for (const rule of rules) {
    if (rule.type === 'MATCH') {
      flushBatch(currentBatch);
      currentBatch = null;
      const mapped = mapPolicy(rule.policy);
      finalOutbound = mapped === '__REJECT__' ? 'direct' : mapped;
      continue;
    }
    // Private CIDRs already handled by ip_is_private
    if (
      (rule.type === 'IP-CIDR' || rule.type === 'IP-CIDR6') &&
      rule.policy === 'DIRECT' &&
      ['127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '::1/128', 'fc00::/7', 'fe80::/10'].includes(rule.value)
    ) {
      continue;
    }

    const mapped = mapPolicy(rule.policy);
    let field = null;
    let value = rule.value;

    if (rule.type === 'DOMAIN') field = 'domain';
    else if (rule.type === 'DOMAIN-SUFFIX') field = 'domain_suffix';
    else if (rule.type === 'DOMAIN-KEYWORD') field = 'domain_keyword';
    else if (rule.type === 'IP-CIDR' || rule.type === 'IP-CIDR6') field = 'ip_cidr';
    else if (rule.type === 'GEOSITE') {
      const code = rule.value.toLowerCase();
      const tag = `geosite-${code}`;
      ensureSrs(tag, `https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/${code}.srs`);
      field = 'rule_set';
      value = tag;
    } else if (rule.type === 'GEOIP') {
      const code = rule.value.toLowerCase();
      const tag = `geoip-${code}`;
      ensureSrs(tag, `https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geoip/${code}.srs`);
      field = 'rule_set';
      value = tag;
    } else if (rule.type === 'RULE-SET') {
      warnings.push(`sing-box 忽略未定义本地规则集：${rule.value}`);
      continue;
    }

    if (!field) continue;
    if (currentBatch && currentBatch.field === field && currentBatch.policy === mapped) {
      if (!currentBatch.values.includes(value)) currentBatch.values.push(value);
    } else {
      flushBatch(currentBatch);
      currentBatch = { field, policy: mapped, values: [value] };
    }
  }
  flushBatch(currentBatch);

  const config = {
    log: { level: 'warn', timestamp: true },
    ...(enableDns
      ? {
          dns: {
            servers: [
              { tag: 'google', address: 'https://dns.google/dns-query', detour: groupName },
              { tag: 'ali', address: 'https://223.5.5.5/dns-query', detour: 'direct' },
              { tag: 'local', address: 'local', detour: 'direct' },
            ],
            rules: [
              { outbound: 'any', server: 'ali' },
              ...(ruleSets.has('geosite-cn') ? [{ rule_set: 'geosite-cn', server: 'ali' }] : []),
            ],
            final: 'google',
            strategy: 'prefer_ipv4',
          },
        }
      : {}),
    inbounds: [
      {
        type: 'mixed',
        tag: 'mixed-in',
        listen: '127.0.0.1',
        listen_port: 7890,
      },
    ],
    outbounds: [
      ...groupOutbounds,
      ...nodeOutbounds,
      { type: 'direct', tag: 'direct' },
    ],
    route: {
      auto_detect_interface: true,
      final: finalOutbound,
      rules: routeRules,
      ...(ruleSets.size ? { rule_set: [...ruleSets.values()] } : {}),
    },
    experimental: {
      cache_file: { enabled: true },
    },
  };

  return {
    content: JSON.stringify(config, null, 2) + '\n',
    nodeCount: nodeOutbounds.length,
    warnings,
  };
}

// ---------------------------------------------------------------------------
// 3. Surge / Shadowrocket / Loon INI Config Generators
// ---------------------------------------------------------------------------

function nodeToSurgeLine(node, dialect = 'surge') {
  const name = cleanNameForIni(node.name);
  const { auth, tls, transport, extra } = node;
  const parts = [];

  const appendWs = () => {
    if (transport.type === 'ws') {
      parts.push('ws=true');
      parts.push(`ws-path=${transport.path || '/'}`);
      if (transport.host) parts.push(`ws-headers=Host:${transport.host}`);
    }
  };
  const appendTls = (explicitTlsFlag = true) => {
    if (explicitTlsFlag && tls.enabled) parts.push('tls=true');
    if (tls.sni) parts.push(`sni=${tls.sni}`);
    if (tls.skipCertVerify) parts.push('skip-cert-verify=true');
  };

  if (node.type === 'ss') {
    parts.push('ss', node.server, String(node.port), `encrypt-method=${auth.cipher}`, `password=${auth.password}`);
    if (node.udp) parts.push('udp-relay=true');
    if (node.tfo) parts.push('tfo=true');
    if (extra.plugin === 'obfs' && isPlainObject(extra.pluginOpts)) {
      parts.push(`obfs=${extra.pluginOpts.mode || 'http'}`);
      if (extra.pluginOpts.host) parts.push(`obfs-host=${extra.pluginOpts.host}`);
    }
    return `${name} = ${parts.join(', ')}`;
  }

  if (node.type === 'ssr') {
    if (dialect === 'surge') return null; // Surge does not support SSR
    if (dialect === 'loon') {
      parts.push(
        'ShadowsocksR',
        node.server,
        String(node.port),
        auth.cipher,
        `"${auth.password}"`,
        `protocol=${auth.protocol}`,
        `obfs=${auth.obfs}`
      );
    } else {
      // Shadowrocket
      parts.push(
        'ssr',
        node.server,
        String(node.port),
        `encrypt-method=${auth.cipher}`,
        `password=${auth.password}`,
        `protocol=${auth.protocol}`,
        `obfs=${auth.obfs}`
      );
    }
    if (auth.protocolParam) parts.push(`protocol-param=${auth.protocolParam}`);
    if (auth.obfsParam) parts.push(`obfs-param=${auth.obfsParam}`);
    if (node.udp) parts.push('udp-relay=true');
    return `${name} = ${parts.join(', ')}`;
  }

  if (node.type === 'vmess') {
    if (!['tcp', 'ws'].includes(transport.type)) return null;
    if (dialect === 'loon') {
      parts.push('vmess', node.server, String(node.port), auth.cipher || 'auto', `"${auth.uuid}"`, `transport=${transport.type}`);
      if (transport.type === 'ws') {
        parts.push(`path=${transport.path || '/'}`);
        if (transport.host) parts.push(`host=${transport.host}`);
      }
      if (tls.enabled) parts.push('over-tls=true');
      if (tls.sni) parts.push(`sni=${tls.sni}`);
      if (tls.skipCertVerify) parts.push('skip-cert-verify=true');
    } else {
      parts.push('vmess', node.server, String(node.port), `username=${auth.uuid}`, `encrypt-method=${auth.cipher || 'auto'}`);
      if ((auth.alterId || 0) === 0) parts.push('vmess-aead=true');
      appendTls(true);
      appendWs();
      if (node.udp) parts.push('udp-relay=true');
    }
    if (node.tfo) parts.push('tfo=true');
    return `${name} = ${parts.join(', ')}`;
  }

  if (node.type === 'vless') {
    if (dialect === 'surge') return null; // Surge does not support VLESS
    if (!['tcp', 'ws', 'grpc'].includes(transport.type)) return null;
    if (dialect === 'loon') {
      parts.push('VLESS', node.server, String(node.port), `"${auth.uuid}"`, `transport=${transport.type}`);
      if (auth.flow) parts.push(`flow=${auth.flow}`);
      if (transport.type === 'ws') {
        parts.push(`path=${transport.path || '/'}`);
        if (transport.host) parts.push(`host=${transport.host}`);
      }
      if (tls.enabled) parts.push('over-tls=true');
      if (tls.sni) parts.push(`sni=${tls.sni}`);
      if (tls.skipCertVerify) parts.push('skip-cert-verify=true');
      if (tls.reality && tls.reality.publicKey) {
        parts.push(`public-key="${tls.reality.publicKey}"`);
        if (tls.reality.shortId) parts.push(`short-id=${tls.reality.shortId}`);
      }
      if (node.udp) parts.push('udp=true');
    } else {
      // Shadowrocket
      parts.push('vless', node.server, String(node.port), `username=${auth.uuid}`);
      if (auth.flow) parts.push(`flow=${auth.flow}`);
      appendTls(true);
      if (tls.reality && tls.reality.publicKey) {
        parts.push(`reality-base64-pubkey=${tls.reality.publicKey}`);
        if (tls.reality.shortId) parts.push(`reality-hex-shortid=${tls.reality.shortId}`);
      }
      appendWs();
      if (transport.type === 'grpc') {
        parts.push('grpc=true');
        if (transport.serviceName) parts.push(`grpc-service-name=${transport.serviceName}`);
      }
      if (node.udp) parts.push('udp-relay=true');
    }
    return `${name} = ${parts.join(', ')}`;
  }

  if (node.type === 'trojan') {
    if (!['tcp', 'ws'].includes(transport.type)) return null;
    if (dialect === 'loon') {
      parts.push('trojan', node.server, String(node.port), `"${auth.password}"`);
      if (tls.sni) parts.push(`tls-name=${tls.sni}`);
      if (tls.skipCertVerify) parts.push('skip-cert-verify=true');
      if (transport.type === 'ws') {
        parts.push('transport=ws', `path=${transport.path || '/'}`);
        if (transport.host) parts.push(`host=${transport.host}`);
      }
      if (node.udp) parts.push('udp=true');
    } else {
      parts.push('trojan', node.server, String(node.port), `password=${auth.password}`);
      appendTls(false);
      appendWs();
      if (node.udp) parts.push('udp-relay=true');
    }
    if (node.tfo) parts.push('tfo=true');
    return `${name} = ${parts.join(', ')}`;
  }

  if (node.type === 'hysteria2') {
    if (dialect === 'loon') {
      parts.push('Hysteria2', node.server, String(node.port), `"${auth.password}"`);
      if (tls.sni) parts.push(`sni=${tls.sni}`);
      if (tls.skipCertVerify) parts.push('skip-cert-verify=true');
      if (auth.obfs === 'salamander' && auth.obfsPassword) {
        parts.push(`salamander-password=${auth.obfsPassword}`);
      }
      if (extra.downMbps) parts.push(`download-bandwidth=${parseInt(extra.downMbps, 10) || 100}`);
    } else {
      parts.push('hysteria2', node.server, String(node.port), `password=${auth.password}`);
      if (tls.sni) parts.push(`sni=${tls.sni}`);
      if (tls.skipCertVerify) parts.push('skip-cert-verify=true');
      if (auth.obfs) {
        parts.push(`obfs=${auth.obfs}`);
        if (auth.obfsPassword) parts.push(`obfs-password=${auth.obfsPassword}`);
      }
      if (extra.downMbps) parts.push(`download-bandwidth=${parseInt(extra.downMbps, 10) || 100}`);
    }
    return `${name} = ${parts.join(', ')}`;
  }

  if (node.type === 'tuic') {
    if (!auth.uuid && dialect === 'surge') return null;
    if (dialect === 'surge') {
      parts.push('tuic-v5', node.server, String(node.port), `password=${auth.password || ''}`, `uuid=${auth.uuid}`);
    } else if (dialect === 'loon') {
      parts.push('TUIC', node.server, String(node.port), `uuid=${auth.uuid || ''}`, `password=${auth.password || auth.token || ''}`, 'version=5');
    } else {
      parts.push('tuic', node.server, String(node.port), ...(auth.uuid ? [`uuid=${auth.uuid}`, `password=${auth.password || ''}`] : [`token=${auth.token || ''}`]));
    }
    if (tls.sni) parts.push(`sni=${tls.sni}`);
    if (tls.skipCertVerify) parts.push('skip-cert-verify=true');
    if (extra.alpn) parts.push(`alpn=${extra.alpn}`);
    return `${name} = ${parts.join(', ')}`;
  }

  if (node.type === 'snell') {
    if (dialect !== 'surge' && dialect !== 'shadowrocket') return null;
    parts.push('snell', node.server, String(node.port), `psk=${auth.psk}`, `version=${auth.version || 4}`);
    return `${name} = ${parts.join(', ')}`;
  }

  if (node.type === 'socks5') {
    parts.push(tls.enabled ? 'socks5-tls' : 'socks5', node.server, String(node.port));
    if (auth.username) parts.push(`username=${auth.username}`);
    if (auth.password) parts.push(`password=${auth.password}`);
    if (tls.enabled) appendTls(false);
    return `${name} = ${parts.join(', ')}`;
  }

  if (node.type === 'http') {
    parts.push(tls.enabled ? 'https' : 'http', node.server, String(node.port));
    if (auth.username) parts.push(`username=${auth.username}`);
    if (auth.password) parts.push(`password=${auth.password}`);
    if (tls.enabled) appendTls(false);
    return `${name} = ${parts.join(', ')}`;
  }

  return null;
}

function generateIniClient(nodes, options, dialect) {
  const {
    groupName = DEFAULT_GROUP,
    ruleMode = 'smart',
    customRules = '',
    blockAds = false,
    selfUrl = '',
    interval = 86400,
  } = options;

  const clientLabel = dialect === 'surge' ? 'Surge' : dialect === 'loon' ? 'Loon' : 'Shadowrocket';
  const compatible = [];
  const proxyLines = [];
  const warnings = [];

  for (const node of nodes) {
    const renamed = { ...node, name: cleanNameForIni(node.name) };
    const line = nodeToSurgeLine(renamed, dialect);
    if (line) {
      compatible.push(renamed);
      proxyLines.push(line);
    } else {
      warnings.push(`${clientLabel} 跳过不支持的节点「${node.name}」(${node.type}${node.transport.type !== 'tcp' ? '/' + node.transport.type : ''})`);
    }
  }
  if (!proxyLines.length) fail(`没有可导出到 ${clientLabel} 的有效节点`);

  const groups = buildGroupTopology(compatible, { ruleMode, groupName });
  const validPolicies = new Set([...RESERVED_POLICIES, ...groups.map((g) => g.name), ...compatible.map((n) => n.name)]);
  const { rules } = buildCanonicalRules({ ruleMode, customRules, groupName, blockAds, validPolicies });

  const out = [];
  if (dialect === 'surge' && selfUrl) {
    out.push(`#!MANAGED-CONFIG ${selfUrl} interval=${Math.max(900, Number(interval) || 86400)} strict=false`);
    out.push('');
  }

  out.push('[General]');
  if (dialect === 'surge') {
    out.push(
      'loglevel = notify',
      'ipv6 = true',
      'dns-server = 223.5.5.5, 119.29.29.29, system',
      'skip-proxy = 127.0.0.1, 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 100.64.0.0/10, localhost, *.local',
      'internet-test-url = http://www.gstatic.com/generate_204',
      'proxy-test-url = http://www.gstatic.com/generate_204',
      'test-timeout = 5'
    );
  } else if (dialect === 'shadowrocket') {
    out.push(
      'bypass-system = true',
      'skip-proxy = 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, localhost, *.local, captive.apple.com',
      'bypass-tun = 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4',
      'dns-server = 223.5.5.5, 119.29.29.29, system',
      'ipv6 = true',
      'prefer-ipv6 = false'
    );
  } else {
    // Loon
    out.push(
      'ipv6 = true',
      'dns-server = 223.5.5.5, 119.29.29.29, system',
      'skip-proxy = 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, localhost, *.local',
      'proxy-test-url = http://www.gstatic.com/generate_204',
      'test-timeout = 5'
    );
  }

  out.push('', '[Proxy]');
  if (dialect === 'surge') {
    out.push('DIRECT = direct', 'REJECT = reject');
  }
  out.push(...proxyLines);

  out.push('', '[Proxy Group]');
  for (const g of groups) {
    const members = g.proxies.join(', ');
    if (g.type === 'url-test') {
      out.push(`${g.name} = url-test, ${members}, url=${g.url || 'http://www.gstatic.com/generate_204'}, interval=${g.interval || 300}, tolerance=${g.tolerance || 50}`);
    } else if (g.type === 'fallback') {
      out.push(`${g.name} = fallback, ${members}, url=${g.url || 'http://www.gstatic.com/generate_204'}, interval=${g.interval || 300}`);
    } else {
      out.push(`${g.name} = select, ${members}`);
    }
  }

  out.push('', '[Rule]');
  for (const rule of rules) {
    if (rule.type === 'MATCH') {
      out.push(dialect === 'surge' ? `FINAL,${rule.policy},dns-failed` : `FINAL,${rule.policy}`);
      continue;
    }
    if (rule.type === 'GEOSITE') {
      // INI clients rely on GEOIP,CN,DIRECT and explicit domain rules instead of Mihomo GEOSITE
      continue;
    }
    const parts = [rule.type, rule.value, rule.policy];
    if (rule.noResolve && (rule.type === 'IP-CIDR' || rule.type === 'IP-CIDR6' || rule.type === 'GEOIP')) {
      parts.push('no-resolve');
    }
    out.push(parts.join(','));
  }

  return {
    content: out.join('\n') + '\n',
    nodeCount: proxyLines.length,
    warnings,
  };
}

export function generateSurge(nodes, options = {}) {
  return generateIniClient(nodes, options, 'surge');
}

export function generateShadowrocket(nodes, options = {}) {
  return generateIniClient(nodes, options, 'shadowrocket');
}

export function generateLoon(nodes, options = {}) {
  return generateIniClient(nodes, options, 'loon');
}

// ---------------------------------------------------------------------------
// 4. Quantumult X Generator
// ---------------------------------------------------------------------------

function nodeToQxLine(node) {
  const tag = cleanNameForQx(node.name);
  const { auth, tls, transport, extra } = node;
  const hp = `${formatHostForUri(node.server)}:${node.port}`;

  if (node.type === 'ss') {
    const parts = [`shadowsocks=${hp}`, `method=${auth.cipher}`, `password=${auth.password}`];
    if (extra.plugin === 'obfs' && isPlainObject(extra.pluginOpts)) {
      parts.push(`obfs=${extra.pluginOpts.mode || 'http'}`);
      if (extra.pluginOpts.host) parts.push(`obfs-host=${extra.pluginOpts.host}`);
    }
    if (node.tfo) parts.push('fast-open=true');
    parts.push(`udp-relay=${node.udp ? 'true' : 'false'}`);
    parts.push(`tag=${tag}`);
    return parts.join(', ');
  }

  if (node.type === 'vmess') {
    if (!['tcp', 'ws'].includes(transport.type)) return null;
    const parts = [`vmess=${hp}`, `method=${auth.cipher === 'auto' ? 'chacha20-poly1305' : auth.cipher || 'chacha20-poly1305'}`, `password=${auth.uuid}`];
    if (transport.type === 'ws') {
      parts.push(`obfs=${tls.enabled ? 'wss' : 'ws'}`);
      parts.push(`obfs-uri=${transport.path || '/'}`);
      if (transport.host || tls.sni) parts.push(`obfs-host=${transport.host || tls.sni}`);
    } else if (tls.enabled) {
      parts.push('obfs=over-tls');
      if (tls.sni) parts.push(`obfs-host=${tls.sni}`);
    }
    if (tls.enabled) parts.push(`tls-verification=${tls.skipCertVerify ? 'false' : 'true'}`);
    if ((auth.alterId || 0) === 0) parts.push('aead=true');
    if (node.tfo) parts.push('fast-open=true');
    parts.push(`udp-relay=${node.udp ? 'true' : 'false'}`);
    parts.push(`tag=${tag}`);
    return parts.join(', ');
  }

  if (node.type === 'trojan') {
    if (!['tcp', 'ws'].includes(transport.type)) return null;
    const parts = [`trojan=${hp}`, `password=${auth.password}`];
    if (transport.type === 'ws') {
      parts.push('obfs=wss', `obfs-uri=${transport.path || '/'}`);
      if (transport.host || tls.sni) parts.push(`obfs-host=${transport.host || tls.sni}`);
    } else {
      parts.push('over-tls=true');
      if (tls.sni) parts.push(`tls-host=${tls.sni}`);
    }
    parts.push(`tls-verification=${tls.skipCertVerify ? 'false' : 'true'}`);
    if (node.tfo) parts.push('fast-open=true');
    parts.push(`udp-relay=${node.udp ? 'true' : 'false'}`);
    parts.push(`tag=${tag}`);
    return parts.join(', ');
  }

  if (node.type === 'vless') {
    // QX supports VLESS without Reality (TCP/WS/TLS)
    if (tls.reality || !['tcp', 'ws'].includes(transport.type)) return null;
    const parts = [`vless=${hp}`, 'method=none', `password=${auth.uuid}`];
    if (transport.type === 'ws') {
      parts.push(`obfs=${tls.enabled ? 'wss' : 'ws'}`, `obfs-uri=${transport.path || '/'}`);
      if (transport.host || tls.sni) parts.push(`obfs-host=${transport.host || tls.sni}`);
    } else if (tls.enabled) {
      parts.push('obfs=over-tls');
      if (tls.sni) parts.push(`obfs-host=${tls.sni}`);
    }
    if (tls.enabled) parts.push(`tls-verification=${tls.skipCertVerify ? 'false' : 'true'}`);
    parts.push(`udp-relay=${node.udp ? 'true' : 'false'}`);
    parts.push(`tag=${tag}`);
    return parts.join(', ');
  }

  if (node.type === 'http') {
    const parts = [`http=${hp}`];
    if (auth.username) parts.push(`username=${auth.username}`);
    if (auth.password) parts.push(`password=${auth.password}`);
    if (tls.enabled) {
      parts.push('over-tls=true');
      if (tls.sni) parts.push(`tls-host=${tls.sni}`);
      parts.push(`tls-verification=${tls.skipCertVerify ? 'false' : 'true'}`);
    }
    parts.push(`tag=${tag}`);
    return parts.join(', ');
  }

  return null;
}

export function generateQx(nodes, options = {}) {
  const {
    groupName = DEFAULT_GROUP,
    ruleMode = 'smart',
    customRules = '',
    blockAds = false,
  } = options;

  const compatible = [];
  const serverLines = [];
  const warnings = [];

  for (const node of nodes) {
    const renamed = { ...node, name: cleanNameForQx(node.name) };
    const line = nodeToQxLine(renamed);
    if (line) {
      compatible.push(renamed);
      serverLines.push(line);
    } else {
      warnings.push(`Quantumult X 跳过不支持的节点「${node.name}」(${node.type}${node.tls.reality ? '/Reality' : ''})`);
    }
  }
  if (!serverLines.length) fail('没有可导出到 Quantumult X 的有效节点');

  const mapQxPolicy = (p) => {
    if (p === 'DIRECT') return 'direct';
    if (p === 'REJECT' || p === 'REJECT-DROP') return 'reject';
    return p;
  };

  const groups = buildGroupTopology(compatible, { ruleMode, groupName });
  const validPolicies = new Set([...RESERVED_POLICIES, ...groups.map((g) => g.name), ...compatible.map((n) => n.name)]);
  const { rules } = buildCanonicalRules({ ruleMode, customRules, groupName, blockAds, validPolicies });

  const out = [
    '[general]',
    'server_check_url=http://www.gstatic.com/generate_204',
    'geo_location_checker=http://ip-api.com/json/?lang=zh-CN',
    '',
    '[dns]',
    'server=223.5.5.5',
    'server=119.29.29.29',
    'server=1.1.1.1',
    '',
    '[policy]',
  ];

  for (const g of groups) {
    const members = g.proxies.map(mapQxPolicy).join(', ');
    if (g.type === 'url-test') {
      out.push(`url-latency-benchmark=${g.name}, ${members}, check-interval=${g.interval || 300}, tolerance=${g.tolerance || 50}`);
    } else if (g.type === 'fallback') {
      out.push(`available=${g.name}, ${members}`);
    } else {
      out.push(`static=${g.name}, ${members}`);
    }
  }

  out.push('', '[server_local]', ...serverLines, '', '[filter_local]');

  for (const rule of rules) {
    const target = mapQxPolicy(rule.policy);
    if (rule.type === 'MATCH') {
      out.push(`final, ${target}`);
    } else if (rule.type === 'DOMAIN') {
      out.push(`host, ${rule.value}, ${target}`);
    } else if (rule.type === 'DOMAIN-SUFFIX') {
      out.push(`host-suffix, ${rule.value}, ${target}`);
    } else if (rule.type === 'DOMAIN-KEYWORD') {
      out.push(`host-keyword, ${rule.value}, ${target}`);
    } else if (rule.type === 'IP-CIDR') {
      out.push(`ip-cidr, ${rule.value}, ${target}`);
    } else if (rule.type === 'IP-CIDR6') {
      out.push(`ip6-cidr, ${rule.value}, ${target}`);
    } else if (rule.type === 'GEOIP') {
      out.push(`geoip, ${rule.value.toLowerCase()}, ${target}`);
    }
  }

  return {
    content: out.join('\n') + '\n',
    nodeCount: serverLines.length,
    warnings,
  };
}

// ---------------------------------------------------------------------------
// 5. Universal Share URI & Base64 Generators
// ---------------------------------------------------------------------------

export function nodeToUri(node) {
  const { auth, tls, transport, extra } = node;
  const host = formatHostForUri(node.server);
  const hash = encodeURIComponent(node.name);

  switch (node.type) {
    case 'vless': {
      const q = new URLSearchParams();
      q.set('encryption', auth.encryption || 'none');
      if (auth.flow) q.set('flow', auth.flow);
      q.set('type', transport.type || 'tcp');
      if (tls.reality && tls.reality.publicKey) {
        q.set('security', 'reality');
        q.set('pbk', tls.reality.publicKey);
        if (tls.reality.shortId) q.set('sid', tls.reality.shortId);
      } else if (tls.enabled) {
        q.set('security', 'tls');
      } else {
        q.set('security', 'none');
      }
      if (tls.sni) q.set('sni', tls.sni);
      if (tls.fp) q.set('fp', tls.fp);
      if (tls.alpn && tls.alpn.length) q.set('alpn', tls.alpn.join(','));
      if (tls.skipCertVerify) q.set('allowInsecure', '1');
      if (transport.path) q.set('path', transport.path);
      if (transport.host) q.set('host', transport.host);
      if (transport.serviceName) q.set('serviceName', transport.serviceName);
      if (transport.mode) q.set('mode', transport.mode);
      return `vless://${encodeURIComponent(auth.uuid)}@${host}:${node.port}?${q.toString()}#${hash}`;
    }

    case 'vmess': {
      const payload = {
        v: '2',
        ps: node.name,
        add: node.server,
        port: String(node.port),
        id: auth.uuid,
        aid: String(auth.alterId || 0),
        scy: auth.cipher || 'auto',
        net: transport.type || 'tcp',
        type: 'none',
        host: transport.host || '',
        path: transport.path || (transport.type === 'grpc' ? transport.serviceName : ''),
        tls: tls.enabled ? 'tls' : '',
        sni: tls.sni || '',
        alpn: tls.alpn && tls.alpn.length ? tls.alpn.join(',') : '',
        fp: tls.fp || '',
      };
      if (tls.skipCertVerify) payload.allowInsecure = 1;
      return `vmess://${base64Encode(JSON.stringify(payload))}`;
    }

    case 'trojan': {
      const q = new URLSearchParams();
      q.set('security', 'tls');
      q.set('type', transport.type || 'tcp');
      if (tls.sni) q.set('sni', tls.sni);
      if (tls.fp) q.set('fp', tls.fp);
      if (tls.alpn && tls.alpn.length) q.set('alpn', tls.alpn.join(','));
      if (tls.skipCertVerify) q.set('allowInsecure', '1');
      if (transport.path) q.set('path', transport.path);
      if (transport.host) q.set('host', transport.host);
      if (transport.serviceName) q.set('serviceName', transport.serviceName);
      return `trojan://${encodeURIComponent(auth.password)}@${host}:${node.port}?${q.toString()}#${hash}`;
    }

    case 'ss': {
      const userinfo = base64Encode(`${auth.cipher}:${auth.password}`);
      let query = '';
      if (extra.plugin) {
        const pluginStr = [
          extra.plugin === 'obfs' ? 'obfs-local' : extra.plugin,
          ...Object.entries(extra.pluginOpts || {}).map(([k, v]) => (v === true ? k : `${k}=${v}`)),
        ].join(';');
        query = `?plugin=${encodeURIComponent(pluginStr)}`;
      }
      return `ss://${userinfo}@${host}:${node.port}${query}#${hash}`;
    }

    case 'ssr': {
      const base = `${node.server}:${node.port}:${auth.protocol}:${auth.cipher}:${auth.obfs}:${base64Encode(auth.password)}`;
      const q = new URLSearchParams();
      q.set('remarks', base64Encode(node.name));
      if (auth.obfsParam) q.set('obfsparam', base64Encode(auth.obfsParam));
      if (auth.protocolParam) q.set('protoparam', base64Encode(auth.protocolParam));
      return `ssr://${base64Encode(`${base}/?${q.toString()}`)}`;
    }

    case 'hysteria2': {
      const q = new URLSearchParams();
      if (tls.sni) q.set('sni', tls.sni);
      if (tls.alpn && tls.alpn.length) q.set('alpn', tls.alpn.join(','));
      if (tls.skipCertVerify) q.set('insecure', '1');
      if (auth.obfs) {
        q.set('obfs', auth.obfs);
        if (auth.obfsPassword) q.set('obfs-password', auth.obfsPassword);
      }
      if (extra.ports) q.set('mport', extra.ports);
      const qs = q.toString();
      return `hysteria2://${encodeURIComponent(auth.password)}@${host}:${node.port}${qs ? '?' + qs : ''}#${hash}`;
    }

    case 'hysteria': {
      const q = new URLSearchParams();
      if (auth.password) q.set('auth', auth.password);
      if (tls.sni) q.set('peer', tls.sni);
      if (tls.skipCertVerify) q.set('insecure', '1');
      if (extra.upMbps) q.set('upmbps', extra.upMbps);
      if (extra.downMbps) q.set('downmbps', extra.downMbps);
      if (auth.obfs) q.set('obfs', auth.obfs);
      return `hysteria://${host}:${node.port}?${q.toString()}#${hash}`;
    }

    case 'tuic': {
      const q = new URLSearchParams();
      if (tls.sni) q.set('sni', tls.sni);
      if (tls.alpn && tls.alpn.length) q.set('alpn', tls.alpn.join(','));
      if (tls.skipCertVerify) q.set('allow_insecure', '1');
      if (extra.congestionController) q.set('congestion_control', extra.congestionController);
      if (extra.udpRelayMode) q.set('udp_relay_mode', extra.udpRelayMode);
      const cred = auth.uuid
        ? `${encodeURIComponent(auth.uuid)}:${encodeURIComponent(auth.password || '')}`
        : encodeURIComponent(auth.token || '');
      const qs = q.toString();
      return `tuic://${cred}@${host}:${node.port}${qs ? '?' + qs : ''}#${hash}`;
    }

    case 'anytls': {
      const q = new URLSearchParams();
      if (tls.sni) q.set('sni', tls.sni);
      if (tls.fp) q.set('fp', tls.fp);
      if (tls.skipCertVerify) q.set('insecure', '1');
      const qs = q.toString();
      return `anytls://${encodeURIComponent(auth.password)}@${host}:${node.port}${qs ? '?' + qs : ''}#${hash}`;
    }

    case 'wireguard': {
      const q = new URLSearchParams();
      q.set('publickey', auth.publicKey);
      if (auth.presharedKey) q.set('presharedkey', auth.presharedKey);
      const addrs = [auth.ip, auth.ipv6].filter(Boolean);
      if (addrs.length) q.set('address', addrs.join(','));
      if (Array.isArray(auth.reserved)) q.set('reserved', auth.reserved.join(','));
      if (auth.mtu) q.set('mtu', String(auth.mtu));
      return `wireguard://${encodeURIComponent(auth.privateKey)}@${host}:${node.port}?${q.toString()}#${hash}`;
    }

    case 'socks5': {
      const cred = auth.username ? `${encodeURIComponent(auth.username)}:${encodeURIComponent(auth.password || '')}@` : '';
      return `socks5://${cred}${host}:${node.port}#${hash}`;
    }

    case 'http': {
      const scheme = tls.enabled ? 'https' : 'http';
      const cred = auth.username ? `${encodeURIComponent(auth.username)}:${encodeURIComponent(auth.password || '')}@` : '';
      return `${scheme}://${cred}${host}:${node.port}#${hash}`;
    }

    default:
      return null;
  }
}

export function generateUri(nodes) {
  const uris = [];
  const warnings = [];
  for (const node of nodes) {
    const uri = nodeToUri(node);
    if (uri) uris.push(uri);
    else warnings.push(`URI 模式跳过节点「${node.name}」(${node.type})`);
  }
  if (!uris.length) fail('没有可导出为分享链接的有效节点');
  return { content: uris.join('\n') + '\n', nodeCount: uris.length, warnings };
}

export function generateBase64(nodes) {
  const res = generateUri(nodes);
  return {
    content: base64Encode(res.content.trim()),
    nodeCount: res.nodeCount,
    warnings: res.warnings,
  };
}

export function generateTarget(target, nodes, options = {}) {
  const id = String(target || 'clash').toLowerCase();
  switch (id) {
    case 'clash':
    case 'mihomo':
      return generateClash(nodes, options);
    case 'singbox':
    case 'sing-box':
      return generateSingbox(nodes, options);
    case 'surge':
      return generateSurge(nodes, options);
    case 'shadowrocket':
    case 'rocket':
      return generateShadowrocket(nodes, options);
    case 'loon':
      return generateLoon(nodes, options);
    case 'qx':
    case 'quanx':
    case 'quantumultx':
      return generateQx(nodes, options);
    case 'uri':
      return generateUri(nodes);
    case 'base64':
    case 'v2ray':
      return generateBase64(nodes);
    default:
      fail(`不支持的目标客户端：${target}`);
  }
}

export const DEFAULT_TEMPLATE = stringifyYaml(
  {
    'mixed-port': 7890,
    'allow-lan': false,
    mode: 'rule',
    'log-level': 'warning',
    ipv6: true,
    'unified-delay': true,
    'tcp-concurrent': true,
    dns: buildClashDns(),
    proxies: [],
    'proxy-groups': [
      {
        name: DEFAULT_GROUP,
        type: 'select',
        proxies: ['DIRECT'],
      },
    ],
    rules: buildCanonicalRules({ ruleMode: 'direct_cn', groupName: DEFAULT_GROUP }).rules.map(formatClashRule),
  },
  { lineWidth: 0 }
);
