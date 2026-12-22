import assert from 'node:assert/strict';
import {
  DEFAULT_GROUP,
  DEFAULT_TEMPLATE,
  MAX_BYTES,
  SAMPLE,
  TARGETS,
  convertSubscription,
  fetchDirect,
  parseSource,
  parseURI,
  readYaml,
  urlList,
  validateUrl,
} from '../src/converter.mjs';

const b64 = (s) => Buffer.from(s, 'utf8').toString('base64');

// ---------------------------------------------------------------------------
// 1. Multi-protocol URI parsing (including real-world edge cases & 3x-ui)
// ---------------------------------------------------------------------------

assert.throws(() => parseURI('https://example.invalid/sub?token=DEMO'), /原始订阅链接/);
assert.throws(() => parseURI('http://example.invalid/api/profile'), /原始订阅链接/);
assert.equal(parseURI('https://proxy.example.invalid:443#demo').type, 'http');
assert.equal(parseSource('https://example.invalid/sub?token=DEMO').nodes.length, 0);
assert.throws(() => convertSubscription({sources:['https://example.invalid/sub?token=DEMO']}), /原始订阅链接/);
const sampleParsed = parseSource(SAMPLE);
assert.equal(sampleParsed.nodes.length, 6);
assert.deepEqual(sampleParsed.issues, []);

// Base64 & line-wrapped Base64
assert.equal(parseSource(b64(SAMPLE)).nodes.length, 6);
assert.equal(parseSource(b64(SAMPLE).replace(/(.{52})/g, '$1\n')).nodes.length, 6);

// VLESS Reality + IPv6 + non-root spx + extra harmless params (real 3x-ui link)
const vless = parseURI(
  'vless://00000000-0000-4000-8000-000000000002@[2001:db8::1]:24443?type=tcp&security=reality&flow=xtls-rprx-vision&sni=example.invalid&fp=chrome&pbk=DEMO-PBK&sid=ab12&spx=%2Frandom123&encryption=none&packetEncoding=xudp#V6%20100%'
);
assert.equal(vless.server, '2001:db8::1');
assert.equal(vless.auth.flow, 'xtls-rprx-vision');
assert.equal(vless.tls.reality.shortId, 'ab12');
assert.equal(vless.name, 'V6 100%');

// Hysteria2 with 3x-ui security=tls, mport, upmbps, obfs
const hy2 = parseURI(
  'hysteria2://DEMO-PASS@[2001:db8::2]:35443?alpn=h3&security=tls&sni=example.invalid&mport=40000-50000&downmbps=200#HY2-JP'
);
assert.equal(hy2.type, 'hysteria2');
assert.equal(hy2.tls.sni, 'example.invalid');
assert.deepEqual(hy2.tls.alpn, ['h3']);
assert.equal(hy2.extra.ports, '40000-50000');
assert.equal(hy2.tls.skipCertVerify, false);
assert.throws(() => parseURI('hy2://DEMO@example.invalid:443?security=none'), /仅支持 TLS/);

// Shadowsocks SIP002 + legacy + obfs plugin
const ssPlugin = parseURI(
  `ss://${b64('aes-128-gcm:pass123')}@demo.example.invalid:443?plugin=${encodeURIComponent('obfs-local;obfs=http;obfs-host=cdn.example.invalid')}#SS-Obfs`
);
assert.equal(ssPlugin.auth.cipher, 'aes-128-gcm');
assert.equal(ssPlugin.extra.plugin, 'obfs');
assert.equal(ssPlugin.extra.pluginOpts.host, 'cdn.example.invalid');

const ssLegacy = parseURI(`ss://${b64('chacha20-ietf-poly1305:secret@demo.example.invalid:8388')}#SS-Legacy`);
assert.equal(ssLegacy.auth.password, 'secret');

// Shadowrocket VMess format
const srVmess = parseURI(
  `vmess://${b64('auto:00000000-0000-4000-8000-000000000004@sr.example.invalid:443')}?remarks=SR-HK&obfs=websocket&path=/ws&obfsParam=sr.example.invalid&tls=1`
);
assert.equal(srVmess.type, 'vmess');
assert.equal(srVmess.name, 'SR-HK');
assert.equal(srVmess.transport.type, 'ws');
assert.equal(srVmess.tls.enabled, true);

// SSR, TUIC v4/v5, WireGuard, AnyTLS, Trojan with peer
const ssr = parseURI(
  'ssr://' + b64(`demo.example.invalid:443:origin:aes-128-cfb:plain:${b64('ssr-pwd')}/?remarks=${b64('SSR Demo')}`)
);
assert.equal(ssr.type, 'ssr');
assert.equal(ssr.name, 'SSR Demo');

const tuic4 = parseURI('tuic://EXAMPLE_TOKEN@demo.example.invalid:443#TUIC4');
assert.equal(tuic4.auth.token, 'EXAMPLE_TOKEN');

const wg = parseURI('wireguard://PRIV_KEY@wg.example.invalid:51820?publickey=PUB_KEY&address=10.0.0.2/32&reserved=1,2,3&mtu=1280#WG-US');
assert.equal(wg.type, 'wireguard');
assert.deepEqual(wg.auth.reserved, [1, 2, 3]);

const anytls = parseURI('anytls://secret@any.example.invalid:443?sni=any.example.invalid&fp=chrome#AnyTLS');
assert.equal(anytls.type, 'anytls');
assert.equal(anytls.tls.sni, 'any.example.invalid');

const trojanPeer = parseURI('trojan://secret@tj.example.invalid:443?peer=sni.example.invalid#TJ');
assert.equal(trojanPeer.tls.sni, 'sni.example.invalid');

// ---------------------------------------------------------------------------
// 2. Multi-client output (nodes + complete config) AND round-trip parsing!
// ---------------------------------------------------------------------------

for (const target of TARGETS) {
  const out = convertSubscription({
    target: target.id,
    sources: [SAMPLE],
    ruleMode: 'smart',
    enableDns: true,
    blockAds: true,
    selfUrl: `https://own.example.invalid/s/demo?target=${target.id}`,
  });
  assert(out.content.length > 50, `${target.id} output should not be empty`);
  assert(out.stats.exported > 0, `${target.id} should export nodes`);

  // Round-trip: every generated client output must be re-parseable!
  const reparsed = parseSource(out.content);
  assert.equal(
    reparsed.nodes.length,
    out.stats.exported,
    `${target.id} round-trip should preserve all exported nodes`
  );
}

// ---------------------------------------------------------------------------
// 3. Detailed per-client structural assertions
// ---------------------------------------------------------------------------

// Clash / Mihomo: no empty groups, no bogus empty-fallback, valid DNS, clean service groups
const clashOut = convertSubscription({
  target: 'clash',
  sources: [SAMPLE],
  ruleMode: 'smart',
  blockAds: true,
});
const clashDoc = readYaml(clashOut.content);
assert.equal(clashDoc.proxies.length, 6);
assert.equal(clashDoc.dns.enable, true);
assert(clashDoc['proxy-groups'].some((g) => g.name === DEFAULT_GROUP));
assert(clashDoc['proxy-groups'].some((g) => g.name === '自动选择' && g.type === 'url-test'));
assert(clashDoc['proxy-groups'].some((g) => g.name === '故障转移' && g.type === 'fallback'));
for (const g of clashDoc['proxy-groups']) {
  assert(Array.isArray(g.proxies) && g.proxies.length > 0, `Group ${g.name} must never be empty`);
  assert(!('empty-fallback' in g), `Group ${g.name} must not have invalid empty-fallback`);
}
assert(clashDoc.rules.includes('GEOSITE,category-ads-all,REJECT'));
assert(clashDoc.rules.includes('DOMAIN-SUFFIX,openai.com,OpenAI'));
assert.equal(clashDoc.rules.at(-1), `MATCH,${DEFAULT_GROUP}`);

// Clash Provider Mode
const fixtureURL = 'https://subscription.example.invalid/sub?token=DEMO_ONLY';
const clashProv = convertSubscription({
  target: 'clash',
  providerUrls: [fixtureURL, fixtureURL],
  clashProviderMode: true,
  include: '香港, 日本',
  exclude: '到期',
  interval: 3600,
});
const provDoc = readYaml(clashProv.content);
assert.equal(clashProv.stats.providerCount, 1);
assert.equal(provDoc['proxy-providers']['Sub-1'].url, fixtureURL);
assert.equal(provDoc['proxy-providers']['Sub-1'].filter, '(?i)(香港|日本)');
assert.equal(provDoc['proxy-providers']['Sub-1']['exclude-filter'], '(?i)(到期)');

// sing-box JSON: valid JSON, modern route actions + remote SRS + DNS + outbounds
const sbOut = convertSubscription({
  target: 'singbox',
  sources: [SAMPLE],
  ruleMode: 'smart',
  blockAds: true,
});
const sbDoc = JSON.parse(sbOut.content);
assert(sbDoc.dns.servers.length >= 2);
assert(sbDoc.outbounds.some((o) => o.type === 'vless' && o.tls?.reality?.enabled === true));
assert(sbDoc.outbounds.some((o) => o.type === 'hysteria2'));
assert(sbDoc.outbounds.some((o) => o.type === 'selector' && o.tag === DEFAULT_GROUP));
assert(sbDoc.route.rules.some((r) => r.action === 'sniff'));
assert(sbDoc.route.rules.some((r) => r.ip_is_private === true));
assert(sbDoc.route.rule_set.some((rs) => rs.tag === 'geosite-cn'));
assert(sbDoc.route.rule_set.some((rs) => rs.tag === 'geosite-category-ads-all'));
assert.equal(sbDoc.route.final, DEFAULT_GROUP);

// Surge: skips VLESS cleanly with warning, includes #!MANAGED-CONFIG, no dangling VLESS in [Proxy Group]
const surgeOut = convertSubscription({
  target: 'surge',
  sources: [SAMPLE],
  ruleMode: 'smart',
  selfUrl: 'https://own.example.invalid/s/demo?target=surge',
});
assert(surgeOut.content.startsWith('#!MANAGED-CONFIG https://own.example.invalid/s/demo?target=surge'));
assert(surgeOut.content.includes('[General]'));
assert(surgeOut.content.includes('[Proxy]'));
assert(surgeOut.content.includes('[Proxy Group]'));
assert(surgeOut.content.includes('[Rule]'));
assert(surgeOut.content.includes('FINAL,节点选择,dns-failed'));
assert(surgeOut.warnings.some((w) => w.includes('Surge 跳过不支持的节点')));
assert(!surgeOut.content.includes('美国 01 · Reality'));

// Shadowrocket: DOES support VLESS Reality + HY2 + Trojan + VMess + SS + TUIC (all 6!)
const srOut = convertSubscription({
  target: 'shadowrocket',
  sources: [SAMPLE],
  ruleMode: 'smart',
});
assert.equal(srOut.stats.exported, 6);
assert(srOut.content.includes('reality-base64-pubkey=DEMO_PUBLIC_KEY_NOT_REAL'));
assert(srOut.content.includes('FINAL,节点选择'));

// Loon: supports all 6!
const loonOut = convertSubscription({
  target: 'loon',
  sources: [SAMPLE],
  ruleMode: 'smart',
});
assert.equal(loonOut.stats.exported, 6);
assert(loonOut.content.includes('VLESS, us.example.invalid, 443'));
assert(loonOut.content.includes('Hysteria2, jp.example.invalid, 443'));

// Quantumult X: supports Trojan/VMess/SS, skips Reality/HY2/TUIC cleanly
const qxOut = convertSubscription({
  target: 'qx',
  sources: [SAMPLE],
  ruleMode: 'smart',
});
assert.equal(qxOut.stats.exported, 3);
assert(qxOut.content.includes('[server_local]'));
assert(qxOut.content.includes('[policy]'));
assert(qxOut.content.includes('[filter_local]'));
assert(qxOut.content.includes('host-suffix, openai.com, OpenAI'));
assert(qxOut.content.includes('final, 节点选择'));

// Custom rules transpiled across clients (Clash, sing-box, Surge, QX)
const customRules = 'DOMAIN-SUFFIX,internal.example.invalid,DIRECT\nDOMAIN-KEYWORD,openai,节点选择\nMATCH,节点选择';
const sbCustom = JSON.parse(
  convertSubscription({ target: 'singbox', sources: [SAMPLE], ruleMode: 'custom', customRules }).content
);
assert(sbCustom.route.rules.some((r) => r.domain_suffix?.includes('internal.example.invalid') && r.outbound === 'direct'));
assert(sbCustom.route.rules.some((r) => r.domain_keyword?.includes('openai') && r.outbound === DEFAULT_GROUP));

const qxCustom = convertSubscription({ target: 'qx', sources: [SAMPLE], ruleMode: 'custom', customRules });
assert(qxCustom.content.includes('host-suffix, internal.example.invalid, direct'));
assert(qxCustom.content.includes('host-keyword, openai, 节点选择'));

// ---------------------------------------------------------------------------
// 4. Dedupe, Filtering, Custom Clash Template, Security Checks
// ---------------------------------------------------------------------------

const deduped = convertSubscription({
  target: 'clash',
  sources: [SAMPLE, SAMPLE],
  include: '香港, 日本',
  exclude: '日本',
});
assert.equal(deduped.stats.exported, 1);
assert.equal(deduped.stats.duplicates, 1);

const customTplOut = convertSubscription({
  target: 'clash',
  sources: [SAMPLE],
  ruleMode: 'template',
  customTemplate: DEFAULT_TEMPLATE.replace('MATCH,节点选择', 'MATCH,DIRECT'),
});
assert.equal(readYaml(customTplOut.content).rules.at(-1), 'MATCH,DIRECT');

// Prototype pollution & URL validation & bounds
assert.throws(() => readYaml('__proto__: {polluted: true}'));
assert.equal({}.polluted, undefined);
assert.throws(() => parseSource('x'.repeat(MAX_BYTES + 1)));
for (const bad of ['http://example.invalid/', 'https://a:b@example.invalid/', 'https://example.invalid/#frag', 'file:///etc/passwd']) {
  assert.throws(() => validateUrl(bad));
}
assert.throws(() => urlList(Array.from({ length: 17 }, (_, i) => `https://example.invalid/${i}`).join('\n')));

// Direct fetch tests
let seenFetch;
const fetched = await fetchDirect(fixtureURL, {
  fetcher: async (url, opts) => {
    seenFetch = { url, opts };
    return new Response(SAMPLE);
  },
});
assert.equal(fetched, SAMPLE);
assert.equal(seenFetch.opts.credentials, 'omit');
assert.equal(seenFetch.opts.referrerPolicy, 'no-referrer');
await assert.rejects(
  fetchDirect(fixtureURL, { fetcher: async () => new Response('x'.repeat(MAX_BYTES + 1)) }),
  /2 MiB/
);

console.log('PASS: All JS universal multi-client conversion, round-trip, filtering, template, and security tests passed!');
