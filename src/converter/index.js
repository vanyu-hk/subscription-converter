/**
 * Public orchestrator for the universal subscription converter.
 */

import {
  DEFAULT_GROUP,
  MAX_BYTES,
  MAX_NODES,
  MAX_SOURCES,
  REGION_GROUPS,
  RULE_MODES,
  SAMPLE,
  TARGETS,
  TARGET_MAP,
  fail,
  matchRegionNodes,
  processNodes,
  urlList,
  validateUrl,
} from './ir.js';
import { parseSource, parseURI, readYaml } from './parsers.js';
import { DEFAULT_TEMPLATE, generateTarget, nodeToClashProxy, nodeToUri } from './generators.js';

export {
  DEFAULT_GROUP,
  DEFAULT_TEMPLATE,
  MAX_BYTES,
  MAX_NODES,
  MAX_SOURCES,
  REGION_GROUPS,
  RULE_MODES,
  SAMPLE,
  TARGETS,
  TARGET_MAP,
  generateTarget,
  nodeToClashProxy,
  nodeToUri,
  parseSource,
  parseURI,
  readYaml,
  urlList,
  validateUrl,
};

export function summarizeNodes(nodes) {
  const protocols = {};
  const regions = {};
  let insecure = 0;

  for (const node of nodes) {
    protocols[node.type] = (protocols[node.type] || 0) + 1;
    if (node.tls && node.tls.skipCertVerify) insecure++;
  }
  for (const region of REGION_GROUPS) {
    const count = matchRegionNodes(nodes, region).length;
    if (count > 0) regions[region.name] = count;
  }
  return { count: nodes.length, protocols, regions, insecure };
}

export function parseSources(sources = []) {
  const allNodes = [];
  const issues = [];
  const formats = [];
  let totalRaw = 0;

  sources.forEach((raw, idx) => {
    if (!raw || !String(raw).trim()) return;
    const parsed = parseSource(raw);
    formats.push(parsed.format);
    totalRaw += parsed.nodes.length + parsed.issues.length;
    if (totalRaw > MAX_NODES) fail(`全部来源的节点总数超过 ${MAX_NODES} 上限`);
    allNodes.push(...parsed.nodes);
    parsed.issues.slice(0, 40).forEach((msg) => {
      issues.push(sources.length > 1 ? `来源 ${idx + 1}：${msg}` : msg);
    });
  });

  return { nodes: allNodes, issues, formats, totalRaw };
}

export function convertSubscription({
  target = 'clash',
  sources = [],
  providerUrls = [],
  clashProviderMode = false,
  groupName = DEFAULT_GROUP,
  ruleMode = 'smart',
  customRules = '',
  customTemplate = '',
  blockAds = false,
  enableDns = true,
  include = '',
  exclude = '',
  dedupe = true,
  addEmoji = false,
  forceUdp = null,
  skipCertVerify = null,
  allowPartial = true,
  interval = 3600,
  selfUrl = '',
} = {}) {
  const targetInfo = TARGET_MAP[String(target).toLowerCase()];
  if (!targetInfo) fail(`不支持的目标客户端：${target}`);

  // Special case: Clash provider mode with upstream URLs only (no inline nodes required)
  if (targetInfo.id === 'clash' && clashProviderMode && providerUrls.length > 0 && !sources.length) {
    const out = generateTarget('clash', [], {
      groupName,
      ruleMode,
      customRules,
      customTemplate,
      blockAds,
      enableDns,
      providerUrls,
      include,
      exclude,
      interval,
      clashProviderMode: true,
    });
    return {
      target: targetInfo,
      content: out.content,
      nodes: [],
      stats: {
        totalRaw: 0,
        matched: 0,
        exported: 0,
        duplicates: 0,
        filteredOut: 0,
        providerCount: out.providerCount || providerUrls.length,
        protocols: {},
        regions: {},
        insecure: 0,
      },
      formats: ['Proxy-Provider URL'],
      issues: [],
      warnings: out.warnings || [],
    };
  }

  const parsed = parseSources(sources);
  if (parsed.issues.length && !allowPartial) {
    fail(`存在无法解析的节点（${parsed.issues[0]}）。可开启「跳过无法识别的节点」后重试。`);
  }

  const processed = processNodes(parsed.nodes, {
    include,
    exclude,
    dedupe,
    addEmoji,
    forceUdp,
    skipCertVerify,
  });

  if (!processed.nodes.length) {
    fail(parsed.issues[0] || '筛选或去重后没有可用节点，请检查输入内容或筛选关键词');
  }

  const out = generateTarget(targetInfo.id, processed.nodes, {
    groupName,
    ruleMode,
    customRules,
    customTemplate,
    blockAds,
    enableDns,
    providerUrls,
    include,
    exclude,
    interval,
    clashProviderMode: false,
    selfUrl,
  });

  const summary = summarizeNodes(processed.nodes);
  return {
    target: targetInfo,
    content: out.content,
    nodes: processed.nodes,
    stats: {
      totalRaw: parsed.totalRaw,
      matched: processed.nodes.length,
      exported: out.nodeCount,
      duplicates: processed.duplicates,
      filteredOut: processed.filteredOut,
      providerCount: 0,
      protocols: summary.protocols,
      regions: summary.regions,
      insecure: summary.insecure,
    },
    formats: [...new Set(parsed.formats)],
    issues: parsed.issues,
    warnings: out.warnings || [],
  };
}

export async function fetchDirect(raw, { fetcher = fetch, timeoutMs = 12000 } = {}) {
  const url = validateUrl(raw);
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs);
  let reader;
  try {
    const response = await fetcher(url, {
      method: 'GET',
      mode: 'cors',
      credentials: 'omit',
      redirect: 'follow',
      referrerPolicy: 'no-referrer',
      cache: 'no-store',
      signal: ctl.signal,
    });
    if (!response.ok) fail(`HTTP ${response.status}`);
    if (Number(response.headers.get('Content-Length')) > MAX_BYTES) {
      fail('订阅内容超过 2 MiB 限制');
    }
    if (!response.body) {
      const txt = await response.text();
      if (new TextEncoder().encode(txt).length > MAX_BYTES) fail('订阅内容超过 2 MiB 限制');
      return txt;
    }
    reader = response.body.getReader();
    let size = 0;
    const chunks = [];
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_BYTES) fail('订阅内容超过 2 MiB 限制');
      chunks.push(value);
    }
    const buffer = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) {
      buffer.set(chunk, offset);
      offset += chunk.length;
    }
    return new TextDecoder('utf-8', { fatal: false }).decode(buffer);
  } catch (err) {
    if (err instanceof Error && err.message.includes('2 MiB')) throw err;
    fail('浏览器直拉失败（常见原因为目标订阅未开启 CORS 跨域）。请连接到自有后端服务端拉取，或手动下载/粘贴节点内容。');
  } finally {
    clearTimeout(timer);
    if (reader) {
      try {
        await reader.cancel();
      } catch {
        // ignore
      }
    }
  }
}
