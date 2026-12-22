import {
  DEFAULT_GROUP,
  DEFAULT_TEMPLATE,
  MAX_BYTES,
  RULE_MODES,
  SAMPLE,
  TARGETS,
  TARGET_MAP,
  convertSubscription,
  fetchDirect,
  urlList,
} from './converter/index.js';
import { ServerClient, buildClientImportUrl, probeServer } from './api.js';

const $ = (id) => document.getElementById(id);
const adminView = Boolean($('view-links'));

const LINK_LABELS = [
  { key: 'auto', label: '通用自适应链接', sub: '按客户端 User-Agent 自动识别格式' },
  { key: 'clash', label: 'Clash / Mihomo', sub: 'Clash Verge / FlClash / Mihomo Party / Stash' },
  { key: 'singbox', label: 'sing-box', sub: 'SFI / SFA / SFM / Hiddify (JSON)' },
  { key: 'surge', label: 'Surge', sub: '含 #!MANAGED-CONFIG 自动更新头' },
  { key: 'shadowrocketNodes', label: 'Shadowrocket 节点订阅', sub: '复制到小火箭「首页」添加订阅（Base64 节点）' },
  { key: 'shadowrocket', label: 'Shadowrocket 完整配置', sub: '导入小火箭「配置」页，含节点与分流规则（.conf）' },
  { key: 'loon', label: 'Loon', sub: 'Loon 完整 .conf（含节点与分流）' },
  { key: 'qx', label: 'Quantumult X', sub: '含 [server_local] + [policy] + [filter_local]' },
  { key: 'base64', label: 'Base64 节点源', sub: 'V2RayN / Nekoray 通用节点订阅' },
  { key: 'uri', label: 'URI 节点源', sub: '原始分享链接列表' },
];

const state = {
  target: 'clash',
  hosted: false,
  api: new ServerClient(),
  editingId: null,
  editingName: '',
  latestContent: '',
  latestTarget: TARGET_MAP.clash,
  generation: 0,
  linksMasked: true,
  mgrLinksMasked: true,
};

// ---------------------------------------------------------------------------
// Theme & Navigation
// ---------------------------------------------------------------------------

function initTheme() {
  if (window.matchMedia('(prefers-color-scheme: dark)').matches) {
    document.documentElement.dataset.theme = 'dark';
  }
  $('theme-toggle').addEventListener('click', () => {
    const dark = document.documentElement.dataset.theme === 'dark';
    document.documentElement.dataset.theme = dark ? 'light' : 'dark';
  });
}

function switchTab(tab) {
  const isConvert = tab === 'convert';
  $('tab-convert').classList.toggle('active', isConvert);
  $('tab-links').classList.toggle('active', !isConvert);
  $('view-convert').hidden = !isConvert;
  $('view-links').hidden = isConvert;
}

// ---------------------------------------------------------------------------
// Status & Helpers
// ---------------------------------------------------------------------------

function setConvertStatus(msg, kind = '') {
  const el = $('convert-status');
  el.textContent = msg;
  el.dataset.kind = kind;
}

function setManagerStatus(msg, kind = '') {
  const el = $('manager-status');
  el.textContent = msg;
  el.dataset.kind = kind;
}

function collectOptions() {
  const ruleMode = $('opt-rule-mode').value;
  return {
    groupName: $('opt-group').value.trim() || DEFAULT_GROUP,
    ruleMode,
    customRules: $('opt-custom-rules').value,
    customTemplate: $('opt-custom-template').value,
    blockAds: $('opt-ads').checked,
    enableDns: $('opt-dns').checked,
    include: $('opt-include').value.trim(),
    exclude: $('opt-exclude').value.trim(),
    dedupe: $('opt-dedupe').checked,
    addEmoji: $('opt-emoji').checked,
    allowPartial: $('opt-partial').checked,
    clashProviderMode: $('opt-clash-provider').checked,
    interval: Math.max(300, Number($('opt-interval').value) || 1800),
    refreshInterval: Math.max(300, Number($('opt-interval').value) || 1800),
  };
}

function syncRuleModeUI() {
  const mode = $('opt-rule-mode').value;
  const info = RULE_MODES.find((r) => r.id === mode);
  $('rule-mode-desc').textContent = info ? info.description : '';
  $('custom-rules-wrap').hidden = mode !== 'custom';
  $('custom-template-wrap').hidden = mode !== 'template';
}

function renderTargetPills() {
  const wrap = $('target-pills');
  wrap.replaceChildren();
  for (const t of TARGETS) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'client-pill' + (t.id === state.target ? ' active' : '');
    btn.setAttribute('role', 'tab');
    btn.setAttribute('aria-selected', String(t.id === state.target));
    btn.dataset.target = t.id;
    btn.innerHTML = '';
    const label = document.createElement('span');
    label.textContent = t.name;
    const ext = document.createElement('span');
    ext.className = 'ext-tag';
    ext.textContent = '.' + t.ext;
    btn.append(label, ext);
    btn.addEventListener('click', () => {
      state.target = t.id;
      syncTargetUI();
      if ($('input-inline').value.trim() || $('input-urls').value.trim()) {
        runConvert();
      }
    });
    wrap.append(btn);
  }
  syncTargetUI();
}

function syncTargetUI() {
  const info = TARGET_MAP[state.target] || TARGET_MAP.clash;
  $('target-desc').textContent = info.description;
  for (const pill of $('target-pills').querySelectorAll('.client-pill')) {
    const active = pill.dataset.target === state.target;
    pill.classList.toggle('active', active);
    pill.setAttribute('aria-selected', String(active));
  }
  $('btn-download').textContent = `下载 ${info.name} 配置 (.${info.ext})`;
}

function renderStats(stats, issues = [], warnings = [], userinfo = '') {
  const bar = $('result-stats');
  bar.replaceChildren();

  const addChip = (text, primary = false) => {
    const chip = document.createElement('span');
    chip.className = 'stat-chip' + (primary ? ' primary' : '');
    chip.textContent = text;
    bar.append(chip);
  };

  if (stats.providerCount) {
    addChip(`Provider 源 × ${stats.providerCount}`, true);
  } else {
    addChip(`已导出 ${stats.exported ?? stats.count ?? 0} 个节点`, true);
    if (stats.duplicates) addChip(`去重 ${stats.duplicates}`);
    if (stats.filteredOut) addChip(`过滤 ${stats.filteredOut}`);
  }

  for (const [proto, count] of Object.entries(stats.protocols || {})) {
    addChip(`${proto.toUpperCase()} × ${count}`);
  }
  for (const [region, count] of Object.entries(stats.regions || {})) {
    addChip(`${region} ${count}`);
  }
  if (stats.insecure) {
    addChip(`跳过证书验证 ${stats.insecure}`);
  }
  if (userinfo) {
    addChip('含上游流量信息');
  }

  const allWarns = [...(issues || []), ...(warnings || [])];
  const warnList = $('result-warnings');
  warnList.replaceChildren();
  if (allWarns.length) {
    warnList.hidden = false;
    for (const w of allWarns.slice(0, 12)) {
      const li = document.createElement('li');
      li.textContent = w;
      warnList.append(li);
    }
    if (allWarns.length > 12) {
      const li = document.createElement('li');
      li.textContent = `另有 ${allWarns.length - 12} 条提示…`;
      warnList.append(li);
    }
  } else {
    warnList.hidden = true;
  }
}

function renderLinksList(container, links, { profileName = 'Vanyu', masked = true, onStatus }) {
  container.replaceChildren();
  for (const item of LINK_LABELS) {
    const url = item.key === 'shadowrocketNodes' ? links.shadowrocketNodes : links[item.key];
    if (!url) continue;

    const row = document.createElement('div');
    row.className = 'link-row';

    const labelWrap = document.createElement('div');
    labelWrap.className = 'link-row-label';
    labelWrap.textContent = item.label;
    const sub = document.createElement('small');
    sub.textContent = item.sub;
    labelWrap.append(sub);

    const input = document.createElement('input');
    input.type = masked ? 'password' : 'text';
    input.readOnly = true;
    input.value = url;
    input.autocomplete = 'off';

    const actions = document.createElement('div');
    actions.className = 'link-row-actions';

    const copyBtn = document.createElement('button');
    copyBtn.type = 'button';
    copyBtn.className = 'btn btn-sm btn-ghost';
    copyBtn.textContent = '复制';
    copyBtn.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(url);
        onStatus(`已复制「${item.label}」订阅链接。`, 'ok');
      } catch {
        input.type = 'text';
        input.focus();
        input.select();
        onStatus('浏览器拦截了剪贴板，已选中链接，请手动复制。');
      }
    });
    actions.append(copyBtn);

    const importUrl = buildClientImportUrl(item.key, url, profileName);
    if (importUrl) {
      const importLink = document.createElement('a');
      importLink.className = 'btn btn-sm btn-accent';
      importLink.href = importUrl;
      importLink.textContent = '导入';
      importLink.rel = 'noopener noreferrer';
      actions.append(importLink);
    }

    row.append(labelWrap, input, actions);
    container.append(row);
  }
}

function setMaskedForList(container, masked) {
  for (const input of container.querySelectorAll('input')) {
    input.type = masked ? 'password' : 'text';
  }
}

// ---------------------------------------------------------------------------
// Conversion Flow
// ---------------------------------------------------------------------------

function checkInlineAddress(text) {
  const lines = String(text || '').trim().split(/\r?\n/).filter(Boolean);
  for (const line of lines) {
    if (!/^https?:\/\//i.test(line.trim())) continue;
    try { 
      const url = new URL(line.trim());
      const proxyKeys = new Set(['sni', 'insecure', 'allowInsecure', 'remarks']);
      if (url.pathname !== '/' || [...url.searchParams.keys()].some(k => !proxyKeys.has(k))) {
        throw new Error('HTTPS 订阅地址请粘贴到第一个输入框，第二个输入框留空。');
      }
    } catch (e) {
      if (e.message.includes('第一个输入框')) throw e;
    }
  }
}

async function runConvert() {
  const ticket = ++state.generation;
  $('btn-generate').disabled = true;
  setConvertStatus('正在解析节点并生成客户端配置…');

  try {
    const opts = collectOptions();
    const rawUrls = $('input-urls').value;
    const urls = rawUrls.trim() ? urlList(rawUrls) : [];
    const inlineText = $('input-inline').value.trim();
    checkInlineAddress(inlineText);

    if (!urls.length && !inlineText) {
      throw new Error('请填写上游订阅链接，或粘贴/导入节点内容。');
    }

    // Prefer authenticated backend for upstream URL fetching (no browser CORS limits!)
    if (urls.length && state.hosted && state.api.isAuthenticated() && !(state.target === 'clash' && opts.clashProviderMode)) {
      const resp = await state.api.convertOnServer({
        target: state.target,
        sources: urls,
        inlineContent: inlineText,
        options: opts,
      });
      if (ticket !== state.generation) return;
      state.latestContent = resp.content;
      state.latestTarget = TARGET_MAP[state.target];
      $('output-preview').value = resp.content;
      $('result-area').hidden = false;
      renderStats(resp.stats || {}, resp.issues, resp.warnings, resp.userinfo);
      setConvertStatus(`已通过服务端生成 ${state.latestTarget.name} 完整配置（含节点与分流规则）。`, 'ok');
      return;
    }

    // Pure browser local conversion
    const sources = inlineText ? [inlineText] : [];
    const useProviderOnly = state.target === 'clash' && opts.clashProviderMode && urls.length > 0 && !inlineText;

    if (!useProviderOnly && urls.length) {
      for (const u of urls) {
        if (ticket !== state.generation) return;
        sources.push(await fetchDirect(u));
      }
    }
    if (ticket !== state.generation) return;

    const result = convertSubscription({
      target: state.target,
      sources,
      providerUrls: urls,
      ...opts,
    });

    state.latestContent = result.content;
    state.latestTarget = result.target;
    $('output-preview').value = result.content;
    $('result-area').hidden = false;
    renderStats(result.stats, result.issues, result.warnings);
    setConvertStatus(`已生成 ${result.target.name} 完整配置（${result.target.hasConfig ? '含节点与分流配置' : '节点列表'}）。`, 'ok');
  } catch (err) {
    if (ticket === state.generation) {
      setConvertStatus(err instanceof Error ? err.message : '转换失败', 'error');
    }
  } finally {
    if (ticket === state.generation) {
      $('btn-generate').disabled = false;
    }
  }
}

// ---------------------------------------------------------------------------
// Hosted Profile Actions
// ---------------------------------------------------------------------------

function syncHostedVisibility() {
  const authed = state.hosted && state.api.isAuthenticated();
  $('btn-save-hosted').hidden = !state.hosted;
  $('btn-save-hosted').textContent = state.editingId
    ? '更新托管配置（原链接不变）'
    : '生成在线订阅链接';
  if (!adminView) {
    $('public-hosted-options').hidden = !state.hosted;
    $('btn-generate').className = state.hosted ? 'btn btn-ghost' : 'btn btn-primary';
  }
  if (adminView) {
    $('manager-body').hidden = !authed;
    $('btn-logout').hidden = !authed;
  }
}

async function handleSaveHosted() {
  if (!state.hosted) return;
  if (!adminView) return confirmSaveHosted();
  if (adminView && !state.api.isAuthenticated()) {
    switchTab('links');
    setManagerStatus('请先输入管理员令牌连接服务端，然后再保存托管订阅。', 'error');
    $('admin-token').focus();
    return;
  }
  if (state.editingId) {
    $('save-profile-name').value = state.editingName;
  }
  $('save-inline-bar').hidden = false;
  $('save-profile-name').focus();
}

async function confirmSaveHosted() {
  const name = $('save-profile-name').value.trim() || (adminView ? '' : 'Vanyu 订阅');
  if (!name) {
    setConvertStatus('请输入托管配置名称。', 'error');
    return;
  }
  const btn = $(adminView ? 'btn-confirm-save' : 'btn-save-hosted');
  if (btn.disabled) return;
  const selectedTarget = state.target;
  const originalLabel = btn.textContent;
  btn.disabled = true;
  btn.textContent = '正在生成…';
  setConvertStatus('正在保存并拉取解析节点…');

  try {
    const opts = collectOptions();
    const rawUrls = $('input-urls').value;
    const sources = rawUrls.trim() ? urlList(rawUrls) : [];
    const inlineContent = $('input-inline').value;
    checkInlineAddress(inlineContent);
    if (!sources.length && !inlineContent.trim()) {
      throw new Error('请至少提供上游订阅链接或内联节点内容');
    }
    const payload = { name, sources, inlineContent, options: opts };

    if (state.editingId) {
      const resp = await state.api.updateProfile(state.editingId, payload);
      state.editingName = name;
      $('editing-name').textContent = name;
      if (adminView) $('save-inline-bar').hidden = true;
      setConvertStatus(`已热更新「${name}」（共 ${resp.stats?.count ?? 0} 个节点），原有全客户端订阅链接保持不变。`, 'ok');
      await refreshProfilesList();
    } else {
      const resp = adminView ? await state.api.createProfile(payload) : await state.api.createPublicProfile(payload);
      if (adminView) $('save-inline-bar').hidden = true;
      state.linksMasked = true;
      const visibleLinks = adminView
        ? { ...resp.links, shadowrocketNodes: resp.links.base64 }
        : selectedTarget === 'shadowrocket'
          ? { shadowrocketNodes: resp.links.base64, shadowrocket: resp.links.shadowrocket }
          : { [selectedTarget]: resp.links[selectedTarget] };
      renderLinksList($('created-links-list'), visibleLinks, {
        profileName: name,
        masked: state.linksMasked,
        onStatus: setConvertStatus,
      });
      $('created-links-box').hidden = false;
      setConvertStatus(`已创建「${name}」（共 ${resp.stats?.count ?? 0} 个节点），下方为订阅链接，可复制到客户端。`, 'ok');
      await refreshProfilesList();
    }
  } catch (err) {
    setConvertStatus(err instanceof Error ? err.message : '保存托管配置失败', 'error');
  } finally {
    btn.disabled = false;
    btn.textContent = originalLabel;
  }
}

async function refreshProfilesList() {
  if (!state.api.isAuthenticated()) return;
  const { profiles } = await state.api.listProfiles();
  const list = $('profiles-list');
  list.replaceChildren();

  if (!profiles.length) {
    const empty = document.createElement('p');
    empty.className = 'hint';
    empty.textContent = '暂无已托管的配置。请切换到「订阅转换」标签创建一份多客户端订阅。';
    list.append(empty);
    return;
  }

  for (const p of profiles) {
    const item = document.createElement('div');
    item.className = 'profile-item';

    const left = document.createElement('div');
    const title = document.createElement('div');
    title.className = 'profile-title';
    title.textContent = p.name;
    const meta = document.createElement('div');
    meta.className = 'profile-meta';
    const modeLabel = RULE_MODES.find((r) => r.id === p.ruleMode)?.name || p.ruleMode;
    meta.textContent = `节点 ${p.nodeCount} 个 · 上游源 ${p.sourceCount} 个 · ${modeLabel} · 更新于 ${p.updated}`;
    left.append(title, meta);

    const actions = document.createElement('div');
    actions.className = 'action-row compact';

    const makeBtn = (text, cls, fn) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = `btn btn-sm ${cls}`;
      b.textContent = text;
      b.addEventListener('click', async () => {
        b.disabled = true;
        try {
          await fn();
        } catch (err) {
          setManagerStatus(err instanceof Error ? err.message : '操作失败', 'error');
        } finally {
          b.disabled = false;
        }
      });
      return b;
    };

    actions.append(
      makeBtn('编辑更新', 'btn-ghost', async () => {
        const detail = await state.api.getProfile(p.id);
        loadProfileIntoEditor(detail);
        switchTab('convert');
        setConvertStatus(`已载入「${detail.name}」，修改后点击「更新托管配置」即可热更新。`, 'ok');
      }),
      makeBtn('刷新上游', 'btn-ghost', async () => {
        const r = await state.api.refreshProfile(p.id);
        setManagerStatus(`已刷新「${p.name}」，当前有效节点 ${r.stats?.count ?? 0} 个。`, 'ok');
        await refreshProfilesList();
      }),
      makeBtn('轮换链接', 'btn-ghost', async () => {
        if (!confirm(`确认轮换「${p.name}」的订阅链接？旧链接会立即失效！`)) return;
        const r = await state.api.rotateProfile(p.id);
        state.mgrLinksMasked = true;
        $('manager-links-title').textContent = `「${p.name}」的新多客户端订阅链接`;
        renderLinksList($('manager-links-list'), { ...r.links, shadowrocketNodes: r.links.base64 }, {
          profileName: p.name,
          masked: state.mgrLinksMasked,
          onStatus: setManagerStatus,
        });
        $('manager-links-card').hidden = false;
        setManagerStatus(`已轮换「${p.name}」，旧链接已立即失效。`, 'ok');
        await refreshProfilesList();
      }),
      makeBtn('撤销删除', 'btn-danger', async () => {
        if (!confirm(`确认永久删除「${p.name}」？所有客户端订阅链接将立即失效。`)) return;
        await state.api.deleteProfile(p.id);
        if (state.editingId === p.id) exitEditingMode();
        $('manager-links-card').hidden = true;
        setManagerStatus(`已删除「${p.name}」。`, 'ok');
        await refreshProfilesList();
      })
    );

    item.append(left, actions);
    list.append(item);
  }
}

function loadProfileIntoEditor(detail) {
  state.editingId = detail.id;
  state.editingName = detail.name;
  $('editing-name').textContent = detail.name;
  $('editing-banner').hidden = false;
  $('input-urls').value = (detail.sources || []).join('\n');
  $('input-inline').value = detail.inlineContent || detail.legacyYaml || '';
  const opts = detail.options || {};
  $('opt-rule-mode').value = opts.ruleMode || 'smart';
  $('opt-group').value = opts.groupName || DEFAULT_GROUP;
  $('opt-include').value = opts.include || '';
  $('opt-exclude').value = opts.exclude || '';
  $('opt-custom-rules').value = opts.customRules || '';
  $('opt-custom-template').value = opts.customTemplate || DEFAULT_TEMPLATE;
  $('opt-dns').checked = opts.enableDns !== false;
  $('opt-dedupe').checked = opts.dedupe !== false;
  $('opt-emoji').checked = Boolean(opts.addEmoji);
  $('opt-ads').checked = Boolean(opts.blockAds);
  $('opt-interval').value = String(opts.refreshInterval || 1800);
  syncRuleModeUI();
  syncHostedVisibility();
}

function exitEditingMode() {
  state.editingId = null;
  state.editingName = '';
  if (adminView) $('editing-banner').hidden = true;
  if (adminView) $('save-inline-bar').hidden = true;
  syncHostedVisibility();
}

function clearAllSensitive() {
  state.generation++;
  state.latestContent = '';
  $('input-urls').value = '';
  $('input-inline').value = '';
  $('output-preview').value = '';
  $('result-area').hidden = true;
  $('created-links-box').hidden = true;
  $('created-links-list').replaceChildren();
  if (adminView) $('save-inline-bar').hidden = true;
  $('save-profile-name').value = '';
  $('input-file').value = '';
  $('input-template-file').value = '';
  exitEditingMode();
  setConvertStatus('已清空所有敏感输入与生成预览。');
}

function logoutManager() {
  state.api.setToken('');
  $('admin-token').value = '';
  $('profiles-list').replaceChildren();
  $('manager-links-card').hidden = true;
  $('manager-links-list').replaceChildren();
  exitEditingMode();
  syncHostedVisibility();
  setManagerStatus('已断开管理会话并清除内存令牌。');
}

// ---------------------------------------------------------------------------
// Wire Up Events & Bootstrap
// ---------------------------------------------------------------------------

async function init() {
  initTheme();
  $('opt-custom-template').value = DEFAULT_TEMPLATE;
  renderTargetPills();
  syncRuleModeUI();

  // Tabs
  if (adminView) {
    $('tab-convert').addEventListener('click', () => switchTab('convert'));
    $('tab-links').addEventListener('click', () => switchTab('links'));
  }

  // Options & File Import
  $('opt-rule-mode').addEventListener('change', syncRuleModeUI);
  $('btn-sample').addEventListener('click', () => {
    $('input-urls').value = '';
    $('input-inline').value = SAMPLE;
    setConvertStatus('已加载多协议虚构示例（含 VLESS Reality / HY2 / Trojan / VMess / SS / TUIC），点击生成即可测试各客户端输出。');
    runConvert();
  });
  $('btn-clear').addEventListener('click', clearAllSensitive);
  if (adminView) $('cancel-edit').addEventListener('click', exitEditingMode);

  $('input-file').addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      if (file.size > MAX_BYTES) throw new Error('文件超过 2 MiB 限制');
      $('input-inline').value = await file.text();
      setConvertStatus(`已载入本地文件：${file.name}`, 'ok');
    } catch (err) {
      setConvertStatus(err instanceof Error ? err.message : '读取文件失败', 'error');
    } finally {
      e.target.value = '';
    }
  });

  $('input-template-file').addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      if (file.size > MAX_BYTES) throw new Error('模板文件超过 2 MiB 限制');
      $('opt-custom-template').value = await file.text();
      setConvertStatus(`已载入 Clash 模板：${file.name}`, 'ok');
    } catch (err) {
      setConvertStatus(err instanceof Error ? err.message : '读取模板失败', 'error');
    } finally {
      e.target.value = '';
    }
  });

  $('btn-template-reset').addEventListener('click', () => {
    $('opt-custom-template').value = DEFAULT_TEMPLATE;
    setConvertStatus('已恢复默认 Clash 基础模板。');
  });

  // Generate / Download / Copy
  $('btn-generate').addEventListener('click', runConvert);
  $('btn-download').addEventListener('click', () => {
    if (!state.latestContent) return;
    const t = state.latestTarget;
    const blob = new Blob([state.latestContent], { type: t.mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `vanyu-${t.id}.${t.ext}`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
    setConvertStatus(`已发起 ${t.name} 配置文件下载。`, 'ok');
  });

  $('btn-copy').addEventListener('click', async () => {
    if (!state.latestContent) return;
    try {
      await navigator.clipboard.writeText(state.latestContent);
      setConvertStatus('已复制完整配置到剪贴板，请妥善保管。', 'ok');
    } catch {
      $('preview-details').open = true;
      $('output-preview').focus();
      $('output-preview').select();
      setConvertStatus('浏览器禁止自动复制，已选中预览文本。');
    }
  });

  // Save hosted links
  $('btn-save-hosted').addEventListener('click', handleSaveHosted);
  if (adminView) $('btn-confirm-save').addEventListener('click', confirmSaveHosted);
  $('btn-toggle-mask').addEventListener('click', () => {
    state.linksMasked = !state.linksMasked;
    setMaskedForList($('created-links-list'), state.linksMasked);
  });
  $('btn-close-links').addEventListener('click', () => {
    $('created-links-box').hidden = true;
  });

  // Server Manager Auth
  if (adminView) {
  $('btn-login').addEventListener('click', async () => {
    const token = $('admin-token').value.trim();
    $('admin-token').value = '';
    if (!token) {
      setManagerStatus('请输入管理员令牌。', 'error');
      return;
    }
    state.api.setToken(token);
    setManagerStatus('正在验证管理员令牌…');
    try {
      await refreshProfilesList();
      syncHostedVisibility();
      setManagerStatus('管理员已连接。现在可以在「订阅转换」中直接拉取上游链接并生成多客户端订阅链接。', 'ok');
    } catch (err) {
      logoutManager();
      setManagerStatus(err instanceof Error ? err.message : '连接失败，请检查管理员令牌。', 'error');
    }
  });

  $('btn-logout').addEventListener('click', logoutManager);
  $('btn-refresh-list').addEventListener('click', () => {
    refreshProfilesList().catch((err) => setManagerStatus(err.message, 'error'));
  });
  $('btn-mgr-mask').addEventListener('click', () => {
    state.mgrLinksMasked = !state.mgrLinksMasked;
    setMaskedForList($('manager-links-list'), state.mgrLinksMasked);
  });
  $('btn-mgr-close').addEventListener('click', () => {
    $('manager-links-card').hidden = true;
  });

  }

  window.addEventListener('pagehide', () => {
    clearAllSensitive();
    if (adminView) logoutManager();
  });

  // Detect self-hosted backend
  const info = await probeServer();
  state.hosted = Boolean(info.hosted);
  if (state.hosted) {
    $('env-badge').textContent = '自有服务端模式';
    $('env-badge').className = 'badge badge-ok';
    $('urls-hint').textContent = adminView ? '连接管理员后可拉取上游订阅并生成在线链接。' : '粘贴原始 3x-ui 或机场 HTTPS 地址，第二个框留空。本转换器输出的链接无需再次转换。';
  } else if (adminView) {
    $('server-hint').textContent = '当前为静态页面（例如 GitHub Pages），仅提供本地离线转换与配置文件下载。如需生成在线多客户端订阅链接，请部署仓库中的 server/app.py。';
    $('btn-login').disabled = true;
    $('admin-token').disabled = true;
    setManagerStatus('当前站点未运行托管后端（静态部署模式）。');
  }
  syncHostedVisibility();
}

init();
