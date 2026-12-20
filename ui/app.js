/* pwnkit 工作台前端（纯原生 ESM，无构建/无外链）。
 * 布局参考 LovelySpark：titlebar + 左侧 sidebar 分组 + 主区卡片 + 底部 statusbar，
 * 明/暗两套 CSS 变量（html[data-theme]）。
 * 调用后端：GET /modules、POST /brief、POST /run（带 X-PwnKit-Token）。
 */
const BOOT = window.__PWNKIT_BOOT__ || {
  token: '', version: '?', root: '', project_root: '', allow_dangerous: false,
  default_binary: 'samples/vn2022/vn_pwn',
};

const LS = {
  binary: 'pwnkit.binary', libc: 'pwnkit.libc', theme: 'pwnkit.theme',
  history: 'pwnkit.history', module: 'pwnkit.module', raw: 'pwnkit.raw',
  remote: 'pwnkit.remote', exp: 'pwnkit.exp', expRemote: 'pwnkit.expRemote',
};
const lsGet = (k, d = '') => { try { return localStorage.getItem(k) ?? d; } catch { return d; } };
const lsSet = (k, v) => { try { localStorage.setItem(k, v); } catch { /* ignore */ } };

const state = {
  modules: [],
  moduleMap: {},
  view: 'home',
  binary: lsGet(LS.binary) || BOOT.default_binary || '',
  libc: lsGet(LS.libc) || '',
  remote: lsGet(LS.remote) || '',
  probe: null,
  probeBusy: false,
  exp: (() => { try { return JSON.parse(lsGet(LS.exp, 'null')) || null; } catch { return null; } })(),
  expBusy: false,
  expResult: null,
  expRemote: lsGet('pwnkit.expRemote') === '1',
  zipInfo: null,
  brief: null,
  briefBusy: false,
  briefError: '',
  activeModule: lsGet(LS.module) || 'pwntools',
  activeAction: '',
  form: {},
  args: '',
  allowWrite: false,
  timeout: '',
  result: null,
  running: false,
  history: loadHistory(),
  showRaw: lsGet(LS.raw) === '1',
  theme: lsGet(LS.theme) || 'midnight',
  tokenVisible: false,
  connected: false,
  connError: '',
  lastDuration: null,
  ready: false,
};

// --------------------------------------------------------------------------
// 小工具
// --------------------------------------------------------------------------
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
}[c]));
const nowStr = () => new Date().toLocaleTimeString('zh-CN', { hour12: false });
const fmtBytes = (n) => n > 1048576 ? (n / 1048576).toFixed(1) + 'M' : n > 1024 ? (n / 1024).toFixed(1) + 'K' : String(n);

function toast(msg, kind = '') {
  const el = $('#toast');
  if (!el) return;
  el.textContent = msg;
  el.className = 'toast show ' + (kind || '');
  clearTimeout(toast._t);
  toast._t = setTimeout(() => { el.className = 'toast ' + (kind || ''); }, 2600);
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast('已复制', 'ok');
  } catch {
    const ta = document.createElement('textarea');
    ta.value = text; document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); toast('已复制', 'ok'); } catch { toast('复制失败', 'err'); }
    ta.remove();
  }
}

function tokenizeArgs(s) {
  const out = []; let cur = ''; let q = null; let has = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) {
      if (c === q) q = null;
      else if (c === '\\' && q === '"' && i + 1 < s.length) cur += s[++i];
      else cur += c;
    } else if (c === '"' || c === "'") { q = c; has = true; }
    else if (/\s/.test(c)) { if (cur || has) { out.push(cur); cur = ''; has = false; } }
    else cur += c;
  }
  if (cur || has) out.push(cur);
  return out;
}

function loadHistory() {
  try { return JSON.parse(lsGet(LS.history, '[]')) || []; } catch { return []; }
}
function saveHistory() { lsSet(LS.history, JSON.stringify(state.history.slice(0, 60))); }

async function api(path, method = 'GET', body) {
  const headers = { 'X-PwnKit-Token': BOOT.token };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  let resp;
  try {
    resp = await fetch(path, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
  } catch (e) {
    return { status: 0, data: { ok: false, error: '无法连接 pwnkit api：' + (e && e.message ? e.message : e) } };
  }
  const text = await resp.text();
  let data;
  try { data = text ? JSON.parse(text) : {}; } catch { data = { ok: false, error: text || ('HTTP ' + resp.status) }; }
  return { status: resp.status, data };
}

function applyTheme() {
  document.documentElement.setAttribute('data-theme', state.theme);
  lsSet(LS.theme, state.theme);
}

// --------------------------------------------------------------------------
// 数据访问
// --------------------------------------------------------------------------
function allActions() {
  const out = [];
  for (const m of state.modules) for (const a of m.actions) out.push({ mod: m, act: a });
  return out;
}
function getAction(modId, actId) {
  const m = state.moduleMap[modId];
  if (!m) return null;
  const a = m.actions.find((x) => x.id === actId);
  return a ? { mod: m, act: a } : null;
}
function briefFactMap() {
  const map = {};
  if (state.brief && Array.isArray(state.brief.facts)) {
    for (const f of state.brief.facts) map[f.key] = f;
  }
  return map;
}
const CONF_LABEL = { verified: '实测', derived: '推导', hypothesis: '假设' };
const CONF_CLASS = { verified: 'ok', derived: 'info', hypothesis: 'warn' };

function briefChips() {
  const fm = briefFactMap();
  const v = (k) => (fm[k] ? fm[k].value : undefined);
  const chips = [];
  const yn = (b) => (b ? '是' : '否');
  const push = (label, val, cls) => {
    if (val === undefined || val === null || val === '') return;
    chips.push(`<span class="pill" title="${esc(label)}">${esc(label)}: <b>${esc(typeof val === 'boolean' ? yn(val) : val)}</b></span>`);
  };
  push('类别', v('elf.class'));
  push('架构', v('elf.machine'));
  push('类型', v('elf.kind'));
  push('PIE', v('prot.pie'));
  push('NX', v('prot.nx'));
  push('Canary', v('prot.canary'));
  push('RELRO', v('prot.relro'));
  push('CET', v('prot.cet'));
  push('glibc 时代', v('env.libc_era'));
  push('堆特性', v('env.heap_features'));
  push('stripped', v('elf.stripped'));
  return chips.join('');
}

// --------------------------------------------------------------------------
// 附件上传 / 远程探测 / exp 草稿
// --------------------------------------------------------------------------
function parseRemote(str) {
  const t = String(str || '').trim().replace(/^nc\s+/i, '').replace(/,/g, ' ');
  let m = t.match(/^\[?([^\]\s]+)\]?:(\d{1,5})$/);
  if (m) return { host: m[1], port: Number(m[2]) };
  const parts = t.split(/\s+/).filter(Boolean);
  if (parts.length >= 2 && /^\d{1,5}$/.test(parts[1])) {
    return { host: parts[0].replace(/^\[|\]$/g, ''), port: Number(parts[1]) };
  }
  return null;
}

async function uploadFile(file, kind) {
  if (!file) return;
  toast(`正在上传 ${file.name}（${fmtBytes(file.size)}）…`);
  const headers = { 'X-PwnKit-Token': BOOT.token, 'X-PwnKit-Filename': encodeURIComponent(file.name) };
  let resp;
  try { resp = await fetch('/upload', { method: 'POST', headers, body: file }); }
  catch (e) { toast('上传失败：' + (e && e.message ? e.message : e), 'err'); return; }
  let data; try { data = await resp.json(); } catch { data = { ok: false, error: 'HTTP ' + resp.status }; }
  if (!data.ok) { toast('上传失败：' + (data.error || resp.status), 'err'); return; }
  if (data.kind === 'zip') {
    state.zipInfo = data;
    const picked = [];
    if (data.binary) { state.binary = data.binary; lsSet(LS.binary, state.binary); picked.push('binary=' + data.binary.split('/').pop()); }
    if (data.libc) { state.libc = data.libc; lsSet(LS.libc, state.libc); picked.push('libc=' + data.libc.split('/').pop()); }
    const names = (data.files || []).map((f) => f.name.split('/').pop() + '[' + f.kind + ']').join(', ');
    toast(`zip 解压 ${(data.files || []).length} 个文件：${names.slice(0, 100)}${picked.length ? '；自动选 ' + picked.join(' / ') : ''}`, 'ok');
    render();
    if (state.binary) runBrief();
    return;
  }
  if (kind === 'libc') { state.libc = data.path; lsSet(LS.libc, state.libc); }
  else { state.binary = data.path; lsSet(LS.binary, state.binary); }
  toast(`已上传 ${data.name}（${fmtBytes(data.size)}）→ ${data.path}`, 'ok');
  render();
  if (kind !== 'libc') runBrief();
}

async function doProbe() {
  const addr = (state.remote || '').trim();
  if (!addr) { toast('先在顶栏填远程地址（host:port 或 nc host port）', 'err'); return; }
  if (state.probeBusy) return;
  state.probeBusy = true; state.probe = null;
  render();
  const r = await api('/probe', 'POST', { address: addr, timeout: 3 });
  state.probeBusy = false;
  if (r.status === 200 && r.data && r.data.ok) {
    state.probe = r.data;
    if (r.data.reachable) toast(`远程可连：${r.data.host}:${r.data.port}（${r.data.connect_ms} ms）`, 'ok');
    else toast('远程不可连：' + (r.data.error || ''), 'err');
  } else {
    state.probe = { reachable: false, error: (r.data && r.data.error) || ('HTTP ' + r.status) };
    toast('探测失败：' + state.probe.error, 'err');
  }
  render();
}

function hostPortForExp() {
  if (state.probe && state.probe.port) return { host: state.probe.host || '', port: state.probe.port, ip: state.probe.ip || '' };
  const hp = parseRemote(state.remote);
  return hp ? { host: hp.host, port: hp.port, ip: '' } : { host: '127.0.0.1', port: 0, ip: '' };
}

function buildExpSkeleton() {
  const fm = briefFactMap();
  const v = (k, d = '') => (fm[k] ? fm[k].value : d);
  const b = state.brief;
  const hp = hostPortForExp();
  const arch = String(v('elf.machine', 'x86-64')) === 'i386' ? 'i386' : String(v('elf.machine', 'amd64')).includes('arm') ? 'aarch64' : 'amd64';
  const bin = state.binary || 'chall';
  const libcPath = state.libc || '';
  const lines = [];
  lines.push('#!/usr/bin/env python3');
  lines.push('# pwnkit 自动生成的 exp 骨架：附件 + 远程地址 → 可直接改');
  lines.push('# 用法: pwnkit run pwntools:script -p script=<本文件>   （本工作台「运行」按钮即如此）');
  lines.push('#       pwnkit run pwntools:script -p script=<本文件> -- REMOTE   （连远程）');
  lines.push('from pwn import *');
  lines.push('');
  lines.push("context.log_level = 'info'");
  lines.push(`context.arch = '${arch}'`);
  lines.push('');
  lines.push(`BIN = ${JSON.stringify(bin)}`);
  lines.push(libcPath ? `LIBC = ${JSON.stringify(libcPath)}` : 'LIBC = None');
  lines.push(`HOST = ${JSON.stringify(hp.host || '127.0.0.1')}`);
  lines.push(`PORT = ${hp.port || 0}`);
  lines.push(`REMOTE = (HOST, PORT)`);
  lines.push('');
  lines.push('elf = ELF(BIN, checksec=False)');
  lines.push('libc = ELF(LIBC, checksec=False) if LIBC else None');
  lines.push('');
  lines.push('# ==== 证据（来自 brief，静态） ====');
  lines.push(`# ${v('elf.class')} ${v('elf.machine')}  kind=${v('elf.kind')}  stripped=${v('elf.stripped')}`);
  lines.push(`# PIE=${v('prot.pie')}  NX=${v('prot.nx')}  Canary=${v('prot.canary')}  RELRO=${v('prot.relro')}  CET=${v('prot.cet')}`);
  lines.push(`# glibc: ${v('env.libc_era')}  堆特性: ${v('env.heap_features')}`);
  const impW = v('imports.write'); if (impW) lines.push(`# 写入原语: ${Array.isArray(impW) ? impW.join(', ') : impW}`);
  const impO = v('imports.out'); if (impO) lines.push(`# 输出函数: ${Array.isArray(impO) ? impO.join(', ') : impO}`);
  const impH = v('imports.heap'); if (impH) lines.push(`# 堆函数: ${Array.isArray(impH) ? impH.join(', ') : impH}`);
  const bs = v('strings.binsh'); if (bs) lines.push(`# /bin/sh @ ${bs}`);
  const sysP = v('plt.system'); if (sysP) lines.push(`# system@plt = ${sysP}`);
  const sus = v('func.suspicious'); if (sus && sus.length) lines.push(`# 可疑符号: ${sus.join(', ')}`);
  if (b && b.hypotheses && b.hypotheses.length) {
    lines.push('# 假设:');
    for (const h of b.hypotheses) lines.push(`#   [${h.axis}] ${String(h.kind).split(':').slice(1).join(':')} (${h.confidence})`);
  }
  lines.push('');
  lines.push('def start():');
  lines.push("    if args.REMOTE:");
  lines.push('        return remote(HOST, PORT)');
  lines.push('    return process(BIN)');
  lines.push('');
  lines.push('io = start()');
  lines.push('');
  lines.push('# ==== 泄漏 / 交互占位 ====');
  lines.push('def menu(x):');
  lines.push('    # 按题目实际菜单改（见 brief 的 strings.menu）');
  lines.push("    io.sendlineafter(b'choice', str(x).encode())");
  lines.push('');
  lines.push('');
  lines.push("if __name__ == '__main__':");
  lines.push('    if args.REMOTE and not PORT:');
  lines.push("        log.error('没填远程地址（PORT=0）：请把 HOST/PORT 填对')");
  lines.push('    else:');
  lines.push("        log.info('connected: %s' % (REMOTE if args.REMOTE else BIN,))");
  lines.push('        io.interactive()');
  lines.push('');
  const content = lines.join('\n');
  state.exp = { name: (String(bin).split(/[\\/]/).pop() || 'chall').replace(/[^A-Za-z0-9._-]/g, '_') + '_exp.py', content: content };
  lsSet(LS.exp, JSON.stringify(state.exp));
  state.view = 'exp';
  state.expResult = null;
  render();
  toast('已生成 exp 骨架，可直接改再点「运行」', 'ok');
}

// --------------------------------------------------------------------------
// 动作参数表单
// --------------------------------------------------------------------------
function formKey(modId, actId, pname) { return modId + ':' + actId + ':' + pname; }
function paramValue(mod, act, p) {
  const k = formKey(mod.id, act.id, p.name);
  if (k in state.form) return state.form[k];
  if (p.name === 'binary' && state.binary) return state.binary;
  if (p.name === 'libc' && state.libc) return state.libc;
  return p.default ?? '';
}
function ensureParamDefaults(mod, act) {
  for (const p of act.params) {
    const k = formKey(mod.id, act.id, p.name);
    if (!(k in state.form)) {
      if (p.name === 'binary' && state.binary) state.form[k] = state.binary;
      else if (p.name === 'libc' && state.libc) state.form[k] = state.libc;
      else state.form[k] = p.default ?? '';
    }
  }
}

function renderParamField(mod, act, p) {
  const k = formKey(mod.id, act.id, p.name);
  const val = paramValue(mod, act, p);
  const label = esc(p.name) + (p.required ? ' <span class="req">*</span>' : '')
    + (p.desc ? ` <span class="hint">${esc(p.desc)}</span>` : '');
  if (Array.isArray(p.choices) && p.choices.length) {
    const opts = p.choices.map((c) => `<option value="${esc(c)}" ${String(String(val)) === String(c) ? 'selected' : ''}>${esc(c)}</option>`).join('');
    return `<div class="field"><label>${label}</label>
      <select class="select" data-param="${esc(k)}">${opts}</select></div>`;
  }
  const type = p.type === 'int' ? 'number' : 'text';
  return `<div class="field"><label>${label}</label>
    <input class="input" type="${type}" data-param="${esc(k)}" value="${esc(val)}" spellcheck="false" autocomplete="off"></div>`;
}

// --------------------------------------------------------------------------
// 采集证据
// --------------------------------------------------------------------------
async function runBrief() {
  if (state.briefBusy) return;
  const binary = (state.binary || '').trim();
  if (!binary) { toast('先在顶栏填目标二进制路径', 'err'); return; }
  state.briefBusy = true; state.briefError = '';
  render();
  const libc = (state.libc || '').trim();
  const r = await api('/brief', 'POST', { binary, libc: libc || null, auto_libc: !libc });
  state.briefBusy = false;
  if (r.data && r.data.ok) {
    state.brief = r.data;
    state.briefError = '';
    if (r.data.libc_errors && r.data.libc_errors.length) {
      state.briefError = 'libc 解析告警：' + r.data.libc_errors.join('；');
    }
  } else {
    state.brief = r.data && r.data.facts ? r.data : null;
    state.briefError = (r.data && (r.data.error || (r.data.errors || []).join('；'))) || `HTTP ${r.status}`;
  }
  render();
}

// --------------------------------------------------------------------------
// 运行动作
// --------------------------------------------------------------------------
function actionBody(modId, actId) {
  const hit = getAction(modId, actId);
  if (!hit) return null;
  const { mod, act } = hit;
  ensureParamDefaults(mod, act);
  const params = {};
  let binary;
  for (const p of act.params) {
    let v = paramValue(mod, act, p);
    if (typeof v === 'string') v = v.trim();
    if (v !== '' && v !== undefined && v !== null) params[p.name] = String(v);
    if (p.name === 'binary' && params.binary) binary = params.binary;
  }
  const body = { module: modId, action: actId, params };
  if (binary) body.binary = binary;
  const args = tokenizeArgs(state.args || '');
  if (args.length) body.args = args;
  if (act.mutating && state.allowWrite) body.allow_write = true;
  const t = parseInt(state.timeout, 10);
  if (Number.isFinite(t) && t > 0) body.timeout = t;
  return { body, mod, act };
}

async function runAction(modId, actId) {
  if (state.running) return;
  const built = actionBody(modId, actId);
  if (!built) { toast('找不到动作 ' + modId + ':' + actId, 'err'); return; }
  const { body, act } = built;
  if (act.interactive) { toast('交互式动作不能在 API/工作台里跑，请用终端 CLI', 'err'); return; }
  state.running = true;
  state.result = null;
  if (state.view !== 'actions') state.view = 'actions';
  state.activeModule = modId; state.activeAction = actId;
  lsSet(LS.module, modId);
  render();
  const started = performance.now();
  const r = await api('/run', 'POST', body);
  const elapsed = Math.round(performance.now() - started);
  state.running = false;
  state.lastDuration = elapsed;

  let ok = false, cmd = '', stdout = '', stderr = '', exitCode = null, duration = elapsed;
  if (r.data && r.data.plan) {
    ok = !!r.data.ok;
    cmd = (r.data.plan.argv || []).join(' ');
    stdout = r.data.stdout || '';
    stderr = r.data.stderr || '';
    exitCode = r.data.exit_code;
    duration = r.data.duration != null ? Math.round(r.data.duration * 1000) : elapsed;
  }
  state.result = {
    time: nowStr(), mod: modId, act: actId, status: r.status,
    ok, error: r.data && r.data.error ? r.data.error : '',
    hint: r.data && r.data.hint ? r.data.hint : '',
    cmd, stdout, stderr, exitCode, duration,
    body, raw: r.data,
  };
  state.history.unshift({
    t: Date.now(), mod: modId, act: actId, ok: state.result.ok, status: r.status,
    exit: exitCode, duration, cmd,
    stdout: stdout.slice(0, 4000), stderr: stderr.slice(0, 2000),
    error: state.result.error, hint: state.result.hint, body,
  });
  state.history = state.history.slice(0, 60);
  saveHistory();
  render();
  if (!ok && state.result.error) toast(state.result.error, 'err');
}

// --------------------------------------------------------------------------
// 导航 / 视图切换
// --------------------------------------------------------------------------
function go(view) { state.view = view; render(); }
function openAction(modId, actId, presets = {}) {
  const hit = getAction(modId, actId);
  if (!hit) { toast(`没有动作 ${modId}:${actId}`, 'err'); return; }
  const { mod, act } = hit;
  for (const p of act.params) {
    const k = formKey(mod.id, act.id, p.name);
    if (p.name in presets) state.form[k] = presets[p.name];
    else if (!(k in state.form) || state.form[k] === '') {
      if (p.name === 'binary' && state.binary) state.form[k] = state.binary;
      else if (p.name === 'libc' && state.libc) state.form[k] = state.libc;
      else if (p.default != null) state.form[k] = p.default;
    }
  }
  if ('args' in presets) state.args = presets.args;
  else state.args = '';
  state.activeModule = modId; state.activeAction = actId;
  state.view = 'actions';
  state.result = null;
  lsSet(LS.module, modId);
  render();
}

const ICONS = {
  home: '<svg class="ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M2 7l6-5 6 5"/><path d="M3 6.5V14h10V6.5"/></svg>',
  brief: '<svg class="ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M3 2h7l3 3v9H3z"/><path d="M10 2v3h3"/><path d="M5.5 8h5M5.5 10.5h5"/></svg>',
  actions: '<svg class="ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M2 4l3 3-3 3"/><path d="M7 11h7"/></svg>',
  tools: '<svg class="ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M14 3.5a3.5 3.5 0 0 1-4.6 4.4L3 14.3l-1.3-1.3 6.4-6.4A3.5 3.5 0 0 1 12.5 2l-2 2 1.5 1.5 2-2z"/></svg>',
  history: '<svg class="ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="8" r="6"/><path d="M8 4.5V8l2.2 1.5"/></svg>',
  settings: '<svg class="ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="8" r="2.2"/><path d="M8 1.5v1.8M8 12.7v1.8M1.5 8h1.8M12.7 8h1.8M3.4 3.4l1.3 1.3M11.3 11.3l1.3 1.3M12.6 3.4l-1.3 1.3M4.7 11.3l-1.3 1.3"/></svg>',
  python: '<svg class="ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M8 2C5.5 2 5 3 5 4.2V5.5h3.2v.8H4C2.7 6.3 2 7.3 2 8.8s.7 2.4 2 2.4h1.2V9.6c0-1.2.8-1.8 2-1.8h3c1 0 1.8-.8 1.8-1.8V4.2C12 3 11.5 2 9.4 2H8z"/></svg>',
  code: '<svg class="ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M5.5 4.5L2 8l3.5 3.5M10.5 4.5L14 8l-3.5 3.5M9 3l-2 10"/></svg>',
};

const NAV = [
  { group: '工作台', items: [
    { view: 'home', label: '首页', icon: ICONS.home },
    { view: 'brief', label: '证据 brief', icon: ICONS.brief },
  ] },
  { group: '调用', items: [
    { view: 'actions', label: '动作调用', icon: ICONS.actions },
    { view: 'tools', label: '工具箱', icon: ICONS.tools },
    { view: 'exp', label: 'exp 草稿', icon: ICONS.code },
  ] },
  { group: '记录', items: [
    { view: 'history', label: '历史', icon: ICONS.history },
    { view: 'settings', label: '设置', icon: ICONS.settings },
  ] },
];

function bindSidebar() {
  const el = $('#sidebar');
  if (!el) return;
  for (const b of $$('[data-nav]', el)) b.onclick = () => { state.view = b.dataset.nav; historyEntryIdx = -1; render(); };
  for (const b of $$('[data-module]', el)) b.onclick = () => {
    state.activeModule = b.dataset.module; state.activeAction = ''; state.view = 'actions';
    lsSet(LS.module, state.activeModule); render();
  };
}

function renderSidebar() {
  const el = $('#sidebar');
  if (!el) return;
  const counts = {
    brief: state.brief ? (state.brief.hypotheses ? state.brief.hypotheses.length : 0) : 0,
    actions: allActions().length,
    history: state.history.length,
  };
  let html = '';
  for (const g of NAV) {
    html += `<div class="nav-group"><div class="nav-title">${esc(g.group)}</div>`;
    for (const it of g.items) {
      const active = state.view === it.view || (state.view === 'actions' && it.view === 'actions');
      const c = counts[it.view];
      html += `<button class="nav-item ${active ? 'active' : ''}" data-nav="${it.view}" title="${esc(it.label)}">
        ${it.icon}<span class="lbl">${esc(it.label)}</span>${c ? `<span class="count">${c}</span>` : ''}</button>`;
    }
    html += '</div>';
  }
  html += `<div class="nav-group"><div class="nav-title">模块</div>`;
  for (const m of state.modules) {
    html += `<button class="nav-item ${state.view === 'actions' && state.activeModule === m.id ? 'active' : ''}" data-module="${esc(m.id)}" title="${esc(m.name)} · ${esc(m.desc)}">
      ${ICONS[['pwntools'].includes(m.id) ? 'python' : 'actions']}<span class="lbl">${esc(m.id)}</span><span class="count">${m.actions.length}</span></button>`;
  }
  html += '</div>';
  html += `<div class="sidebar-foot">证据层 + 执行层<br>${esc(BOOT.version ? 'v' + BOOT.version : '')}</div>`;
  el.innerHTML = html;
}

// --------------------------------------------------------------------------
// 视图：工作台
// --------------------------------------------------------------------------
function viewHome() {
  const mods = state.modules.length;
  const acts = allActions().length;
  const hyps = state.brief && state.brief.hypotheses ? state.brief.hypotheses : [];
  const unks = state.brief && state.brief.unknowns ? state.brief.unknowns : [];
  const errs = state.brief && state.brief.errors ? state.brief.errors : [];

  let html = `<div class="page-head"><div>
    <h1 class="page-title">工作台</h1>
    <p class="page-desc">证据先行：先知道有什么、缺什么，再决定跑哪个工具。顶栏填目标 → 采证据 → 按假设里的 next_probe 调用。</p>
  </div></div>`;

  html += `<div class="card">
    <div class="card-title">从这里开工</div>
    <div class="row wrap">
      <button class="btn primary" data-act="btn-brief">采证据（brief）</button>
      <button class="btn" data-quick="pwntools:checksec">checksec</button>
      <button class="btn" data-quick="libcdb:resolve-auto">libc 泄漏换算</button>
      <button class="btn" data-quick="libcdb:tcache">tcache 规划</button>
      <button class="btn" data-quick="ropgadget:search">ROPgadget 搜索</button>
      <button class="btn" data-quick="one_gadget:list">one_gadget</button>
      <button class="btn" data-quick="seccomp:static">seccomp 静态解码</button>
    </div>
    <div class="row wrap mt12">
      <button class="btn" data-act="do-probe">探测远程 ${state.remote ? '（' + esc(state.remote) + '）' : '（先在顶栏填 host:port）'}</button>
      <button class="btn" data-act="exp-gen">${state.remote ? '生成 exp 骨架（含远程）' : '生成 exp 骨架'}</button>
      ${state.probe ? (state.probe.reachable
        ? `<span class="badge ok">可连 ${esc(state.probe.host)}:${state.probe.port}${state.probe.ip ? ' (' + esc(state.probe.ip) + ')' : ''} · ${state.probe.connect_ms}ms</span>${state.probe.banner ? `<span class="card-sub mono">banner: ${esc(state.probe.banner.slice(0, 80))}</span>` : ''}`
        : `<span class="badge err">不可连：${esc(String(state.probe.error || '').slice(0, 80))}</span>`) : ''}
    </div>
    <div class="card-sub mt8">当前题目：<span class="inline-code">${esc(state.binary || '（未填）')}</span>${state.libc ? ` · libc <span class="inline-code">${esc(state.libc)}</span>` : ''}${state.remote ? ` · 远程 <span class="inline-code">${esc(state.remote)}</span>` : ''}</div>
    ${state.zipInfo && state.zipInfo.files ? `<div class="card-sub mt8">附件压缩包解出：${state.zipInfo.files.map((f) => `<span class="badge ${f.kind === 'binary' ? 'ok' : f.kind === 'libc' ? 'info' : 'mute'}" style="margin-right:3px">${esc(f.name.split('/').pop())} · ${esc(f.kind)} · ${fmtBytes(f.size)}</span>`).join('')}</div>` : ''}
  </div>`;

  if (state.briefError) {
    html += `<div class="banner err"><b>证据采集失败：</b><span>${esc(state.briefError)}</span></div>`;
  }

  html += `<div class="grid cols-4 mt12">
    <div class="card"><div class="stat"><span class="v">${mods}</span><span class="k">模块</span></div></div>
    <div class="card"><div class="stat"><span class="v">${acts}</span><span class="k">可用动作</span></div></div>
    <div class="card"><div class="stat"><span class="v">${hyps.length}</span><span class="k">静态假设</span></div></div>
    <div class="card"><div class="stat"><span class="v">${unks.length}</span><span class="k">未知项（待补）</span></div></div>
  </div>`;

  if (state.brief) {
    html += `<div class="section-title">当前题目</div>
      <div class="card">
        <div class="row wrap mb8">${briefChips()}</div>
        ${errs.length ? `<div class="banner warn"><b>告警：</b><span>${esc(errs.join('；'))}</span></div>` : ''}
        <div class="row wrap">
          <button class="btn sm" data-nav2="brief">查看证据详情（${(state.brief.facts || []).length} 条事实）</button>
          ${unks.length ? `<span class="card-sub">未知项：${unks.slice(0, 4).map((u) => `<span class="inline-code">${esc(u.key)}</span>`).join(' ')}${unks.length > 4 ? ' …' : ''}</span>` : ''}
        </div>
      </div>`;
  } else if (!state.briefBusy) {
    html += `<div class="hint-box mt12">还没有采集证据。填好顶栏的题目路径后点「采证据」，会得到 事实 / 未知 / 假设 三档结果（静态解析，不跑外部工具）。</div>`;
  }

  if (hyps.length) {
    html += `<div class="section-title">下一步（来自假设）</div><div class="card"><div class="hlist">`;
    const probes = (state.brief.next_actions || []).slice(0, 8);
    probes.forEach((p, i) => {
      html += `<div class="hitem"><span class="num">${i + 1}</span><span class="grow mono" style="font-size:12px">${esc(p)}</span>
        <button class="btn xs copy-btn" data-copy="${esc(p)}">复制</button></div>`;
    });
    html += `</div></div>`;
  }

  html += `<div class="section-title">模块</div><div class="grid cols-3">`;
  for (const m of state.modules) {
    html += `<div class="card hover" data-module-card="${esc(m.id)}">
      <div class="card-title">${esc(m.name)} <span class="badge mute">${esc(m.version)}</span></div>
      <div class="card-desc">${esc(m.desc)}</div>
      <div class="card-sub mt8">${m.actions.map((a) => `<span class="badge ${a.dangerous ? 'err' : 'mute'}" style="margin:2px 3px 0 0">${esc(a.id)}</span>`).join('')}</div>
    </div>`;
  }
  html += `</div>`;

  if (state.history.length) {
    html += `<div class="section-title">最近运行</div><div class="card"><table class="table"><tbody>`;
    for (const h of state.history.slice(0, 4)) {
      html += `<tr><td class="mono">${esc(h.mod)}:${esc(h.act)}</td>
        <td><span class="badge ${h.ok ? 'ok' : 'err'}">${h.ok ? 'OK' : 'FAIL'}</span></td>
        <td class="card-sub">${new Date(h.t).toLocaleTimeString('zh-CN', { hour12: false })} · ${h.duration}ms</td>
        <td class="mono card-sub" style="max-width:420px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(h.cmd || h.error || '')}</td></tr>`;
    }
    html += `</tbody></table></div>`;
  }
  return html;
}

// --------------------------------------------------------------------------
// 视图：证据 brief
// --------------------------------------------------------------------------
function fmtFactValue(v) {
  if (Array.isArray(v)) return v.length ? v.join(', ') : '（空）';
  if (typeof v === 'boolean') return v ? '是' : '否';
  if (v === null || v === undefined) return '—';
  return String(v);
}

function viewBrief() {
  if (!state.brief && !state.briefBusy) {
    return `<div class="page-head"><div><h1 class="page-title">证据 brief</h1>
      <p class="page-desc">只读解析二进制 / libc，产出 事实（实测/推导）、未知、假设 三档</p></div>
      <span class="spacer"></span><button class="btn primary" data-act="btn-brief">采证据</button></div>
      <div class="empty"><h3>还没有证据</h3><p>顶栏填好目标二进制路径后点「采证据」。</p></div>`;
  }
  if (state.briefBusy) {
    return `<div class="page-head"><div><h1 class="page-title">证据 brief</h1></div></div>
      <div class="empty"><div class="spinner"></div><p>正在采集证据…</p></div>`;
  }
  const b = state.brief;
  const facts = b.facts || [];
  const unknowns = b.unknowns || [];
  const hyps = b.hypotheses || [];
  const nexts = b.next_actions || [];
  const libcFacts = (b.libc && b.libc.facts) ? b.libc.facts : [];
  const groups = { entry: [], target: [], risk: [] };
  for (const h of hyps) (groups[h.axis] || groups.risk).push(h);
  const axisTitle = { entry: '入口（怎么进）', target: '目标（打到哪）', risk: '风险' };

  let html = `<div class="page-head"><div><h1 class="page-title">证据 brief</h1>
    <p class="page-desc"><span class="inline-code">${esc(b.target || state.binary)}</span>${state.libc ? ` · libc <span class="inline-code">${esc(state.libc)}</span>` : ''}</p></div>
    <span class="spacer"></span>
    <button class="btn" data-copy="${esc(JSON.stringify(b))}">复制 JSON</button>
    <button class="btn primary" data-act="btn-brief">重新采集</button></div>`;

  if (state.briefError) html += `<div class="banner err"><b>告警：</b><span>${esc(state.briefError)}</span></div>`;
  html += `<div class="card"><div class="row wrap">${briefChips()}</div></div>`;

  // 事实
  html += `<div class="section-title">事实（可复核） ${facts.length} 条</div><div class="card" style="padding:6px 10px">`;
  html += `<table class="table"><thead><tr><th style="width:220px">项</th><th>值</th><th style="width:70px">置信</th><th style="width:220px">来源</th></tr></thead><tbody>`;
  for (const f of facts) {
    if (String(f.key).startsWith('file.sha256')) continue;
    const val = fmtFactValue(f.value);
    html += `<tr>
      <td class="mono">${esc(f.key)}</td>
      <td class="mono" title="${esc(val)}">${esc(val.length > 260 ? val.slice(0, 260) + ' …' : val)}</td>
      <td><span class="badge ${CONF_CLASS[f.confidence] || 'mute'}">${esc(CONF_LABEL[f.confidence] || f.confidence)}</span></td>
      <td class="card-sub">${esc(f.source || '')}${f.detail ? ' · ' + esc(f.detail) : ''}</td></tr>`;
  }
  html += `</tbody></table></div>`;

  if (libcFacts.length) {
    html += `<div class="section-title">libc 偏移（实测）</div><div class="card"><table class="table"><thead><tr><th>符号</th><th>偏移</th></tr></thead><tbody>`;
    for (const f of libcFacts) {
      if (!String(f.key).startsWith('libc.')) continue;
      if (['libc.version', 'libc.class', 'libc.build_id'].includes(f.key)) continue;
      html += `<tr><td class="mono">${esc(f.key.slice(5))}</td><td class="mono">${esc(fmtFactValue(f.value))}</td></tr>`;
    }
    html += `</tbody></table></div>`;
  }

  // 未知
  html += `<div class="section-title">未知（没测到，别当成没问题） ${unknowns.length} 条</div><div class="card">`;
  if (!unknowns.length) html += `<div class="card-sub">无</div>`;
  for (const u of unknowns) {
    html += `<div class="hyp" style="border-left-color:var(--warn-fg)">
      <div class="hyp-title"><span class="mono">${esc(u.key)}</span>${(u.blocks || []).map((x) => `<span class="badge mute">${esc(x)}</span>`).join('')}</div>
      <div class="card-sub">${esc(u.why || '')}</div>
      ${u.resolve_with ? `<div class="row mt8"><span class="grow mono" style="font-size:12px"><b>补法：</b>${esc(u.resolve_with)}</span>
        <button class="btn xs copy-btn" data-copy="${esc(u.resolve_with)}">复制</button></div>` : ''}
    </div>`;
  }
  html += `</div>`;

  // 假设
  html += `<div class="section-title">假设（静态猜的，需动态验证） ${hyps.length} 条</div>`;
  if (!hyps.length) html += `<div class="card card-sub">静态信号未命中任何模式</div>`;
  for (const axis of ['entry', 'target', 'risk']) {
    if (!groups[axis].length) continue;
    html += `<div class="card"><div class="card-title">${axisTitle[axis]} <span class="badge mute">${groups[axis].length}</span></div>`;
    for (const h of groups[axis]) {
      const kind = String(h.kind || '').split(':').slice(1).join(':') || h.kind;
      html += `<div class="hyp ${esc(axis)}">
        <div class="hyp-title"><span>${esc(kind)}</span>
          <span class="badge ${h.confidence === 'high' ? 'ok' : h.confidence === 'medium' ? 'warn' : 'mute'}">置信 ${esc(h.confidence || '?')}</span>
          ${h.next_probe ? `<span class="spacer"></span><button class="btn xs copy-btn" data-copy="${esc(h.next_probe)}">复制验证命令</button>` : ''}
        </div>
        <ul>${(h.signals || []).map((s) => `<li>依据：${esc(s)}</li>`).join('')}
          ${(h.missing || []).map((s) => `<li>缺：${esc(s)}</li>`).join('')}</ul>
        ${h.next_probe ? `<div class="card-sub mono mt8">验证：${esc(h.next_probe)}</div>` : ''}
      </div>`;
    }
    html += `</div>`;
  }

  // 下一步
  html += `<div class="section-title">下一步</div><div class="card"><div class="hlist">`;
  if (!nexts.length) html += `<div class="card-sub">无</div>`;
  nexts.forEach((p, i) => {
    html += `<div class="hitem"><span class="num">${i + 1}</span><span class="grow mono" style="font-size:12px">${esc(p)}</span>
      <button class="btn xs copy-btn" data-copy="${esc(p)}">复制</button></div>`;
  });
  html += `</div></div>`;

  if (b.notes && b.notes.length) {
    html += `<div class="section-title">说明</div><div class="card card-sub">${b.notes.map((n) => `<div>· ${esc(n)}</div>`).join('')}</div>`;
  }
  if (state.showRaw) {
    html += `<div class="section-title">原始 JSON</div><div class="card"><pre class="code">${esc(JSON.stringify(b, null, 2))}</pre></div>`;
  }
  return html;
}

// --------------------------------------------------------------------------
// 视图：动作调用
// --------------------------------------------------------------------------
function viewActions() {
  if (!state.modules.length) {
    return `<div class="empty"><h3>已连接，但没有模块</h3><p>检查 pwnkit 的 modules/ 目录。</p></div>`;
  }
  let mod = state.moduleMap[state.activeModule] || state.modules[0];
  state.activeModule = mod.id;
  let act = mod.actions.find((a) => a.id === state.activeAction);
  if (!act) { act = mod.actions[0]; state.activeAction = act ? act.id : ''; }
  if (!act) return `<div class="empty"><h3>模块 ${esc(mod.id)} 没有动作</h3></div>`;
  ensureParamDefaults(mod, act);

  let html = `<div class="page-head"><div><h1 class="page-title">动作调用</h1>
    <p class="page-desc">选模块 → 选动作 → 填参数 → 运行（实际走 <span class="inline-code">POST /run</span>，等价于 <span class="inline-code">pwnkit run 模块:动作</span>）</p></div></div>`;

  html += `<div class="row wrap mb12">`;
  for (const m of state.modules) {
    html += `<button class="chip ${m.id === mod.id ? 'active' : ''}" data-mod="${esc(m.id)}" title="${esc(m.desc)}">
      ${esc(m.id)} <span class="n">${m.actions.length}</span></button>`;
  }
  html += `</div>`;

  html += `<div class="split"><div class="split-left"><div class="card" style="padding:8px">`;
  html += `<div class="card-sub mb8">${esc(mod.name)} ${esc(mod.version)} · ${esc(mod.backend)}</div><div class="alist">`;
  for (const a of mod.actions) {
    const flags = [];
    if (a.dangerous) flags.push('<span class="badge err" title="API 默认禁止（加 --allow-dangerous 才放行）">危险</span>');
    if (a.interactive) flags.push('<span class="badge warn" title="交互式，仅终端可跑">交互</span>');
    if (a.mutating) flags.push('<span class="badge warn" title="会写工具目录，要 allow_write">写</span>');
    html += `<button class="aitem ${a.id === act.id ? 'active' : ''}" data-act-sel="${esc(a.id)}">
      <span>${esc(a.id)}</span><span class="spacer"></span>${flags.join('')}</button>`;
  }
  html += `</div></div></div>`;

  // 右侧：动作详情 + 表单
  html += `<div><div class="card">
    <div class="card-title">${esc(mod.id)}:${esc(act.id)}
      ${act.dangerous ? '<span class="badge err">危险动作</span>' : ''}
      ${act.interactive ? '<span class="badge warn">交互式</span>' : ''}
      ${act.mutating ? '<span class="badge warn">会写入工具目录</span>' : ''}
      ${act.isolate ? '<span class="badge info">沙箱副本</span>' : ''}
      ${act.timeout ? `<span class="badge mute">timeout ${act.timeout}s</span>` : ''}
    </div>
    <div class="card-desc">${esc(act.desc || '')}</div>
    ${act.usage ? `<div class="card-sub mono mt8">例: ${esc(act.usage)}</div>` : ''}`;

  if (act.interactive) {
    html += `<div class="banner warn mt12">这是交互式动作，不能在 API / 工作台里跑。请在终端里执行：
      <span class="inline-code">pwnkit run ${esc(mod.id)}:${esc(act.id)}${act.params.some((p) => p.name === 'binary') ? ' -b ' + esc(state.binary || '<题>') : ''}</span></div>`;
  } else if (act.dangerous && !BOOT.allow_dangerous) {
    html += `<div class="banner warn mt12">这是危险动作（等价任意代码执行 / 读任意文件），API 网关默认禁止。
      启动时加 <span class="inline-code">--allow-dangerous</span> 才放行：<span class="inline-code">pwnkit ui --allow-dangerous</span></div>`;
  }

  html += `<div class="grid cols-2 mt12">`;
  for (const p of act.params) html += renderParamField(mod, act, p);
  html += `</div>`;

  html += `<div class="field mt12"><label>额外参数（-- 之后透传给工具，按空格分隔，支持引号）</label>
    <input class="input" id="arg-extra" data-args="1" value="${esc(state.args || '')}"
      placeholder='例如: -ex "b main"  /  -- --symbol __free_hook --libc ./libc.so.6 --leak puts=0x7f...' spellcheck="false" autocomplete="off"></div>`;

  html += `<div class="row wrap mt12">`;
  if (act.mutating) {
    html += `<label class="switch" title="mutating 动作需要 allow_write，默认禁止">
      <input type="checkbox" id="chk-write" ${state.allowWrite ? 'checked' : ''}><span class="track"></span>
      <span>允许写入工具目录（allow_write）</span></label>`;
  }
  html += `<span class="spacer"></span>
    <label class="row" style="gap:6px"><span class="card-sub">超时(s)</span>
      <input class="input" id="inp-timeout" style="width:76px" type="number" min="0" max="600" value="${esc(state.timeout)}" placeholder="默认"></label>
    <button class="btn" data-act="clear-form">清空表单</button>
    <button class="btn primary" data-act="run" ${state.running || act.interactive || (act.dangerous && !BOOT.allow_dangerous) ? 'disabled' : ''}>
      ${state.running ? '运行中…' : '运行 ▶'}</button>
  </div>
  <div class="card-sub mt8">快捷键：Ctrl / ⌘ + Enter 运行</div>
  </div>`;

  // 结果
  if (state.running) {
    html += `<div class="card"><div class="empty"><div class="spinner"></div><p>正在执行 ${esc(mod.id)}:${esc(act.id)}…</p></div></div>`;
  } else if (state.result) {
    html += renderResult(state.result);
  } else {
    html += `<div class="hint-box">结果会显示在这里：命令 / stdout / stderr / plan。</div>`;
  }
  html += `</div></div>`;

  if (state.showRaw && state.result) {
    html += `<div class="section-title">原始响应 JSON</div><div class="card"><pre class="code">${esc(JSON.stringify(state.result.raw, null, 2))}</pre></div>`;
  }
  return html;
}

function renderResult(r) {
  const okBadge = r.ok ? '<span class="badge ok">成功</span>' : '<span class="badge err">失败</span>';
  const head = `<div class="result-head">
    ${okBadge}
    <span class="badge mute">exit ${r.exitCode != null ? r.exitCode : (r.status || '—')}</span>
    <span class="badge mute">${r.duration} ms</span>
    <span class="card-sub mono">${esc(r.time || '')} · ${esc(r.mod)}:${esc(r.act)}</span>
    <span class="spacer"></span>
    ${r.cmd ? `<button class="btn xs" data-copy="${esc(r.cmd)}">复制命令</button>` : ''}
    ${r.stdout ? `<button class="btn xs" data-copy="${esc(r.stdout)}">复制 stdout</button>` : ''}
  </div>`;
  if (r.error) {
    return `<div class="card">${head}
      <div class="banner err"><div><b>${esc(r.error)}</b>${r.hint ? `<div class="card-sub">${esc(r.hint)}</div>` : ''}</div></div>
      ${r.cmd ? `<div class="card-sub mono mb8">${esc(r.cmd)}</div>` : ''}
    </div>`;
  }
  let inner = '';
  if (r.cmd) inner += `<div class="card-sub mono mb8" title="实际执行的命令">$ ${esc(r.cmd)}</div>`;
  if (r.stdout) inner += `<div class="card-sub mb8">stdout（${fmtBytes(r.stdout.length)}）</div><pre class="out">${esc(r.stdout)}</pre>`;
  if (r.stderr) inner += `<div class="card-sub mt12 mb8">stderr（${fmtBytes(r.stderr.length)}）</div><pre class="out stderr">${esc(r.stderr)}</pre>`;
  if (!r.stdout && !r.stderr) inner += `<div class="card-sub">（无输出）</div>`;
  inner += `<div class="row wrap mt8">
    <button class="btn xs" data-copy="${esc(r.cmd || '')}">复制命令</button>
    <button class="btn xs" data-copy="${esc(r.stdout || '')}">复制 stdout</button>
    <button class="btn xs" data-copy="${esc(r.stderr || '')}">复制 stderr</button>
    <span class="spacer"></span>
    <button class="btn xs" data-act="clear-result">清空结果</button></div>`;
  return `<div class="card">${head}${inner}</div>`;
}

// --------------------------------------------------------------------------
// 视图：工具箱（预置好的常用调用）
// --------------------------------------------------------------------------
const TOOLS = [
  { group: 'libc 定位与换算', items: [
    { title: '识别 libc（build-id）', desc: '按 build-id 反查版本 / 发行版 / 库内 id', mod: 'libcdb', act: 'identify', preset: { libc: '<<libc>>' }, needLibc: true },
    { title: '泄漏 → 基址 → 偏移', desc: '已知 libc + 一个泄漏，算出 base / system / /bin/sh / hook', mod: 'libcdb', act: 'resolve', preset: { libc: '<<libc>>', leak: 'puts=0x7f...' }, needLibc: true },
    { title: '只有泄漏：自动认版本', desc: '按「符号 + 低12位」在本地库反查，再算基址（页对齐校验）', mod: 'libcdb', act: 'resolve-auto', preset: { leak: 'puts=0x7f...' } },
    { title: 'tcache poisoning 规划', desc: '算 fd（含 safe-linking）、对齐修正、操作顺序与 exp 骨架', mod: 'libcdb', act: 'tcache', preset: { size: '0x20' }, args: '-- --symbol __free_hook --libc ' + '<<libc>>' + ' --leak puts=0x7f...' },
    { title: '本地 libc 库列表', desc: '看本地库里有哪些版本（发布版 / 发行版）', mod: 'libcdb', act: 'list', preset: {} },
  ] },
  { group: '二进制基础', items: [
    { title: 'checksec', desc: 'Canary / NX / PIE / RELRO / 架构', mod: 'pwntools', act: 'checksec', preset: { binary: '<<bin>>' } },
    { title: 'ELF 结构', desc: '入口、段、PLT / GOT、符号、字符串', mod: 'pwntools', act: 'elf', preset: { binary: '<<bin>>' }, args: '--plt --got' },
    { title: 'cyclic 生成', desc: 'De Bruijn 序列，用来定位栈溢出偏移', mod: 'pwntools', act: 'cyclic', preset: { length: '200' } },
    { title: 'offset 反查', desc: '崩溃时的返回值反查偏移（cyclic_find）', mod: 'pwntools', act: 'offset', preset: { pattern: '0x6161616c6161616b' } },
    { title: '汇编 asm', desc: '汇编语句 → 机器码十六进制', mod: 'pwntools', act: 'asm', preset: { code: 'xor rsi, rsi; push 0x3b' } },
    { title: '反汇编 disasm', desc: '十六进制字节串 → 汇编', mod: 'pwntools', act: 'disasm', preset: { data: '4831f6' } },
    { title: 'ROPgadget 搜索', desc: '按助记符过滤 gadget（pop|ret 之类）', mod: 'ropgadget', act: 'search', preset: { binary: '<<bin>>', only: 'pop|ret', depth: '10' } },
    { title: 'ROPgadget 整条指令', desc: '按整条指令子串搜索（pop rdi / leave ; ret）', mod: 'ropgadget', act: 'find', preset: { binary: '<<bin>>', pattern: 'pop rdi' } },
    { title: 'one_gadget', desc: '找 libc 里一跳拿 shell 的 gadget 及约束', mod: 'one_gadget', act: 'list', preset: { libc: '<<libc>>', level: '1' }, needLibc: true },
    { title: 'seccomp 静态解码', desc: '不运行程序，静态解 BPF → 允许的 syscall 集合', mod: 'seccomp', act: 'static', preset: { binary: '<<bin>>' } },
  ] },
  { group: '调试 / 逆向', items: [
    { title: 'gdb 批量命令', desc: '非交互 -ex 多条（危险动作，需 --allow-dangerous）', mod: 'gdb', act: 'batch', preset: { binary: '<<bin>>' }, args: '-ex "set pagination off" -ex "b *main+0x20" -ex run -ex "info registers rip"' },
    { title: 'IDA 无头分析', desc: '函数列表 / 字符串 / 导入 / 危险函数 xref（Windows 原生）', mod: 'ida', act: 'analyze', preset: { binary: '<<bin>>' }, args: '--top 40' },
    { title: 'IDA 反编译', desc: 'Hex-Rays 反编译单个函数（函数名或地址）', mod: 'ida', act: 'decompile', preset: { binary: '<<bin>>', func: 'main' } },
    { title: 'seccomp-tools dump', desc: '运行程序并 dump seccomp 过滤器（危险动作）', mod: 'seccomp', act: 'dump', preset: { binary: '<<bin>>' } },
  ] },
];

function resolvePreset(val) {
  if (val === '<<bin>>') return state.binary || '';
  if (val === '<<libc>>') return state.libc || '';
  return val;
}

function viewTools() {
  let html = `<div class="page-head"><div><h1 class="page-title">工具箱</h1>
    <p class="page-desc">预置好的常用调用：点「打开」会跳到动作页并填好参数，再点运行。</p></div></div>`;
  if (!state.binary) html += `<div class="banner info">还没填题目路径：顶栏的「题目」填上后，预设里的 <span class="inline-code">binary</span> 会自动带入。</div>`;
  for (const g of TOOLS) {
    html += `<div class="section-title">${esc(g.group)}</div><div class="grid cols-3">`;
    for (const t of g.items) {
      const hit = getAction(t.mod, t.act);
      const miss = !hit;
      html += `<div class="card hover" data-tool="${esc(t.mod)}:${esc(t.act)}" data-tool-idx="${TOOLS.flatMap((x) => x.items).indexOf(t)}">
        <div class="card-title">${esc(t.title)} ${miss ? '<span class="badge err">模块缺失</span>' : ''}
          ${hit && hit.act.dangerous ? '<span class="badge err">危险</span>' : ''}
          ${t.needLibc && !state.libc ? '<span class="badge warn">需 libc</span>' : ''}</div>
        <div class="card-desc">${esc(t.desc)}</div>
        <div class="card-sub mono mt8">${esc(t.mod)}:${esc(t.act)}</div>
      </div>`;
    }
    html += `</div>`;
  }
  return html;
}

// --------------------------------------------------------------------------
// 视图：exp 草稿（附件 + 远程地址 → 骨架 → 跑）
// --------------------------------------------------------------------------
function viewExp() {
  const exp = state.exp || { name: 'exp.py', content: '' };
  const hp = hostPortForExp();
  let html = `<div class="page-head"><div><h1 class="page-title">exp 草稿</h1>
    <p class="page-desc">基于「附件 + 远程地址」生成 exp 骨架，改完直接点运行（走 pwntools:script，cwd 是 work/drafts/）。</p></div>
    <span class="spacer"></span>
    <button class="btn" data-act="exp-gen">生成 / 重置骨架</button>
    <button class="btn" data-act="exp-save">只保存</button>
    <button class="btn primary" data-act="exp-run">${state.expBusy ? '运行中…' : '保存并运行 ▶'}</button></div>`;
  html += `<div class="card"><div class="row wrap mb8">
      <span class="pill">附件: <b>${esc(state.binary || '（未填）')}</b></span>
      <span class="pill">远程: <b>${esc(state.remote || '（未填）')}</b>${hp.port ? ` → ${esc(hp.host)}:${hp.port}${hp.ip ? '（' + esc(hp.ip) + '）' : ''}` : ''}</span>
      ${state.libc ? `<span class="pill">libc: <b>${esc(state.libc)}</b></span>` : ''}
      ${state.probe ? `<span class="badge ${state.probe.reachable ? 'ok' : 'err'}">${state.probe.reachable ? '远程可连 ' + state.probe.connect_ms + 'ms' : '远程不可连'}</span>` : ''}
    </div>
    <div class="field"><label>文件名 <span class="hint">存到 work/drafts/ 下；自动补 .py</span></label>
      <input class="input" id="exp-name" value="${esc(exp.name || 'exp.py')}" spellcheck="false"></div>
    <div class="row wrap mt8">
      <label class="switch" title="运行 exp 时加 -- REMOTE：骨架里 args.REMOTE 为真，走 remote(HOST, PORT)">
        <input type="checkbox" id="chk-exp-remote" ${state.expRemote ? 'checked' : ''}><span class="track"></span>
        <span>远程模式（跑 exp 时加 <span class="inline-code">-- REMOTE</span>，用上面的 HOST:PORT）</span></label>
      ${hp.port ? `<span class="badge ${state.probe && state.probe.reachable ? 'ok' : 'warn'}">${esc(hp.host)}:${hp.port}</span>` : '<span class="badge err">没填远程地址</span>'}
    </div>
    <div class="field mt8"><label>内容 <span class="hint">Ctrl / ⌘ + Enter 保存并运行；可用 args.REMOTE（pwntools）</span></label>
      <textarea class="textarea exp-editor" id="exp-content" spellcheck="false">${esc(exp.content || '')}</textarea></div>
    ${exp.path ? `<div class="card-sub mono mt8">上次保存：${esc(exp.path)}</div>` : ''}
    ${state.probe && state.probe.reachable && state.probe.banner ? `<div class="card-sub mono mt8">远程 banner：<span class="inline-code">${esc(state.probe.banner.slice(0, 200))}</span></div>` : ''}
  </div>`;
  if (state.expBusy) html += `<div class="card"><div class="empty"><div class="spinner"></div><p>正在运行 exp…</p></div></div>`;
  else if (state.expResult) html += renderResult(state.expResult);
  return html;
}

async function saveExp() {
  const nameEl = $('#exp-name'), conEl = $('#exp-content');
  const name = ((nameEl ? nameEl.value : (state.exp && state.exp.name)) || 'exp.py').trim() || 'exp.py';
  const content = conEl ? conEl.value : ((state.exp && state.exp.content) || '');
  state.exp = { ...(state.exp || {}), name, content };
  lsSet(LS.exp, JSON.stringify(state.exp));
  const r = await api('/exp', 'POST', { name, content });
  if (!r.data || !r.data.ok) { toast('保存失败：' + ((r.data && r.data.error) || r.status), 'err'); return null; }
  state.exp.path = r.data.path;
  lsSet(LS.exp, JSON.stringify(state.exp));
  return r.data.path;
}

async function runExp() {
  if (state.expBusy) return;
  const path = await saveExp();
  if (!path) return;
  state.expBusy = true; state.view = 'exp'; render();
  const started = performance.now();
  const body = { module: 'pwntools', action: 'script', params: { script: path } };
  if (state.expRemote) body.args = ['REMOTE'];
  const r = await api('/run', 'POST', body);
  const elapsed = Math.round(performance.now() - started);
  state.expBusy = false;
  state.lastDuration = elapsed;
  const d = r.data || {};
  let ok = false, cmd = '', stdout = '', stderr = '', exitCode = null, duration = elapsed;
  if (d.plan) { ok = !!d.ok; cmd = (d.plan.argv || []).join(' '); stdout = d.stdout || ''; stderr = d.stderr || ''; exitCode = d.exit_code; duration = d.duration != null ? Math.round(d.duration * 1000) : elapsed; }
  state.expResult = { time: nowStr(), mod: 'pwntools', act: 'script', status: r.status, ok, error: d.error || '', hint: d.hint || '', cmd, stdout, stderr, exitCode, duration, body, raw: d };
  state.result = state.expResult;
  state.history.unshift({ t: Date.now(), mod: 'pwntools', act: 'script', ok, status: r.status, exit: exitCode, duration, cmd, stdout: stdout.slice(0, 4000), stderr: stderr.slice(0, 2000), error: d.error || '', hint: d.hint || '', body });
  state.history = state.history.slice(0, 60);
  saveHistory();
  render();
  if (!ok && d.error) toast(d.error, 'err');
}

// --------------------------------------------------------------------------
// 视图：历史
// --------------------------------------------------------------------------
function viewHistory() {
  let html = `<div class="page-head"><div><h1 class="page-title">历史</h1>
    <p class="page-desc">最近 ${state.history.length} 次运行（存在浏览器 localStorage 里，最多 60 条）</p></div>
    <span class="spacer"></span>
    ${state.history.length ? '<button class="btn danger sm" data-act="clear-history">清空历史</button>' : ''}</div>`;
  if (!state.history.length) {
    return html + `<div class="empty"><h3>还没有运行记录</h3><p>去「动作调用」或「工具箱」跑一个动作吧。</p></div>`;
  }
  html += `<div class="card" style="padding:6px 10px"><table class="table"><thead><tr>
    <th>时间</th><th>动作</th><th>结果</th><th>耗时</th><th>命令 / 错误</th><th></th></tr></thead><tbody>`;
  state.history.forEach((h, i) => {
    html += `<tr>
      <td class="card-sub mono">${new Date(h.t).toLocaleTimeString('zh-CN', { hour12: false })}</td>
      <td class="mono">${esc(h.mod)}:${esc(h.act)}</td>
      <td><span class="badge ${h.ok ? 'ok' : 'err'}">${h.ok ? 'OK' : 'FAIL'}</span></td>
      <td class="card-sub">${h.duration} ms</td>
      <td class="mono card-sub" style="max-width:380px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(h.cmd || h.error || '')}</td>
      <td><button class="btn xs" data-hist-view="${i}">查看</button></td></tr>`;
  });
  html += `</tbody></table></div>`;
  return html;
}

function viewHistoryEntry(idx) {
  const h = state.history[idx];
  if (!h) return '';
  const r = {
    time: new Date(h.t).toLocaleTimeString('zh-CN', { hour12: false }), mod: h.mod, act: h.act,
    ok: h.ok, exitCode: h.exit, duration: h.duration, cmd: h.cmd, stdout: h.stdout,
    stderr: h.stderr, error: h.error, hint: h.hint,
  };
  return `<div class="section-title">历史记录 #${idx + 1}</div>${renderResult(r)}`;
}

// --------------------------------------------------------------------------
// 视图：设置
// --------------------------------------------------------------------------
function viewSettings() {
  const token = BOOT.token || '';
  const masked = state.tokenVisible ? token : (token ? token.slice(0, 6) + '…' + token.slice(-4) : '（无）');
  return `<div class="page-head"><div><h1 class="page-title">设置</h1>
    <p class="page-desc">工作台是本机页面：token 由 pwnkit api 在返回 index.html 时注入，不需要手填。</p></div></div>

  <div class="card">
    <div class="card-title">外观</div>
    <div class="row wrap mt8">
      <button class="chip ${state.theme === 'light' ? 'active' : ''}" data-theme-set="light">浅色</button>
      <button class="chip ${state.theme === 'midnight' ? 'active' : ''}" data-theme-set="midnight">午夜（深色）</button>
    </div>
    <div class="row wrap mt12">
      <label class="switch"><input type="checkbox" id="chk-raw" ${state.showRaw ? 'checked' : ''}><span class="track"></span>
        <span>在证据 / 结果页显示原始 JSON</span></label>
    </div>
  </div>

  <div class="card">
    <div class="card-title">服务器</div>
    <dl class="kv mt8">
      <dt>工作台地址</dt><dd>${esc(location.origin)}</dd>
      <dt>pwnkit 版本</dt><dd>${esc(BOOT.version || '?')}</dd>
      <dt>工具根目录</dt><dd>${esc(BOOT.root || '?')}</dd>
      <dt>项目根目录</dt><dd>${esc(BOOT.project_root || '?')}</dd>
      <dt>API 令牌</dt><dd>${esc(masked)}
        <button class="btn xs" data-act="toggle-token" style="margin-left:6px">${state.tokenVisible ? '隐藏' : '显示'}</button></dd>
    </dl>
    <div class="mt12">
      ${BOOT.allow_dangerous
    ? '<span class="badge ok">危险动作：已放行（--allow-dangerous）</span>'
    : '<span class="badge warn">危险动作：网关禁用（--allow-dangerous 未开）</span>'}
      <div class="card-sub mt8">危险动作 = 等价任意代码执行 / 读任意文件：gdb:batch / gdb:debug / gdb:attach / gdb:server / ida:gui / pwntools:exec / script / repl / asm-batch / bind-libc / seccomp:dump。默认只读+安全动作可用；要跑 gdb:batch 等请用 <span class="inline-code">pwnkit ui --allow-dangerous</span> 重启。</div>
    </div>
  </div>

  <div class="card">
    <div class="card-title">本地数据</div>
    <div class="row wrap mt8">
      <button class="btn danger sm" data-act="clear-local">清空本地缓存（题目路径 / 历史 / 主题）</button>
      <button class="btn sm" data-act="clear-history">只清空历史</button>
    </div>
    <div class="card-sub mt8">历史与界面设置存在 localStorage；题目 / libc 路径也会记住。</div>
  </div>

  <div class="card">
    <div class="card-title">快捷键</div>
    <table class="table mt8"><tbody>
      <tr><td class="mono">Alt + 1..6</td><td>切换左侧页面</td></tr>
      <tr><td class="mono">Ctrl / ⌘ + Enter</td><td>在动作页运行当前动作</td></tr>
      <tr><td class="mono">Enter（顶栏输入框）</td><td>采集证据</td></tr>
    </tbody></table>
  </div>`;
}

const VIEWS = { home: viewHome, brief: viewBrief, actions: viewActions, tools: viewTools, exp: viewExp, history: viewHistory, settings: viewSettings };

// --------------------------------------------------------------------------
// 状态栏 & 顶栏
// --------------------------------------------------------------------------
function renderStatus() {
  const left = $('#sb-left');
  if (left) {
    const dot = state.connected ? 'ok' : 'err';
    left.innerHTML = `<span class="dot ${dot}"></span>${state.connected ? '已连接 pwnkit api' : '未连接'} · root ${esc(BOOT.root || '?')} · v${esc(BOOT.version || '?')}`;
  }
  const mid = $('#sb-mid');
  if (mid) {
    const parts = [];
    if (state.binary) parts.push('附件 ' + state.binary);
    if (state.remote) parts.push('远程 ' + state.remote + (state.probe ? (state.probe.reachable ? ' ●可连' : ' ●不可连') : ''));
    mid.textContent = parts.join(' · ');
  }
  const right = $('#sb-right');
  if (right) {
    const parts = [`模块 ${state.modules.length}`, `动作 ${allActions().length}`];
    if (state.lastDuration != null) parts.push(`上次 ${state.lastDuration}ms`);
    if (state.brief) parts.push(`假设 ${(state.brief.hypotheses || []).length}`);
    right.textContent = parts.join(' · ');
  }
  const tbBin = $('#tb-binary'), tbLibc = $('#tb-libc'), tbRemote = $('#tb-remote');
  if (tbBin && tbBin.value !== state.binary) tbBin.value = state.binary;
  if (tbLibc && tbLibc.value !== state.libc) tbLibc.value = state.libc;
  if (tbRemote && tbRemote.value !== state.remote) tbRemote.value = state.remote;
}

function syncTitlebar() {
  const set = (id, v) => { const el = $(id); if (el && el.value !== v) el.value = v; };
  set('#tb-binary', state.binary);
  set('#tb-libc', state.libc);
}

// --------------------------------------------------------------------------
// render + 事件
// --------------------------------------------------------------------------
let historyEntryIdx = -1;

function render() {
  if (state.briefBusy || state.running) {
    // 保持正在渲染的 busy 状态
  }
  renderSidebar();
  bindSidebar();
  const main = $('#main');
  const view = VIEWS[state.view] || VIEWS.home;
  let html = view();
  if (state.view === 'history' && historyEntryIdx >= 0) html += viewHistoryEntry(historyEntryIdx);
  main.innerHTML = `<div class="main-inner">${html}</div>`;
  bindMain();
  renderStatus();
}

function bindMain() {
  const main = $('#main');
  // 导航按钮
  for (const b of $$('[data-nav]', main)) b.onclick = () => { state.view = b.dataset.nav; render(); };
  for (const b of $$('[data-nav2]', main)) b.onclick = () => { state.view = b.dataset.nav2; render(); };
  // 模块卡片 / 侧栏模块
  for (const c of $$('[data-module-card]', main)) c.onclick = () => { state.activeModule = c.dataset.moduleCard; state.activeAction = ''; state.view = 'actions'; render(); };

  // 复制
  for (const b of $$('[data-copy]', main)) b.onclick = () => copyText(b.dataset.copy);

  // 通用动作
  for (const b of $$('[data-quick]', main)) b.onclick = () => {
    const [m, a] = b.dataset.quick.split(':');
    openAction(m, a, {});
  };
  for (const b of $$('[data-act]', main)) {
    const act = b.dataset.act;
    b.onclick = () => {
      if (act === 'btn-brief') { runBrief(); return; }
      if (act === 'run') { runAction(state.activeModule, state.activeAction); return; }
      if (act === 'clear-form') {
        for (const k of Object.keys(state.form)) if (k.startsWith(state.activeModule + ':' + state.activeAction + ':')) delete state.form[k];
        state.args = ''; state.result = null; render(); return;
      }
      if (act === 'clear-result') { state.result = null; state.expResult = null; render(); return; }
      if (act === 'do-probe') { doProbe(); return; }
      if (act === 'exp-gen') { buildExpSkeleton(); return; }
      if (act === 'exp-save') { saveExp().then((p) => { if (p) { toast('已保存：' + p, 'ok'); render(); } }); return; }
      if (act === 'exp-run') { runExp(); return; }
      if (act === 'clear-history') { state.history = []; saveHistory(); historyEntryIdx = -1; render(); toast('历史已清空', 'ok'); return; }
      if (act === 'clear-local') {
        try { Object.values(LS).forEach((k) => localStorage.removeItem(k)); } catch { /* */ }
        state.history = []; state.form = {}; state.brief = null; state.result = null; historyEntryIdx = -1;
        state.showRaw = false; state.theme = 'midnight'; applyTheme(); render(); toast('本地缓存已清空', 'ok'); return;
      }
      if (act === 'toggle-token') { state.tokenVisible = !state.tokenVisible; render(); return; }
    };
  }

  // 动作页：模块 / 动作选择
  for (const c of $$('[data-mod]', main)) c.onclick = () => {
    state.activeModule = c.dataset.mod; state.activeAction = ''; lsSet(LS.module, state.activeModule); render();
  };
  for (const c of $$('[data-act-sel]', main)) c.onclick = () => {
    state.activeAction = c.dataset.actSel; state.result = null; state.args = ''; render();
  };

  // 参数输入 / 额外参数 / 选项：实时写回 state，不重绘
  for (const el of $$('[data-param]', main)) {
    const k = el.dataset.param;
    el.addEventListener('input', () => { state.form[k] = el.value; });
    el.addEventListener('change', () => { state.form[k] = el.value; });
  }
  const argEl = $('#arg-extra', main);
  if (argEl) argEl.addEventListener('input', () => { state.args = argEl.value; });
  const chkW = $('#chk-write', main);
  if (chkW) chkW.addEventListener('change', () => { state.allowWrite = chkW.checked; });
  const inpT = $('#inp-timeout', main);
  if (inpT) inpT.addEventListener('input', () => { state.timeout = inpT.value; });
  const expCon = $('#exp-content', main), expName = $('#exp-name', main);
  if (expCon) expCon.addEventListener('input', () => {
    if (!state.exp) state.exp = { name: 'exp.py', content: '' };
    state.exp.content = expCon.value;
  });
  if (expName) expName.addEventListener('input', () => {
    if (!state.exp) state.exp = { name: 'exp.py', content: '' };
    state.exp.name = expName.value;
  });
  const chkExpRemote = $('#chk-exp-remote', main);
  if (chkExpRemote) chkExpRemote.addEventListener('change', () => { state.expRemote = chkExpRemote.checked; lsSet('pwnkit.expRemote', state.expRemote ? '1' : '0'); });

  // 工具箱卡片
  const flatTools = TOOLS.flatMap((g) => g.items);
  for (const c of $$('[data-tool-idx]', main)) {
    c.onclick = () => {
      const t = flatTools[Number(c.dataset.toolIdx)];
      if (!t) return;
      if (!getAction(t.mod, t.act)) { toast(`模块/动作不存在：${t.mod}:${t.act}`, 'err'); return; }
      const pre = {};
      for (const [k, v] of Object.entries(t.preset || {})) pre[k] = resolvePreset(v);
      let args = (t.args || '').replaceAll('<<bin>>', state.binary || '').replaceAll('<<libc>>', state.libc || '');
      openAction(t.mod, t.act, { ...pre, args });
      toast(`已打开 ${t.mod}:${t.act}，点「运行 ▶」执行`, 'ok');
    };
  }

  // 历史查看
  for (const b of $$('[data-hist-view]', main)) b.onclick = () => {
    historyEntryIdx = Number(b.dataset.histView);
    const h = state.history[historyEntryIdx];
    if (h) {
      state.activeModule = h.mod; state.activeAction = h.act;
      state.result = {
        time: new Date(h.t).toLocaleTimeString('zh-CN', { hour12: false }), mod: h.mod, act: h.act,
        ok: h.ok, exitCode: h.exit, duration: h.duration, cmd: h.cmd, stdout: h.stdout,
        stderr: h.stderr, error: h.error, hint: h.hint, status: h.status,
      };
    }
    render();
  };

  // 主题
  for (const b of $$('[data-theme-set]', main)) b.onclick = () => { state.theme = b.dataset.themeSet; applyTheme(); render(); };
  const chkRaw = $('#chk-raw', main);
  if (chkRaw) chkRaw.addEventListener('change', () => { state.showRaw = chkRaw.checked; lsSet(LS.raw, state.showRaw ? '1' : '0'); render(); });
}

function bindTitlebar() {
  const tbBin = $('#tb-binary'), tbLibc = $('#tb-libc'), tbRemote = $('#tb-remote');
  tbBin.addEventListener('input', () => { state.binary = tbBin.value; lsSet(LS.binary, state.binary); renderStatus(); });
  tbBin.addEventListener('keydown', (e) => { if (e.key === 'Enter') runBrief(); });
  tbLibc.addEventListener('input', () => { state.libc = tbLibc.value; lsSet(LS.libc, state.libc); });
  tbLibc.addEventListener('keydown', (e) => { if (e.key === 'Enter') runBrief(); });
  tbRemote.addEventListener('input', () => { state.remote = tbRemote.value; lsSet(LS.remote, state.remote); state.probe = null; renderStatus(); });
  tbRemote.addEventListener('keydown', (e) => { if (e.key === 'Enter') doProbe(); });
  $('#tb-probe').onclick = () => doProbe();
  $('#tb-brief').onclick = () => runBrief();
  $('#tb-upload').onclick = () => $('#file-binary').click();
  $('#tb-upload-libc').onclick = () => $('#file-libc').click();
  $('#file-binary').addEventListener('change', (e) => { const f = e.target.files && e.target.files[0]; if (f) uploadFile(f, 'binary'); e.target.value = ''; });
  $('#file-libc').addEventListener('change', (e) => { const f = e.target.files && e.target.files[0]; if (f) uploadFile(f, 'libc'); e.target.value = ''; });
  $('#btn-theme').onclick = () => {
    state.theme = state.theme === 'midnight' ? 'light' : 'midnight';
    applyTheme(); render();
  };
}

function bindKeys() {
  window.addEventListener('keydown', (e) => {
    if (e.altKey && !e.ctrlKey && !e.metaKey && /^[1-7]$/.test(e.key)) {
      const v = ['home', 'brief', 'actions', 'tools', 'exp', 'history', 'settings'][Number(e.key) - 1];
      state.view = v; render(); e.preventDefault(); return;
    }
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
      if (state.view === 'actions' && state.activeAction) { runAction(state.activeModule, state.activeAction); e.preventDefault(); }
      else if (state.view === 'exp') { runExp(); e.preventDefault(); }
    }
  });
}

// --------------------------------------------------------------------------
// 启动
// --------------------------------------------------------------------------
async function boot() {
  applyTheme();
  bindTitlebar();
  bindKeys();
  render();

  const r = await api('/modules');
  if (r.status === 200 && r.data && r.data.modules) {
    state.connected = true;
    state.modules = r.data.modules;
    state.moduleMap = Object.fromEntries(state.modules.map((m) => [m.id, m]));
    if (!state.moduleMap[state.activeModule]) state.activeModule = state.modules[0] ? state.modules[0].id : '';
  } else {
    state.connected = false;
    state.connError = (r.data && r.data.error) || ('HTTP ' + r.status);
  }
  state.ready = true;
  render();
  if (state.connected && state.binary) runBrief();
}

boot();
