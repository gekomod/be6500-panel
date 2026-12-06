// ============================================================
// Copyright (c) 2026 Elvin Li (@elvin-li) — All Rights Reserved.
// Modification, derivative works, and commercial use are prohibited. See LICENSE.
//
// 路由器管理面板 - 前端逻辑
// 关键修复：用 URLSearchParams 替代 FormData（后端 awk 解析 multipart 不可靠）
// ============================================================

'use strict';

const API = '/cgi-bin/api.sh';
const $ = (sel, p = document) => p.querySelector(sel);
const $$ = (sel, p = document) => [...p.querySelectorAll(sel)];

// R311: 传输层成败计数 — 供 Poller 判定「本轮是否全部失败」做退避。只计 api() 自己
// 能看见的传输级结果：fetch 抛错/超时、HTTP 非 2xx、响应空或非 JSON 记失败；
// 拿到可解析 JSON 记成功（业务层 ok:false 仍算路由器活着）。轮询函数多半自己吞掉
// 异常（updateDashRate / trafficLoad），Poller 单看返回的 Promise 看不出路由器已挂。
// 计数归属到启动本轮的 Poller，不能让并发的手动请求假装本轮成功。
// pending = 本轮还在飞的请求数：fn 内 Promise.all 遇首个失败就提前 reject/返回，
// 其余请求还没回来，此时判「全部失败」会把活着的路由器误判挂了，须等它们落地再判。
let _apiPollScope = null;
function apiPollNote(ok, scope) {
  if (!scope) return;
  scope[ok ? 'ok' : 'fail']++;
  if (--scope.pending === 0 && scope.onIdle) scope.onIdle();
}

// ============ API 调用（核心：urlencoded body）============
// R106: opts.timeoutMs — 已知慢端点（traceroute 最长 ~45s、quality ping count 秒级、
// mwan3 restart）按各自真实耗时放宽；默认仍 15s。原来一刀切 15s 时，
// traceroute 打不通的目标 / quality count≥15 / 多 peer ping 必然中途 abort。
async function api(action, params = {}, opts = {}) {
  // api() 同步执行到首个 await，故能安全捕获 Poller 本轮创建的请求；后续完成时
  // 仍持有同一 scope，不会混入其它 poller 或手动操作。
  const pollScope = _apiPollScope;
  const body = new URLSearchParams();
  body.append('action', action);
  for (const [k, v] of Object.entries(params)) body.append(k, v);
  const headers = { 'Content-Type': 'application/x-www-form-urlencoded' };
  const t = sessionStorage.getItem('token');
  if (t) headers['Authorization'] = 'Bearer ' + t;
  const ctrl = new AbortController();
  const timeoutMs = opts.timeoutMs || 15000;
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  if (pollScope) pollScope.pending++;
  let r;
  try {
    r = await fetch(API, { method: 'POST', body: body.toString(), headers, signal: ctrl.signal });
  } catch (e) {
    clearTimeout(timer);
    apiPollNote(false, pollScope);
    if (e.name === 'AbortError') throw new Error(`请求超时（${Math.round(timeoutMs / 1000)}s）`);
    throw e;
  }
  clearTimeout(timer);
  if (!r.ok) { apiPollNote(false, pollScope); throw new Error('HTTP ' + r.status); }
  // 先读文本再 JSON.parse，避免 r.json() 失败后 body 已消费，错误信息只剩空白。
  let txt;
  try { txt = await r.text(); } catch (e) { apiPollNote(false, pollScope); throw e; }
  let j;
  try {
    j = txt ? JSON.parse(txt) : null;
  } catch (e) {
    apiPollNote(false, pollScope);
    throw new Error('响应非 JSON：' + String(txt).slice(0, 80) + (txt.length > 80 ? '…' : ''));
  }
  if (!j) { apiPollNote(false, pollScope); throw new Error('响应为空，请稍后重试'); }
  apiPollNote(true, pollScope);
  if (j.code === 401) {
    sessionStorage.removeItem('token');
    location.reload();
    throw new Error('需重新登录');
  }
  return j;
}

const sleep = (ms) => new Promise(resolve => setTimeout(resolve, ms));

// R105: 剪贴板复制 — 面板走 LAN HTTP（非安全上下文），navigator.clipboard 是
// undefined，原来三个复制按钮点了同步抛 TypeError、纯无声失败。
// 降级 textarea + execCommand（HTTP 下仍可用），返回是否成功。
// R156: 降级路径补 Safari/iOS 兼容四件套（clipboard.js 同款配方，vueuse#5179 /
// gh-aw#2339 同修）：iOS Safari 的 textarea.select() 不建立选区（必须
// setSelectionRange），Safari ≤15.6 要求 readonly 才允许 select+execCommand
// 成功，readonly 同时抑制 iOS 弹软键盘，12pt 防 iOS 聚焦自动缩放页面。
// 面板在 LAN HTTP 下 iPhone 是核心场景（复制 Shadowrocket URL / WG conf），
// 原实现在 iOS Safari 上 execCommand 因无选区恒返 false →「复制失败」。
async function copyText(txt) {
  if (navigator.clipboard && window.isSecureContext) {
    try { await navigator.clipboard.writeText(txt); return true; } catch { /* 降级 */ }
  }
  const ta = document.createElement('textarea');
  ta.value = txt;
  ta.setAttribute('readonly', '');
  ta.style.cssText = 'position:fixed;left:-9999px;top:0;font-size:12pt';
  document.body.appendChild(ta);
  ta.focus();
  ta.select();
  ta.setSelectionRange(0, ta.value.length);
  let ok = false;
  try { ok = document.execCommand('copy'); } catch { /* ok 保持 false */ }
  ta.remove();
  return ok;
}

// 全局错误处理
window.addEventListener('error', e => {
  console.error('Global error:', e.error);
});
window.addEventListener('unhandledrejection', e => {
  toast('未处理错误：' + (e.reason?.message || e.reason), 'err');
});

// ============ Toast 通知（带关闭按钮 + 自动堆叠）============
function toast(msg, type = 'ok', timeout = 3000) {
  const div = document.createElement('div');
  div.className = 'toast ' + type;
  div.innerHTML = `
    <div style="display:flex;align-items:flex-start;gap:10px">
      <div style="flex:1">${escapeHtml(msg)}</div>
      <button class="toast-close" style="background:none;border:0;color:var(--text-3);cursor:pointer;padding:0;font-size:14px;line-height:1">✕</button>
    </div>`;
  div.querySelector('.toast-close').onclick = () => closeToast(div);
  $('#toasts').appendChild(div);
  // 限制最多 5 条，超出自动 dismiss 最旧
  const all = $$('.toast', $('#toasts'));
  if (all.length > 5) closeToast(all[0]);
  setTimeout(() => closeToast(div), timeout);
}
function closeToast(div) {
  if (!div.parentElement) return;
  div.style.transition = 'opacity .25s, transform .25s';
  div.style.opacity = 0;
  div.style.transform = 'translateX(20px)';
  setTimeout(() => div.remove(), 250);
}

// ============ 登录 / 退出 ============
function togglePw() {
  const inp = $('#login-pw');
  inp.type = inp.type === 'password' ? 'text' : 'password';
}

async function doLogin() {
  const pw = $('#login-pw').value;
  if (!pw) return;
  const err = $('#login-err');
  const btn = $('#login-btn');
  err.textContent = '';
  btn.disabled = true;
  btn.innerHTML = '<span class="spinner"></span>登录中...';
  try {
    const j = await api('login', { password: pw });
    if (j.ok && j.token) {
      sessionStorage.setItem('token', j.token);
      enterApp();
    } else {
      err.textContent = j.error || '登录失败';
    }
  } catch (e) {
    err.textContent = '请求失败：' + e.message;
  } finally {
    btn.disabled = false;
    btn.textContent = '登录';
  }
}

async function doLogout() {
  try { await api('logout'); } catch (e) {}
  // 清除 sessionStorage + 敏感的内存数据（私钥、订阅 URL 等）
  sessionStorage.removeItem('token');
  sessionStorage.removeItem('rdns_cache');
  try { delete window._lastAddedPeer; } catch { window._lastAddedPeer = null; }
  try { delete window._lastBatchPeers; } catch { window._lastBatchPeers = null; }
  try { delete window._crashSubs; } catch { window._crashSubs = null; }
  location.reload();
}

function enterApp() {
  $('#login-screen').classList.add('hidden');
  $('#app').classList.remove('hidden');
  loadModule(location.hash.slice(1) || 'dashboard');
}

// ============ 模块系统 ============
// R117 确定性 bug：模块名来自 location.hash（enterApp / hashchange 两处），
// 普通对象字面量会命中 Object.prototype 继承属性 — 打开 #constructor /
// #toString 时 MODULES[name] truthy 但 fn() 返回非 Promise，loadModule 里
// fn().catch 同步抛 TypeError；#__proto__ / #hasOwnProperty 在 fn() 就抛。
// 自动登录路径 enterApp 在 try 里，异常被 catch 吞掉并 removeItem('token')
// —— 一条 #constructor 链接就让有效会话被静默注销、页面卡死在加载态。
// 换 null 原型对象：继承名查不到 → 走干净的「模块未实现」分支。
const MODULES = Object.create(null);
const MODULE_TITLES = Object.assign(Object.create(null), {
  dashboard: '仪表盘',
  traffic: '流量与设备',
  devices: '设备清单',
  ipanalysis: 'IP 连接分析',
  crash: 'ShellCrash',
  mihub: '小米中枢拆包',
  mwan3: '双 WAN 分流',
  network: '接口与无线',
  dmz: 'DMZ 主机',
  vlan: 'VLAN / WAN',
  ports: '网口 VLAN',
  netif: '网络接口',
  wifi: 'WiFi 状态',
  wg: 'WireGuard',
  ddns: 'DDNS',
  ops: '诊断与监控',
  diag: '网络诊断',
  procs: '进程监控',
  logs: '系统日志',
  tuning: '优化与固化',
  params: '参数调整',
  freeze: '固化自动化',
  wizard: '一键优化',
  energy: '节能模式',
  sysinfo: '系统信息'
});

const SUBTAB_GROUPS = Object.assign(Object.create(null), {
  traffic: [
    { id: 'traffic', label: '📈 流量审计' },
    { id: 'devices', label: '📱 设备清单' },
    { id: 'ipanalysis', label: '🔍 IP 连接分析' },
  ],
  network: [
    { id: 'vlan', label: '🌐 VLAN / WAN' },
    { id: 'ports', label: '🔌 网口 VLAN' },
    { id: 'netif', label: '🔗 网络接口' },
    { id: 'wifi', label: '📶 WiFi 状态' },
  ],
  ops: [
    { id: 'diag', label: '🩺 网络诊断' },
    { id: 'procs', label: '⚙️ 进程监控' },
    { id: 'logs', label: '📋 系统日志' },
  ],
  tuning: [
    { id: 'params', label: '🎛️ 参数调整' },
    { id: 'freeze', label: '💾 固化自动化' },
    { id: 'wizard', label: '⚡ 一键优化' },
    { id: 'energy', label: '🔋 节能模式' },
  ],
});

const LEGACY_TO_GROUP = Object.assign(Object.create(null), {
  devices: 'traffic',
  ipanalysis: 'traffic',
  vlan: 'network',
  ports: 'network',
  netif: 'network',
  wifi: 'network',
  diag: 'ops',
  procs: 'ops',
  logs: 'ops',
  params: 'tuning',
  freeze: 'tuning',
  wizard: 'tuning',
  energy: 'tuning',
});
const _activeSubTab = Object.create(null);

// ---------- 全局轮询控制器 (Page Visibility 自动暂停) ----------
// 注册:  Poller.start('key', fn, intervalMs)
// 切模块自动清空；标签页隐藏时所有 poller 暂停，回前台立刻 catch-up 一次
const Poller = (() => {
  const handles = new Map();   // key → { fn, kick, ms, timer, starting }
  // R311: 失败退避 — 路由器挂掉/卡死时原来每个 tick 仍打一轮（traffic 页一轮 4-5 个
  // CGI fork），busy 锁只防重叠。连续 n 轮「全部请求失败」后额外跳过 2^(n-1)-1 个 tick
  // （第 1 次失败不等待，之后等待 = 间隔 × 2^(n-1)，封顶约 15s），首个成功立即复位；
  // 正常路径零开销（skip 恒 0）。
  // 封顶 15s 而非 30s：退避越长、路由器恢复后页面越晚出数据（30s 时流量页卡死恢复
  // 实测要 31s）；15s 仍砍掉绝大部分故障期请求，恢复最坏约一个封顶周期
  // 以 tick 计数而非挂钟：保持 setInterval 节拍与可见性暂停/恢复逻辑原样
  const BACKOFF_CAP_MS = 15000;
  function stop(key) {
    const h = handles.get(key);
    if (h && h.timer) { clearInterval(h.timer); h.timer = null; }
    handles.delete(key);
  }
  function clearAll() {
    for (const k of [...handles.keys()]) stop(k);
  }
  function pauseAll() {
    for (const h of handles.values()) { if (h.timer) { clearInterval(h.timer); h.timer = null; } }
  }
  function resumeAll() {
    for (const h of handles.values()) {
      // 跳过仍在 start() 初始化中的 handle，防 resumeAll 与 start 双触发 fn()
      if (!h.timer && !h.starting) {
        // 回前台的 catch-up 无视退避（kick）：用户回来要看新数据，也顺带探测路由器是否已恢复
        try { h.kick(); } catch (e) { console.error('Poller fn error', e); }
        // start() 可能已经 stop() 过 — 重检
        if (handles.get(h.key) === h) h.timer = setInterval(h.fn, h.ms);
      }
    }
  }
  function start(key, fn, ms) {
    stop(key);
    // 再入保护：fn 多为 async（返回 Promise），setInterval 只管按时触发不等它完成。
    // 路由器慢时（请求 >ms）不加锁会积压并发请求（15s abort 前最多 ms/15s 个叠加）。
    // busy 期间的 tick 直接跳过 —— 丢一帧比压垮 CGI 好。
    let busy = false;
    let fails = 0, skip = 0;
    const run = (force) => {
      if (busy) return;
      if (skip > 0 && !force) { skip--; return; }
      skip = 0;
      const round = { ok: 0, fail: 0, pending: 0, onIdle: null };
      // 一轮结束：本轮 API 全部失败或 fn 自己 reject 记一次失败；
      // 有成功即复位；无任何 API 往返（如 logs-stream 找不到 DOM）不改变计数
      const judge = (rejected) => {
        busy = false;
        if (rejected || (round.fail > 0 && round.ok === 0)) {
          fails = Math.min(fails + 1, 16);
          skip = Math.min(1 << (fails - 1), Math.max(2, Math.floor(BACKOFF_CAP_MS / ms))) - 1;
        } else if (round.ok > 0) {
          fails = 0;
          skip = 0;
        }
      };
      // fn 已结束但本轮仍有请求在飞（Promise.all 首败即返）：busy 保持到全部落地再判，
      // 也防下一轮叠加在这些在飞请求上；正常路径 fn 结束时 pending 恒 0，时序不变
      const settle = (rejected) => {
        if (round.pending > 0) round.onIdle = () => judge(rejected);
        else judge(rejected);
      };
      let p;
      try {
        _apiPollScope = round;
        p = fn();
      }
      catch (e) { console.error('Poller fn error', key, e); return; }
      finally { _apiPollScope = null; }
      if (p && typeof p.then === 'function') {
        busy = true;
        p.then(() => settle(false), e => { console.error('Poller fn error', key, e); settle(true); });
      }
    };
    const guarded = () => run(false);
    const entry = { key, fn: guarded, kick: () => run(true), ms, timer: null, starting: true };
    handles.set(key, entry);
    // 先跑一次 — 让首帧立即可见
    guarded();
    entry.starting = false;
    // 首跑没完前 busy=true，interval tick 自动跳过 —— 防 fn 慢于 ms 时再入
    if (!document.hidden && handles.get(key) === entry) {
      entry.timer = setInterval(guarded, ms);
    }
  }
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) pauseAll();
    else resumeAll();
  });
  return { start, stop, clearAll, pauseAll, resumeAll };
})();

// 模块切换计数器 — 防异步函数 await 完成后向已切走的模块写数据
let _moduleVer = 0;
function currentModuleVer() { return _moduleVer; }
// 当前模块名 — hashchange 去重用（loadModule 自己写 hash 会触发 hashchange，
// 不去重的话每次导航点击都会把整个模块加载两遍 = 所有 API 双份请求）
let _currentModule = null;

// 一次性"操作完成后刷新本模块"定时器：捕获 moduleVer，
// 用户在等待期间切走模块就放弃刷新（之前会把用户从新模块强行拽回来）
function reloadModuleAfter(name, ms) {
  const ver = _moduleVer;
  setTimeout(() => { if (ver === _moduleVer) loadModule(name); }, ms);
}

// 防双击：把 onclick handler 包一层，pending 期间禁用源按钮 + 跳过重复触发
// 用法: <button onclick="guard(this, async () => { await api(...) })">…</button>
// 或者: window.someHandler = guardFn(async (arg) => { ... })
const _pendingGuard = new WeakSet();
async function guard(btn, fn) {
  if (btn && _pendingGuard.has(btn)) return;
  // R107: 删 dataset._origText 死写入 — 从没有读取方（"恢复按钮文字"的未竟设想），
  // 只往 DOM 塞 data-_orig-text 属性
  if (btn) { _pendingGuard.add(btn); btn.disabled = true; }
  try { return await fn(); }
  finally {
    if (btn) {
      _pendingGuard.delete(btn);
      btn.disabled = false;
    }
  }
}

function loadModule(name) {
  Poller.clearAll();
  _moduleVer++;
  let navGroup = name;
  let targetMod = name;
  if (LEGACY_TO_GROUP[name]) {
    navGroup = LEGACY_TO_GROUP[name];
    _activeSubTab[navGroup] = name;
  } else if (SUBTAB_GROUPS[name]) {
    navGroup = name;
    targetMod = _activeSubTab[name] || SUBTAB_GROUPS[name][0].id;
    _activeSubTab[name] = targetMod;
  }
  _currentModule = targetMod;
  if (targetMod !== 'wg') {
    try { window._lastAddedPeer = null; window._lastBatchPeers = null; } catch {}
  }
  document.body.dataset.module = targetMod;
  $$('#nav a').forEach(a => a.classList.toggle('active', a.dataset.m === navGroup));
  const subBar = $('#subtab-nav');
  if (subBar) {
    const tabs = SUBTAB_GROUPS[navGroup];
    if (tabs) {
      subBar.classList.remove('hidden');
      subBar.innerHTML = tabs.map(t => `<button class="${t.id === targetMod ? 'active' : ''}" data-sub="${escapeHtml(t.id)}" onclick="loadModule(this.dataset.sub)">${escapeHtml(t.label)}</button>`).join('');
    } else {
      subBar.classList.add('hidden');
      subBar.innerHTML = '';
    }
  }
  location.hash = targetMod;
  const fn = MODULES[targetMod];
  if (!fn) {
    $('#content').innerHTML = `<h1>${escapeHtml(MODULE_TITLES[targetMod] || targetMod)}</h1><p class="muted">模块未实现</p>`;
    return;
  }
  $('#content').innerHTML = `<div class="loading"><span class="spinner"></span>加载 ${escapeHtml(MODULE_TITLES[targetMod] || targetMod)}...</div>`;
  const ver = _moduleVer;
  fn().catch(e => {
    if (ver !== _moduleVer) return;
    $('#content').innerHTML = `<h1>${escapeHtml(MODULE_TITLES[targetMod] || targetMod)}</h1><div class="hint danger">加载失败：${escapeHtml(e.message)}</div>`;
  });
}

// ============ 模块: 仪表盘 ============
const dashState = { lastSnap: null, sparkBuf: { w1: [], w2: [] } };
// 闪存余量告警：other_vol 存 ShellCrash/AdGuardHome，写满会截断 geodata/订阅缓存（2026-11-30 事故）
function dashStorageWarning(s) {
  if (!s) return '';
  const items = [
    ['other_vol（ShellCrash / AdGuardHome）', s.other_vol_kb, 1536],
    ['/data/usr（面板）', s.usr_kb, 1024],
    ['/data（系统配置）', s.data_kb, 1024],
  ].filter(([, kb, min]) => kb >= 0 && kb < min);
  if (!items.length) return '';
  return `<div class="hint danger" style="margin-top:12px">⚠ 闪存快满：${items.map(([n, kb]) =>
    `${escapeHtml(n)} 仅剩 ${(kb / 1024).toFixed(1)} MB`).join('；')}。更新订阅或数据库可能写失败。</div>`;
}

MODULES.dashboard = async () => {
  const ver = currentModuleVer();
  // 模块重入：丢弃上次访问遗留的快照基线 — 否则首个采样点是
  // "离开期间的平均速率"（跨几分钟摊薄），在 sparkline 上画出误导性的凹陷
  dashState.lastSnap = null;
  // R214: sparkBuf 一并清空 — R211 记档的「模块重入只重置 lastSnap 不清 buf」
  // 残留：重入后第二帧起 drawSpark 把上次访问遗留的旧点与新点桥接成跨离开期
  // 的假连续「实时」曲线（标题写着「5s 自动刷新」，左侧 ~97% 却是任意久之前
  // 的数据，最长挂 150s 直到 30 帧洗净）；更关键的是掉线→重连整段发生在离开
  // 期间时（loadModule 已 clearAll poller，R211 的 !cur 清空分支根本不在场）
  // 「桥接断线期假连续曲线」经此路径完整复活。与 traffic 模块重入全量重置
  // trafficState 同源；首次进入 buf 本为空，行为逐字节不变
  dashState.sparkBuf.w1.length = 0;
  dashState.sparkBuf.w2.length = 0;
  const dashForce = window._dashForce ? '1' : '';
  window._dashForce = 0;
  $('#content').innerHTML = `
    <div class="page-head">
      <div>
        <div class="page-kicker">Router Operations</div>
        <h1>仪表盘</h1>
        <p class="page-subtitle">双 WAN、系统资源和关键服务的实时概览</p>
      </div>
      <div class="page-actions">
        <button class="ghost" onclick="loadModule('diag')" title="打开网络诊断"><svg class="i-md"><use href="#i-diag"/></svg> 诊断</button>
        <button class="ghost icon-only" onclick="window._dashForce=1;loadModule('dashboard')" title="刷新">↻</button>
      </div>
    </div>
    <div id="dash-body"><div class="loading"><span class="spinner"></span>加载中...</div></div>
  `;
  const [d, alertHist, byDev, nat] = await Promise.all([
    api('dashboard', dashForce ? { _force: '1' } : {}),
    api('traffic_alert_history').catch(() => ({history: []})),
    api('traffic_by_device', dashForce ? { _force: '1' } : {}).catch(() => ({devices: []})),
    // 与首屏其余快照并发，避免 NAT 分布等主块渲染后再多等一轮 CGI。
    // 失败仍保留加载态（静默降级，同 R310 前独立请求的 catch 吞错语义）。
    // 后端 SWR 缓存秒返，不拖慢主块首屏
    api('mwan3_conn_dist').catch(() => null)
  ]);
  // R106: 全站唯一漏守卫的模块加载器 — 请求期间切走则 #dash-body 已销毁，
  // 直写 innerHTML 抛 TypeError 冒成红 toast（其余模块 R105 已全部加守卫）
  if (ver !== currentModuleVer()) return;
  // 热门设备：按 connections 排序取 top 6
  const topDevs = (byDev.devices || [])
    .slice()
    .sort((a, b) => (b.connections || 0) - (a.connections || 0))
    .slice(0, 6);
  const recentAlerts = (alertHist.history || []).filter(h => Date.now()/1000 - h.ts < 86400).length;
  // R210: 掉线 WAN 卡的 sub 原渲染「- · 0s」— 后端 wan_status_raw 对不存在的
  // pppoe 接口恒回 "0|||0"，_dash_compute 无条件 fmt_uptime → uptime:"0s"
  // （truthy，|| '' 兜底结构性死代码），红色「离线」正下方却标着"已连 0 秒"，
  // 恰在掉线排障时自相矛盾（R209 mwan3 页空括号同族，dashboard WAN 卡漏网）。
  // up 才渲染「 · uptime」段；在线路径 up⇒uptime 恒非空，输出逐字节不变
  $('#dash-body').innerHTML = `
    <div class="grid metric-grid">
      <div class="stat ${d.wan.up ? 'green' : 'red'}">
        <div class="label">WAN1</div>
        <div class="value status-value"><span class="status-led"></span>${d.wan.up ? '在线' : '离线'}</div>
        <div class="sub">${d.wan.ip || '-'}${d.wan.up ? ` · ${d.wan.uptime || ''}` : ''}</div>
      </div>
      <div class="stat ${d.wan2.up ? 'green' : 'red'}">
        <div class="label">WAN2</div>
        <div class="value status-value"><span class="status-led"></span>${d.wan2.up ? '在线' : '离线'}</div>
        <div class="sub">${d.wan2.ip || '-'}${d.wan2.up ? ` · ${d.wan2.uptime || ''}` : ''}</div>
      </div>
      <div class="stat ${d.sys.cpu > 80 ? 'orange' : ''}">
        <div class="label">CPU 负载</div>
        <div class="value">${d.sys.cpu}%</div>
        <div class="sub">${d.sys.cores} 核</div>
      </div>
      <div class="stat ${d.sys.mem_pct > 90 ? 'orange' : ''}">
        <div class="label">内存</div>
        <div class="value">${d.sys.mem_pct}%</div>
        <div class="sub">${d.sys.mem_used} / ${d.sys.mem_total} MB</div>
      </div>
      <div class="stat">
        <div class="label">NAT 连接</div>
        <div class="value">${d.sys.conntrack}</div>
      </div>
      <div class="stat">
        <div class="label">在线设备</div>
        <div class="value">${d.sys.devices}</div>
        <div class="sub">已运行 ${d.sys.uptime || '-'}</div>
      </div>
    </div>

    <h2>服务状态 ${recentAlerts > 0 ? `<a href="#traffic" onclick="if(event.ctrlKey||event.metaKey||event.shiftKey||event.altKey)return; loadModule('traffic'); return false" class="tag warn" style="margin-left:8px;cursor:pointer">24h 内 ${recentAlerts} 条告警 →</a>` : ''}</h2>
    <div class="card compact dash-service-card">
      <div class="row">
        <span class="tag ${d.svc.mwan3 ? 'ok' : 'bad'}"><span class="dot"></span>mwan3</span>
        <span class="tag ${d.svc.wg ? 'ok' : 'bad'}"><span class="dot"></span>WireGuard</span>
        <span class="tag ${d.svc.ddns ? 'ok' : 'bad'}"><span class="dot"></span>dual-ddns</span>
        <span class="tag ${d.svc.crash ? 'ok' : 'bad'}" onclick="loadModule('crash')" style="cursor:pointer"><span class="dot"></span>ShellCrash</span>
        <span class="tag ${d.svc.mihub_runc ? 'ok' : ''}" onclick="loadModule('mihub')" style="cursor:pointer" title="点击管理小米中枢拆包"><span class="dot"></span>${d.svc.mihub_runc ? '中枢 runc' : '中枢拆包'}</span>
        ${d.svc.agh === undefined ? '' : `<span class="tag ${d.svc.agh === 1 ? 'ok' : d.svc.agh > 1 ? 'warn' : 'bad'}" title="${d.svc.agh > 1 ? '有重复实例，白占内存' : 'LAN DNS（53→5353）'}"><span class="dot"></span>AdGuardHome${d.svc.agh > 1 ? ` ×${d.svc.agh}` : ''}</span>`}
        <div class="mini-toolbar">
          <span class="small muted">分析</span>
          <button class="ghost small" onclick="loadModule('procs')" title="进程监控（不开 0 占用）"><svg class="i-md"><use href="#i-procs"/></svg> 进程</button>
          <button class="ghost small" onclick="loadModule('ipanalysis')" title="IP 连接分析（不开 0 占用）"><svg class="i-md"><use href="#i-ip"/></svg> IP 抓取</button>
          <button class="ghost small" onclick="loadModule('diag')" title="ping/速度/质量"><svg class="i-md"><use href="#i-diag"/></svg> 诊断</button>
        </div>
      </div>
    </div>

    ${dashStorageWarning(d.storage)}

    <h2>P2P 端口提示</h2>
    <div class="hint dash-hint">
      <div>
        <strong>预留 P2P 端口：TCP+UDP 30000-30009</strong> → wan_2<br>
        装 qBittorrent / Transmission 时，把“监听端口”设成 <code>30000</code>（或 30001-30009 中任一），自动走第二条线。
      </div>
      <button class="ghost small" onclick="loadModule('mwan3')">查看分流规则</button>
    </div>

    <h2>NAT 连接分布 <span class="muted small">进入页面时快照</span></h2>
    <div class="card compact">
      <div id="dash-nat" class="loading"><span class="spinner"></span>加载中...</div>
    </div>

    ${topDevs.length ? `<h2>热门设备 <span class="muted small">按连接数 · 点击跳转</span></h2>
    <div class="card compact">
      ${topDevs.map((dv, i) => {
        const name = dv.hostname || dv.ip;
        const hot = i === 0 ? 'hot' : '';
        return `<span class="chip ${hot}" onclick="loadModule('traffic')" title="${escapeHtml(dv.ip)} · ${escapeHtml(dv.mac || '?')} · ${fmtBytes(dv.bytes||0)}">
          ${escapeHtml(name)}<span class="num">${Number(dv.connections)||0}</span>
        </span>`;
      }).join('')}
    </div>` : ''}

    <h2>双 WAN 实时流量 <span class="muted small">5s 自动刷新</span></h2>
    <div class="card">
      <div class="dual-wan-grid">
        <div class="spark-panel">
          <div class="spark-panel-head">
            <strong>WAN1</strong>
            <span id="dash-rate-w1" class="small muted">采样中...</span>
          </div>
          <svg id="dash-spark-w1" width="100%" height="40" viewBox="0 0 200 40" preserveAspectRatio="none" style="display:block"></svg>
        </div>
        <div class="spark-panel">
          <div class="spark-panel-head">
            <strong>WAN2</strong>
            <span id="dash-rate-w2" class="small muted">采样中...</span>
          </div>
          <svg id="dash-spark-w2" width="100%" height="40" viewBox="0 0 200 40" preserveAspectRatio="none" style="display:block"></svg>
        </div>
      </div>
      <div class="muted small spark-legend">
        <span style="color:var(--green)">━ 下行</span>
        <span style="color:var(--accent)">━ 上行</span>
      </div>
    </div>

    <h2>mwan3 策略状态</h2>
    <pre>${escapeHtml(d.mwan3_status || '(无数据)')}</pre>
  `;
  // 启动 dashboard 流量轮询（Poller 自动 Page-Visibility 暂停 + 立刻执行一次）
  // moduleVer 守卫：用户在 await 期间切走了别的模块就不再启动 poller
  if (currentModuleVer() === ver) Poller.start('dash-rate', updateDashRate, 5000);
  if (nat) renderDashNat($('#dash-nat'), nat);
};

function renderDashNat(el, r) {
  if (!el) return;
  const w1pct = r.total > 0 ? (r.wan1 * 100 / r.total).toFixed(0) : 0;
  const w2pct = r.total > 0 ? (r.wan2 * 100 / r.total).toFixed(0) : 0;
  const opct  = r.total > 0 ? (r.other * 100 / r.total).toFixed(0) : 0;
  el.innerHTML = `
      <div class="row" style="gap:16px;flex-wrap:wrap">
        <span><strong style="color:var(--green)">WAN1</strong> ${r.wan1} <span class="muted">(${w1pct}%)</span></span>
        <span><strong style="color:var(--accent)">WAN2</strong> ${r.wan2} <span class="muted">(${w2pct}%)</span></span>
        <span><strong style="color:var(--text-3)">其它</strong> ${r.other} <span class="muted">(${opct}%)</span></span>
        <span class="muted" style="margin-left:auto">总 ${r.total}</span>
      </div>
      <div style="display:flex;height:6px;border-radius:3px;overflow:hidden;margin-top:8px;background:var(--bg-3)">
        <div style="background:var(--green);width:${w1pct}%" title="WAN1 ${r.wan1}"></div>
        <div style="background:var(--accent);width:${w2pct}%" title="WAN2 ${r.wan2}"></div>
        <div style="background:var(--text-3);width:${opct}%" title="其它 ${r.other}"></div>
      </div>
    `;
}

async function updateDashRate() {
  // DOM 已切走时只需 return（Poller 由 loadModule clearAll 停掉；
  // 原 clearInterval(dashState.timer) 是 setInterval 遗留死代码，timer 恒为 null）
  if (!$('#dash-rate-w1')) return;
  try {
    const snap = await api('traffic_snapshot');
    if (dashState.lastSnap) {
      const dt = snap.ts - dashState.lastSnap.ts;
      // R215: 采样会话断裂守卫 — Page Visibility 隐藏页只 pauseAll 不清
      // dashState（R214 只收口了模块重入这道门；隐藏/恢复不经 MODULES.dashboard，
      // lastSnap 和 sparkBuf 双双存活），回前台 catch-up 帧的 dt = 整段隐藏时长：
      // ① 该帧速率 = (cur-prev)/dt 是跨任意久摊薄的假「实时」值，挂在「5s 自动
      // 刷新」标题下；② 它作为桥接点被 push 进 sparkBuf，drawSpark 把隐藏前
      // 旧点与恢复后新点连成跨离开期假连续曲线（左侧 ~97% 是任意久前数据），
      // 最长挂 150s；③ 掉线→重连整段发生在隐藏期时 poller 停着、R211 的 !cur
      // 分支不在场，断线期被无声桥接 — R211（在场掉线）/R214（模块重入）同族
      // 伪像的第三道门。在场稳态 dt≈5；busy-lock 跳帧 + 15s 超时/瞬时失败下
      // 最长合法间隙 ~20s ⇒ dt>30 只能是隐藏页/系统睡眠/采样长中断，与重入
      // 同义（proc_list 后端 SNAP_AGE>300「太久不算」同思想）：清 buf+迷你图、
      // 文案回「采样中...」（与进入首帧同源），本帧只重建基线不画摊薄点，
      // 下一帧（5s 后）起恢复真实采样。在场路径 dt≤30 逐字节不变
      if (dt > 30) {
        for (const [bufKey, rateId, sparkId] of [['w1', '#dash-rate-w1', '#dash-spark-w1'], ['w2', '#dash-rate-w2', '#dash-spark-w2']]) {
          dashState.sparkBuf[bufKey].length = 0;
          const svg = $(sparkId);
          if (svg) svg.innerHTML = '';
          const rateEl = $(rateId);
          if (rateEl) rateEl.textContent = '采样中...';
        }
      } else if (dt > 0) {
        const calc = (name, bufKey, rateId, sparkId) => {
          const cur = snap.ifaces.find(x => x.name === name);
          // R211: 掉线 WAN 的实时流量面板伪像（R209/R210 掉线渲染同族，spark
          // 面板漏网）— PPPoE 掉线时 pppoe-wanX netdev 不存在，traffic_snapshot
          // 的 getline 失败直接跳过该接口，cur 恒 undefined 早退：进页时
          // 「采样中...」永挂（像一直在采样），页开着掉线则最后一帧速率+迷你图
          // 冻结在「5s 自动刷新」标题下（上方 WAN 卡已示离线，自相矛盾）。
          // 如实标「离线」（与 WAN 卡主行/R209 文案同源）并清掉冻结的迷你图
          // 与 sparkBuf（防重连后旧点跨断线期画出连续假曲线）；在线路径逐字节不变
          if (!cur) {
            const rateEl = $(rateId);
            if (rateEl) rateEl.innerHTML = '<span class="muted">离线</span>';
            if (dashState.sparkBuf[bufKey].length) {
              dashState.sparkBuf[bufKey].length = 0;
              const svg = $(sparkId);
              if (svg) svg.innerHTML = '';
            }
            return;
          }
          const prev = dashState.lastSnap.ifaces.find(x => x.name === name);
          if (!prev) return;
          const rx = Math.max(0, (cur.rx - prev.rx) / dt);
          const tx = Math.max(0, (cur.tx - prev.tx) / dt);
          const rateEl = $(rateId);
          if (rateEl) rateEl.innerHTML = `<strong>↓ ${fmtRate(rx)} · ↑ ${fmtRate(tx)}</strong>`;
          // Sparkline buf
          dashState.sparkBuf[bufKey].push({rx, tx});
          if (dashState.sparkBuf[bufKey].length > 30) dashState.sparkBuf[bufKey].shift();
          drawSpark(sparkId, dashState.sparkBuf[bufKey]);
        };
        calc('pppoe-wan', 'w1', '#dash-rate-w1', '#dash-spark-w1');
        calc('pppoe-wan_2', 'w2', '#dash-rate-w2', '#dash-spark-w2');
      }
    }
    dashState.lastSnap = snap;
  } catch (e) {}
}

function drawSpark(sel, pts) {
  const svg = $(sel);
  if (!svg || pts.length < 2) return;
  const W = 200, H = 40;
  const maxV = Math.max(...pts.flatMap(p => [p.rx, p.tx]), 1);
  const x = i => i / (pts.length - 1) * W;
  const y = v => H - 2 - (v / maxV) * (H - 4);
  const rxPath = 'M ' + pts.map((p, i) => `${x(i).toFixed(0)},${y(p.rx).toFixed(0)}`).join(' L ');
  const txPath = 'M ' + pts.map((p, i) => `${x(i).toFixed(0)},${y(p.tx).toFixed(0)}`).join(' L ');
  // R256: stroke 走 CSS 变量（SVG presentation attribute 不支持 var()，须走
  // style）— 旧硬编码 #4ade80/#2dd4bf 是暗主题原值，亮色主题下白卡上仅
  // 1.7:1/1.9:1 且与下方图例（var(--green)/var(--accent)，亮色为深色系）对不上
  svg.innerHTML = `
    <path d="${rxPath}" fill="none" style="stroke:var(--green)" stroke-width="1.5"/>
    <path d="${txPath}" fill="none" style="stroke:var(--accent)" stroke-width="1.5"/>
  `;
}

// ============ 模块: mwan3 ============
MODULES.mwan3 = async () => {
  const ver = currentModuleVer();
  const d = await api('mwan3_get');
  // 慢请求返回时用户可能已切走 → 不把本模块整页盖到新模块上
  if (ver !== currentModuleVer()) return;

  // 安全：mac/ip/hostname 来自 DHCP / conntrack，必须 escapeHtml；onclick 用 dataset 防引号注入
  const macsHTML = d.mac_devices.length ? d.mac_devices.map(x => `
    <tr>
      <td><code>${escapeHtml(x.mac || '')}</code></td>
      <td>${x.ip ? escapeHtml(x.ip) : '<span class="muted">-</span>'}</td>
      <td>${x.hostname ? escapeHtml(x.hostname) : '<span class="muted">-</span>'}</td>
      <td class="actions"><button class="red" data-mac="${escapeHtml(x.mac||'')}" onclick="mwan3DelMac(this.dataset.mac)">删</button></td>
    </tr>`).join('') : '<tr><td colspan="4" class="no-data">尚未绑定任何设备</td></tr>';

  // R148: ip_count 是全部域名共享 ipset（wan2_baidu）的合计 — dnsmasq 把所有
  // 绑定域名解析出的 IP 灌进同一个 set，按域名拆分在 ipset 层面不存在；
  // 每行显示同一合计值，表头如实标注，避免读成「该域名解析了 N 个 IP」
  const domsHTML = d.domains.length ? d.domains.map(x => `
    <tr>
      <td><code>${escapeHtml(x.domain || '')}</code></td>
      <td>${Number(x.ip_count)||0}</td>
      <td class="actions"><button class="red" data-domain="${escapeHtml(x.domain||'')}" onclick="mwan3DelDomain(this.dataset.domain)">删</button></td>
    </tr>`).join('') : '<tr><td colspan="3" class="no-data">尚未绑定任何域名</td></tr>';

  $('#content').innerHTML = `
    <h1>🔀 mwan3 分流 <span class="right">
      <button class="ghost" onclick="mwan3Restart()">🔄 重启 mwan3</button>
      <button class="ghost icon-only" onclick="loadModule('mwan3')">↻</button>
    </span></h1>

    <div class="hint">
      绑到 wan_2 的设备/域名/端口可独立配置。每次改动两种保存模式：
      <strong>🧪 试运行</strong>（MAC 立即生效但重启失效；域名/端口仅校验、不写入）/
      <strong>💾 保存</strong>（写入配置 + 自动恢复脚本）。
    </div>

    <h2>📱 按 MAC 绑定的设备（走 wan_2）</h2>
    <div class="card">
      <table>
        <thead><tr><th>MAC</th><th>当前 IP</th><th>主机名</th><th class="actions">操作</th></tr></thead>
        <tbody>${macsHTML}</tbody>
      </table>
      <div class="divider"></div>
      <div class="row">
        <input id="new-mac" placeholder="新 MAC: XX:XX:XX:XX:XX:XX" style="flex:1">
        <button class="warn" onclick="mwan3AddMac(false)">🧪 试运行</button>
        <button class="green" onclick="mwan3AddMac(true)">💾 保存</button>
      </div>
    </div>

    <h2>🌐 按域名绑定（走 wan_2）</h2>
    <div class="card">
      <table>
        <thead><tr><th>域名</th><th>已解析 IP 数（全域名合计）</th><th class="actions">操作</th></tr></thead>
        <tbody>${domsHTML}</tbody>
      </table>
      <div class="divider"></div>
      <div class="row">
        <input id="new-domain" placeholder="新域名 (如 pan.baidu.com)" style="flex:1">
        <button class="warn" onclick="mwan3AddDomain(false)">🧪 试运行</button>
        <button class="green" onclick="mwan3AddDomain(true)">💾 保存</button>
      </div>
    </div>

    <h2>🎯 端口分流规则（按策略固定 WAN1 / WAN2）</h2>
    <div class="card">
      <div id="port-rules-table">
        <div class="loading"><span class="spinner"></span>加载...</div>
      </div>
      <div class="divider"></div>
      <div class="row" style="margin-bottom:8px">
        <input id="new-port-name" placeholder="规则名（如 p2p）" style="width:140px">
        <select id="new-port-proto">
          <option value="tcp">TCP</option>
          <option value="udp">UDP</option>
          <option value="all">TCP+UDP</option>
        </select>
        <input id="new-port-src" placeholder="src port (如 30000:30009)" style="flex:1">
        <input id="new-port-dst" placeholder="dest port (可空)" style="width:140px">
      </div>
      <div class="row">
        <select id="new-port-policy">
          <option value="wanb_wan">→ WAN2（挂了切 WAN1）</option>
          <option value="wanb_only">→ WAN2 only</option>
          <option value="wan_wanb">→ WAN1（挂了切 WAN2）</option>
        </select>
        <button class="warn" onclick="mwan3AddPort(false)">🧪 试运行</button>
        <button class="green" onclick="mwan3AddPort(true)">💾 保存</button>
      </div>
    </div>

    <h2>🚀 ShellCrash 旁路（绑定的设备/域名不走 Clash）</h2>
    <div class="card">
      <div class="row">
        <span>HomePod 设备：</span>
        <span class="tag ${d.bypass.homepod ? 'ok' : 'bad'}">${d.bypass.homepod ? '已旁路' : '未旁路'}</span>
        <span style="margin-left:20px">域名旁路：</span>
        <span class="tag ${d.domains.length ? (d.bypass.baidu ? 'ok' : 'bad') : ''}">${d.domains.length ? (d.bypass.baidu ? '已旁路' : '未旁路') : '未配置'}</span>
      </div>
    </div>

    <h2>策略快捷切换</h2>
    <div class="card compact">
      <div class="row" style="margin-bottom:8px">
        <span>当前: <code>${d.default_policy}</code></span>
        <span>Sticky:
          <span class="tag ${d.sticky ? 'ok' : 'warn'}">${d.sticky ? '启用' : '已关闭'}</span>
        </span>
        ${d.sticky ? `<span>超时: ${d.sticky_timeout}s</span>` : ''}
      </div>
      <div class="btn-group">
        ${['balanced','wan_wanb','wanb_wan','wan_only','wanb_only'].map(p => `
          <button class="${d.default_policy===p?'active':''}" onclick="mwan3QuickPolicy('${p}')">${p}</button>
        `).join('')}
      </div>
      <p class="small muted" style="margin-top:6px">
        <strong>balanced</strong>=双线分流 · <strong>wan_wanb</strong>=主用 WAN1 / 备 WAN2 · <strong>wanb_wan</strong>=主用 WAN2 / 备 WAN1
      </p>
    </div>

    <h2>📊 当前 NAT 连接分布（进入页面时快照）</h2>
    <div class="card compact">
      <div id="mwan3-conn-dist" class="loading"><span class="spinner"></span>加载中...</div>
    </div>
  `;
  // 加载端口规则 + conn 分布
  renderPortRules();
  loadConnDist();
};

async function loadConnDist() {
  const el = $('#mwan3-conn-dist');
  if (!el) return;
  try {
    const r = await api('mwan3_conn_dist');
    const w1pct = r.total > 0 ? (r.wan1 * 100 / r.total).toFixed(1) : '0';
    const w2pct = r.total > 0 ? (r.wan2 * 100 / r.total).toFixed(1) : '0';
    const otherpct = r.total > 0 ? (r.other * 100 / r.total).toFixed(1) : '0';
    // R209: WAN 掉线时后端 wanX_ip 恒为空串（ifconfig pppoe-wanX 无 inet 行
    // 即空，该 WAN 计数也必为 0）— 原来渲染成「WAN2 (): 0 (0.0%)」空括号，
    // 像渲染故障且丢掉了"为什么是 0"的关键信息。空值标「离线」，与 VLAN 页
    // WAN 表的在线/离线文案同源；IP 有值路径逐字节不变（sed [0-9.]* 白名单
    // 提取，裸插安全性维持既档）
    el.innerHTML = `
      <div class="row">
        <span>WAN1 (${r.wan1_ip || '离线'}): <strong>${r.wan1}</strong> (${w1pct}%)</span>
        <span>WAN2 (${r.wan2_ip || '离线'}): <strong>${r.wan2}</strong> (${w2pct}%)</span>
        <span>其它/内网: <strong>${r.other}</strong> (${otherpct}%)</span>
        <span class="muted" style="margin-left:auto">总计 ${r.total}</span>
      </div>
      <div style="display:flex;height:8px;border-radius:4px;overflow:hidden;margin-top:8px;background:var(--bg-3)">
        <div style="background:var(--green);width:${w1pct}%" title="WAN1 ${r.wan1}"></div>
        <div style="background:var(--accent);width:${w2pct}%" title="WAN2 ${r.wan2}"></div>
        <div style="background:var(--text-3);width:${otherpct}%" title="其它 ${r.other}"></div>
      </div>
    `;
  } catch (e) {
    el.innerHTML = '<span class="muted small">加载失败</span>';
  }
}

window.mwan3AddMac = async (save) => {
  const mac = $('#new-mac').value.trim().toUpperCase();
  if (!/^[0-9A-F:]{17}$/.test(mac)) { toast('MAC 格式错', 'err'); return; }
  const r = await api('mwan3_add_mac', { mac, save: save ? '1' : '0' });
  toast(r.ok ? (save ? '已保存（重启不丢）' : '已试运行') : ('错误: ' + r.error), r.ok ? 'ok' : 'err');
  if (r.ok) loadModule('mwan3');
};
window.mwan3DelMac = async (mac) => {
  if (!confirm('删除 ' + mac + ' 的绑定？')) return;
  const r = await api('mwan3_del_mac', { mac });
  toast(r.ok ? '已删除' : ('错误: ' + r.error), r.ok ? 'ok' : 'err');
  if (r.ok) loadModule('mwan3');
};
window.mwan3AddDomain = async (save) => {
  const d = $('#new-domain').value.trim();
  if (!d) return;
  const r = await api('mwan3_add_domain', { domain: d, save: save ? '1' : '0' });
  // R106: 后端 save=0 只做格式校验（不写 dnsmasq 不 restart）— 原来试运行也整页
  // reload：白跑一次 mwan3_get 且把刚敲的域名清掉，想真保存还得重敲
  toast(r.ok ? (save ? '已保存' : '🧪 校验通过（未写入，点 💾 保存才生效）') : ('错误: ' + r.error), r.ok ? 'ok' : 'err');
  if (r.ok && save) loadModule('mwan3');
};
window.mwan3DelDomain = async (d) => {
  if (!confirm('删除域名 ' + d + ' 的绑定？')) return;
  const r = await api('mwan3_del_domain', { domain: d });
  toast(r.ok ? '已删除' : ('错误: ' + r.error), r.ok ? 'ok' : 'err');
  if (r.ok) loadModule('mwan3');
};
window.mwan3QuickPolicy = async (p) => {
  if (!confirm(`切换默认策略为 ${p}？\n会立即应用并 commit。`)) return;
  const r = await api('params_set', { key: 'mwan3.default_policy', value: p, save: '1' });
  toast(r.ok ? '✓ 已切换到 ' + p : ('错误: ' + r.error), r.ok ? 'ok' : 'err');
  if (r.ok) reloadModuleAfter('mwan3', 1500);
};

window.mwan3Restart = async () => {
  toast('正在重启 mwan3...', 'warn');
  // R106: mwan3 restart 规则多时可超 15s → 30s 兜底；catch 把失败落成明确 toast
  try {
    const r = await api('mwan3_restart', {}, { timeoutMs: 30000 });
    toast(r.ok ? '✓ mwan3 已重启' : ('错误: ' + r.error), r.ok ? 'ok' : 'err');
  } catch (e) {
    toast('重启请求失败: ' + e.message, 'err');
  }
};

// 端口规则 CRUD
async function renderPortRules() {
  const el = $('#port-rules-table');
  if (!el) return;
  // R106: catch 补上 — 原来失败时"加载中"卡死 + unhandledrejection 红 toast
  let d;
  try { d = await api('mwan3_get_ports'); }
  catch (e) { el.innerHTML = `<span class="muted small">加载失败：${escapeHtml(e.message)}</span>`; return; }
  const policyLabel = p => ({
    wan_only: 'WAN1 only', wan_wanb: 'WAN1 → WAN2',
    wanb_only: 'WAN2 only', wanb_wan: 'WAN2 → WAN1', balanced: '双线分流'
  })[p] || p || '-';
  // 安全：name/proto/port 都已后端 case 校验，但仍 escapeHtml + dataset 防御深度
  el.innerHTML = d.rules.length ? `<table>
    <thead><tr><th>规则名</th><th>协议</th><th>src port</th><th>dest port</th><th>策略</th><th>状态</th><th class="actions">操作</th></tr></thead>
    <tbody>${d.rules.map(r => `<tr>
      <td><code>${escapeHtml(r.name||'')}</code></td>
      <td>${escapeHtml(r.proto||'')}</td>
      <td>${r.src_port ? escapeHtml(r.src_port) : '<span class="muted">-</span>'}</td>
      <td>${r.dest_port ? escapeHtml(r.dest_port) : '<span class="muted">-</span>'}</td>
      <td><span class="tag small">${escapeHtml(policyLabel(r.policy))}</span></td>
      <td><span class="tag ${r.enabled ? 'ok' : 'bad'} small">${r.enabled ? '启用' : '禁用'}</span></td>
      <td class="actions">${r.protected ? '<span class="muted small">系统规则</span>' : `<button class="red" data-name="${escapeHtml(r.name||'')}" onclick="mwan3DelPort(this.dataset.name)">删</button>`}</td>
    </tr>`).join('')}</tbody></table>` : '<span class="muted">无端口分流规则</span>';
}

window.mwan3AddPort = async (save) => {
  const name = $('#new-port-name').value.trim();
  const proto = $('#new-port-proto').value;
  const src = $('#new-port-src').value.trim();
  const dst = $('#new-port-dst').value.trim();
  const policy = $('#new-port-policy').value;
  if (!name) { toast('规则名不能空', 'err'); return; }
  if (!src && !dst) { toast('至少填一个端口', 'err'); return; }
  const r = await api('mwan3_add_port', { name, proto, src_port: src, dest_port: dst, policy, save: save ? '1' : '0' });
  // R106: 后端 dry-run 不再 uci set（幻影规则不进暂存区）— 文案如实，
  // 且试运行成功保留表单（清空会逼用户重敲一遍才能真保存）
  toast(r.ok ? (save ? '✓ 已保存' : '🧪 校验通过（未写入，点 💾 保存才生效）') : ('错误: ' + r.error), r.ok ? 'ok' : 'err');
  // R106: await 期间切走模块则输入框为 null（renderPortRules 内部已自带守卫）
  const nm = $('#new-port-name');
  if (r.ok && save && nm) { nm.value=''; $('#new-port-src').value=''; $('#new-port-dst').value=''; renderPortRules(); }
};

window.mwan3DelPort = async (name) => {
  if (!confirm('删除规则 ' + name + '?')) return;
  const r = await api('mwan3_del_port', { name });
  toast(r.ok ? '已删除' : ('错误: ' + r.error), r.ok ? 'ok' : 'err');
  if (r.ok) renderPortRules();
};

// ============ 模块: VLAN ============
MODULES.vlan = async () => {
  const ver = currentModuleVer();
  const d = await api('vlan_get');
  if (ver !== currentModuleVer()) return;   // 已切走，别覆盖新模块
  // R280: PPPoE 密码框必须显式 autocomplete="new-password"（账号框配对 off）—
  // 无该属性时 Chrome 把「预填账号 text + password」对按登录表单启发式处理，
  // 将本站已存凭据（登录页 current-password = 面板 root 密码）静默自动填充进
  // 「新密码（空=不改）」框，契约被无声打破：用户只想改账号点【保存并重连】，
  // PPPoE 密码被换成面板登录密码 → CHAP/PAP 认证失败断 WAN。后端 R135/R180
  // 加固均不防此路（非空即视为有意修改）。new-password 语义下浏览器从不静默
  // 填充（至多下拉建议，需显式选择）
  $('#content').innerHTML = `
    <h1>🌐 VLAN / WAN 配置</h1>
    <div class="hint">
      小米固件 UI 不暴露 VLAN tag，这里直接读写 <code>/etc/config/network</code>。<br>
      <strong>"试运行"</strong>仅校验并预览将写入的改动，不动任何配置（R104 起后端零写入）。
    </div>

    <h2>当前 WAN 接口</h2>
    <div class="card">
      <table>
        <thead><tr><th>接口</th><th>ifname</th><th>VLAN tag</th><th>账号</th><th>状态</th></tr></thead>
        <tbody>
          ${d.wans.map(w => `<tr>
            <td><strong>${escapeHtml(w.name||'')}</strong></td>
            <td><code>${escapeHtml(w.ifname||'')}</code></td>
            <td><code>${escapeHtml(String(w.vlan||''))}</code></td>
            <td>${escapeHtml(w.username||'')}</td>
            <td>
              <span class="tag ${w.up ? 'ok' : 'bad'}"><span class="dot"></span>${w.up ? '在线' : '离线'}</span>
              ${w.ip ? ` <code>${escapeHtml(w.ip)}</code>` : ''}
            </td>
          </tr>`).join('')}
        </tbody>
      </table>
    </div>

    <h2>物理接口实时状态</h2>
    <div class="card">
      <table>
        <thead><tr><th>接口</th><th>状态</th><th>协商速率</th><th>累计 ↓ RX</th><th>累计 ↑ TX</th></tr></thead>
        <tbody>
          ${d.ifaces.map(i => `<tr>
            <td><code>${escapeHtml(i.name||'')}</code></td>
            <td><span class="tag ${i.state==='up'?'ok':'bad'}">${escapeHtml(i.state||'?')}</span></td>
            <td>${i.speed && i.speed !== '-1' && i.speed !== '-' ? escapeHtml(String(i.speed)) + ' Mbps' : '<span class="muted">-</span>'}</td>
            <td>${fmtBytes(Number(i.rx)||0)}</td>
            <td>${fmtBytes(Number(i.tx)||0)}</td>
          </tr>`).join('')}
        </tbody>
      </table>
    </div>

    <h2>修改 PPPoE 账号 / 密码</h2>
    <div class="card">
      <div class="hint warn small">
        ⚠️ 修改账号/密码后会触发 ifdown/ifup，断网 5-10 秒。<br>
        密码字段留空 = 不修改密码（防止误覆盖）
      </div>
      ${d.wans.map(w => `
        <div style="margin-top:10px;padding:10px;background:var(--bg-3);border-radius:6px">
          <div class="row" style="margin-bottom:6px">
            <strong style="width:60px">${escapeHtml(w.name||'')}</strong>
            <span class="muted small">当前: ${escapeHtml(w.username||'')}</span>
          </div>
          <div class="row">
            <input id="pppoe-user-${escapeHtml(w.name||'')}" placeholder="账号" value="${escapeHtml(w.username||'')}" autocomplete="off" style="width:180px">
            <input id="pppoe-pass-${escapeHtml(w.name||'')}" type="password" placeholder="新密码（空=不改）" autocomplete="new-password" style="width:200px">
            <button class="green" data-name="${escapeHtml(w.name||'')}" onclick="vlanSetPppoe(this.dataset.name)">💾 保存并重连</button>
          </div>
        </div>
      `).join('')}
    </div>

    <h2>修改 VLAN tag</h2>
    <div class="card">
      <div class="row" style="margin-bottom:10px">
        <span style="width:90px">WAN1 VLAN:</span>
        <input id="wan1-vlan" value="${escapeHtml(d.wans[0]?.vlan || '')}" style="width:100px">
        <span class="muted small">当前: ${escapeHtml(d.wans[0]?.vlan || '-')}</span>
      </div>
      <div class="row" style="margin-bottom:14px">
        <span style="width:90px">WAN2 VLAN:</span>
        <input id="wan2-vlan" value="${escapeHtml(d.wans[1]?.vlan || '')}" style="width:100px">
        <span class="muted small">当前: ${escapeHtml(d.wans[1]?.vlan || '-')}</span>
      </div>
      <div class="row">
        <button class="warn" onclick="vlanSet(false)">🧪 试运行（仅校验）</button>
        <button class="green" onclick="vlanSet(true)">💾 保存到配置</button>
      </div>
      <pre id="vlan-log" class="hidden" style="margin-top:12px"></pre>
    </div>
  `;
};
window.vlanSetPppoe = async (wan) => {
  const username = $('#pppoe-user-' + wan).value.trim();
  const password = $('#pppoe-pass-' + wan).value;
  if (!confirm(`确定修改 ${wan} 的 PPPoE？\n账号: ${username}\n密码: ${password ? '(已填写新密码)' : '(不变)'}\n会重启 PPPoE，断网 5-10 秒。`)) return;
  const r = await api('vlan_set_pppoe', { wan, username, password, save: '1' });
  toast(r.ok ? '✓ ' + r.log : ('错误: ' + r.error), r.ok ? 'ok' : 'err');
  if (r.ok) reloadModuleAfter('vlan', 8000);
};

window.vlanSet = async (save) => {
  const v1 = $('#wan1-vlan').value;
  const v2 = $('#wan2-vlan').value;
  if (save && !confirm('改 VLAN tag 会重启网络，短暂断网 5-10 秒。确定？')) return;
  const r = await api('vlan_set', { wan1_vlan: v1, wan2_vlan: v2, save: save ? '1' : '0' });
  // R106: await 期间切走模块则元素为 null（同 crashLoadRuntimeMem 根因）
  const log = $('#vlan-log');
  if (log) { log.classList.remove('hidden'); log.textContent = r.log || JSON.stringify(r); }
  toast(r.ok ? '✓ 已执行' : '错误', r.ok ? 'ok' : 'err');
  if (r.ok && save) reloadModuleAfter('vlan', 3000);
};

// ============ 模块: WireGuard ============
MODULES.wg = async () => {
  const ver = currentModuleVer();
  $('#content').innerHTML = `<h1>🔐 WireGuard</h1><div class="loading"><span class="spinner"></span></div>`;
  let d;
  let lastErr;
  for (let i = 0; i < 3; i++) {
    try {
      d = await api('wg_get');
      break;
    } catch (e) {
      lastErr = e;
      // 用户已切走 → 停止重试循环（否则最长 ~45s 后还会整页覆盖新模块）
      if (ver !== currentModuleVer()) return;
      if (!/响应为空|响应非 JSON|请求超时/.test(e.message || '') || i === 2) throw e;
      $('#content').innerHTML = `<h1>🔐 WireGuard</h1><div class="loading"><span class="spinner"></span>WireGuard 正在唤醒，自动重试中...</div>`;
      await sleep(800 + i * 700);
    }
  }
  if (!d) throw lastErr || new Error('WireGuard 加载失败');
  if (ver !== currentModuleVer()) return;   // 慢请求期间已切走，别覆盖新模块
  d.peers = Array.isArray(d.peers) ? d.peers : [];
  const wgMtu = Number(d.mtu || 0);
  const wgQlen = Number(d.tx_queue_len || 0);
  const wgMissingKeepalive = Number(d.keepalive_missing || 0);
  const wgActive = Number(d.active_count || 0);
  const primary = d.primary || {};
  const backup = d.backup || {};
  $('#content').innerHTML = `
    <h1>🔐 WireGuard
      <span class="right">
        <button class="green" onclick="wgOptimize()">优化卡顿</button>
        <button class="ghost" onclick="wgRestart()">🔄 重启</button>
        <button class="ghost" onclick="wgViewConf()">查看 wg0.conf</button>
        <button class="ghost icon-only" onclick="loadModule('wg')">↻</button>
      </span>
    </h1>

    <h2>服务端</h2>
    <div class="card">
      <div class="row" style="margin-bottom:8px">
        <span>状态: <span class="tag ${d.running ? 'ok' : 'bad'}">${d.running ? '运行中' : '未运行'}</span></span>
        <span style="margin-left:16px">监听端口: <code>${escapeHtml(String(d.listen_port||''))}</code></span>
        <span style="margin-left:16px">内网段: <code>${escapeHtml(d.address||'')}</code></span>
      </div>
      <div class="row" style="margin-bottom:8px">
        <span>MTU: <span class="tag ${wgMtu > 0 && wgMtu <= 1280 ? 'ok' : 'warn'}">${wgMtu || '-'}</span></span>
        <span style="margin-left:16px">队列: <code>${wgQlen || '-'}</code></span>
        <span style="margin-left:16px">活跃 Peer: <code>${wgActive}/${Number(d.peer_count || d.peers.length || 0)}</code></span>
        <span style="margin-left:16px">Keepalive 缺失: <span class="tag ${wgMissingKeepalive ? 'warn' : 'ok'}">${wgMissingKeepalive}</span></span>
      </div>
      <div class="muted small">本端公钥: <code>${escapeHtml(d.public_key||'')}</code></div>
    </div>

    <h2>远程接入</h2>
    <div class="card">
      <div class="row" style="margin-bottom:8px;gap:16px;flex-wrap:wrap">
        <span>WAN1 主链路: <span class="tag ${d.running ? 'ok' : 'bad'}">${d.running ? '原生 WireGuard' : '未运行'}</span></span>
        <span>mwan3 固定: <span class="tag ${primary.mwan_pinned ? 'ok' : 'warn'}">${primary.mwan_pinned ? 'WAN1' : '需检查'}</span></span>
      </div>
      <div class="muted small">
        手机、Shadowrocket、WireGuard 和电脑 / Clash 均使用
        <code>${escapeHtml(primary.endpoint || 'your-domain.example.com')}:${escapeHtml(String(primary.port || d.listen_port || 51820))}/UDP</code>。
        WAN1 不再经过混淆层。
      </div>
      <div class="divider"></div>
      <div class="row" style="margin-bottom:8px;gap:16px;flex-wrap:wrap">
        <span>WAN2 备用混淆: <span class="tag ${backup.forwarding ? 'ok' : 'warn'}">${backup.forwarding ? '路由配置正常' : '需检查'}</span></span>
        <span>健康检查: <span class="tag ok">客户端已验证</span></span>
      </div>
      <div class="muted small">
        电脑备用入口：<code>${escapeHtml(backup.endpoint || 'backup.example.com')}:${escapeHtml(String(backup.port || 8444))}/TCP</code>
        → <code>${escapeHtml(backup.transport || 'wstunnel / TCP')}</code>
        → <code>${escapeHtml(backup.target || '127.0.0.1:51821')}</code>。手机不使用此入口。
      </div>
    </div>

    <h2>Peers (${d.peers.length})</h2>
    <div class="card">
      <table>
        <thead><tr><th>公钥</th><th>分配 IP</th><th>端点</th><th>最近握手</th><th>Keepalive</th><th>流量</th><th class="actions">操作</th></tr></thead>
        <tbody>
          ${d.peers.length ? d.peers.map((p, i) => `<tr>
            <td><code title="${escapeHtml(p.pubkey || '')}">${escapeHtml((p.pubkey || '').slice(0, 16))}...</code></td>
            <td><code>${escapeHtml(p.allowed_ips)}</code></td>
            <td><code>${escapeHtml(p.endpoint && p.endpoint !== '(none)' ? p.endpoint : '-')}</code></td>
            <td>${p.last_handshake && p.last_handshake !== '0' ? `<span class="tag ${p.active ? 'ok' : (p.stale ? 'warn' : '')} small">${new Date(p.last_handshake * 1000).toLocaleString()}</span>` : '<span class="muted">未握手</span>'}</td>
            <td><span class="tag ${p.keepalive && p.keepalive !== 'off' ? 'ok' : 'warn'} small">${escapeHtml(p.keepalive || 'off')}</span></td>
            <td>↑${escapeHtml(p.tx_human||'-')} ↓${escapeHtml(p.rx_human||'-')}</td>
            <td class="actions"><button class="red" data-pub="${escapeHtml(p.pubkey || '')}" onclick="wgDelPeer(this.dataset.pub)">删</button></td>
          </tr>`).join('') : '<tr><td colspan="7" class="no-data">无 peer</td></tr>'}
        </tbody>
      </table>
    </div>

    <h2>添加 Peer（自动生成密钥对 + QR + 下载）</h2>
    <div class="card">
      <div class="row" style="margin-bottom:10px">
        <input id="peer-name" placeholder="名称（如 macbook）" style="width:200px">
        <input id="peer-ip" placeholder="分配 IP" style="flex:1">
        <button class="ghost" onclick="wgAutoIp()" title="自动找下一个未用的 IP">🎲 自动 IP</button>
      </div>
      <div class="row" style="margin-bottom:10px;gap:18px">
        <label class="small" style="display:flex;gap:6px;align-items:center">
          <span class="muted">隧道模式:</span>
          <span class="btn-group">
            <button id="mode-split" class="active" onclick="wgSetMode('split')" title="仅家里 LAN：远程访问 NAS、HomePod 等">Split (LAN)</button>
            <button id="mode-full" onclick="wgSetMode('full')" title="全流量回家：在外用家里出口（需 ShellCrash 配合）">Full (0.0.0.0/0)</button>
          </span>
        </label>
        <label class="small" style="display:flex;gap:6px;align-items:center">
          <input type="checkbox" id="peer-psk" title="多一层对称密钥；iOS Shadowrocket 不兼容"> 启用 PSK
        </label>
      </div>
      <div class="row">
        <button class="green" onclick="wgAddPeer()">➕ 添加并生成客户端配置</button>
      </div>
      <pre id="wg-peer-out" class="hidden" style="margin-top:12px"></pre>
    </div>

    <h2>🩺 Peer 健康检查 <span class="muted small">从路由器 ping 每个 peer</span></h2>
    <div class="card">
      <div class="row" style="margin-bottom:10px">
        <button class="ghost" onclick="wgPingPeers()">📡 检查全部 peer 在线状态</button>
        <span class="muted small" style="margin-left:auto">on-demand · 单次 ping</span>
      </div>
      <div id="wg-ping-out"><span class="muted small">点上方按钮发起检查</span></div>
    </div>

    <h2>📥 从现有 .conf 文件导入 Peer</h2>
    <div class="card">
      <p class="small muted" style="margin-bottom:10px">
        粘贴客户端 .conf 文本，自动提取 PublicKey + IP → 追加到服务端 wg0.conf（服务端只保留 pubkey，不存私钥）
      </p>
      <textarea id="import-conf" placeholder="[Interface]&#10;PrivateKey = ...&#10;Address = 10.10.0.X/32&#10;&#10;[Peer]&#10;PublicKey = ...&#10;..." style="width:100%;min-height:140px;font-family:monospace;font-size:12px;background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:10px"></textarea>
      <div class="row" style="margin-top:10px">
        <input id="import-name" placeholder="给这个 peer 起个名（可选）" style="flex:1">
        <button class="green" onclick="wgImportPeer()">📥 解析并导入</button>
      </div>
    </div>

    <h2>🪄 批量生成（一家人 / 一个团队）</h2>
    <div class="card">
      <div class="row" style="margin-bottom:10px">
        <input id="batch-prefix" placeholder="前缀（如 family）" style="width:200px" value="family">
        <input id="batch-count" type="number" placeholder="数量" value="3" min="1" max="10" style="width:90px">
        <button class="green" onclick="wgBatchAdd()">⚡ 一键生成</button>
        <button class="ghost" onclick="wgExportAll()" style="margin-left:auto">📥 导出全部 peer 摘要</button>
      </div>
      <p class="small muted">每个 peer 都会自动分配下一个可用 IP，生成密钥对，下载为单独的 .conf 文件</p>
      <div id="wg-batch-out"></div>
    </div>

    <pre id="wg-conf-out" class="hidden"></pre>
  `;
};

window.wgBatchAdd = async () => {
  const prefix = $('#batch-prefix').value.trim();
  const count = parseInt($('#batch-count').value) || 0;
  if (!prefix || count < 1 || count > 10) { toast('前缀必填 / 数量 1-10', 'err'); return; }
  if (!confirm(`将创建 ${count} 个 peer (${prefix}-1 ... ${prefix}-${count})，确定？`)) return;
  const r = await api('wg_batch_add', { prefix, count });
  if (!r.ok) { toast(r.error || '失败', 'err'); return; }
  // R295: 空守卫补上 — R106 全站收口时本站点因「查询与直写分两行」漏出扫描
  // 口径（当年只扫 await 后 `$('#…').prop=` 单行直写点）：批量生成 10 对密钥
  // 要跑几秒，期间切走模块则 out 为 null → TypeError → unhandledrejection
  // 红 toast 盖在新模块上。且私钥暂存必须在本门**之后**：loadModule 切走 wg
  // 时已按 R110 清掉 _lastBatchPeers，响应后到再写回会让含客户端私钥的数组
  // 在别的模块上无限期驻留 window（下载按钮已随 DOM 销毁，留着纯是泄露面）
  const out = $('#wg-batch-out');
  if (!out) {
    toast(`已创建 ${r.created} 个 peer，但你已离开 WG 页 — 客户端配置无法找回，请回 WG 页删除后重新生成`, 'warn', 8000);
    return;
  }
  // 通过 index 引用 peer，避免在 HTML/JS 里内插任意字符串（XSS / 引号转义 bug）
  window._lastBatchPeers = r.peers;
  window._batchFmt = 'wg';
  out.innerHTML = `
    <div class="hint" style="margin-top:10px">✓ 已创建 ${r.created} 个 peer · 选格式：
      <span class="btn-group" style="margin-left:8px">
        <button class="active" data-bf="wg"        onclick="wgBatchSetFmt('wg')">WireGuard</button>
        <button                  data-bf="clash"    onclick="wgBatchSetFmt('clash')">Clash 条目</button>
        <button                  data-bf="clashfull" onclick="wgBatchSetFmt('clashfull')">Clash 完整</button>
        <button                  data-bf="sr"       onclick="wgBatchSetFmt('sr')">Shadowrocket</button>
      </span>
    </div>
    <table style="margin-top:10px">
      <thead><tr><th>名称</th><th>IP</th><th>公钥</th><th class="actions">操作</th></tr></thead>
      <tbody>
        ${r.peers.map((p, idx) => `<tr>
          <td><strong>${escapeHtml(p.name)}</strong></td>
          <td><code>${escapeHtml(p.ip)}</code></td>
          <td><code title="${escapeHtml(p.pub)}">${escapeHtml(p.pub.slice(0,16))}...</code></td>
          <td class="actions">
            <button class="green small" data-i="${idx}" onclick="wgBatchDownload(this.dataset.i, window._batchFmt)">⬇ 下载</button>
            <button class="ghost small" data-i="${idx}" onclick="wgBatchCopy(this.dataset.i, window._batchFmt)">📋</button>
          </td>
        </tr>`).join('')}
      </tbody>
    </table>
    <button class="green" style="margin-top:10px" onclick="wgBatchZip(window._batchFmt)">📦 全部打包下载（当前格式）</button>
    <button class="ghost" style="margin-top:10px;margin-left:8px" onclick="loadModule('wg')">✅ 下载完了，刷新 peer 列表</button>
  `;
  // 注意：不能在这里自动 reloadModule —— 表格里是客户端私钥配置，服务端不存，
  // 整页刷新会把下载按钮抹掉（用户只有 1.2s 反应时间）。改为用户点按钮手动刷新。
};

window.wgBatchSetFmt = (f) => {
  window._batchFmt = f;
  for (const b of $$('button[data-bf]')) b.classList.toggle('active', b.dataset.bf === f);
  toast(`输出格式: ${f.toUpperCase()}`, 'info', 1500);
};

// 通过 index 取回 peer 数据，避免在 HTML/JS 字符串里内插用户/外部数据
window.wgBatchDownload = (i, fmt) => {
  const p = (window._lastBatchPeers || [])[Number(i)];
  if (!p) return;
  fmt = fmt || 'wg';
  const ext = { wg: 'conf', clash: 'yaml', clashfull: 'yaml', sr: 'txt' }[fmt] || 'txt';
  const safe = (p.name || 'peer').replace(/[^a-zA-Z0-9_-]/g, '_');
  downloadText(`${safe}-${fmt}.${ext}`, wgRender(fmt, p.conf, p.name));
};
window.wgBatchCopy = (i, fmt) => {
  const p = (window._lastBatchPeers || [])[Number(i)];
  if (!p) return;
  fmt = fmt || 'wg';
  copyText(wgRender(fmt, p.conf, p.name)).then(ok => toast(ok ? `✓ ${fmt.toUpperCase()} 已复制` : '复制失败（浏览器限制）', ok ? 'ok' : 'err'));
};

window.wgBatchZip = (fmt) => {
  // 简易：把所有指定格式拼成一个 .txt（无原生 zip 库）
  const peers = window._lastBatchPeers || [];
  if (!peers.length) return;
  fmt = fmt || 'wg';
  const ext = { wg: 'conf', clash: 'yaml', clashfull: 'yaml', sr: 'txt' }[fmt] || 'txt';
  const all = peers.map(p => `===== ${p.name}.${ext} =====\n${wgRender(fmt, p.conf, p.name)}`).join('\n\n');
  downloadText(`wg-peers-${fmt}-${Date.now()}.txt`, all);
};

window.wgExportAll = async () => {
  const r = await api('wg_export_all');
  // R202: 失败原因如实带出 — 唯一 ok:false 来源是 wg0.conf 不存在（WG 未初始
  // 化时模块照常渲染出本按钮），原来只报笼统「导出失败」，用户无从知道差在哪
  if (!r.ok) { toast('导出失败: ' + (r.error || '未知错误'), 'err'); return; }
  if (!r.peers.length) { toast('没有 peer', 'warn'); return; }
  const txt = `# WireGuard peer 摘要（${r.peers.length} 个） 导出时间: ${new Date().toLocaleString()}\n# 注意：服务端不存私钥，客户端 .conf 需在添加时保存\n\n` +
    r.peers.map(p => `[${p.name || 'unnamed'}]\nPublicKey  = ${p.pub}\nAllowedIPs = ${p.ip}\n`).join('\n');
  downloadText(`wg-peers-summary-${Date.now()}.txt`, txt);
  toast(`✓ 导出 ${r.peers.length} 个 peer 摘要`, 'ok');
};

window.downloadText = (filename, text) => {
  const blob = new Blob([text], {type: 'text/plain;charset=utf-8'});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = filename; document.body.appendChild(a);
  a.click(); document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
};
window.wgAutoIp = async () => {
  const r = await api('wg_next_ip');
  if (r.next_ip) {
    const el = $('#peer-ip');   // R106: await 期间切走模块则为 null
    if (el) el.value = r.next_ip;
    toast(`✓ 自动分配 ${r.next_ip}（当前已用 ${r.used} 个）`, 'ok');
  } else {
    // R123: 10.10.0.2-254 全占时后端回空串（旧版回 "/32" 假成功）
    toast(`IP 段已用满（已用 ${r.used} 个），请先删除闲置 peer`, 'err');
  }
};

window.wgSetMode = (m) => {
  $('#mode-split').classList.toggle('active', m === 'split');
  $('#mode-full').classList.toggle('active', m === 'full');
  $('#mode-split').dataset.selected = m === 'split' ? '1' : '';
  $('#mode-full').dataset.selected = m === 'full' ? '1' : '';
};

// ---------- 配置格式转换器（wg / clash / clash-full / shadowrocket）----------
// 解析 wg .conf 文本 → { interface:{...}, peer:{...} }
function parseWgConf(conf) {
  const res = { interface: {}, peer: {} };
  let s = '';
  for (const raw of conf.split('\n')) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    if (line === '[Interface]') { s = 'interface'; continue; }
    if (line === '[Peer]')      { s = 'peer'; continue; }
    const eq = line.indexOf('=');
    if (eq < 0 || !s) continue;
    const k = line.slice(0, eq).trim();
    const v = line.slice(eq + 1).trim();
    res[s][k] = v;
  }
  return res;
}

// R113: YAML 双引号串转义 — 单个添加流程的 name 是原始输入（后端 tr 清洗只影响
// 服务端存储，响应不回传清洗名），含 " 或 \ 时这里直接内插会产出非法 YAML，
// 用户粘进 Clash 整份 config 解析失败。批量流程的 name 来自后端（已清洗）不受影响
function yamlStr(s) {
  return String(s).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

// Clash.Meta / Mihomo proxy 条目（粘进现有 config.yaml 的 proxies: 下）
function wgToClashProxy(conf, name) {
  const p = parseWgConf(conf);
  const i = p.interface, peer = p.peer;
  const ipv4 = (i.Address || '').split(',')[0].trim().split('/')[0];
  const [host, port] = (peer.Endpoint || ':51820').split(':');
  const lines = [
    `  - name: "${yamlStr(name)}"`,
    `    type: wireguard`,
    `    server: ${host}`,
    `    port: ${port || 51820}`,
    `    ip: ${ipv4}`,
    `    private-key: ${i.PrivateKey || ''}`,
    `    public-key: ${peer.PublicKey || ''}`,
  ];
  if (peer.PresharedKey) lines.push(`    pre-shared-key: ${peer.PresharedKey}`);
  lines.push(`    udp: true`);
  if (i.DNS) {
    const dns = i.DNS.split(',').map(s => s.trim()).filter(Boolean);
    lines.push(`    dns: [${dns.join(', ')}]`);
  }
  const allowed = (peer.AllowedIPs || '').split(',').map(s => s.trim()).filter(Boolean);
  if (allowed.length) {
    lines.push(`    allowed-ips:`);
    for (const a of allowed) lines.push(`      - ${a}`);
  }
  lines.push(`    mtu: 1280`);
  return lines.join('\n');
}

// 完整 Clash / Mihomo mini 配置（含 dns + groups + rules）
function wgToClashFull(conf, name) {
  const p = parseWgConf(conf);
  const allowed = (p.peer.AllowedIPs || '').split(',').map(s => s.trim());
  const isFull = allowed.includes('0.0.0.0/0');
  const proxy = wgToClashProxy(conf, name);
  const rules = isFull ? [
    `  # full-tunnel: 全部流量回家`,
    `  - DOMAIN-SUFFIX,example.com,DIRECT`,
    `  - MATCH,🏠 回家`,
  ] : [
    `  # split-tunnel: 只把家里 LAN 走 WG`,
    `  - IP-CIDR,192.168.0.0/16,🏠 回家,no-resolve`,
    `  - IP-CIDR,10.10.0.0/24,🏠 回家,no-resolve`,
    `  - DOMAIN-SUFFIX,example.com,DIRECT`,
    `  - MATCH,DIRECT`,
  ];
  return `# Clash.Meta / Mihomo — 完整最小配置（粘进 config.yaml）
mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
ipv6: false

dns:
  enable: true
  ipv6: false
  default-nameserver: [223.5.5.5, 119.29.29.29]
  nameserver:
    - https://dns.alidns.com/dns-query
    - https://doh.pub/dns-query
  fake-ip-range: 198.18.0.1/16
  enhanced-mode: fake-ip

proxies:
${proxy}

proxy-groups:
  - name: "🏠 回家"
    type: select
    proxies:
      - "${yamlStr(name)}"
      - DIRECT

rules:
${rules.join('\n')}
`;
}

// Shadowrocket / Surge WireGuard URL（iOS 粘到 Shadowrocket 即导入）
function wgToShadowrocketURL(conf, name) {
  const p = parseWgConf(conf);
  const i = p.interface, peer = p.peer;
  const ipv4 = (i.Address || '').split(',')[0].trim().split('/')[0];
  const [host, port] = (peer.Endpoint || ':51820').split(':');
  const params = [
    `publicKey=${encodeURIComponent(peer.PublicKey || '')}`,
    `privateKey=${encodeURIComponent(i.PrivateKey || '')}`,
    `ip=${ipv4}`,
    `mtu=1280`,
    `udp=1`,
  ];
  if (i.DNS) params.push(`dns=${encodeURIComponent(i.DNS)}`);
  if (peer.PresharedKey) params.push(`presharedKey=${encodeURIComponent(peer.PresharedKey)}`);
  if (peer.AllowedIPs) params.push(`allowedIPs=${encodeURIComponent(peer.AllowedIPs)}`);
  return `wireguard://${host}:${port || 51820}?${params.join('&')}#${encodeURIComponent(name)}`;
}

// 工具：按当前选中的 format 生成内容
function wgRender(format, conf, name) {
  switch (format) {
    case 'clash':    return wgToClashProxy(conf, name);
    case 'clashfull':return wgToClashFull(conf, name);
    case 'sr':       return wgToShadowrocketURL(conf, name);
    case 'wg':
    default:         return conf;
  }
}

window.wgAddPeer = async () => {
  const name = $('#peer-name').value;
  const ip = $('#peer-ip').value;
  if (!name || !ip) { toast('名称和 IP 都要填', 'err'); return; }
  const mode = $('#mode-full').classList.contains('active') ? 'full' : 'split';
  const psk = $('#peer-psk').checked ? '1' : '';
  const r = await api('wg_add_peer', { name, ip, mode, psk });
  if (!r.ok) { toast('错误: ' + r.error, 'err'); return; }

  const out = $('#wg-peer-out');
  if (!out) return;   // R106: await 期间切走模块（peer 已加成功，回 WG 页可见）

  // 暂存供格式切换 / 复制 / 下载 / QR 用
  // R295: 赋值移到空守卫之后 — 原来先写再判：切走模块时 loadModule 已按 R110
  // 清掉 _lastAddedPeer，慢响应再写回会让含客户端私钥的 conf 在别的模块上
  // 无限期驻留 window（wgFmt/复制/下载按钮已随 DOM 销毁，留着纯是泄露面）
  window._lastAddedPeer = { name, conf: r.client_conf, mode: r.mode, psk: r.psk, fmt: 'wg' };
  out.classList.remove('hidden');
  out.innerHTML = `
    <div style="display:flex;gap:20px;flex-wrap:wrap;align-items:flex-start">
      <div style="flex:1;min-width:320px">
        <div class="row" style="margin-bottom:6px;align-items:baseline">
          <strong>✓ 已添加 ${escapeHtml(name)}</strong>
          <span class="muted small">— 选格式：</span>
          <span class="btn-group">
            <button class="active" data-f="wg" onclick="wgFmt('wg')">WireGuard</button>
            <button data-f="clash" onclick="wgFmt('clash')">Clash 条目</button>
            <button data-f="clashfull" onclick="wgFmt('clashfull')">Clash 完整</button>
            <button data-f="sr" onclick="wgFmt('sr')">Shadowrocket</button>
          </span>
        </div>
        <pre id="wg-fmt-out" style="margin-top:6px;max-height:380px;font-size:12px;white-space:pre-wrap;word-break:break-all">${escapeHtml(r.client_conf)}</pre>
        <div class="row" style="margin-top:6px;gap:6px;flex-wrap:wrap">
          <button class="green" onclick="wgCopyCur()">📋 复制</button>
          <button class="ghost" onclick="wgDownloadCur()">💾 下载</button>
          <span class="muted small" id="wg-fmt-hint" style="margin-left:auto"></span>
        </div>
      </div>
      <div style="flex-shrink:0;padding:14px;background:#fff;border-radius:8px;align-self:flex-start">
        <div class="muted small" style="text-align:center;color:#333">手机扫码（WG / Shadowrocket）</div>
        <div id="wg-qr-img" style="margin-top:8px"></div>
      </div>
    </div>`;

  // 渲染初始 QR（用 WG conf 文本）
  wgRenderQR(r.client_conf);
  updateFmtHint('wg');

  const modeLabel = r.mode === 'full' ? '🌍 全流量' : '🏠 仅 LAN';
  const pskLabel = r.psk ? ' + 🔑 PSK' : '';
  toast(`Peer 已添加 (${modeLabel}${pskLabel}) — 可在上方切 Clash / Shadowrocket 格式`, 'ok');
};

function wgRenderQR(text) {
  const el = $('#wg-qr-img');
  if (!el) return;
  try {
    const qr = qrcode(0, 'M');
    qr.addData(text);
    qr.make();
    el.innerHTML = qr.createImgTag(4, 0);
  } catch (e) {
    el.innerHTML = '<span class="muted small">QR 库加载失败</span>';
  }
}

function updateFmtHint(fmt) {
  const hints = {
    wg:        '原生 WireGuard 客户端 → 扫码或导入 .conf',
    clash:     '粘到 Clash / Mihomo config.yaml 的 proxies: 下面',
    clashfull: '完整 mini config，可直接放进 ShellCrash subscription 当 yaml 用',
    sr:        'iOS Shadowrocket：复制后回到 SR → "添加节点" → 它会自动识别',
  };
  const el = $('#wg-fmt-hint');
  if (el) el.textContent = hints[fmt] || '';
}

window.wgFmt = (f) => {
  const peer = window._lastAddedPeer;
  if (!peer) return;
  peer.fmt = f;
  // 切换按钮 active
  for (const b of $$('button[data-f]')) b.classList.toggle('active', b.dataset.f === f);
  const txt = wgRender(f, peer.conf, peer.name);
  $('#wg-fmt-out').textContent = txt;
  updateFmtHint(f);
  // QR 只对 wg / sr 有意义（其它格式太长扫不动）
  if (f === 'wg' || f === 'sr') wgRenderQR(txt);
  else $('#wg-qr-img').innerHTML = '<span class="muted small" style="color:#666">此格式无 QR<br>用复制 / 下载</span>';
};

window.wgCopyCur = () => {
  const peer = window._lastAddedPeer;
  if (!peer) return;
  const txt = wgRender(peer.fmt, peer.conf, peer.name);
  copyText(txt).then(ok => toast(ok ? `✓ 已复制 ${peer.fmt.toUpperCase()} 格式` : '复制失败（浏览器限制）', ok ? 'ok' : 'err'));
};

window.wgDownloadCur = () => {
  const peer = window._lastAddedPeer;
  if (!peer) return;
  const safe = (peer.name || 'peer').replace(/[^a-zA-Z0-9_-]/g, '_');
  const ext = { wg: 'conf', clash: 'yaml', clashfull: 'yaml', sr: 'txt' }[peer.fmt] || 'txt';
  downloadText(`${safe}-${peer.fmt}.${ext}`, wgRender(peer.fmt, peer.conf, peer.name));
};

// 🩺 健康检查 — 从路由器 ping 每个 peer 的 10.10.0.x
let wgPinging = false;
window.wgPingPeers = async () => {
  if (wgPinging) return;
  wgPinging = true;
  const out = $('#wg-ping-out');
  out.innerHTML = '<div class="loading"><span class="spinner"></span>并行 ping 所有 peer（各 5 次采样，约 5-6 秒）...</div>';
  let r;
  // R106: 后端已并行化（~5s/批），30s 兜底覆盖 peer 极多分批的情况；
  // catch 补上 — 原来失败时 spinner 永远转 + 冒"未处理错误"红 toast
  try { r = await api('wg_ping_peers', {}, { timeoutMs: 30000 }); }
  catch (e) { out.innerHTML = `<span class="muted">失败：${escapeHtml(e.message)}</span>`; return; }
  finally { wgPinging = false; }
  if (!r.ok) { out.innerHTML = `<span class="muted">${escapeHtml(r.error || '失败')}</span>`; return; }
  if (!r.peers.length) { out.innerHTML = '<span class="muted">没有 peer</span>'; return; }
  out.innerHTML = `
    <table>
      <thead><tr><th>名称</th><th>IP</th><th>状态</th><th>丢包</th><th class="actions">RTT 平均 / 最高</th></tr></thead>
      <tbody>
        ${r.peers.map(p => `<tr>
          <td>${escapeHtml(p.name || 'unnamed')}</td>
          <td><code>${escapeHtml(p.ip)}</code></td>
          <td><span class="tag ${p.alive ? 'ok' : 'bad'} small">${p.alive ? '● 在线' : '○ 离线'}</span></td>
          <td><span class="tag ${Number(p.loss_pct || 0) ? 'warn' : 'ok'} small">${Number(p.loss_pct || 0)}%</span></td>
          <td class="actions">${p.alive ? `${p.rtt_ms} / ${p.rtt_max_ms} ms` : '-'}</td>
        </tr>`).join('')}
      </tbody>
    </table>
    <p class="small muted" style="margin-top:8px">最高 RTT 明显高于平均值时，远程桌面更容易短暂停住；这是链路抖动，不是内网主机慢。</p>`;
};

// 📥 从客户端 .conf 文本导入 peer（提取 pubkey + IP）
window.wgImportPeer = async () => {
  const text = $('#import-conf').value;
  if (!text.trim()) { toast('请先粘贴 .conf 内容', 'warn'); return; }
  // 解析 PublicKey + Address (= 客户端 IP, 服务端要把它做 AllowedIPs)
  // 优先 [Peer] 块的 PublicKey（那是服务端公钥 — 不对！要客户端 pubkey）
  // 客户端 .conf 里 [Interface] 块只有 PrivateKey，没有客户端自己 PublicKey
  // 所以正确做法：让用户额外粘贴一份服务端要装的 [Peer] 块（即把 PrivateKey 派生成 PublicKey）
  // 这里实现：从 [Interface] 提取 PrivateKey + Address，浏览器 alert "请用 wg 工具算出 pubkey"，或如果用户直接粘了一个独立的 [Peer] 块则用那个
  // 实际更简单：粘贴的内容里如果有 "PublicKey = xxx" 则直接用；否则告诉用户
  let pubMatch = text.match(/^\s*PublicKey\s*=\s*([A-Za-z0-9+/]{42,44}=?)\s*$/m);
  let ipMatch = text.match(/^\s*(?:Address|AllowedIPs)\s*=\s*(10\.10\.0\.\d+)(?:\/32)?/m);
  let pskMatch = text.match(/^\s*PresharedKey\s*=\s*([A-Za-z0-9+/]{42,44}=?)\s*$/m);
  if (!pubMatch) { toast('未在文本中找到 PublicKey 行', 'err'); return; }
  if (!ipMatch)  { toast('未找到 10.10.0.X 形式的 Address/AllowedIPs', 'err'); return; }
  const name = $('#import-name').value.trim() || 'imported';
  const r = await api('wg_import_peer', {
    pubkey: pubMatch[1],
    ip: ipMatch[1] + '/32',
    name,
    ...(pskMatch ? { psk: pskMatch[1] } : {}),
  });
  if (r.ok) {
    toast(`✓ 导入 ${r.name} → ${r.ip}`, 'ok');   // R105: toast 内部已 escapeHtml，二次转义会显示 &amp;
    // R106: await 期间切走模块则输入框为 null
    const conf = $('#import-conf'), nm = $('#import-name');
    if (conf) conf.value = '';
    if (nm) nm.value = '';
    reloadModuleAfter('wg', 800);
  } else {
    toast('错误: ' + r.error, 'err');
  }
};

// 🔑 PSK 开关
window.wgTogglePsk = async (pubkey, op) => {
  const verb = op === 'add' ? '添加' : '移除';
  if (!confirm(`${verb} PSK？\n\n${op === 'add' ? '⚠️ 添加后客户端也必须配置 PresharedKey，否则握手会失败' : '移除即生效，无需客户端改动'}`)) return;
  const r = await api('wg_toggle_psk', { pubkey, op });
  if (r.ok) {
    if (op === 'add') {
      prompt('客户端 [Peer] 块需添加这一行（已复制到提示框）：', 'PresharedKey = ' + r.psk);
    }
    toast(`✓ PSK 已${verb}`, 'ok');
    reloadModuleAfter('wg', 500);
  } else {
    toast('错误: ' + r.error, 'err');
  }
};
window.wgDelPeer = async (pubkey) => {
  if (!confirm('删除这个 peer？')) return;
  const r = await api('wg_del_peer', { pubkey });
  toast(r.ok ? '已删除' : ('错误: ' + r.error), r.ok ? 'ok' : 'err');
  if (r.ok) loadModule('wg');
};
window.wgRestart = async () => {
  toast('正在重启 WG...', 'warn');
  await api('wg_restart');
  toast('✓ 重启已提交', 'ok');
  // R104: 后端 down/sleep/up 整段后台化后响应秒回，up.sh 约在 +1s 才开跑
  // → 刷新延迟 1500 加到 4000，避免读到"接口还没起来"的中间态
  reloadModuleAfter('wg', 4000);
};
window.wgOptimize = async () => {
  if (!confirm('应用 WireGuard 卡顿优化？\n\n会固化 MTU 1280、TCP MSS、fq_codel、rp_filter、Keepalive 和启动脚本幂等逻辑。通常不需要完整重启。')) return;
  toast('正在优化 WireGuard...', 'warn');
  const r = await api('wg_optimize');
  if (!r.ok) { toast('优化失败: ' + (r.error || '未知错误'), 'err'); return; }
  toast(`✓ 已优化：MTU ${r.mtu || '-'}，队列 ${r.tx_queue_len || '-'}，Keepalive 缺失 ${r.keepalive_missing || 0}`, 'ok', 5000);
  reloadModuleAfter('wg', 800);
};
// R188: reveal 乱序守卫（R167 序号族的漏网站点）— 同一按钮两次点击可携带
// 不同 reveal 参数（先【确定】明文、再【取消】脱敏），HTTP 响应乱序返回时
// 明文私钥的慢响应会盖掉用户最后选择的脱敏版，一直挂在屏上（node 提取真
// 函数乱序复现）。ddnsViewCfg / crashViewCfg 同族同修
let _wgConfSeq = 0;
window.wgViewConf = async () => {
  // 默认隐藏私钥；如果用户明确需要 → 二次确认
  let params = {};
  if (confirm('显示完整 wg0.conf（含服务端私钥 / peer PSK）？\n\n点【取消】= 仅显示脱敏版本（PrivateKey / PresharedKey = [REDACTED]）。\n点【确定】= 显示明文密钥（不要复制到不可信渠道）。')) {
    params = { reveal: 'YES_SHOW_PRIVKEY' };
  }
  const seq = ++_wgConfSeq;
  const r = await api('wg_view_conf', params);
  if (seq !== _wgConfSeq) return;   // 已有更新的一次点击，本响应作废
  const out = $('#wg-conf-out');   // R106: await 期间切走模块则为 null
  if (!out) return;
  out.classList.remove('hidden');
  out.textContent = (r.redacted ? '⚠️ 私钥/PSK 已脱敏\n\n' : '') + (r.conf || '(空)');
};

// ============ 模块: DDNS ============
MODULES.ddns = async () => {
  const mver = currentModuleVer();
  const ddnsForce = window._ddnsForce ? '1' : '';
  window._ddnsForce = 0;
  $('#content').innerHTML = `<h1>🌍 DDNS (dual-ddns) <span class="right"><button class="ghost icon-only" onclick="window._ddnsForce=1;loadModule('ddns')" title="刷新">↻</button></span></h1>
    <div id="ddns-body"><div class="loading"><span class="spinner"></span></div></div>`;
  const d = await api('ddns_get', ddnsForce ? { _force: '1' } : {});
  if (mver !== currentModuleVer()) return;   // R105: 请求期间已切走，#ddns-body 已不存在
  const domains = Array.isArray(d.domains) ? d.domains : [];
  const roleText = (dm) => {
    if (dm.role === 'wan1') return '固定 WAN1';
    if (dm.role === 'wan2') return '固定 WAN2';
    return d.failover ? '跟随，当前 WAN2' : '跟随 WAN1';
  };
  $('#ddns-body').innerHTML = `
    <div class="grid">
      <div class="stat ${d.running ? 'green' : 'red'}">
        <div class="label">定时任务</div>
        <div class="value">${d.running ? '● 每分钟' : '○ 未注册'}</div>
        <div class="sub">${d.failover ? '主域名已切到 WAN2' : '主域名跟随 WAN1'}</div>
      </div>
      <div class="stat">
        <div class="label">DNS 提供商</div>
        <div class="value" style="font-size:16px">${escapeHtml(d.provider || 'cloudflare')}</div>
        <div class="sub">只更新 IPv4 · 周期 ${d.interval || 60}s</div>
      </div>
      <div class="stat">
        <div class="label">WAN1 出口</div>
        <div class="value" style="font-size:14px"><code>${escapeHtml(d.wan_ip || '-')}</code></div>
      </div>
      <div class="stat">
        <div class="label">WAN2 出口</div>
        <div class="value" style="font-size:14px"><code>${escapeHtml(d.wan2_ip || '-')}</code></div>
      </div>
    </div>

    <h2>📋 域名清单 (${domains.length})</h2>
    <div class="card">
      <table>
        <thead><tr><th>域名</th><th>去向</th><th>上次写入</th><th class="actions">操作</th></tr></thead>
        <tbody>
          ${domains.length ? domains.map(dm => `<tr>
            <td><code>${escapeHtml(dm.name || '')}</code></td>
            <td>${escapeHtml(roleText(dm))}</td>
            <td>${dm.cname ? '<span class="tag small" title="Cloudflare 上已有 CNAME 记录，保持不动">CNAME（保留）</span>' : `<code>${escapeHtml(dm.ip || '-')}</code>`}</td>
            <td class="actions">
              ${dm.role === 'main' ? `<button class="red small" data-d="${escapeHtml(dm.name || '')}" onclick="ddnsDelDomain(this.dataset.d)">删</button>` : '<span class="muted small">固定</span>'}
            </td>
          </tr>`).join('') : '<tr><td colspan="4" class="no-data">没有跟随主线路的域名</td></tr>'}
        </tbody>
      </table>
      <div class="row" style="margin-top:10px;gap:8px">
        <input id="ddns-new-domain" placeholder="跟随主线路的新域名，如 share.example.com" style="flex:1">
        <button class="green" onclick="ddnsAddDomain()">➕ 添加</button>
      </div>
      <p class="small muted" style="margin-top:6px">
        添加和删除改的是 <code>dual-ddns.sh</code> 里跟随主线路的那一行，然后马上更新 Cloudflare 的 A 记录。<br>
        <code>wan1</code> / <code>wan2</code> 两条固定跟着各自的网口。删掉只是不再更新，Cloudflare 上原来的记录还留着。
      </p>
    </div>

    <h2>🎮 立即更新</h2>
    <div class="card">
      <div class="row" style="gap:10px">
        <button class="warn" onclick="ddnsRestart()">🔄 现在写一遍 Cloudflare</button>
        <button class="ghost" onclick="ddnsViewCfg()" style="margin-left:auto">📄 查看脚本</button>
      </div>
      <pre id="ddns-cfg-out" class="hidden" style="margin-top:10px;max-height:380px;font-size:12px"></pre>
      ${d.last_log ? `<p class="small muted" style="margin-top:8px">最近一条日志：<code>${escapeHtml(d.last_log)}</code></p>` : ''}
    </div>

    <div class="hint" style="margin-top:14px">
      ddns-go 已停用，程序和配置都还在，不开机启动。Token 仍从那份配置里读。
    </div>`;
};

window.ddnsAddDomain = async () => {
  const dom = $('#ddns-new-domain').value.trim();
  if (!dom) { toast('请输入域名', 'warn'); return; }
  const r = await api('ddns_domain_add', { domain: dom });
  if (r.ok) {
    toast(`✓ 已写入 dual-ddns：${r.domain}`, 'ok');
    loadModule('ddns');
  } else toast('错误: ' + r.error, 'err');
};

window.ddnsDelDomain = async (dom) => {
  if (!confirm(`从 dual-ddns 的跟随列表去掉 ${dom}？\n\nCloudflare 上已有的记录不会删。`)) return;
  const r = await api('ddns_domain_del', { domain: dom });
  toast(r.ok ? `✓ 已从脚本去掉 ${dom}` : ('错误: ' + r.error), r.ok ? 'ok' : 'err');
  if (r.ok) loadModule('ddns');
};

// R188: reveal 乱序守卫 — wgViewConf 同族（明文 token 慢响应盖掉脱敏版）
let _ddnsCfgSeq = 0;
window.ddnsViewCfg = async () => {
  const seq = ++_ddnsCfgSeq;
  const r = await api('ddns_view_cfg');
  if (seq !== _ddnsCfgSeq) return;
  const out = $('#ddns-cfg-out');   // R106: await 期间切走模块则为 null
  if (!out) return;
  out.classList.remove('hidden');
  out.textContent = r.conf || '(空)';
};

window.ddnsRestart = async () => {
  toast('正在更新 Cloudflare...', 'warn');
  const r = await api('ddns_restart');
  if (!r.ok) { toast('更新失败: ' + (r.error || '未知错误'), 'err'); return; }
  toast('✓ 已跑完 dual-ddns', 'ok');
  reloadModuleAfter('ddns', 800);
};

// ============ 模块: ShellCrash（全网页化管理，脚本仅作后台引擎）============
const _crashState = { tab: 'overview', fileTarget: 'rules' };

window.crashSwitchTab = (tab) => {
  _crashState.tab = tab;
  $$('#crash-tabs button').forEach(b => b.classList.toggle('active', b.dataset.ctab === tab));
  $$('.crash-pane').forEach(p => p.classList.toggle('hidden', p.id !== 'crash-pane-' + tab));
  if (tab === 'fw') crashLoadMacList();
  if (tab === 'files') crashLoadFile(_crashState.fileTarget || 'rules');
};

MODULES.crash = async () => {
  const mver = currentModuleVer();
  const crashForce = window._crashForce ? '1' : '';
  window._crashForce = 0;
  $('#content').innerHTML = `
    <h1>🚀 ShellCrash
      <span class="right">
        <button class="ghost icon-only" onclick="window._crashForce=1;loadModule('crash')" title="刷新">↻</button>
      </span>
    </h1>
    <div id="crash-root"><div class="loading"><span class="spinner"></span>正在检测 ShellCrash 状态…</div></div>
  `;

  const status = await api('crash_get', crashForce ? { _force: '1' } : {});
  if (mver !== currentModuleVer()) return;
  window._crashStatus = status;

  if (!status.installed) {
    const instDir = status.crash_dir || '/data/ShellCrash';
    $('#crash-root').innerHTML = `
      <div class="hint">
        当前路由器尚未安装 <strong>ShellCrash</strong>。您可以直接在网页端一键安装，安装完成后所有代理、订阅、规则与防火墙配置均在 <code>:7777</code> 网页内完成，无需操作终端菜单。
      </div>
      <h2>📦 一键安装 ShellCrash</h2>
      <div class="card">
        <div class="form-grid">
          <div class="form-field">
            <label>下载源</label>
            <select id="sc-inst-src">
              <option value="jsdelivr">jsDelivr CDN（国内推荐）</option>
              <option value="ghproxy">GHProxy 镜像加速</option>
              <option value="github">GitHub 官方源</option>
            </select>
          </div>
          <div class="form-field">
            <label>安装目录</label>
            <select id="sc-inst-dir">
              <option value="/data/other_vol/ShellCrash" ${instDir.includes('other_vol') ? 'selected' : ''}>/data/other_vol/ShellCrash（BE6500 扩展分区推荐）</option>
              <option value="/data/ShellCrash" ${!instDir.includes('other_vol') ? 'selected' : ''}>/data/ShellCrash（/data 分区）</option>
            </select>
          </div>
          <div class="form-field">
            <label>版本分支</label>
            <select id="sc-inst-rel">
              <option value="master">master（公测推荐）</option>
              <option value="stable">stable（稳定版）</option>
              <option value="dev">dev（开发版）</option>
            </select>
          </div>
        </div>
        <div class="row" style="margin-top:14px;gap:10px">
          <button class="green" onclick="crashInstallStart()">⬇️ 一键安装 ShellCrash + Meta 内核</button>
          <button class="ghost" onclick="crashInstallPoll(true)">📋 查看安装日志</button>
        </div>
        <pre id="crash-inst-log" class="hidden" style="margin-top:12px;max-height:280px;font-size:12px"></pre>
      </div>
    `;
    const il = await api('crash_install_log').catch(() => ({}));
    if (mver === currentModuleVer() && il.running) crashInstallPoll(true);
    return;
  }

  const [subs, rs, ver] = await Promise.all([
    api('crash_subs_list'),
    api('crash_ruleset_list'),
    api('crash_versions'),
  ]);
  if (mver !== currentModuleVer()) return;
  window._crashVer = ver;

  const t = _crashState.tab || 'overview';
  const uiPath = String(status.hostdir || ':9999/ui').replace(/\s+/g, '');
  const uiHref = status.nginx_proxy
    ? '/clash/'
    : ('http://' + location.hostname + (uiPath.startsWith(':') || uiPath.startsWith('/') ? uiPath : ':' + uiPath));

  const modeVal = (m) => {
    if (!m) return '混合模式';
    if (m.includes('Redir') || m.includes('纯净')) return 'Redir模式';
    if (m.includes('Tproxy') || m.includes('增强')) return 'Tproxy模式';
    if (m.includes('Tun')) return 'Tun模式';
    return '混合模式';
  };
  const onOff = (v) => (v === 'ON' || v === '已开启') ? 'ON' : 'OFF';
  const dbLabel = (v) => v ? escapeHtml(v) : '<span class="muted">未启用</span>';

  $('#crash-root').innerHTML = `
    <div class="sub-tabs" id="crash-tabs">
      <button class="${t === 'overview' ? 'active' : ''}" data-ctab="overview" onclick="crashSwitchTab('overview')">🌐 概览与节点</button>
      <button class="${t === 'subs' ? 'active' : ''}" data-ctab="subs" onclick="crashSwitchTab('subs')">📡 订阅管理</button>
      <button class="${t === 'fw' ? 'active' : ''}" data-ctab="fw" onclick="crashSwitchTab('fw')">🛡️ 分流与防火墙</button>
      <button class="${t === 'files' ? 'active' : ''}" data-ctab="files" onclick="crashSwitchTab('files')">📝 规则与配置</button>
      <button class="${t === 'tasks' ? 'active' : ''}" data-ctab="tasks" onclick="crashSwitchTab('tasks')">⏰ 更新与定时</button>
    </div>

    <div id="crash-pane-overview" class="crash-pane ${t === 'overview' ? '' : 'hidden'}">
      <div class="grid">
        <div class="stat ${status.running ? 'green' : 'red'}">
          <div class="label">服务状态</div>
          <div class="value">${status.running ? '● 运行中' : '○ 已停止'}</div>
          <div class="sub">PID ${escapeHtml(status.pid || '-')} · ${escapeHtml(ver.core || 'meta')}</div>
        </div>
        <div class="stat">
          <div class="label">重定向 / DNS</div>
          <div class="value" style="font-size:16px">${escapeHtml(status.mode || '?')}</div>
          <div class="sub">DNS: ${escapeHtml(status.dns_mode || '?')} · 开机自启 ${status.autostart ? '✓' : '✗'}</div>
        </div>
        <div class="stat">
          <div class="label">当前规则集</div>
          <div class="value" style="font-size:13px;word-break:break-all">${escapeHtml(status.provider || '-')}</div>
          <div class="sub">${escapeHtml(status.crash_dir || '')}</div>
        </div>
        <div class="stat">
          <div class="label">订阅源</div>
          <div class="value">${status.sub_count}</div>
          <div class="sub">条在线提供商</div>
        </div>
      </div>

      <div class="card" style="margin-top:12px">
        <div class="row" style="gap:10px;flex-wrap:wrap;align-items:center">
          <button class="green" onclick="crashAction('start')">▶ 启动</button>
          <button class="warn" onclick="crashAction('restart')">🔄 重启</button>
          <button class="red" onclick="crashAction('stop')">⏹ 停止</button>
          <a class="btn ghost" href="${escapeHtml(uiHref)}" target="_blank" rel="noopener">🪟 打开原版面板</a>
          <button class="ghost" onclick="crashViewCfg()" style="margin-left:auto">📄 查看脱敏 cfg</button>
        </div>
        <div id="crash-runtime" style="margin-top:12px;padding-top:10px;border-top:1px solid var(--border)"><div class="loading"><span class="spinner"></span>拉取运行时…</div></div>
        <pre id="crash-out" class="hidden" style="margin-top:12px;max-height:300px;font-size:12px"></pre>
      </div>

      <div id="crash-proxies"><h2>🌐 节点 / 代理组</h2><div class="loading"><span class="spinner"></span> 拉 Clash API…</div></div>
    </div>

    <div id="crash-pane-subs" class="crash-pane ${t === 'subs' ? '' : 'hidden'}">
      <h2>🔗 单订阅直连导入（ShellCrash.cfg Url）</h2>
      <div class="card">
        <div class="row" style="gap:8px;flex-wrap:wrap">
          <input id="sc-single-url" placeholder="https://... 完整机场订阅链接" value="${escapeHtml(status.sub_url || '')}" style="flex:1;min-width:240px">
          <button class="green" onclick="crashSetSingleUrl(true)">💾 保存并立即拉取重启</button>
          <button class="ghost" onclick="crashSetSingleUrl(false)">仅保存链接</button>
        </div>
        <p class="small muted" style="margin-top:6px">适用于单机场导入整份 Clash/Mihomo 配置；若使用下方多机场聚合模板，请用「在线订阅源」。</p>
      </div>

      <h2>📡 在线订阅源（providers.cfg）</h2>
      <div class="card">
        <table>
          <thead><tr><th style="width:120px">名称</th><th>URL</th><th class="actions">操作</th></tr></thead>
          <tbody id="crash-subs-tbody">
            ${subs.subs.length ? subs.subs.map(s => `<tr>
              <td><strong>${escapeHtml(s.name)}</strong></td>
              <td><code class="small" title="${escapeHtml(s.url)}">${escapeHtml(s.url.slice(0, 70))}${s.url.length > 70 ? '...' : ''}</code></td>
              <td class="actions">
                <button class="ghost small" data-name="${escapeHtml(s.name)}" onclick="crashSubCopyUrl(this.dataset.name)">📋</button>
                <button class="red small" data-name="${escapeHtml(s.name)}" onclick="crashSubDel(this.dataset.name)">删</button>
              </td>
            </tr>`).join('') : '<tr><td colspan="3" class="no-data">无多订阅条目，可在下方添加</td></tr>'}
          </tbody>
        </table>
        <div class="row" style="margin-top:12px;gap:8px">
          <input id="sub-name" placeholder="名称（字母数字_-，≤32）" style="width:200px">
          <input id="sub-url" placeholder="订阅 URL（https://...）" style="flex:1">
          <button class="green" onclick="crashSubAdd()">➕ 添加</button>
        </div>
        <div class="row" style="margin-top:10px;gap:8px">
          <button class="warn" onclick="crashSubUpdate()">🔄 同步并刷新订阅</button>
          <button class="ghost" onclick="crashSubUpdateLog()">📋 查看更新日志</button>
        </div>
        <p class="hint" id="crash-provider-status">正在核对内核订阅…</p>
        <pre id="crash-sub-log" class="hidden" style="margin-top:8px;max-height:240px;font-size:12px"></pre>
      </div>

      <h2>📚 在线规则集模板</h2>
      <div class="card">
        <div class="row" style="gap:8px">
          <select id="ruleset-select" style="flex:1">
            ${rs.rulesets.map(r => `<option value="${escapeHtml(r.file)}" ${r.file === rs.current ? 'selected' : ''}>${escapeHtml(r.name)} (${escapeHtml(r.file)})</option>`).join('')}
          </select>
          <button class="green" onclick="crashRulesetSet()">✓ 应用并重启</button>
        </div>
      </div>
    </div>

    <div id="crash-pane-fw" class="crash-pane ${t === 'fw' ? '' : 'hidden'}">
      <h2>⚙️ 代理模式、防火墙与端口参数</h2>
      <div class="card">
        <div class="form-grid">
          <div class="form-field">
            <label>重定向模式 (redir_mod)</label>
            <select id="sc-fw-redir">
              ${['Redir模式', '混合模式', 'Tproxy模式', 'Tun模式', '纯净模式'].map(x => `<option value="${x}" ${modeVal(status.mode) === x || status.mode === x ? 'selected' : ''}>${x}</option>`).join('')}
            </select>
          </div>
          <div class="form-field">
            <label>DNS 模式 (dns_mod)</label>
            <select id="sc-fw-dns">
              ${['mix', 'fake-ip', 'redir_host', 'route'].map(x => `<option value="${x}" ${status.dns_mode === x ? 'selected' : ''}>${x}</option>`).join('')}
            </select>
          </div>
          <div class="form-field">
            <label>内核类型 (crashcore)</label>
            <select id="sc-fw-core">
              ${['meta', 'mihomo', 'singbox', 'singboxr', 'clash'].map(x => `<option value="${x}" ${(status.crashcore || ver.core) === x ? 'selected' : ''}>${x}</option>`).join('')}
            </select>
          </div>
          <div class="form-field">
            <label>IPv6 透明代理 (ipv6_redir)</label>
            <select id="sc-fw-v6">
              <option value="OFF" ${onOff(status.ipv6_redir) === 'OFF' ? 'selected' : ''}>OFF（关闭）</option>
              <option value="ON" ${onOff(status.ipv6_redir) === 'ON' ? 'selected' : ''}>ON（开启）</option>
            </select>
          </div>
          <div class="form-field">
            <label>CN IP 绕过内核 (cn_ip_route)</label>
            <select id="sc-fw-cn">
              <option value="ON" ${onOff(status.cn_ip_route || 'ON') === 'ON' ? 'selected' : ''}>ON（国内直连不进内核，推荐）</option>
              <option value="OFF" ${onOff(status.cn_ip_route || 'ON') === 'OFF' ? 'selected' : ''}>OFF</option>
            </select>
          </div>
          <div class="form-field">
            <label>屏蔽 QUIC / UDP 443 (quic_rj)</label>
            <select id="sc-fw-quic">
              <option value="ON" ${onOff(status.quic_rj) === 'ON' ? 'selected' : ''}>ON（防止油管/网页走丢包 UDP）</option>
              <option value="OFF" ${onOff(status.quic_rj) === 'OFF' ? 'selected' : ''}>OFF</option>
            </select>
          </div>
          <div class="form-field">
            <label>仅代理常用端口 (common_ports)</label>
            <select id="sc-fw-cports">
              <option value="ON" ${onOff(status.common_ports) === 'ON' ? 'selected' : ''}>ON（省资源，BT/P2P 不进内核）</option>
              <option value="OFF" ${onOff(status.common_ports) === 'OFF' ? 'selected' : ''}>OFF（全端口转发）</option>
            </select>
          </div>
          <div class="form-field">
            <label>跳过证书校验 (skip_cert)</label>
            <select id="sc-fw-scert">
              <option value="OFF" ${onOff(status.skip_cert) === 'OFF' ? 'selected' : ''}>OFF</option>
              <option value="ON" ${onOff(status.skip_cert) === 'ON' ? 'selected' : ''}>ON</option>
            </select>
          </div>
          <div class="form-field">
            <label>面板控制端口 (db_port)</label>
            <input id="sc-fw-dbp" type="number" value="${escapeHtml(status.db_port || (ver.ports && ver.ports.db) || '9999')}">
          </div>
          <div class="form-field">
            <label>混合代理端口 (mix_port)</label>
            <input id="sc-fw-mp" type="number" value="${escapeHtml(status.mix_port || (ver.ports && ver.ports.mix) || '7890')}">
          </div>
          <div class="form-field">
            <label>Redir 端口 (redir_port)</label>
            <input id="sc-fw-rp" type="number" value="${escapeHtml(status.redir_port || (ver.ports && ver.ports.redir) || '7892')}">
          </div>
          <div class="form-field">
            <label>DNS 监听端口 (dns_port)</label>
            <input id="sc-fw-dp" type="number" value="${escapeHtml(status.dns_port || (ver.ports && ver.ports.dns) || '1053')}">
          </div>
          <div class="form-field">
            <label>Clash API 密钥 (secret，留空不改)</label>
            <input id="sc-fw-sec" type="password" placeholder="留空保持不变；填 __CLEAR__ 清空">
          </div>
          <div class="form-field">
            <label>DNS Fallback (dns_fallback)</label>
            <input id="sc-fw-dfb" value="${escapeHtml(status.dns_fallback || 'https://cloudflare-dns.com/dns-query')}">
          </div>
        </div>
        <div class="row" style="margin-top:14px;gap:8px;flex-wrap:wrap">
          <button class="green" onclick="crashFwSave(true)">💾 保存并重启内核</button>
          <button class="ghost" onclick="crashFwSave(false)">仅保存不重启</button>
          <button class="ghost" onclick="$('#sc-fw-dfb').value='https://cloudflare-dns.com/dns-query';toast('已填入单路 Cloudflare DoH（避免不可达节点拖慢解析）','ok')">⚡ 优化 DNS Fallback</button>
        </div>
      </div>

      <h2>📱 局域网设备 MAC 过滤（黑白名单）</h2>
      <div class="card">
        <div class="row" style="gap:10px;margin-bottom:10px;align-items:center">
          <span class="small">过滤模式：</span>
          <select id="sc-mac-type" style="width:200px">
            <option value="黑名单">黑名单（列表内设备不走代理/直连）</option>
            <option value="白名单">白名单（仅列表内设备走代理）</option>
          </select>
          <button class="ghost small" onclick="crashLoadMacList()">↻ 刷新列表</button>
        </div>
        <textarea id="sc-mac-list" class="code-editor" style="min-height:110px" placeholder="每行一个 MAC 地址，例如 AA:BB:CC:DD:EE:FF"></textarea>
        <div class="row" style="margin-top:10px;gap:8px">
          <button class="green" onclick="crashSaveMacList()">💾 保存 MAC 过滤规则</button>
          <span class="small muted">注：也可在「双 WAN 分流」模块把设备绑到指定 WAN 并自动旁路 ShellCrash。</span>
        </div>
      </div>
    </div>

    <div id="crash-pane-files" class="crash-pane ${t === 'files' ? '' : 'hidden'}">
      <h2>📝 规则与配置文件编辑器</h2>
      <div class="card">
        <div class="row" style="gap:6px;margin-bottom:12px;flex-wrap:wrap">
          <button class="ghost small ${_crashState.fileTarget === 'rules' ? 'active' : ''}" data-scfile="rules" onclick="crashLoadFile('rules')">rules.yaml（自定义规则）</button>
          <button class="ghost small ${_crashState.fileTarget === 'user' ? 'active' : ''}" data-scfile="user" onclick="crashLoadFile('user')">user.yaml（自定义覆写）</button>
          <button class="ghost small ${_crashState.fileTarget === 'proxies' ? 'active' : ''}" data-scfile="proxies" onclick="crashLoadFile('proxies')">proxies.yaml（自建节点）</button>
          <button class="ghost small ${_crashState.fileTarget === 'cfg' ? 'active' : ''}" data-scfile="cfg" onclick="crashLoadFile('cfg')">ShellCrash.cfg（只读脱敏）</button>
          <button class="ghost small ${_crashState.fileTarget === 'corelog' ? 'active' : ''}" data-scfile="corelog" onclick="crashLoadFile('corelog')">📜 内核运行日志</button>
        </div>
        <div id="sc-file-meta" class="small muted" style="margin-bottom:6px">加载中…</div>
        <textarea id="sc-file-editor" class="code-editor" spellcheck="false"></textarea>
        <div class="row" id="sc-file-actions" style="margin-top:10px;gap:8px;flex-wrap:wrap">
          <button class="green" onclick="crashSaveFile()">💾 保存当前文件（自动备份 .bak）</button>
          <button class="warn" id="sc-preset-dns-btn" onclick="crashPresetPublicDns()">🛡️ 一键屏蔽公共 DNS (8.8.8.8 等) 防超时</button>
        </div>
      </div>
    </div>

    <div id="crash-pane-tasks" class="crash-pane ${t === 'tasks' ? '' : 'hidden'}">
      <h2>📦 内核与数据库版本</h2>
      <div class="card">
        <div class="grid" style="grid-template-columns:repeat(auto-fit,minmax(180px,1fr))">
          <div><div class="muted small">内核类型</div><div><strong>${escapeHtml(ver.core || '?')}</strong> <code class="small">${escapeHtml(ver.core_v || '?')}</code></div></div>
          <div><div class="muted small">国内 IP 库</div><div>${dbLabel(ver.db.cn_ip)}</div></div>
          <div><div class="muted small">国内 IPv6 库</div><div>${dbLabel(ver.db.cn_ipv6)}</div></div>
          <div><div class="muted small">Country.mmdb</div><div>${dbLabel(ver.db.cn_mini)}</div></div>
        </div>
        <div class="row" style="margin-top:12px;gap:8px;flex-wrap:wrap">
          <button class="green small" onclick="crashRunTask(111)">⬆️ 更新内核 (111)</button>
          <button class="green small" onclick="crashRunTask(112)">⬆️ 更新脚本 (112)</button>
          <button class="green small" onclick="crashRunTask(113)">⬆️ 更新数据库 (113)</button>
          <button class="warn small" onclick="crashRunTask(107)">🕐 同步 NTP (107)</button>
          <button class="warn small" onclick="crashRunTask(121)">🔥 重设防火墙 (121)</button>
          <button class="ghost small" style="margin-left:auto" onclick="crashTaskLog(111)">📋 查看任务日志</button>
        </div>
        <pre id="crash-task-log" class="hidden" style="margin-top:10px;max-height:240px;font-size:12px"></pre>
      </div>

      <h2>⏰ 定时任务（crontab）</h2>
      <div class="card">
        <table>
          <thead><tr><th>Task</th><th>cron 表达式</th><th>说明</th><th class="actions">操作</th></tr></thead>
          <tbody>
            ${ver.cron_tasks && ver.cron_tasks.length ? ver.cron_tasks.map(tk => {
              const idMap = { '104':'更新订阅+重启', '105':'热更新订阅', '106':'保存面板配置', '107':'同步 NTP', '111':'更新内核', '112':'更新脚本', '113':'更新数据库', '121':'重设防火墙' };
              return `<tr>
                <td><code>${escapeHtml(tk.task_id)}</code> <span class="muted small">${escapeHtml(idMap[tk.task_id] || '?')}</span></td>
                <td><code>${escapeHtml(tk.cron)}</code></td>
                <td><span class="muted small">${escapeHtml(tk.comment || '-')}</span></td>
                <td class="actions"><button class="red small" data-tid="${escapeHtml(tk.task_id)}" data-cron="${escapeHtml(tk.cron)}" onclick="crashCronDel(this.dataset.tid, this.dataset.cron)">删</button></td>
              </tr>`;
            }).join('') : '<tr><td colspan="4" class="no-data">无定时任务</td></tr>'}
          </tbody>
        </table>
        <div class="row" style="margin-top:10px;gap:8px;flex-wrap:wrap">
          <select id="cron-task-id" style="width:200px">
            <option value="105">105 - 热更新订阅</option>
            <option value="104">104 - 更新订阅 + 重启</option>
            <option value="107">107 - 同步 NTP</option>
            <option value="111">111 - 更新内核</option>
            <option value="112">112 - 更新脚本</option>
            <option value="113">113 - 更新数据库</option>
          </select>
          <input id="cron-expr" placeholder="cron 表达式（如 0 6 * * *）" value="0 6 * * *" style="flex:1">
          <input id="cron-desc" placeholder="说明（可选）" style="width:180px">
          <button class="green small" onclick="crashCronAdd()">➕ 添加</button>
        </div>
      </div>

      <h2>🗑️ 卸载 ShellCrash</h2>
      <div class="card">
        <p class="small muted" style="margin-bottom:10px">将停止 CrashCore、清理 <code>firewall.ShellCrash</code> 开机自启并删除 <code>${escapeHtml(status.crash_dir || '')}</code>。</p>
        <button class="red" onclick="crashUninstall()">🗑️ 卸载 ShellCrash</button>
      </div>
    </div>
  `;

  window._crashSubs = Object.create(null);
  for (const s of subs.subs) window._crashSubs[s.name] = s.url;
  refreshCrashProviderStatus(mver);
  if (crashSyncPending) crashSubUpdateLog(true);

  api('crash_proxy_get', { path: '/proxies' })
    .then(parsed => { if (mver !== currentModuleVer()) return; renderCrashProxiesFromRaw(parsed); })
    .catch(e => {
      if (mver !== currentModuleVer()) return;
      const el = $('#crash-proxies');
      if (el) el.innerHTML = `<h2>🌐 节点 / 代理组</h2><div class="card"><span class="hint danger">无法连接 Clash API（${escapeHtml(e.message)}）— 确认 ShellCrash 内核已启动</span></div>`;
    });

  crashLoadRuntime();
  if (t === 'fw') crashLoadMacList();
  if (t === 'files') crashLoadFile(_crashState.fileTarget || 'rules');
};

window.crashInstallStart = async () => {
  const source = $('#sc-inst-src').value;
  const install_dir = $('#sc-inst-dir').value;
  const release_type = $('#sc-inst-rel').value;
  if (!confirm(`确认从 ${source} 安装 ShellCrash 到 ${install_dir}？`)) return;
  const r = await api('crash_install', { source, install_dir, release_type });
  if (!r.ok) { toast('错误: ' + (r.error || '安装发起失败'), 'err'); return; }
  toast('已开始后台安装 ShellCrash…', 'ok');
  crashInstallPoll(true);
};

window.crashInstallPoll = async (follow = false) => {
  const ver = currentModuleVer();
  const out = $('#crash-inst-log');
  if (!out) return;
  out.classList.remove('hidden');
  try {
    const r = await api('crash_install_log');
    if (ver !== currentModuleVer()) return;
    out.textContent = r.log || '(暂无日志)';
    if (follow && r.running) {
      setTimeout(() => { if (ver === currentModuleVer()) crashInstallPoll(true); }, 2000);
    } else if (follow) {
      toast('安装流程已结束', 'ok');
      reloadModuleAfter('crash', 1200);
    }
  } catch (e) {
    out.textContent = '日志拉取失败：' + e.message;
  }
};

window.crashUninstall = async () => {
  const txt = prompt('危险操作！请输入 YES 确认彻底卸载 ShellCrash：');
  if (txt !== 'YES') return;
  const r = await api('crash_uninstall', { confirm: 'YES_UNINSTALL_CRASH' });
  if (!r.ok) { toast('卸载失败: ' + r.error, 'err'); return; }
  toast('✓ ShellCrash 已卸载', 'ok');
  loadModule('crash');
};

window.crashSetSingleUrl = async (fetch) => {
  const url = $('#sc-single-url').value.trim();
  if (!(url.startsWith('http://') || url.startsWith('https://'))) { toast('请输入 http:// 或 https:// 订阅链接', 'err'); return; }
  const r = await api('crash_set_url', { url, fetch: fetch ? '1' : '0' });
  if (!r.ok) { toast('失败: ' + r.error, 'err'); return; }
  toast('✓ ' + (r.msg || '已保存'), 'ok');
  if (fetch) { crashSyncPending = true; crashSubUpdateLog(true); }
};

window.crashFwSave = async (restart) => {
  const payload = {
    redir_mod: $('#sc-fw-redir').value,
    dns_mod: $('#sc-fw-dns').value,
    crashcore: $('#sc-fw-core').value,
    ipv6_redir: $('#sc-fw-v6').value,
    cn_ip_route: $('#sc-fw-cn').value,
    quic_rj: $('#sc-fw-quic').value,
    common_ports: $('#sc-fw-cports').value,
    skip_cert: $('#sc-fw-scert').value,
    db_port: $('#sc-fw-dbp').value.trim(),
    mix_port: $('#sc-fw-mp').value.trim(),
    redir_port: $('#sc-fw-rp').value.trim(),
    dns_port: $('#sc-fw-dp').value.trim(),
    dns_fallback: $('#sc-fw-dfb').value.trim(),
    restart: restart ? '1' : '0',
  };
  const sec = $('#sc-fw-sec').value.trim();
  if (sec) payload.secret = sec;
  const r = await api('crash_fw_set', payload);
  if (!r.ok) { toast('保存失败: ' + r.error, 'err'); return; }
  toast('✓ ' + (r.msg || '配置已保存'), 'ok');
  reloadModuleAfter('crash', restart ? 1800 : 600);
};

window.crashLoadMacList = async () => {
  const ta = $('#sc-mac-list');
  const sel = $('#sc-mac-type');
  if (!ta || !sel) return;
  const r = await api('crash_mac_get').catch(() => null);
  if (!r) return;
  sel.value = r.macfilter_type === '白名单' ? '白名单' : '黑名单';
  ta.value = (r.macs || []).join('\n');
};

window.crashSaveMacList = async () => {
  const macfilter_type = $('#sc-mac-type').value;
  const macs = $('#sc-mac-list').value.trim();
  const r = await api('crash_mac_set', { macfilter_type, macs });
  if (!r.ok) { toast('保存失败: ' + r.error, 'err'); return; }
  toast('✓ ' + (r.msg || '已保存'), 'ok');
};

window.crashLoadFile = async (target) => {
  _crashState.fileTarget = target;
  $$('[data-scfile]').forEach(b => b.classList.toggle('active', b.dataset.scfile === target));
  const ed = $('#sc-file-editor');
  const meta = $('#sc-file-meta');
  const acts = $('#sc-file-actions');
  const presetBtn = $('#sc-preset-dns-btn');
  if (!ed || !meta) return;
  meta.textContent = '加载中…';
  if (target === 'corelog') {
    const r = await api('crash_core_logs').catch(e => ({ log: '加载失败: ' + e.message }));
    meta.textContent = 'CrashCore 运行时最近日志（只读）';
    ed.value = r.log || '(空)';
    ed.readOnly = true;
    if (acts) acts.classList.add('hidden');
    return;
  }
  const r = await api('crash_file_get', { target }).catch(e => ({ ok: false, error: e.message }));
  if (!r.ok) { meta.textContent = '加载失败: ' + (r.error || '?'); return; }
  meta.textContent = `路径: ${r.path} · 大小: ${r.size} bytes${target === 'cfg' ? '（敏感字段已脱敏，只读）' : ''}`;
  ed.value = r.content || '';
  ed.readOnly = (target === 'cfg');
  if (acts) acts.classList.toggle('hidden', target === 'cfg');
  if (presetBtn) presetBtn.classList.toggle('hidden', target !== 'rules');
};

window.crashSaveFile = async () => {
  const target = _crashState.fileTarget;
  if (!target || target === 'cfg' || target === 'corelog') return;
  const content = $('#sc-file-editor').value;
  const r = await api('crash_file_save', { target, content });
  if (!r.ok) { toast('保存失败: ' + r.error, 'err'); return; }
  toast('✓ ' + (r.msg || '已保存'), 'ok');
  crashLoadFile(target);
};

window.crashPresetPublicDns = async () => {
  const r = await api('crash_file_save', { target: 'rules', preset: 'block_public_dns' });
  if (!r.ok) { toast('失败: ' + r.error, 'err'); return; }
  toast('✓ ' + (r.msg || '已应用'), 'ok');
  crashLoadFile('rules');
};

window.crashLoadRuntime = async () => {
  const el = $('#crash-runtime');
  if (!el) return;
  const v = await api('crash_proxy_get', { path: '/version' }).catch(() => ({}));
  if (!$('#crash-runtime')) return;
  el.innerHTML = `
    <div class="row" style="gap:18px;flex-wrap:wrap;align-items:center">
      <div><span class="muted small">核版本</span> <strong>${escapeHtml(v.version || '?')}</strong></div>
      <div><span class="muted small">meta</span> ${v.meta ? '✓' : '-'}</div>
      <div><span class="muted small">内存占用</span> <span id="crash-mem">-</span></div>
      <div><span class="muted small">实时上行</span> <span id="crash-tup">-</span></div>
      <div><span class="muted small">实时下行</span> <span id="crash-tdn">-</span></div>
      <button class="ghost small" onclick="crashLoadRuntimeMem()" style="margin-left:auto">📊 拉内存/流量（~2s）</button>
    </div>`;
};

window.crashLoadRuntimeMem = async () => {
  const mem0 = $('#crash-mem'), tup0 = $('#crash-tup'), tdn0 = $('#crash-tdn');
  if (!mem0 || !tup0 || !tdn0) return;
  mem0.textContent = '加载…'; tup0.textContent = '加载…'; tdn0.textContent = '加载…';
  const [m, t] = await Promise.all([
    api('crash_proxy_get', { path: '/memory' }).catch(() => ({})),
    api('crash_proxy_get', { path: '/traffic' }).catch(() => ({})),
  ]);
  const mem = $('#crash-mem'), tup = $('#crash-tup'), tdn = $('#crash-tdn');
  if (!mem || !tup || !tdn) return;
  mem.textContent = m.inuse ? (m.inuse/1024/1024).toFixed(1) + ' MB' : '-';
  tup.textContent = t.up ? fmtRate(t.up) : '-';
  tdn.textContent = t.down ? fmtRate(t.down) : '-';
};

const _runningCrashTasks = new Set();
window.crashRunTask = async (tid) => {
  const labels = { 104: '更新订阅+重启', 105: '热更新订阅', 106: '保存面板配置', 107: '同步 NTP', 111: '更新内核', 112: '更新脚本', 113: '更新数据库', 121: '重设透明路由防火墙' };
  if (_runningCrashTasks.has(tid)) { toast(`任务 ${tid} 已在跑，等完成再试`, 'warn'); return; }
  if (!confirm(`执行任务 ${tid} - ${labels[tid]}？\n\n后台异步跑，几十秒到数分钟（取决于网络）。`)) return;
  _runningCrashTasks.add(tid);
  setTimeout(() => _runningCrashTasks.delete(tid), 30000);
  try {
    const r = await api('crash_run_task', { task_id: tid });
    if (!r.ok) { _runningCrashTasks.delete(tid); toast('错误: ' + r.error, 'err'); return; }
    toast(`✓ 任务 ${tid} 已发起，正在跟踪日志`, 'ok');
    crashTaskLog(tid, true);
  } catch (e) {
    _runningCrashTasks.delete(tid);
    throw e;
  }
};

let _crashTaskLogSeq = 0;
window.crashTaskLog = async (defaultTid, follow = false) => {
  const tid = follow ? String(defaultTid) : prompt('查看哪个任务的日志？(104/105/107/111/112/113/121)', defaultTid);
  if (!tid) return;
  const ver = currentModuleVer();
  const seq = ++_crashTaskLogSeq;
  const r = await api('crash_task_log', { task_id: tid });
  if (seq !== _crashTaskLogSeq || ver !== currentModuleVer()) return;
  if (r.error) { toast('错误: ' + r.error, 'err'); return; }
  const out = $('#crash-task-log');
  if (!out) return;
  out.classList.remove('hidden');
  out.textContent = r.log || '(无)';
  if (follow && r.running) {
    setTimeout(() => { if (ver === currentModuleVer()) crashTaskLog(tid, true); }, 2000);
  }
};

window.crashCronAdd = async () => {
  const task_id = $('#cron-task-id').value;
  const cron = $('#cron-expr').value.trim();
  const desc = $('#cron-desc').value.trim();
  if (!cron) { toast('cron 表达式必填', 'warn'); return; }
  const r = await api('crash_cron_add', { task_id, cron, desc });
  if (r.ok) { toast(`✓ 已添加：${cron} → task ${task_id}`, 'ok'); loadModule('crash'); }
  else toast('错误: ' + r.error, 'err');
};

window.crashCronDel = async (tid, cron) => {
  if (!confirm(`删除 cron: ${cron} → task ${tid}？`)) return;
  const r = await api('crash_cron_del', { task_id: tid, cron });
  toast(r.ok ? '✓ 已删除' : ('错误: ' + r.error), r.ok ? 'ok' : 'err');
  if (r.ok) loadModule('crash');
};

let _crashActionPending = false, _crashOutSeq = 0;
window.crashAction = async (act) => {
  if (_crashActionPending) { toast('上一条操作未完成', 'warn'); return; }
  if (!confirm('确认 ' + act + ' ShellCrash？\n\n' + (act === 'stop' ? '停止后所有走 ShellCrash 的设备会断网。' : ''))) return;
  _crashActionPending = true;
  const seq = ++_crashOutSeq;
  $('#crash-out').classList.remove('hidden');
  $('#crash-out').textContent = '执行中...';
  try {
    const r = await api('crash_action', { act });
    const out = $('#crash-out');
    if (out && seq === _crashOutSeq) out.textContent = r.output || JSON.stringify(r);
  } catch (e) {
    const out = $('#crash-out');
    if (out && seq === _crashOutSeq) out.textContent = '错误: ' + e.message;
  } finally {
    _crashActionPending = false;
    reloadModuleAfter('crash', 1500);
  }
};

window.crashSubCopyUrl = (name) => {
  const url = (window._crashSubs || {})[name];
  if (!url) return;
  copyText(url).then(ok => toast(ok ? `✓ 已复制 ${name} 的 URL` : '复制失败（浏览器限制）', ok ? 'ok' : 'err'));
};

let crashSyncPending = false;
async function refreshCrashProviderStatus(ver) {
  const el = $('#crash-provider-status');
  if (!el) return;
  try {
    const data = await api('crash_proxy_get', { path: '/providers/proxies' });
    if (ver !== currentModuleVer()) return;
    if (!data.providers) throw new Error('内核未返回订阅列表');
    const entries = Object.entries(data.providers);
    const online = entries.filter(([, p]) => p.vehicleType === 'HTTP').map(([n]) => n);
    const local = entries.filter(([, p]) => p.vehicleType === 'File').map(([n]) => n);
    const saved = Object.keys(window._crashSubs || {});
    const missing = saved.filter(n => !online.includes(n));
    const extra = online.filter(n => !saved.includes(n));
    el.textContent = [missing.length || extra.length ? '订阅名称尚未对齐' : `已对齐 ${online.length} 个在线订阅名称`,
      missing.length && '待加载 ' + missing.join('、'), extra.length && '内核多出 ' + extra.join('、'),
      local.length && '本地文件 ' + local.join('、')].filter(Boolean).join(' · ');
  } catch (e) { if (ver === currentModuleVer()) el.textContent = '读取内核订阅失败：' + e.message; }
}

window.crashSubAdd = async () => {
  const name = $('#sub-name').value.trim();
  const url = $('#sub-url').value.trim();
  if (!name || !url) { toast('名称和 URL 都要填', 'err'); return; }
  if (!(url.startsWith('http://') || url.startsWith('https://'))) { toast('URL 必须以 http(s):// 开头', 'err'); return; }
  const r = await api('crash_sub_add', { name, url });
  if (r.ok) {
    crashSyncPending = true;
    toast(`已保存 ${r.name}，正在同步`, 'ok');
    loadModule('crash');
  } else {
    toast('错误: ' + r.error, 'err');
  }
};

window.crashSubDel = async (name) => {
  if (!confirm(`删除订阅 "${name}"？`)) return;
  const r = await api('crash_sub_del', { name });
  toast(r.ok ? `已从订阅清单移除 ${name}，正在同步` : ('错误: ' + r.error), r.ok ? 'ok' : 'err');
  if (r.ok) { crashSyncPending = true; loadModule('crash'); }
};

window.crashSubUpdate = async () => {
  const r = await api('crash_sub_update');
  toast(r.ok ? '后台同步已开始，请查看更新日志' : ('错误: ' + r.error), r.ok ? 'ok' : 'err');
  if (r.ok) { crashSyncPending = true; crashSubUpdateLog(true); }
};

window.crashSubUpdateLog = async (follow = false) => {
  const ver = currentModuleVer();
  const out = $('#crash-sub-log');
  if (!out) return;
  out.classList.remove('hidden');
  out.textContent = '加载…';
  try {
    const r = await api('crash_sub_update_log');
    if (ver !== currentModuleVer()) return;
    out.textContent = r.log || '(无)';
    if (follow && r.running) {
      setTimeout(() => { if (ver === currentModuleVer()) crashSubUpdateLog(true); }, 2500);
    } else if (follow) {
      crashSyncPending = false;
      refreshCrashProviderStatus(ver);
      const parsed = await api('crash_proxy_get', { path: '/proxies' }).catch(() => null);
      if (parsed && ver === currentModuleVer()) renderCrashProxiesFromRaw(parsed);
    }
  } catch (e) {
    out.textContent = '加载失败：' + e.message;
  }
};

window.crashRulesetSet = async () => {
  const file = $('#ruleset-select').value;
  if (!file) return;
  if (!confirm(`应用规则集 "${file}"？\n\n会自动重启 ShellCrash。`)) return;
  const r = await api('crash_ruleset_set', { file });
  if (!r.ok) { toast('错误: ' + r.error, 'err'); return; }
  toast('✓ 规则集已设置，重启中...', 'ok');
  await api('crash_action', { act: 'restart' });
  reloadModuleAfter('crash', 2000);
};

function renderCrashProxiesFromRaw(parsed) {
  if (parsed && parsed.ok === false) { renderCrashProxies(parsed); return; }
  const groups = [];
  const SWITCHABLE = new Set(['Selector', 'Fallback', 'URLTest', 'LoadBalance', 'Smart']);
  if (parsed && parsed.proxies) {
    for (const [name, p] of Object.entries(parsed.proxies)) {
      if (p && SWITCHABLE.has(p.type)) {
        groups.push({
          name,
          type: p.type,
          now: p.now || '',
          all: Array.isArray(p.all) ? p.all : []
        });
      }
    }
  }
  renderCrashProxies({ groups });
}

function renderCrashProxies(proxies) {
  const el = $('#crash-proxies');
  if (!el) return;
  if (proxies && proxies.ok === false) {
    el.innerHTML = `<h2>🌐 节点 / 代理组</h2>
      <div class="card"><span class="hint danger">无法连接 Clash API（${escapeHtml(proxies.error || '未知')}）— 确认 ShellCrash 内核已启动</span></div>`;
    return;
  }
  const groups = (proxies && proxies.groups) || [];
  if (!groups.length) {
    el.innerHTML = `<h2>🌐 节点 / 代理组</h2>
      <div class="card"><span class="muted">无 Selector / Fallback / URLTest 类代理组</span></div>`;
    return;
  }
  el.innerHTML = `
    <h2>🌐 节点 / 代理组 <span class="muted small">${groups.length} 组 · 点节点切换 · 🔍 单节点测速</span></h2>
    <div class="card">
      ${groups.map((g, gi) => {
        const isSelector = g.type === 'Selector';
        const nodes = (g.all || []).map(n => typeof n === 'string' ? n : String(n));
        return `<div class="row" style="flex-direction:column;align-items:stretch;gap:6px;margin-bottom:14px;${gi<groups.length-1?'border-bottom:1px solid var(--border);padding-bottom:14px':''}">
          <div class="row" style="gap:8px;align-items:center">
            <strong>${escapeHtml(g.name)}</strong>
            <span class="tag small ${isSelector?'ok':''}">${escapeHtml(g.type)}</span>
            <span class="muted small">当前: <code>${escapeHtml(g.now || '?')}</code></span>
            <span class="muted small" style="margin-left:auto">${nodes.length} 节点</span>
          </div>
          <div class="row" style="flex-wrap:wrap;gap:4px">
            ${nodes.map(n => `<span class="chip ${n === g.now ? 'active' : ''}"
              data-group="${escapeHtml(g.name)}"
              data-node="${escapeHtml(n)}"
              style="cursor:${isSelector?'pointer':'default'};font-size:12px"
              title="${isSelector ? '点击切到此节点' : '只读 — Fallback/URLTest 自动选'}"
              ${isSelector ? 'onclick="crashProxySelect(this.dataset.group, this.dataset.node)"' : ''}>${escapeHtml(n)} <button class="ghost icon-only small" style="padding:0 2px;margin-left:2px" data-pingnode="${escapeHtml(n)}" onclick="event.stopPropagation();crashProxyDelay(this.dataset.pingnode, this)">🔍</button></span>`).join('')}
          </div>
        </div>`;
      }).join('')}
    </div>
  `;
}

window.crashProxySelect = async (group, node) => {
  if (window._crashProxyPending) { toast('请等待上次切换完成…', 'warn'); return; }
  window._crashProxyPending = true;
  try {
    const r = await api('crash_proxy_select', { group, node });
    if (!r.ok) { toast('切换失败: ' + (r.error || '?'), 'err'); return; }
    toast(`✓ ${group} → ${node}`, 'ok');
    const parsed = await api('crash_proxy_get', { path: '/proxies' });
    renderCrashProxiesFromRaw(parsed);
  } catch (e) { toast('错误: ' + e.message, 'err'); }
  finally { window._crashProxyPending = false; }
};

window.crashProxyDelay = async (node, btn) => {
  if (!btn) return;
  btn.innerHTML = '⏳';
  btn.disabled = true;
  try {
    const r = await api('crash_proxy_delay', { node });
    if (r.ok && r.delay_ms != null) {
      const d = parseInt(r.delay_ms, 10);
      const cls = d < 150 ? 'ok' : d < 400 ? 'warn' : 'bad';
      btn.outerHTML = `<span class="tag small ${cls}" title="测速 OK">${d}ms</span>`;
    } else {
      btn.outerHTML = `<span class="tag small bad" title="${escapeHtml(r.error || '失败')}">✗</span>`;
    }
  } catch (e) {
    btn.outerHTML = `<span class="tag small bad" title="${escapeHtml(e.message)}">✗</span>`;
  }
};

window.crashViewCfg = async () => {
  const reveal = confirm('查看完整 cfg？\n\n【确定】= 含 mi_autoSSH_pwd / 订阅 token 明文（敏感）\n【取消】= 仅脱敏版');
  const seq = ++_crashOutSeq;
  const r = await api('crash_view_cfg', reveal ? { reveal: 'YES_SHOW_SECRETS' } : {});
  if (seq !== _crashOutSeq) return;
  const out = $('#crash-out');
  if (!out) return;
  out.classList.remove('hidden');
  out.textContent = (r.redacted ? '⚠️ 密码/token 已脱敏\n\n' : '') + (r.conf || '(空)');
};

// ============ 模块: 小米中枢网关 Tier-2 runc 拆包省资源 ============
MODULES.mihub = async () => {
  const ver = currentModuleVer();
  const d = await api('mihub_status');
  if (ver !== currentModuleVer()) return;

  const modeMap = {
    runc: { cls: 'green', text: '🚀 runc 拆包模式', sub: '0 MB Docker 守护开销 · tmpfs 零磨损' },
    docker: { cls: 'orange', text: '🐳 原厂 Docker 模式', sub: 'dockerd + containerd 常驻内存中' },
    stopped: { cls: 'red', text: '○ 中枢未运行', sub: d.bound ? '已绑定，等待启动' : '未绑定中枢网关' },
    unsupported: { cls: '', text: '不支持或未启用', sub: '未检测到 /data/docker/runc 或 mi_docker' },
  };
  const m = modeMap[d.mode] || modeMap.stopped;
  const dkMb = (((d.dockerd_rss_kb || 0) + (d.containerd_rss_kb || 0)) / 1024).toFixed(1);
  const geekHref = d.nginx_mihub
    ? '/mihub/'
    : ('http://' + (d.active_ip && d.active_ip !== '127.0.0.1' ? d.active_ip : location.hostname) + ':8086/');

  $('#content').innerHTML = `
    <h1>🏠 小米中枢拆包（Tier-2 runc 省资源）
      <span class="right">
        <button class="ghost icon-only" onclick="loadModule('mihub')" title="刷新">↻</button>
      </span>
    </h1>
    <div class="hint">
      将小米内置 <code>miot_central</code> 中枢容器从臃肿的 <code>dockerd + containerd</code> 中拆包出来，直接通过轻量 <code>/data/docker/runc</code> + 内存 <code>tmpfs overlayfs</code> 运行：节省约 50~70 MB 常驻内存、消除闪存写入磨损，同时保留原厂 OTA 自动触发兼容与失败自动回滚保护。
    </div>

    <div class="grid">
      <div class="stat ${m.cls}">
        <div class="label">当前模式</div>
        <div class="value" style="font-size:16px">${m.text}</div>
        <div class="sub">${m.sub}</div>
      </div>
      <div class="stat ${d.dockerd_running || d.containerd_running ? 'orange' : 'green'}">
        <div class="label">Docker 守护进程内存</div>
        <div class="value">${(d.dockerd_running || d.containerd_running) ? dkMb + ' MB' : '0 MB'}</div>
        <div class="sub">dockerd: ${d.dockerd_running ? '运行' : '已卸载'} · containerd: ${d.containerd_running ? '运行' : '已卸载'}</div>
      </div>
      <div class="stat">
        <div class="label">中枢角色</div>
        <div class="value" style="font-size:16px">${d.role === 'primary' ? '主中枢' : '从节点 / 备中枢'}</div>
        <div class="sub">极客版入口: ${escapeHtml(d.active_ip || '127.0.0.1')}:8086</div>
      </div>
      <div class="stat">
        <div class="label">RootFS 镜像版本</div>
        <div class="value" style="font-size:15px">${escapeHtml(d.version || 'unknown')}</div>
        <div class="sub">${d.rootfs_ready ? '已导出到只读目录' : '尚未导出（启用拆包时自动导出）'}</div>
      </div>
    </div>

    <h2>🔍 环境与挂载自检</h2>
    <div class="card">
      <table class="status-table">
        <tr><td>硬件/固件支持（runc / mi_docker）</td><td><span class="tag ${d.supported ? 'ok' : 'bad'}">${d.supported ? '✓ 支持' : '✗ 不支持'}</span></td></tr>
        <tr><td>米家已绑定中枢网关（miio_ot.ot.bound）</td><td><span class="tag ${d.bound ? 'ok' : 'warn'}">${d.bound ? '✓ 已绑定' : '未绑定'}</span></td></tr>
        <tr><td>拆包管理脚本（central-runc.sh）</td><td><span class="tag ${d.scripts_installed ? 'ok' : 'bad'}">${d.scripts_installed ? '✓ 已部署' : '✗ 未部署'}</span></td></tr>
        <tr><td>OTA & 看门狗 Hook 绑定挂载</td><td><span class="tag ${d.hooks_mounted ? 'ok' : ''}">${d.hooks_mounted ? '✓ 已挂载' : '未挂载'}</span></td></tr>
        <tr><td>开机自愈（/data/auto_start.sh）</td><td><span class="tag ${d.boot_hook ? 'ok' : ''}">${d.boot_hook ? '✓ 已注册' : '未注册'}</span></td></tr>
      </table>
    </div>

    <h2>🎮 操作控制</h2>
    <div class="card">
      <div class="row" style="gap:10px;flex-wrap:wrap">
        <button class="green" onclick="mihubAction('enable')">🚀 启用拆包省资源 (runc)</button>
        <button class="warn" onclick="mihubAction('restart')">🔄 重启中枢</button>
        <button class="ghost" onclick="mihubAction('sync_rootfs')">📦 从 Docker 同步最新镜像</button>
        <button class="red" onclick="mihubAction('rollback')">↩️ 一键回滚原厂 Docker</button>
        <a class="btn ghost" href="${escapeHtml(geekHref)}" target="_blank" rel="noopener" style="margin-left:auto">🏠 打开中枢极客版</a>
      </div>
      <div class="row" style="margin-top:10px;gap:8px">
        <button class="ghost small" onclick="mihubPollLog(false)">📋 查看操作日志</button>
      </div>
      <pre id="mihub-log" class="hidden" style="margin-top:10px;max-height:260px;font-size:12px"></pre>
    </div>
  `;

  const ml = await api('mihub_action_log').catch(() => ({}));
  if (ver === currentModuleVer() && ml.running) mihubPollLog(true);
};

window.mihubAction = async (act) => {
  const tips = {
    enable: '切换到 runc 拆包模式：若未导出 rootfs 将临时拉起 docker 导出后卸载 dockerd + containerd，全程约 15~40s。',
    rollback: '回滚到小米原厂 mi_docker 模式（重启或禁用拆包）。',
    restart: '重启 runc miot_central 容器。',
    sync_rootfs: '从当前 Docker 镜像重新导出 rootfs（需 dockerd 处于运行状态）。',
  };
  if (!confirm(`确认执行 [${act}]？\n\n${tips[act] || ''}`)) return;
  const r = await api('mihub_action', { act });
  if (!r.ok) { toast('失败: ' + (r.error || '?'), 'err'); return; }
  toast('✓ ' + (r.msg || '操作已发起'), 'ok');
  mihubPollLog(true);
};

window.mihubPollLog = async (follow = false) => {
  const ver = currentModuleVer();
  const out = $('#mihub-log');
  if (!out) return;
  out.classList.remove('hidden');
  try {
    const r = await api('mihub_action_log');
    if (ver !== currentModuleVer()) return;
    out.textContent = r.log || '(暂无日志)';
    if (follow && r.running) {
      setTimeout(() => { if (ver === currentModuleVer()) mihubPollLog(true); }, 2000);
    } else if (follow) {
      toast('✓ 中枢操作完成', 'ok');
      reloadModuleAfter('mihub', 1000);
    }
  } catch (e) {
    out.textContent = '日志拉取失败：' + e.message;
  }
};

// ============ 模块: 日志 ============
MODULES.logs = async () => {
  $('#content').innerHTML = `
    <h1>📋 日志</h1>
    <div class="card">
      <div class="row" style="margin-bottom:10px">
        <select id="log-src">
          <option value="messages">📜 系统日志 (/tmp/messages)</option>
          <option value="syslog">内核日志 (dmesg)</option>
          <option value="mwan3">mwan3 分流</option>
          <option value="pppoe">PPPoE / PPP</option>
          <option value="wg">WireGuard</option>
          <option value="ddns">🌍 DDNS 更新日志</option>
          <option value="panel-err">📋 面板错误日志 (cron)</option>
          <option value="panel-alert">🚨 面板告警原始流</option>
        </select>
        <input id="log-grep" placeholder="过滤关键字（可选）" style="flex:1">
        <button class="green" onclick="logsLoad()">🔍 查看</button>
        <label class="row" style="gap:4px;cursor:pointer">
          <input type="checkbox" id="log-stream" onchange="logsToggleStream()">
          <span class="small">实时刷新（3s）</span>
        </label>
      </div>
      <pre id="log-out" style="max-height:60vh; min-height:300px">点击「查看」加载日志…</pre>
    </div>
  `;
};
window.logsLoad = async () => {
  const src = $('#log-src').value;
  const grep = $('#log-grep').value;
  const out = $('#log-out');
  if (!out) return;
  if (!out.textContent || out.textContent.startsWith('点击')) out.textContent = '加载中...';
  // R167: 切源/改过滤竞态 — 本函数被 3s 流式 poller 帧与【查看】按钮两路并发
  // 调用，HTTP 响应可乱序返回：旧日志源的慢响应会把刚渲染好的新源内容整块
  // 覆盖（下拉框选着 mwan3、<pre> 里却是 syslog），流式关闭时更是无下一帧
  // 自愈，错误内容一直挂着（node 提取真函数乱序复现）。src/grep 是进函数时
  // 的快照，返回后与当前选择不一致即丢弃本帧（trafficDrawChart R166 同思想）；
  // 失败分支同守卫 — 旧源的超时/失败不该冒充当前源报错，更不该把健康的
  // 新源流式给关掉
  // R295: 模块重入守卫（R294 procsReload 同族漏网）— stale() 拿**当前 DOM**
  // 的下拉/过滤值比对，logs→logs 重入（nav 再点 / R 键）后新实例是默认值
  // syslog + 空过滤：旧实例恰为默认参数的在飞请求比对恒「不陈旧」，其 15s
  // 超时 catch 会把新实例刚勾上的流式 checkbox 关掉 + Poller.stop 杀死新
  // poller（out 是旧分离节点写了无害，checkbox 却是按同名 ID 重查的新元素）。
  // 同实例内流式 3s 帧 ver 恒等不受影响
  const mver = currentModuleVer();
  const stale = () => src !== ($('#log-src')?.value) || grep !== ($('#log-grep')?.value);
  try {
    const r = await api('logs', { src, grep });
    if (mver !== currentModuleVer()) return;
    if (stale()) return;
    if (out) {
      const next = r.log || '(无内容)';
      // 无变化短路：流式 3s 轮询时 dmesg 大多数 tick 是原文，
      // 不重设 textContent 就不触发 200 行 <pre> 的重排/重绘
      if (out.textContent !== next) {
        const wasAtBottom = out.scrollHeight - out.scrollTop - out.clientHeight < 30;
        const isStream = $('#log-stream')?.checked;
        out.textContent = next;
        if (wasAtBottom || isStream) out.scrollTop = out.scrollHeight;
      }
    }
  } catch (e) {
    if (mver !== currentModuleVer()) return;   // R295: 旧实例超时不得关新实例流式
    if (stale()) return;
    // 真实失败要告诉用户，并自动停掉流式（防它在背后无声循环 401）
    if (out) out.textContent = '加载失败：' + e.message + '\n\n(stream 模式已自动关闭)';
    const cb = $('#log-stream');
    if (cb && cb.checked) { cb.checked = false; Poller.stop('logs-stream'); }
  }
};
window.logsToggleStream = () => {
  const cb = $('#log-stream');
  if (cb && cb.checked) {
    // 返回 Promise 给 Poller 的再入锁 — 日志请求慢于 3s 时不再叠加并发
    Poller.start('logs-stream', () => { if ($('#log-out')) return logsLoad(); Poller.stop('logs-stream'); }, 3000);
  } else {
    Poller.stop('logs-stream');
  }
};

// ============ 模块: 流量审计（防盗用）============
let trafficState = { lastSnap: null, lastRates: null, rateCardsBuilt: false, history: [], lastChartAt: 0 };

// innerHTML 无操作短路：相同字符串不写，避免每 3 秒视觉闪烁
function setHTMLIfChanged(el, html) {
  if (!el) return;
  if (el._lastHTML === html) return;
  el._lastHTML = html;
  el.innerHTML = html;
}

MODULES.traffic = async () => {
  const ver = currentModuleVer();
  $('#content').innerHTML = `
    <h1>📈 流量审计 <span class="right">
      <button class="ghost icon-only" onclick="loadModule('traffic')" title="刷新">↻</button>
    </span></h1>
    <div class="hint">实时监控双 WAN 上下行 + 设备级连接数 + 异常告警，防止设备被盗用流量。</div>

    <h2>📡 接口实时速率</h2>
    <div id="traffic-rate"><div class="loading"><span class="spinner"></span>采样中...</div></div>

    <h2>📈 历史曲线 <span class="muted small">采样间隔 3s · 最多 1 小时</span></h2>
    <div class="card">
      <div class="row" style="margin-bottom:8px">
        <span class="small">接口:</span>
        <div class="btn-group" id="traffic-iface-switch">
          <button class="active" data-iface="pppoe-wan">WAN1</button>
          <button data-iface="pppoe-wan_2">WAN2</button>
          <button data-iface="wg0">wg0</button>
          <button data-iface="br-lan">br-lan</button>
        </div>
        <span style="margin-left:auto" class="small">显示:</span>
        <div class="btn-group" id="traffic-range-switch">
          <button class="active" data-range="60">1 分钟</button>
          <button data-range="300">5 分钟</button>
          <button data-range="900">15 分钟</button>
          <button data-range="3600">1 小时</button>
        </div>
      </div>
      <div id="traffic-chart" style="position:relative;height:220px;background:var(--bg);border-radius:6px"></div>
    </div>

    <h2>⚠️ 异常告警 <button class="ghost small" style="margin-left:8px" onclick="trafficShowAlertHistory()">📜 历史</button></h2>
    <div id="traffic-alerts" class="card"><span class="muted">检查中...</span></div>
    <div id="alert-history" class="card hidden"></div>

    <h2>📱 设备连接 TOP 20</h2>
    <div id="traffic-devs" class="card"><span class="muted">加载中...</span></div>

    <h2>🔌 目的端口 TOP 15</h2>
    <div id="traffic-ports" class="card"><span class="muted">加载中...</span></div>
  `;

  trafficState.currentIface = 'pppoe-wan';
  trafficState.range = 60;
  // 模块重入：重置 DOM 缓存（旧节点已销毁，缓存的 _lastHTML 也失效）
  trafficState.rateCardsBuilt = false;
  trafficState.lastSnap = null;
  trafficState.lastRates = null;
  trafficState.lastChartAt = 0;
  // 接口切换
  $$('#traffic-iface-switch button').forEach(b => {
    b.onclick = () => {
      $$('#traffic-iface-switch button').forEach(x => x.classList.remove('active'));
      b.classList.add('active');
      trafficState.currentIface = b.dataset.iface;
      trafficDrawChart();
    };
  });
  // 时间范围切换
  $$('#traffic-range-switch button').forEach(b => {
    b.onclick = () => {
      $$('#traffic-range-switch button').forEach(x => x.classList.remove('active'));
      b.classList.add('active');
      trafficState.range = parseInt(b.dataset.range);
      trafficDrawChart();
    };
  });
  // 启动定时刷新（每 3 秒，Poller 自动 Page-Visibility 暂停 + 立刻首帧）
  // moduleVer 守卫：await 期间用户切走了不再启动 poller
  if (currentModuleVer() === ver) Poller.start('traffic-load', () => {
    // 返回 Promise 给 Poller 的再入锁 — 上一轮 4 个 API 没回来前跳过本轮 tick
    const jobs = [trafficLoad()];
    const now = Date.now();
    if (!trafficState.lastChartAt || now - trafficState.lastChartAt > 6000) {
      trafficState.lastChartAt = now;
      jobs.push(trafficDrawChart());
    }
    return Promise.all(jobs);
  }, 3000);
};

async function trafficDrawChart() {
  const iface = trafficState.currentIface || 'pppoe-wan';
  const range = trafficState.range || 60;
  const el = $('#traffic-chart');
  if (!el) return;
  try {
    const r = await api('traffic_history', { iface });
    // R166: await 期间用户切了接口/时间范围 — 本函数被 6s poller 帧和接口/
    // range 按钮两路并发调用，HTTP 响应可乱序返回（不同 keep-alive 连接 +
    // CGI 调度），旧接口的慢响应会把刚渲染好的新接口曲线整块覆盖：按钮
    // 高亮 wg0、曲线却是 WAN1 的数据，且一直挂到下一个 6s 帧才自愈
    // （node 提取真函数乱序复现）。参数是进函数时的快照，返回后与当前
    // 选择不一致即丢弃本帧 — 最新调用自然携带正确参数完成渲染
    if (iface !== (trafficState.currentIface || 'pppoe-wan') || range !== (trafficState.range || 60)) return;
    let pts = r.points || [];
    if (pts.length < 2) { el.innerHTML = '<div class="loading">收集数据中（需要至少 2 个采样点）...</div>'; return; }
    // 时间范围过滤
    const cutoff = Math.floor(Date.now()/1000) - range;
    pts = pts.filter(p => p.ts >= cutoff);
    if (pts.length < 2) { el.innerHTML = '<div class="loading">该时间范围数据不足，等收集中...</div>'; return; }
    // SVG 折线图
    const W = el.clientWidth || 800, H = 200;
    const padL = 50, padR = 12, padT = 12, padB = 24;
    const innerW = W - padL - padR, innerH = H - padT - padB;
    const maxRate = Math.max(...pts.flatMap(p => [p.rx_bps, p.tx_bps]), 1);
    const minTs = pts[0].ts, maxTs = pts[pts.length-1].ts;
    const spanTs = Math.max(maxTs - minTs, 1);
    const x = (ts) => padL + (ts - minTs) / spanTs * innerW;
    const y = (v) => padT + innerH - (v / maxRate) * innerH;
    const path = (key) => 'M ' + pts.map(p => `${x(p.ts).toFixed(0)},${y(p[key]).toFixed(0)}`).join(' L ');
    // 速率 ticks (4 等分)
    const ticks = [0, .25, .5, .75, 1].map(f => {
      const v = maxRate * f;
      return `<line x1="${padL}" y1="${y(v)}" x2="${W-padR}" y2="${y(v)}" style="stroke:var(--border)" stroke-dasharray="2 4"/>
              <text x="${padL-6}" y="${y(v)+3}" style="fill:var(--text-3)" font-size="10" text-anchor="end">${fmtRate(v)}</text>`;
    }).join('');
    // 计算 max/avg/p95 显示
    const rxArr = pts.map(p => p.rx_bps);
    const txArr = pts.map(p => p.tx_bps);
    const avg = arr => arr.reduce((a, b) => a + b, 0) / arr.length;
    const p95 = arr => arr.slice().sort((a, b) => a - b)[Math.floor(arr.length * 0.95)];

    // hover 点：每 ~5% 取一个数据点做交互
    const hoverPts = pts.filter((_, i) => i % Math.max(1, Math.floor(pts.length / 30)) === 0);
    const hoverCircles = hoverPts.map(p => `
      <circle cx="${x(p.ts).toFixed(0)}" cy="${y(p.rx_bps).toFixed(0)}" r="6" fill="transparent"
        onmouseover="this.setAttribute('r','3');this.style.fill='var(--green)';this.parentElement.querySelector('.hover-tip').setAttribute('opacity','1');this.parentElement.querySelector('.hover-text').textContent='${new Date(p.ts*1000).toLocaleTimeString()} ↓${fmtRate(p.rx_bps)} ↑${fmtRate(p.tx_bps)}'"
        onmouseout="this.setAttribute('r','6');this.style.fill='transparent';this.parentElement.querySelector('.hover-tip').setAttribute('opacity','0')"></circle>
    `).join('');

    // R256: 全部颜色走 CSS 变量（style 内联，presentation attribute 不吃 var()）。
    // 旧硬编码是 R76 亮暗主题前的暗色调：亮色主题下曲线 #4ade80/#2dd4bf 白卡上
    // 仅 1.7:1/1.9:1、hover 读数 #e2e8f0 仅 1.24:1 不可读、网格/图例框全是暗值
    el.innerHTML = `<svg width="100%" height="${H}" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">
      ${ticks}
      <path d="${path('rx_bps')} L ${x(pts[pts.length-1].ts).toFixed(0)},${H-padB} L ${x(pts[0].ts).toFixed(0)},${H-padB} Z" style="fill:var(--green-bg)" stroke="none"/>
      <path d="${path('tx_bps')} L ${x(pts[pts.length-1].ts).toFixed(0)},${H-padB} L ${x(pts[0].ts).toFixed(0)},${H-padB} Z" style="fill:var(--accent-bg)" stroke="none"/>
      <path d="${path('rx_bps')}" fill="none" style="stroke:var(--green)" stroke-width="1.5"/>
      <path d="${path('tx_bps')}" fill="none" style="stroke:var(--accent)" stroke-width="1.5"/>
      ${hoverCircles}
      <g class="hover-tip" opacity="0" pointer-events="none">
        <text class="hover-text" x="${W/2}" y="14" style="fill:var(--text)" font-size="11" text-anchor="middle"></text>
      </g>
      <text x="${padL}" y="${H-6}" style="fill:var(--text-3)" font-size="10">${new Date(minTs*1000).toLocaleTimeString()}</text>
      <text x="${W-padR}" y="${H-6}" style="fill:var(--text-3)" font-size="10" text-anchor="end">${new Date(maxTs*1000).toLocaleTimeString()}</text>
      <g transform="translate(${W-230},${padT+4})">
        <rect width="220" height="60" rx="4" style="fill:var(--bg-3);stroke:var(--border)"/>
        <circle cx="14" cy="13" r="4" style="fill:var(--green)"/>
        <text x="24" y="17" style="fill:var(--text)" font-size="11">下行 avg ${fmtRate(avg(rxArr))} · p95 ${fmtRate(p95(rxArr))}</text>
        <circle cx="14" cy="27" r="4" style="fill:var(--accent)"/>
        <text x="24" y="31" style="fill:var(--text)" font-size="11">上行 avg ${fmtRate(avg(txArr))} · p95 ${fmtRate(p95(txArr))}</text>
        <text x="14" y="48" style="fill:var(--text-3)" font-size="10">${pts.length} 个数据点</text>
      </g>
    </svg>`;
  } catch (e) {
    el.innerHTML = '<div class="hint danger">曲线加载失败：' + escapeHtml(e.message) + '</div>';
  }
}

async function trafficLoad() {
  if (!$('#traffic-rate')) return;
  try {
    const [snap, alerts, devs, ports] = await Promise.all([
      api('traffic_snapshot', { record: '1' }),
      api('traffic_alerts'),
      api('traffic_by_device'),
      api('traffic_top_ports')
    ]);

    // 速率计算（跟上次快照对比）
    // dt=0（同秒两次采样）时保留上次 rates，避免回到 loading 状态
    let rates = trafficState.lastRates || {};
    if (trafficState.lastSnap) {
      const dt = snap.ts - trafficState.lastSnap.ts;
      // R216: 采样会话断裂守卫 — updateDashRate 的 R215 同族，traffic 页漏网
      // （R215 全页扫记「仅 updateDashRate 持跨帧基线做除法」，本函数的
      // trafficState.lastSnap 正是第二处）。隐藏页只 Poller.pauseAll 不清
      // trafficState，回前台 catch-up 帧 dt = 整段隐藏时长：① 该帧速率
      // = (cur-prev)/dt 是跨任意久摊薄的平均值，挂在「接口实时速率」标题下
      // 冒充实时值 3s；② 它还写进 lastRates，若下一帧 dt=0 会被「保留上次
      // rates」路径二次复活；③ 掉线→重连整段发生在隐藏期时计数器重置的负
      // delta 被 Math.max 钳成 0，断线期被无声桥接成「↓0·↑0」。在场稳态
      // dt≈3，busy-lock 跳帧 + 15s 超时最长合法间隙 ~20s ⇒ dt>30 只能是
      // 隐藏页/系统睡眠/采样长中断（与 R215 同阈值同义）：清 lastRates、
      // 卡片文案回「采样中...」（与进入首帧同源），本帧只重建基线不显摊薄
      // 值，下一帧（3s 后）起恢复真实采样。在场路径 dt≤30 逐字节不变
      if (dt > 30) {
        trafficState.lastRates = null;
        rates = {};
        const rr = $('#traffic-rate');
        if (rr) for (const el of rr.querySelectorAll('.rate-txt')) {
          if (el.textContent !== '采样中...') el.textContent = '采样中...';
        }
      } else if (dt > 0) {
        rates = {};
        for (const cur of snap.ifaces) {
          const prev = trafficState.lastSnap.ifaces.find(x => x.name === cur.name);
          if (prev) {
            const rxRate = Math.max(0, (cur.rx - prev.rx) / dt);
            const txRate = Math.max(0, (cur.tx - prev.tx) / dt);
            rates[cur.name] = { rx: rxRate, tx: txRate, totalRx: cur.rx, totalTx: cur.tx };
          }
        }
        trafficState.lastRates = rates;
      }
    }
    trafficState.lastSnap = snap;

    // 渲染速率：DOM 建好后只更新 text，不重写 innerHTML（防 3s 闪烁）
    const rateRoot = $('#traffic-rate');
    if (Object.keys(rates).length) {
      // R212: 重建触发从「卡数不等」改成员签名（renderDevsTable/renderPortsTable
      // 同款 set-sig，本站点是全页唯一按 count 判的）— 等数换员（跨 poll 间隙
      // 一掉一升：双 WAN failover 风暴恰好如此，Page Visibility 暂停更把间隙
      // 拉到任意长）时 3===3 永不重建：掉线接口的卡冻结在最后一帧「↓x·↑y」
      // 活线假象（R209–R211 掉线渲染伪像族，traffic 页速率卡漏网），而真正
      // 承载 failover 后全部流量的新接口整个无卡。成员不变时 sig 恒等 ⇒
      // 在线路径重建频率与输出逐字节不变
      const ifaceSig = snap.ifaces.map(i => i.name).slice().sort().join('|');
      if (!trafficState.rateCardsBuilt || rateRoot._sig !== ifaceSig) {
        rateRoot._sig = ifaceSig;
        rateRoot.innerHTML = `<div class="grid">${
          snap.ifaces.map(i => `<div class="stat" data-iface="${i.name}">
            <div class="label">${i.name}</div>
            <div class="value" style="font-size:16px"><span class="rate-txt">-</span></div>
            <div class="sub">累计 <span class="total-txt">-</span></div>
          </div>`).join('')
        }</div>`;
        trafficState.rateCardsBuilt = true;
      }
      for (const i of snap.ifaces) {
        const r = rates[i.name] || { rx: 0, tx: 0, totalRx: i.rx, totalTx: i.tx };
        const card = rateRoot.querySelector(`.stat[data-iface="${i.name}"]`);
        if (!card) continue;
        const rateEl = card.querySelector('.rate-txt');
        const totEl  = card.querySelector('.total-txt');
        const rateStr = `↓ ${fmtRate(r.rx)} · ↑ ${fmtRate(r.tx)}`;
        const totStr  = `↓${fmtBytes(r.totalRx)} · ↑${fmtBytes(r.totalTx)}`;
        if (rateEl.textContent !== rateStr) rateEl.textContent = rateStr;
        if (totEl.textContent  !== totStr)  totEl.textContent  = totStr;
      }
    } else if (!trafficState.rateCardsBuilt) {
      // 真·首次：第一帧没 lastSnap，显示 loading（只此一次）
      setHTMLIfChanged(rateRoot, '<div class="loading"><span class="spinner"></span>首次采样（3 秒后显示速率）...</div>');
    }

    // 告警
    const alertHTML = alerts.alerts.length
      ? `<div class="hint danger">${alerts.alerts.map(a => `🚨 ${escapeHtml(a.msg)}`).join('<br>')}</div>
         <p class="small muted" style="margin-top:8px">阈值：连接数 > ${alerts.threshold.conn} 触发告警（去"参数调整"修改）</p>`
      : `<span class="tag ok"><span class="dot"></span>无告警 · 一切正常</span>
         <span class="small muted" style="margin-left:12px">阈值: ${alerts.threshold.conn} 连接 / ${alerts.threshold.mbps} Mbps</span>`;
    setHTMLIfChanged($('#traffic-alerts'), alertHTML);

    // 设备表（行结构 build 一次 + 数值用 textContent 增量更新 → 防 3s 闪烁）
    // 点击行展开「这台设备在跟谁通信」详情
    renderDevsTable(devs.devices);

    // 端口表（同理）
    renderPortsTable(ports.ports);
  } catch (e) {
    // 瞬时失败静默跳过本帧，Poller 3s 后重试（与 updateDashRate 口径一致；
    // 原 clearInterval(trafficState.timer) 是 setInterval 遗留死代码）
  }
}

// ---------- 设备表稳定增量渲染（防闪 + 支持点击展开看去向）----------
function renderDevsTable(devices) {
  const root = $('#traffic-devs');
  if (!root) return;
  if (!devices || !devices.length) { setHTMLIfChanged(root, '<span class="muted">无数据</span>'); return; }

  // 用 ip 集合（排序后）当主键判断结构是否变 — 只关心"有谁"，不关心"谁排第几"
  // 原来用 ordered list 当 sig，bytes 一变 → 名次变 → sig 变 → rebuild → 展开行被销毁
  // 现在改成 sorted set sig：bytes 变名次变都不 rebuild，展开行得以保留
  const sig = devices.map(d => d.ip).slice().sort().join('|');
  if (root._sig !== sig) {
    root._sig = sig;
    root.innerHTML = `
      <table>
        <thead><tr><th>IP</th><th>MAC</th><th>主机名</th><th class="actions">连接数</th><th class="actions">累计字节</th><th class="actions">操作</th></tr></thead>
        <tbody>
          ${devices.map(d => {
            const rowId = 'dev-' + d.ip.replace(/\./g, '_');
            return `<tr id="${rowId}" style="cursor:pointer">
              <td><code>${escapeHtml(d.ip)}</code></td>
              <td><code class="small dev-mac">${escapeHtml(d.mac || '-')}</code></td>
              <td class="dev-host">${d.hostname ? escapeHtml(d.hostname) : '<span class="muted">-</span>'}</td>
              <td class="actions"><strong class="dev-conn">${Number(d.connections)||0}</strong></td>
              <td class="actions dev-bytes">${fmtBytes(Number(d.bytes)||0)}</td>
              <td class="actions">
                <button class="ghost small" data-ip="${escapeHtml(d.ip)}" onclick="event.stopPropagation(); devExpand(this.dataset.ip)">🔍 去向</button>
              </td>
            </tr>
            <tr id="${rowId}-detail" class="hidden"><td colspan="6" style="background:var(--bg);padding:10px 14px;border-left:3px solid var(--accent)">
              <div class="muted small">点【🔍 去向】查看 ${escapeHtml(d.ip)} 的具体通信目的</div>
            </td></tr>`;
          }).join('')}
        </tbody>
      </table>
      <p class="small muted" style="margin-top:8px">💡 按累计字节排序 · 点【🔍 去向】展开看这台设备在跟谁通信</p>`;
  } else {
    // 仅更新数值 / 高亮 — 不动结构，零 reflow
    for (const d of devices) {
      const rowId = 'dev-' + d.ip.replace(/\./g, '_');
      const row = document.getElementById(rowId);
      if (!row) continue;
      const cConn = row.querySelector('.dev-conn');
      const cBytes = row.querySelector('.dev-bytes');
      const conn = Number(d.connections) || 0;
      const bytesStr = fmtBytes(Number(d.bytes) || 0);
      if (cConn && cConn.textContent !== String(conn)) cConn.textContent = String(conn);
      if (cBytes && cBytes.textContent !== bytesStr) cBytes.textContent = bytesStr;
      // R213: MAC/主机名列同步增量更新 — sig 只含 ip，IP 集不变时原更新循环只碰
      // conn/bytes，这两列永远冻结在建表帧：① 开机窗口 dhcp.leases 缺席
      // （R122 记档降级：设备照列、缺 mac/host join）建成全「-」，租约恢复后
      // 后端已返回真值、页面整个会话仍显示「-」；② DHCP 同 IP 换设备（旧租约
      // 过期新设备拿同 IP，跨 poll 间隙 IP 集不变）行上挂旧设备 MAC+主机名、
      // conn/bytes 却是新设备实时数据 — 防盗用审计表把流量归错身份（R212
      // 镜像颠倒同族）。值不变不写（textContent 比对），稳态零 DOM 写不闪
      const cMac = row.querySelector('.dev-mac');
      const macStr = d.mac || '-';
      if (cMac && cMac.textContent !== macStr) cMac.textContent = macStr;
      const cHost = row.querySelector('.dev-host');
      const hostStr = d.hostname || '-';
      if (cHost && cHost.textContent !== hostStr) {
        cHost.innerHTML = d.hostname ? escapeHtml(d.hostname) : '<span class="muted">-</span>';
      }
      // 高连接（>100）行底色提示，但只在状态变化时改 — 避免每帧改样式触发 repaint
      const wantHot = conn > 100;
      const isHot = row.dataset.hot === '1';
      if (wantHot !== isHot) {
        row.dataset.hot = wantHot ? '1' : '';
        row.style.background = wantHot ? 'rgba(251,191,36,.06)' : '';
      }
    }
  }
}

// 点【🔍 去向】展开 — 调 ip_connections 拿 top_dst + top_dport，懒加载
window.devExpand = async (ip) => {
  const rowId = 'dev-' + ip.replace(/\./g, '_');
  let detail = document.getElementById(rowId + '-detail');
  if (!detail) return;
  if (!detail.classList.contains('hidden')) {
    detail.classList.add('hidden');
    return;
  }
  detail.classList.remove('hidden');
  let cell = detail.querySelector('td');
  cell.innerHTML = '<div class="loading"><span class="spinner"></span>读 conntrack...</div>';
  // R106: catch 补上 — 原来失败时 spinner 卡死 + unhandledrejection 红 toast
  let r;
  try { r = await api('ip_connections', { ip, limit: 12 }); }
  catch (e) {
    const d2 = document.getElementById(rowId + '-detail');
    const c2 = d2 && d2.querySelector('td');
    if (c2) c2.innerHTML = `<span class="muted">读取失败：${escapeHtml(e.message)}</span>`;
    return;
  }
  // 关键：await 期间 traffic 表可能 sig-rebuild 销毁这个 detail 行 — 重查 DOM
  detail = document.getElementById(rowId + '-detail');
  if (!detail) return;     // 行已没了，放弃
  detail.classList.remove('hidden');
  cell = detail.querySelector('td');
  if (!cell) return;
  if (!r || r.total === undefined) { cell.innerHTML = '<span class="muted">读取失败</span>'; return; }
  // R208: 精确 token 匹配 + 混合判定前置 — 原 includes('256') 子串匹配让
  // mark=2560/1256 误判 WAN1；且双标记设备（本面板 mwan3 端口分流本身就会
  // 造出同设备 256+512 并存）恒落第一分支显示「WAN1」，「混合」分支对它的
  // 本名场景反而不可达 — 只在无任何 WAN 标记（mark=0 / '?'）时渲染，语义
  // 恰好相反。后端每个 token 后必有空格（'?' 除外），带空格匹配即整词
  const wanLabel = (() => {
    const m = r.wan_marks || '';
    const w1 = m.includes('mark=256 '), w2 = m.includes('mark=512 ');
    if (w1 && w2) return '🟢🔵 混合';
    if (w1) return '🟢 WAN1';
    if (w2) return '🔵 WAN2';
    return '<span class="muted">未识别</span>';
  })();
  // 渲染：左侧 top dst，右侧 top dport
  cell.innerHTML = `
    <div class="row small" style="gap:14px;margin-bottom:8px;flex-wrap:wrap">
      <span><strong>${r.total}</strong> 活跃连接</span>
      <span>WAN: ${wanLabel}</span>
      <span>协议: ${r.by_proto.map(p => `<span class="tag ok small">${escapeHtml(p.proto)} ${p.count}</span>`).join(' ')}</span>
      ${r.flags.length ? `<span class="tag warn small">⚠️ ${r.flags.length} 项异常</span>` : ''}
    </div>
    <div class="grid" style="grid-template-columns:1fr 1fr;gap:10px">
      <div>
        <div class="small muted" style="margin-bottom:4px">🎯 目的 IP Top ${r.top_dst.length}</div>
        <table class="small"><tbody>
          ${r.top_dst.map(d => `<tr>
            <td><code>${escapeHtml(d.dst)}</code> <span id="rdns-${d.dst.replace(/\./g,'_')}" class="muted small"></span></td>
            <td class="actions">${d.count}</td>
            <td class="actions"><button class="ghost small" data-ip="${escapeHtml(d.dst)}" onclick="ipReverseLookup(this.dataset.ip)">↻</button></td>
          </tr>`).join('')}
        </tbody></table>
      </div>
      <div>
        <div class="small muted" style="margin-bottom:4px">🔌 目的端口 Top ${r.top_dport.length}</div>
        <table class="small"><tbody>
          ${r.top_dport.map(d => `<tr>
            <td><code>${d.port}</code></td>
            <td class="muted small">${portService(d.port)}</td>
            <td class="actions">${d.count}</td>
          </tr>`).join('')}
        </tbody></table>
      </div>
    </div>
    <div class="row" style="margin-top:8px;gap:6px">
      <button class="green small" data-ip="${escapeHtml(ip)}" onclick="devBulkClassify(this.dataset.ip)">🌐 批量在线分类</button>
      <button class="ghost small" onclick="loadModule('ipanalysis')" style="margin-left:auto">→ 进 IP 连接分析模块</button>
    </div>`;
  // 命中缓存的先填上
  for (const d of r.top_dst) renderRdnsCell(d.dst);
};

// 批量分类当前展开设备的所有 dst
window.devBulkClassify = async (ip) => {
  const rowId = 'dev-' + ip.replace(/\./g, '_');
  const detail = document.getElementById(rowId + '-detail');
  if (!detail) return;
  const cells = detail.querySelectorAll('[id^="rdns-"]');
  const ips = [];
  for (const c of cells) {
    const cellIp = c.id.replace('rdns-', '').replace(/_/g, '.');
    if (rdnsGet(cellIp)) { renderRdnsCell(cellIp); continue; }
    if (isPrivateIP(cellIp)) {
      rdnsPut(cellIp, { name: '?', org: '内网', country: '', category: '🏠 私网' });
      renderRdnsCell(cellIp);
      continue;
    }
    ips.push(cellIp);
  }
  if (!ips.length) { toast('全部命中缓存', 'ok'); return; }
  toast(`查 ${ips.length} 个 IP…`, 'info');
  // R106: catch 补上 — 原来失败只冒 unhandledrejection 红 toast
  let rdns, ipapi;
  try {
    [rdns, ipapi] = await Promise.all([
      api('ip_reverse_lookup', { ips: ips.slice(0, 10).join(',') }),
      ipApiBatch(ips),
    ]);
  } catch (e) { toast('批量分类失败: ' + e.message, 'err'); return; }
  const rdnsMap = {};
  for (const item of (rdns.results || [])) rdnsMap[item.ip] = item.name;
  // R186: R104 只修了 ipReverseLookupAll，这个同构循环漏网 — 原来只遍历 ipapi
  // 结果：HTTPS 页 mixed-content 必然拦截 ipApiBatch（返回 []，见 ipApiBatch 注释），
  // 路由器 rDNS 查回来的名字全被丢弃（0 写缓存 0 渲染），toast 却报「✓ 完成 N 个」
  // 假成功；ip-api 部分失败（status:fail）的 IP 同样丢掉健康的 rDNS 名
  // （node 提取真函数两场景复现）。同 R104 修法：按 ip-api 建索引、遍历请求列表，
  // rDNS-only 结果也入缓存并渲染；双路皆空不写缓存留待重试
  const infoMap = {};
  for (const info of ipapi) {
    if (info && info.status === 'success' && info.query) infoMap[info.query] = info;
  }
  for (const ip of ips) {
    const info = infoMap[ip];
    const rname = (rdnsMap[ip] && rdnsMap[ip] !== '?') ? rdnsMap[ip] : '';
    if (!info && !rname) continue;
    rdnsPut(ip, {
      name: rname || (info && info.reverse) || '?',
      org: info ? info.org || info.isp || '?' : '?',
      country: info ? info.country || '' : '',
      category: classifyIP(info),
    });
    renderRdnsCell(ip);
  }
  toast(`✓ 完成 ${ips.length} 个`, 'ok');
};

// ---------- 端口表稳定增量渲染 ----------
function renderPortsTable(ports) {
  const root = $('#traffic-ports');
  if (!root) return;
  if (!ports || !ports.length) { setHTMLIfChanged(root, '<span class="muted">无数据</span>'); return; }
  // sorted set sig：端口集合不变就不 rebuild（顺序换了也只是 count 变化，cell 内部更新即可）
  const sig = ports.map(p => p.port).slice().sort().join('|');
  if (root._sig !== sig) {
    root._sig = sig;
    root.innerHTML = `
      <table>
        <thead><tr><th>端口</th><th>服务</th><th class="actions">连接数</th></tr></thead>
        <tbody>
          ${ports.map(p => `<tr id="port-${p.port}">
            <td><code>${escapeHtml(String(p.port))}</code></td>
            <td>${p.service ? escapeHtml(p.service) : '<span class="muted">-</span>'}</td>
            <td class="actions"><strong class="port-count">${Number(p.count)||0}</strong></td>
          </tr>`).join('')}
        </tbody>
      </table>`;
  } else {
    for (const p of ports) {
      const row = document.getElementById('port-' + p.port);
      if (!row) continue;
      const cnt = row.querySelector('.port-count');
      const v = String(Number(p.count) || 0);
      if (cnt && cnt.textContent !== v) cnt.textContent = v;
    }
  }
}

window.trafficShowAlertHistory = async () => {
  const box = $('#alert-history');
  if (!box) return;
  if (!box.classList.contains('hidden')) { box.classList.add('hidden'); return; }
  box.classList.remove('hidden');
  box.innerHTML = '<div class="loading"><span class="spinner"></span></div>';
  // R106: catch 补上 — 原来失败时 spinner 卡死 + unhandledrejection 红 toast
  let r;
  try { r = await api('traffic_alert_history'); }
  catch (e) { box.innerHTML = `<span class="muted">加载失败：${escapeHtml(e.message)}</span>`; return; }
  if (!r.history || r.history.length === 0) {
    box.innerHTML = '<span class="muted">无告警历史</span>';
    return;
  }
  box.innerHTML = `<table>
    <thead><tr><th>时间</th><th>级别</th><th>消息</th></tr></thead>
    <tbody>${r.history.slice().reverse().map(h => `<tr>
      <td class="small">${new Date(h.ts*1000).toLocaleString()}</td>
      <td><span class="tag ${h.level==='err'?'bad':h.level==='warn'?'warn':'ok'}">${h.level}</span></td>
      <td>${escapeHtml(h.msg)}</td>
    </tr>`).join('')}</tbody></table>
    <p class="small muted" style="margin-top:8px">最多 500 条历史，去重间隔 1 小时</p>`;
};

function fmtRate(bps) {
  const mbps = bps * 8 / 1000000;
  if (mbps >= 1) return mbps.toFixed(1) + ' Mbps';
  return (bps * 8 / 1000).toFixed(0) + ' kbps';
}
function fmtBytes(b) {
  const u = ['B','K','M','G','T'];
  let i = 0;
  while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
  return b.toFixed(1) + u[i];
}
function fmtAge(sec) {
  sec = Number(sec) || 0;
  if (sec < 0) sec = 0;
  if (sec < 60) return `${sec}s 前`;
  if (sec < 3600) return `${Math.floor(sec / 60)} 分钟前`;
  if (sec < 86400) return `${Math.floor(sec / 3600)} 小时前`;
  return `${Math.floor(sec / 86400)} 天前`;
}

// ============ 模块: 参数调整 ============
MODULES.params = async () => {
  const ver = currentModuleVer();
  $('#content').innerHTML = `<h1>🎛️ 参数调整</h1><div class="loading"><span class="spinner"></span></div>`;
  // 两个只读快照互不依赖；并发避免移动端首屏多等一轮 CGI。
  const [d, tg] = await Promise.all([
    api('params_get'),
    api('tg_config_get')
  ]);
  if (ver !== currentModuleVer()) return;   // 已切走，别覆盖新模块
  $('#content').innerHTML = `
    <h1>🎛️ 参数调整</h1>
    <div class="hint">所有改动两种模式：<strong>🧪 试运行</strong> 仅校验、不写入（R106 起零副作用） · <strong>💾 保存</strong> 写入 UCI + 重启相关服务</div>

    <h2>🔀 mwan3 调优</h2>
    <div class="card">
      <table>
        <tr>
          <td style="width:180px">默认策略</td>
          <td>
            <select id="p-default-policy">
              <option value="balanced" ${d.mwan3.default_policy==='balanced'?'selected':''}>balanced (按权重分流)</option>
              <option value="wan_wanb" ${d.mwan3.default_policy==='wan_wanb'?'selected':''}>wan_wanb (主备：WAN1 主)</option>
              <option value="wanb_wan" ${d.mwan3.default_policy==='wanb_wan'?'selected':''}>wanb_wan (主备：WAN2 主)</option>
              <option value="wan_only" ${d.mwan3.default_policy==='wan_only'?'selected':''}>wan_only (仅 WAN1)</option>
              <option value="wanb_only" ${d.mwan3.default_policy==='wanb_only'?'selected':''}>wanb_only (仅 WAN2)</option>
            </select>
            <div class="btn-pair" style="margin-left:8px;display:inline-flex">
              <button class="warn" onclick="paramSet('mwan3.default_policy', document.getElementById('p-default-policy').value, false)">🧪</button>
              <button class="green" onclick="paramSet('mwan3.default_policy', document.getElementById('p-default-policy').value, true)">💾</button>
            </div>
          </td>
        </tr>
        <tr>
          <td>Sticky（session 不切线）</td>
          <td>
            <select id="p-sticky">
              <option value="1" ${d.mwan3.sticky?'selected':''}>启用</option>
              <option value="0" ${!d.mwan3.sticky?'selected':''}>关闭</option>
            </select>
            <div class="btn-pair" style="margin-left:8px;display:inline-flex">
              <button class="warn" onclick="paramSet('mwan3.sticky', document.getElementById('p-sticky').value, false)">🧪</button>
              <button class="green" onclick="paramSet('mwan3.sticky', document.getElementById('p-sticky').value, true)">💾</button>
            </div>
          </td>
        </tr>
        <tr>
          <td>Sticky 超时（秒）</td>
          <td>
            <input id="p-sticky-timeout" type="number" value="${d.mwan3.sticky_timeout}" style="width:100px">
            <div class="btn-pair" style="margin-left:8px;display:inline-flex">
              <button class="warn" onclick="paramSet('mwan3.sticky_timeout', document.getElementById('p-sticky-timeout').value, false)">🧪</button>
              <button class="green" onclick="paramSet('mwan3.sticky_timeout', document.getElementById('p-sticky-timeout').value, true)">💾</button>
            </div>
          </td>
        </tr>
        <tr>
          <td>WAN1 带宽权重 (Mbps)</td>
          <td>
            <input id="p-wan-bw" type="number" value="${d.mwan3.wan_bandwidth}" style="width:100px">
            <span class="muted small">用于 balanced 权重计算</span>
            <div class="btn-pair" style="margin-left:8px;display:inline-flex">
              <button class="green" onclick="paramSet('mwan3.wan_bandwidth', document.getElementById('p-wan-bw').value, true)">💾</button>
            </div>
          </td>
        </tr>
        <tr>
          <td>WAN2 带宽权重 (Mbps)</td>
          <td>
            <input id="p-wan2-bw" type="number" value="${d.mwan3.wan2_bandwidth}" style="width:100px">
            <div class="btn-pair" style="margin-left:8px;display:inline-flex">
              <button class="green" onclick="paramSet('mwan3.wan2_bandwidth', document.getElementById('p-wan2-bw').value, true)">💾</button>
            </div>
          </td>
        </tr>
      </table>
    </div>

    <h2>🤖 Telegram 告警推送</h2>
    <div class="card">
      <div class="hint small">
        告警触发时（设备连接数超阈值、新设备介入等）自动发到 Telegram。<br>
        创建 bot：@BotFather → /newbot → 拿 token。<br>
        拿 chat_id：把 bot 拉群 / 私聊后，访问 <code>https://api.telegram.org/bot&lt;TOKEN&gt;/getUpdates</code>
      </div>
      <table style="margin-top:10px">
        <tr>
          <td style="width:140px">Bot Token</td>
          <td>
            <input id="tg-token" placeholder="123456:ABC-DEF..." value="${escapeHtml(tg.token_preview || '')}" style="width:340px">
            <span class="muted small">${tg.token_preview ? '（已配置，留空保持原值）' : ''}</span>
          </td>
        </tr>
        <tr>
          <td>Chat ID</td>
          <td>
            <input id="tg-chat" placeholder="你的 chat_id" value="${escapeHtml(tg.chat_id || '')}" style="width:200px">
          </td>
        </tr>
        <tr>
          <td>启用推送</td>
          <td>
            <select id="tg-enabled">
              <option value="1" ${tg.enabled?'selected':''}>启用</option>
              <option value="0" ${!tg.enabled?'selected':''}>关闭</option>
            </select>
          </td>
        </tr>
      </table>
      <div class="row" style="margin-top:10px">
        <button class="green" onclick="tgSave()">💾 保存</button>
        <button class="ghost" onclick="tgTest()">📨 发测试消息</button>
        <span id="tg-result" class="small"></span>
      </div>
    </div>

    <h2>⚠️ 流量告警阈值</h2>
    <div class="card">
      <table>
        <tr>
          <td style="width:180px">单设备最大连接数</td>
          <td>
            <input id="p-alert-conn" type="number" value="${d.alert.conn}" style="width:120px">
            <span class="muted small">超过即告警（建议 200-500）</span>
            <div class="btn-pair" style="margin-left:8px;display:inline-flex">
              <button class="green" onclick="paramSet('alert.conn', document.getElementById('p-alert-conn').value, true)">💾</button>
            </div>
          </td>
        </tr>
        <tr>
          <td>WAN 出口速率阈值 (Mbps)</td>
          <td>
            <input id="p-alert-mbps" type="number" value="${d.alert.mbps}" style="width:120px">
            <span class="muted small">持续高于该值告警</span>
            <div class="btn-pair" style="margin-left:8px;display:inline-flex">
              <button class="green" onclick="paramSet('alert.mbps', document.getElementById('p-alert-mbps').value, true)">💾</button>
            </div>
          </td>
        </tr>
      </table>
    </div>
  `;
};

window.paramSet = async (key, value, save) => {
  const r = await api('params_set', { key, value, save: save ? '1' : '0' });
  // R106: 后端 dry-run 改为纯校验零副作用（不再 uci set），文案如实说明未写入
  toast(r.ok ? (save ? '✓ 已保存（已应用）' : '🧪 校验通过（试运行未写入，点 💾 才生效）') : ('错误: ' + r.error), r.ok ? 'ok' : 'err');
};

window.tgSave = async () => {
  const token = $('#tg-token').value;
  // 如果是脱敏的就不传（不覆盖原值）
  const isMask = token.includes('...');
  const params = { chat_id: $('#tg-chat').value, enabled: $('#tg-enabled').value };
  if (!isMask && token) params.token = token;
  const r = await api('tg_config_set', params);
  toast(r.ok ? '✓ 已保存' : ('错误: ' + r.error), r.ok ? 'ok' : 'err');
};

window.tgTest = async () => {
  $('#tg-result').textContent = '⏳ 发送中...';
  // R106: catch 补上 — 原来失败时"发送中..."卡死 + unhandledrejection 红 toast；
  // await 后重查 DOM（等待期间切走模块容器已销毁）
  let r;
  try { r = await api('tg_test'); }
  catch (e) { r = { ok: false, error: e.message }; }
  const el = $('#tg-result');
  if (!el) return;
  el.innerHTML = r.ok
    ? '<span style="color:var(--green)">✓ ' + escapeHtml(r.msg) + '</span>'
    : '<span style="color:var(--red)">✗ ' + escapeHtml(r.error || '失败') + '</span>';
};

// ============ 模块: 固化自动化 ============
MODULES.freeze = async () => {
  const ver = currentModuleVer();
  const d = await api('freeze_get');
  if (ver !== currentModuleVer()) return;   // 已切走，别覆盖新模块
  const rows = [
    ['持久启动器', '/data/wan2admin_init.sh', d.startup_script, d.startup_script ? `${d.startup_size || 0} 字节 / ${d.startup_lines || 0} 行` : '缺失或不可执行'],
    ['防火墙 include', 'firewall.wan2admin -> /data/wan2admin_init.sh', d.firewall_include, d.firewall_include ? '已注册' : `当前: ${d.firewall_path || '-'}`],
    ['ShellCrash 自启动兜底', '/data/auto_start.sh', d.auto_start, d.auto_start ? '已挂载' : '未写入'],
    // R170: cron_last_run=0（刚修复固化、还没到首个分钟 tick / crond 停摆）时
    // cron_age_sec = 当前 epoch，原来渲染成「最近运行 20691 天前」— 同页
    // 摘要卡（下方 cron_last_run ? ... : '暂无心跳'）与 sysinfo 页早有守卫，
    // 唯独这行漏（node 提取真 fmtAge 复现）
    ['cron 守护', '/etc/crontabs/root 每分钟检查', d.cron_watchdog, d.cron_watchdog ? (d.cron_last_run ? `最近运行 ${fmtAge(d.cron_age_sec)}` : '已注册，等待首次心跳（每分钟）') : '未注册'],
    ['运行时 init', '/etc/init.d/wan2admin + /etc/rc.d/S99wan2admin', d.init_present, d.init_present ? '当前已重建' : '当前缺失，点修复会重建'],
    ['Web 面板进程', 'uhttpd :7777', d.service_running, d.service_running ? '监听中' : '未监听']
  ];
  const enabled = d.enabled !== false;
  const okCount = rows.filter(r => r[2]).length;
  const allOk = enabled && okCount === rows.length;
  const stateText = (on) => enabled ? (on ? '正常' : '需修复') : (on ? '正常' : '已关闭');
  const legacy = d.legacy || {};
  const rowHtml = rows.map(r => `
    <tr>
      <td><strong>${escapeHtml(r[0])}</strong><div class="muted small">${escapeHtml(r[1])}</div></td>
      <td><span class="tag ${r[2] ? 'ok' : (enabled ? 'bad' : '')}"><span class="dot"></span>${stateText(r[2])}</span></td>
      <td class="muted small">${escapeHtml(r[3])}</td>
    </tr>`).join('');
  $('#content').innerHTML = `
    <div class="page-head">
      <div>
        <div class="page-kicker">Persistence</div>
        <h1>固化自动化</h1>
        <p class="page-subtitle">参照 ShellCrash 的持久化方式，修复小米系统重启后 /etc/init.d 丢失的问题</p>
      </div>
      <div class="page-actions">
        ${enabled
          ? '<button class="warn" onclick="freezeSet(false)">关闭固化链路</button>'
          : '<button class="green" onclick="freezeSet(true)">开启固化链路</button>'}
        <button class="ghost" onclick="freezeApply()">修复固化链路</button>
        <button class="ghost icon-only" onclick="loadModule('freeze')" title="刷新">↻</button>
      </div>
    </div>

    <div class="grid metric-grid freeze-summary-grid">
      <div class="stat ${!enabled ? '' : (allOk ? 'green' : 'orange')}">
        <div class="label">固化状态</div>
        <div class="value">${enabled ? okCount + '/' + rows.length : '已关闭'}</div>
        <div class="sub">${enabled ? (allOk ? '所有链路正常' : '有链路需要修复') : '开机不再自动拉起'}</div>
      </div>
      <div class="stat ${d.service_running ? 'green' : 'red'}">
        <div class="label">面板服务</div>
        <div class="value">${d.service_running ? '在线' : '离线'}</div>
        <div class="sub">uhttpd :7777</div>
      </div>
      <div class="stat ${d.cron_watchdog ? 'green' : ''}">
        <div class="label">守护任务</div>
        <div class="value">${d.cron_watchdog ? '启用' : '未启用'}</div>
        <div class="sub">${d.cron_last_run ? '最近 ' + fmtAge(d.cron_age_sec) : '暂无心跳'}</div>
      </div>
      <div class="stat ${legacy.web_panel ? 'orange' : ''}">
        <div class="label">旧 firewall.user</div>
        <div class="value">${legacy.file_lines || 0} 行</div>
        <div class="sub">${legacy.web_panel ? '含旧面板启动片段' : '仅作为兼容查看'}</div>
      </div>
    </div>

    <div class="hint ${enabled && !allOk ? 'warn' : ''}">
      ${enabled
        ? '当前主固化链路是 <code>/data/wan2admin_init.sh</code>，由 <code>firewall.wan2admin</code>、<code>/data/auto_start.sh</code> 和 cron 共同兜底。'
        : '固化链路已关闭。重启或防火墙重载不会再把面板拉起来，定时任务也不再自愈。当前这个页面仍然开着。'}<br>
      这里不会再重写整个 <code>/etc/firewall.user</code>，也不影响告警和双线路定时任务。
    </div>

    <h2>固化链路检查</h2>
    <div class="card status-table">
      <table>
        <thead><tr><th>项目</th><th>状态</th><th>细节</th></tr></thead>
        <tbody>${rowHtml}</tbody>
      </table>
    </div>

    <h2>查看配置</h2>
    <div class="card">
      <div class="row freeze-view-tabs">
        <button class="ghost small" onclick="freezeView('startup')">启动器</button>
        <button class="ghost small" onclick="freezeView('firewall')">firewall include</button>
        <button class="ghost small" onclick="freezeView('auto_start')">auto_start</button>
        <button class="ghost small" onclick="freezeView('cron')">cron</button>
        <button class="ghost small" onclick="freezeView('legacy')">旧 firewall.user</button>
      </div>
      <p class="small muted" style="margin-top:10px">
        “旧 firewall.user”只用于排查历史规则；面板自启动以后不再依赖这里。
      </p>
      <pre id="freeze-content" class="hidden" style="margin-top:12px;max-height:400px"></pre>
    </div>
  `;
};

window.freezeSet = async (on) => {
  const msg = on
    ? '开启固化链路？\n\n重启、防火墙重载和定时任务会重新把面板拉起来。'
    : '关闭固化链路？\n\n开机和防火墙重载不再自动拉起面板，定时任务也不再把它救回来。\n当前这个页面保持打开。';
  if (!confirm(msg)) return;
  try {
    const r = await api('freeze_set', { value: on ? 'on' : 'off' });
    if (r.ok) {
      toast('✓ ' + (r.msg || (on ? '已开启' : '已关闭')), 'ok');
      loadModule('freeze');
    } else toast('错误: ' + (r.error || '失败'), 'err', 6000);
  } catch (e) {
    toast('请求失败: ' + e.message, 'err', 6000);
  }
};
window.freezeApply = async () => {
  if (!confirm('按 ShellCrash 同款方式修复固化链路？\n\n会重新开启，并写回 /data/wan2admin_init.sh、firewall include、auto_start 和 cron 守护。不会重写整个 /etc/firewall.user，也不会关掉当前页面。')) return;
  try {
    const r = await api('freeze_apply');
    if (r.ok) {
      toast('✓ ' + (r.msg || '已固化'), 'ok');
      loadModule('freeze');
    } else {
      toast('错误: ' + (r.error || '未知 — 检查 /data/wan2admin_init.sh 权限'), 'err', 6000);
    }
  } catch (e) {
    toast('请求失败: ' + e.message, 'err', 6000);
  }
};
// R188: 跨 target 乱序守卫 — 5 个查看按钮共写 #freeze-content，旧目标慢
// 响应会盖掉刚点的新目标内容（wgViewConf 同轮同族）
let _freezeViewSeq = 0;
window.freezeView = async (target = 'startup') => {
  const seq = ++_freezeViewSeq;
  const r = await api('freeze_view', { target });
  if (seq !== _freezeViewSeq) return;
  const out = $('#freeze-content');   // R106: await 期间切走模块则为 null
  if (!out) return;
  out.classList.remove('hidden');
  out.textContent = `${r.target || target}\n\n${r.content || '(空)'}`;
};

// ============ 模块: 设备清单（已知/未知告警）============
MODULES.devices = async () => {
  const ver = currentModuleVer();
  $('#content').innerHTML = `<h1>📡 设备清单</h1><div class="loading"><span class="spinner"></span></div>`;
  const [d, devHist] = await Promise.all([
    api('devices_list'),
    api('traffic_alert_history').catch(() => ({history:[]}))
  ]);
  if (ver !== currentModuleVer()) return;   // 已切走，别覆盖新模块
  // 关联告警：从告警历史拿出 newdev:xxx / conn:xxx
  const alertByMac = {};
  const alertByIp = {};
  (devHist.history || []).forEach(h => {
    if (h.key && h.key.startsWith('newdev:')) alertByMac[h.key.slice(7).toUpperCase()] = h;
    if (h.key && h.key.startsWith('conn:'))   alertByIp[h.key.slice(5)] = h;
  });
  d._alertByMac = alertByMac;
  d._alertByIp = alertByIp;
  // 按 IP 排序（升序）
  d.devices.sort((a, b) => {
    const ipNum = (ip) => ip.split('.').reduce((acc, x) => acc * 256 + parseInt(x || 0), 0);
    return ipNum(a.ip || '0.0.0.0') - ipNum(b.ip || '0.0.0.0');
  });
  const unknown = d.devices.filter(x => !x.known);
  const known = d.devices.filter(x => x.known);
  $('#content').innerHTML = `
    <h1>📡 设备清单 <span class="right">
      <button class="ghost icon-only" onclick="loadModule('devices')">↻</button>
    </span></h1>
    <div class="hint">
      把所有已知设备「标记为已知」并起个备注名。<br>
      ⚠️ 任何<strong>未标记</strong>的设备出现 = <strong>潜在蹭网或被盗用</strong>，要警惕。<br>
      💡 cron 每分钟自动检测新介入的设备，已配置 Telegram 会推送通知。
      ${unknown.length > 0 ? '<br><strong style="color:var(--red)">🔴 一键全部标记：</strong><button class="green" onclick="devMarkAllKnown()">🔒 标记所有未知设备为已知（首次设置）</button>' : ''}
    </div>

    ${unknown.length ? `
    <h2 style="color:var(--red)">⚠️ 未知设备（${unknown.length}）</h2>
    <div class="card" style="border-color:var(--red);background:rgba(248,113,113,.04)">
      <table>
        <thead><tr><th>MAC</th><th>IP</th><th>主机名</th><th class="actions">操作</th></tr></thead>
        <tbody>
          ${unknown.map(dev => {
            const al = d._alertByMac[(dev.mac||'').toUpperCase()];
            const newAlert = al ? `<span class="tag warn" title="${escapeHtml(new Date(al.ts*1000).toLocaleString())}">⚠️ 新介入</span>` : '';
            // dev.mac 已被后端校验为 RFC MAC，直接用于 dataset 安全
            return `<tr>
              <td><code>${escapeHtml(dev.mac)}</code> ${newAlert}</td>
              <td><code>${escapeHtml(dev.ip)}</code></td>
              <td>${dev.hostname ? escapeHtml(dev.hostname) : '<span class="muted">-</span>'}</td>
              <td class="actions">
                <input id="alias-${dev.mac.replace(/:/g,'')}" placeholder="起个名（英数/空格/_-）" style="width:140px">
                <button class="green" data-mac="${escapeHtml(dev.mac)}" onclick="devMarkKnown(this.dataset.mac)">✓ 标记</button>
              </td>
            </tr>`;
          }).join('')}
        </tbody>
      </table>
    </div>` : `
    <div class="card" style="border-color:var(--green)">
      <span class="tag ok"><span class="dot"></span>✓ 无未知设备</span>
      <span class="muted small" style="margin-left:10px">所有 ${d.devices.length} 台都已登记</span>
    </div>`}

    <h2>已知设备（${known.length}）</h2>
    <div class="card" style="padding:0">
      <table>
        <thead><tr><th>MAC</th><th>IP</th><th>备注</th><th>主机名</th><th class="actions">操作</th></tr></thead>
        <tbody>
          ${known.length ? known.map(dev => {
            const connAl = d._alertByIp[dev.ip];
            const alertTag = connAl ? `<span class="tag warn" title="${escapeHtml(new Date(connAl.ts*1000).toLocaleString())}: ${escapeHtml(connAl.msg || '')}">⚠️ 高连接</span>` : '';
            return `<tr>
              <td><code class="small">${escapeHtml(dev.mac)}</code></td>
              <td><code>${escapeHtml(dev.ip)}</code> ${alertTag}</td>
              <td>${dev.alias ? '<strong>' + escapeHtml(dev.alias) + '</strong>' : '<span class="muted">-</span>'}</td>
              <td>${dev.hostname ? escapeHtml(dev.hostname) : '<span class="muted">-</span>'}</td>
              <td class="actions"><button class="red" data-mac="${escapeHtml(dev.mac)}" onclick="devDelKnown(this.dataset.mac)">移除</button></td>
            </tr>`;
          }).join('') : '<tr><td colspan="5" class="no-data">还没标记任何设备为已知</td></tr>'}
        </tbody>
      </table>
    </div>
  `;
};

window.devMarkKnown = async (mac) => {
  const id = 'alias-' + mac.replace(/:/g, '');
  const alias = ($('#' + id) || {}).value || '';
  // R121: 后端别名白名单 tr -cd 'a-zA-Z0-9_ -'（防注入，不放宽）会静默剥离
  // 中文/点号等 — 之前填「客厅电视」拿到成功 toast 但列表备注是"-"（无声丢
  // 数据）。前端同款白名单预清洗：有改动就明示实际保存值；标记动作本身不因
  // 别名字符集失败
  const clean = alias.replace(/[^a-zA-Z0-9_ -]/g, '');
  if (clean !== alias) {
    toast(clean ? `备注仅支持英数/空格/_ -，已保存为「${clean}」` : '备注仅支持英数/空格/_ -，已按无备注保存', 'warn', 4500);
  }
  const r = await api('devices_add_known', { mac, alias: clean });
  toast(r.ok ? '✓ 已加入已知设备' : ('错误: ' + r.error), r.ok ? 'ok' : 'err');
  if (r.ok) loadModule('devices');
};

let _markAllRunning = false;
window.devMarkAllKnown = async () => {
  if (_markAllRunning) { toast('已在运行中', 'warn'); return; }
  // R295: finally 的 loadModule('devices') 拽回守卫 — 早年「15 处 setTimeout
  // loadModule 拽回」收口只扫了 setTimeout 形态，本站点是唯一的**分钟级**
  // 直呼漏网：30 台未知设备逐台串行 await（慢网单台可到 15s 超时），进度
  // toast 本就邀请用户去别的模块干活，循环收尾却把人从新模块强行拽回
  // devices。与 reloadModuleAfter 同语义：切走即放弃刷新（标记本身照常完成）
  const ver = currentModuleVer();
  const list = await api('devices_list');
  const unknown = list.devices.filter(x => !x.known);
  if (!unknown.length) { toast('已经全部标记', 'ok'); return; }
  if (!confirm(`确定一键标记 ${unknown.length} 台未知设备为已知？\n建议: 仅在首次部署、确认家里所有设备都已开机时用。`)) return;
  _markAllRunning = true;
  let ok = 0, fail = 0;
  try {
    for (let i = 0; i < unknown.length; i++) {
      const d = unknown[i];
      const alias = d.hostname || '';
      try {
        const r = await api('devices_add_known', { mac: d.mac, alias });
        if (r.ok) ok++; else fail++;
      } catch (e) {
        fail++;
        // auth 类失败立即中断（不要刷 30 个红 toast）
        if (e.message && (e.message.includes('登录') || e.message.includes('401'))) {
          toast(`登录已过期，已停在 ${i+1}/${unknown.length}`, 'err', 5000);
          return;
        }
      }
      if ((i + 1) % 10 === 0) toast(`进度 ${i+1}/${unknown.length}…`, 'info', 1500);
    }
    toast(`✓ 完成：${ok} 成功 / ${fail} 失败 / 共 ${unknown.length}`, fail ? 'warn' : 'ok', 4000);
  } finally {
    _markAllRunning = false;
    if (ver === currentModuleVer()) loadModule('devices');
  }
};

window.devDelKnown = async (mac) => {
  if (!confirm('从已知设备移除 ' + mac + '？该设备下次会被列入"未知"。')) return;
  const r = await api('devices_del_known', { mac });
  toast(r.ok ? '已移除' : ('错误: ' + r.error), r.ok ? 'ok' : 'err');
  if (r.ok) loadModule('devices');
};

// 同时在 dashboard 加未知设备数提示
const _origDashboard = MODULES.dashboard;
// (dashboard 已经显示 devices 总数，未知数等用户进 devices 模块再统计)

// ============ 模块: 网络诊断 ============
MODULES.diag = async () => {
  // R294: 本模块此前无 ver 快照 — 下面 ipv6/防火墙两条 fire-and-forget 链的
  // then/catch 均按同名 ID 重查容器，diag→diag 重入后旧实例的慢响应/超时会
  // 盖掉新实例刚渲染的内容（R113 sysinfo 同族，crash proxies 链同轮同修）
  const ver = currentModuleVer();
  $('#content').innerHTML = `
    <h1>🔍 网络诊断</h1>
    <div class="hint">实时网络排错工具：ping / DNS / traceroute / 路由表 / 防火墙 / IPv6</div>

    <h2>🛠 在线工具</h2>
    <div class="card">
      <div class="row" style="margin-bottom:10px">
        <input id="diag-host" placeholder="目标主机/IP (如 baidu.com)" value="baidu.com" style="flex:1;min-width:200px">
        <button class="green" onclick="diagPing()">📡 Ping</button>
        <button class="ghost" onclick="diagDns()">🌐 DNS 解析</button>
        <button class="ghost" onclick="diagTrace()">🗺 Traceroute</button>
      </div>
      <pre id="diag-out" style="max-height:400px;min-height:80px">点击工具按钮…</pre>
    </div>

    <h2>📡 IPv6 状态</h2>
    <div id="diag-v6" class="card compact"><div class="loading"><span class="spinner"></span></div></div>

    <h2>🗺 路由表</h2>
    <div class="card">
      <div class="row" style="margin-bottom:8px">
        <button class="ghost" onclick="diagRoutes()">↻ 加载路由表</button>
      </div>
      <pre id="diag-routes" class="hidden" style="max-height:400px"></pre>
    </div>

    <h2>🔥 防火墙规则总览</h2>
    <div id="diag-fw" class="card"><div class="loading"><span class="spinner"></span></div></div>

    <h2>⚡ 双 WAN 出口测速对比</h2>
    <div class="card">
      <div class="row" style="margin-bottom:10px">
        <input id="speedtest-url" placeholder="测速 URL（留空=cloudflare 50MB）" style="flex:1">
        <button class="green" onclick="diagSpeedBoth()">🏁 双 WAN 同时测</button>
      </div>
      <div id="speedtest-out">
        <span class="muted">点上方按钮开始（双线并行 ≤ 8 秒）</span>
      </div>
    </div>

    <h2>📶 双 WAN 链路质量（丢包 + 抖动）</h2>
    <div class="card">
      <div class="row" style="margin-bottom:10px">
        <input id="quality-target" placeholder="ping 目标（默认 1.1.1.1）" value="1.1.1.1" style="flex:1">
        <input id="quality-count" type="number" value="10" min="3" max="20" style="width:80px" title="ping 次数">
        <button class="green" onclick="diagQualityBoth()">📡 双 WAN 同时测</button>
      </div>
      <div id="quality-out">
        <span class="muted">检测每条线 ping 丢包 + 延迟 + 抖动（jitter = max - min）</span>
      </div>
    </div>

    <h2>♻️ 重启服务</h2>
    <div class="card">
      <div class="row" style="flex-wrap:wrap;gap:8px">
        <button class="warn" onclick="opsRestart('mwan3')">↻ mwan3</button>
        <button class="warn" onclick="opsRestart('network')">↻ network</button>
        <button class="warn" onclick="opsRestart('dnsmasq')">↻ dnsmasq</button>
        <button class="warn" onclick="opsRestart('agh')">↻ AdGuardHome</button>
        <button class="warn" onclick="opsRestart('firewall')">↻ firewall</button>
        <button class="warn" onclick="opsRestart('wg')">↻ WireGuard</button>
        <button class="warn" onclick="opsRestart('cron')">↻ cron</button>
        <button class="red" onclick="opsRebootRouter()" style="margin-left:auto">⚠️ 重启整个路由器</button>
      </div>
    </div>
  `;
  // 自动加载 IPv6 + 防火墙总览
  // R105: then/catch 里空检查容器 — 请求期间切走模块时 $() 返回 null，
  // 原来 then 抛 TypeError → catch 里再抛 → unhandledrejection 弹红 toast
  api('ipv6_status').then(d => {
    if (ver !== currentModuleVer()) return;   // R294: 重入守卫（同名 ID 空检查拦不住）
    const el = $('#diag-v6');
    if (!el) return;
    el.innerHTML = `
      <table>
        <tr><td>WAN1 IPv6</td><td><code>${d.wan_ipv6 ? escapeHtml(d.wan_ipv6) : '<span class="muted">-</span>'}</code></td></tr>
        <tr><td>WAN2 IPv6</td><td><code>${d.wan2_ipv6 ? escapeHtml(d.wan2_ipv6) : '<span class="muted">-</span>'}</code></td></tr>
        <tr><td>LAN IPv6</td><td><code>${d.lan_ipv6 ? escapeHtml(d.lan_ipv6) : '<span class="muted">-</span>'}</code></td></tr>
        <tr><td>邻居数 (REACHABLE)</td><td><strong>${d.neighbors}</strong></td></tr>
        <tr><td>默认路由</td><td><pre style="margin:0;padding:6px">${escapeHtml(d.default_route || '(无)')}</pre></td></tr>
      </table>`;
  }).catch(e => { if (ver !== currentModuleVer()) return; const el = $('#diag-v6'); if (el) el.innerHTML = '<span class="muted">加载失败</span>'; });

  api('firewall_get').then(d => {
    if (ver !== currentModuleVer()) return;   // R294: 重入守卫
    const el = $('#diag-fw');
    if (!el) return;
    el.innerHTML = `
      <div class="row" style="gap:20px;flex-wrap:wrap;margin-bottom:10px">
        <span>INPUT: <strong>${d.chains.input}</strong> 行</span>
        <span>FORWARD: <strong>${d.chains.forward}</strong> 行</span>
        <span>NAT PREROUTING: <strong>${d.chains.nat_pre}</strong> 行</span>
        <span>NAT POSTROUTING: <strong>${d.chains.nat_post}</strong> 行</span>
        <span>MANGLE PRE: <strong>${d.chains.mangle}</strong> 行</span>
      </div>
      <h3 class="small muted">端口转发规则（DNAT）</h3>
      <pre style="max-height:200px">${escapeHtml(d.port_forwards || '(无)')}</pre>
    `;
  }).catch(e => { if (ver !== currentModuleVer()) return; const el = $('#diag-fw'); if (el) el.innerHTML = '<span class="muted">加载失败</span>'; });
};

// 防 UX 死胡同：try/catch 所有 diag handler，错误也能让用户看到
// R167: 工具乱序竞态 — 三个工具共写 #diag-out，先点的慢工具（traceroute 最长
// 50s）会把后点的快工具刚渲染好的结果整块覆盖：用户最后点的是 Ping，屏上却
// 挂着几十秒前那次 Traceroute（node 提取真函数乱序复现）。序号守卫：每次
// 调用取新序号，落笔前不是最新序号即丢弃 — 最后点击的工具永远赢
let _diagSeq = 0, _qualitySeq = 0, _speedSeq = 0;
async function _diagRun(label, fn) {
  const out = $('#diag-out');
  if (!out) return;
  const seq = ++_diagSeq;
  out.textContent = label;
  // print: 序号仍最新才写（DOM 经 $ 重取 — 切页重进后旧引用已失效）
  const print = (txt) => { const el = $('#diag-out'); if (el && seq === _diagSeq) el.textContent = txt; };
  try { await fn(print); }
  catch (e) { print('失败：' + e.message); }
}

window.diagPing = () => {
  const host = $('#diag-host').value.trim();
  if (!host) return;
  _diagRun('Ping ' + host + '…', async (print) => {
    const r = await api('diag_ping', { host });
    print(r.result || r.error || '(无输出)');
  });
};

window.diagDns = () => {
  const host = $('#diag-host').value.trim();
  if (!host) return;
  _diagRun('解析 ' + host + '…', async (print) => {
    const r = await api('diag_dns', { host });
    // R202: ok:false 分支补上（diagQualityBoth R201 同族）— 后端 err（host 带
    // _ 等白名单外字符 / >253 字符 / 前导 -，HTTP 200 + {ok:false,error}）原来
    // 照走成功模板：local/google/gateway 三槽全 undefined → 渲染成三段 "?"，
    // 看着像三台 DNS 服务器全部查无结果，真正的「域名格式错」整个被吞。
    // 同排 diagPing/diagTrace 靠 r.result||r.error 早就如实展示，唯本函数
    // 模板不含 r.error。注意成功响应不带 ok 字段 → 必须 === false 判
    if (r.ok === false) { print('失败：' + (r.error || '未知错误')); return; }
    // R221: 网关站标签跟随后端实际查询地址（gateway_ip，_is_ip4 严白名单产物；
    // 旧后端无此字段时回落原文案 192.168.1.1 — 部署错峰窗口渲染逐字节不变）
    print(`═══ 本地 DNS ═══\n${r.local || '?'}\n\n═══ 8.8.8.8 ═══\n${r.google || '?'}\n\n═══ 网关 (${r.gateway_ip || '192.168.1.1'}) ═══\n${r.gateway || '?'}`);
  });
};

window.diagTrace = () => {
  const host = $('#diag-host').value.trim();
  if (!host) return;
  // R106: 后端 traceroute -w 1 -m 15 最坏 15 跳×3 探测×1s ≈ 45s —
  // 原 15s 默认超时对"打不通/丢弃探测"的目标必然中途 abort（恰是最想 trace 的场景）
  _diagRun('Traceroute ' + host + '… (最长约 45 秒)', async (print) => {
    const r = await api('diag_traceroute', { host }, { timeoutMs: 50000 });
    print(r.result || r.error || '(无输出)');
  });
};

window.diagRoutes = async () => {
  const el = $('#diag-routes');
  el.classList.remove('hidden');
  el.textContent = '加载中…';
  // R106: 失败时原来"加载中…"卡死 + unhandledrejection 红 toast
  try {
    const r = await api('diag_routes');
    el.textContent = `═══ main ═══\n${r.main}\n\n═══ table 1 (mwan3 wan) ═══\n${r.table_wan}\n\n═══ table 3 (mwan3 wan_2) ═══\n${r.table_wan2}\n\n═══ ip rule ═══\n${r.rules}`;
  } catch (e) {
    el.textContent = '加载失败：' + e.message;
  }
};

window.diagQualityBoth = async () => {
  const target = $('#quality-target').value.trim() || '1.1.1.1';
  const count = Math.max(3, Math.min(20, parseInt($('#quality-count').value) || 10));
  const out = $('#quality-out');
  // R167: 重复点击乱序守卫（_diagRun 同族）— 一轮最长 ~24s，改目标再点时
  // 旧轮慢响应可后到，把新目标的结果盖成旧目标的（输入框与结果对不上）
  const seq = ++_qualitySeq;
  out.innerHTML = `<div class="loading"><span class="spinner"></span>双线并行 ping ${count} 次 (~${Math.ceil(count*1.2)}s)...</div>`;
  // R106: ping -c N 间隔 1s → count≥15 时后端 >15s，原默认超时必 abort
  // （UI 自己都提示 count=20 要 ~24s，却 15s 就掐）→ 按 count 放宽 + catch 落错误
  let r1, r2;
  try {
    [r1, r2] = await Promise.all([
      api('diag_quality_wan', { wan: 'wan',   target, count }, { timeoutMs: count * 1200 + 10000 }),
      api('diag_quality_wan', { wan: 'wan_2', target, count }, { timeoutMs: count * 1200 + 10000 }),
    ]);
  } catch (e) {
    if (seq !== _qualitySeq) return;
    out.innerHTML = `<div class="hint danger">质量测试失败：${escapeHtml(e.message)}</div>`;
    return;
  }
  if (seq !== _qualitySeq) return;
  // R257: 硬编码 R76 前状态色 → 主题 var（gradeText 粗体文字在亮色白卡上
  // #48d048/#f0a848 仅 2.02:1 实际不可读、#f04848 3.67:1 不足正文 4.5:1；
  // var 后亮色 3.77/3.19/4.70，暗色维持 10.0/8.1/6.5 — 与全站 .stat.green
  // .value 等既有设计系统同值。inline style 吃 var()（R256 同族）
  const gradeColor = g => g === 'good' ? 'var(--green)' : g === 'warn' ? 'var(--orange)' : 'var(--red)';
  const gradeText  = g => g === 'good' ? '✓ 优' : g === 'warn' ? '⚠ 中' : '✗ 差';
  // R201: ok:false 分支补上 — 后端 err（target 带 _ / >64 字符 / 前导 - 等
  // 白名单拒绝，HTTP 200 + {ok:false,error}）原来照走成功模板：9 个字段槽
  // 全渲染成字面 "undefined"（"undefined ms 平均"/"undefined% 丢包"…）外加
  // 捏造的「✗ 差」评级，真正的报错文案整个被吞（node 模板复现 9 处
  // undefined）。err 响应只有 ok/error 两个字段；escapeHtml 兜底
  const cell = (r, lbl) => {
    if (!r.ok) return `
    <div class="stat" style="border-left:4px solid var(--red)">
      <div class="label">${lbl}</div>
      <div class="value" style="color:var(--red);font-size:18px">失败</div>
      <div class="sub small">${escapeHtml(r.error || '未知错误')}</div>
    </div>`;
    return `
    <div class="stat" style="border-left:4px solid ${gradeColor(r.grade)}">
      <div class="label">${lbl} (${r.iface}) → ${r.target}</div>
      <div class="row" style="gap:18px;align-items:baseline;margin-top:6px">
        <div><span class="value" style="font-size:22px">${r.avg_ms}</span><span class="muted small"> ms 平均</span></div>
        <div><strong>${r.loss_pct}%</strong><span class="muted small"> 丢包</span></div>
        <div><strong>${r.jitter_ms}</strong><span class="muted small"> ms 抖动</span></div>
        <div style="margin-left:auto;color:${gradeColor(r.grade)};font-weight:bold">${gradeText(r.grade)}</div>
      </div>
      <div class="sub small muted">${r.recv}/${r.sent} 包 · min ${r.min_ms} / max ${r.max_ms}</div>
    </div>`;
  };
  out.innerHTML = `
    <div class="grid" style="grid-template-columns:1fr 1fr;gap:10px">
      ${cell(r1, 'WAN1')}
      ${cell(r2, 'WAN2')}
    </div>
    <p class="small muted" style="margin-top:8px">⚠️ 抖动 > 50ms 或丢包 > 2% 会影响视频会议/RDP；> 10% 丢包基本不可用</p>
  `;
};

window.diagSpeedBoth = async () => {
  const url = $('#speedtest-url').value.trim() || undefined;
  const out = $('#speedtest-out');
  // R167: 重复点击乱序守卫（diagQualityBoth 同族）— 换测速 URL 再点时旧轮
  // 慢响应可后到，结果与输入框 URL 对不上
  const seq = ++_speedSeq;
  out.innerHTML = '<div class="loading"><span class="spinner"></span>测速中（双线并行 ≤ 8 秒）...</div>';
  // R106: catch 补上 — 原来失败时 spinner 卡死 + unhandledrejection 红 toast
  let r1, r2;
  try {
    [r1, r2] = await Promise.all([
      api('diag_speedtest_wan', { wan: 'wan', ...(url ? {url} : {}) }),
      api('diag_speedtest_wan', { wan: 'wan_2', ...(url ? {url} : {}) }),
    ]);
  } catch (e) {
    if (seq !== _speedSeq) return;
    out.innerHTML = `<div class="hint danger">测速失败：${escapeHtml(e.message)}</div>`;
    return;
  }
  if (seq !== _speedSeq) return;
  const cell = (r, lbl) => {
    // R201: err 形态（URL 白名单拒绝等）只有 ok/error 字段 — 原模板渲染成
    // "WAN1 (undefined)" + "HTTP ? / size 0"，白名单报错文案被吞（quality 同轮
    // 同修）。带 error 时如实展示；真测速失败（有 http/size）走原文案不变
    if (!r.ok) return `
      <div class="stat" style="border-color:var(--red)">
        <div class="label">${lbl}${r.iface ? ` (${r.iface})` : ''}</div>
        <div class="value" style="color:var(--red)">失败</div>
        <div class="sub">${r.error ? escapeHtml(r.error) : `HTTP ${r.http || '?'} / size ${r.size || 0}`}</div>
      </div>`;
    const cls = r.mbps > 100 ? 'green' : (r.mbps > 30 ? '' : 'warn');
    return `
      <div class="stat ${cls}">
        <div class="label">${lbl} (${r.iface})</div>
        <div class="value">${r.mbps} Mbps</div>
        <div class="sub">下载 ${fmtBytes(r.size)}</div>
      </div>`;
  };
  out.innerHTML = `
    <div class="grid" style="grid-template-columns:1fr 1fr">
      ${cell(r1, 'WAN1')}
      ${cell(r2, 'WAN2')}
    </div>
    <p class="small muted" style="margin-top:8px">⚠️ 默认 50MB / 8 秒上限。速度受测速源远近影响，仅供方向参考</p>
  `;
};

// ============ 模块: 网口 VLAN 配置 ============
MODULES.ports = async () => {
  const ver = currentModuleVer();
  $('#content').innerHTML = `<h1>🔌 网口 VLAN 配置</h1><div class="loading"><span class="spinner"></span></div>`;
  const d = await api('ports_get');
  if (ver !== currentModuleVer()) return;   // 已切走，别覆盖新模块
  $('#content').innerHTML = `
    <h1>🔌 网口 VLAN 配置</h1>
    <div class="hint">
      直接操作 <code>switch_vlan</code> 段（OpenWrt 标准）。<br>
      <strong>port 编号</strong>：0/5/6 通常是 CPU 端口（带 <code>t</code> = tagged），1-4 是物理 LAN 口。<br>
      格式举例：<code>1 5t</code> 表示 LAN1 + CPU5 tagged。
    </div>

    <h2>当前 switch_vlan 配置（${d.vlans.length} 条）</h2>
    <div class="card" style="padding:0">
      <table>
        <thead><tr><th>VID</th><th>VLAN</th><th>Ports</th><th>Device</th><th class="actions">操作</th></tr></thead>
        <tbody>
          ${d.vlans.length ? d.vlans.map(v => `<tr>
            <td><strong>${escapeHtml(v.vid)}</strong></td>
            <td>${escapeHtml(v.vlan)}</td>
            <td><code>${escapeHtml(v.ports)}</code></td>
            <td><code>${escapeHtml(v.device)}</code></td>
            <td class="actions">
              <input id="ports-vid-${escapeHtml(v.vid)}" value="${escapeHtml(v.ports)}" style="width:140px">
              <button class="warn" data-vid="${escapeHtml(v.vid)}" onclick="portsSet(this.dataset.vid, false)">🧪</button>
              <button class="green" data-vid="${escapeHtml(v.vid)}" onclick="portsSet(this.dataset.vid, true)">💾</button>
            </td>
          </tr>`).join('') : '<tr><td colspan="5" class="no-data">无 switch_vlan 配置</td></tr>'}
        </tbody>
      </table>
    </div>

    <h2>WAN 接口绑定</h2>
    <div class="card compact">
      <p>WAN1 走: <code>${escapeHtml(d.wan1_ifname)}</code></p>
      <p>WAN2 走: <code>${escapeHtml(d.wan2_ifname)}</code></p>
      <p class="small muted">这些是 PPPoE 跑的接口，要改去「VLAN / WAN」模块</p>
    </div>

    <div class="hint warn">
      ⚠️ 修改 switch_vlan 会影响物理网口行为：<br>
      • 改错可能让某个 LAN 口断网<br>
      • <strong>🧪 预览</strong>只做格式校验和变更预览，不写任何配置<br>
      • <strong>💾 保存</strong>会 uci commit（不自动 reload；下次 network reload / 重启后生效）
    </div>
  `;
};

window.portsSet = async (vid, save) => {
  const ports = $('#ports-vid-' + vid).value.trim();
  if (!/^[0-9 t]+$/.test(ports)) { toast('ports 格式: 数字+空格+t', 'err'); return; }
  // R105: 文案对齐后端实际行为 — 保存只 commit 不 reload，不会断网
  if (save && !confirm(`确定保存 VID=${vid} → ports="${ports}"？\n写入配置后需 network reload / 重启才生效。`)) return;
  const r = await api('ports_set_vlan', { vid, ports, save: save ? '1' : '0' });
  toast(r.ok ? r.log : ('错误: ' + r.error), r.ok ? 'ok' : 'err');
  // R105: 后端保存时并不触发 reload，原 8 秒空等无意义，1 秒后刷新读 commit 后的值即可
  if (r.ok && save) reloadModuleAfter('ports', 1000);
};

// ============ 模块: 节能模式 ============
MODULES.energy = async () => {
  const ver = currentModuleVer();
  $('#content').innerHTML = `<h1>🔋 节能模式</h1><div class="loading"><span class="spinner"></span></div>`;
  const d = await api('energy_status');
  if (ver !== currentModuleVer()) return;   // 已切走，别覆盖新模块
  // R171: energyStopUhttpd 的 confirm/告别屏文案要按看门狗状态分叉（本模块
  // 每次进入/toggle 后都重取 energy_status，状态足够新鲜）
  window._energyCronOn = !!d.cron_enabled;
  $('#content').innerHTML = `
    <h1>🔋 节能模式</h1>
    <div class="hint">
      面板自身资源占用控制。不影响 mwan3 / WG / DDNS / ShellCrash 等业务服务。
    </div>

    <h2>当前资源占用</h2>
    <div class="grid">
      <div class="stat green">
        <div class="label">uhttpd RSS</div>
        <div class="value">${d.rss_kb} KB</div>
        <div class="sub">${(d.rss_kb/1024).toFixed(1)} MB</div>
      </div>
      <div class="stat">
        <div class="label">uhttpd PID</div>
        <div class="value" style="font-size:16px">${d.uhttpd_pid || '-'}</div>
      </div>
      <div class="stat ${d.cron_enabled ? 'green' : ''}">
        <div class="label">后台 cron 监控</div>
        <div class="value">${d.cron_enabled ? '● 运行' : '○ 停止'}</div>
        <div class="sub">${d.cron_enabled ? '每分钟检查告警' : '不消耗 CPU'}</div>
      </div>
    </div>

    <h2>后台 cron 监控</h2>
    <div class="card">
      <p class="muted small" style="margin-bottom:12px">
        关闭后：失去未知设备/连接数/WAN 状态/服务异常 的告警推送。<br>
        每次 cron 执行约 0.3s CPU，每分钟一次 = ~0.5% 平均占用。<br>
        ⚠️ 停止是<strong>临时</strong>的：路由器重启 / 防火墙重载 / 点「修复固化链路」都会经自愈链自动重新启用
        （这条 cron 同时负责 token/日志/临时文件清理，设计上不允许永久停用）。
      </p>
      ${d.cron_enabled ? `
        <button class="warn" onclick="energyCronToggle(0)">⏸ 停止 cron 监控（省 CPU）</button>
      ` : `
        <button class="green" onclick="energyCronToggle(1)">▶ 启用 cron 监控</button>
      `}
    </div>

    <h2>极致省电（停 uhttpd 本身）</h2>
    <div class="card">
      <p class="muted small" style="margin-bottom:12px">
        ⚠️ 关闭后：<strong>本面板会立刻断开</strong>，无法通过浏览器访问。<br>
        ${d.cron_enabled
          ? '当前 cron 监控在跑：看门狗每分钟自检，发现面板停止会<strong>约 1 分钟内自动重启面板</strong>（刷新页面即可回来，无需 SSH）。想长时间停住请先停止上方 cron 监控。'
          : `cron 监控已停止，面板不会按分钟自动拉活（重启路由器 / 防火墙重载仍会经自愈链拉起）。<br>恢复方法：SSH 到 ${escapeHtml(location.hostname || '路由器IP')} 跑 <code>/data/wan2admin_init.sh start</code>`}
      </p>
      <button class="red" onclick="energyStopUhttpd()">⏻ 停止 uhttpd（释放 1.1 MB）</button>
    </div>

    <h2>常驻资源对照表</h2>
    <div class="card">
      <table>
        <tr><td>uhttpd 进程</td><td>~1.1 MB RSS</td><td class="muted small">访问时 CGI 临时 ~3 MB</td></tr>
        <tr><td>cron 任务</td><td>0 KB（只在执行时 ~2 MB）</td><td class="muted small">每分钟跑 0.3s</td></tr>
        <tr><td>缓存 /tmp/wan2admin_*</td><td>~156 KB</td><td class="muted small">告警 + token + 流量历史</td></tr>
        <tr><td>静态资源 /data/usr/www</td><td>~144 KB</td><td class="muted small">HTML + CSS + JS + CGI</td></tr>
        <tr><td><strong>总常驻</strong></td><td><strong>~1.4 MB</strong></td><td class="muted small">整体路由器 60% 内存使用率</td></tr>
      </table>
    </div>
  `;
};

window.energyCronToggle = async (enabled) => {
  const r = await api('energy_cron_toggle', { enabled: String(enabled) });
  // R130: 后端锁忙报错（flock 超时）原来被吞成裸「失败」— 全 app 唯一丢 r.error 的站点
  // R170: 停止文案如实说明是临时的 — ensure_cron 自愈链（开机 auto_start /
  // 防火墙 include 的 check / 修复固化链路）会在下次触发时重装看门狗行并
  // cron restart（chroot 真 dispatch 复现：disable 后跑 check 行即复活、
  // energy_status 翻回 enabled:true），原文案「不再消耗 CPU」暗示永久性。
  // 自愈重装是保护性设计不改：该 cron 独担 token GC / alerts·errors 日志
  // 封顶 / 流量 CSV 截断，永久停用 = tmpfs 无界增长（vm.panic_on_oom=2）
  toast(r.ok ? (enabled ? '✓ cron 监控已启用' : '✓ cron 已停止（临时 — 重启/防火墙重载后自愈链会自动重新启用）') : ('错误: ' + (r.error || '失败')), r.ok ? 'ok' : 'err', r.ok && !enabled ? 5000 : 3000);
  if (r.ok) loadModule('energy');
};

window.energyStopUhttpd = async () => {
  // R171: 「停止 uhttpd」原三处文案（卡片/confirm/告别屏）无条件宣称永久关闭
  // + SSH 恢复，但 cron 看门狗启用时（默认态）wan2admin-cron.sh 每分钟首查
  // `pgrep uhttpd.*0.0.0.0:7777`，失败即跑 /data/wan2admin_init.sh check →
  // start_panel 把面板拉活（chroot 真自愈链复现：stop 后 energy_status
  // pid=""，跑一次 cron 脚本 pid 复活）——「极致省电」实际 ≤60s，SSH 指引
  // 纯多余。与 R170「停止 cron」同族：自愈是保护性设计不改，文案按看门狗
  // 状态如实分叉；看门狗已停时原 SSH 文案本来就正确，原样保留
  const cronOn = !!window._energyCronOn;
  if (!confirm(cronOn
    ? '真要停止 web 面板？\n\n停止后浏览器立即断开。\n注意：cron 看门狗每分钟自检，约 1 分钟内会自动重启面板（想长停先停止 cron 监控）。'
    : '真要停止 web 面板？\n\n停止后浏览器立即断开。\n恢复需 SSH 跑: /data/wan2admin_init.sh start')) return;
  const r = await api('energy_uhttpd_stop', { confirm: 'YES_STOP_PANEL' });
  if (r.error) { toast('错误: ' + r.error, 'err'); return; }
  toast('uhttpd 1 秒后停止，再见！', 'warn', 5000);
  setTimeout(() => { document.body.innerHTML = cronOn
    ? '<div style="padding:40px;text-align:center;color:#aab4ad;background:#0f1115;height:100vh;font-family:sans-serif">⏻ 面板已停止<br><br>cron 看门狗约 1 分钟内会自动重启面板，稍后刷新此页即可回来。<br><span style="color:#6b7993">如需长时间停住：面板回来后先在节能页停止 cron 监控，再停 uhttpd。</span></div>'
    : '<div style="padding:40px;text-align:center;color:#aab4ad;background:#0f1115;height:100vh;font-family:sans-serif">⏻ 面板已关闭<br><br>恢复请 SSH 跑:<br><code style="background:#20252d;padding:8px 14px;border-radius:6px;color:#2dd4bf;display:inline-block;margin-top:10px">/data/wan2admin_init.sh start</code></div>'; }, 1500);
};

// ============ 模块: 一键优化向导 ============
MODULES.wizard = async () => {
  const ver = currentModuleVer();
  $('#content').innerHTML = `<h1>🪄 一键优化向导</h1><div class="loading"><span class="spinner"></span>体检中...</div>`;
  const d = await api('wizard_check');
  if (ver !== currentModuleVer()) return;   // 已切走，别覆盖新模块
  const color = d.score >= 90 ? 'green' : d.score >= 70 ? 'orange' : 'red';
  $('#content').innerHTML = `
    <h1>🪄 一键优化向导 <span class="right">
      <button class="ghost icon-only" onclick="loadModule('wizard')" title="重新检测">↻</button>
    </span></h1>
    <div class="card" style="text-align:center;padding:30px">
      <div style="font-size:64px;font-weight:700;color:var(--${color});line-height:1">${d.score}</div>
      <div class="muted">健康分（${d.label}）</div>
      <div style="margin-top:14px">
        <button class="green" onclick="wizardApplyRecommended()">✨ 应用推荐配置</button>
        <span class="muted small" style="margin-left:8px">balanced + sticky 600s + conntrack 上限</span>
      </div>
    </div>

    <h2>体检结果（${d.issues.length} 项）</h2>
    <div class="card" style="padding:0">
      <table>
        <thead><tr><th>等级</th><th>问题</th><th>建议修复</th></tr></thead>
        <tbody>
          ${d.issues.map(i => `<tr>
            <td><span class="tag ${i.sev==='err'?'bad':i.sev==='warn'?'warn':i.sev==='ok'?'ok':''}">${
              {err:'⛔ 严重',warn:'⚠️ 警告',info:'ℹ️ 提示',ok:'✅ 正常'}[i.sev] || i.sev
            }</span></td>
            <td>${escapeHtml(i.msg)}</td>
            <td class="muted small">${escapeHtml(i.fix || '')}</td>
          </tr>`).join('')}
        </tbody>
      </table>
    </div>

    <div class="hint">
      💡 推荐操作：<br>
      1. 仪表盘看实时双 WAN 状态<br>
      2. 流量审计每天看一遍是否有未知设备<br>
      3. 修改 mwan3 / VLAN 等关键配置先用「试运行」验证<br>
      4. 改完确认正常后去「固化自动化」点保存
    </div>
  `;
};

window.wizardApplyRecommended = async () => {
  if (!confirm('应用推荐配置？将设置：\n• mwan3 默认策略 = balanced\n• Sticky = 启用（600s）\n• conntrack_max → 131072\n\n会重启 mwan3（短暂可能影响连接）')) return;
  const r = await api('wizard_apply_recommended');
  if (r.ok) {
    // R135: 后端幂等门 — 已是推荐配置时零写零 mwan3 restart，文案与刷新时序如实跟随
    const noop = r.changed === false;
    toast(noop ? '✓ 已是推荐配置，无变更（未重启 mwan3）' : '✓ 已应用推荐配置（mwan3 重启中，5s 后刷新）', 'ok');
    // mwan3 restart 后端是裸 & 后台异步（本机无 nohup），等其稳定后再刷新（之前 1.5s 时 wizard_check 看到 mwan3=down → 评分崩）；无变更时无需等
    reloadModuleAfter('wizard', noop ? 1200 : 5000);
  } else {
    toast('错误: ' + (r.error || '未知'), 'err');
  }
};

// ============ 模块: DMZ 主机 ============
MODULES.dmz = async () => {
  const ver = currentModuleVer();
  $('#content').innerHTML = `<h1>🛡️ DMZ 主机 <span class="right"><button class="ghost icon-only" onclick="loadModule('dmz')" title="刷新">↻</button></span></h1>
    <div class="hint danger"><strong>安全提示：</strong>DMZ 会将来自互联网、未被其他规则处理的入站连接全部转发到指定 LAN 设备。该设备将直接暴露在公网侧，请勿用于普通电脑或设备；优先使用单端口转发。建议为目标设备设置固定 DHCP 地址并启用本机防火墙。</div>
    <div id="dmz-body"><div class="loading"><span class="spinner"></span>读取 DMZ 配置...</div></div>`;
  let d;
  try { d = await api('dmz_get'); } catch (e) {
    if (currentModuleVer() !== ver) return;
    const el = $('#dmz-body'); if (el) el.innerHTML = `<div class="hint danger">读取失败：${escapeHtml(e.message)}</div>`;
    return;
  }
  if (currentModuleVer() !== ver) return;
  if (d.ok === false || d.supported === false) { $('#dmz-body').innerHTML = `<div class="hint danger">${escapeHtml(d.error || '当前固件不支持 DMZ 配置。')}</div>`; return; }
  const enabled = !!(d.configured && d.enabled);
  $('#dmz-body').innerHTML = `<div class="card"><div class="row" style="justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap"><div><div class="label">状态 DMZ</div><strong>${enabled ? '已启用' : d.configured ? '已配置，当前关闭' : '未配置'}</strong></div><span class="tag ${enabled ? 'bad' : 'muted'}">${enabled ? '公网暴露' : '关闭'}</span></div>
    <label class="label" for="dmz-ip" style="display:block;margin-top:18px">LAN 设备 IPv4 地址</label>
    <input id="dmz-ip" type="text" inputmode="decimal" autocomplete="off" placeholder="192.168.31.100" value="${escapeHtml(d.ip || '')}" style="max-width:320px">
    <p class="muted small" style="margin-top:8px">${d.source === 'xiaomi' ? '检测到小米原生 DMZ：将原位更新 TCP/UDP 规则，并保留现有选项（包括 UDP 67 端口排除）。' : '未检测到小米原生 DMZ：将创建面板专用规则。'}</p>
    <div class="row" style="gap:8px;flex-wrap:wrap;margin-top:14px"><button class="green" onclick="dmzSave()">保存并启用 DMZ</button>${d.configured ? `<button class="warn" onclick="dmzDisable()" ${enabled ? '' : 'disabled'}>关闭 DMZ</button>` : ''}</div></div>
    <div class="hint"><strong>重要：</strong>DMZ 不等同于普通端口转发。启用后，该设备上的服务可能会暴露给互联网扫描和攻击。</div>`;
};

window.dmzSave = async () => {
  const input = $('#dmz-ip'); const ip = input ? input.value.trim() : ''; const parts = ip.split('.');
  if (parts.length !== 4 || parts.some(p => !/^(0|[1-9]\d{0,2})$/.test(p) || Number(p) > 255) || ip === '0.0.0.0' || ip === '255.255.255.255') { toast('请输入有效的 LAN 设备 IPv4 地址。', 'err'); return; }
  const confirmMessage = '为以下设备启用 DMZ：' + ip + '?\n\n所有未被其他规则处理的互联网入站连接都将转发到该设备。这会增加安全风险。';
  const translatedConfirm = window.BE6500I18n ? window.BE6500I18n.t(confirmMessage) : confirmMessage;
  if (!confirm(translatedConfirm)) return;
  try { const r = await api('dmz_set', { ip }); if (!r.ok) { toast(r.error || '启用 DMZ 失败。', 'err'); return; } toast('DMZ 已为以下设备启用：' + ip, 'ok'); loadModule('dmz'); } catch (e) { toast('DMZ 错误：' + e.message, 'err'); }
};
window.dmzDisable = async () => {
  const confirmMessage = '确定关闭 DMZ 吗？规则将保留，但不会生效。';
  if (!confirm(window.BE6500I18n ? window.BE6500I18n.t(confirmMessage) : confirmMessage)) return;
  try { const r = await api('dmz_disable'); if (!r.ok) { toast(r.error || '关闭 DMZ 失败。', 'err'); return; } toast('DMZ 已关闭。', 'ok'); loadModule('dmz'); } catch (e) { toast('DMZ 错误：' + e.message, 'err'); }
};
// ============ 模块: 网络接口（只读 / Round 98）============
// 列出 UCI 所有 interface section 的配置 + 运行时状态（MAC/MTU/state/RX/TX/实际 IP）
MODULES.netif = async () => {
  const ver = currentModuleVer();
  $('#content').innerHTML = `
    <h1>🔌 网络接口
      <span class="right">
        <button class="ghost icon-only" onclick="loadModule('netif')" title="刷新">↻</button>
      </span>
    </h1>
    <div class="hint">
      📖 <strong>完全只读</strong>：列出 <code>/etc/config/network</code> 里所有 interface 的配置和运行时状态。
      不写 UCI、不动网络配置。改 WAN/VLAN 请用「VLAN / WAN」「网口 VLAN」模块。
    </div>
    <div id="netif-body"><div class="loading"><span class="spinner"></span>读取接口...</div></div>
  `;
  let d;
  try { d = await api('network_interfaces'); }
  catch (e) {
    // R294: 与下行成功路径的 ver 门对齐 — netif→netif 重入（↻ 刷新）后，
    // 旧实例的 15s 超时 catch 不得把新实例刚渲染好的同名 #netif-body 盖成
    // 「加载失败」（null 检查只护「切走」，同名 ID 重入时元素非 null）
    if (currentModuleVer() !== ver) return;
    const el = $('#netif-body'); if (el) el.innerHTML = `<div class="hint danger">加载失败：${escapeHtml(e.message)}</div>`;
    return;
  }
  if (currentModuleVer() !== ver) return;
  const ifs = (d.interfaces || []).slice().sort((a, b) => String(a.name).localeCompare(String(b.name)));
  const stateTag = s => `<span class="tag ${s === 'up' ? 'ok' : s === 'unknown' ? 'warn' : 'bad'}">${escapeHtml(s || '?')}</span>`;
  const dash = '<span class="muted">-</span>';
  $('#netif-body').innerHTML = `
    <div class="card" style="padding:0;overflow-x:auto">
      <table>
        <thead><tr>
          <th>接口</th><th>协议</th><th>实际网卡</th><th>状态</th>
          <th>配置 IP</th><th>实际 IP</th><th>MAC</th><th>MTU</th>
          <th>累计 ↓ RX</th><th>累计 ↑ TX</th>
        </tr></thead>
        <tbody>
          ${ifs.map(i => `<tr>
            <td><strong>${escapeHtml(i.name || '')}</strong>${i.username ? `<br><span class="muted small">${escapeHtml(i.username)}</span>` : ''}</td>
            <td><code>${escapeHtml(i.proto || '?')}</code></td>
            <td><code>${escapeHtml(i.real_if || '')}</code></td>
            <td>${stateTag(i.state)}</td>
            <td>${i.cfg_ip ? `<code>${escapeHtml(i.cfg_ip)}</code>` : dash}</td>
            <td>${i.actual_ip ? `<code>${escapeHtml(i.actual_ip)}</code>` : dash}</td>
            <td>${i.mac ? `<code class="small">${escapeHtml(i.mac)}</code>` : dash}</td>
            <td>${i.mtu ? escapeHtml(String(i.mtu)) : dash}</td>
            <td>${i.rx_bytes ? fmtBytes(Number(i.rx_bytes)) : dash}</td>
            <td>${i.tx_bytes ? fmtBytes(Number(i.tx_bytes)) : dash}</td>
          </tr>`).join('')}
        </tbody>
      </table>
    </div>
    <p class="small muted" style="margin-top:8px">共 ${ifs.length} 个接口 · 配置 IP 来自 UCI，实际 IP 来自运行时 ifconfig</p>
  `;
};

// ============ 模块: WiFi 状态（只读 / Round 98）============
// iw dev 列出 radio + AP 接口 + 关联客户端（信号/速率/在线时长）。小米私有 daemon 配置不动。
MODULES.wifi = async () => {
  const ver = currentModuleVer();
  $('#content').innerHTML = `
    <h1>📶 WiFi 状态
      <span class="right">
        <button class="ghost icon-only" onclick="window._wifiForce=1;loadModule('wifi')" title="刷新">↻</button>
      </span>
    </h1>
    <div class="hint">
      📖 <strong>完全只读</strong>：通过 <code>iw dev</code> 读取无线电 / SSID / 信道 / 关联客户端。
      WiFi 配置由小米私有 daemon 管理，本面板不修改。
    </div>
    <div id="wifi-body"><div class="loading"><span class="spinner"></span>扫描无线接口...</div></div>
  `;
  let d;
  const wifiForce = window._wifiForce ? '1' : '';
  window._wifiForce = 0;
  try { d = await api('wifi_status', wifiForce ? { _force: '1' } : {}); }
  catch (e) {
    // R294: 重入守卫（netif catch 同轮同修）— 旧实例超时不得盖新实例健康渲染
    if (currentModuleVer() !== ver) return;
    const el = $('#wifi-body'); if (el) el.innerHTML = `<div class="hint danger">加载失败：${escapeHtml(e.message)}<br><span class="muted small">（路由器可能无 iw 工具或无无线网卡）</span></div>`;
    return;
  }
  if (currentModuleVer() !== ver) return;
  // R204: ok:false 透传（R201/R202/R203 同族，wifi 模块侧漏网）— 后端唯一 err
  // 「iw 工具不存在」回 HTTP 200 + {ok:false,error}，是合法 JSON 不走 api() 的
  // throw，上面 catch 永远接不到；原来 d.radios||[] 归空照走成功路径，渲染成
  // 捏造的「未检测到无线接口」空态 — 看着像路由器没有无线电，真正的「iw 工具
  // 不存在」被吞（catch 里那句「路由器可能无 iw 工具」恰是为此写的提示，却挂
  // 在此响应到不了的分支）。成功响应顶层无 ok 字段，=== false 零误伤
  if (d.ok === false) {
    const el = $('#wifi-body');
    if (el) el.innerHTML = `<div class="hint danger">加载失败：${escapeHtml(d.error || '未知错误')}<br><span class="muted small">（路由器可能无 iw 工具或无无线网卡）</span></div>`;
    return;
  }
  const radios = d.radios || [];
  const stations = d.stations || [];
  // 按接口分组客户端
  const byIface = {};
  for (const s of stations) { (byIface[s.iface] = byIface[s.iface] || []).push(s); }
  const sigClass = dbm => dbm >= -55 ? 'ok' : dbm >= -70 ? 'warn' : 'bad';
  const bandOf = freq => freq >= 5925 ? '6G' : freq >= 4900 ? '5G' : freq > 0 ? '2.4G' : '?';

  let html = '';
  if (radios.length === 0) {
    html = '<div class="card"><span class="muted">未检测到无线接口</span></div>';
  }
  for (const radio of radios) {
    for (const iface of (radio.interfaces || [])) {
      const clients = byIface[iface.name] || [];
      const isAp = iface.type === 'AP';
      html += `
        <div class="card" style="margin-bottom:12px">
          <div class="row" style="justify-content:space-between;flex-wrap:wrap;gap:8px">
            <div>
              <strong style="font-size:15px">${escapeHtml(iface.ssid || iface.name || '?')}</strong>
              ${iface.ssid ? `<span class="muted small"> · ${escapeHtml(iface.name)}</span>` : ''}
              <span class="tag ${isAp ? 'ok' : ''}" style="margin-left:6px">${escapeHtml(iface.type || '?')}</span>
            </div>
            <div class="muted small">phy#${escapeHtml(String(radio.phy))} · <code class="small">${escapeHtml(iface.mac || '')}</code></div>
          </div>
          <div class="row" style="gap:18px;margin-top:8px;flex-wrap:wrap">
            <span>频段 <strong>${bandOf(Number(iface.freq_mhz) || 0)}</strong></span>
            <span>信道 <strong>${escapeHtml(String(iface.channel || '?'))}</strong>${iface.freq_mhz ? ` <span class="muted small">(${escapeHtml(String(iface.freq_mhz))} MHz)</span>` : ''}</span>
            <span>带宽 <strong>${escapeHtml(String(iface.width_mhz || '?'))}</strong> MHz</span>
            ${iface.txpower_dbm ? `<span>功率 <strong>${escapeHtml(String(iface.txpower_dbm))}</strong> dBm</span>` : ''}
            ${isAp ? `<span>客户端 <strong>${clients.length}</strong></span>` : ''}
          </div>
          ${isAp && clients.length ? `
            <table style="margin-top:10px">
              <thead><tr><th>客户端 MAC</th><th>信号</th><th>↓ RX</th><th>↑ TX</th><th>在线时长</th></tr></thead>
              <tbody>
                ${clients.map(c => `<tr>
                  <td><code class="small">${escapeHtml(c.mac || '')}</code></td>
                  <td><span class="tag ${sigClass(Number(c.signal_dbm) || -100)}">${escapeHtml(String(c.signal_dbm ?? '?'))} dBm</span></td>
                  <td>${c.rx_mbps != null ? escapeHtml(String(c.rx_mbps)) + ' Mbps' : '<span class="muted">-</span>'}</td>
                  <td>${c.tx_mbps != null ? escapeHtml(String(c.tx_mbps)) + ' Mbps' : '<span class="muted">-</span>'}</td>
                  <td>${c.connected_sec != null ? fmtDuration(Number(c.connected_sec)) : '<span class="muted">-</span>'}</td>
                </tr>`).join('')}
              </tbody>
            </table>
          ` : (isAp ? '<p class="small muted" style="margin-top:8px">暂无关联客户端</p>' : '')}
        </div>`;
    }
  }
  // R171: radio 在但无虚拟接口时（`iw dev` 只出裸 phy#N — radio 被关/重配窗口，
  // 后端 R124b 起对空 phy 正确闭合 interfaces:[]）radios.length>0 走不进上面的
  // 空态分支、循环又零产出 → 整个 body 渲染成空白无任何说明（沙箱 fake iw +
  // headless Chrome 复现 #wifi-body innerHTML=""）。补显式空态
  if (!html) html = `<div class="card"><span class="muted">检测到 ${radios.length} 个无线电（phy），但当前没有已启用的无线接口 — radio 可能已被关闭</span></div>`;
  $('#wifi-body').innerHTML = html;
};

function fmtDuration(sec) {
  sec = Number(sec) || 0;
  if (sec < 60) return sec + 's';
  if (sec < 3600) return Math.floor(sec / 60) + 'm ' + (sec % 60) + 's';
  if (sec < 86400) return Math.floor(sec / 3600) + 'h ' + Math.floor((sec % 3600) / 60) + 'm';
  return Math.floor(sec / 86400) + 'd ' + Math.floor((sec % 86400) / 3600) + 'h';
}

// ============ 模块: 系统信息 ============
MODULES.sysinfo = async () => {
  const ver = currentModuleVer();
  $('#content').innerHTML = `
    <div class="page-head">
      <div>
        <div class="page-kicker">System</div>
        <h1>系统信息</h1>
        <p class="page-subtitle">LuCI 风格的状态、服务、日志和防火墙概览</p>
      </div>
      <div class="page-actions">
        <button class="ghost" onclick="loadModule('diag')"><svg class="i-md"><use href="#i-diag"/></svg> 诊断</button>
        <button class="ghost icon-only" onclick="loadModule('sysinfo')" title="刷新">↻</button>
      </div>
    </div>
    <div class="hint">本面板从不修改任何系统密码。需要改 root 密码请 SSH 后用 <code>passwd</code> 命令。</div>

    <h2>服务健康检查</h2>
    <div id="sys-health" class="card"><div class="loading"><span class="spinner"></span></div></div>

    <h2>系统维护</h2>
    <div class="card">
      <div class="row">
        <button class="ghost small" onclick="opsRestart('mwan3')">重启 mwan3</button>
        <button class="ghost small" onclick="opsRestart('dnsmasq')">重启 DNS</button>
        <button class="ghost small" onclick="opsRestart('agh')">重启 AdGuardHome</button>
        <button class="ghost small" onclick="opsRestart('firewall')">重载防火墙</button>
        <button class="ghost small" onclick="opsRestart('cron')">重启 cron</button>
        <button class="ghost small" onclick="opsRestart('wg')">重启 WG</button>
        <button class="warn small" onclick="opsRebootRouter()">重启路由器</button>
      </div>
    </div>

    <h2>防火墙概览</h2>
    <div id="sys-firewall" class="card"><div class="loading"><span class="spinner"></span></div></div>

    <h2>系统状态</h2>
    <div class="card">
      <pre id="sys-info">加载中...</pre>
    </div>

    <h2>错误日志（最近 100 条）</h2>
    <div class="card">
      <div class="row" style="margin-bottom:8px">
        <button class="gray" onclick="errlogShow()">查看</button>
        <span class="muted small">cron 任务/告警/异常的内部错误</span>
      </div>
      <pre id="errlog" class="hidden" style="max-height:300px"></pre>
    </div>

    <h2>备份配置</h2>
    <div class="card">
      <p class="small muted" style="margin-bottom:10px">
        打包 /etc/config + /etc/firewall.user + /etc/dnsmasq.d + wg0.conf 下载到本地<br>
        Web 直接下载需登录 cookie，本面板用 token 不便。推荐：本机直接调 deploy.sh 会自动备份。
      </p>
      <code class="small">./scripts/backup.sh   # 在 /Users/elvin/Developer/路由器管理/ 目录下</code>
    </div>

    <h2>关于</h2>
    <div class="card muted small">
      路由器管理面板 v1.0 · 仅本机 LAN 访问 · 密码继承系统 root（不修改）<br>
      代码: ~95 KB · 内存: ~2 MB · CGI 按需启动<br>
      Project: <code>/Users/elvin/Developer/路由器管理/</code>
    </div>
  `;
  const [r, h, persist, fw] = await Promise.all([
    api('sys_info'),
    api('sys_health'),
    api('freeze_get').catch(() => null),
    api('firewall_get').catch(() => null)
  ]);
  // R113: 全站模块加载器守卫最后一个缺口 — 4 个请求期间切走后 #sys-info 等
  // 容器已销毁，直写 textContent/innerHTML 抛 TypeError（loadModule catch 的
  // ver 守卫把它静默吞掉 = 无声异常）；sysinfo→sysinfo 快速重入时旧响应还会
  // 把陈旧数据先写进新页面
  if (ver !== currentModuleVer()) return;
  $('#sys-info').textContent = r.info || '(无)';
  const memUsed = h.mem ? h.mem.used_pct : Math.round(100 - (h.mem_free_kb*100 / 524288));
  // R218: 「剩余」与 used_pct 同口径 — used_pct 是 MemAvailable 基准
  // （后端 (total-avail)*100/total，dashboard「内存」卡与 procs「内存使用」卡
  // 同一口径），原「剩余」却取 MemFree（不含可回收页缓存）：同一行两个数字
  // 互相矛盾 — 40% 已用 × 512MB ⇒ 剩 ~300MB，行上却写 40MB（按剩余反推是
  // 92% 已用），Linux 页缓存越满偏差越大且恒偏悲观。后端 sys_health 一直
  // 同时返回 mem.avail_kb，取它即与 used_pct 精确互补（used% + 剩余/total
  // ≈ 100%，仅整数舍入差）；h.mem 缺席的死兜底路径维持 MemFree —
  // 那条 pct 本就按 free 推算，口径自洽
  const memFreeKb = h.mem ? h.mem.avail_kb : h.mem_free_kb;
  // R257: 条色 → var（亮色轨道 --bg #f6f8f5 上 #48d048/#f0a848 仅 1.89:1
  // 几乎隐形，WCAG 1.4.11 需 3:1；var 后 3.53/2.98/4.40，暗色 ≥7:1 维持）
  const memBar = `<div class="bar"><div style="width:${memUsed}%; background:${memUsed>80?'var(--red)':memUsed>60?'var(--orange)':'var(--green)'}"></div></div>`;
  const persistOff = persist && persist.enabled === false;
  const persistOk = persist && !persistOff && persist.startup_script && persist.firewall_include && persist.auto_start && persist.cron_watchdog;
  const aghCnt = Number(h.svc.agh ?? -1);
  const st = h.storage || {};
  const fmtSto = (kb, warnKb) => kb == null || kb < 0 ? '-' : `<span class="tag ${kb < warnKb ? 'warn' : 'ok'} small">${(kb / 1024).toFixed(1)} MB</span>`;
  $('#sys-health').innerHTML = `
    <table>
      <tr><td>cron 上次运行</td><td>${h.cron_last_run ? new Date(h.cron_last_run*1000).toLocaleString() + ' (' + fmtAge(h.cron_age_sec) + ')' : '<span class="muted">未运行</span>'}</td></tr>
      <tr><td>内存使用</td><td><strong>${memUsed}%</strong> &nbsp; 剩余 ${(memFreeKb/1024).toFixed(1)} MB ${memBar}</td></tr>
      <tr><td>闪存余量</td><td>other_vol ${fmtSto(st.other_vol_kb, 1536)} &nbsp; /data/usr ${fmtSto(st.usr_kb, 1024)} &nbsp; /data ${fmtSto(st.data_kb, 1024)}</td></tr>
      <tr><td>系统负载</td><td><code>${h.loadavg || '?'}</code></td></tr>
      <tr><td>固化链路</td><td><span class="tag ${persistOff ? '' : (persistOk ? 'ok' : 'bad')}">${persistOff ? '已关闭' : (persistOk ? '正常' : '需修复')}</span> <button class="ghost small" onclick="loadModule('freeze')" style="margin-left:8px">查看</button></td></tr>
      <tr><td>面板（本身）</td><td><span class="tag ${h.svc.panel?'ok':'bad'}">${h.svc.panel?'● 运行':'○ 停止'}</span></td></tr>
      <tr><td>mwan3</td><td><span class="tag ${h.svc.mwan3?'ok':'bad'}">${h.svc.mwan3?'● 运行':'○ 停止'}</span></td></tr>
      <tr><td>WireGuard</td><td><span class="tag ${h.svc.wg?'ok':'bad'}">${h.svc.wg?'● 运行':'○ 停止'}</span></td></tr>
      <tr><td>dual-ddns</td><td><span class="tag ${h.svc.ddns?'ok':'bad'}">${h.svc.ddns?'● 定时任务在':'○ 未注册'}</span></td></tr>
      <tr><td>ShellCrash</td><td><span class="tag ${h.svc.crash?'ok':'bad'}">${h.svc.crash?'● 运行':'○ 停止'}</span></td></tr>
      ${aghCnt >= 0 ? `<tr><td>AdGuardHome</td><td><span class="tag ${aghCnt === 1 ? 'ok' : aghCnt > 1 ? 'warn' : 'bad'}">${aghCnt === 1 ? '● 运行' : aghCnt > 1 ? `⚠ 重复实例 ×${aghCnt}` : '○ 停止'}</span></td></tr>` : ''}
    </table>
    ${(h.hot && h.hot.length) ? `<h3 style="margin-top:14px">📊 /data 磁盘热点 Top ${h.hot.length}</h3>
      <table class="small">
        ${h.hot.map(x => `<tr><td><code>${escapeHtml(x.path)}</code></td><td style="text-align:right">${(x.kb/1024).toFixed(1)} MB</td></tr>`).join('')}
      </table>` : ''}
    ${(h.logs && h.logs.length) ? `<h3 style="margin-top:14px">📋 最近日志文件（${h.logs.length}）</h3>
      <table class="small">
        ${h.logs.map(x => `<tr><td><code>${escapeHtml(x.name)}</code></td><td style="text-align:right">${fmtBytes(x.size)}</td><td class="muted">${new Date(x.mtime*1000).toLocaleString()}</td></tr>`).join('')}
      </table>` : ''}`;

  $('#sys-firewall').innerHTML = fw ? `
    <table>
      <thead><tr><th>链</th><th>行数</th></tr></thead>
      <tbody>
        <tr><td>INPUT</td><td>${Number(fw.chains?.input) || 0}</td></tr>
        <tr><td>FORWARD</td><td>${Number(fw.chains?.forward) || 0}</td></tr>
        <tr><td>NAT PREROUTING</td><td>${Number(fw.chains?.nat_pre) || 0}</td></tr>
        <tr><td>NAT POSTROUTING</td><td>${Number(fw.chains?.nat_post) || 0}</td></tr>
        <tr><td>MANGLE PREROUTING</td><td>${Number(fw.chains?.mangle) || 0}</td></tr>
      </tbody>
    </table>
    ${fw.port_forwards ? `<h3>端口转发</h3><pre style="max-height:220px">${escapeHtml(fw.port_forwards)}</pre>` : '<p class="muted small" style="margin-top:10px">未发现 DNAT 端口转发。</p>'}
  ` : '<span class="muted">防火墙概览加载失败</span>';
};

window.opsRestart = async (service) => {
  const label = { mwan3:'mwan3', dnsmasq:'DNS', agh:'AdGuardHome', firewall:'防火墙', cron:'cron', wg:'WireGuard', network:'network' }[service] || service;
  if (!confirm(`确认执行：${label} ${service === 'firewall' || service === 'network' ? '重载' : '重启'}？`)) return;
  const r = await api('ops_restart_service', { service });
  toast(r.ok ? (r.msg || '操作已提交') : ('错误: ' + (r.error || '失败')), r.ok ? 'ok' : 'err');
  // R104: wg 分支后端全后台化（up.sh 约 +1s 才开跑）→ 刷新延迟拉到 4s
  if (r.ok) reloadModuleAfter('sysinfo', service === 'wg' ? 4000 : 2500);
};

window.opsRebootRouter = async () => {
  const ans = prompt('整个路由器将重启，所有连接会断开约 60-90 秒。\n\n输入「重启」二字确认：');
  if (ans !== '重启') { toast('已取消', 'warn'); return; }
  const r = await api('ops_reboot_router', { confirm: 'YES_REBOOT_ROUTER' });
  toast(r.ok ? r.msg : ('错误: ' + (r.error || '失败')), r.ok ? 'warn' : 'err', 8000);
};

window.errlogShow = async () => {
  const el = $('#errlog');
  el.classList.remove('hidden');
  el.textContent = '加载中...';
  // R106: catch 补上 — 原来失败时"加载中..."卡死 + unhandledrejection 红 toast
  let r;
  try { r = await api('errlog_get'); }
  catch (e) { el.textContent = '加载失败：' + e.message; return; }
  if (!r.entries || r.entries.length === 0) {
    el.textContent = '(无错误)';
    return;
  }
  el.textContent = r.entries.map(e => e.text).join('\n');
};

// ============ 模块: 进程监控（on-demand，不开页面 0 占用）============
// Round 92: 加 top 风格实时 CPU%（snapshot diff）+ 实时模式（Poller 受 Page Visibility 保护）
let procState = { sort: 'cpu', limit: 30, filter: '', live: false };

MODULES.procs = async () => {
  const ver = currentModuleVer();
  $('#content').innerHTML = `
    <h1>🧠 进程监控
      <span class="right">
        <button class="ghost icon-only" onclick="loadModule('procs')" title="刷新">↻</button>
      </span>
    </h1>
    <div class="hint">
      📌 <strong>on-demand 设计</strong>：on 时扫 /proc，关页 → 0 后台 CPU。
      实时模式打开 3s 一刷（标签切走自动暂停 — Page Visibility 钩子）。
      <strong>CPU% 用 top 风格 snapshot diff</strong>：本次和上次扫描间的 delta_jiffies / delta_total × cores ×100。首次访问无基线显示 0%。概览「CPU 使用」同口径（无基线帧标「开机平均」）。
    </div>

    <h2>系统概览</h2>
    <div id="procs-summary"><div class="loading"><span class="spinner"></span></div></div>

    <h2>📋 进程列表
      <span class="muted small" style="margin-left:8px">
        排序:
        <button class="ghost small ${procState.sort==='cpu'?'active':''}" onclick="procsSetSort('cpu')" title="实时 CPU%（snapshot diff）">CPU%</button>
        <button class="ghost small ${procState.sort==='mem'?'active':''}" onclick="procsSetSort('mem')">内存</button>
        <button class="ghost small ${procState.sort==='pid'?'active':''}" onclick="procsSetSort('pid')">PID</button>
      </span>
      <span class="muted small" style="margin-left:16px">
        显示:
        <button class="ghost small ${procState.limit===15?'active':''}" onclick="procsSetLimit(15)">15</button>
        <button class="ghost small ${procState.limit===30?'active':''}" onclick="procsSetLimit(30)">30</button>
        <button class="ghost small ${procState.limit===50?'active':''}" onclick="procsSetLimit(50)">50</button>
        <button class="ghost small ${procState.limit===100?'active':''}" onclick="procsSetLimit(100)">100</button>
      </span>
      <span class="muted small" style="margin-left:16px">
        <label style="display:inline-flex;gap:4px;align-items:center;cursor:pointer">
          <input type="checkbox" id="proc-live" ${procState.live?'checked':''} onchange="procsToggleLive()"> 实时 (3s)
        </label>
      </span>
      <span class="muted small" style="margin-left:16px">
        <input id="proc-filter" placeholder="按命令过滤..." value="${escapeHtml(procState.filter)}" oninput="procsApplyFilter()" style="width:160px;font-size:12px;padding:2px 8px">
      </span>
    </h2>
    <div id="procs-table"><div class="loading"><span class="spinner"></span>扫描 /proc/...</div></div>
  `;
  await procsReload();
  // 注册实时 poller（Page Visibility 切走自动暂停，跟 dashboard / traffic 共享 Poller 机制）
  if (procState.live && currentModuleVer() === ver) {
    Poller.start('procs-live', procsReload, 3000);
  }
};

window.procsSetSort = (s) => { procState.sort = s; loadModule('procs'); };
window.procsSetLimit = (n) => { procState.limit = n; loadModule('procs'); };
window.procsApplyFilter = () => {
  procState.filter = ($('#proc-filter').value || '').toLowerCase();
  procsRenderTable();
};
window.procsToggleLive = () => {
  procState.live = !!$('#proc-live')?.checked;
  if (procState.live) {
    Poller.start('procs-live', procsReload, 3000);
  } else {
    Poller.stop('procs-live');
  }
};

async function procsReload() {
  // R167: 切排序/条数竞态 — 本函数被 3s live poller 帧与排序/显示按钮
  // （procsSetSort/SetLimit → loadModule 新首帧）两路并发调用，HTTP 响应可
  // 乱序返回：旧 sort=cpu 的慢响应会把刚渲染好的内存排序表整块覆盖（按钮
  // 高亮「内存」、表头写着 RSS、行序却是 CPU 倒序），且 lastResult 被旧数据
  // 毒化 — 之后的过滤输入都基于错序数据重渲染；live 关闭时无下一帧自愈
  // （node 提取真函数乱序复现）。sort/limit 是进函数时的快照，返回后与当前
  // 选择不一致即丢弃本帧；失败分支同守卫 — 旧帧的超时不该把健康的新帧
  // live 模式关掉、更不该拿旧参数的报错盖掉新表
  // R294: 补模块重入守卫 — R167 的 sort/limit 快照在 procs→procs 重入
  // （↻ 刷新 / 同值排序按钮）时值不变拦不住：旧实例在飞帧的 15s 超时 catch
  // 会把新实例的健康表盖成「扫描失败」，还把模块级共享的 procState.live
  // 关掉 + Poller.stop 杀死新实例刚起的 live poller；旧帧慢成功同样把陈旧
  // 快照写回 lastResult（此后过滤/重渲染全基于旧数据）。ver 快照统一收口，
  // 同实例内 poller 帧 ver 恒等不受影响
  const mver = currentModuleVer();
  const sort = procState.sort, limit = procState.limit;
  const stale = () => sort !== procState.sort || limit !== procState.limit;
  let r;
  try { r = await api('proc_list', { sort, limit }); }
  catch (e) {
    if (mver !== currentModuleVer()) return;
    if (stale()) return;
    // 实时模式失败 → 关掉 poller 防 401 循环
    if (procState.live) { procState.live = false; const cb=$('#proc-live'); if(cb)cb.checked=false; Poller.stop('procs-live'); }
    const el = $('#procs-table'); if (el) el.innerHTML = `<span class="hint danger">扫描失败：${escapeHtml(e.message)}</span>`;
    return;
  }
  if (mver !== currentModuleVer()) return;
  if (stale()) return;
  procState.lastResult = r;
  const s = r.summary;
  const memUsedPct = Math.round(s.mem_used_kb * 100 / s.mem_total_kb);
  // CPU% 信息（用 cpu_idle_pct 反推：100-idle = 使用率）
  const cpuUsedPct = Math.max(0, Math.min(100, Math.round(100 - parseFloat(s.cpu_idle_pct || 0))));
  // R217: cpu_win_sec ≥0 → 区间实测（与进程行 snapshot-diff 同口径）；
  // -1 → 无基线回落开机累计平均，如实标注防止把常数当实时值读
  const cpuWin = (s.cpu_win_sec === undefined || s.cpu_win_sec < 0) ? '开机平均' : `过去 ${s.cpu_win_sec}s`;
  const summaryEl = $('#procs-summary');
  if (summaryEl) summaryEl.innerHTML = `
    <div class="grid">
      <div class="stat"><div class="label">进程数</div><div class="value">${s.proc_count}</div></div>
      <div class="stat ${cpuUsedPct>80?'orange':cpuUsedPct>50?'':'green'}">
        <div class="label">CPU 使用</div>
        <div class="value">${cpuUsedPct}%</div>
        <div class="sub">${s.cores||1} 核 · load ${s.loadavg} · ${cpuWin}</div>
      </div>
      <div class="stat ${memUsedPct>90?'orange':memUsedPct>75?'':'green'}">
        <div class="label">内存使用</div>
        <div class="value">${memUsedPct}%</div>
        <div class="sub">${(s.mem_used_kb/1024).toFixed(0)} / ${(s.mem_total_kb/1024).toFixed(0)} MB</div>
      </div>
    </div>`;
  procsRenderTable();
}

function procsRenderTable() {
  const r = procState.lastResult;
  if (!r) return;
  const filter = (procState.filter || '').toLowerCase();
  const rows = r.procs.filter(p => !filter || p.cmd.toLowerCase().includes(filter) || p.comm.toLowerCase().includes(filter));
  const sortLabel = procState.sort === 'mem' ? 'RSS' : procState.sort === 'cpu' ? 'CPU%' : 'PID';
  // snapshot_age: 0 / -1 → 首次访问无基线；>0 → 显示 "过去 Xs"
  const snapAge = r.summary?.snapshot_age_sec;
  const cpuColHint = (snapAge === undefined || snapAge < 0)
    ? '<span class="muted small" title="首次扫描无基线，下次起显示">（首次 0%）</span>'
    : `<span class="muted small">（过去 ${snapAge}s）</span>`;
  const cores = r.summary?.cores || 1;
  const el = $('#procs-table');
  if (!el) return;
  el.innerHTML = rows.length === 0 ? '<span class="muted">无匹配进程</span>' : `
    <div class="card">
      <table>
        <thead><tr>
          <th>PID</th>
          <th>用户</th>
          <th>状态</th>
          <th>名称</th>
          <th class="actions">RSS</th>
          <th class="actions">CPU% ${cpuColHint}</th>
          <th>命令</th>
        </tr></thead>
        <tbody>
          ${rows.map(p => {
            const pct = parseFloat(p.cpu_pct || 0);
            // 颜色热度（按 100% / core 阈值）
            const pctClass = pct > 80 ? 'bad' : pct > 30 ? 'warn' : pct > 5 ? '' : 'muted';
            const pctDisplay = pct > 0 ? pct.toFixed(1) + '%' : '<span class="muted">—</span>';
            return `<tr ${p.self?'style="background:rgba(96,165,250,.06);cursor:pointer"':'style="cursor:pointer"'} onclick="procShowDetail(${p.pid})">
              <td><code>${p.pid}</code> ${p.self?'<span class="tag ok small">★ 本面板</span>':''}</td>
              <td class="muted small">root</td>
              <td><span class="tag ${p.state==='R'?'warn':p.state.startsWith('Z')?'bad':'ok'} small">${escapeHtml(p.state)}</span></td>
              <td><strong>${escapeHtml(p.comm)}</strong></td>
              <td class="actions">${(p.rss_kb/1024).toFixed(1)} MB</td>
              <td class="actions"><span class="${pctClass}">${pctDisplay}</span></td>
              <td><code class="small" title="${escapeHtml(p.cmd)}">${escapeHtml(p.cmd.slice(0, 80))}${p.cmd.length>80?'...':''}</code></td>
            </tr>`;
          }).join('')}
        </tbody>
      </table>
      <p class="small muted" style="margin-top:8px">
        显示 ${rows.length} / ${r.procs.length} 条 · 按 ${sortLabel} 倒序 · CPU% 上限 ${cores * 100}%（${cores} 核）· ★ 本面板进程 · 点行看详情
      </p>
    </div>`;
}

// R188: 跨 PID 乱序守卫 — 快速连点两行时先点的慢响应会把后点进程的模态框
// 整个替换掉，屏上挂着错误进程的详情（wgViewConf 同轮同族）
let _procDetailSeq = 0;
window.procShowDetail = async (pid) => {
  const seq = ++_procDetailSeq;
  let d;
  try { d = await api('proc_detail', { pid }); }
  catch (e) { if (seq === _procDetailSeq) toast('请求失败: ' + e.message, 'err'); return; }
  if (seq !== _procDetailSeq) return;   // 已点了更新的行，本响应作废
  if (d.ok === false) { toast(d.error || '查询失败', 'err'); return; }
  // 简易 modal（用现有 dialog 风格 — 浮层 + 阴影）
  const old = $('#proc-modal');
  if (old) old.remove();
  // 防监听器泄漏：快速双击两行时 old.remove() 只删 DOM，
  // 上一个 modal 挂在 document 上的 ESC 监听会一直留着 — 这里显式解绑
  if (window._procModalEsc) {
    document.removeEventListener('keydown', window._procModalEsc);
    window._procModalEsc = null;
  }
  const modal = document.createElement('div');
  modal.id = 'proc-modal';
  modal.style.cssText = 'position:fixed;inset:0;background:rgba(0,0,0,.55);z-index:1000;display:flex;align-items:center;justify-content:center';
  // 关闭：点蒙层 / ESC 键 / 关闭按钮
  const close = () => {
    modal.remove();
    document.removeEventListener('keydown', escHandler);
    if (window._procModalEsc === escHandler) window._procModalEsc = null;
  };
  const escHandler = (e) => { if (e.key === 'Escape') close(); };
  window._procModalEsc = escHandler;
  document.addEventListener('keydown', escHandler);
  modal.onclick = (e) => { if (e.target === modal) close(); };
  // 用 originally-passed pid（防 d.pid 不一致 — 后端可能返回不同 schema）
  const dispPid = d.pid != null ? d.pid : pid;
  modal.innerHTML = `
    <div class="card" role="dialog" aria-labelledby="proc-modal-title" style="max-width:760px;width:90%;max-height:80vh;overflow:auto">
      <div class="row" style="margin-bottom:10px;align-items:center">
        <h2 id="proc-modal-title" style="margin:0">进程 ${escapeHtml(String(dispPid))}</h2>
        <button class="ghost icon-only" style="margin-left:auto" id="proc-modal-close" title="ESC 关闭">✕</button>
      </div>
      <table>
        <tr><td style="width:120px">exe</td><td><code class="small">${escapeHtml(d.exe || '?')}</code></td></tr>
        <tr><td>cwd</td><td><code class="small">${escapeHtml(d.cwd || '?')}</code></td></tr>
        <tr><td>fd 数</td><td>${Number(d.fd_count)||0}</td></tr>
        <tr><td>cmdline</td><td><code class="small">${escapeHtml(d.cmdline || '?')}</code></td></tr>
      </table>
      <h3 style="margin-top:14px">/proc/${escapeHtml(String(dispPid))}/status</h3>
      <pre style="background:var(--bg);padding:10px;border-radius:6px;font-size:12px;white-space:pre-wrap">${escapeHtml(d.status || '')}</pre>
    </div>`;
  document.body.appendChild(modal);
  modal.querySelector('#proc-modal-close').onclick = close;
  // 自动 focus 关闭按钮（键盘用户立刻能 Esc）
  modal.querySelector('#proc-modal-close').focus();
};

// ============ 模块: IP 连接分析（on-demand）============
// 反向 DNS + 在线 IP 分类缓存：sessionStorage 持久化（仅本浏览器会话；不占路由器）
// 每项: { name, org, country, category, ts }；带 LRU + TTL 防爆配额
const RDNS_MAX_ENTRIES = 500;
const RDNS_TTL_MS = 24 * 3600 * 1000;
const rdnsCache = (() => {
  try {
    const parsed = JSON.parse(sessionStorage.getItem('rdns_cache') || '{}');
    // 一次性清陈旧（ts 缺失或 >24h）
    const now = Date.now();
    for (const k of Object.keys(parsed)) {
      const e = parsed[k];
      if (!e || typeof e !== 'object' || (e.ts && now - e.ts > RDNS_TTL_MS)) delete parsed[k];
    }
    return parsed;
  } catch { return {}; }
})();
let _rdnsDirty = false;
let _rdnsSaveTimer = null;
function _rdnsScheduleSave() {
  _rdnsDirty = true;
  if (_rdnsSaveTimer) return;
  _rdnsSaveTimer = setTimeout(() => {
    _rdnsSaveTimer = null;
    if (!_rdnsDirty) return;
    _rdnsDirty = false;
    try {
      // 超出 cap → 按 ts 升序删最老的
      const keys = Object.keys(rdnsCache);
      if (keys.length > RDNS_MAX_ENTRIES) {
        const sorted = keys.map(k => [k, rdnsCache[k].ts || 0]).sort((a, b) => a[1] - b[1]);
        const drop = sorted.length - RDNS_MAX_ENTRIES;
        for (let i = 0; i < drop; i++) delete rdnsCache[sorted[i][0]];
      }
      sessionStorage.setItem('rdns_cache', JSON.stringify(rdnsCache));
    } catch {}
  }, 500);   // 防抖
}
function rdnsGet(ip) {
  const e = rdnsCache[ip];
  if (e && e.ts && Date.now() - e.ts > RDNS_TTL_MS) { delete rdnsCache[ip]; return undefined; }
  return e;
}
function rdnsPut(ip, data) {
  const d = typeof data === 'string' ? { name: data } : { ...data };
  d.ts = Date.now();
  rdnsCache[ip] = d;
  _rdnsScheduleSave();
}

// 从 org/asname/reverse 推断行业类别
function classifyIP(info) {
  if (!info) return null;
  const t = (info.org + ' ' + info.asname + ' ' + (info.isp||'') + ' ' + (info.name||'')).toLowerCase();
  // 顺序很重要：先具体后泛
  const rules = [
    [/googlevideo|youtube/i,                 '📺 YouTube'],
    // R207: 泛 CDN 备选里去掉 cloudflare — 它把下一行专属规则完全遮蔽（先泛后具体
    // 违反上面注释的排序原则），Cloudflare 目标恒渲染成泛化「CDN」，专属标签成死规则
    [/akamai|fastly|cloudfront|edgecast|stackpath/i, '🌐 CDN'],
    [/cloudflare/i,                          '🌐 Cloudflare'],
    [/aws|amazon|amazonaws/i,                '☁️ AWS'],
    [/azure|microsoft/i,                     '☁️ Microsoft'],
    [/gcp|google\s*cloud|google llc/i,       '☁️ Google Cloud'],
    [/oracle\s*cloud|oraclecloud/i,          '☁️ Oracle Cloud'],
    [/digitalocean|linode|vultr|hetzner/i,   '☁️ VPS'],
    [/google/i,                              '🟢 Google'],
    [/apple/i,                               '🍎 Apple'],
    [/microsoft/i,                           '🔵 Microsoft'],
    [/meta|facebook|instagram|whatsapp/i,    '🟣 Meta'],
    [/tencent|qq\.com|weixin/i,              '🇨🇳 腾讯'],
    [/alibaba|aliyun|taobao/i,               '🇨🇳 阿里'],
    [/bytedance|tiktok|douyin/i,             '🇨🇳 字节'],
    [/baidu/i,                               '🇨🇳 百度'],
    [/jingdong|jd\.com/i,                    '🇨🇳 京东'],
    [/xiaomi|miui/i,                         '🇨🇳 小米'],
    [/huawei/i,                              '🇨🇳 华为'],
    [/netflix/i,                             '🎬 Netflix'],
    [/spotify/i,                             '🎵 Spotify'],
    [/github/i,                              '💻 GitHub'],
    [/openai|anthropic/i,                    '🤖 AI'],
    [/china\s*telecom|chinanet/i,            '📡 电信'],
    [/china\s*unicom|chinaunicom/i,          '📡 联通'],
    [/china\s*mobile|chinamobile/i,          '📡 移动'],
    [/dns|level3|public-resolver/i,          '🔍 DNS 解析'],
  ];
  for (const [re, label] of rules) if (re.test(t)) return label;
  return null;
}

// 是否私网 / 多播 / 链路本地
function isPrivateIP(ip) {
  return /^(10\.|192\.168\.|169\.254\.|22[4-9]\.|23\d\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip);
}

// 批量调用 ip-api.com 在线分类（免费，无 API key，单次 100 IP）
// 关键：完全在浏览器跑，不经过路由器；缓存命中即跳过
async function ipApiBatch(ips) {
  if (!ips.length) return [];
  // 兜底：去掉私网 IP（避免把内网信息泄露给第三方 + 浪费配额）
  ips = ips.filter(ip => !isPrivateIP(ip));
  if (!ips.length) return [];
  // 配额保护：ip-api 免费版单批 100 IP / 分钟 45 次
  // 超出时截到 50，前端给提示（之前没限 → 大流量时静默丢请求）
  if (ips.length > 50) {
    toast(`公网 IP 超 50 (${ips.length})，仅查前 50 个`, 'warn', 4000);
    ips = ips.slice(0, 50);
  }
  try {
    // ip-api.com 免费版仅 HTTP，HTTPS 是付费。如果面板用 HTTPS，
    // 浏览器会拦截 mixed-content 请求 — try/catch 兜住，UI 提示用户。
    const r = await fetch('http://ip-api.com/batch?fields=status,country,org,isp,as,asname,reverse,query', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(ips.map(q => ({ query: q }))),
    });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    return await r.json();
  } catch (e) {
    if (location.protocol === 'https:') {
      toast(`ip-api.com 仅 HTTP，HTTPS 页面浏览器拦了 mixed-content。请用 http://${location.host}/ 访问。`, 'warn', 6000);
    } else {
      toast('ip-api.com 不可达：' + (e.message || e), 'warn', 4000);
    }
    return [];
  }
}

let ipState = { ip: '', lastResult: null };

MODULES.ipanalysis = async () => {
  $('#content').innerHTML = `
    <h1>🔍 IP 连接分析
      <span class="right">
        <button class="ghost icon-only" onclick="loadModule('ipanalysis')" title="刷新">↻</button>
      </span>
    </h1>
    <div class="hint">
      🎯 <strong>用途</strong>：盯单个内网设备，看它在跟谁建立连接、跑什么协议、走哪条 WAN。
      只在你点【分析】时跑一次 — 不开页面 0 占用。
    </div>

    <h2>选择内网 IP</h2>
    <div class="card">
      <div class="row" style="gap:10px">
        <input id="ip-input" placeholder="192.168.x.x" value="${escapeHtml(ipState.ip)}" style="flex:1;max-width:200px">
        <button class="green" onclick="ipAnalyze()">🔍 分析</button>
        <button class="ghost" onclick="ipPickFromDevices()" style="margin-left:auto">📋 从设备清单挑</button>
      </div>
      <div id="ip-pick-list" class="hidden" style="margin-top:10px"></div>
    </div>

    <div id="ip-result"></div>
  `;
  if (ipState.ip) ipAnalyze();
};

window.ipPickFromDevices = async () => {
  const box = $('#ip-pick-list');
  if (!box.classList.contains('hidden')) { box.classList.add('hidden'); return; }
  box.classList.remove('hidden');
  box.innerHTML = '<div class="loading"><span class="spinner"></span>加载设备...</div>';
  // R106: catch 补上 — 原来失败时 spinner 卡死 + unhandledrejection 红 toast
  let r;
  try { r = await api('traffic_by_device'); }
  catch (e) { box.innerHTML = `<span class="muted">加载失败：${escapeHtml(e.message)}</span>`; return; }
  const top = (r.devices || []).slice().sort((a,b) => (b.connections||0) - (a.connections||0)).slice(0, 12);
  // d.ip 已被后端校验为 192.168.x.x 格式，但通过 dataset 走 escape 路径更稳
  box.innerHTML = `<div class="row" style="flex-wrap:wrap;gap:6px">${top.map(d => `
    <span class="chip" data-ip="${escapeHtml(d.ip)}" onclick="document.getElementById('ip-input').value=this.dataset.ip; ipAnalyze(); document.getElementById('ip-pick-list').classList.add('hidden')">
      ${escapeHtml(d.hostname || d.ip)}<span class="num">${Number(d.connections)||0}</span>
    </span>`).join('')}</div>`;
};

// R189: 乱序守卫（R167/R188 序号族漏网站点）— #ip-result 与 ipState.lastResult
// 都按进函数时的 ip 快照写入，无任何 staleness 守卫：快速换目标（设备 chip
// 一点一个 / 模块重入自动分析与手点并发）时，先点 IP 的慢响应会把后点 IP
// 刚渲染好的分析整页盖回去，且 ipState.lastResult 一并翻旧 — 此后点「批量
// 反查」反查的是旧设备的 top_dst（写错 IP 的 rdns 缓存）；catch 路径同险
// （旧点击的超时冒充新点击报「查询失败」，盖掉健康结果）。node 提取真函数
// 乱序复现三场景全中。序号守卫：落笔前非最新序号即丢弃 — 最后一次点击永远赢
let _ipAnalyzeSeq = 0;
window.ipAnalyze = async () => {
  const ip = $('#ip-input').value.trim();
  if (!ip) { toast('请输入或选择 IP', 'warn'); return; }
  ipState.ip = ip;
  const seq = ++_ipAnalyzeSeq;
  const out = $('#ip-result');
  out.innerHTML = '<div class="loading"><span class="spinner"></span>读取 conntrack...</div>';
  // R106: catch 补上 — 原来失败时 spinner 卡死 + unhandledrejection 红 toast
  let r;
  try { r = await api('ip_connections', { ip, limit: 15 }); }
  catch (e) {
    if (seq !== _ipAnalyzeSeq) return;   // 已有更新的一次点击，本响应作废
    out.innerHTML = `<div class="hint danger">查询失败：${escapeHtml(e.message)}</div>`; return;
  }
  if (seq !== _ipAnalyzeSeq) return;
  if (!r.total && r.total !== 0) {
    out.innerHTML = `<div class="hint danger">查询失败：${escapeHtml(r.error || '未知错误')}</div>`;
    return;
  }
  ipState.lastResult = r;
  // R208: 同 devExpand 的 WAN 标签修复 — token 整词匹配（在未 trim 的原串上，
  // 末 token 的尾空格才在）+ 双标记先判混合；单标记行为与原一致，其余照旧
  // 展示原始 marks
  const wanLabel = (() => {
    const raw = r.wan_marks || '';
    const marks = raw.trim();
    if (!marks) return '<span class="muted">未识别</span>';
    const w1 = raw.includes('mark=256 '), w2 = raw.includes('mark=512 ');
    if (w1 && w2) return '🟢🔵 混合 (mark 256+512)';
    if (w1) return '🟢 WAN1 (mark 256)';
    if (w2) return '🔵 WAN2 (mark 512)';
    return `<code class="small">${escapeHtml(marks)}</code>`;
  })();
  out.innerHTML = `
    <h2>📊 概览 <span class="muted small">${escapeHtml(r.hostname)} · ${escapeHtml(r.mac)}</span></h2>
    <div class="grid">
      <div class="stat ${r.total>500?'orange':''}">
        <div class="label">活跃连接</div>
        <div class="value">${r.total}</div>
      </div>
      <div class="stat">
        <div class="label">WAN 出口</div>
        <div class="value" style="font-size:14px">${wanLabel}</div>
        <div class="sub muted small">marks: ${escapeHtml(r.wan_marks)}</div>
      </div>
      <div class="stat">
        <div class="label">协议分布</div>
        <div class="value" style="font-size:14px">${r.by_proto.map(p => `<span class="tag ok small">${p.proto} ${p.count}</span>`).join(' ')}</div>
      </div>
    </div>

    ${r.flags.length ? `<div class="hint danger" style="margin-top:10px">${
      r.flags.map(f => `${f.level==='warn'?'🚨':'ℹ️'} ${escapeHtml(f.msg)}`).join('<br>')
    }</div>` : '<div class="hint" style="margin-top:10px"><span class="tag ok"><span class="dot"></span>无异常迹象</span></div>'}

    <div class="grid" style="grid-template-columns:1fr 1fr;margin-top:14px">
      <div>
        <h3>🎯 目的 IP Top ${r.top_dst.length}</h3>
        <div class="card">
          <table>
            <thead><tr><th>目的</th><th class="actions">连接数</th><th class="actions">操作</th></tr></thead>
            <tbody>
              ${r.top_dst.map(d => `<tr>
                  <td><code>${escapeHtml(d.dst)}</code> <span id="rdns-${d.dst.replace(/\./g,'_')}" class="muted small"></span></td>
                  <td class="actions"><strong>${Number(d.count)||0}</strong></td>
                  <td class="actions"><button class="ghost small" data-ip="${escapeHtml(d.dst)}" onclick="ipReverseLookup(this.dataset.ip)">↻ 分析</button></td>
                </tr>`).join('')}
            </tbody>
          </table>
          <button class="green small" style="margin-top:8px" onclick="ipReverseLookupAll()">🔍 批量反查 + 在线分类</button>
          <span class="muted small" style="margin-left:8px">通过 ip-api.com 识别 ISP / CDN / 厂商（浏览器直接调，不占路由器）</span>
        </div>
      </div>
      <div>
        <h3>🔌 目的端口 Top ${r.top_dport.length}</h3>
        <div class="card">
          <table>
            <thead><tr><th>端口</th><th>常见服务</th><th class="actions">次数</th></tr></thead>
            <tbody>
              ${r.top_dport.map(d => `<tr>
                <td><code>${d.port}</code></td>
                <td class="muted small">${portService(d.port)}</td>
                <td class="actions"><strong>${d.count}</strong></td>
              </tr>`).join('')}
            </tbody>
          </table>
        </div>
      </div>
    </div>

    <h3 style="margin-top:14px">📈 连接状态分布</h3>
    <div class="card">
      <div class="row" style="flex-wrap:wrap;gap:8px">
        ${r.by_state.map(s => `<span class="tag ${s.state==='ESTABLISHED'?'ok':s.state==='TIME_WAIT'?'warn':''} small">${s.state}: ${s.count}</span>`).join('')}
      </div>
    </div>`;
  // 渲染完表后，把缓存中的分类信息塞进每行（命中即显示，无网络往返）
  for (const d of r.top_dst) renderRdnsCell(d.dst);
};

function renderRdnsCell(ip) {
  const cell = $('#rdns-' + ip.replace(/\./g, '_'));
  if (!cell) return;
  const c = rdnsGet(ip);
  if (!c) { cell.textContent = ''; return; }
  const parts = [];
  if (c.category) parts.push(`<span class="tag ok small">${escapeHtml(c.category)}</span>`);
  if (c.org && c.org !== '?') parts.push(`<span class="muted small">${escapeHtml(c.org.slice(0,30))}</span>`);
  if (c.country) parts.push(`<span class="muted small">${escapeHtml(c.country)}</span>`);
  if (c.name && c.name !== '?') parts.push(`<span class="muted small">· ${escapeHtml(c.name.slice(0,40))}</span>`);
  cell.innerHTML = parts.join(' ');
}

window.ipReverseLookup = async (ip) => {
  // 1. 缓存命中 → 不发请求
  if (rdnsGet(ip)) { renderRdnsCell(ip); return; }
  // 2. 内网 IP 不查 ip-api（防泄露 / 节省配额），打个标
  if (isPrivateIP(ip)) {
    rdnsPut(ip, { name: '?', org: '内网', country: '', category: '🏠 私网' });
    renderRdnsCell(ip);
    return;
  }
  // 3. 走路由器 rDNS（nslookup 本地）+ 在线 ip-api 分类，并行
  // R106: catch 补上 — 原来失败只冒 unhandledrejection 红 toast
  let rdns, ipapi;
  try {
    [rdns, ipapi] = await Promise.all([
      api('ip_reverse_lookup', { ips: ip }),
      ipApiBatch([ip]),
    ]);
  } catch (e) { toast('反查失败: ' + e.message, 'err'); return; }
  // R187: 批量两站点（R104 ipReverseLookupAll / R186 devBulkClassify）已改成
  // 「双空不写缓存留待重试」，单查这里仍无条件 rdnsPut — HTTPS 页 mixed-content
  // 必拦 ip-api（恒 []）+ 目标无 PTR（rDNS 返 '?'）时，全空负结果被写进 24h
  // 缓存：此后每次点「↻ 分析」都在第一行命中缓存渲染空 cell，静默无操作且
  // 整个会话不再重试（HTTP 页撞上 ip-api 45 req/min 限速的 429 同样中招，
  // 限速 1 分钟就过、缓存却挡 24h）。对齐批量口径：后端 '?' 视为无结果，
  // 双空不写缓存 + 明示可重试；rDNS '?' 时 name 回落 ip-api reverse 字段
  const rname0 = (rdns.results && rdns.results[0]) ? rdns.results[0].name : '?';
  const rname = (rname0 && rname0 !== '?') ? rname0 : '';
  const info = (ipapi[0] && ipapi[0].status === 'success') ? ipapi[0] : null;
  if (!info && !rname) {
    toast('该 IP 无 rDNS 记录且 ip-api 无结果（未缓存，可重试）', 'warn');
    return;
  }
  const data = {
    name: rname || (info && info.reverse) || '?',
    org: info ? info.org || info.isp || '?' : '?',
    country: info ? info.country || '' : '',
    category: classifyIP(info),
  };
  rdnsPut(ip, data);
  renderRdnsCell(ip);
};

window.ipReverseLookupAll = async () => {
  const r = ipState.lastResult;
  if (!r) return;
  let cachedCount = 0;
  const toFetch = [];
  for (const d of r.top_dst) {
    // 私网 / 多播跳过（含 docker / k8s 常用的 172.17-31 段）
    if (isPrivateIP(d.dst)) {
      if (!rdnsGet(d.dst)) {
        rdnsPut(d.dst, { name: '?', org: '内网', country: '', category: '🏠 私网' });
      }
      renderRdnsCell(d.dst);
      cachedCount++;
      continue;
    }
    if (rdnsGet(d.dst)) { renderRdnsCell(d.dst); cachedCount++; }
    else toFetch.push(d.dst);
  }
  const ips = toFetch.slice(0, 30);   // ip-api 上限 100，留余量
  if (!ips.length) {
    toast(`✓ 全部 ${cachedCount} 个命中缓存`, 'ok');
    return;
  }
  toast(`缓存 ${cachedCount} 个，反查 + 分类 ${ips.length} 个 (并行)…`, 'info');
  // 并行：路由器 rDNS + 浏览器→ip-api.com
  // R106: catch 补上 — 原来失败只冒 unhandledrejection 红 toast
  let rdns, ipapi;
  try {
    [rdns, ipapi] = await Promise.all([
      api('ip_reverse_lookup', { ips: ips.slice(0, 10).join(',') }), // rDNS 限 10
      ipApiBatch(ips),
    ]);
  } catch (e) { toast('批量反查失败: ' + e.message, 'err'); return; }
  const rdnsMap = {};
  for (const item of (rdns.results || [])) rdnsMap[item.ip] = item.name;
  // R104 修复：原来只遍历 ipapi 结果 — ip-api 不可达时（HTTPS 页 mixed-content
  // 必然拦截，ipApiBatch 返回 []）路由器 rDNS 查回来的名字全被丢弃不渲染，
  // 而单个查询 ipReverseLookup 却正确降级。改为按 ipapi 建索引、遍历请求列表，
  // rDNS-only 结果也入缓存并渲染（与单查行为一致）。
  const infoMap = {};
  for (const info of ipapi) {
    if (info && info.status === 'success' && info.query) infoMap[info.query] = info;
  }
  for (const ip of ips) {
    const info = infoMap[ip];
    // 后端 rDNS 无结果时返回 "?"，视为无结果
    const rname = (rdnsMap[ip] && rdnsMap[ip] !== '?') ? rdnsMap[ip] : '';
    if (!info && !rname) continue;  // 两路都没结果 → 不写缓存，下次可重试
    rdnsPut(ip, {
      name: rname || (info && info.reverse) || '?',
      org: info ? info.org || info.isp || '?' : '?',
      country: info ? info.country || '' : '',
      category: classifyIP(info),
    });
    renderRdnsCell(ip);
  }
  toast(`✓ 反查 + 分类 ${ips.length} 个完成`, 'ok');
};

// 常见端口 → 服务名
const PORT_SVC = {
  20:'ftp-data',21:'ftp',22:'ssh',23:'telnet',25:'smtp',53:'dns',
  80:'http',110:'pop3',123:'ntp',143:'imap',161:'snmp',
  443:'https',445:'smb',465:'smtps',587:'smtp-sub',
  993:'imaps',995:'pop3s',
  1194:'openvpn',1433:'mssql',1883:'mqtt',1900:'ssdp',
  3000:'web',3306:'mysql',3389:'rdp',
  5060:'sip',5222:'xmpp',5353:'mdns',5432:'postgres',5683:'coap',5900:'vnc',5938:'teamviewer',
  6379:'redis',6881:'bittorrent',7777:'本面板',
  8080:'http-alt',8443:'https-alt',
  9090:'web-admin',9876:'ddns-go',9999:'shellcrash',
  10000:'webmin',27017:'mongodb',
  51820:'wireguard',
};
function portService(port) {
  return PORT_SVC[port] || (port >= 49152 ? '动态端口' : '?');
}

// ============ 工具 ============
function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[c]));
}

// ============ 主题切换：系统 → 暗 → 亮 → 系统 ... ============
function applyTheme(mode) {
  const root = document.documentElement;
  if (mode === 'system') root.removeAttribute('data-theme');
  else root.setAttribute('data-theme', mode);
  const btn = $('#theme-btn');
  if (btn) {
    // 用扁平 SVG，跟随模式变图：system=半月 / dark=月 / light=太阳
    const sym = { system: 'i-theme', dark: 'i-theme', light: 'i-theme' }[mode] || 'i-theme';
    btn.innerHTML = `<svg class="i-md"><use href="#${sym}"/></svg>`;
    btn.title = `主题: ${mode === 'system' ? '跟随系统' : mode === 'dark' ? '暗色' : '亮色'} (点切换)`;
  }
  // 同步浏览器顶栏色
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) {
    const effective = mode === 'system'
      ? (matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark')
      : mode;
    meta.setAttribute('content', effective === 'light' ? '#f6f8f5' : '#0f1115');
  }
}
// R249: localStorage 读侧白名单（rdnsCache sessionStorage 解析防线同款 —
// 读侧防线须独立成立，R110 原则）。非法值（手改/同源其他工具写入/陈旧残留）
// 原样进 cycleTheme 的三键映射表必 miss 出 undefined，setItem 按 Web Storage
// 规范把字符串 "undefined" 写回 → 之后每次点击永远 miss：主题按钮从此永久
// 失灵（toast 还谎报「亮色」），且 applyTheme(undefined) 落下
// data-theme="undefined" — CSS 侧 :not(dark):not(light) 按跟随系统渲染，
// meta theme-color 却按暗色写死，页面亮、顶栏暗分叉（node 逐字提取复现：
// 一次污染即被面板自己持久化成死锁）。白名单外一律归一为 system，
// 合法值三态循环逐字节不变。
function themeMode() {
  const m = localStorage.getItem('theme');
  return m === 'dark' || m === 'light' || m === 'system' ? m : 'system';
}
window.cycleTheme = () => {
  const next = { system: 'dark', dark: 'light', light: 'system' }[themeMode()];
  localStorage.setItem('theme', next);
  applyTheme(next);
  toast(`主题: ${next === 'system' ? '跟随系统' : next === 'dark' ? '暗色' : '亮色'}`, 'ok', 1500);
};
// 启动时应用持久化主题
applyTheme(themeMode());
// 系统主题变了，跟着变（仅在 mode=system 时）
matchMedia('(prefers-color-scheme: light)').addEventListener('change', () => {
  if (themeMode() === 'system') applyTheme('system');
});

// ============ 启动 ============
// 导航点击
$('#nav').addEventListener('click', e => {
  const a = e.target.closest('a');
  if (a && a.dataset.m) {
    // R244: 修饰键点击交还浏览器默认 — R243 补 href 后锚点承诺了标准链接语义
    // （中键 auxclick 已天然开新标签页），但 Ctrl/Cmd+点击走的是 click 事件，
    // 原无条件 preventDefault 把「新标签页打开 #module 深链」吞成当前页切模块
    // （Shift=新窗口、Alt=下载 同被吞）。放行后新标签页经既有 hash 路由
    // （enterApp 读 location.hash + MODULES null 原型白名单）落回同一模块；
    // 当前页 URL 不变。普通点击 / Enter 触发（无修饰键）行为逐字节不变
    if (e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    loadModule(a.dataset.m);
  }
});

// hash 路由（去重：loadModule 内部 location.hash = name 也会触发本事件，
// 不比对 _currentModule 的话每次导航点击都双重加载 = 所有 API 请求 ×2）
window.addEventListener('hashchange', () => {
  // R245: 登录屏守卫（快捷键 handler 的 #app hidden 门同款，本处漏网）—
  // logout 的 location.reload 保留 hash 历史，登录屏上按「后退」/改 hash 会
  // 无鉴权跑 loadModule：首个 API 回 code:401，api() 强制整页 reload，正在
  // 输入的密码被清空（node vm 真 handler 提取复现）。登录屏只让 hash 静默
  // 变化，登录后 enterApp 读 location.hash 落回同一模块 — 深链语义不变；
  // null 守卫兜 energyStopUhttpd 告别屏（body 已整体替换，#app 不存在）。
  // 登录态（#app 可见）路径逐字节不变
  const app = $('#app');
  if (!app || app.classList.contains('hidden')) return;
  const m = location.hash.slice(1);
  if (m && (MODULES[m] || SUBTAB_GROUPS[m]) && m !== _currentModule) loadModule(m);
});

// ============ 键盘快捷键 ============
document.addEventListener('keydown', e => {
  // 只在主面板激活时
  // R249: null 守卫 — energyStopUhttpd 告别屏把 document.body.innerHTML 整体
  // 替换后 #app 不存在，本 document 级监听仍存活，原来任何按键都在首行抛
  // TypeError（R245 hashchange 同族同修的漏网点；Esc 分支的 $('#toasts') 同样
  // 已缺席，靠此门一并挡住）
  const app = $('#app');
  if (!app || app.classList.contains('hidden')) return;

  // Esc - 关闭所有 toast
  if (e.key === 'Escape') {
    $$('.toast', $('#toasts')).forEach(t => closeToast(t));
    return;
  }

  // 数字键 1-9 切换模块
  if (e.key >= '1' && e.key <= '9' && !e.ctrlKey && !e.metaKey && !e.altKey) {
    const tag = document.activeElement.tagName;
    if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
    const navItems = $$('#nav a');
    const idx = parseInt(e.key) - 1;
    if (navItems[idx]) {
      e.preventDefault();
      loadModule(navItems[idx].dataset.m);
    }
    return;
  }

  // R - 刷新当前模块
  if (e.key === 'r' && !e.ctrlKey && !e.metaKey) {
    const tag = document.activeElement.tagName;
    if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
    if (_currentModule) {
      e.preventDefault();
      loadModule(_currentModule);
    }
  }
});

// 自动登录检查
(async () => {
  const t = sessionStorage.getItem('token');
  if (!t) return;
  try {
    const j = await api('ping');
    // R113: ping 免鉴权 — 原来 j.ok 恒真，陈旧 token（路由器重启 / 4h GC 后必现）
    // 照样 enterApp，首个模块请求 401 才 removeToken + 整页 reload 回登录屏。
    // 后端 ping 现回报 authed 真假；!== false 兼容旧后端（无字段 = 原行为）
    if (j.ok && j.authed !== false) enterApp();
    else sessionStorage.removeItem('token');
  } catch (e) {
    sessionStorage.removeItem('token');
  }
})();
