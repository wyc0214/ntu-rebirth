/* 重生之我要奪回屬於我的學分
 * 內容來自 data.js（由 tools/build.py 從 content/game.toml 產生）。
 * 每一關的後續內容都加密，只有輸入正確答案才解得開。
 *
 * 兩種玩法：
 *   單機：一支手機在上方切換魂、魄兩條線，進度只存在這支手機。
 *   組隊：index.html 設定 window.TEAM_MODE = true 才會出現。兩支手機各走一條線，
 *         透過 sync.js（Firebase）即時同步。
 */
(() => {
  'use strict';

  const G = window.GAME;
  if (!G) { document.getElementById('app').textContent = '找不到 data.js，請先執行 python3 tools/build.py'; return; }
  const SALT = G.meta.salt;
  const LINES = ['hun', 'pho']; // 教學部長建議：魂線放前面
  const TEAM_ON = !!window.TEAM_MODE;
  const SCRIPT_URL = (document.currentScript && document.currentScript.src) || location.href;
  const STORE = 'ntu-rebirth:save:v' + G.version + (window.GAME_CHANNEL ? ':' + window.GAME_CHANNEL : '');
  const ADMIN_STORE = 'ntu-rebirth:admin:v' + G.version;
  const REDUCED = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;
  const NUM = ['一', '二', '三', '四', '五', '六', '七', '八', '九', '十'];
  const $app = document.getElementById('app');
  const $modal = document.getElementById('modal-root');

  /* ================================================================ crypto
   * 必須和 tools/build.py 一致：SHA-256、KDF、keystream、XOR。 */
  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);
  const W = new Uint32Array(64);
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));

  function sha256(bytes) {
    const len = bytes.length;
    const padded = (((len + 9) + 63) >> 6) << 6;
    const buf = new Uint8Array(padded);
    buf.set(bytes);
    buf[len] = 0x80;
    const dv = new DataView(buf.buffer);
    dv.setUint32(padded - 4, (len * 8) >>> 0);
    dv.setUint32(padded - 8, Math.floor(len / 0x20000000));
    let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a,
        h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    for (let off = 0; off < padded; off += 64) {
      for (let i = 0; i < 16; i++) W[i] = dv.getUint32(off + i * 4);
      for (let i = 16; i < 64; i++) {
        const a = W[i - 15], b = W[i - 2];
        const s0 = rotr(a, 7) ^ rotr(a, 18) ^ (a >>> 3);
        const s1 = rotr(b, 17) ^ rotr(b, 19) ^ (b >>> 10);
        W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
      }
      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let i = 0; i < 64; i++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + K[i] + W[i]) | 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0;
      h4 = (h4 + e) | 0; h5 = (h5 + f) | 0; h6 = (h6 + g) | 0; h7 = (h7 + h) | 0;
    }
    const out = new Uint8Array(32);
    const ov = new DataView(out.buffer);
    [h0, h1, h2, h3, h4, h5, h6, h7].forEach((v, i) => ov.setUint32(i * 4, v >>> 0));
    return out;
  }

  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
  const fromHex = (h) => new Uint8Array(h.match(/../g).map((x) => parseInt(x, 16)));
  const xorBytes = (a, b) => a.map((x, i) => x ^ b[i]);

  /** 和 build.py 的 normalize() 一致：全形轉半形、轉大寫、只留文字與數字。 */
  function normalize(text) {
    return Array.from(String(text).normalize('NFKC').toUpperCase())
      .filter((ch) => /[\p{L}\p{N}]/u.test(ch)).join('');
  }
  const digest = (n) => toHex(sha256(enc.encode(SALT + '\n' + n)));
  const kdf = (n) => sha256(enc.encode(SALT + '\nKEY\n' + n));

  /** 答案對了回傳內容金鑰（hex），不對回傳 null。 */
  function tryUnlock(entries, input) {
    const n = normalize(input);
    if (!n || !entries) return null;
    const h = digest(n);
    const hit = entries.find((e) => e.h === h);
    return hit ? toHex(xorBytes(fromHex(hit.w), kdf(n))) : null;
  }

  function openBox(b64, keyHex) {
    const bin = atob(b64);
    const data = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) data[i] = bin.charCodeAt(i);
    const seed = new Uint8Array(36);
    seed.set(fromHex(keyHex));
    const sv = new DataView(seed.buffer);
    for (let j = 0, pos = 0; pos < data.length; j++, pos += 32) {
      sv.setUint32(32, j);
      const ks = sha256(seed);
      for (let i = 0; i < 32 && pos + i < data.length; i++) data[pos + i] ^= ks[i];
    }
    return JSON.parse(dec.decode(data));
  }

  /* ================================================================ state */
  let S = loadSave();
  const ui = { screen: 'title', sheet: null, bookTab: null, bookSem: 0 };
  let ADMIN = loadAdmin();

  function loadSave() {
    try {
      const s = JSON.parse(localStorage.getItem(STORE));
      if (s && s.v === G.version) { s.seen = s.seen || {}; s.part = s.part || {}; s.fill = s.fill || {}; return s; }
    } catch (e) { /* 私密模式或被清除 */ }
    return null;
  }
  function localSave() {
    try { localStorage.setItem(STORE, JSON.stringify(S)); } catch (e) { /* 存不了就算了，遊戲照玩 */ }
  }
  function save() {
    localSave();
    if (S && S.team) schedulePush();
  }
  function loadAdmin() {
    try { return JSON.parse(sessionStorage.getItem(ADMIN_STORE)); } catch (e) { return null; }
  }
  function freshState() {
    const d = new Date();
    return {
      v: G.version, startedAt: Date.now(), gameDate: `${d.getMonth() + 1} 月 ${d.getDate()} 日`,
      stage: 'prologue', keys: {}, pos: { pho: 1, hun: 1 }, active: 'hun',
      hints: {}, merged: false, overlapOpen: false, ending: null, seen: {}, part: {}, fill: {},
    };
  }
  const seen = (k) => !!(S && S.seen && S.seen[k]);
  // 檔案紙上自己填的格子：打字就記下來，切走再回來還在
  let fillTimer = 0;
  document.addEventListener('input', (e) => {
    const el = e.target;
    if (!S || !el.dataset || !el.dataset.fill) return;
    const page = S.fill[el.dataset.fill] || (S.fill[el.dataset.fill] = {});
    if (el.value) page[el.dataset.k] = el.value; else delete page[el.dataset.k];
    clearTimeout(fillTimer);
    fillTimer = setTimeout(save, 300);
  });
  document.addEventListener('keydown', (e) => {
    const el = e.target;
    if (e.key !== 'Enter' || !el.dataset || !el.dataset.fill) return;
    e.preventDefault();
    const all = [...document.querySelectorAll('input[data-fill]')];
    const nx = all[all.indexOf(el) + 1];
    if (nx) nx.focus(); else el.blur();
  });
  const markSeen = (k) => { if (S) { S.seen[k] = 1; save(); } };

  /* ---------- 解密後的內容（只放記憶體） ---------- */
  const cache = {};
  function box(name) {
    if (!(name in cache)) {
      const k = S && S.keys[name];
      try { cache[name] = k ? openBox(G.boxes[name], k) : null; } catch (e) { cache[name] = null; }
    }
    return cache[name];
  }
  const resetCache = () => Object.keys(cache).forEach((k) => delete cache[k]);

  /* ================================================================ 組隊同步
   * 共用：stage、keys、hints、merged、overlapOpen、ending、epoch（雲端 teams/{代碼}）
   * 各自：pos、active、seen、part、fill、team（只在這支手機）
   * 進度只會增加，所以兩邊取聯集；後台改進度時 epoch 加一，以那一份為準。 */
  const STAGES = ['lobby', 'prologue', 'first', 'gate', 'choose', 'play'];
  const stageRank = (s) => STAGES.indexOf(s);
  const net = { conn: null, connecting: null, unwatch: null, remote: null, state: 'off', members: [], lineOf: {}, timer: 0, retry: 0 };
  const encK = (k) => String(k).replace(/\//g, '|');
  const decK = (k) => String(k).replace(/\|/g, '/');
  const mapKeys = (o, f) => Object.fromEntries(Object.entries(o || {}).map(([k, v]) => [f(k), v]));
  const withTimeout = (p, ms) => Promise.race([p, new Promise((_, no) => setTimeout(() => no(new Error('timeout')), ms))]);
  const myUid = () => (net.conn ? net.conn.uid : null);
  const myLine = () => (S && S.team ? S.team.line : S ? S.active : null);
  /** 隊友走的線；不知道就是 null */
  function mateLine() {
    const me = myUid();
    const u = Object.keys(net.lineOf).find((k) => k !== me);
    return u ? net.lineOf[u] : null;
  }

  function connectSync() {
    if (net.conn) return Promise.resolve(net.conn);
    if (!net.connecting) {
      net.connecting = withTimeout(import(new URL('sync.js', SCRIPT_URL).href).then((m) => m.connect()), 20000)
        .then((c) => (net.conn = c))
        .catch((e) => { net.connecting = null; throw e; });
    }
    return net.connecting;
  }

  function sharedOf(s) {
    return {
      v: G.version, epoch: s.epoch || 0, startedAt: s.startedAt, gameDate: s.gameDate, stage: s.stage,
      keys: mapKeys(s.keys, encK), hints: mapKeys(s.hints, encK),
      merged: !!s.merged, overlapOpen: !!s.overlapOpen, ending: s.ending || null,
    };
  }
  function readRemote(d) {
    return {
      epoch: d.epoch || 0, stage: d.stage || 'lobby', startedAt: d.startedAt, gameDate: d.gameDate,
      keys: mapKeys(d.keys, decK), hints: mapKeys(d.hints, decK),
      merged: !!d.merged, overlapOpen: !!d.overlapOpen, ending: d.ending || null,
    };
  }

  /** 開始監看這一隊；連不上就每 10 秒再試一次。 */
  async function startTeam() {
    if (!S || !S.team || net.unwatch) return;
    clearTimeout(net.retry);
    try {
      await connectSync();
    } catch (e) {
      net.state = 'offline'; patchMate();
      net.retry = setTimeout(startTeam, 10000);
      return;
    }
    if (!S || !S.team || net.unwatch) return;
    const code = S.team.code;
    net.unwatch = net.conn.watch(code, (d, meta) => onRemote(code, d, meta), (e) => {
      console.warn('同步中斷', e);
      net.state = 'error'; patchMate();
      stopTeam();
      net.retry = setTimeout(startTeam, 10000);
    });
  }
  function stopTeam() {
    if (net.unwatch) net.unwatch();
    Object.assign(net, { unwatch: null, remote: null, members: [], lineOf: {} });
  }

  function onRemote(code, d, meta) {
    if (!S || !S.team || S.team.code !== code || !d) return;
    net.state = meta.fromCache ? 'offline' : 'ok';
    const me = myUid();
    if (!(d.members || []).includes(me)) return kicked();
    const before = viewSig();
    const wasLobby = S.stage === 'lobby';
    const r = readRemote(d);
    net.remote = r; net.members = d.members || []; net.lineOf = d.lineOf || {};
    if (r.epoch > (S.epoch || 0)) {
      // 有人用後台改過進度：整份照雲端
      Object.assign(S, { epoch: r.epoch, stage: r.stage, keys: { ...r.keys }, hints: { ...r.hints }, merged: r.merged, overlapOpen: r.overlapOpen, ending: r.ending });
    } else if (r.epoch === (S.epoch || 0)) {
      for (const [k, v] of Object.entries(r.keys)) if (!S.keys[k]) S.keys[k] = v;
      for (const [k, v] of Object.entries(r.hints)) if ((S.hints[k] || 0) < v) S.hints[k] = v;
      if (stageRank(r.stage) > stageRank(S.stage)) S.stage = r.stage;
      if (r.merged) S.merged = true;
      if (r.overlapOpen) S.overlapOpen = true;
      if (r.ending && !S.ending) S.ending = r.ending;
    }
    if (r.startedAt && r.stage !== 'lobby' && (wasLobby || r.startedAt < S.startedAt)) { S.startedAt = r.startedAt; S.gameDate = r.gameDate || S.gameDate; }
    const line = net.lineOf[me] || null;
    if (line && S.team.line !== line) { S.team.line = line; S.active = line; S.pos[line] = frontier(line); }
    resetCache();
    sanitizeSave();
    if (S.ending && !S.keys.final) S.ending = null;
    localSave();
    push();
    if (ui.screen !== 'game') return;
    const after = viewSig();
    if (after === before) return patchMate();
    const moved = before.split('#')[0] !== after.split('#')[0];
    if (moved) { ui.sheet = S.ending ? null : ui.sheet; render(); window.scrollTo({ top: 0 }); } else renderKeep();
  }

  /** 把這支手機有、雲端還沒有的進度送上去。 */
  function push() {
    clearTimeout(net.timer);
    if (!S || !S.team || !net.conn || !net.remote) return;
    const r = net.remote;
    const ep = S.epoch || 0;
    let p = {};
    if (ep > r.epoch) {
      p = sharedOf(S);
      delete p.v;
    } else if (ep === r.epoch) {
      for (const [k, v] of Object.entries(S.keys)) if (r.keys[k] !== v) { p['keys.' + encK(k)] = v; r.keys[k] = v; }
      for (const [k, v] of Object.entries(S.hints)) if ((r.hints[k] || 0) < v) { p['hints.' + encK(k)] = v; r.hints[k] = v; }
      if (stageRank(S.stage) > stageRank(r.stage)) {
        if (r.stage === 'lobby') p.startedAt = r.startedAt = S.startedAt;
        p.stage = r.stage = S.stage;
      }
      if (S.merged && !r.merged) p.merged = r.merged = true;
      if (S.overlapOpen && !r.overlapOpen) p.overlapOpen = r.overlapOpen = true;
      if (S.ending && !r.ending) p.ending = r.ending = S.ending;
    }
    if (!Object.keys(p).length) return;
    net.conn.update(S.team.code, p).catch((e) => { console.warn('同步失敗', e); net.state = 'error'; patchMate(); });
  }
  function schedulePush() {
    clearTimeout(net.timer);
    net.timer = setTimeout(push, 0);
  }

  /** 畫面上看得到的東西有沒有變。# 前面變了就整頁換掉並回到最上面。 */
  function viewSig() {
    if (!S) return '';
    const own = S.team && S.team.line;
    const story = S.stage !== 'play' || !own;
    return JSON.stringify([S.stage, !!S.ending, own, S.epoch || 0]) + '#' + JSON.stringify([
      S.merged, S.overlapOpen, arrived('pho'), arrived('hun'), own ? solvedCount(own) : 0,
      story ? [net.members.length, net.lineOf, S.hints, Object.keys(S.keys).length] : 0,
    ]);
  }

  /** 重畫但保留正在打的答案、捲動位置。 */
  function renderKeep() {
    const keyOf = (el) => (el.id === 'mask-in' ? '#mask-in' : (() => {
      const f = el.closest('form[data-form]');
      return f ? `${f.dataset.form}:${f.dataset.line || ''}:${f.dataset.step || ''}` : '';
    })());
    const kept = [...document.querySelectorAll('#mask-in, form[data-form] input[name="ans"]')]
      .map((el) => [keyOf(el), el.value, el === document.activeElement]).filter((k) => k[0]);
    const y = window.scrollY;
    render();
    kept.forEach(([k, v, focused]) => {
      const el = [...document.querySelectorAll('#mask-in, form[data-form] input[name="ans"]')].find((x) => keyOf(x) === k);
      if (!el) return;
      if (v) { el.value = v; el.dispatchEvent(new Event('input')); }
      if (focused) el.focus({ preventScroll: true });
    });
    window.scrollTo({ top: y });
  }

  /** 上方的隊友狀態，不重畫整頁 */
  function patchMate() {
    const el = document.querySelector('[data-mate]');
    if (el) el.innerHTML = mateHtml();
    const ro = document.querySelector('[data-roster]');
    if (ro) ro.innerHTML = rosterHtml();
  }

  function kicked() {
    const code = S.team.code;
    stopTeam();
    S.team = null;
    localSave();
    render();
    modal(`<h3>這支手機已經離開隊伍</h3><p>隊伍 ${esc(code)} 的路線被另一支手機接手了。這支手機改成單機模式，可以在上方切換兩條線。</p>
      <div class="actions"><button class="btn primary block" data-m="ok">知道了</button></div>`);
  }
  const idOf = (line, step) => G.order[line][step - 1];
  const isSolved = (line, step) => !!(S && S.keys[idOf(line, step)]);
  const solvedCount = (line) => G.order[line].filter((id) => S.keys[id]).length;
  const frontier = (line) => Math.min(solvedCount(line) + 1, 10);
  const arrived = (line) => isSolved(line, 9);
  const library = (line) => (arrived(line) ? box(idOf(line, 9)).library : null);
  const otherLine = (l) => (l === 'pho' ? 'hun' : 'pho');

  function content(line, step) {
    if (step === 1) { const f = box('first'); return f ? f.start[line] : null; }
    const prev = box(idOf(line, step - 1));
    return prev ? prev.next : null;
  }
  function coursesOf(line) {
    const out = [];
    for (let s = 1; s <= 9; s++) if (isSolved(line, s)) out.push(...box(idOf(line, s)).courses);
    return out;
  }
  const creditsOf = (line) => coursesOf(line).reduce((t, c) => t + c.c, 0);

  /* ================================================================ text */
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const inline = (s) => esc(s).replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>');
  const IMG_LINE = /^!\[([^\]]*)\]\(([\w.\-]+)\)$/;

  /**
   * 排版：每一行都是獨立的一行，會一行一行浮現；【】是系統訊息，會用打字的方式出現。
   * 「::: 標題」到單獨一行「:::」之間排成一張舊檔案紙；fillKey 有給的話，紙上表格的空格可以填寫。
   */
  const PAPER = /^[ \t]*:::[ \t]*(\S[^\n]*)?\n([\s\S]*?)\n[ \t]*:::[ \t]*$/m;
  let FILL = null; // 正在排的檔案紙：{ key, t }
  function md(text, fillKey) {
    if (!text) return '';
    text = String(text).replace(/\{\{遊戲日期\}\}/g, S ? S.gameDate : '');
    const out = [];
    let m, n = 0;
    while ((m = text.match(PAPER))) {
      out.push(mdBlocks(text.slice(0, m.index)));
      out.push(paper(m[1] || '', m[2], fillKey ? fillKey + (n ? `~${n}` : '') : null));
      text = text.slice(m.index + m[0].length);
      n++;
    }
    out.push(mdBlocks(text));
    return out.join('');
  }
  function paper(title, body, key) {
    FILL = key ? { key, t: 0 } : null;
    const inner = mdBlocks(body);
    FILL = null;
    return `<div class="paper">${title ? `<div class="paper-head rv"><span>${inline(title.trim())}</span></div>` : ''}` +
      `<div class="paper-body">${inner}</div><span class="paper-stamp" aria-hidden="true">存查</span></div>`;
  }
  function mdBlocks(text) {
    const out = [];
    for (const block of text.split(/\n\s*\n/)) {
      const lines = block.split('\n').map((l) => l.trim()).filter(Boolean);
      const parts = [];
      let i = 0;
      while (i < lines.length) {
        const kind = lineKind(lines[i]);
        const group = [];
        while (i < lines.length && lineKind(lines[i]) === kind) group.push(lines[i++]);
        parts.push(renderGroup(kind, group));
      }
      if (parts.length) out.push(`<div class="para">${parts.join('')}</div>`);
    }
    return out.join('');
  }
  function lineKind(l) {
    if (IMG_LINE.test(l)) return 'img';
    if (l.startsWith('【')) return 'sys';
    if (/^[-•]\s/.test(l)) return 'li';
    if (l.startsWith('|')) return 'tr';
    return 'p';
  }
  function renderGroup(kind, g) {
    if (kind === 'img') return g.map((l) => { const [, alt, f] = l.match(IMG_LINE); return figure(f, alt); }).join('');
    if (kind === 'sys') return `<div class="sys">${g.map((l) => `<div class="sys-line rv type">${esc(l)}</div>`).join('')}</div>`;
    if (kind === 'li') return `<ul>${g.map((l) => `<li class="rv">${inline(l.replace(/^[-•]\s+/, ''))}</li>`).join('')}</ul>`;
    if (kind === 'tr') {
      const rows = g.filter((l) => !/^\|?\s*:?-{2,}/.test(l))
        .map((l) => l.replace(/^\|/, '').replace(/\|$/, '').split('|').map((c) => c.trim()));
      const [head, ...body] = rows;
      const t = FILL ? FILL.t++ : 0;
      const cell = (c, r, j) => {
        if (c || !FILL) return `<td>${inline(c)}</td>`;
        const k = `${t}:${r}:${j}`;
        const v = ((S && S.fill && S.fill[FILL.key]) || {})[k] || '';
        return `<td class="fill"><input data-fill="${esc(FILL.key)}" data-k="${k}" value="${esc(v)}" autocomplete="off" autocorrect="off" spellcheck="false" enterkeyhint="next" aria-label="${esc(`${body[r][0] || ''} ${head[j] || ''}`.trim())}"></td>`;
      };
      return `<div class="table-wrap rv"><table><thead><tr>${head.map((c) => `<th>${inline(c)}</th>`).join('')}</tr></thead>` +
        `<tbody>${body.map((r, ri) => `<tr>${r.map((c, j) => cell(c, ri, j)).join('')}</tr>`).join('')}</tbody></table></div>`;
    }
    return g.map((l) => `<p class="ln rv">${inline(l)}</p>`).join('');
  }
  function figure(file, alt) {
    return `<figure class="img rv" data-file="${esc(file)}"><img src="images/${esc(file)}" alt="${esc(alt)}" loading="lazy">` +
      `<figcaption class="missing"><span class="cam" aria-hidden="true"></span>圖片待補<small>${esc(alt || '')}<br>${esc(file)}</small></figcaption></figure>`;
  }
  document.addEventListener('error', (e) => {
    const img = e.target;
    if (img.tagName === 'IMG' && img.closest('figure.img')) img.closest('figure.img').classList.add('is-missing');
  }, true);

  /** 魂魄分離的標題：琥珀與青色兩層錯開，中間是本體。 */
  function split(text, cls = '') {
    const t = esc(text).replace(/\n/g, '<br>');
    return `<span class="split ${cls}"><span class="sp sp-a" aria-hidden="true">${t}</span><span class="sp sp-b" aria-hidden="true">${t}</span><span class="sp sp-m">${t}</span></span>`;
  }

  /* ================================================================ reveal
   * 每個 [data-rk] 區塊第一次出現時，裡面的 .rv 一個一個浮現，.type 一個字一個字打出來。
   * 看過的區塊再出現就直接顯示。點一下畫面可以略過。 */
  let job = null;
  const $skip = document.getElementById('skip');

  function reveal(root) {
    cancelReveal(true);
    const all = [...root.querySelectorAll('.rv')];
    const todo = [];
    const keys = new Set();
    for (const el of all) {
      const sec = el.closest('[data-rk]');
      const key = sec && sec.dataset.rk;
      if (REDUCED || (key && seen(key))) continue;
      if (key) keys.add(key);
      el.classList.add('pre');
      if (el.classList.contains('type')) { el.dataset.full = el.textContent; el.textContent = ''; }
      todo.push(el);
    }
    keys.forEach((k) => { if (!k.startsWith('once:')) markSeen(k); });
    if (!todo.length) return;
    const j = { items: todo, i: 0, timer: null, dead: false };
    job = j;
    document.body.classList.add('revealing');
    const next = () => {
      if (j.dead) return;
      if (j.i >= j.items.length) return done(j);
      const el = j.items[j.i++];
      el.classList.add('in');
      follow(el);
      if (el.classList.contains('type')) return typeOut(el, j, next);
      j.timer = setTimeout(next, pause(el, j.items[j.i]));
    };
    j.timer = setTimeout(next, 280);
  }
  function pause(el, nextEl) {
    const len = el.textContent.trim().length;
    let ms;
    if (el.classList.contains('ui')) ms = 90;
    else if (el.tagName === 'FIGURE' || el.classList.contains('table-wrap')) ms = 260;
    else if (el.closest('.doc')) ms = 120 + len * 14;
    else ms = Math.min(1500, 300 + len * 46);
    if (nextEl && nextEl.closest('.para') !== el.closest('.para')) ms += 320;
    return ms;
  }
  function typeOut(el, j, next) {
    const full = el.dataset.full || '';
    let n = 0;
    el.classList.add('typing');
    const tick = () => {
      if (j.dead) return;
      n = Math.min(full.length, n + 1);
      el.textContent = full.slice(0, n);
      if (n < full.length) j.timer = setTimeout(tick, full[n - 1] === '。' || full[n - 1] === '…' ? 140 : 28);
      else { el.classList.remove('typing'); j.timer = setTimeout(next, 360); }
    };
    tick();
  }
  function follow(el) {
    const r = el.getBoundingClientRect();
    const limit = window.innerHeight - 90;
    if (r.bottom > limit) window.scrollBy({ top: r.bottom - limit + 20, behavior: REDUCED ? 'auto' : 'smooth' });
  }
  function done(j) {
    if (job === j) job = null;
    document.body.classList.remove('revealing');
  }
  function cancelReveal(finish) {
    if (!job) return;
    const j = job;
    j.dead = true;
    clearTimeout(j.timer);
    if (finish) j.items.forEach(showNow);
    done(j);
  }
  function showNow(el) {
    el.classList.add('in');
    el.classList.remove('typing');
    if (el.dataset.full !== undefined) el.textContent = el.dataset.full;
  }
  document.addEventListener('click', (e) => {
    if (!job) return;
    if (e.target.closest('.topbar, #sheet, .modal, #admin-fab')) return;
    e.stopImmediatePropagation();
    cancelReveal(true);
  });
  document.addEventListener('keydown', (e) => {
    if (job && (e.key === ' ' || e.key === 'Enter') && !e.target.closest('input')) { e.preventDefault(); cancelReveal(true); }
  });

  /** 進入新區域的過場 */
  let interToken = 0;
  function interstitial(kicker, title) {
    const token = ++interToken;
    return new Promise((resolve) => {
      if (REDUCED) return resolve();
      const el = document.createElement('div');
      el.className = 'inter';
      el.innerHTML = `<div class="inter-k">${esc(kicker)}</div><div class="inter-t">${split(title)}</div>`;
      document.body.appendChild(el);
      const finish = () => { el.remove(); if (token === interToken) resolve(); };
      el.addEventListener('click', finish);
      setTimeout(() => el.classList.add('out'), 1700);
      setTimeout(finish, 2300);
    });
  }

  function flash() {
    if (REDUCED) return;
    const f = document.createElement('div');
    f.className = 'flash';
    document.body.appendChild(f);
    setTimeout(() => f.remove(), 900);
  }

  /* ================================================================ render */
  function render() {
    cancelReveal(false);
    interToken++;
    document.querySelectorAll('.inter').forEach((el) => el.remove());
    const playing = S && ui.screen === 'game' && (inPlay() || S.ending);
    document.body.dataset.line = playing ? S.active : '';
    document.body.dataset.screen = !S || ui.screen === 'title' ? 'title' : S.ending ? 'ending' : inPlay() ? 'play' : S.stage === 'play' ? 'choose' : S.stage;
    if (ui.screen === 'title' || !S) $app.innerHTML = titleScreen();
    else if (S.ending) $app.innerHTML = endingScreen();
    else if (inPlay()) $app.innerHTML = playScreen();
    else $app.innerHTML = storyScreen();
    $app.querySelectorAll('[data-act]').forEach(bindAct);
    $app.querySelectorAll('form[data-form]').forEach(bindForm);
    if (S && S.stage === 'first' && !S.ending && ui.screen === 'game') bindSlip();
    renderSheet();
    renderAdminFab();
    bg.setTone(document.body.dataset.line);

    const inter = pendingInterstitial();
    if (!gradRun && pendingGrad()) {
      gradRun = gradReveal().then(() => { gradRun = null; $app.classList.remove('held'); reveal($app); });
    }
    if (gradRun) {
      $app.classList.add('held'); // 畢業動畫播完才顯示結局（中途重畫也不打斷）
    } else if (inter) {
      $app.classList.add('held');
      interstitial(inter[0], inter[1]).then(() => { $app.classList.remove('held'); reveal($app); });
    } else {
      $app.classList.remove('held');
      reveal($app);
    }
  }

  /** 已經選好路線、在路線上解題（組隊時，隊友先選了路線，這支手機還要自己選） */
  function inPlay() { return !!S && S.stage === 'play' && (!S.team || !!S.team.line); }

  function pendingInterstitial() {
    if (!S || ui.screen !== 'game' || S.ending || !inPlay()) return null;
    const line = S.active;
    const pos = S.pos[line];
    if (pos >= 10) {
      const k = 'r:' + line + ':lib';
      if (seen(k)) return null;
      markSeen(k);
      return ['終點', '總圖'];
    }
    if ((pos - 1) % 3 !== 0) return null;
    const r = (pos - 1) / 3;
    const k = 'r:' + line + ':' + r;
    if (seen(k)) return null;
    markSeen(k);
    return [`${G.lines[line].full}　第${NUM[r]}區`, G.lines[line].regions[r]];
  }

  function titleScreen() {
    const has = !!S;
    return `<main class="title-screen" data-rk="once:title">
      <div class="boot">
        <div class="rv type">教務系統 v2399.12　連線中</div>
        <div class="rv type">載入學籍資料……失敗</div>
        <div class="rv type">偵測到未畢業之遺憾 ×1</div>
      </div>
      <h1 class="title rv">${split('重生之我要\n奪回屬於我的學分', 'drift')}</h1>
      <p class="subtitle rv">${esc(G.meta.subtitle)}</p>
      <div class="title-actions rv ui">
        ${has ? `<button class="btn primary" data-act="continue">繼續遊戲${S.team ? `<small class="btn-sub">隊伍 ${esc(S.team.code)}</small>` : ''}</button>` : ''}
        <button class="btn ${has ? 'ghost' : 'primary'}" data-act="new">開始新遊戲</button>
        ${TEAM_ON ? '<button class="btn ghost" data-act="join">加入隊伍</button>' : ''}
      </div>
      ${TEAM_ON
        ? `<p class="fineprint rv ui">兩支手機一起玩：一支按「開始新遊戲」，另一支按「加入隊伍」，輸入第一支手機上的代碼。<br>
            <button class="link-btn" data-act="solo">只有一支手機？用單機模式玩</button></p>`
        : '<p class="fineprint rv ui">單機測試版：一支手機可以切換魂、魄兩條路線，進度存在這支手機的瀏覽器裡。</p>'}
    </main>`;
  }

  /* ---------- 組隊 ---------- */
  function rosterHtml() {
    if (!S || !S.team) return '';
    if (!net.remote) return `<li class="wait">${net.state === 'offline' || net.state === 'error' ? '連不上雲端，正在重試……' : '連線中……'}</li>`;
    const me = myUid();
    const mate = net.members.find((m) => m !== me);
    return `<li class="ok">這支手機<span>已加入</span></li>
      <li class="${mate ? 'ok' : 'wait'}">隊友的手機<span>${mate ? '已加入' : '等待加入……'}</span></li>`;
  }
  function lobbyScreen() {
    const code = S.team.code;
    const both = net.members.length >= 2;
    return chapter('lobby', '組隊', '你們的隊伍', `
      <p class="rv">兩支手機各走一條路線，解開的進度會即時同步到對方手機上。</p>
      <div class="team-code rv" role="img" aria-label="隊伍代碼 ${esc(code)}">${code.split('').map((c) => `<span>${esc(c)}</span>`).join('')}</div>
      <p class="rv">請隊友用另一支手機打開這個網站，按「加入隊伍」，輸入上面這六個數字。</p>
      <ul class="roster rv" data-roster>${rosterHtml()}</ul>`,
    both ? '<button class="btn primary" data-act="to-prologue">兩支手機都到齊了，開始</button>'
      : '<button class="btn primary" data-act="to-prologue">先開始，隊友晚點再加入</button>');
  }

  /* ---------- 序章、第一道謎題、正門、抉擇 ---------- */
  function storyScreen() {
    const st = S.stage === 'play' ? 'choose' : S.stage;
    if (st === 'lobby') return lobbyScreen();
    if (st === 'prologue') {
      return chapter('prologue', '序章', G.prologue.title, md(G.prologue.text),
        '<button class="btn primary" data-act="to-first">繼續</button>');
    }
    if (st === 'first') {
      const f = G.first;
      return chapter('first', '序章', f.title, md(f.intro) + `
        <div class="slip-card">
          <div class="slip rv" role="img" aria-label="泛黃的紙條，上面寫著一串數字">${slipCells(f.cells)}</div>
          <div class="doc-note">${md(f.puzzle)}</div>
          ${hintsBlock('first', f.hints)}
          <label class="mask rv ui" for="mask-in">
            <span class="mask-label">你解出來的字</span>
            <span class="mask-line" aria-hidden="true">${maskCells(f.cells)}</span>
            <input id="mask-in" class="mask-input" type="text" inputmode="text" autocomplete="off" autocorrect="off" autocapitalize="characters" spellcheck="false" enterkeyhint="done" aria-label="輸入解出來的英文字母，標點和數字已經填好">
            <span class="mask-tip">點這裡開始打字，只要打英文字母。打錯了？點那一格就能改。</span>
          </label>
          <button class="btn primary block rv ui" data-act="slip-submit">確認</button>
          <p class="feedback" id="fb" aria-live="polite"></p>
        </div>`, '');
    }
    const fb = box('first');
    if (st === 'gate') return chapter('gate', '序章', fb.gateTitle, md(fb.after), '<button class="btn primary" data-act="to-choose">繼續</button>');
    if (st === 'choose') {
      const taken = S.team ? mateLine() : null;
      return chapter('choose', '序章', fb.chooseTitle, md(fb.choose) + `
        <div class="choose">
          ${LINES.map((l) => `<button class="line-card rv ui${taken === l ? ' taken' : ''}" data-act="choose" data-line="${l}" style="--c:var(--${l})"${taken === l ? ' disabled' : ''}>
            <span class="glyph">${esc(G.lines[l].name)}</span>
            <span class="lc-name">${esc(G.lines[l].full)}<small>${esc(G.lines[l].area)}</small></span>
            <span class="lc-desc">${taken === l ? '隊友已經選了這條線。' : esc(G.lines[l].desc)}</span></button>`).join('')}
        </div>
        <p class="feedback" id="fb-choose" aria-live="polite"></p>
        ${S.team ? '<p class="fineprint rv ui">每支手機各選一條線，選了就不能換。</p>' : `<div class="solo-tip rv ui"><b>只有一支手機的玩法</b><p>先選一條線，把它走到總圖；再從畫面上方切換到另一條線，也走到總圖。兩條線都抵達，才能讓魂魄合一。</p></div>`}`, '');
    }
    return '';
  }

  function chapter(key, kicker, title, body, actions) {
    return `<main class="chapter" data-rk="c:${key}">
      <header class="chapter-head rv"><span class="chapter-k">${esc(kicker)}</span><h1>${split(title)}</h1></header>
      <div class="prose">${body}</div>
      ${actions ? `<div class="actions rv ui">${actions}</div>` : ''}
    </main>`;
  }

  /** 紙條：只用來看。英文字母寫成數字，紅色的是本來就有的數字和標點。 */
  function slipCells(cells) {
    const words = [[]];
    cells.forEach((c) => (c.gap ? words.push([]) : words[words.length - 1].push(c)));
    return words.filter((w) => w.length).map((w) => `<span class="word">${w.map((c) =>
      c.fixed ? `<span class="cell fixed">${esc(c.fixed)}</span>` : `<span class="cell num">${c.n}</span>`).join('')}</span>`).join('');
  }

  /** 答案列：和紙條同樣的排列，標點與數字先填好，空格等玩家打字母。 */
  function maskCells(cells) {
    const words = [[]];
    cells.forEach((c) => (c.gap ? words.push([]) : words[words.length - 1].push(c)));
    let k = 0;
    return words.filter((w) => w.length).map((w) => `<span class="m-word">${w.map((c) =>
      c.fixed ? `<span class="m-fixed">${esc(c.fixed)}</span>` : `<span class="m-slot" data-k="${k++}"></span>`).join('')}</span>`).join('');
  }
  const slotCount = () => G.first.cells.filter((c) => c.n).length;

  function bindSlip() {
    const input = document.getElementById('mask-in');
    if (!input) return;
    const mask = input.closest('.mask');
    const slots = [...mask.querySelectorAll('.m-slot')];
    const N = slots.length;
    const clean = (x) => normalize(x).replace(/[^A-Z]/g, '');
    let prev = clean(input.value).slice(0, N);
    const focused = () => document.activeElement === input;
    const paint = () => {
      const v = input.value;
      const a = focused() ? input.selectionStart : v.length;
      const b = focused() ? input.selectionEnd : v.length;
      slots.forEach((el, i) => {
        el.textContent = v[i] || '';
        el.classList.toggle('filled', i < v.length);
        el.classList.toggle('cur', a === b && i === a);
        el.classList.toggle('sel', b > a && i >= a && i < b);
      });
      mask.classList.toggle('done', v.length === N);
      mask.classList.toggle('started', v.length > 0);
    };
    /* 打字：在中間打字會覆蓋那一格（像填格子），不會把後面的字往後推 */
    input.addEventListener('input', () => {
      const raw = input.value;
      let c = focused() ? (input.selectionStart ?? raw.length) : raw.length;
      // 游標前面有幾個有效字母，整理之後游標就放在那裡
      let v = clean(raw);
      c = clean(raw.slice(0, c)).length;
      if (v.length === prev.length + 1 && c < v.length) v = v.slice(0, c) + v.slice(c + 1);
      v = v.slice(0, N);
      c = Math.min(c, v.length);
      if (input.value !== v) { input.value = v; if (focused()) input.setSelectionRange(c, c); }
      prev = v;
      paint();
    });
    /* 點某一格：選起那一格，接著打的字就會取代它 */
    const slotAt = (x, y) => slots.findIndex((el) => {
      const r = el.getBoundingClientRect();
      return x >= r.left - 6 && x <= r.right + 6 && y >= r.top - 8 && y <= r.bottom + 8;
    });
    const place = (k) => {
      const n = input.value.length;
      if (k >= 0 && k < n) input.setSelectionRange(k, k + 1);
      else input.setSelectionRange(n, n);
      paint();
    };
    // 立刻放一次；有些手機會在 click 之後才放游標，所以下一輪再放一次
    input.addEventListener('click', (e) => { const k = slotAt(e.clientX, e.clientY); place(k); setTimeout(() => place(k), 0); });
    input.addEventListener('focus', () => { mask.classList.add('focus'); const n = input.value.length; input.setSelectionRange(n, n); paint(); });
    input.addEventListener('blur', () => { mask.classList.remove('focus'); paint(); });
    input.addEventListener('keyup', paint);
    input.addEventListener('select', paint);
    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { e.preventDefault(); input.blur(); act('slip-submit'); }
    });
    paint();
  }

  /* ---------- 遊戲主畫面 ---------- */
  function playScreen() {
    const line = S.active;
    const pos = S.pos[line];
    const late = SC.limit * 60000 - elapsedMs() < 0;
    return `${topbar()}${progress(line)}
      <div class="clock${late ? ' over' : ''}" data-clock role="timer" aria-label="遊戲時間，時限 ${SC.limit} 分鐘">${clockHtml()}</div>
      <main class="stage" id="stage">${pos >= 10 ? libraryView(line) : pointView(line, pos)}</main>`;
  }

  function mateHtml() {
    if (!S || !S.team || !S.team.line) return '';
    const o = otherLine(S.team.line);
    const someone = mateLine() === o || solvedCount(o) > 0;
    const st = arrived(o) ? '已到總圖' : someone ? `第 ${frontier(o)} 站` : '還沒有人';
    const dot = { ok: '已連線', offline: '離線中，恢復連線後會自動同步', error: '同步出了問題，正在重試' }[net.state] || '連線中';
    return `<b>${esc(G.lines[o].name)}</b><span>${st}</span><i class="net ${net.state}" title="${dot}" aria-label="${dot}"></i>`;
  }

  function topbar() {
    if (S.team) {
      const l = S.team.line;
      return `<header class="topbar">
        <div class="switch team" aria-label="路線">
          <div class="me on" style="--c:var(--${l})"><b>${esc(G.lines[l].name)}</b><span>${esc(G.lines[l].full)}</span></div>
          <div class="mate" data-mate style="--c:var(--${otherLine(l)})" title="隊友的進度">${mateHtml()}</div>
        </div>
        <button class="book-btn" data-act="book"><span class="book-ico" aria-hidden="true"></span>學分簿</button>
      </header>`;
    }
    return `<header class="topbar">
      <div class="switch" role="tablist" aria-label="切換路線">${LINES.map((l) => `<button role="tab" aria-selected="${S.active === l}" class="${S.active === l ? 'on' : ''}" data-act="switch" data-line="${l}" style="--c:var(--${l})"><b>${esc(G.lines[l].name)}</b><span>${esc(G.lines[l].full)}</span></button>`).join('')}</div>
      <button class="book-btn" data-act="book"><span class="book-ico" aria-hidden="true"></span>學分簿</button>
    </header>`;
  }

  function progress(line) {
    const fr = frontier(line);
    const nodes = [];
    for (let s = 1; s <= 9; s++) {
      const cls = isSolved(line, s) ? 'done' : s === fr ? 'cur' : 'lock';
      const here = S.pos[line] === s ? ' here' : '';
      const gap = s % 3 === 1 && s > 1 ? ' gap' : '';
      nodes.push(`<button class="node ${cls}${here}${gap}" ${s <= fr ? `data-act="goto" data-step="${s}"` : 'disabled'} aria-label="第 ${s} 站"></button>`);
    }
    const lib = arrived(line);
    nodes.push(`<button class="node lib gap ${lib ? 'done' : 'lock'}${S.pos[line] === 10 ? ' here' : ''}" ${lib ? 'data-act="goto" data-step="10"' : 'disabled'} aria-label="總圖"></button>`);
    const pct = (solvedCount(line) / 9) * 100;
    return `<nav class="thread" aria-label="進度" style="--p:${pct}%"><div class="thread-line"></div>${nodes.join('')}</nav>`;
  }

  function pointView(line, step) {
    const c = content(line, step);
    if (!c) return '<p class="empty">這一站還沒解鎖。</p>';
    const solved = isSolved(line, step);
    return `<article class="point" data-rk="p:${c.id}">
      <header class="point-head rv">
        <div class="where"><span>${esc(G.lines[line].regions[c.region])}</span><span class="stepno">第 ${step} 站</span></div>
        <h2 class="point-title">${esc(c.title)}</h2>
      </header>
      ${c.story ? `<section class="prose story">${md(c.story)}</section>` : ''}
      ${puzzleBlock(c, solved)}
      ${solved ? '' : `${hintsBlock(c.id, c.hints)}
        <form class="answer rv ui" data-form="point" data-line="${line}" data-step="${step}" autocomplete="off">
          <label class="sr" for="ans">答案</label>
          <input id="ans" name="ans" placeholder="${esc(c.placeholder || '輸入答案')}"${c.keyboard ? ` inputmode="${esc(c.keyboard)}"` : ''} autocomplete="off" autocapitalize="characters" spellcheck="false" enterkeyhint="send">
          <button class="btn primary" type="submit">送出</button>
        </form>
        <p class="feedback" id="fb" aria-live="polite"></p>`}
    </article>
    ${solved ? solvedView(line, step) : ''}`;
  }

  /** 謎題區：一般的站直接顯示；有分頁（parts）的站先顯示按鈕，點了才進到那一頁。 */
  function puzzleBlock(c, solved) {
    const parts = c.parts || [];
    if (!parts.length) {
      return c.puzzle ? `<section class="doc"><div class="doc-tab rv">謎題</div><div class="prose">${md(c.puzzle, c.id)}</div></section>` : '';
    }
    const sel = S.part[c.id];
    if (sel === undefined || !parts[sel]) {
      return `<section class="doc parts" id="puzzle" data-rk="pp:${c.id}">
        <div class="doc-tab rv">謎題</div>
        ${c.puzzle ? `<div class="prose">${md(c.puzzle)}</div>` : ''}
        <div class="part-grid" data-n="${parts.length}">${parts.map((pt, i) => {
          const been = seen(`pt:${c.id}:${i}`);
          return `<button class="part-btn rv ui${been ? ' seen' : ''}" data-act="part" data-id="${esc(c.id)}" data-i="${i}">
            <span class="part-ico" aria-hidden="true"><i></i></span>
            <span class="part-no">${NUM[i] || i + 1}</span>
            <span class="part-name">${esc(pt.title)}</span>
            <span class="part-state">${been ? '看過了' : '還沒看'}</span>
          </button>`;
        }).join('')}</div>
      </section>`;
    }
    const pt = parts[sel];
    const next = parts[sel + 1];
    return `<section class="doc part-view" id="puzzle" data-rk="pt:${c.id}:${sel}">
      <div class="doc-tab">${esc(pt.title)}</div>
      <nav class="part-bar" aria-label="切換">
        <button class="link-btn" data-act="part" data-id="${esc(c.id)}" data-i="-1">回到總覽</button>
        <span class="part-chips">${parts.map((x, i) => `<button class="${i === sel ? 'on' : ''}" data-act="part" data-id="${esc(c.id)}" data-i="${i}" aria-label="${esc(x.title)}"${i === sel ? ' aria-current="true"' : ''}>${NUM[i] || i + 1}</button>`).join('')}</span>
      </nav>
      <div class="prose">${md(pt.body, `${c.id}/${sel}`)}</div>
      ${solved ? '' : hintsBlock(`${c.id}/${sel}`, pt.hints)}
      <div class="part-foot rv ui">${next
        ? `<button class="btn ghost block" data-act="part" data-id="${esc(c.id)}" data-i="${sel + 1}">下一頁：${esc(next.title)}</button>`
        : `<button class="btn ghost block" data-act="part" data-id="${esc(c.id)}" data-i="-1">回到總覽</button>`}</div>
    </section>`;
  }

  function solvedView(line, step) {
    const b = box(idOf(line, step));
    const next = b.next;
    const text = b.success || (next ? `下一站：**${next.title}**` : '');
    const total = b.courses.reduce((t, c) => t + c.c, 0);
    return `<section class="solved" data-rk="s:${idOf(line, step)}">
      <div class="stamp rv" aria-hidden="true">通過</div>
      <div class="sys"><div class="sys-line rv type">【記憶碎片回收：${step} / 9】</div><div class="sys-line rv type">【學分簿已更新：+${total} 學分】</div></div>
      <div class="prose">${md(text)}</div>
      <details class="reward rv ui">
        <summary>這一站拿回的課（${b.courses.length} 門，${total} 學分）</summary>
        <ul>${b.courses.map((c) => `<li><span class="sem">${esc(G.sems[c.s])}</span><span class="cn">${esc(c.n)}</span><span class="cc">${c.c} 學分</span></li>`).join('')}</ul>
      </details>
      <div class="actions split rv ui">
        <button class="btn ghost" data-act="book">看學分簿</button>
        <button class="btn primary" data-act="goto" data-step="${step + 1}">${step === 9 ? '前往總圖' : '前往下一站'}</button>
      </div>
    </section>`;
  }

  /** 提示內容：一般是一行字；單獨一行的 ![說明](檔名) 會變成圖片（點一下可以放大） */
  function hintBody(h) {
    const out = [];
    let txt = [];
    const flush = () => { if (txt.length) { out.push(txt.map(inline).join('<br>')); txt = []; } };
    String(h).split('\n').forEach((raw) => {
      const l = raw.trim();
      const m = l.match(IMG_LINE);
      if (m) { flush(); out.push(figure(m[2], m[1]).replace('class="img rv"', 'class="img hint-img"')); }
      else if (l) txt.push(l);
    });
    flush();
    return out.join('');
  }
  function hintsBlock(id, hints) {
    if (!hints || !hints.length) return '';
    const shown = Math.min(S.hints[id] || 0, hints.length);
    const left = hints.length - shown;
    return `<div class="hints rv ui">
      ${hints.slice(0, shown).map((h, i) => `<div class="hint"><span>提示 ${i + 1}</span>${hintBody(h)}</div>`).join('')}
      ${left ? `<button class="link-btn" data-act="hint" data-id="${esc(id)}">需要提示嗎？還有 ${left} 個${SC.perHint ? `<small class="hint-cost">每個扣 ${SC.perHint} 分</small>` : ''}</button>` : ''}
    </div>`;
  }

  /* ---------- 總圖 ---------- */
  function libraryView(line) {
    const lib = library(line);
    const both = arrived('pho') && arrived('hun');
    const status = LINES.map((l) => `<li class="${arrived(l) ? 'ok' : ''}" style="--c:var(--${l})"><b>${esc(G.lines[l].name)}</b><span>${arrived(l) ? '已抵達總圖' : `還在第 ${frontier(l)} 站`}</span></li>`).join('');
    let middle;
    if (both && !S.merged) {
      middle = S.overlapOpen
        ? `<section class="doc overlap" data-rk="ov"><div class="doc-tab rv">${esc(lib.overlapTitle)}</div><div class="prose">${md(lib.overlapStory)}</div>
            ${S.keys.overlap ? '' : hintsBlock('overlap', lib.overlapHints)}
            <form class="answer rv ui" data-form="overlap" autocomplete="off"><input name="ans" placeholder="輸入答案" autocapitalize="characters" spellcheck="false" enterkeyhint="send"><button class="btn primary" type="submit">送出</button></form>
            <p class="feedback" id="fb-overlap" aria-live="polite"></p></section>`
        : `<button class="btn block outline rv ui" data-act="open-overlap">${esc(lib.overlapTitle)}</button>`;
    } else if (S.merged) {
      middle = `<section class="merged" data-rk="merged"><div class="prose">${md(box('overlap').merged)}</div><button class="btn block outline rv ui" data-act="book" data-tab="overlay">打開疊合的學分簿</button></section>`;
    } else {
      middle = `<p class="waiting rv">另一半的你（${esc(G.lines[otherLine(line)].full)}）還沒抵達。等兩個人都到了總圖，才能一起找出真正的答案。</p>`;
    }
    return `<article class="library" data-rk="lib:${line}">
      <header class="point-head rv"><div class="where"><span>終點</span></div><h2 class="point-title big">${split('總圖', S.merged ? 'joined' : '')}</h2></header>
      <div class="prose">${md(lib.arrive)}</div>
      <ul class="status rv">${status}</ul>
      ${middle}
      <section class="final rv ui">
        <h3>最終答案</h3>
        <p class="warn">答案正確送出後就無法反悔。${S.merged ? '' : '建議等另一條路線的朋友也抵達總圖。'}</p>
        ${S.merged ? hintsBlock('final', (box('overlap') || {}).finalHints) : ''}
        <form class="answer final-form" data-form="final" autocomplete="off">
          <input name="ans" placeholder="八個英文字母" maxlength="24" autocapitalize="characters" spellcheck="false" enterkeyhint="send">
          <button class="btn primary" type="submit">送出</button>
        </form>
        <p class="feedback" id="fb-final" aria-live="polite"></p>
      </section>
    </article>`;
  }

  /* ---------- 結局 ---------- */
  /* ---------- 計分與計時 ---------- */
  const SC = Object.assign({ limit: 120, graduate: 1500, merged: 500, perMinute: 10, perHint: 0 }, G.score || {});
  const hintCount = () => Object.values(S.hints || {}).reduce((a, b) => a + b, 0);
  /** 從開局到現在（或到結局）經過的毫秒 */
  const elapsedMs = () => Math.max(0, (S.ending ? S.ending.at : Date.now()) - S.startedAt);
  /** 超過時限的整分鐘數 */
  const overMinutes = () => Math.max(0, Math.floor((elapsedMs() - SC.limit * 60000) / 60000));
  function scoreOf() {
    const merged = !!(S.ending && S.ending.type === 'full');
    const over = overMinutes();
    const penalty = over * SC.perMinute;
    const hints = hintCount();
    const hintPenalty = hints * SC.perHint;
    const raw = SC.graduate + (merged ? SC.merged : 0) - penalty - hintPenalty;
    return { merged, over, penalty, hints, hintPenalty, total: Math.max(0, raw), max: SC.graduate + SC.merged };
  }
  const hms = (ms) => {
    const t = Math.floor(ms / 1000), h = Math.floor(t / 3600), m = Math.floor((t % 3600) / 60), x = t % 60;
    return `${h}:${String(m).padStart(2, '0')}:${String(x).padStart(2, '0')}`;
  };
  function clockHtml() {
    const left = SC.limit * 60000 - elapsedMs();
    if (left >= 0) return `<span class="clock-label">剩餘時間</span><span class="clock-time">${hms(left)}</span>`;
    const over = overMinutes();
    return `<span class="clock-label">已超時</span><span class="clock-time">${hms(-left)}</span><span class="clock-pen">${over ? `扣 ${over * SC.perMinute} 分` : '下一分鐘開始扣分'}</span>`;
  }
  function tickClock() {
    const el = document.querySelector('[data-clock]');
    if (!el || !S || S.ending) return;
    el.innerHTML = clockHtml();
    el.classList.toggle('over', SC.limit * 60000 - elapsedMs() < 0);
  }
  setInterval(tickClock, 1000);

  function endingScreen() {
    const fin = box('final');
    const full = S.ending.type === 'full';
    const who = full ? '魂　魄' : G.lines[S.ending.line].name;
    const sc = scoreOf();
    const credits = full ? creditsOf('pho') + creditsOf('hun') : creditsOf(S.ending.line);
    const hintsUsed = hintCount();
    const d = new Date(S.ending.at);
    return `<main class="ending ${full ? 'full' : 'single'}" data-rk="end">
      <h1 class="ending-title rv">${split(full ? fin.fullTitle : fin.singleTitle, full ? 'converge' : 'apart')}</h1>
      <div class="prose">${md(full ? fin.full : fin.single)}</div>
      <div class="cert rv">
        <div class="cert-inner">
          <div class="cert-school">國立臺灣大學</div>
          <div class="cert-title">畢業證書</div>
          <p class="cert-body">學生 <b>${esc(who)}</b><br>修業期滿，成績及格，<br>准予畢業。</p>
          <div class="cert-date">公元 2399 年 ${d.getMonth() + 1} 月 ${d.getDate()} 日</div>
          ${full ? '' : '<div class="cert-torn" aria-hidden="true"></div>'}
        </div>
      </div>
      <section class="score rv" aria-label="分數">
        <div class="score-total"><span class="score-num">${sc.total}</span><span class="score-max">/ ${sc.max} 分</span></div>
        <dl class="score-rows">
          <div><dt>畢業</dt><dd>+${SC.graduate}</dd></div>
          <div class="${sc.merged ? '' : 'miss'}"><dt>${sc.merged ? '魂魄合一' : '魂魄沒有合一'}</dt><dd>+${sc.merged ? SC.merged : 0}</dd></div>
          <div class="${sc.over ? 'minus' : ''}"><dt>${sc.over ? `超時 ${sc.over} 分鐘` : `${Math.round(SC.limit / 60 * 10) / 10} 小時內完成`}</dt><dd>${sc.over ? `−${sc.penalty}` : '−0'}</dd></div>
          ${SC.perHint ? `<div class="${sc.hints ? 'minus' : ''}"><dt>${sc.hints ? `看了 ${sc.hints} 個提示` : '沒有看提示'}</dt><dd>−${sc.hintPenalty}</dd></div>` : ''}
        </dl>
      </section>
      <dl class="stats rv">
        <div><dt>用時</dt><dd class="tnum">${hms(elapsedMs())}</dd></div>
        <div><dt>學分</dt><dd>${credits}</dd></div>
        <div><dt>提示</dt><dd>${hintsUsed} 次</dd></div>
      </dl>
      <div class="actions rv ui"><button class="btn ghost" data-act="book">翻翻學分簿</button></div>
    </main>`;
  }

  /* ================================================================ 學分簿 */
  function renderSheet() {
    let sheet = document.getElementById('sheet');
    if (!ui.sheet || !S) { if (sheet) sheet.remove(); document.body.classList.remove('locked'); return; }
    const fresh = !sheet;
    if (!sheet) { sheet = document.createElement('div'); sheet.id = 'sheet'; document.body.appendChild(sheet); }
    document.body.classList.add('locked');
    const tabs = [...LINES];
    if (S.merged) tabs.push('overlay');
    if (!tabs.includes(ui.bookTab)) ui.bookTab = S.active;
    const tab = ui.bookTab;
    sheet.className = fresh ? 'opening' : '';
    sheet.innerHTML = `<div class="sheet-backdrop" data-act="close-book"></div>
      <section class="sheet-panel" role="dialog" aria-modal="true" aria-label="學分簿">
        <header class="sheet-head"><h2>學分簿</h2><button class="x" data-act="close-book" aria-label="關閉">×</button></header>
        <div class="tabs">${tabs.map((t) => `<button class="${t === tab ? 'on' : ''}" data-act="book-tab" data-tab="${t}" style="--c:var(--${t === 'overlay' ? 'moon' : t})">${t === 'overlay' ? '疊合' : esc(G.lines[t].full)}</button>`).join('')}</div>
        ${tab === 'overlay' ? overlayView() : timetableView(tab)}
      </section>`;
    sheet.querySelectorAll('[data-act]').forEach(bindAct);
  }

  function timetableView(line) {
    const courses = coursesOf(line);
    const perSem = G.sems.map((_, s) => courses.filter((c) => c.s === s));
    const sem = ui.bookSem;
    const list = perSem[sem];
    let cells = '';
    for (let p = 0; p < G.periods.length; p++) {
      cells += `<div class="tt-p" style="grid-row:${p + 2}">${esc(G.periods[p])}</div>`;
      for (let d = 0; d < 5; d++) cells += `<div class="tt-bg" style="grid-row:${p + 2};grid-column:${d + 2}"></div>`;
    }
    let k = 0;
    const blocks = list.flatMap((c) => c.slots.map(([d, a, b]) =>
      `<div class="tt-c" style="grid-row:${a + 2}/${b + 3};grid-column:${d + 2};--k:${k++}"><span>${esc(c.n)}</span></div>`)).join('');
    return `<div class="book-summary" style="--c:var(--${line})"><b>${creditsOf(line)}</b> 學分，${courses.length} 門課<span>已走過 ${solvedCount(line)} / 9 站</span></div>
      <div class="sem-chips">${G.sems.map((s, i) => `<button class="${i === sem ? 'on' : ''}" data-act="sem" data-sem="${i}">${esc(s)}<small>${perSem[i].reduce((t, c) => t + c.c, 0) || '－'}</small></button>`).join('')}</div>
      <div class="tt" style="--c:var(--${line})">
        <div class="tt-h" style="grid-column:1"></div>
        ${'一二三四五'.split('').map((d, i) => `<div class="tt-h" style="grid-column:${i + 2}">${d}</div>`).join('')}
        ${cells}${blocks}
      </div>
      ${list.length ? '' : '<p class="empty">這學期還沒有拿回任何學分。</p>'}`;
  }

  /** 疊合的八張小格子。letters 有給的話，每學期底下多一個字母（畢業後才有） */
  function overlayGrids(letters) {
    const occ = (line, s) => {
      const set = new Set();
      coursesOf(line).filter((c) => c.s === s).forEach((c) => c.slots.forEach(([d, a, b]) => { for (let p = a; p <= b; p++) set.add(d + ',' + p); }));
      return set;
    };
    return G.sems.map((name, s) => {
      const A = occ('hun', s), B = occ('pho', s);
      let cells = '';
      let k = 0;
      for (let p = 0; p < G.periods.length; p++) for (let d = 0; d < 5; d++) {
        const key = d + ',' + p;
        const cls = A.has(key) && B.has(key) ? 'both' : A.has(key) ? 'a' : B.has(key) ? 'b' : '';
        cells += cls === 'both' ? `<i class="both" style="--k:${k++}"></i>` : `<i class="${cls}"></i>`;
      }
      return `<figure class="ov" style="--s:${s}"><div class="ov-grid">${cells}</div>${letters ? `<b class="ov-letter">${esc(letters[s] || '')}</b>` : ''}<figcaption>${esc(name)}</figcaption></figure>`;
    }).join('');
  }
  /** 最終答案（畢業後才解得開），長度要剛好八個學期才拿來用 */
  function finalWord() {
    const f = S && S.keys.final ? box('final') : null;
    const w = f && f.word ? normalize(f.word).replace(/[^A-Z]/g, '') : '';
    return w.length === G.sems.length ? w : '';
  }
  const graduatedFull = () => !!(S && S.ending && S.ending.type === 'full');

  function overlayView() {
    const lit = graduatedFull();
    return `<p class="ov-note">兩本學分簿疊在一起。<span><i class="key a"></i>只有魂</span><span><i class="key b"></i>只有魄</span><span><i class="key both"></i>兩邊都有</span></p>
      <div class="ov-wrap${lit ? ' lit' : ''}">${overlayGrids(lit ? finalWord() : '')}</div>`;
  }

  /* ---------- 畢業動畫：最終答案正確（魂魄合一）之後，學分簿疊合發光，再進結局 ---------- */
  let gradRun = null;
  function pendingGrad() {
    if (!graduatedFull() || ui.screen !== 'game' || seen('grad')) return false;
    markSeen('grad');
    return true;
  }
  function gradReveal() {
    return new Promise((resolve) => {
      if (REDUCED) return resolve();
      const el = document.createElement('div');
      el.className = 'grad';
      el.setAttribute('role', 'img');
      el.setAttribute('aria-label', '兩本學分簿疊在一起，重疊的格子亮了起來');
      el.innerHTML = `<div class="grad-in">
          <p class="grad-k"><span class="g1">兩本學分簿，慢慢疊在一起。</span><span class="g2">墨跡交疊的地方，亮了起來。</span></p>
          <div class="ov-wrap">${overlayGrids(finalWord())}</div>
        </div>`;
      document.body.appendChild(el);
      const timers = [];
      let ended = false;
      const finish = () => {
        if (ended) return;
        ended = true;
        timers.forEach(clearTimeout);
        el.classList.add('out');
        setTimeout(() => { el.remove(); resolve(); }, 850);
      };
      // 跟 CSS 的時間對齊：第 s 學期在 1100 + s×300ms 開始亮
      const lastLit = 1100 + (G.sems.length - 1) * 300 + 900;
      timers.push(setTimeout(() => el.classList.add('go'), 30));
      timers.push(setTimeout(() => el.classList.add('done'), lastLit));
      timers.push(setTimeout(finish, lastLit + 1700));
      el.addEventListener('click', finish);
    });
  }

  /* ================================================================ actions */
  function bindAct(el) {
    el.addEventListener('click', (e) => { e.preventDefault(); e.stopPropagation(); act(el.dataset.act, el.dataset); });
  }
  function bindForm(form) {
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      const v = form.elements.ans.value;
      if (!normalize(v)) return;
      if (form.dataset.form === 'point') submitPoint(form.dataset.line, +form.dataset.step, v, form);
      else if (form.dataset.form === 'overlap') submitOverlap(v);
      else if (form.dataset.form === 'final') submitFinal(v);
    });
  }

  function act(name, ds = {}) {
    let top = true;
    switch (name) {
      case 'new':
        if (TEAM_ON) return newTeam();
        return soloGame();
      case 'solo': return soloGame();
      case 'join': return joinDialog();
      case 'continue': ui.screen = 'game'; if (S.team) startTeam(); break;
      case 'to-prologue': S.stage = 'prologue'; S.startedAt = Date.now(); break; // 組隊：從大廳按開始才起算時間
      case 'to-first': S.stage = 'first'; break;
      case 'to-choose': S.stage = 'choose'; break;
      case 'choose':
        if (S.team) return claimLine(ds.line);
        S.active = ds.line; S.stage = 'play'; break;
      case 'switch': if (S.team || S.active === ds.line) return; S.active = ds.line; break;
      case 'goto': S.pos[S.active] = Math.min(+ds.step, frontier(S.active)); break;
      case 'hint': S.hints[ds.id] = (S.hints[ds.id] || 0) + 1; top = false; break;
      case 'part': {
        if (+ds.i < 0) delete S.part[ds.id]; else S.part[ds.id] = +ds.i;
        save();
        render();
        const el = document.getElementById('puzzle');
        if (el) window.scrollTo({ top: el.getBoundingClientRect().top + window.scrollY - 84 });
        return;
      }
      case 'slip-submit': return submitSlip();
      case 'open-overlap': S.overlapOpen = true; top = false; break;
      case 'book': ui.sheet = 'book'; ui.bookTab = ds.tab || (S.ending && S.merged ? 'overlay' : S.active); renderSheet(); return;
      case 'book-tab': ui.bookTab = ds.tab; renderSheet(); return;
      case 'sem': ui.bookSem = +ds.sem; renderSheet(); return;
      case 'close-book': ui.sheet = null; renderSheet(); return;
      default: return;
    }
    save();
    const y = window.scrollY;
    render();
    window.scrollTo({ top: top ? 0 : y });
  }

  /* ---------- 開局、組隊 ---------- */
  function startFresh(st) {
    stopTeam();
    S = st; resetCache(); save(); ui.screen = 'game'; ui.sheet = null;
    $modal.innerHTML = '';
    render(); window.scrollTo({ top: 0 });
  }
  function soloGame() {
    if (S && !confirm('要放棄目前的進度，重新開始嗎？')) return;
    startFresh(freshState());
  }
  function busy(msg) {
    modal(`<p class="busy">${esc(msg)}</p>`);
  }

  async function newTeam(again) {
    if (!again && S && !confirm('要放棄目前的進度，開一隊新的嗎？')) return;
    busy('正在建立隊伍……');
    try {
      const conn = await connectSync();
      const st = freshState();
      st.stage = 'lobby';
      const code = await withTimeout(conn.create(sharedOf(st)), 20000);
      st.team = { code, line: null };
      startFresh(st);
      startTeam();
    } catch (e) {
      console.warn('建立隊伍失敗', e);
      modal(`<h3>連不上雲端</h3><p>現在沒辦法建立隊伍，可能是網路不穩。可以再試一次，或先用單機模式玩（一支手機切換兩條線）。</p>
        <div class="actions split"><button class="btn ghost" data-m="solo">用單機模式</button><button class="btn primary" data-m="retry">再試一次</button></div>`,
      (c) => { if (c === 'retry') newTeam(true); else if (c === 'solo') startFresh(freshState()); });
    }
  }

  function joinDialog(msg) {
    const m = modal(`<h3>加入隊伍</h3>
      <p>輸入隊友手機上顯示的六位數代碼。${S ? '加入之後，這支手機原本的進度會被隊伍的進度取代。' : ''}</p>
      <form id="join-form" autocomplete="off">
        <input class="code-input" name="code" inputmode="numeric" pattern="[0-9]*" maxlength="6" placeholder="六位數代碼" aria-label="隊伍代碼">
        <p class="feedback" id="fb-join" aria-live="polite">${msg || ''}</p>
        <div class="actions split"><button type="button" class="btn ghost" data-m="cancel">取消</button><button class="btn primary">加入</button></div>
      </form>`);
    m.querySelector('#join-form').addEventListener('submit', (e) => {
      e.preventDefault();
      const code = e.target.elements.code.value.replace(/\D/g, '');
      if (code.length !== 6) return feedback('fb-join', '代碼是六個數字。', 'bad');
      doJoin(code);
    });
  }

  async function doJoin(code, takeover) {
    feedback('fb-join', '連線中……');
    try {
      const conn = await connectSync();
      const res = await withTimeout(conn.join(code, takeover), 20000);
      if (res.error === 'missing') return document.getElementById('fb-join') ? feedback('fb-join', '找不到這組代碼，請再確認一次。', 'bad') : joinDialog('找不到這組代碼，請再確認一次。');
      if (res.error === 'full') return takeoverDialog(code);
      const d = res.data;
      const r = readRemote(d);
      const st = freshState();
      Object.assign(st, { epoch: r.epoch, stage: r.stage, keys: r.keys, hints: r.hints, merged: r.merged, overlapOpen: r.overlapOpen, ending: r.ending });
      if (r.startedAt) { st.startedAt = r.startedAt; st.gameDate = r.gameDate; }
      const line = (d.lineOf || {})[conn.uid] || null;
      st.team = { code, line };
      if (line) st.active = line;
      S = st;
      sanitizeSave();
      if (line) S.pos[line] = frontier(line);
      startFresh(S);
      startTeam();
    } catch (e) {
      console.warn('加入隊伍失敗', e);
      if (document.getElementById('fb-join')) feedback('fb-join', '連不上雲端，請確認網路後再試一次。', 'bad');
      else joinDialog('連不上雲端，請確認網路後再試一次。');
    }
  }

  function takeoverDialog(code) {
    modal(`<h3>這一隊已經有兩支手機了</h3>
      <p>如果是換了手機或瀏覽器，可以接手原本那支手機的路線。接手之後，原本那支手機就會離開隊伍。</p>
      <div class="actions split">${LINES.map((l) => `<button class="btn ghost" data-m="${l}">接手${esc(G.lines[l].full)}</button>`).join('')}</div>
      <p class="feedback" id="fb-join" aria-live="polite"></p>
      <div class="actions"><button class="btn ghost block" data-m="cancel">取消</button></div>`,
    (c) => { if (LINES.includes(c)) { joinDialog(); doJoin(code, c); } });
  }

  async function claimLine(line) {
    feedback('fb-choose', '選擇中……');
    try {
      const conn = await connectSync();
      const ok = await withTimeout(conn.claim(S.team.code, line), 20000);
      if (!ok) return feedback('fb-choose', '這條線隊友已經選了，請選另一條。', 'bad');
      S.team.line = line; S.active = line; S.stage = 'play'; S.pos[line] = frontier(line);
      save(); render(); window.scrollTo({ top: 0 });
    } catch (e) {
      console.warn('選路線失敗', e);
      feedback('fb-choose', '要連上網路才能選路線，請再試一次。', 'bad');
    }
  }

  function feedback(id, msg, cls) {
    const el = document.getElementById(id);
    if (!el) return;
    el.className = 'feedback ' + (cls || '');
    el.innerHTML = msg;
    if (cls === 'bad') {
      const box_ = el.previousElementSibling || el;
      box_.classList.remove('shake'); void box_.offsetWidth; box_.classList.add('shake');
    }
  }
  const WRONG = ['答案不對，再試試看。', '好像不太對，再想想看。', '【教務系統：查無此答案，請再試一次。】', '差一點點？再試一次吧。'];
  const wrong = () => WRONG[Math.floor(Math.random() * WRONG.length)];

  function submitSlip() {
    const input = document.getElementById('mask-in');
    const letters = normalize(input ? input.value : '').replace(/[^A-Z]/g, '');
    const left = slotCount() - letters.length;
    if (left > 0) return feedback('fb', `還有 ${left} 個字母沒填。`, 'bad');
    const key = tryUnlock(G.first.ans, letters);
    if (!key) return feedback('fb', wrong(), 'bad');
    S.keys.first = key; resetCache(); S.stage = 'gate'; save();
    flash(); render(); window.scrollTo({ top: 0 });
  }

  function submitPoint(line, step, value, form) {
    const c = content(line, step);
    const key = tryUnlock(c.ans, value);
    if (!key) {
      const h = digest(normalize(value));
      const egg = (c.eggs || []).find((e) => e.h.includes(h));
      if (egg) return feedback('fb', `<span class="egg">${inline(egg.text)}</span>`, 'egg');
      form.elements.ans.select();
      return feedback('fb', wrong(), 'bad');
    }
    form.elements.ans.blur();
    S.keys[c.id] = key; resetCache(); save();
    flash();
    render();
    const s = document.querySelector('.solved');
    if (s) window.scrollTo({ top: s.getBoundingClientRect().top + window.scrollY - 70, behavior: REDUCED ? 'auto' : 'smooth' });
  }

  function submitOverlap(value) {
    const key = tryUnlock(library(S.active).overlapAns, value);
    if (!key) return feedback('fb-overlap', wrong(), 'bad');
    S.keys.overlap = key; S.merged = true; resetCache(); save();
    flash(); render();
    const m = document.querySelector('.merged');
    if (m) window.scrollTo({ top: m.getBoundingClientRect().top + window.scrollY - 80, behavior: REDUCED ? 'auto' : 'smooth' });
  }

  function submitFinal(value) {
    const other = otherLine(S.active);
    const extra = S.merged ? '' : arrived(other)
      ? '<p class="warn">你們還沒有讓魂魄合一。</p>'
      : `<p class="warn">${esc(G.lines[other].full)}還沒抵達總圖。</p>`;
    modal(`<h3>確定要送出最終答案嗎？</h3>
      <p>答案如果正確，遊戲就會直接結束，不能反悔。</p>${extra}
      <div class="actions split"><button class="btn ghost" data-m="cancel">再想想</button><button class="btn primary" data-m="ok">送出</button></div>`,
    (choice) => {
      if (choice !== 'ok') return;
      const key = tryUnlock(library(S.active).finalAns, value);
      if (!key) return feedback('fb-final', wrong(), 'bad');
      S.keys.final = key;
      S.ending = { type: S.merged ? 'full' : 'single', line: S.active, at: Date.now() };
      resetCache(); save(); ui.sheet = null; flash(); render(); window.scrollTo({ top: 0 });
    });
  }

  /* ================================================================ modal */
  function modal(html, onClose) {
    $modal.innerHTML = `<div class="modal-backdrop"></div><div class="modal" role="dialog" aria-modal="true">${html}</div>`;
    const close = (v) => { $modal.innerHTML = ''; onClose && onClose(v); };
    $modal.querySelector('.modal-backdrop').addEventListener('click', () => close('cancel'));
    $modal.querySelectorAll('[data-m]').forEach((b) => b.addEventListener('click', () => close(b.dataset.m)));
    const first = $modal.querySelector('input, [data-m="ok"]');
    if (first) first.focus();
    return $modal;
  }

  document.addEventListener('click', (e) => {
    if (job) return;
    const img = e.target.closest('figure.img:not(.is-missing) img');
    if (!img) return;
    modal(`<div class="lightbox"><img src="${esc(img.getAttribute('src'))}" alt=""><button class="btn ghost block" data-m="cancel">關閉</button></div>`);
    $modal.querySelector('.modal').classList.add('wide');
  });

  /* ================================================================ 背景：飄浮的記憶碎片 */
  const bg = (() => {
    const cv = document.getElementById('bg');
    const api = { setTone() {} };
    if (!cv || !cv.getContext) return api;
    const ctx = cv.getContext('2d');
    const TONES = { pho: [[242, 165, 74]], hun: [[143, 230, 242]], '': [[242, 165, 74], [143, 230, 242]] };
    let tone = '';
    let motes = [];
    let w = 0, h = 0, dpr = 1, raf = 0;
    const sprites = {};
    function sprite(rgb) {
      const k = rgb.join(',');
      if (sprites[k]) return sprites[k];
      const c = document.createElement('canvas');
      c.width = c.height = 64;
      const g = c.getContext('2d');
      const gr = g.createRadialGradient(32, 32, 0, 32, 32, 32);
      gr.addColorStop(0, `rgba(${k},1)`); gr.addColorStop(0.18, `rgba(${k},0.55)`); gr.addColorStop(1, `rgba(${k},0)`);
      g.fillStyle = gr; g.fillRect(0, 0, 64, 64);
      return (sprites[k] = c);
    }
    function spawn(y) {
      const pal = TONES[tone] || TONES[''];
      return {
        x: Math.random() * w, y: y === undefined ? Math.random() * h : y,
        r: 3 + Math.random() * 9, vy: -(0.08 + Math.random() * 0.32), ph: Math.random() * Math.PI * 2,
        sw: 0.2 + Math.random() * 0.6, a: 0.25 + Math.random() * 0.6, rgb: pal[Math.floor(Math.random() * pal.length)],
      };
    }
    function resize() {
      dpr = Math.min(2, window.devicePixelRatio || 1);
      w = window.innerWidth; h = window.innerHeight;
      cv.width = w * dpr; cv.height = h * dpr;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      const n = Math.max(24, Math.min(70, Math.round((w * h) / 12000)));
      while (motes.length < n) motes.push(spawn());
      motes.length = n;
    }
    function frame(t) {
      ctx.clearRect(0, 0, w, h);
      ctx.globalCompositeOperation = 'lighter';
      for (const m of motes) {
        m.y += m.vy;
        m.x += Math.sin(t / 2400 + m.ph) * m.sw * 0.3;
        if (m.y < -20) Object.assign(m, spawn(h + 20));
        const tw = 0.55 + 0.45 * Math.sin(t / 900 + m.ph * 3);
        ctx.globalAlpha = m.a * tw;
        const s = m.r * 2;
        ctx.drawImage(sprite(m.rgb), m.x - s, m.y - s, s * 2, s * 2);
      }
      ctx.globalAlpha = 1;
      raf = requestAnimationFrame(frame);
    }
    api.setTone = (tn) => {
      tn = tn || '';
      if (tn === tone) return;
      tone = tn;
      const pal = TONES[tone];
      motes.forEach((m) => { m.rgb = pal[Math.floor(Math.random() * pal.length)]; });
    };
    resize();
    window.addEventListener('resize', resize);
    if (REDUCED) { frame(0); cancelAnimationFrame(raf); return api; }
    raf = requestAnimationFrame(frame);
    document.addEventListener('visibilitychange', () => {
      if (document.hidden) cancelAnimationFrame(raf); else raf = requestAnimationFrame(frame);
    });
    return api;
  })();

  /* ================================================================ 後台
   * 網址加上 ?admin，輸入後台密碼後可以跳關、重置。只影響這支手機。 */
  function renderAdminFab() {
    let fab = document.getElementById('admin-fab');
    if (!ADMIN) { if (fab) fab.remove(); return; }
    if (!fab) {
      fab = document.createElement('button');
      fab.id = 'admin-fab'; fab.textContent = '後台';
      fab.addEventListener('click', adminPanel);
      document.body.appendChild(fab);
    }
  }

  function adminLogin() {
    const m = modal(`<h3>後台登入</h3><form id="admin-form"><input type="password" name="pw" placeholder="後台密碼" autocomplete="off">
      <p class="feedback" id="fb-admin"></p>
      <div class="actions split"><button type="button" class="btn ghost" data-m="cancel">取消</button><button class="btn primary">登入</button></div></form>`);
    m.querySelector('#admin-form').addEventListener('submit', (e) => {
      e.preventDefault();
      const key = tryUnlock(G.admin, 'ADMIN' + e.target.elements.pw.value);
      if (!key) { document.getElementById('fb-admin').textContent = '密碼不對。'; return; }
      ADMIN = openBox(G.boxes.admin, key);
      try { sessionStorage.setItem(ADMIN_STORE, JSON.stringify(ADMIN)); } catch (err) { /* ignore */ }
      $modal.innerHTML = '';
      renderAdminFab();
      adminPanel();
    });
  }

  function adminPanel() {
    const opt = (line) => {
      const cur = S ? S.pos[line] : 1;
      return [...Array(10)].map((_, i) => `<option value="${i + 1}" ${cur === i + 1 ? 'selected' : ''}>${i === 9 ? '總圖' : `第 ${i + 1} 站`}</option>`).join('');
    };
    const m = modal(`<h3>後台</h3>
      <p class="fineprint">${S && S.team ? `組隊中（隊伍 ${esc(S.team.code)}）：跳關、合一、清除結局會同步到隊友的手機；重置只清掉這支手機。` : '只影響這支手機上的進度。'}</p>
      ${LINES.map((l) => `<div class="admin-row"><b>${esc(G.lines[l].full)}</b><select data-line="${l}">${opt(l)}</select><button class="btn tiny primary" data-jump="${l}">跳過去</button></div>`).join('')}
      <div class="admin-grid">
        <button class="btn tiny ghost" data-adm="both-lib">兩條線都到總圖</button>
        <button class="btn tiny ghost" data-adm="merge">直接魂魄合一</button>
        <button class="btn tiny ghost" data-adm="clear-ending">清除結局</button>
        <button class="btn tiny ghost" data-adm="replay">重播所有動畫</button>
        <button class="btn tiny ghost" data-adm="reset">重置遊戲</button>
        <button class="btn tiny ghost" data-adm="logout">登出後台</button>
      </div>
      <div class="actions"><button class="btn ghost block" data-m="cancel">關閉</button></div>`);
    m.querySelectorAll('[data-jump]').forEach((b) => b.addEventListener('click', () => {
      const line = b.dataset.jump;
      adminJump(line, +m.querySelector(`select[data-line="${line}"]`).value);
    }));
    m.querySelectorAll('[data-adm]').forEach((b) => b.addEventListener('click', () => adminDo(b.dataset.adm)));
  }

  function ensureState() {
    if (!S) S = freshState();
    S.keys.first = ADMIN.first;
    if (['lobby', 'prologue', 'first', 'gate', 'choose'].includes(S.stage)) S.stage = 'play';
    ui.screen = 'game';
  }
  function afterAdmin() {
    if (!(arrived('pho') && arrived('hun'))) { S.merged = false; S.overlapOpen = false; delete S.keys.overlap; }
    // 組隊時，後台的改動要整份蓋過雲端（包含刪掉的關卡）
    if (S.team) S.epoch = (S.epoch || 0) + 1;
    resetCache(); save(); $modal.innerHTML = ''; render(); window.scrollTo({ top: 0 });
  }
  function adminJump(line, target) {
    ensureState();
    G.order[line].forEach((id, i) => { if (i + 1 < target) S.keys[id] = ADMIN[id]; else delete S.keys[id]; });
    S.pos[line] = target; if (!S.team) S.active = line; S.ending = null; delete S.keys.final;
    afterAdmin();
  }
  function adminDo(what) {
    if (what === 'logout') { ADMIN = null; try { sessionStorage.removeItem(ADMIN_STORE); } catch (e) { /* ignore */ } $modal.innerHTML = ''; renderAdminFab(); return; }
    if (what === 'reset') {
      if (!confirm('確定要清除這支手機上的所有進度？')) return;
      stopTeam(); S = null; try { localStorage.removeItem(STORE); } catch (e) { /* ignore */ }
      resetCache(); ui.screen = 'title'; ui.sheet = null; $modal.innerHTML = ''; render(); return;
    }
    if (what === 'replay') { if (S) { S.seen = {}; save(); } $modal.innerHTML = ''; render(); return; }
    ensureState();
    if (what === 'both-lib' || what === 'merge') {
      LINES.forEach((l) => { G.order[l].forEach((id) => { S.keys[id] = ADMIN[id]; }); S.pos[l] = 10; });
      S.ending = null; delete S.keys.final;
      if (what === 'merge') { S.keys.overlap = ADMIN.overlap; S.merged = true; } else { S.merged = false; delete S.keys.overlap; }
    }
    if (what === 'clear-ending') { S.ending = null; delete S.keys.final; }
    afterAdmin();
  }

  /* ================================================================ start */
  /** 網站更新後，舊進度裡打不開的金鑰要丟掉，避免畫面壞掉。 */
  function sanitizeSave() {
    if (!S) return;
    let changed = false;
    for (const name of Object.keys(S.keys)) {
      let ok = !!G.boxes[name];
      if (ok) { try { openBox(G.boxes[name], S.keys[name]); } catch (e) { ok = false; } }
      if (!ok) { delete S.keys[name]; changed = true; }
    }
    if (!S.keys.first && ['gate', 'choose', 'play'].includes(S.stage)) { S.stage = 'first'; changed = true; }
    LINES.forEach((l) => {
      let broken = !S.keys.first;
      G.order[l].forEach((id) => {
        if (!S.keys[id]) broken = true;
        else if (broken) { delete S.keys[id]; changed = true; }
      });
      const fr = Math.min(G.order[l].filter((id) => S.keys[id]).length + 1, 10);
      if (S.pos[l] > fr) { S.pos[l] = fr; changed = true; }
    });
    if (S.merged && !S.keys.overlap) { S.merged = false; changed = true; }
    if (changed) save();
  }
  sanitizeSave();
  // 網站更新前登入的後台，金鑰可能已經對不上，對不上就要重新登入
  if (ADMIN) {
    try { openBox(G.boxes.first, ADMIN.first); } catch (e) {
      ADMIN = null;
      try { sessionStorage.removeItem(ADMIN_STORE); } catch (err) { /* ignore */ }
    }
  }
  if (S && S.ending && !S.keys.final) S.ending = null;
  render();
  if (S && S.team) startTeam();
  window.addEventListener('online', () => { if (S && S.team && !net.unwatch) startTeam(); });
  if (/[?&#]admin\b/.test(location.search + location.hash)) {
    if (ADMIN) adminPanel(); else adminLogin();
  }
})();
