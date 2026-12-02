/* 重生之我要奪回屬於我的學分 —— 單機版
 * 內容來自 data.js（由 tools/build.py 從 content/game.toml 產生）。
 * 每一關的後續內容都加密，只有輸入正確答案才解得開。
 */
(() => {
  'use strict';

  const G = window.GAME;
  if (!G) { document.getElementById('app').textContent = '找不到 data.js，請先執行 python3 tools/build.py'; return; }
  const SALT = G.meta.salt;
  const LINES = ['pho', 'hun'];
  const STORE = 'ntu-rebirth:save:v' + G.version;
  const ADMIN_STORE = 'ntu-rebirth:admin:v' + G.version;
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
    const key = fromHex(keyHex);
    const seed = new Uint8Array(36);
    seed.set(key);
    for (let j = 0, pos = 0; pos < data.length; j++, pos += 32) {
      new DataView(seed.buffer).setUint32(32, j);
      const ks = sha256(seed);
      for (let i = 0; i < 32 && pos + i < data.length; i++) data[pos + i] ^= ks[i];
    }
    return JSON.parse(dec.decode(data));
  }

  /* ================================================================ state */
  let S = loadSave();
  const ui = { screen: S ? 'game' : 'title', sheet: null, bookTab: null, bookSem: 0, overlayPlayed: false };
  let ADMIN = loadAdmin();

  function loadSave() {
    try {
      const s = JSON.parse(localStorage.getItem(STORE));
      if (s && s.v === G.version) return s;
    } catch (e) { /* 私密模式或被清除 */ }
    return null;
  }
  function save() {
    try { localStorage.setItem(STORE, JSON.stringify(S)); } catch (e) { /* 存不了就算了，遊戲照玩 */ }
  }
  function loadAdmin() {
    try { return JSON.parse(sessionStorage.getItem(ADMIN_STORE)); } catch (e) { return null; }
  }
  function freshState() {
    const d = new Date();
    return {
      v: G.version, startedAt: Date.now(), gameDate: `${d.getMonth() + 1} 月 ${d.getDate()} 日`,
      stage: 'prologue', keys: {}, pos: { pho: 1, hun: 1 }, active: 'pho',
      hints: {}, merged: false, overlapOpen: false, ending: null,
    };
  }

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
  const idOf = (line, step) => G.order[line][step - 1];
  const isSolved = (line, step) => !!(S && S.keys[idOf(line, step)]);
  const solvedCount = (line) => G.order[line].filter((id) => S.keys[id]).length;
  const frontier = (line) => Math.min(solvedCount(line) + 1, 10);
  const arrived = (line) => isSolved(line, 9);
  const library = (line) => (arrived(line) ? box(idOf(line, 9)).library : null);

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

  /** 簡易排版：段落、【系統訊息】、清單、表格、圖片。 */
  function md(text) {
    if (!text) return '';
    text = String(text).replace(/\{\{遊戲日期\}\}/g, S ? S.gameDate : '');
    const out = [];
    for (const block of text.split(/\n\s*\n/)) {
      const lines = block.split('\n').map((l) => l.trim()).filter(Boolean);
      let i = 0;
      while (i < lines.length) {
        const kind = lineKind(lines[i]);
        const group = [];
        while (i < lines.length && lineKind(lines[i]) === kind) group.push(lines[i++]);
        out.push(renderGroup(kind, group));
      }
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
    if (kind === 'sys') return `<div class="sys">${g.map((l) => `<div class="sys-line">${inline(l)}</div>`).join('')}</div>`;
    if (kind === 'li') return `<ul>${g.map((l) => `<li>${inline(l.replace(/^[-•]\s+/, ''))}</li>`).join('')}</ul>`;
    if (kind === 'tr') {
      const rows = g.filter((l) => !/^\|?\s*:?-{2,}/.test(l))
        .map((l) => l.replace(/^\|/, '').replace(/\|$/, '').split('|').map((c) => c.trim()));
      const [head, ...body] = rows;
      return `<div class="table-wrap"><table><thead><tr>${head.map((c) => `<th>${inline(c)}</th>`).join('')}</tr></thead>` +
        `<tbody>${body.map((r) => `<tr>${r.map((c) => `<td>${inline(c)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
    }
    return `<p>${g.map(inline).join('<br>')}</p>`;
  }
  function figure(file, alt) {
    return `<figure class="img" data-file="${esc(file)}"><img src="images/${esc(file)}" alt="${esc(alt)}" loading="lazy">` +
      `<figcaption class="missing"><span class="cam" aria-hidden="true"></span>圖片待補<small>${esc(alt || '')}<br>${esc(file)}</small></figcaption></figure>`;
  }
  // 圖片載入失敗就顯示「待補」框
  document.addEventListener('error', (e) => {
    const img = e.target;
    if (img.tagName === 'IMG' && img.closest('figure.img')) img.closest('figure.img').classList.add('is-missing');
  }, true);

  /* ================================================================ render */
  function render() {
    document.body.dataset.line = S && ui.screen === 'game' && (S.stage === 'play' || S.ending) ? S.active : '';
    if (ui.screen === 'title' || !S) $app.innerHTML = titleScreen();
    else if (S.ending) $app.innerHTML = endingScreen();
    else if (S.stage === 'play') $app.innerHTML = playScreen();
    else $app.innerHTML = storyScreen();
    $app.querySelectorAll('[data-act]').forEach(bindAct);
    $app.querySelectorAll('form[data-form]').forEach(bindForm);
    if (S && S.stage === 'first' && !S.ending) bindSlip();
    renderSheet();
    renderAdminFab();
  }

  function titleScreen() {
    const has = !!S;
    return `<main class="title-screen">
      <div class="boot" aria-hidden="true">
        <div>NTU-REGISTRAR // 教務系統 v2399.12</div>
        <div>&gt; 載入學籍資料……<span class="err">失敗</span></div>
        <div>&gt; 偵測到未畢業之遺憾 ×1</div>
        <div>&gt; 重生程序待命<span class="cursor">_</span></div>
      </div>
      <h1 class="title"><span>重生之我要</span><span>奪回屬於我的學分</span></h1>
      <p class="subtitle">${esc(G.meta.subtitle)}</p>
      <div class="title-actions">
        ${has ? '<button class="btn primary" data-act="continue">繼續遊戲</button>' : ''}
        <button class="btn ${has ? 'ghost' : 'primary'}" data-act="new">開始新遊戲</button>
      </div>
      <p class="fineprint">單機測試版：一支手機可以切換魂、魄兩條路線。<br>進度只存在這支手機的瀏覽器裡。</p>
    </main>`;
  }

  /* ---------- 序章、第一道謎題、正門、抉擇 ---------- */
  function storyScreen() {
    const st = S.stage;
    if (st === 'prologue') {
      return chapter(G.prologue.title, md(G.prologue.text), '<button class="btn primary" data-act="to-first">繼續</button>');
    }
    if (st === 'first') {
      const f = G.first;
      return chapter(f.title, md(f.intro) + `
        <section class="slip-card">
          <div class="slip" aria-label="泛黃的紙條">${slipCells(f.cells)}</div>
          <div class="slip-caption">${md(f.puzzle)}</div>
          ${hintsBlock('first', f.hints)}
          <button class="btn primary block" data-act="slip-submit">確認</button>
          <p class="feedback" id="fb" aria-live="polite"></p>
        </section>`, '');
    }
    const fb = box('first');
    if (st === 'gate') return chapter(fb.gateTitle, md(fb.after), '<button class="btn primary" data-act="to-choose">繼續</button>');
    if (st === 'choose') {
      return chapter(fb.chooseTitle, md(fb.choose) + `
        <div class="choose">
          ${LINES.map((l) => `<button class="line-card" data-act="choose" data-line="${l}" style="--c:var(--${l})">
            <span class="glyph">${esc(G.lines[l].name)}</span>
            <span class="lc-name">${esc(G.lines[l].full)}<small>${esc(G.lines[l].area)}</small></span>
            <span class="lc-desc">${esc(G.lines[l].desc)}</span></button>`).join('')}
        </div>
        <p class="fineprint center">單機測試版：選了之後，畫面上方也可以隨時切換到另一條線。</p>`, '');
    }
    return '';
  }

  function chapter(title, body, actions) {
    return `<main class="chapter">
      <header class="chapter-head"><span class="chapter-mark">序章</span><h1>${esc(title)}</h1></header>
      <div class="prose">${body}</div>
      ${actions ? `<div class="actions">${actions}</div>` : ''}
    </main>`;
  }

  function slipCells(cells) {
    const words = [[]];
    cells.forEach((c) => (c.gap ? words.push([]) : words[words.length - 1].push(c)));
    let k = 0;
    return words.filter((w) => w.length).map((w) => `<span class="word">${w.map((c) => {
      if (c.fixed) return `<span class="cell fixed">${esc(c.fixed)}</span>`;
      const i = k++;
      return `<label class="cell num"><span class="n">${c.n}</span><input data-i="${i}" inputmode="text" autocomplete="off" autocapitalize="characters" spellcheck="false" aria-label="第 ${i + 1} 格，數字 ${c.n}"></label>`;
    }).join('')}</span>`).join('');
  }

  function bindSlip() {
    const inputs = [...$app.querySelectorAll('.slip input')];
    inputs.forEach((inp, i) => {
      inp.addEventListener('focus', () => inp.select());
      inp.addEventListener('input', () => {
        const v = normalize(inp.value).replace(/[^A-Z]/g, '').slice(-1);
        inp.value = v;
        if (v && inputs[i + 1]) inputs[i + 1].focus();
        if (v && i === inputs.length - 1) inp.blur();
      });
      inp.addEventListener('keydown', (e) => {
        if (e.key === 'Backspace' && !inp.value && inputs[i - 1]) { inputs[i - 1].focus(); inputs[i - 1].value = ''; e.preventDefault(); }
        if (e.key === 'Enter') { e.preventDefault(); act('slip-submit'); }
      });
    });
  }

  /* ---------- 遊戲主畫面 ---------- */
  function playScreen() {
    const line = S.active;
    const pos = S.pos[line];
    return `${topbar()}${progress(line)}
      <main class="stage" id="stage">${pos >= 10 ? libraryCard(line) : pointCard(line, pos)}</main>`;
  }

  function topbar() {
    return `<header class="topbar">
      <div class="brand"><span>重生</span><small>2399</small></div>
      <div class="seg" role="tablist">${LINES.map((l) => `<button role="tab" aria-selected="${S.active === l}" class="${S.active === l ? 'on' : ''}" data-act="switch" data-line="${l}" style="--c:var(--${l})">${esc(G.lines[l].full)}</button>`).join('')}</div>
      <button class="book-btn" data-act="book" aria-label="打開學分簿"><span class="book-ico" aria-hidden="true"></span>學分簿</button>
    </header>`;
  }

  function progress(line) {
    const fr = frontier(line);
    const dots = [];
    for (let r = 0; r < 3; r++) {
      let g = '';
      for (let s = r * 3 + 1; s <= r * 3 + 3; s++) {
        const cls = isSolved(line, s) ? 'done' : s === fr ? 'cur' : 'lock';
        const here = S.pos[line] === s ? ' here' : '';
        g += `<button class="dot ${cls}${here}" ${s <= fr ? `data-act="goto" data-step="${s}"` : 'disabled'} aria-label="第 ${s} 站"></button>`;
      }
      dots.push(`<div class="dot-group"><span class="region">${esc(G.lines[line].regions[r])}</span><div class="dots">${g}</div></div>`);
    }
    const lib = arrived(line);
    dots.push(`<div class="dot-group end"><span class="region">總圖</span><div class="dots"><button class="dot lib ${lib ? 'done' : 'lock'}${S.pos[line] === 10 ? ' here' : ''}" ${lib ? 'data-act="goto" data-step="10"' : 'disabled'} aria-label="總圖"></button></div></div>`);
    return `<nav class="progress" aria-label="進度">${dots.join('')}</nav>`;
  }

  function pointCard(line, step) {
    const c = content(line, step);
    if (!c) return '<article class="card"><p>這一站還沒解鎖。</p></article>';
    const solved = isSolved(line, step);
    const regionName = G.lines[line].regions[c.region];
    const title = c.hideTitle && !solved ? '？？？' : c.title;
    return `<article class="card point">
      <div class="kicker"><span class="tag">${esc(G.lines[line].full)}</span>${esc(regionName)} · 第 ${step} / 9 站</div>
      <h2 class="point-title">${esc(title)}</h2>
      ${c.story ? `<section class="story prose">${md(c.story)}</section>` : ''}
      ${c.puzzle ? `<section class="paper puzzle"><div class="paper-label">謎題</div><div class="prose">${md(c.puzzle)}</div></section>` : ''}
      ${solved ? solvedPanel(line, step) : `${hintsBlock(c.id, c.hints)}
        <form class="answer" data-form="point" data-line="${line}" data-step="${step}" autocomplete="off">
          <label class="sr" for="ans">答案</label>
          <input id="ans" name="ans" placeholder="輸入答案" autocomplete="off" autocapitalize="characters" spellcheck="false" enterkeyhint="send">
          <button class="btn primary" type="submit">送出</button>
        </form>
        <p class="feedback" id="fb" aria-live="polite"></p>`}
    </article>`;
  }

  function solvedPanel(line, step) {
    const b = box(idOf(line, step));
    const next = b.next;
    const text = b.success || (next ? `下一站：**${next.title}**` : '');
    const total = b.courses.reduce((t, c) => t + c.c, 0);
    return `<section class="solved">
      <div class="stamp" aria-hidden="true">通過</div>
      <div class="sys"><div class="sys-line">【叮！解謎成功。】</div><div class="sys-line">【學分簿已更新：+${total} 學分】</div></div>
      <div class="prose">${md(text)}</div>
      <details class="reward">
        <summary>這一站拿到的課（${b.courses.length} 門，${total} 學分）</summary>
        <ul>${b.courses.map((c) => `<li><span class="sem">${esc(G.sems[c.s])}</span><span class="cn">${esc(c.n)}</span><span class="cc">${c.c}</span></li>`).join('')}</ul>
      </details>
      <div class="actions split">
        <button class="btn ghost" data-act="book">看學分簿</button>
        <button class="btn primary" data-act="goto" data-step="${step + 1}">${step === 9 ? '前往總圖' : '前往下一站'} →</button>
      </div>
    </section>`;
  }

  function hintsBlock(id, hints) {
    if (!hints || !hints.length) return '';
    const shown = Math.min(S.hints[id] || 0, hints.length);
    const left = hints.length - shown;
    return `<div class="hints">
      ${hints.slice(0, shown).map((h, i) => `<div class="hint"><span>提示 ${i + 1}</span>${inline(h)}</div>`).join('')}
      ${left ? `<button class="btn tiny ghost" data-act="hint" data-id="${esc(id)}">需要提示嗎？（還有 ${left} 個）</button>` : ''}
    </div>`;
  }

  /* ---------- 總圖 ---------- */
  function libraryCard(line) {
    const lib = library(line);
    const other = line === 'pho' ? 'hun' : 'pho';
    const both = arrived('pho') && arrived('hun');
    const status = LINES.map((l) => `<li class="${arrived(l) ? 'ok' : ''}" style="--c:var(--${l})"><b>${esc(G.lines[l].full)}</b>${arrived(l) ? '已抵達總圖' : `還在第 ${frontier(l)} / 9 站`}</li>`).join('');
    let overlap = '';
    if (both && !S.merged) {
      overlap = S.overlapOpen
        ? `<section class="paper puzzle overlap"><div class="paper-label">${esc(lib.overlapTitle)}</div><div class="prose">${md(lib.overlapStory)}</div>
            <form class="answer" data-form="overlap" autocomplete="off"><input name="ans" placeholder="輸入答案" autocapitalize="characters" spellcheck="false" enterkeyhint="send"><button class="btn primary" type="submit">送出</button></form>
            <p class="feedback" id="fb-overlap" aria-live="polite"></p></section>`
        : `<button class="btn block outline" data-act="open-overlap">${esc(lib.overlapTitle)}</button>`;
    } else if (S.merged) {
      overlap = `<section class="merged">${md(box('overlap').merged)}<button class="btn block outline" data-act="book" data-tab="overlay">打開疊合的學分簿</button></section>`;
    } else {
      overlap = `<p class="waiting">等另一半的你（${esc(G.lines[other].full)}）也抵達總圖，才能一起找出真正的答案。</p>`;
    }
    return `<article class="card library">
      <div class="kicker"><span class="tag">${esc(G.lines[line].full)}</span>終點</div>
      <h2 class="point-title">總圖</h2>
      <div class="prose">${md(lib.arrive)}</div>
      <ul class="status">${status}</ul>
      ${overlap}
      <section class="final">
        <h3>最終答案</h3>
        <p class="warn">答案正確送出後就無法反悔。${S.merged ? '' : '建議等另一條路線的朋友也抵達總圖。'}</p>
        <form class="answer final-form" data-form="final" autocomplete="off">
          <input name="ans" placeholder="八個英文字母" maxlength="24" autocapitalize="characters" spellcheck="false" enterkeyhint="send">
          <button class="btn primary" type="submit">送出</button>
        </form>
        <p class="feedback" id="fb-final" aria-live="polite"></p>
      </section>
    </article>`;
  }

  /* ---------- 結局 ---------- */
  function endingScreen() {
    const fin = box('final');
    const full = S.ending.type === 'full';
    const who = full ? '魂　魄' : G.lines[S.ending.line].name;
    const mins = Math.max(1, Math.round((S.ending.at - S.startedAt) / 60000));
    const credits = full ? creditsOf('pho') + creditsOf('hun') : creditsOf(S.ending.line);
    const hintsUsed = Object.values(S.hints).reduce((a, b) => a + b, 0);
    const d = new Date(S.ending.at);
    return `<main class="ending ${full ? 'full' : 'single'}">
      <div class="cert">
        <div class="cert-inner">
          <div class="cert-school">國立臺灣大學</div>
          <div class="cert-title">畢業證書</div>
          <p class="cert-body">學生 <b>${esc(who)}</b><br>修業期滿，成績及格，<br>准予畢業。</p>
          <div class="cert-date">公元 2399 年 ${d.getMonth() + 1} 月 ${d.getDate()} 日</div>
          ${full ? '' : '<div class="cert-torn" aria-hidden="true"></div>'}
        </div>
      </div>
      <h1>${esc(full ? fin.fullTitle : fin.singleTitle)}</h1>
      <div class="prose">${md(full ? fin.full : fin.single)}</div>
      <dl class="stats">
        <div><dt>用時</dt><dd>${mins} 分鐘</dd></div>
        <div><dt>學分</dt><dd>${credits}</dd></div>
        <div><dt>提示</dt><dd>${hintsUsed} 次</dd></div>
      </dl>
      <div class="actions"><button class="btn ghost" data-act="book">翻翻學分簿</button></div>
    </main>`;
  }

  /* ================================================================ 學分簿 */
  function renderSheet() {
    let sheet = document.getElementById('sheet');
    if (!ui.sheet || !S) { if (sheet) sheet.remove(); document.body.classList.remove('locked'); return; }
    if (!sheet) { sheet = document.createElement('div'); sheet.id = 'sheet'; document.body.appendChild(sheet); }
    document.body.classList.add('locked');
    const tabs = [...LINES];
    if (S.merged) tabs.push('overlay');
    if (!tabs.includes(ui.bookTab)) ui.bookTab = S.active;
    const tab = ui.bookTab;
    const body = tab === 'overlay' ? overlayView() : timetableView(tab);
    sheet.innerHTML = `<div class="sheet-backdrop" data-act="close-book"></div>
      <section class="sheet-panel" role="dialog" aria-modal="true" aria-label="學分簿">
        <header class="sheet-head"><h2>學分簿</h2><button class="x" data-act="close-book" aria-label="關閉">×</button></header>
        <div class="seg book-tabs">${tabs.map((t) => `<button class="${t === tab ? 'on' : ''}" data-act="book-tab" data-tab="${t}" style="--c:var(--${t === 'overlay' ? 'ink' : t})">${t === 'overlay' ? '疊合' : esc(G.lines[t].full)}</button>`).join('')}</div>
        ${body}
      </section>`;
    sheet.querySelectorAll('[data-act]').forEach(bindAct);
    if (tab === 'overlay' && !ui.overlayPlayed) { ui.overlayPlayed = true; }
  }

  function timetableView(line) {
    const courses = coursesOf(line);
    const perSem = G.sems.map((_, s) => courses.filter((c) => c.s === s));
    const sem = ui.bookSem;
    const list = perSem[sem];
    const P = G.periods.length;
    let cells = '';
    for (let p = 0; p < P; p++) {
      cells += `<div class="tt-p" style="grid-row:${p + 2}">${esc(G.periods[p])}</div>`;
      for (let d = 0; d < 5; d++) cells += `<div class="tt-bg" style="grid-row:${p + 2};grid-column:${d + 2}"></div>`;
    }
    const blocks = list.flatMap((c) => c.slots.map(([d, a, b]) =>
      `<div class="tt-c" style="grid-row:${a + 2}/${b + 3};grid-column:${d + 2}"><span>${esc(c.n)}</span></div>`)).join('');
    return `<div class="book-summary" style="--c:var(--${line})"><b>${creditsOf(line)}</b> 學分 · ${courses.length} 門課 <span>（${solvedCount(line)} / 9 站）</span></div>
      <div class="sem-chips">${G.sems.map((s, i) => `<button class="${i === sem ? 'on' : ''}" data-act="sem" data-sem="${i}">${esc(s)}<small>${perSem[i].reduce((t, c) => t + c.c, 0) || '–'}</small></button>`).join('')}</div>
      <div class="tt" style="--c:var(--${line})">
        <div class="tt-h" style="grid-column:1"></div>
        ${'一二三四五'.split('').map((d, i) => `<div class="tt-h" style="grid-column:${i + 2}">${d}</div>`).join('')}
        ${cells}${blocks}
      </div>
      ${list.length ? '' : '<p class="empty">這學期還沒有任何學分。</p>'}`;
  }

  function overlayView() {
    const occ = (line, s) => {
      const set = new Set();
      coursesOf(line).filter((c) => c.s === s).forEach((c) => c.slots.forEach(([d, a, b]) => { for (let p = a; p <= b; p++) set.add(d + ',' + p); }));
      return set;
    };
    const grids = G.sems.map((name, s) => {
      const A = occ('pho', s), B = occ('hun', s);
      let cells = '';
      let k = 0;
      for (let p = 0; p < G.periods.length; p++) for (let d = 0; d < 5; d++) {
        const key = d + ',' + p;
        const cls = A.has(key) && B.has(key) ? 'both' : A.has(key) ? 'a' : B.has(key) ? 'b' : '';
        cells += `<i class="${cls}" style="--k:${cls === 'both' ? k++ : 0}"></i>`;
      }
      return `<figure class="ov"><div class="ov-grid" style="--s:${s}">${cells}</div><figcaption>${esc(name)}</figcaption></figure>`;
    }).join('');
    return `<p class="ov-note">兩本學分簿疊在一起：<span class="key a"></span>只有魄　<span class="key b"></span>只有魂　<span class="key both"></span>兩邊都有</p>
      <div class="ov-wrap">${grids}</div>`;
  }

  /* ================================================================ actions */
  function bindAct(el) {
    el.addEventListener('click', (e) => { e.preventDefault(); act(el.dataset.act, el.dataset); });
  }
  function bindForm(form) {
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      const v = form.elements.ans.value;
      if (!normalize(v)) return;
      if (form.dataset.form === 'point') submitPoint(form.dataset.line, +form.dataset.step, v, form);
      else if (form.dataset.form === 'overlap') submitOverlap(v, form);
      else if (form.dataset.form === 'final') submitFinal(v, form);
    });
  }

  function act(name, ds = {}) {
    switch (name) {
      case 'new':
        if (S && !confirm('要放棄目前的進度，重新開始嗎？')) return;
        S = freshState(); resetCache(); save(); ui.screen = 'game'; break;
      case 'continue': ui.screen = 'game'; break;
      case 'to-first': S.stage = 'first'; break;
      case 'to-choose': S.stage = 'choose'; break;
      case 'choose': S.active = ds.line; S.stage = 'play'; break;
      case 'switch': S.active = ds.line; break;
      case 'goto': S.pos[S.active] = Math.min(+ds.step, frontier(S.active)); break;
      case 'hint': S.hints[ds.id] = (S.hints[ds.id] || 0) + 1; break;
      case 'slip-submit': return submitSlip();
      case 'open-overlap': S.overlapOpen = true; break;
      case 'book': ui.sheet = 'book'; ui.bookTab = ds.tab || (S.ending && S.merged ? 'overlay' : S.active); break;
      case 'book-tab': ui.bookTab = ds.tab; renderSheet(); return;
      case 'sem': ui.bookSem = +ds.sem; renderSheet(); return;
      case 'close-book': ui.sheet = null; renderSheet(); return;
      default: return;
    }
    save();
    render();
    window.scrollTo({ top: 0 });
  }

  function feedback(id, msg, cls) {
    const el = document.getElementById(id);
    if (!el) return;
    el.className = 'feedback ' + (cls || '');
    el.innerHTML = msg;
    if (cls === 'bad') { el.closest('section, article')?.classList.remove('shake'); void el.offsetWidth; el.closest('section, article')?.classList.add('shake'); }
  }
  const WRONG = ['答案不對，再試試看！', '好像不太對，再想想看。', '【教務系統：查無此答案，請再試一次。】', '差一點點？再試一次吧。'];
  const wrong = () => WRONG[Math.floor(Math.random() * WRONG.length)];

  function submitSlip() {
    const letters = [...$app.querySelectorAll('.slip input')].map((i) => i.value).join('');
    if (letters.length < $app.querySelectorAll('.slip input').length) return feedback('fb', '還有空格沒填完喔。', 'bad');
    const key = tryUnlock(G.first.ans, letters);
    if (!key) return feedback('fb', wrong(), 'bad');
    S.keys.first = key; resetCache(); S.stage = 'gate'; save(); render(); window.scrollTo({ top: 0 });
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
    S.keys[c.id] = key; resetCache(); save(); render();
    document.querySelector('.solved')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function submitOverlap(value) {
    const key = tryUnlock(library(S.active).overlapAns, value);
    if (!key) return feedback('fb-overlap', wrong(), 'bad');
    S.keys.overlap = key; S.merged = true; resetCache(); save(); render();
    document.querySelector('.merged')?.scrollIntoView({ behavior: 'smooth', block: 'center' });
  }

  function submitFinal(value) {
    const other = S.active === 'pho' ? 'hun' : 'pho';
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
      resetCache(); save(); ui.sheet = null; render(); window.scrollTo({ top: 0 });
    });
  }

  /* ================================================================ modal */
  function modal(html, onClose) {
    $modal.innerHTML = `<div class="modal-backdrop"></div><div class="modal" role="dialog" aria-modal="true">${html}</div>`;
    const close = (v) => { $modal.innerHTML = ''; onClose && onClose(v); };
    $modal.querySelector('.modal-backdrop').addEventListener('click', () => close('cancel'));
    $modal.querySelectorAll('[data-m]').forEach((b) => b.addEventListener('click', () => close(b.dataset.m)));
    const first = $modal.querySelector('input, [data-m="ok"]');
    first && first.focus();
    return $modal;
  }

  // 點圖片放大
  document.addEventListener('click', (e) => {
    const img = e.target.closest('figure.img:not(.is-missing) img');
    if (!img) return;
    modal(`<div class="lightbox"><img src="${esc(img.getAttribute('src'))}" alt=""><button class="btn ghost block" data-m="cancel">關閉</button></div>`);
    $modal.querySelector('.modal').classList.add('wide');
  });

  /* ================================================================ 後台
   * 網址加上 ?admin，輸入後台密碼後可以跳關、重置。只影響這支手機。 */
  function renderAdminFab() {
    let fab = document.getElementById('admin-fab');
    if (!ADMIN) { if (fab) fab.remove(); return; }
    if (!fab) {
      fab = document.createElement('button');
      fab.id = 'admin-fab'; fab.textContent = '後台'; fab.setAttribute('aria-label', '開啟後台');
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
      if (!key) { document.getElementById('fb-admin').textContent = '密碼不對'; return; }
      ADMIN = openBox(G.boxes.admin, key);
      try { sessionStorage.setItem(ADMIN_STORE, JSON.stringify(ADMIN)); } catch (err) { /* ignore */ }
      $modal.innerHTML = '';
      render();
      adminPanel();
    });
  }

  function adminPanel() {
    const opt = (line) => {
      const cur = S ? S.pos[line] : 1;
      return [...Array(10)].map((_, i) => `<option value="${i + 1}" ${cur === i + 1 ? 'selected' : ''}>${i === 9 ? '總圖' : `第 ${i + 1} 站`}</option>`).join('');
    };
    const m = modal(`<h3>後台</h3>
      <p class="fineprint">只影響這支手機上的進度。</p>
      ${LINES.map((l) => `<div class="admin-row"><b>${esc(G.lines[l].full)}</b><select data-line="${l}">${opt(l)}</select><button class="btn tiny primary" data-jump="${l}">跳過去</button></div>`).join('')}
      <div class="admin-grid">
        <button class="btn tiny ghost" data-adm="both-lib">兩條線都到總圖</button>
        <button class="btn tiny ghost" data-adm="merge">直接魂魄合一</button>
        <button class="btn tiny ghost" data-adm="clear-ending">清除結局</button>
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
    if (['prologue', 'first', 'gate', 'choose'].includes(S.stage)) S.stage = 'play';
    ui.screen = 'game';
  }
  function afterAdmin() {
    if (!(arrived('pho') && arrived('hun'))) { S.merged = false; S.overlapOpen = false; delete S.keys.overlap; }
    resetCache(); save(); $modal.innerHTML = ''; render(); window.scrollTo({ top: 0 });
  }
  function adminJump(line, target) {
    ensureState();
    G.order[line].forEach((id, i) => { if (i + 1 < target) S.keys[id] = ADMIN[id]; else delete S.keys[id]; });
    S.pos[line] = target; S.active = line; S.ending = null; delete S.keys.final;
    afterAdmin();
  }
  function adminDo(what) {
    if (what === 'logout') { ADMIN = null; try { sessionStorage.removeItem(ADMIN_STORE); } catch (e) { /* ignore */ } $modal.innerHTML = ''; render(); return; }
    if (what === 'reset') { if (!confirm('確定要清除這支手機上的所有進度？')) return; S = null; try { localStorage.removeItem(STORE); } catch (e) { /* ignore */ } resetCache(); ui.screen = 'title'; ui.sheet = null; $modal.innerHTML = ''; render(); return; }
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
  if (S && S.ending && !S.keys.final) S.ending = null;
  render();
  if (/[?&#]admin\b/.test(location.search + location.hash)) {
    if (ADMIN) adminPanel(); else adminLogin();
  }
})();
