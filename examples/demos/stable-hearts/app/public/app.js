'use strict';
const $ = (s) => document.querySelector(s);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

let horses = [], queue = [], matches = [], busy = false, currentChat = null;
const CHAT_KEY = 'stable-hearts:chats:v1';
const chats = (() => { try { return JSON.parse(localStorage.getItem(CHAT_KEY)) || {}; } catch { return {}; } })();
const saveChats = () => { try { localStorage.setItem(CHAT_KEY, JSON.stringify(chats)); } catch {} };

/* ---------- placeholder horse portrait (SVG) ---------- */
function shade(hex, amt) {
  const n = parseInt(hex.slice(1), 16);
  const f = (v) => Math.max(0, Math.min(255, Math.round(v + amt * (amt < 0 ? v : 255 - v))));
  return '#' + [n >> 16, (n >> 8) & 255, n & 255].map((v) => f(v).toString(16).padStart(2, '0')).join('');
}
function portrait(h) {
  const skies = ['#f8d8a8', '#f5c9a0', '#e9d9b0', '#f3d1c0', '#dbe3b8', '#f1e0b8'];
  const sky = skies[h.id % skies.length], hill = h.id % 2 ? '#a9b57e' : '#c9b06f';
  const dark = shade(h.coat, -0.25), light = shade(h.coat, 0.3);
  const gid = 'g' + h.id;
  return `<svg viewBox="0 0 300 340" preserveAspectRatio="xMidYMin slice" role="img" aria-label="Portrait placeholder of ${esc(h.name)}">
  <defs><linearGradient id="${gid}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="${sky}"/><stop offset="1" stop-color="#fff3dd"/></linearGradient></defs>
  <rect width="300" height="340" fill="url(#${gid})"/>
  <circle cx="${70 + (h.id * 37) % 160}" cy="62" r="30" fill="#fff6dd" opacity=".85"/>
  <path d="M0 260 Q80 205 160 245 T300 230 V340 H0Z" fill="${hill}"/>
  <path d="M0 295 Q120 255 300 290 V340 H0Z" fill="${shade(hill, -0.18)}"/>
  <!-- neck -->
  <path d="M70 340 C80 270 95 215 112 168 L196 150 C214 200 222 270 238 340Z" fill="${h.coat}"/>
  <!-- mane -->
  <path d="M104 80 C70 130 78 230 62 340 L96 340 C108 270 116 210 140 150 Z" fill="${h.mane}"/>
  <!-- head -->
  <path d="M112 168 C100 130 112 90 140 74 L176 62 C204 56 232 84 250 126 C262 154 262 182 244 190 C226 198 214 182 200 176 C186 196 160 200 112 168Z" fill="${h.coat}"/>
  <path d="M200 176 C214 182 226 198 244 190 C262 182 262 154 250 126 C256 160 246 176 232 172 C220 170 210 168 200 176Z" fill="${dark}" opacity=".35"/>
  <!-- muzzle highlight -->
  <ellipse cx="240" cy="168" rx="20" ry="17" fill="${light}" opacity=".55"/>
  <!-- ears -->
  <path d="M136 80 L132 38 L158 68Z" fill="${h.coat}"/><path d="M139 74 L136 50 L150 68Z" fill="${dark}" opacity=".5"/>
  <path d="M158 70 L170 34 L186 64Z" fill="${dark}"/>
  <!-- forelock -->
  <path d="M130 70 C150 58 176 54 190 62 C170 70 160 96 148 118 C142 100 134 84 130 70Z" fill="${h.mane}"/>
  <!-- eye + nostril -->
  <ellipse cx="190" cy="104" rx="8" ry="9" fill="#1d1410"/><circle cx="187.500" cy="100.500" r="2.800" fill="#fff"/>
  <ellipse cx="252" cy="160" rx="4" ry="6" fill="#1d1410" opacity=".75" transform="rotate(-20 252 160)"/>
  <path d="M232 186 Q242 192 252 186" stroke="#1d1410" stroke-width="2.500" fill="none" stroke-linecap="round" opacity=".6"/>
</svg>`;
}

/* ---------- API ---------- */
const api = async (url, opts) => {
  const r = await fetch(url, opts);
  const j = await r.json().catch(() => ({}));
  if (!r.ok && r.status !== 409) throw new Error(j.error || r.statusText);
  return j;
};

async function load() {
  const [h, m] = await Promise.all([api('/api/horses'), api('/api/matches')]);
  horses = h.horses;
  queue = horses.filter((x) => !(x.id in h.swiped));
  matches = m.matches;
  renderDeck(); renderMatches(); updateBadge();
}

/* ---------- deck ---------- */
function cardEl(h) {
  const el = document.createElement('article');
  el.className = 'card';
  el.dataset.id = h.id;
  el.innerHTML = `<div class="photo">${portrait(h)}<span class="stamp like">Like</span><span class="stamp nope">Nope</span></div>
  <div class="info"><h2>${esc(h.name)} <span>${h.age}</span></h2><p class="breed">${esc(h.breed)}</p>
  <p class="bio">${esc(h.bio)}</p>
  <div class="chips"><span class="chip"><b>Temperament</b> ${esc(h.temperament)}</span><span class="chip"><b>Treat</b> ${esc(h.treat)}</span></div></div>`;
  return el;
}

function renderDeck() {
  const deck = $('#deck');
  deck.innerHTML = '';
  if (!queue.length) {
    deck.innerHTML = `<div class="empty"><div style="font-size:3rem">🌾</div><h2>That’s the whole paddock!</h2><p>You’ve met all ${horses.length} horses. Check your matches or start over.</p><button class="primary" id="restart" style="border-radius:99px">Start over</button></div>`;
    $('#restart').onclick = async () => { await api('/api/reset', { method: 'POST' }); localStorage.removeItem(CHAT_KEY); for (const k in chats) delete chats[k]; await load(); };
    $('#btn-like').disabled = $('#btn-pass').disabled = true;
    return;
  }
  $('#btn-like').disabled = $('#btn-pass').disabled = false;
  queue.slice(0, 3).reverse().forEach((h, i, arr) => {
    const depth = arr.length - 1 - i;
    const el = cardEl(h);
    if (depth) el.classList.add('behind' + depth); else attachDrag(el);
    if (!depth) el.classList.add('top-card');
    deck.appendChild(el);
  });
}

function attachDrag(el) {
  let sx = 0, sy = 0, dx = 0, dragging = false;
  const like = el.querySelector('.stamp.like'), nope = el.querySelector('.stamp.nope');
  el.addEventListener('pointerdown', (e) => { if (busy) return; dragging = true; sx = e.clientX; sy = e.clientY; el.setPointerCapture(e.pointerId); el.classList.remove('animating'); });
  el.addEventListener('pointermove', (e) => {
    if (!dragging) return;
    dx = e.clientX - sx; const dy = (e.clientY - sy) * 0.3;
    el.style.transform = `translate(${dx}px,${dy}px) rotate(${dx / 18}deg)`;
    const p = Math.min(Math.abs(dx) / 110, 1);
    like.style.opacity = dx > 0 ? p : 0; nope.style.opacity = dx < 0 ? p : 0;
  });
  const end = () => {
    if (!dragging) return; dragging = false;
    if (Math.abs(dx) > 100) return swipe(dx > 0 ? 'like' : 'pass');
    el.classList.add('animating'); el.style.transform = ''; like.style.opacity = nope.style.opacity = 0; dx = 0;
  };
  el.addEventListener('pointerup', end); el.addEventListener('pointercancel', end);
}

async function swipe(direction) {
  if (busy || !queue.length) return;
  busy = true;
  const horse = queue[0], el = $('#deck .top-card');
  const dir = direction === 'like' ? 1 : -1;
  if (el) {
    el.classList.add('animating');
    el.querySelector(direction === 'like' ? '.stamp.like' : '.stamp.nope').style.opacity = 1;
    el.style.transform = `translate(${dir * window.innerWidth}px,-40px) rotate(${dir * 28}deg)`;
    el.style.opacity = 0;
  }
  let result = null;
  try { result = await api('/api/swipe', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ horseId: horse.id, direction }) }); }
  catch (e) { console.error(e); }
  await new Promise((r) => setTimeout(r, 300));
  queue.shift();
  renderDeck();
  busy = false;
  if (result && result.match) {
    matches = (await api('/api/matches')).matches;
    updateBadge(); renderMatches(); showMatch(result.horse);
  }
}

/* ---------- match overlay ---------- */
function showMatch(h) {
  $('#match-avatar').innerHTML = portrait(h);
  $('#match-text').textContent = `You and ${h.name} liked each other. ${h.name} loves ${h.treat.toLowerCase()} — just saying.`;
  const c = $('#confetti'); c.innerHTML = '';
  const bits = ['❤️', '🧡', '✨', '🌾', '💛', '🥕'];
  $('#match-overlay').hidden = false;
  // keep confetti out of the centre column (text + buttons): only use the side gutters
  const box = $('.match-box').getBoundingClientRect(), W = window.innerWidth, pad = 28;
  const lanes = [[0, Math.max(0, box.left - pad)], [Math.min(W, box.right + pad), W]].filter(([a, b]) => b - a > 24);
  for (let i = 0; i < 36 && lanes.length; i++) {
    const s = document.createElement('i');
    const [a, b] = lanes[i % lanes.length];
    s.textContent = bits[i % bits.length];
    s.style.cssText = `left:${a + Math.random() * (b - a - 24)}px;font-size:${14 + Math.random() * 20}px;animation-duration:${2 + Math.random() * 2.5}s;animation-delay:${Math.random() * 0.8}s`;
    c.appendChild(s);
  }
  $('#match-chat').onclick = () => { closeMatch(); openChat(h.id); };
  $('#match-chat').focus();
}
const closeMatch = () => { $('#match-overlay').hidden = true; };
$('#match-close').onclick = closeMatch;

/* ---------- matches + chat ---------- */
function updateBadge() { const b = $('#badge'); b.textContent = matches.length; b.hidden = !matches.length; }
function renderMatches() {
  const list = $('#match-list');
  if (!matches.length) { list.innerHTML = '<div class="empty-matches">No matches yet.<br>Keep swiping — someone’s nickering for you. 🐴</div>'; return; }
  list.innerHTML = '';
  [...matches].reverse().forEach(({ horse }) => {
    const msgs = chats[horse.id] || [];
    const last = msgs.length ? msgs[msgs.length - 1].text : `Say hi to ${horse.name}!`;
    const b = document.createElement('button');
    b.className = 'match-item' + (wide.matches && currentChat && currentChat.id === horse.id ? ' active' : '');
    b.innerHTML = `<div class="avatar">${portrait(horse)}</div><div><strong>${esc(horse.name)}</strong><small>${esc(last)}</small></div>`;
    b.onclick = () => openChat(horse.id);
    list.appendChild(b);
  });
}

const REPLIES = {
  default: ['*nickers softly*', 'That made my day. 🥕', 'Meet me at the fence at sunset?', 'Hay there, you!'],
  energetic: ['Race you to the oak tree!', 'I can’t stand still, I’m so excited!'],
  calm: ['Mm. Lovely. Let’s just graze together.', 'No rush. The grass will wait.'],
  romantic: ['My heart canters whenever you write.', 'Moonlight suits you.'],
};
function reply(h) {
  const t = h.temperament.toLowerCase();
  const pool = /energetic|spirited|playful|bubbly|goofy/.test(t) ? REPLIES.energetic : /calm|mellow|steady|wise|easygoing/.test(t) ? REPLIES.calm : /romantic|elegant|sweet|affectionate/.test(t) ? REPLIES.romantic : [];
  const all = [...pool, ...REPLIES.default, `Did you bring ${h.treat.toLowerCase()}?`];
  return all[Math.floor(Math.random() * all.length)];
}

function addMsg(id, from, text) { (chats[id] = chats[id] || []).push({ from, text, at: Date.now() }); saveChats(); }
const fmt = (t) => new Date(t).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
function renderChat() {
  const box = $('#msgs'); box.innerHTML = '';
  const msgs = chats[currentChat.id] || [];
  if (!msgs.length) { const p = document.createElement('p'); p.className = 'empty-matches'; p.textContent = `You matched with ${currentChat.name}. Break the ice!`; box.appendChild(p); }
  msgs.forEach((m) => {
    const d = document.createElement('div'); d.className = 'msg ' + (m.from === 'me' ? 'me' : 'them');
    d.textContent = m.text;
    const t = document.createElement('time'); t.textContent = fmt(m.at); d.appendChild(t);
    box.appendChild(d);
  });
  box.scrollTop = box.scrollHeight;
}
function openChat(id) {
  const m = matches.find((x) => x.horse.id === id); if (!m) return;
  currentChat = m.horse;
  $('#chat-avatar').innerHTML = portrait(m.horse);
  $('#chat-name').textContent = m.horse.name;
  $('#chat-sub').textContent = `${m.horse.breed} · ${m.horse.temperament}`;
  show('chat'); renderChat(); renderMatches(); $('#chat-input').focus({ preventScroll: true });
}
$('#chat-back').onclick = () => { show('matches'); renderMatches(); };
$('#chat-form').onsubmit = (e) => {
  e.preventDefault();
  const input = $('#chat-input'), text = input.value.trim(); if (!text) return;
  const h = currentChat; input.value = '';
  addMsg(h.id, 'me', text); renderChat();
  setTimeout(() => { addMsg(h.id, 'them', reply(h)); if (currentChat && currentChat.id === h.id && !$('#view-chat').hidden) renderChat(); renderMatches(); }, 900 + Math.random() * 900);
};

/* ---------- navigation + input ---------- */
const wide = window.matchMedia('(min-width:900px)');
let viewName = 'discover';
function show(view) {
  viewName = view;
  const split = wide.matches && view !== 'discover';
  $('.app').classList.toggle('split', split); $('main').classList.toggle('split', split);
  for (const v of ['discover', 'matches', 'chat']) {
    $('#view-' + v).hidden = split ? v === 'discover' : v !== view;
  }
  $('#view-chat').classList.toggle('no-chat', !currentChat);
  $('#tab-discover').setAttribute('aria-selected', view === 'discover');
  $('#tab-matches').setAttribute('aria-selected', view !== 'discover');
}
wide.addEventListener('change', () => { show(viewName); renderMatches(); });
$('#tab-discover').onclick = () => show('discover');
$('#tab-matches').onclick = () => { show('matches'); renderMatches(); };
$('#btn-like').onclick = () => swipe('like');
$('#btn-pass').onclick = () => swipe('pass');
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') return closeMatch();
  if (!$('#match-overlay').hidden || $('#view-discover').hidden) return;
  if (e.key === 'ArrowRight') { e.preventDefault(); swipe('like'); }
  if (e.key === 'ArrowLeft') { e.preventDefault(); swipe('pass'); }
});

load().catch((e) => { $('#deck').innerHTML = `<div class="empty"><h2>Can’t reach the stable</h2><p>${esc(e.message)}</p></div>`; });
