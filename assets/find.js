// 찾아보기 화면: 쓰는 제품 이름으로 최근 주요 취약점을 찾는다. 대상은 메인(오늘) 화면과 같다.
import { effectiveWatchTypes, onMain, startSite, renderPins, $, TIER, TYPE, TYPE_HINT, esc, loadJson, kstDay, dayOffset, fmtDay, titleOf, vendorOf, scoreText, renderHeader, showError, openDetail } from './common.js';

const DAY = 864e5;
const GROUP_LIMIT = 8;
const VENDOR_LIMIT = 8;
// 수집 원본의 회사 표기를 사람이 쓰는 이름으로
const VENDOR = { SAP_SE: 'SAP', nodejs: 'Node.js', djangoproject: 'Django', thymeleaf: 'Thymeleaf', 'Meta Platforms': 'Meta', Facebook: 'Meta' };
const TYPE_ORDER = ['rce', 'auth', 'data', 'priv', 'mem', 'file', 'inject', 'forge', 'crypto', 'dos'];
const ICON = {
  rce: '<rect x="3" y="5" width="18" height="14" rx="1"/><path d="M7 10l3 2.5L7 15M12.5 15H17"/>',
  auth: '<rect x="5" y="11" width="14" height="9" rx="1"/><path d="M8 11V8a4 4 0 0 1 7.5-2"/>',
  data: '<ellipse cx="12" cy="6.5" rx="7" ry="3"/><path d="M5 6.5v11c0 1.7 3.1 3 7 3s7-1.3 7-3v-11M5 12c0 1.7 3.1 3 7 3s7-1.3 7-3"/>',
  priv: '<circle cx="12" cy="8" r="3.5"/><path d="M5 20c.6-3.6 3.4-5.5 7-5.5s6.4 1.9 7 5.5"/><path d="M18 3v5M15.8 5.2 18 3l2.2 2.2"/>',
  dos: '<circle cx="12" cy="12" r="8.5"/><path d="M6 6l12 12"/>',
  mem: '<rect x="6" y="6" width="12" height="12" rx="1"/><path d="M9 3v3M15 3v3M9 18v3M15 18v3M3 9h3M3 15h3M18 9h3M18 15h3"/>',
  file: '<path d="M3 7a1 1 0 0 1 1-1h5l2 2.5h9a1 1 0 0 1 1 1V18a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1z"/><path d="M9 14h6M12.5 11.5 15 14l-2.5 2.5"/>',
  inject: '<path d="M8 5 3 12l5 7M16 5l5 7-5 7M13.5 4l-3 16"/>',
  forge: '<path d="M4 8h13M13.5 4.5 17 8l-3.5 3.5M20 16H7M10.5 12.5 7 16l3.5 3.5"/>',
  crypto: '<circle cx="8" cy="14" r="4.5"/><path d="M11.5 11 20 3M16 7l3 3M13.5 9.5l2 2"/>',
  right: '<path d="M9 5l7 7-7 7"/>',
};
const icon = (name, size = 28, cls = '') => `<svg${cls ? ` class="${cls}"` : ''} viewBox="0 0 24 24" width="${size}" height="${size}" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICON[name]}</svg>`;

const params = new URLSearchParams(location.search);
const state = { q: params.get('q') || '', type: params.get('type') || '', vendor: params.get('vendor') || '', open: new Set(), allGroups: false, allVendors: false };
let meta, notices, watchTypes, items, byId, today, windowDays;
let statusTimer;

renderHeader('찾아보기');
init().catch(showError);

async function init() {
  let featured, kisa;
  [meta, featured, kisa] = await Promise.all([loadJson('meta.json'), loadJson('featured.json'), loadJson('kisa.json')]);
  watchTypes = effectiveWatchTypes(meta.config.watchTypes); // 로그인한 사람이 고른 관심 유형이 있으면 그것을 쓴다
  windowDays = meta.config.featuredWindowDays;
  notices = new Map(kisa.notices.map((n) => [n.id, n]));
  today = kstDay();
  const from = dayOffset(today, -(windowDays - 1));
  startSite(meta, $('#top')); // 관리 페이지에서 숨긴 것은 빼고, 고정한 것은 기간이 지나도 넣는다.
  items = featured.filter((r) => onMain(r, from)).sort((a, b) => a.tier - b.tier || (b.s ?? 0) - (a.s ?? 0) || a.id.localeCompare(b.id));
  byId = new Map(featured.map((r) => [r.id, r]));
  for (const r of items) index(r);
  if (!TYPE[state.type]) state.type = '';
  if (!items.some((r) => r._vendor === state.vendor)) state.vendor = '';

  renderHeader('찾아보기', meta);
  $('#sub').textContent = `이름을 몇 글자만 입력하면 최근 ${windowDays}일 주요 취약점 ${items.length}건에서 바로 찾아드립니다.`;
  renderExamples();
  renderTypes();
  renderVendors();
  $('#q').value = state.q;
  renderResults();
  bind();
  renderPins(featured, (id) => openDetail(byId.get(id), { notices, watchTypes, hash: true }));

  const open = () => {
    const r = byId.get(location.hash.slice(1));
    if (r) openDetail(r, { notices, watchTypes, hash: true });
  };
  addEventListener('hashchange', open);
  open();
}

// ---- 제품 이름 정리 ----
const vendorName = (v) => VENDOR[v] || String(v || '').replace(/_/g, ' ');
const alnum = (s) => s.toLowerCase().replace(/[^a-z0-9]/g, '');
// 'Windows 10 Version 1809', 'ColdFusion 2025'처럼 판·연도까지 붙은 이름을 제품 단위('Microsoft Windows')로 줄인다.
function family(vendor, product) {
  const v = vendorName(vendor);
  const p = String(product || '').replace(/_/g, ' ').replace(/^[\w.]+:/, '').replace(/\s*\(.*$/, '').trim();
  if (!p) return v;
  if (v && (alnum(v).startsWith(alnum(p)) || alnum(p) === alnum(v))) return v; // nodejs/node, Linux/Linux
  const hasVendor = v && p.toLowerCase().startsWith(v.toLowerCase());
  const toks = p.split(/\s+/);
  const first = hasVendor ? 2 : 1;
  const cut = toks.findIndex((t, i) => i >= first && (/^\d/.test(t) || /^(version|for|subscription|cumulative|service|installed|rtm)$/i.test(t)));
  const name = (cut > 0 ? toks.slice(0, cut) : toks).join(' ').replace(/[,&]$/, '').trim();
  return hasVendor || !v ? name : `${v} ${name}`;
}
function index(r) {
  r._vendor = vendorName(vendorOf(r));
  // CISA가 붙인 제품 이름이 있으면 그것 하나로 묶는다.
  const names = r.kev?.vp?.[0] ? [family(r.kev.vp[0], r.kev.vp[1])] : [...new Set((r.pr || []).map((p) => family(p[0], p[1])))];
  r._names = names.length ? names : ['제품 정보 없음'];
  r._hay = `${r.id} ${r.t || ''} ${r.d || ''} ${(r.pr || []).flat().join(' ')} ${(r.kev?.vp || []).join(' ')} ${r._names.join(' ')}`.toLowerCase();
}

// ---- 검색 ----
const words = (q) => q.toLowerCase().split(/\s+/).filter(Boolean);
function search({ q, type, vendor }) {
  const ws = words(q);
  const hits = items.filter((r) => (!type || r.ty?.includes(type)) && (!vendor || r._vendor === vendor) && ws.every((w) => r._hay.includes(w) || titleOf(r).toLowerCase().includes(w)));
  const groups = new Map();
  for (const r of hits) {
    // 검색어가 제품 이름에 걸리면 그 제품들로, 제목·설명에만 걸리면 대표 제품으로 묶는다.
    const named = ws.length ? r._names.filter((n) => ws.every((w) => n.toLowerCase().includes(w))) : r._names;
    for (const n of named.length ? named : [r._names[0]]) (groups.get(n) || groups.set(n, []).get(n)).push(r);
  }
  const list = [...groups].map(([name, rs]) => ({ name, rs, urgent: rs.filter((r) => r.tier === 1).length, top: Math.min(...rs.map((r) => r.tier)), due: rs.map((r) => r.kev?.due).filter(Boolean).sort()[0] }));
  list.sort((a, b) => (b.urgent > 0) - (a.urgent > 0) || a.top - b.top || b.rs.length - a.rs.length || a.name.localeCompare(b.name));
  return { hits, groups: list };
}
const active = () => !!(state.q.trim() || state.type || state.vendor);

function mark(text, q) {
  const ws = words(q).map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  if (!ws.length) return esc(text);
  return String(text).split(new RegExp(`(${ws.join('|')})`, 'i')).map((part, i) => (i % 2 ? `<mark>${esc(part)}</mark>` : esc(part))).join('');
}
function dueLabel(due) {
  if (!due) return '';
  const n = Math.round((Date.parse(due) - Date.parse(today)) / DAY);
  if (n < 0) return `<span class="rd late">권고 기한 ${-n}일 지남</span>`;
  if (n === 0) return '<span class="rd late">권고 기한 오늘</span>';
  return `<span class="rd">권고 기한 ${fmtDay(due)} (${n}일 남음)</span>`;
}
const listUrl = (q) => `list.html?view=all&days=7&tier=1,2,3,4,5${q ? `&q=${encodeURIComponent(q)}` : ''}`;

// ---- 그리기 ----
function renderExamples() {
  // 지금 데이터에 실제로 있는 제품 이름과 긴급 CVE 번호를 예시로 쓴다.
  const { groups } = search({ q: '', type: '', vendor: '' });
  const seen = new Set();
  const eg = [];
  for (const g of groups.slice().sort((a, b) => b.rs.length - a.rs.length)) {
    const v = g.rs[0]._vendor;
    const word = (g.name.toLowerCase().startsWith(`${v.toLowerCase()} `) ? g.name.slice(v.length + 1) : g.name).toLowerCase();
    if (word.length < 3 || word.length > 18 || seen.has(v) || word === '제품 정보 없음') continue;
    seen.add(v);
    eg.push(word);
    if (eg.length === 3) break;
  }
  const urgent = items.find((r) => r.tier === 1);
  if (urgent) eg.push(urgent.id);
  $('#examples').innerHTML = eg.length ? `<span>예를 들면</span>${eg.map((w) => `<button type="button" data-eg="${esc(w)}">${esc(w)}</button>`).join('')}` : '';
}

function renderTypes() {
  const types = TYPE_ORDER.filter((t) => watchTypes.includes(t));
  $('#types').innerHTML = types
    .map((t) => {
      const n = items.filter((r) => r.ty?.includes(t)).length;
      return `<button type="button" data-type="${t}" aria-pressed="${state.type === t}"><i>${icon(t)}</i><b>${TYPE[t]}</b><span>${TYPE_HINT[t]}</span><em>지난 ${windowDays}일<strong>${n}<small class="vh">건</small></strong></em></button>`;
    })
    .join('');
}

// 회사 이름은 두 줄까지 보인다. '악용' 표시는 이름 바로 뒤에 이어 붙여 함께 줄바꿈되게 해서, 긴 이름도 표시와 같이 두 줄에 들어간다.
// 그래도 두 줄을 넘는 칸(tight)은 이름만 줄이고 표시는 옆에 따로 두어, 표시가 잘려 안 보이는 일이 없게 한다.
function fitVendors() {
  for (const b of document.querySelectorAll('#vendors b')) {
    b.parentElement.classList.remove('tight');
    if (b.scrollHeight > b.clientHeight + 2) b.parentElement.classList.add('tight');
  }
}
if (typeof ResizeObserver === 'function') new ResizeObserver(fitVendors).observe($('#vendors')); // 창 너비가 바뀌면 다시 잰다
document.fonts?.ready.then(fitVendors); // 글꼴이 늦게 오면 너비가 달라진다

function renderVendors() {
  const by = new Map();
  for (const r of items) {
    if (!r._vendor) continue;
    const v = by.get(r._vendor) || by.set(r._vendor, { n: 0, urgent: 0 }).get(r._vendor);
    v.n += 1;
    if (r.tier === 1) v.urgent += 1;
  }
  const all = [...by].sort((a, b) => b[1].n - a[1].n || b[1].urgent - a[1].urgent || a[0].localeCompare(b[0]));
  const shown = state.allVendors ? all : all.slice(0, VENDOR_LIMIT);
  $('#vendors').innerHTML = shown.map(([name, v]) => `<button type="button" data-vendor="${esc(name)}" title="${esc(name)}"><b><em>${esc(name)}</em>${v.urgent ? ` <i class="ex">악용 ${v.urgent}</i>` : ''}</b><span>${v.n}건</span></button>`).join('');
  fitVendors();
  const more = $('#more-vendors');
  more.hidden = all.length <= VENDOR_LIMIT;
  more.textContent = state.allVendors ? '많이 나온 회사만 보기' : `회사 ${all.length}곳 모두 보기`;
  more.setAttribute('aria-expanded', state.allVendors);
}

function renderResults() {
  const box = $('#results');
  const q = state.q.trim();
  $('#clr').hidden = !active();
  for (const b of document.querySelectorAll('#types [data-type]')) b.setAttribute('aria-pressed', b.dataset.type === state.type);
  if (!active()) {
    box.hidden = true;
    box.innerHTML = '';
    return announce('');
  }
  const { hits, groups } = search(state);
  const chips = `${state.type ? `<button type="button" class="chip" data-drop="type" aria-label="${TYPE[state.type]} 조건 빼기">${TYPE[state.type]}<span aria-hidden="true">×</span></button>` : ''}${state.vendor ? `<button type="button" class="chip" data-drop="vendor" aria-label="${esc(state.vendor)} 조건 빼기">${esc(state.vendor)}<span aria-hidden="true">×</span></button>` : ''}`;
  box.hidden = false;

  if (!hits.length) {
    const what = q ? `'${esc(q)}'` : '고른 조건';
    box.innerHTML = `${chips ? `<div class="hd">${chips}</div>` : ''}<div class="none">
      <b>${what}에 해당하는 주요 취약점이 최근 ${windowDays}일에는 없습니다.</b>
      <p>없다고 안전하다는 뜻은 아닙니다. 이 화면은 CISA·KISA가 다룬 것만 찾습니다. 철자를 확인하거나 더 짧게 입력해 보세요.</p>
      <div class="acts">${q ? `<a href="${listUrl(q)}">전체 CVE에서 '${esc(q)}' 찾기</a>` : `<a href="${listUrl('')}">전체 CVE 보기</a>`}${q && chips ? '<button type="button" data-drop="filters">조건 빼고 다시 찾기</button>' : ''}<button type="button" data-clear>처음으로</button></div></div>`;
    return announce('결과가 없습니다.');
  }

  const shown = state.allGroups ? groups : groups.slice(0, GROUP_LIMIT);
  const rest = groups.length - shown.length;
  box.innerHTML = `<div class="hd"><span>제품 ${groups.length}개 · 취약점 ${hits.length}건</span>${chips}</div>
    <ul>${shown.map((g, i) => groupRow(g, i, q)).join('')}</ul>
    ${rest > 0 ? `<div class="morep"><button type="button" data-more>제품 ${rest}개 더 보기</button></div>` : ''}
    <div class="ft"><span class="keys"><kbd>↑</kbd><kbd>↓</kbd>이동 <kbd>Enter</kbd>펼치기</span>${q ? `<a href="${listUrl(q)}">전체 CVE에서 '${esc(q)}' 찾기 →</a>` : `<a href="${listUrl('')}">전체 CVE 보기 →</a>`}</div>`;
  announce(`제품 ${groups.length}개, 취약점 ${hits.length}건`);
}

function groupRow(g, i, q) {
  const open = state.open.has(g.name);
  const counts = [g.urgent ? `실제 악용 ${g.urgent}건` : '', ...[2, 3, 4].map((t) => [t, g.rs.filter((r) => r.tier === t).length]).filter(([, n]) => n).map(([t, n]) => `${TIER[t].label} ${n}건`)].filter(Boolean).join(' · ');
  return `<li class="grp"><button type="button" data-group="${esc(g.name)}" aria-expanded="${open}" aria-controls="g${i}">
      <span class="si${g.urgent ? ' r' : ''}" aria-hidden="true">${g.urgent ? '!' : g.rs.length}</span>
      <span class="rn"><b>${mark(g.name, q)}</b><small>${counts}</small></span>
      ${dueLabel(g.due) || '<span class="rd"></span>'}${icon('right', 20, 'chev')}</button>
    <ul class="items" id="g${i}"${open ? '' : ' hidden'}>${g.rs.map((r) => itemRow(r, q)).join('')}</ul></li>`;
}
function itemRow(r, q) {
  const flags = [r.kev ? '악용 확인' : r.e === 'active' ? '악용 중' : '', r.e === 'poc' ? '공격코드 공개' : '', r.p ? `공개 ${fmtDay(kstDay(r.p))}` : ''].filter(Boolean).join(' · ');
  return `<li><button type="button" data-id="${r.id}"><span class="tier t${r.tier}">${TIER[r.tier].label}</span><span><b>${mark(titleOf(r), q)}</b><small>${mark(r.id, q)}${flags ? ` · ${flags}` : ''}</small></span><span class="sc">CVSS ${scoreText(r)}</span></button></li>`;
}

// 결과 건수는 입력이 멈춘 뒤에 한 번만 읽어 준다.
function announce(text) {
  clearTimeout(statusTimer);
  statusTimer = setTimeout(() => ($('#status').textContent = text), 500);
}

function syncUrl() {
  const p = new URLSearchParams();
  if (state.q.trim()) p.set('q', state.q.trim());
  if (state.type) p.set('type', state.type);
  if (state.vendor) p.set('vendor', state.vendor);
  history.replaceState(history.state, '', location.pathname + (p.size ? `?${p}` : '') + location.hash);
}
function update({ reset = true } = {}) {
  if (reset) (state.open = new Set()), (state.allGroups = false);
  renderResults();
  syncUrl();
}
// 아래쪽 분류에서 골랐을 때: 결과가 있는 검색창으로 올라가 첫 결과에 초점을 둔다.
function showResults() {
  const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
  $('.sbox').scrollIntoView({ block: 'start', behavior: reduce ? 'auto' : 'smooth' });
  ($('#results button[data-group]') || $('#results a, #results button') || $('#q')).focus({ preventScroll: true });
}
const stops = () => [...document.querySelectorAll('#results [data-group], #results .items:not([hidden]) [data-id], #results [data-more]')];

function bind() {
  const input = $('#q');
  input.addEventListener('input', () => {
    state.q = input.value;
    update();
  });
  input.addEventListener('keydown', (e) => {
    // 한글 조합을 끝내는 Enter가 검색 제출로 이어지지 않게 한다.
    if (e.key === 'Enter' && (e.isComposing || e.keyCode === 229)) return e.preventDefault();
    if (e.key === 'ArrowDown' && !e.isComposing && stops().length) (e.preventDefault(), stops()[0].focus());
    if (e.key === 'Escape' && input.value) (e.preventDefault(), (input.value = state.q = ''), update());
  });
  $('#form').addEventListener('submit', (e) => {
    e.preventDefault();
    state.q = input.value;
    const { groups } = search(state);
    if (active() && groups.length === 1) state.open.add(groups[0].name);
    update({ reset: false });
    if (!active()) return input.focus();
    ($('#results [data-group]') || $('#results .none a') || input).focus(); // 휴대폰에서는 자판이 내려가 결과가 보인다
  });
  $('#clr').addEventListener('click', clearAll);
  // 건너뛰기 링크는 주소에 #q를 남기지 않고 초점만 옮긴다.
  $('.skip').addEventListener('click', (e) => (e.preventDefault(), input.focus()));

  $('#results').addEventListener('keydown', (e) => {
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
    const list = stops();
    const at = list.indexOf(document.activeElement);
    if (at < 0) return;
    e.preventDefault();
    const next = list[at + (e.key === 'ArrowDown' ? 1 : -1)];
    if (next) next.focus();
    else if (e.key === 'ArrowUp') input.focus();
  });

  document.addEventListener('click', (e) => {
    const t = e.target.closest('button');
    if (!t) return;
    const d = t.dataset;
    if (d.group != null) {
      const open = t.getAttribute('aria-expanded') !== 'true';
      t.setAttribute('aria-expanded', open);
      t.nextElementSibling.hidden = !open;
      state.open[open ? 'add' : 'delete'](d.group);
    } else if (d.id) openDetail(byId.get(d.id), { notices, watchTypes, hash: true });
    else if (d.more != null) {
      state.allGroups = true;
      update({ reset: false });
      document.querySelectorAll('#results [data-group]')[GROUP_LIMIT]?.focus();
    } else if (d.drop) {
      if (d.drop !== 'vendor') state.type = '';
      if (d.drop !== 'type') state.vendor = '';
      update();
      ($('#results button') || input).focus();
    } else if (d.clear != null) clearAll();
    else if (d.eg) {
      input.value = state.q = d.eg;
      state.type = state.vendor = '';
      update();
      input.focus();
    } else if (d.type) {
      state.type = state.type === d.type ? '' : d.type;
      update();
      if (state.type) showResults();
    } else if (d.vendor) {
      state.vendor = d.vendor;
      input.value = state.q = '';
      update();
      showResults();
    } else if (t.id === 'more-vendors') {
      state.allVendors = !state.allVendors;
      renderVendors();
      (state.allVendors ? document.querySelectorAll('#vendors button')[VENDOR_LIMIT] : t)?.focus();
    }
  });
  document.addEventListener('cve-translated', () => update({ reset: false })); // 번역한 제목을 결과에도 반영
}

function clearAll() {
  $('#q').value = state.q = '';
  state.type = state.vendor = '';
  update();
  $('#q').focus();
}
