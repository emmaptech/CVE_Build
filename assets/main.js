// 상황판 화면: 위협 수준 띠, 등급별 건수, 레이더, 공격 방식, 지금 조치할 것과 등급별 목록, KISA 공지.
import { effectiveWatchTypes, onMain, renderPins, $, TIER, TYPE, esc, loadJson, kstDay, dayOffset, fmtDay, titleOf, productOf, isNew, isWatch, scoreText, badges, typeTags, renderHeader, showError, openDetail } from './common.js';
import { layoutRadar, countTable, WIDE, COMPACT } from './radar.js';

const COLOR = { 1: 'var(--t1)', 2: 'var(--t2)', 3: 'var(--t3)', 4: 'var(--t4)' };
const LIMIT = { 1: 6, 2: 5, 3: 5, 4: 5 }; // 등급마다 처음에 보여 주는 줄 수
const DAY = 864e5;
const params = new URLSearchParams(location.search);
const state = { watchOnly: params.get('watch') === '1', type: params.get('type') || null, expanded: new Set(), table: false };
let meta, kisa, notices, watchTypes, items, byId, compact;

renderHeader('상황판');
init().catch(showError);

async function init() {
  let featured;
  [meta, featured, kisa] = await Promise.all([loadJson('meta.json'), loadJson('featured.json'), loadJson('kisa.json')]);
  renderHeader('상황판', meta);
  watchTypes = effectiveWatchTypes(meta.config.watchTypes); // 로그인한 사람이 고른 관심 유형이 있으면 그것을 쓴다
  notices = new Map(kisa.notices.map((n) => [n.id, n]));
  const from = dayOffset(kstDay(), -(meta.config.featuredWindowDays - 1));
  // 상황판 대상: 최근 N일 안에 KISA·CISA가 다룬 것. 점수 없는 미평가는 별도 화면에서 본다.
  // 관리 페이지에서 숨긴 것은 빼고, 고정한 것은 기간이 지나도 넣는다.
  items = featured
    .filter((r) => onMain(r, from))
    .sort((a, b) => a.tier - b.tier || isNew(b) - isNew(a) || isWatch(b, watchTypes) - isWatch(a, watchTypes) || (b.s ?? 0) - (a.s ?? 0) || a.id.localeCompare(b.id));
  byId = new Map(featured.map((r) => [r.id, r]));

  compact = isCompact();
  renderThreat();
  renderTiers(from);
  renderKisa();
  refresh();
  renderPins(featured, (id) => openDetail(byId.get(id), { notices, watchTypes, hash: true }));

  // 레이더 자리가 좁아지면 글자가 작아지지 않게 좁은 자리용 그림으로 바꾼다.
  new ResizeObserver(() => {
    if (isCompact() === compact) return;
    compact = !compact;
    renderRadar();
  }).observe($('#radar'));

  document.addEventListener('click', onClick);
  document.addEventListener('cve-translated', renderFeed); // 번역한 제목을 목록에도 반영
  const open = () => {
    const r = byId.get(location.hash.slice(1));
    if (r) openDetail(r, { notices, watchTypes, hash: true });
  };
  addEventListener('hashchange', open);
  open();
}

const isCompact = () => $('#radar').clientWidth < 490;
const visible = (r) => (!state.watchOnly || isWatch(r, watchTypes)) && (!state.type || r.ty.includes(state.type));
const filtered = () => state.watchOnly || !!state.type;
const calm = () => matchMedia('(prefers-reduced-motion: reduce)').matches;
const scrollTo = (el) => el?.scrollIntoView({ block: 'start', behavior: calm() ? 'auto' : 'smooth' });

function refresh() {
  // 카드와 목록을 통째로 다시 그리므로, 누른 버튼이 무엇이었는지 기억했다가 같은 버튼에 초점을 돌려준다.
  const active = document.activeElement?.closest?.('#watch [data-act], .feed [data-act], #radar [data-act]');
  const was = active && { box: active.closest('#watch, .feed, #radar').id, ...active.dataset };
  renderWatch();
  renderRadar();
  renderFeed();
  if (was) {
    const box = $(`#${was.box}`);
    const same = `[data-act="${was.act}"]${was.type ? `[data-type="${was.type}"]` : ''}${was.tier ? `[data-tier="${was.tier}"]` : ''}`;
    // '더 보기'는 누르면 사라지므로 새로 펼쳐진 첫 줄로 옮긴다.
    const next = $(same, box) || (was.act === 'more' && $(`.rows[data-tier="${was.tier}"] .row:nth-child(${LIMIT[was.tier] + 1})`, box));
    next?.focus({ preventScroll: true });
  }
  const q = new URLSearchParams();
  if (state.watchOnly) q.set('watch', '1');
  if (state.type) q.set('type', state.type);
  history.replaceState(history.state, '', location.pathname + (q.size ? `?${q}` : '') + location.hash);
}

function onClick(e) {
  const item = e.target.closest('[data-id]');
  if (item) {
    const r = byId.get(item.dataset.id);
    if (r) openDetail(r, { notices, watchTypes, hash: true });
    return;
  }
  const act = e.target.closest('[data-act]');
  if (!act) return;
  const { act: name, tier, type } = act.dataset;
  if (name === 'jump') {
    // 등급 칸: 목록의 그 등급 자리로 간다. 조건에 걸려 그 등급이 안 보이면 목록 맨 위로.
    const target = $(`.feed [data-sec="${tier}"]`) || $('#feed .feed-head h2');
    scrollTo(target);
    target.focus({ preventScroll: true });
    return;
  }
  if (name === 'watch') state.watchOnly = !state.watchOnly;
  if (name === 'all') (state.watchOnly = false), (state.type = null);
  if (name === 'type') state.type = state.type === type ? null : type;
  if (name === 'more') state.expanded.add(Number(tier));
  if (name === 'table') state.table = !state.table;
  refresh();
}

// ---------- 위협 수준 띠 · 등급별 건수 ----------
function renderThreat() {
  const t = meta.threat;
  const labels = ['평시', '관심', '경계', '심각'];
  const a = meta.kisaAlert;
  $('#threat').dataset.step = t.step;
  $('#threat').innerHTML = `<div class="in">
    <h2 class="k">오늘의 위협 수준</h2>
    <p class="lv">${t.label}<span class="vh"> (${labels.length}단계 중 ${t.step + 1}단계)</span></p>
    <div class="meter" aria-hidden="true">
      <div class="steps">${labels.map((_, i) => `<i${i <= t.step ? ' class="on"' : ''}></i>`).join('')}</div>
      <div class="stepl">${labels.map((l, i) => (i === t.step ? `<b>${l}</b>` : `<span>${l}</span>`)).join('')}</div>
    </div>
    <p class="why">${esc(t.reason)}<small>최근 24시간 기준 · 자체 산정 · KISA 공식 경보단계 <a href="https://www.boho.or.kr/" target="_blank" rel="noopener">${a ? esc(a.label) : '확인 불가'} ↗</a></small></p>
  </div>`;
}

function renderTiers(from) {
  const count = [0, 0, 0, 0];
  for (const r of items) count[r.tier - 1]++;
  const span = meta.days.filter((d) => d.date >= from);
  const total = span.reduce((n, d) => n + d.n, 0);
  const unscored = span.reduce((n, d) => n + d.t[4], 0);
  const inner = (t) => `<span>${TIER[t].label}</span><b>${count[t - 1]}</b><small>${TIER[t].hint}</small>`;
  // 건수가 있는 등급만 누를 수 있다. 누르면 아래 목록의 그 등급으로 간다.
  $('#tiers').innerHTML = [1, 2, 3, 4]
    .map((t) => (count[t - 1] ? `<button class="stat t${t}" data-act="jump" data-tier="${t}" aria-label="${TIER[t].label} ${count[t - 1]}건, 목록에서 보기">${inner(t)}</button>` : `<div class="stat t${t} zero">${inner(t)}</div>`))
    .join('');
  $('#links').innerHTML = `<a class="btn" href="list.html?view=all">같은 기간 전체 CVE ${total.toLocaleString()}건 보기 →</a><a class="btn" href="list.html?view=unscored">아직 점수가 없는 미평가 ${unscored.toLocaleString()}건 →</a>`;
}

function renderWatch() {
  $('#watch').innerHTML = `
    <h2 class="lab">공격 방식으로 좁히기</h2>
    <div class="wts">${watchTypes.map((t) => `<button class="wt${state.type === t ? ' on' : ''}" data-act="type" data-type="${t}" aria-pressed="${state.type === t}"><span>${TYPE[t]}</span><b>${items.filter((r) => r.ty.includes(t)).length}</b></button>`).join('')}</div>`;
}

// ---------- 레이더 ----------
// 고리 = 등급(중심이 긴급), 칸 = 분류(OS·웹서버·DB·네트워크·하드웨어·기타). 분류와 배치 계산은 radar.js에 있다.
function renderRadar() {
  const el = $('#radar');
  const head = `<div class="rh"><h2 class="lab">위협 레이더 <small>중심에 가까울수록 위험 · 최근 ${meta.config.featuredWindowDays}일 ${items.length}건</small></h2>
    <button class="btn" data-act="table" aria-pressed="${state.table}">${state.table ? '레이더로 보기' : '표로 보기'}</button></div>`;
  el.onpointermove = el.onpointerleave = null;

  if (state.table) {
    // 같은 내용을 표로. 고른 조건이 있으면 그 조건에 맞는 것만 센다.
    const rows = countTable(items.filter(visible));
    el.innerHTML = `${head}
      <table class="rt"><caption>${filtered() ? '고른 조건에 맞는 것만 센 건수입니다.' : '분류와 등급별 건수입니다.'}</caption>
      <thead><tr><th scope="col">분류</th>${[1, 2, 3, 4].map((t) => `<th scope="col">${TIER[t].label}</th>`).join('')}<th scope="col">합계</th></tr></thead>
      <tbody>${rows.map((r) => `<tr><th scope="row">${esc(r.name)}${r.group !== r.name ? ` <small>${esc(r.group)}</small>` : ''}</th>${r.t.map((n, i) => `<td class="${n ? `c${i + 1}` : 'z'}">${n}</td>`).join('')}<td class="sum">${r.n}</td></tr>`).join('')}</tbody></table>`;
    return;
  }

  const L = layoutRadar(items, compact ? COMPACT : WIDE);
  const { cx, cy, R, font } = L;
  const n = (v) => v.toFixed(1);
  const pt = (rr, a) => `${n(cx + rr * Math.cos(a))} ${n(cy + rr * Math.sin(a))}`;
  const count = [1, 2, 3, 4].map((t) => items.filter((r) => r.tier === t).length);
  const ring = [4, 3, 2, 1].map((t) => `<circle cx="${cx}" cy="${cy}" r="${n(R[t])}" fill="${t === 1 ? 'var(--zone)' : 'none'}" stroke="${t === 1 ? 'var(--danger)' : 'var(--edge)'}" stroke-width="${t === 1 ? 2 : 1.5}"/>`).join('');
  const ringLabel = [1, 2, 3, 4].map((t) => `<text class="ring" x="${cx}" y="${n(cy - R[t] + font * 0.95)}" fill="var(--t${t}-ink)" font-size="${n(font * 0.8)}" font-weight="700" text-anchor="middle">${TIER[t].label} ${count[t - 1]}</text>`).join('');
  const RB = R[4] + 9;
  const bands = L.bands.map((b) => `<path d="M ${pt(RB, b.a0)} A ${RB} ${RB} 0 ${b.a1 - b.a0 > Math.PI ? 1 : 0} 1 ${pt(RB, b.a1)}" fill="none" stroke="${b.name === '기타' ? 'var(--edge)' : 'var(--ink)'}" stroke-width="6"/>`).join('');
  const lines = L.edges.map((e) => { const [x1, y1] = pt(R[1], e.a).split(' '), [x2, y2] = pt(R[4] + (e.major ? 12 : 0), e.a).split(' '); return `<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="${e.major ? 'var(--edge)' : 'var(--line)'}" stroke-width="${e.major ? 2 : 1.5}"/>`; }).join('');
  const labels = L.labels.map((l) => `<text class="nm${l.count ? '' : ' zero'}" x="${n(l.x)}" y="${n(l.y)}" text-anchor="middle" font-size="${font}"><tspan font-weight="700">${esc(l.name)}</tspan><tspan class="s" x="${n(l.x)}" y="${n(l.y2)}" font-size="${n(L.f2)}">${esc(l.second)}</tspan></text>`).join('');
  const marks = [...L.dots]
    .sort((a, b) => b.r.tier - a.r.tier)
    .map(({ r, x, y, size: s }) => {
      // 최근 24시간 신규: 긴급은 깜빡이는 고리, 나머지는 얇은 고리
      const fresh = !isNew(r) ? '' : r.tier === 1
        ? `<circle class="pulse" cx="${n(x)}" cy="${n(y)}" r="${n(s + 8)}" fill="none" stroke="var(--t1)" stroke-width="2"/>`
        : `<circle cx="${n(x)}" cy="${n(y)}" r="${n(s + 5)}" fill="none" stroke="${COLOR[r.tier]}" stroke-width="2"/>`;
      return `<g class="dot${visible(r) ? '' : ' dim'}" data-id="${r.id}">${fresh}<circle class="core" cx="${n(x)}" cy="${n(y)}" r="${n(s)}" fill="${COLOR[r.tier]}" stroke="var(--card)" stroke-width="1.5"/><circle cx="${n(x)}" cy="${n(y)}" r="${n(Math.max(s + 5, 12))}" fill="transparent"/></g>`;
    })
    .join('');
  const summary = L.labels.filter((l) => l.count).map((l) => `${l.name} ${l.count}건`).join(', ');

  el.innerHTML = `${head}
    <svg class="${compact ? 'compact' : 'wide'}" viewBox="0 0 ${L.W} ${L.H}" role="img" aria-label="분류와 등급별 취약점 분포. ${summary}. 같은 내용을 표로 보기 버튼과 목록에서 볼 수 있습니다.">
      ${ring}${bands}${lines}${marks}${ringLabel}${labels}
    </svg>
    <div class="tip" role="status"></div>`;

  const tip = $('.tip', el);
  el.onpointermove = (e) => {
    const g = e.target.closest('.dot');
    document.querySelectorAll('.row.hl').forEach((node) => node.classList.remove('hl'));
    if (!g) return (tip.style.display = 'none');
    const r = byId.get(g.dataset.id);
    tip.innerHTML = `<span class="tier t${r.tier}">${TIER[r.tier].label}</span> <small>${r.id} · CVSS ${scoreText(r)}</small><b>${esc(titleOf(r))}</b><small>${esc(productOf(r))}</small>`;
    tip.style.display = 'block';
    const box = el.getBoundingClientRect();
    const x = e.clientX - box.left, y = e.clientY - box.top;
    tip.style.left = `${Math.max(0, Math.min(x + 14, box.width - tip.offsetWidth - 8))}px`;
    tip.style.top = `${y + 16 + tip.offsetHeight > box.height ? y - tip.offsetHeight - 10 : y + 16}px`;
    document.querySelector(`.feed [data-id="${r.id}"]`)?.classList.add('hl');
  };
  el.onpointerleave = () => (tip.style.display = 'none');
}

// ---------- 목록 ----------
// 긴급 건의 기한: CISA가 미 연방기관에 권고한 조치 기한까지 남은 날 수
const daysLeft = (r) => (r.kev?.due ? Math.round((Date.parse(r.kev.due) - Date.parse(kstDay())) / DAY) : null);
function dueChip(r) {
  const d = daysLeft(r);
  if (d == null) return '';
  const text = d < 0 ? `기한 ${-d}일 지남` : d === 0 ? '기한 오늘' : `기한 ${d}일 남음`;
  return `<span class="due${d <= 0 ? ' late' : d <= 2 ? ' soon' : ''}" title="CISA가 미 연방기관에 권고한 조치 기한 ${r.kev.due}">${text}</span>`;
}

function renderFeed() {
  const list = items.filter(visible);
  // 날짜를 제품명 앞에 둔다. 좁은 화면에서 줄이 잘려도 날짜는 보이게.
  // 긴급 건은 CVE 공개일을, 그 밖의 등급은 상황판에 올라온 날을 보여 준다. 올해가 아닌 공개일은 연도까지 쓴다.
  const pubDay = (r) => {
    const day = r.p ? kstDay(r.p) : ''; // 공개일이 비어 있는 건은 날짜를 표시하지 않는다
    return day ? `${day.slice(0, 4) === kstDay().slice(0, 4) ? '' : `${day.slice(0, 4)}/`}${fmtDay(day)} 공개` : '';
  };
  const sub = (r) => [r.id, r.tier === 1 ? pubDay(r) : fmtDay(r.fa), productOf(r)].filter(Boolean).map(esc).join(' · ');
  const extras = (r) => (r.tier === 1 ? dueChip(r) : '') + badges(r) + typeTags(r, watchTypes);
  const row = (r) => `<button class="row" data-id="${r.id}"><span class="sc t${r.tier}">${scoreText(r)}</span><span class="tt"><b>${esc(titleOf(r))}</b><small>${sub(r)}</small>${extras(r) ? `<span>${extras(r)}</span>` : ''}</span></button>`;
  const block = (t, rows) => {
    const limit = state.expanded.has(t) ? rows.length : LIMIT[t];
    const more = rows.length > limit ? `<button class="more" data-act="more" data-tier="${t}">${TIER[t].label} ${rows.length - limit}건 더 보기</button>` : '';
    return `<div class="rows${t === 1 ? ' urgent' : ''}" data-tier="${t}">${rows.slice(0, limit).map(row).join('')}${more}</div>`;
  };

  // 긴급: 최근 24시간 신규를 맨 위에(늦게 올라온 것부터), 그다음은 기한이 가까운 순. 기한이 없는 건은 뒤로.
  // 새로 올라온 건은 기한이 멀거나 없어서, 기한 순으로만 두면 맨 아래로 내려가 눈에 띄지 않는다.
  const arrived = (r) => Math.max(Date.parse(r.us || '') || 0, Date.parse(r.seen || '') || 0);
  const urgent = list.filter((r) => r.tier === 1).sort((a, b) => isNew(b) - isNew(a) || (isNew(a) ? arrived(b) - arrived(a) : 0) || (daysLeft(a) ?? 9999) - (daysLeft(b) ?? 9999));
  const first = urgent.length ? block(1, urgent) : `<div class="empty">${filtered() ? '고른 조건에 맞는 긴급 건이 없습니다.' : '지금 조치할 긴급 건이 없습니다.'}</div>`;
  // 높음은 레이더 아래(왼쪽 단)에, 주의·보통은 긴급 아래(오른쪽 단)에 둔다.
  const section = (t) => {
    const rows = list.filter((r) => r.tier === t);
    if (!rows.length) return '';
    return `<h3 class="sec" data-sec="${t}" tabindex="-1"><i style="background:${COLOR[t]}"></i><span>${TIER[t].label}</span> <small>${rows.length}건 · ${TIER[t].hint}</small></h3>${block(t, rows)}`;
  };

  $('#feed').innerHTML = `
    <div class="feed-head"><h2 data-sec="1" tabindex="-1">지금 조치할 것<small>긴급 ${urgent.length}건 · 신규 먼저, 기한 가까운 순${filtered() ? ` · 고른 조건 ${list.length}건 / 전체 ${items.length}건` : ''}</small></h2>
      <button class="btn${filtered() ? '' : ' on'}" data-act="all" aria-pressed="${!filtered()}">전체</button>
      <button class="btn${state.watchOnly ? ' on' : ''}" data-act="watch" aria-pressed="${state.watchOnly}">★ 관심 유형만</button></div>
    ${list.length ? first : '<div class="empty">조건에 맞는 취약점이 없습니다.</div>'}`;
  $('#high').innerHTML = section(2);
  $('#rest').innerHTML = section(3) + section(4);
  $('.cols').classList.toggle('long', state.expanded.has(1)); // 긴급을 모두 펼친 상태
  const shown = (sel) => document.querySelectorAll(`${sel} .row`).length;
  $('.cols').classList.toggle('even', shown('#high') === shown('#rest') && document.querySelectorAll('#rest .rows').length === 1);

  for (const box of document.querySelectorAll('.feed')) {
    box.onpointerover = (e) => {
      const id = e.target.closest('[data-id]')?.dataset.id;
      document.querySelectorAll('.dot.hl').forEach((node) => node.classList.remove('hl'));
      if (id) document.querySelector(`.dot[data-id="${id}"]`)?.classList.add('hl');
    };
  }
}

// ---------- KISA 공지 ----------
function renderKisa() {
  const rows = kisa.notices
    .filter((n) => !n.pinned)
    .slice(0, 6)
    .map((n) => {
      const info = n.cves.length ? `CVE ${n.cves.length.toLocaleString()}건${n.bulk ? ' · 높음 이상만 상황판 표시' : ''}` : '';
      return `<div class="notice"><time>${fmtDay(n.date)}</time><span>${n.special ? '<span class="bd bd-kev">특별 공지</span>' : ''}<a href="https://www.boho.or.kr/kr/bbs/view.do?bbsId=B0000133&menuNo=205020&nttId=${n.id}" target="_blank" rel="noopener">${esc(n.title)}</a></span><small>${info}</small></div>`;
    })
    .join('');
  $('#kisa').innerHTML = `<h2 class="lab">KISA 보안공지 <small>최근 6건 · <a href="https://www.boho.or.kr/kr/bbs/list.do?menuNo=205020&bbsId=B0000133" target="_blank" rel="noopener">전체 보기</a></small></h2>${rows || '<div class="empty">공지를 불러오지 못했습니다.</div>'}`;
}
