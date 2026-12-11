// 메인(오늘) 화면: 위협 수준, 등급별 건수, 관심 유형, 레이더, 취약점 목록, KISA 공지.
import { $, TIER, TYPE, esc, loadJson, kstDay, dayOffset, fmtDay, titleOf, descOf, productOf, vendorOf, isNew, isWatch, scoreText, badges, typeTags, renderHeader, showError, openDetail } from './common.js';

const COLOR = { 1: 'var(--t1)', 2: 'var(--t2)', 3: 'var(--t3)', 4: 'var(--t4)' };
const params = new URLSearchParams(location.search);
const state = { watchOnly: params.get('watch') === '1', type: params.get('type') || null, expanded: new Set() };
let meta, kisa, notices, watchTypes, items, byId;

init().catch(showError);

async function init() {
  let featured;
  [meta, featured, kisa] = await Promise.all([loadJson('meta.json'), loadJson('featured.json'), loadJson('kisa.json')]);
  renderHeader('오늘', meta);
  watchTypes = meta.config.watchTypes;
  notices = new Map(kisa.notices.map((n) => [n.id, n]));
  const from = dayOffset(kstDay(), -(meta.config.featuredWindowDays - 1));
  // 메인 대상: 최근 N일 안에 KISA·CISA가 다룬 것. 점수 없는 미평가는 별도 페이지에서 본다.
  // 관리 페이지에서 숨긴 것은 뺀다.
  const hidden = new Set(meta.config.hidden);
  items = featured
    .filter((r) => r.fa >= from && r.tier <= 4 && !hidden.has(r.id))
    .sort((a, b) => a.tier - b.tier || isNew(b) - isNew(a) || isWatch(b, watchTypes) - isWatch(a, watchTypes) || (b.s ?? 0) - (a.s ?? 0) || a.id.localeCompare(b.id));
  byId = new Map(featured.map((r) => [r.id, r]));

  renderThreat();
  renderTiers(from);
  renderKisa();
  refresh();

  document.addEventListener('click', onClick);
  document.addEventListener('cve-translated', renderFeed); // 번역한 제목을 목록에도 반영
  const open = () => {
    const r = byId.get(location.hash.slice(1));
    if (r) openDetail(r, { notices, watchTypes, hash: true });
  };
  addEventListener('hashchange', open);
  open();
}

const visible = (r) => (!state.watchOnly || isWatch(r, watchTypes)) && (!state.type || r.ty.includes(state.type));

function refresh() {
  // 카드와 목록을 통째로 다시 그리므로, 누른 버튼이 무엇이었는지 기억했다가 같은 버튼에 초점을 돌려준다.
  const active = document.activeElement?.closest?.('#watch [data-act], #feed [data-act]');
  const was = active && { box: active.closest('#watch, #feed').id, ...active.dataset };
  renderWatch();
  renderRadar();
  renderFeed();
  if (was) {
    const box = $(`#${was.box}`);
    const same = `[data-act="${was.act}"]${was.type ? `[data-type="${was.type}"]` : ''}${was.tier ? `[data-tier="${was.tier}"]` : ''}`;
    // '더 보기'는 누르면 사라지므로 새로 펼쳐진 첫 줄로 옮긴다.
    const next = $(same, box) || (was.act === 'more' && $(`.rows[data-tier="${was.tier}"] .row:nth-child(11)`, box));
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
  if (act.dataset.act === 'watch') state.watchOnly = !state.watchOnly;
  if (act.dataset.act === 'all') (state.watchOnly = false), (state.type = null);
  if (act.dataset.act === 'type') state.type = state.type === act.dataset.type ? null : act.dataset.type;
  if (act.dataset.act === 'more') state.expanded.add(Number(act.dataset.tier));
  refresh();
}

// ---------- 왼쪽 카드 ----------
function renderThreat() {
  const t = meta.threat;
  const labels = ['평시', '관심', '경계', '심각'];
  const a = meta.kisaAlert;
  $('#threat').innerHTML = `
    <h2 class="lab">오늘의 위협 수준 <small>최근 24시간 기준</small></h2>
    <div class="level s${t.step}">${t.label}</div>
    <div class="steps s${t.step}" aria-hidden="true">${labels.map((_, i) => `<i${i <= t.step ? ' class="on"' : ''}></i>`).join('')}</div>
    <div class="stepl">${labels.map((l, i) => (i === t.step ? `<b>${l}</b>` : `<span>${l}</span>`)).join('')}</div>
    <p class="why">${esc(t.reason)}</p>
    <div class="official"><span>KISA 공식 경보단계</span><a href="https://www.boho.or.kr/" target="_blank" rel="noopener"><b>${a ? esc(a.label) : '확인 불가'}</b></a></div>`;
}

function renderTiers(from) {
  const count = [0, 0, 0, 0];
  for (const r of items) count[r.tier - 1]++;
  const max = Math.max(1, ...count);
  const span = meta.days.filter((d) => d.date >= from);
  const total = span.reduce((n, d) => n + d.n, 0);
  const unscored = span.reduce((n, d) => n + d.t[4], 0);
  $('#tiers').innerHTML = `
    <h2 class="lab">등급별 <small>최근 ${meta.config.featuredWindowDays}일 · KISA·CISA가 다룬 ${items.length}건</small></h2>
    ${[1, 2, 3, 4].map((t) => `<div class="tr" title="${TIER[t].hint}"><span class="n">${TIER[t].label}</span><span class="bar"><i style="width:${(count[t - 1] / max) * 100}%;background:${COLOR[t]}"></i></span><span class="v">${count[t - 1]}</span></div>`).join('')}
    <p class="sub"><a href="list.html?view=all">같은 기간 전체 CVE ${total.toLocaleString()}건 보기 →</a><a href="list.html?view=unscored">아직 점수가 없는 미평가 ${unscored.toLocaleString()}건 →</a></p>`;
}

function renderWatch() {
  const n = items.filter((r) => isWatch(r, watchTypes)).length;
  $('#watch').innerHTML = `
    <h2 class="lab">관심 유형 <small>${n}건 해당</small></h2>
    ${watchTypes.map((t) => `<button class="wt${state.type === t ? ' on' : ''}" data-act="type" data-type="${t}" aria-pressed="${state.type === t}"><span>${TYPE[t]}</span><b>${items.filter((r) => r.ty.includes(t)).length}</b></button>`).join('')}
    <button class="btn${state.watchOnly ? ' on' : ''}" data-act="watch" aria-pressed="${state.watchOnly}">${state.watchOnly ? '★ 관심 유형만 보는 중' : '☆ 관심 유형만 모아 보기'}</button>`;
}

// ---------- 레이더 ----------
// 고리 = 등급(중심이 긴급), 방향 = 벤더. 같은 칸 안에서는 점끼리 최대한 떨어지게 놓는다.
function hashRand(str) {
  let h = 2166136261;
  for (let i = 0; i < str.length; i++) h = Math.imul(h ^ str.charCodeAt(i), 16777619);
  return () => {
    h = Math.imul(h ^ (h >>> 15), 2246822507);
    h = Math.imul(h ^ (h >>> 13), 3266489909);
    return ((h ^= h >>> 16) >>> 0) / 4294967296;
  };
}

function renderRadar() {
  const W = 720, H = 680, cx = W / 2, cy = H / 2;
  const R = [0, 78, 168, 240, 296];
  const SIZE = { 1: 7, 2: 4.6, 3: 3.6, 4: 3.2 };

  const weight = new Map();
  for (const r of items) {
    const v = vendorOf(r);
    if (v) weight.set(v, (weight.get(v) || 0) + (r.tier === 1 ? 50 : 1));
  }
  const sectors = [...weight.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, 7).map((x) => x[0]);
  sectors.push('기타');
  // 칸의 너비는 건수의 제곱근에 비례: 건수가 많은 벤더는 넓게, 적은 벤더도 너무 좁지 않게.
  const sectorOf = (r) => (sectors.indexOf(vendorOf(r)) >= 0 ? sectors.indexOf(vendorOf(r)) : sectors.length - 1);
  const share = sectors.map(() => 0);
  for (const r of items) share[sectorOf(r)]++;
  const width = share.map((n) => Math.sqrt(n + 1));
  const sum = width.reduce((a, b) => a + b, 0);
  const start = [];
  width.reduce((acc, w, i) => ((start[i] = acc), acc + (w / sum) * 2 * Math.PI), -Math.PI / 2);
  const span = width.map((w) => (w / sum) * 2 * Math.PI);

  const placed = [];
  const dots = items.map((r) => {
    const si = sectorOf(r);
    const rand = hashRand(r.id);
    const lo = R[r.tier - 1] + (r.tier === 1 ? 14 : SIZE[r.tier] + 6);
    const hi = R[r.tier] - SIZE[r.tier] - 5;
    let best = null;
    for (let k = 0; k < 24; k++) {
      const a = start[si] + (0.1 + rand() * 0.8) * span[si];
      const rr = lo + (hi - lo) * rand();
      const x = cx + rr * Math.cos(a), y = cy + rr * Math.sin(a);
      let d = Infinity;
      for (const p of placed) d = Math.min(d, Math.hypot(p.x - x, p.y - y));
      if (!best || d > best.d) best = { x, y, d };
    }
    placed.push(best);
    return { r, x: best.x, y: best.y };
  });

  const ring = [4, 3, 2, 1].map((t) => `<circle cx="${cx}" cy="${cy}" r="${R[t]}" fill="none" stroke="${t === 1 ? '#5a2426' : '#252c35'}" stroke-width="1.2"/>`).join('');
  const ringLabel = [1, 2, 3, 4].map((t) => `<text class="ring" x="${cx}" y="${cy - R[t] + 15}" fill="var(--t${t}-ink)" font-size="12.5" font-weight="700" text-anchor="middle">${TIER[t].label}</text>`).join('');
  const spokes = sectors
    .map((s, i) => {
      const a = start[i], am = a + span[i] / 2;
      const lx = cx + (R[4] + 12) * Math.cos(am), ly = cy + (R[4] + 12) * Math.sin(am);
      const anchor = Math.cos(am) > 0.3 ? 'start' : Math.cos(am) < -0.3 ? 'end' : 'middle';
      const max = anchor === 'middle' ? 18 : 9;
      const label = s.length > max ? `${s.slice(0, max - 1)}…` : s;
      return `<line x1="${cx}" y1="${cy}" x2="${(cx + R[4] * Math.cos(a)).toFixed(1)}" y2="${(cy + R[4] * Math.sin(a)).toFixed(1)}" stroke="#1d232b"/>
        <text x="${lx.toFixed(1)}" y="${ly.toFixed(1)}" fill="#9aa3ad" font-size="13" text-anchor="${anchor}" dominant-baseline="middle"><title>${esc(s)}</title>${esc(label)}</text>`;
    })
    .join('');
  const marks = dots
    .sort((a, b) => b.r.tier - a.r.tier)
    .map(({ r, x, y }) => {
      const s = SIZE[r.tier];
      const halo = r.tier === 1 ? `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${s + 5}" fill="var(--t1)" opacity=".22"/>` : '';
      // 최근 24시간 신규: 긴급은 깜빡이는 고리, 나머지는 얇은 고리
      const fresh = !isNew(r) ? '' : r.tier === 1
        ? `<circle class="pulse" cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${s + 7}" fill="none" stroke="var(--t1)" stroke-width="1.5"/>`
        : `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${s + 3.5}" fill="none" stroke="${COLOR[r.tier]}" stroke-width="1" opacity=".55"/>`;
      return `<g class="dot${visible(r) ? '' : ' dim'}" data-id="${r.id}">${halo}${fresh}<circle class="core" cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${s}" fill="${COLOR[r.tier]}" stroke="#0e1115" stroke-width="1.5" opacity="${r.tier >= 3 ? 0.85 : 1}"/><circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${Math.max(s + 4, 9)}" fill="transparent"/></g>`;
    })
    .join('');

  const el = $('#radar');
  el.innerHTML = `
    <h2 class="lab">위협 레이더 <small>최근 ${meta.config.featuredWindowDays}일 · 중심에 가까울수록 위험</small></h2>
    <svg viewBox="0 0 ${W} ${H}" role="img" aria-label="등급과 벤더별 취약점 분포. 같은 내용이 오른쪽 목록에 있습니다.">
      <defs><radialGradient id="rg"><stop offset="0" stop-color="#dc3c3d" stop-opacity=".22"/><stop offset=".3" stop-color="#f18a59" stop-opacity=".06"/><stop offset="1" stop-color="#0b0d10" stop-opacity="0"/></radialGradient></defs>
      <circle cx="${cx}" cy="${cy}" r="${R[4]}" fill="url(#rg)"/>${ring}${spokes}${marks}${ringLabel}
    </svg>
    <p class="foot">점 하나 = 취약점 1건 · 방향 = 벤더 · 고리가 둘린 점 = 최근 24시간 신규 · 점을 누르면 상세 정보</p>
    <div class="tip" role="status"></div>`;

  const tip = $('.tip', el);
  el.onpointermove = (e) => {
    const g = e.target.closest('.dot');
    document.querySelectorAll('.row.hl, .hero.hl').forEach((n) => n.classList.remove('hl'));
    if (!g) return (tip.style.display = 'none');
    const r = byId.get(g.dataset.id);
    tip.innerHTML = `<span class="tier t${r.tier}">${TIER[r.tier].label}</span> <small>${r.id} · CVSS ${scoreText(r)}</small><b>${esc(titleOf(r))}</b><small>${esc(productOf(r))}</small>`;
    tip.style.display = 'block';
    const box = el.getBoundingClientRect();
    const x = e.clientX - box.left, y = e.clientY - box.top;
    tip.style.left = `${Math.min(x + 14, box.width - tip.offsetWidth - 8)}px`;
    tip.style.top = `${y + 16 + tip.offsetHeight > box.height ? y - tip.offsetHeight - 10 : y + 16}px`;
    document.querySelector(`#feed [data-id="${r.id}"]`)?.classList.add('hl');
  };
  el.onpointerleave = () => (tip.style.display = 'none');
}

// ---------- 오른쪽 목록 ----------
function renderFeed() {
  const list = items.filter(visible);
  // 날짜를 제품명 앞에 둔다. 좁은 화면에서 줄이 잘려도 날짜는 보이게.
  // 긴급 건은 CVE 공개일을, 그 밖의 등급은 메인에 올라온 날을 보여 준다. 올해가 아닌 공개일은 연도까지 쓴다.
  const pubDay = (r) => {
    const day = r.p ? kstDay(r.p) : ''; // 공개일이 비어 있는 건은 날짜를 표시하지 않는다
    return day ? `${day.slice(0, 4) === kstDay().slice(0, 4) ? '' : `${day.slice(0, 4)}/`}${fmtDay(day)} 공개` : '';
  };
  const sub = (r) => [r.id, r.tier === 1 ? pubDay(r) : fmtDay(r.fa), productOf(r)].filter(Boolean).map(esc).join(' · ');
  const extras = (r) => badges(r) + typeTags(r, watchTypes);
  const hero = (r) => `<button class="hero" data-id="${r.id}"><span class="r1"><code>${r.id}</code>${badges(r)}<span class="sc">${scoreText(r)}</span></span><h3>${esc(titleOf(r))}</h3><p>${esc(descOf(r))}</p><span class="r3"><span>${typeTags(r, watchTypes)}</span><time datetime="${r.p ? kstDay(r.p) : ''}" title="CVE 공개일">${pubDay(r)}</time></span></button>`;
  const row = (r) => `<button class="row" data-id="${r.id}"><span class="sc t${r.tier}">${scoreText(r)}</span><span class="tt"><b>${esc(titleOf(r))}</b><small>${sub(r)}</small>${extras(r) ? `<span>${extras(r)}</span>` : ''}</span></button>`;

  const sections = [1, 2, 3, 4]
    .map((t) => {
      const rows = list.filter((r) => r.tier === t);
      if (!rows.length) return '';
      const head = `<h3 class="sec"><i style="background:${COLOR[t]}"></i>${TIER[t].label} <small>${rows.length}건 · ${TIER[t].hint}</small></h3>`;
      if (t === 1) {
        // 새로 올라온 긴급 건(없으면 상위 3건)은 크게, 나머지는 한 줄로
        const big = rows.filter((r) => isNew(r));
        const top = big.length ? big : rows.slice(0, 3);
        const rest = rows.filter((r) => !top.includes(r));
        return head + top.map(hero).join('') + (rest.length ? `<div class="rows urgent">${rest.map(row).join('')}</div>` : '');
      }
      const limit = state.expanded.has(t) ? rows.length : 10;
      const more = rows.length > limit ? `<button class="more" data-act="more" data-tier="${t}">${TIER[t].label} ${rows.length - limit}건 더 보기</button>` : '';
      return `${head}<div class="rows" data-tier="${t}">${rows.slice(0, limit).map(row).join('')}${more}</div>`;
    })
    .join('');

  const filtered = state.watchOnly || state.type;
  $('#feed').innerHTML = `
    <div class="feed-head"><h2>최근 ${meta.config.featuredWindowDays}일<small>${list.length}건${filtered ? ` / 전체 ${items.length}건` : ''}</small></h2>
      <button class="btn${filtered ? '' : ' on'}" data-act="all">전체</button>
      <button class="btn${state.watchOnly ? ' on' : ''}" data-act="watch" aria-pressed="${state.watchOnly}">★ 관심 유형만</button></div>
    ${sections || '<div class="empty">조건에 맞는 취약점이 없습니다.</div>'}`;

  $('#feed').onpointerover = (e) => {
    const id = e.target.closest('[data-id]')?.dataset.id;
    document.querySelectorAll('.dot.hl').forEach((n) => n.classList.remove('hl'));
    if (id) document.querySelector(`.dot[data-id="${id}"]`)?.classList.add('hl');
  };
}

// ---------- KISA 공지 ----------
function renderKisa() {
  const rows = kisa.notices
    .filter((n) => !n.pinned)
    .slice(0, 8)
    .map((n) => {
      const info = n.cves.length ? `CVE ${n.cves.length.toLocaleString()}건${n.bulk ? ' · 높음 이상만 메인 표시' : ''}` : '';
      return `<div class="notice"><time>${fmtDay(n.date)}</time><span>${n.special ? '<span class="bd bd-kev">특별 공지</span>' : ''}<a href="https://www.boho.or.kr/kr/bbs/view.do?bbsId=B0000133&menuNo=205020&nttId=${n.id}" target="_blank" rel="noopener">${esc(n.title)}</a></span><small>${info}</small></div>`;
    })
    .join('');
  $('#kisa').innerHTML = `<h2 class="lab">KISA 보안공지 <small>최근 8건 · <a href="https://www.boho.or.kr/kr/bbs/list.do?menuNo=205020&bbsId=B0000133" target="_blank" rel="noopener">전체 보기</a></small></h2>${rows || '<div class="empty">공지를 불러오지 못했습니다.</div>'}`;
}
