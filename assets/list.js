// 목록 화면: 관심 유형 / 전체 보기 / 미평가. 조건은 모두 주소(URL)에 담겨서 링크로 공유할 수 있다.
import { effectiveWatchTypes, $, TIER, TYPE, esc, loadJson, kstDay, dayOffset, fmtDay, titleOf, productOf, isWatch, scoreText, badges, typeTags, renderHeader, showError, openDetail } from './common.js';

const VIEWS = {
  watch: { nav: '관심 유형', title: '관심 유형', lead: '관심 유형(권한 탈취 · 데이터 침해 · 원격 코드 실행 · 인증 우회)에 해당하는 취약점입니다.', days: 7, tier: [1, 2], watch: true },
  all: { nav: '전체 보기', title: '전체 보기', lead: '새로 공개된 CVE 전체를 등급·유형·기간으로 걸러 봅니다.', days: 3, tier: [1, 2, 3, 4] },
  unscored: { nav: '미평가', title: '미평가', lead: '아직 CVSS 점수가 없어 등급을 매기지 못한 취약점입니다. 점수가 붙으면 자동으로 해당 등급으로 옮겨집니다.', days: 7, tier: [5] },
};
const DAY_CHOICES = [1, 3, 7, 14, 30, 90];
const SORTS = { tier: '등급순', new: '최신순', score: '점수순' };

const q = new URLSearchParams(location.search);
const viewKey = VIEWS[q.get('view')] ? q.get('view') : 'all';
const view = VIEWS[viewKey];
const list = (v) => (v ? v.split(',').filter(Boolean) : []);
const state = {
  view: viewKey,
  days: Number(q.get('days')) || view.days,
  tier: q.has('tier') ? list(q.get('tier')).map(Number) : [...view.tier],
  type: list(q.get('type')),
  watch: q.has('watch') ? q.get('watch') === '1' : !!view.watch,
  covered: q.get('covered') === '1',
  text: q.get('q') || '',
  sort: SORTS[q.get('sort')] ? q.get('sort') : 'tier',
  limit: 100,
};
let meta, watchTypes, notices = new Map(), records = [], shown = [];
const cache = new Map();

renderHeader('전체 목록');
init().catch(showError);

async function init() {
  let kisa;
  [meta, kisa] = await Promise.all([loadJson('meta.json'), loadJson('kisa.json')]);
  renderHeader('전체 목록', meta, state);
  watchTypes = effectiveWatchTypes(meta.config.watchTypes); // 로그인한 사람이 고른 관심 유형이 있으면 그것을 쓴다
  notices = new Map(kisa.notices.map((n) => [n.id, n]));
  document.title = `${view.title} · 취약점 상황판`;
  $('#title').textContent = view.title;
  $('#lead').textContent = view.lead;
  $('#tabs').innerHTML = ['all', 'watch', 'unscored'].map((k) => `<a href="list.html?view=${k}"${k === viewKey ? ' class="on" aria-current="page"' : ''}>${VIEWS[k].nav}</a>`).join('');
  renderFilters();
  await load();
  $('#filters').addEventListener('input', onInput);
  $('#filters').addEventListener('click', onChip);
  document.addEventListener('click', onClick);
  document.addEventListener('cve-translated', renderRows); // 번역한 제목을 목록에도 반영
}

async function load() {
  $('#rows').innerHTML = '<div class="empty">불러오는 중…</div>';
  const from = dayOffset(kstDay(), -(state.days - 1));
  const days = meta.days.filter((d) => d.date >= from).map((d) => d.date);
  await Promise.all(days.filter((d) => !cache.has(d)).map(async (d) => cache.set(d, await loadJson(`days/${d}.json`).catch(() => []))));
  records = days.flatMap((d) => cache.get(d));
  apply();
}

function apply() {
  const words = state.text.toLowerCase().split(/\s+/).filter(Boolean);
  shown = records.filter((r) => {
    if (!state.tier.includes(r.tier)) return false;
    if (state.watch && !isWatch(r, watchTypes)) return false;
    if (state.type.length && !state.type.some((t) => r.ty.includes(t))) return false;
    if (state.covered && !r.f) return false;
    if (words.length) {
      const hay = `${r.id} ${r.t} ${r.d} ${titleOf(r)} ${(r.pr || []).flat().join(' ')}`.toLowerCase();
      if (!words.every((w) => hay.includes(w))) return false;
    }
    return true;
  });
  const cmp = {
    tier: (a, b) => a.tier - b.tier || (b.s ?? -1) - (a.s ?? -1) || (b.p || '').localeCompare(a.p || ''),
    new: (a, b) => (b.p || '').localeCompare(a.p || ''),
    score: (a, b) => (b.s ?? -1) - (a.s ?? -1) || a.tier - b.tier,
  }[state.sort];
  shown.sort(cmp);
  syncUrl();
  renderBar();
  renderRows();
}

function syncUrl() {
  const p = new URLSearchParams({ view: viewKey });
  if (state.days !== view.days) p.set('days', state.days);
  if (state.tier.join() !== view.tier.join()) p.set('tier', state.tier.join(','));
  if (state.type.length) p.set('type', state.type.join(','));
  if (state.watch !== !!view.watch) p.set('watch', state.watch ? '1' : '0');
  if (state.covered) p.set('covered', '1');
  if (state.text) p.set('q', state.text);
  if (state.sort !== 'tier') p.set('sort', state.sort);
  history.replaceState(history.state, '', `${location.pathname}?${p}`);
}

function renderFilters() {
  const chip = (group, value, label, on) => `<button type="button" class="chip${on ? ' on' : ''}" data-group="${group}" data-value="${value}" aria-pressed="${on}">${label}</button>`;
  $('#filters').innerHTML = `
    <label class="f"><span>기간</span><select name="days">${DAY_CHOICES.map((d) => `<option value="${d}"${d === state.days ? ' selected' : ''}>${d === 1 ? '오늘' : `최근 ${d}일`}</option>`).join('')}</select></label>
    <div class="f"><span>등급</span><div>${[1, 2, 3, 4, 5].map((t) => chip('tier', t, TIER[t].label, state.tier.includes(t))).join('')}</div></div>
    <div class="f"><span>공격 유형</span><div>${chip('watch', 1, '★ 관심 유형', state.watch)}${Object.keys(TYPE).map((t) => chip('type', t, TYPE[t], state.type.includes(t))).join('')}</div></div>
    <div class="f"><span>출처</span><div>${chip('covered', 1, 'KISA·CISA가 다룬 것만', state.covered)}</div></div>
    <label class="f grow"><span>검색</span><input type="search" name="q" value="${esc(state.text)}" placeholder="CVE 번호, 제품, 단어 (예: fortinet vpn)"></label>
    <label class="f"><span>정렬</span><select name="sort">${Object.entries(SORTS).map(([k, v]) => `<option value="${k}"${k === state.sort ? ' selected' : ''}>${v}</option>`).join('')}</select></label>`;
}

let timer;
function onInput(e) {
  if (e.target.name === 'days') return (state.days = Number(e.target.value)), (state.limit = 100), load();
  if (e.target.name === 'sort') state.sort = e.target.value;
  if (e.target.name === 'q') {
    clearTimeout(timer);
    timer = setTimeout(() => ((state.text = e.target.value.trim()), (state.limit = 100), apply()), 200);
    return;
  }
  apply();
}
function onChip(e) {
  const c = e.target.closest('.chip');
  if (!c) return;
  const { group, value } = c.dataset;
  if (group === 'watch' || group === 'covered') state[group] = !state[group];
  else {
    const v = group === 'tier' ? Number(value) : value;
    state[group] = state[group].includes(v) ? state[group].filter((x) => x !== v) : [...state[group], v];
  }
  c.classList.toggle('on');
  c.setAttribute('aria-pressed', c.classList.contains('on'));
  state.limit = 100;
  apply();
}

function onClick(e) {
  const row = e.target.closest('[data-id]');
  if (row) return openDetail(shown.find((r) => r.id === row.dataset.id), { notices, watchTypes });
  const act = e.target.closest('[data-act]')?.dataset.act;
  if (act === 'more') (state.limit += 200), renderRows();
  if (act === 'copy') navigator.clipboard?.writeText(location.href).then(() => (e.target.textContent = '복사됨'));
  if (act === 'csv') downloadCsv();
}

function renderBar() {
  const count = [0, 0, 0, 0, 0];
  for (const r of shown) count[r.tier - 1]++;
  const chips = [1, 2, 3, 4, 5].filter((t) => count[t - 1]).map((t) => `<span class="tier t${t}">${TIER[t].label} ${count[t - 1].toLocaleString()}</span>`).join(' ');
  $('#bar').innerHTML = `<b>${shown.length.toLocaleString()}건</b> <span class="of">/ 기간 내 전체 ${records.length.toLocaleString()}건</span> ${chips}
    <span class="acts"><button class="btn" data-act="copy">이 조건 링크 복사</button><button class="btn" data-act="csv">엑셀용 파일(CSV)</button></span>`;
}

function renderRows() {
  if (!shown.length) return ($('#rows').innerHTML = '<div class="empty">조건에 맞는 취약점이 없습니다. 기간을 늘리거나 등급 조건을 풀어 보세요.</div>');
  const rows = shown
    .slice(0, state.limit)
    .map((r) => `<button class="lrow" data-id="${r.id}"><span class="tier t${r.tier}">${TIER[r.tier].label}</span><span class="sc t${r.tier}">${scoreText(r)}</span><span class="tt"><b>${esc(titleOf(r))}</b><small>${[r.id, productOf(r)].filter(Boolean).map(esc).join(' · ')}</small></span><span class="tg">${badges(r, { withNew: false })}${typeTags(r, watchTypes)}</span><time>${fmtDay(kstDay(r.p))}</time></button>`)
    .join('');
  const more = shown.length > state.limit ? `<button class="more" data-act="more">${(shown.length - state.limit).toLocaleString()}건 더 보기</button>` : '';
  $('#rows').innerHTML = `<div class="rows">${rows}${more}</div>`;
}

function downloadCsv() {
  const cell = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const head = ['등급', 'CVE', '제목', '제품', 'CVSS', '공격 유형', '실제 악용', '공격코드 공개', 'KISA 공지', '공개일'];
  const lines = shown.map((r) => [TIER[r.tier].label, r.id, titleOf(r), productOf(r), r.s ?? '', (r.ty || []).map((t) => TYPE[t]).join(', '), r.kev || r.e === 'active' ? 'Y' : '', r.e === 'poc' ? 'Y' : '', r.kisa?.length ? 'Y' : '', kstDay(r.p)].map(cell).join(','));
  const blob = new Blob(['﻿' + [head.map(cell).join(','), ...lines].join('\r\n')], { type: 'text/csv;charset=utf-8' });
  const a = Object.assign(document.createElement('a'), { href: URL.createObjectURL(blob), download: `취약점_${viewKey}_${kstDay()}.csv` });
  a.click();
  URL.revokeObjectURL(a.href);
}
