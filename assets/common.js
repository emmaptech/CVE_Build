// 모든 페이지가 함께 쓰는 것: 데이터 불러오기, 표기 규칙, 머리글, 상세 창.

import { cached, getKey, setKey, translateRecord } from './translate.js';
import { mountAccount, mountAdmin, effectiveWatchTypes, seenButton, checkerButton, memberToken, currentUser } from './account.js';
import { setSite, mountStrip, showNotice, showPins, pinnedOf, isPinned, noteOf, applianceExtra, statsUrl, onMain, isHidden } from './site.js';
import { startStats } from './stats.js';
import { isAppliance } from './appliance.js';

export { effectiveWatchTypes, onMain, isHidden, isPinned, noteOf };

export const TIER = {
  1: { label: '긴급', hint: '실제 악용 확인' },
  2: { label: '높음', hint: 'Critical, 또는 High + 공격코드 공개' },
  3: { label: '주의', hint: 'High, 또는 Medium + 공격코드 공개' },
  4: { label: '보통', hint: 'Medium · Low' },
  5: { label: '미평가', hint: '아직 점수 없음' },
};
import { TYPE, TYPE_HINT } from './types.js';
export { TYPE, TYPE_HINT }; // 공격 유형의 이름과 한 줄 설명
const DAY = 864e5;

export const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
export const $ = (sel, root = document) => root.querySelector(sel);

export async function loadJson(name) {
  const res = await fetch(`data/${name}`, { cache: 'no-cache' });
  if (!res.ok) throw new Error(`${name}: HTTP ${res.status}`);
  return res.json();
}

// ---- 날짜 (모두 한국 시간 기준) ----
export const kstDay = (t = Date.now()) => new Date((typeof t === 'number' ? t : Date.parse(t)) + 9 * 3600e3).toISOString().slice(0, 10);
export const dayOffset = (day, n) => new Date(Date.parse(`${day}T00:00:00Z`) + n * DAY).toISOString().slice(0, 10);
export const fmtDay = (day) => (day ? `${Number(day.slice(5, 7))}/${Number(day.slice(8, 10))}` : '');
export function fmtDateTime(iso) {
  if (!iso) return '-';
  const d = new Date(Date.parse(iso) + 9 * 3600e3).toISOString();
  return `${Number(d.slice(5, 7))}월 ${Number(d.slice(8, 10))}일 ${d.slice(11, 16)}`;
}
export function fmtLongDay(day) {
  const d = new Date(`${day}T00:00:00Z`);
  return `${d.getUTCFullYear()}년 ${d.getUTCMonth() + 1}월 ${d.getUTCDate()}일 (${'일월화수목금토'[d.getUTCDay()]})`;
}

// ---- 레코드 표기 ----
export const vendorOf = (r) => r.kev?.vp?.[0] || r.pr?.[0]?.[0] || '';
export function productOf(r) {
  if (r.kev?.vp?.[0]) return r.kev.vp.filter(Boolean).join(' ');
  const p = r.pr?.[0];
  if (!p) return '';
  return p[1] && p[0] && p[1].toLowerCase().startsWith(p[0].toLowerCase()) ? p[1] : p.filter(Boolean).join(' ');
}
// 제목이 없는 레코드는 설명의 첫 문장을 제목 대신 쓴다.
const firstSentence = (d) => {
  if (!d) return '';
  const s = d.split(/(?<=[.!?])\s/)[0];
  return s.length > 110 ? `${s.slice(0, 109)}…` : s;
};
// 한글 번역: 데이터에 들어 있는 것(ko)이 있으면 그것을, 없으면 이 브라우저에서 번역해 둔 것을 쓴다.
export const koOf = (r) => r.ko || cached(r.id);
const originalTitle = (r) => r.t || r.kev?.name || firstSentence(r.d) || productOf(r) || r.id;
// 번역에 제목이 없으면(원문에 제목이 없던 건) 번역된 설명의 첫 문장을 제목으로 쓴다.
const koTitle = (r, ko = koOf(r)) => ko?.t || (ko?.d && !r.t && !r.kev?.name ? firstSentence(ko.d) : '');
export const titleOf = (r) => koTitle(r) || originalTitle(r);
export const descOf = (r) => koOf(r)?.d || r.d || '';
export const isNew = (r, now = Date.now()) => [r.seen, r.us].some((t) => t && now - Date.parse(t) < DAY);
export const isWatch = (r, watchTypes) => (r.ty || []).some((t) => watchTypes.includes(t));
export const scoreText = (r) => (r.s == null ? '–' : r.s.toFixed(1));

// '검사기 제작' 요청문: AI에 붙여 넣으면 이 취약점에 해당하는지 확인하는 검사기를 만들어 달라는 글.
// 검사기가 확인만 하도록(공격 코드 실행·설정 변경 금지) 조건을 함께 적는다. AI가 읽을 것이라 제목·설명은 원문을 쓴다.
// 검사 대상(운영체제)은 회원이 창에서 적는 것이라 account.js가 이 글 뒤에 붙인다.
function checkerPrompt(r) {
  const products = (r.pr || []).map((p) => (p[1] && p[0] && p[1].toLowerCase().startsWith(p[0].toLowerCase()) ? p[1] : p.filter(Boolean).join(' '))).filter(Boolean);
  const facts = [
    ['번호', r.id],
    ['제목', originalTitle(r)],
    ['CVSS', r.s == null ? '' : scoreText(r)],
    ['영향 제품', (products.length ? products : [productOf(r)]).join(', ')],
    ['공격 유형', (r.ty || []).map((t) => TYPE[t]).join(', ')],
    ['실제 악용', r.kev ? '확인됨 (CISA 실제 악용 목록 등재)' : ''],
    ['설명', r.d],
    ['참고', [`https://www.cve.org/CVERecord?id=${r.id}`, ...(r.rf || [])].join(' , ')],
  ];
  return `아래 취약점에 우리 시스템이 해당하는지 확인하는 검사기(점검 스크립트)를 만들어 줘.

[취약점]
${facts
  .filter(([, value]) => value)
  .map(([name, value]) => `- ${name}: ${value}`)
  .join('\n')}

[검사기 조건]
- 대상 시스템에 영향받는 제품이 설치돼 있는지, 그 버전과 설정이 취약한 범위에 드는지를 확인한다.
- 확인만 한다. 공격 코드를 실행하거나, 설정·파일을 바꾸거나, 서비스를 멈추지 않는다.
- 결과는 "취약 / 안전 / 판단 불가" 중 하나로 내고, 그렇게 판단한 근거(찾은 버전, 경로, 설정값)를 함께 보여 준다.
- 영향받는 버전 범위와 패치된 버전은 위 참고 주소와 제조사 권고문에서 확인한 것만 쓴다. 확인하지 못한 부분은 추측하지 말고 "확인 필요"로 표시한다.
- 실행 방법, 필요한 권한, 조치 방법(패치·임시 대응)을 함께 설명한다.`;
}
// 상세 창에 넣는 '검사기 제작' 버튼. 전용 OS 장비(appliance.js)의 취약점과 로그인하지 않은 사람에게는 내놓지 않는다.
export const checkerFor = (r, className) => (isAppliance(r, applianceExtra()) ? '' : checkerButton(r.id, checkerPrompt(r), className));

// 관리 페이지에서 정한 것(공지·고정·메모·숨김 등)을 화면에 적용한다. 데이터(meta.json)를 받은 직후 한 번 부른다.
// anchor: 공지 띠와 '관리자 고정' 묶음을 그 바로 뒤에 둔다.
export function startSite(meta, anchor) {
  setSite(meta.config);
  const strip = mountStrip(anchor);
  showNotice();
  if (statsUrl()) {
    document.documentElement.dataset.stats = '1'; // 로그인 창이 '접속 현황이 관리자에게 보인다'는 안내를 넣는다
    startStats(statsUrl(), memberToken, () => currentUser()?.uid);
  }
  return strip;
}
// 첫 화면 위쪽의 '관리자 고정' 묶음. records: 메인 목록 전체(featured), open: 번호를 받아 상세 창을 여는 함수.
export function renderPins(records, open) {
  showPins(
    pinnedOf(records).map((r) => ({ id: r.id, tier: r.tier, title: titleOf(r), sub: productOf(r) })),
    open,
  );
}

export function badges(r, { withNew = true } = {}) {
  const out = [];
  if (isPinned(r.id)) out.push('<span class="bd bd-pin">고정</span>');
  if (withNew && isNew(r)) out.push('<span class="bd bd-new">신규</span>');
  if (r.kev) out.push('<span class="bd bd-kev" title="CISA 실제 악용 목록(KEV) 등재">악용 확인</span>');
  else if (r.e === 'active') out.push('<span class="bd bd-kev" title="CISA가 실제 악용 중으로 판정">악용 중</span>');
  if (r.e === 'poc') out.push('<span class="bd bd-poc" title="공격코드(PoC)가 공개됨">공격코드 공개</span>');
  if (r.kisa?.length) out.push('<span class="bd bd-kisa" title="KISA 보안공지 대상">KISA</span>');
  return out.join('');
}
export const typeTags = (r, watchTypes = []) =>
  (r.ty || []).map((t) => `<span class="ty${watchTypes.includes(t) ? ' ty-on' : ''}">${TYPE[t]}</span>`).join('');

// 왜 이 등급인지 사람이 읽을 수 있는 문장으로
export function tierReasons(r) {
  const out = [];
  if (r.ta) out.push(`관리자가 등급을 '${TIER[r.tier].label}'(으)로 조정함 (자동 판정: ${TIER[r.ta].label})`);
  if (r.kev) out.push(`CISA 실제 악용 목록(KEV)에 ${r.kev.d} 등재${r.kev.rw ? ' · 랜섬웨어 공격에 사용됨' : ''}`);
  else if (r.e === 'active') out.push('CISA가 실제 악용 중으로 판정');
  if (r.s != null) out.push(`CVSS ${r.s.toFixed(1)} (v${r.sv}${r.src && r.src !== 'CNA' ? `, ${r.src} 평가` : ''})`);
  else out.push('아직 CVSS 점수가 없음');
  if (r.e === 'poc') out.push('공격코드(PoC)가 공개됨');
  return out;
}

// ---- 머리글 ----
const NAV = [
  ['index.html', '찾아보기'],
  ['board.html', '상황판'],
  ['list.html?view=all', '전체 목록'],
  ['report.html', '일일 리포트'],
];
// 데이터를 받기 전에도(meta 없이) 먼저 그려서 메뉴가 바로 보이고 화면이 밀리지 않게 한다.
export function renderHeader(active, meta, listState) {
  const el = $('#top');
  if (meta) startSite(meta, el); // 공지 띠, 숨김·고정·메모 등 관리 페이지에서 정한 것
  const src = meta?.sources || {};
  const names = { cve: 'CVE', kev: 'CISA', kisa: 'KISA' };
  const bad = Object.keys(names)
    .filter((k) => src[k] && !src[k].ok)
    .map((k) => `<span class="src" title="마지막 성공 ${fmtDateTime(src[k].lastOk)}"><i></i>${names[k]} 수집 실패</span>`)
    .join('');
  el.innerHTML = `<div class="in">
    <a class="brand dh" href="index.html"><i aria-hidden="true"><svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><circle cx="11" cy="11" r="6.5"/><path d="M20 20l-4.2-4.2"/></svg></i>취약점 찾아보기</a>
    <nav class="nav" aria-label="주 메뉴">${NAV.map(([href, label]) => `<a href="${href}"${label === active ? ' class="on" aria-current="page"' : ''}>${label}</a>`).join('')}<a class="admin" style="display: none">관리</a></nav>
    <p class="upd">${meta ? `<span><b>${fmtDateTime(meta.updatedAt)}</b> 갱신</span>${bad}` : '&nbsp;'}</p>
    <div class="tools"><button type="button" class="design-switch" title="대시보드 디자인으로 보기">
      <svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><rect x="2" y="3" width="16" height="14" rx="1"/><path d="M8 3v14M8 9h10"/></svg><span>디자인 변경</span>
    </button><button type="button" class="theme-switch"></button></div></div>`;
  // 밝은 화면 ↔ 어두운 화면. 버튼에는 '누르면 바뀔 쪽'을 그린다(밝을 때 달, 어두울 때 해).
  const themeBtn = $('.theme-switch', el);
  const paintTheme = () => {
    const dark = document.documentElement.dataset.theme === 'dark';
    const label = dark ? '밝은 화면으로 바꾸기' : '어두운 화면으로 바꾸기';
    themeBtn.title = label;
    themeBtn.setAttribute('aria-label', label);
    themeBtn.innerHTML = dark
      ? '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="4.2"/><path d="M12 2.5v2.4M12 19.1v2.4M2.5 12h2.4M19.1 12h2.4M5.3 5.3l1.7 1.7M17 17l1.7 1.7M5.3 18.7L7 17M17 7l1.7-1.7"/></svg>'
      : '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linejoin="round" aria-hidden="true"><path d="M20 14.2A8.2 8.2 0 0 1 9.8 4a8.2 8.2 0 1 0 10.2 10.2z"/></svg>';
  };
  paintTheme();
  themeBtn.onclick = () => window.cveTheme?.toggle();
  mountAccount($('.tools', el), 'acct-classic'); // 로그인 버튼
  mountAdmin($('.nav .admin', el)); // 관리자에게만 보이는 '관리' 메뉴
  document.removeEventListener('themechange', renderHeader.repaint);
  document.addEventListener('themechange', (renderHeader.repaint = paintTheme));
  // 목록 필터는 화면을 연 뒤에도 바뀌므로 클릭할 때 주소를 읽는다.
  $('.design-switch', el).onclick = () => {
    const target = new URL('dashboard.html', location.href);
    if (active !== '찾아보기') target.search = location.search; // 찾아보기의 조건(회사 등)은 대시보드에 없는 것이라 넘기지 않는다
    if (active === '일일 리포트') target.searchParams.set('view', 'report');
    if (listState) {
      // 기본값은 목록 주소에 생략되므로 실제 선택값으로 전달한다.
      target.searchParams.set('view', listState.view);
      target.searchParams.set('days', listState.days);
      target.searchParams.set('tier', listState.tier.join(','));
    }
    location.assign(target);
  };
}

export function showError(err) {
  console.error(err);
  if (!$('#top')?.innerHTML) renderHeader('');
  const main = $('main') || document.body;
  main.innerHTML = `<div class="empty"><b>데이터를 불러오지 못했습니다.</b><br>아직 첫 수집이 끝나지 않았거나 일시적인 오류일 수 있습니다. 잠시 뒤 새로 고쳐 주세요.<br><small>${esc(err.message || err)}</small></div>`;
}

// ---- 상세 창 ----
// 열려 있는 동안 뒤 화면은 비활성화(inert)해서 초점과 스크롤이 창 밖으로 나가지 않게 하고, 닫으면 열었던 항목으로 초점을 돌려준다.
let drawer;
let opener = null;
const view = { r: null, ctx: null, original: false, busy: false, askKey: false, error: '' };
function lockBackground(on) {
  for (const el of document.body.children) if (el !== drawer) el.inert = on;
  const root = document.documentElement;
  const gap = innerWidth - root.clientWidth; // 스크롤 막대가 사라지며 화면이 밀리지 않게 그 폭만큼 채운다
  root.style.overflow = on ? 'hidden' : '';
  root.style.paddingRight = on && gap > 0 ? `${gap}px` : '';
}

export function openDetail(r, ctx = {}) {
  if (!r) return;
  if (!drawer) {
    drawer = document.createElement('div');
    drawer.className = 'drawer-wrap';
    drawer.innerHTML = '<div class="drawer-bg"></div><aside class="drawer" role="dialog" aria-modal="true" aria-label="취약점 상세"></aside>';
    document.body.append(drawer);
    drawer.addEventListener('click', onDrawerClick);
    drawer.addEventListener('submit', (e) => {
      e.preventDefault();
      const key = e.target.elements.key.value.trim();
      if (!key) return;
      setKey(key);
      view.askKey = false;
      runTranslate();
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') return closeDetail();
      if (e.key !== 'Tab' || !drawer.classList.contains('open')) return;
      // 창의 끝에서 Tab을 누르면 브라우저 주소창으로 나가지 않고 창의 처음으로 돌아온다.
      const stops = [...drawer.querySelectorAll('a[href], button:not([disabled]), input, summary')];
      const edge = e.shiftKey ? stops[0] : stops.at(-1);
      if (document.activeElement === edge || !drawer.contains(document.activeElement)) {
        e.preventDefault();
        (e.shiftKey ? stops.at(-1) : stops[0]).focus();
      }
    });
  }
  Object.assign(view, { r, ctx: { notices: new Map(), watchTypes: [], ...ctx }, original: false, busy: false, askKey: false, error: '' });
  renderDetail();
  recordOpen(r, view.ctx.hash);
  if (!drawer.classList.contains('open')) {
    opener = document.activeElement;
    lockBackground(true);
    drawer.classList.add('open');
  }
  $('.drawer', drawer).scrollTop = 0;
  $('[data-close]', drawer).focus();
}

function onDrawerClick(e) {
  if (e.target.closest('[data-close]') || e.target.classList.contains('drawer-bg')) return closeDetail();
  const copy = e.target.closest('[data-copy]');
  if (copy) return navigator.clipboard?.writeText(copy.dataset.copy).then(() => (copy.textContent = '복사됨'));
  const act = e.target.closest('[data-tr]')?.dataset.tr;
  if (act === 'go') runTranslate();
  if (act === 'toggle') (view.original = !view.original), renderDetail();
  if (act === 'forget') setKey(null), (view.error = ''), renderDetail();
}

async function runTranslate() {
  if (view.busy) return;
  if (!getKey()) {
    view.askKey = true;
    view.error = '';
    renderDetail();
    return $('.keybox input', drawer)?.focus();
  }
  const r = view.r;
  view.busy = true;
  view.error = '';
  renderDetail();
  try {
    await translateRecord(r);
    document.dispatchEvent(new CustomEvent('cve-translated', { detail: r.id }));
  } catch (err) {
    if (view.r === r) {
      view.error = err.message || '번역에 실패했습니다.';
      if (err.code === 'key') (view.askKey = true), setKey(null);
    }
  }
  if (view.r !== r) return;
  view.busy = false;
  renderDetail();
}

function renderDetail() {
  const { r, ctx } = view;
  const hadFocus = !!document.activeElement?.closest?.('.drawer [data-tr]');
  const { notices, watchTypes } = ctx;
  const ko = koOf(r);
  const showKo = ko && !view.original;
  const kisaRows = (r.kisa || [])
    .map((id) => notices.get(id))
    .filter(Boolean)
    .map((n) => `<li><a href="https://www.boho.or.kr/kr/bbs/view.do?bbsId=B0000133&menuNo=205020&nttId=${n.id}" target="_blank" rel="noopener">${esc(n.title)}</a> <small>${n.date}</small></li>`)
    .join('');
  const prods = (r.pr || []).map((p) => `<li>${esc(p[1] && p[0] && p[1].toLowerCase().startsWith(p[0].toLowerCase()) ? p[1] : p.filter(Boolean).join(' '))}</li>`).join('');
  const refs = (r.rf || []).map((u) => `<li><a href="${esc(u)}" target="_blank" rel="noopener">${esc(u.replace(/^https?:\/\//, '').slice(0, 70))}</a></li>`).join('');
  const share = `${location.origin}${location.pathname.replace(/[^/]*$/, '')}index.html#${r.id}`;

  // 번역 버튼: 번역이 없으면 '한글로 번역', 있으면 원문과 번갈아 보기
  const trButton = ko
    ? `<button class="btn sm" data-tr="toggle">${showKo ? '원문 보기' : '번역 보기'}</button>`
    : `<button class="btn sm" data-tr="go"${view.busy ? ' disabled' : ''}>${view.busy ? '번역 중…' : '한글로 번역'}</button>`;
  const keyBox = view.askKey
    ? `<form class="keybox"><p>번역에는 Claude API 키가 필요합니다. 키는 이 브라우저에만 저장되고, 번역할 때 Anthropic으로만 전송됩니다. 번역한 만큼 이 키의 계정에 요금이 부과됩니다. <a href="https://platform.claude.com/settings/keys" target="_blank" rel="noopener">키 발급</a></p>
        <div><input type="password" name="key" placeholder="Claude API 키" autocomplete="off" aria-label="Claude API 키" required><button class="btn">저장하고 번역</button></div></form>`
    : '';

  $('.drawer', drawer).innerHTML = `
    <header><span class="tier t${r.tier}">${TIER[r.tier].label}</span><code>${r.id}</code>${badges(r)}${checkerFor(r, 'btn sm')}<button data-close aria-label="닫기">✕</button></header>
    <h2>${esc((showKo && koTitle(r, ko)) || originalTitle(r))}</h2>
    <div class="facts">
      <div><b>${scoreText(r)}</b><span>CVSS</span></div>
      <div><b>${esc(productOf(r) || '-')}</b><span>영향 제품</span></div>
      <div><b>${r.p ? kstDay(r.p) : '-'}</b><span>공개일</span></div>
    </div>
    ${noteOf(r.id) ? `<p class="site-memo"><b>관리자 메모</b>${esc(noteOf(r.id))}</p>` : ''}
    <h3>이 등급인 이유</h3><ul>${tierReasons(r).map((x) => `<li>${esc(x)}</li>`).join('')}</ul>
    ${r.ty?.length ? `<h3>공격 유형</h3><p class="tys">${typeTags(r, watchTypes)}</p>` : ''}
    <h3 class="with-btn">설명${showKo ? ' <small>기계 번역 · 원문과 다를 수 있음</small>' : ''}${trButton}</h3>
    ${view.error ? `<p class="tr-error" role="alert">${esc(view.error)}</p>` : ''}${keyBox}
    <p>${esc((showKo && ko.d ? ko.d : r.d) || '설명이 아직 없습니다.')}</p>
    ${kisaRows ? `<h3>KISA 보안공지</h3><ul>${kisaRows}</ul>` : ''}
    ${r.kev ? `<h3>CISA 실제 악용 목록</h3><ul><li>등재일 ${r.kev.d}${r.kev.due ? ` · 미 연방기관 조치 기한 ${r.kev.due}` : ''}</li></ul>` : ''}
    ${prods ? `<h3>영향 제품${r.pn > r.pr.length ? ` (${r.pn}개 중 ${r.pr.length}개)` : ''}</h3><ul>${prods}</ul>` : ''}
    <h3>자세히 보기</h3>
    <ul><li><a href="https://www.cve.org/CVERecord?id=${r.id}" target="_blank" rel="noopener">cve.org 원문</a></li>
    <li><a href="https://nvd.nist.gov/vuln/detail/${r.id}" target="_blank" rel="noopener">NVD 상세</a></li>${refs}</ul>
    <footer><button class="btn" data-copy="${esc(share)}">이 취약점 링크 복사</button>${seenButton(r.id)}${getKey() ? '<button class="linkish" data-tr="forget">저장된 번역 키 지우기</button>' : ''}</footer>`;
  // 번역 버튼을 눌러 창을 다시 그린 경우, 사라진 버튼 대신 번역 버튼에 초점을 돌려준다.
  if (hadFocus) ($('.with-btn [data-tr]:not([disabled])', drawer) || $('[data-close]', drawer)).focus();
}

// 창을 열 때 방문 기록을 한 칸 쌓아, 휴대폰의 뒤로 가기가 페이지를 떠나지 않고 창만 닫게 한다.
// useHash: 주소에 #CVE 번호를 넣어 그 취약점으로 바로 가는 링크가 되게 한다(메인 화면).
function recordOpen(r, useHash) {
  const url = useHash ? `#${r.id}` : location.href;
  if (history.state?.cveDrawer) return history.replaceState(history.state, '', url); // 이미 쌓은 칸이 있으면 주소만 맞춘다
  // 공유 링크로 들어와 주소에 이미 번호가 있으면 바탕 칸에서는 지운다. 뒤로 갔을 때 창이 다시 열리지 않게.
  if (useHash && /^#CVE-/.test(location.hash)) history.replaceState(history.state, '', location.pathname + location.search);
  history.pushState({ cveDrawer: true }, '', url);
}
// 뒤로 가기로 창을 연 칸에서 벗어나면 창을 닫는다.
addEventListener('popstate', () => {
  if (!history.state?.cveDrawer) closeDetail({ fromHistory: true });
});

export function closeDetail({ fromHistory = false } = {}) {
  const wasOpen = drawer?.classList.contains('open');
  if (wasOpen) {
    drawer.classList.remove('open');
    lockBackground(false);
    if (opener?.isConnected) opener.focus({ preventScroll: true });
    opener = null;
  }
  view.r = null;
  if (fromHistory || !wasOpen) return;
  // X·바깥 누르기·Esc로 닫은 경우: 열 때 쌓은 칸을 되돌린다.
  if (history.state?.cveDrawer) history.back();
  else if (/^#CVE-/.test(location.hash)) history.replaceState(history.state, '', location.pathname + location.search);
}
