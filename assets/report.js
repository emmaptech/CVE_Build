// 보고서: 하루치 내용을 신문 1면처럼 정리한다. 날짜는 주소의 ?date= 로 고정되어 링크로 전달할 수 있고, 인쇄하면 그대로 문서가 된다.
import { effectiveWatchTypes, isHidden, startSite, $, TIER, TYPE, esc, loadJson, kstDay, dayOffset, fmtLongDay, titleOf, descOf, productOf, isWatch, scoreText, renderHeader, showError, openDetail } from './common.js';

const today = kstDay();
const asked = new URLSearchParams(location.search).get('date');
const date = /^\d{4}-\d{2}-\d{2}$/.test(asked || '') && asked <= today ? asked : today;
let items = [], notices = new Map(), watchTypes = [];

renderHeader('일일 리포트');
init().catch(showError);

async function init() {
  const [meta, featured, kisa] = await Promise.all([loadJson('meta.json'), loadJson('featured.json'), loadJson('kisa.json')]);
  renderHeader('일일 리포트', meta);
  watchTypes = effectiveWatchTypes(meta.config.watchTypes); // 로그인한 사람이 고른 관심 유형이 있으면 그것을 쓴다
  notices = new Map(kisa.notices.map((n) => [n.id, n]));
  document.title = `취약점 일일 브리핑 ${date}`;

  startSite(meta, $('#top')); // 관리 페이지에서 숨긴 것은 뺀다.
  items = featured.filter((r) => r.fa === date && r.tier <= 4 && !isHidden(r.id)).sort((a, b) => a.tier - b.tier || (b.s ?? 0) - (a.s ?? 0) || a.id.localeCompare(b.id));
  const count = [1, 2, 3, 4].map((t) => items.filter((r) => r.tier === t).length);
  const all = meta.days.find((d) => d.date === date);
  const dayNotices = kisa.notices.filter((n) => n.date === date && !n.pinned);
  const urgent = items.filter((r) => r.tier === 1);
  const lead = items[0];
  const subs = items.slice(1, 3);
  const rest = items.slice(lead ? 3 : 0, 13);

  const kicker = (r) => `<p class="kick"><span class="k${r.tier}">${TIER[r.tier].label}</span>${r.tier === 1 ? '실제 악용 확인 · ' : ''}${r.id} · CVSS ${scoreText(r)}</p>`;
  const noticeLink = (n) => `<a href="https://www.boho.or.kr/kr/bbs/view.do?bbsId=B0000133&menuNo=205020&nttId=${n.id}" target="_blank" rel="noopener">${esc(n.title)}</a>`;
  const oldest = meta.days.at(-1)?.date || date;
  // 제목은 실제 링크라서 키보드로도 닿는다. 그냥 누르면 상세 창이 열리고, 새 탭으로 열면 메인 화면의 같은 취약점으로 간다.
  const open = (r) => `<a class="open" href="board.html#${r.id}">${esc(titleOf(r))}</a>`;

  $('#paper').innerHTML = `
    <div class="mast"><h1>취약점 일일 브리핑</h1><p>${fmtLongDay(date)}<br>CVE · CISA KEV · KISA 보안공지 종합</p></div>
    <div class="strip">
      <span>KISA·CISA가 다룬 취약점 <b>${items.length}</b>건</span>
      ${[1, 2, 3, 4].map((t, i) => `<span><i class="d${t}"></i>${TIER[t].label} <b>${count[i]}</b></span>`).join('')}
      <span class="dim">이날 공개된 전체 CVE ${all ? all.n.toLocaleString() : 0}건</span>
      <span class="acts">
        ${date > oldest ? `<a class="pill" href="?date=${dayOffset(date, -1)}">← 전날</a>` : ''}
        ${date < today ? `<a class="pill" href="?date=${dayOffset(date, 1)}">다음 날 →</a>` : ''}
        <button class="pill" data-act="copy">링크 복사</button><button class="pill dark" data-act="print">인쇄 · PDF 저장</button>
      </span>
    </div>
    ${date === today ? `<p class="today">오늘의 위협 수준 <b>${meta.threat.label}</b> — ${esc(meta.threat.reason)} <span class="dim">KISA 공식 경보단계: ${meta.kisaAlert ? esc(meta.kisaAlert.label) : '확인 불가'}</span></p>` : ''}
    ${
      lead
        ? `<div class="main">
        <article class="lead" data-id="${lead.id}">${kicker(lead)}<h2>${open(lead)}</h2><p>${esc(descOf(lead).slice(0, 320))}</p>
          <dl><div><dt>영향 제품</dt><dd>${esc(productOf(lead) || '-')}</dd></div><div><dt>공격 유형</dt><dd>${(lead.ty || []).map((t) => TYPE[t]).join(', ') || '-'}</dd></div><div><dt>공개일</dt><dd>${kstDay(lead.p)}</dd></div></dl></article>
        <div class="subs">${subs.map((r) => `<article data-id="${r.id}">${kicker(r)}<h3>${open(r)}</h3><p>${esc(descOf(r))}</p></article>`).join('')}</div>
      </div>`
        : '<p class="none">이날 KISA나 CISA가 새로 다룬 취약점이 없습니다.</p>'
    }
    <div class="cols">
      <section><h4>이어서 볼 것<span>${rest.length}건</span></h4>
        ${rest.map((r, i) => `<div class="li" data-id="${r.id}"><span class="no">${i + 1}</span><span class="tier t${r.tier}">${TIER[r.tier].label}</span><span class="s">${scoreText(r)}</span><span class="t">${open(r)}<small>${r.id}</small></span></div>`).join('') || '<p class="dim">없음</p>'}
        ${items.length > rest.length + 3 ? `<p class="dim">외 ${items.length - rest.length - 3}건은 아래 전체 목록 참고</p>` : ''}</section>
      <section><h4>KISA 보안공지<span>${dayNotices.length}건</span></h4>
        ${dayNotices.map((n) => `<div class="nl">${n.special ? '<b class="sp">특별</b> ' : ''}${noticeLink(n)}${n.cves.length ? `<small>CVE ${n.cves.length.toLocaleString()}건</small>` : ''}</div>`).join('') || '<p class="dim">이날 올라온 공지가 없습니다.</p>'}</section>
      <section><h4>숫자로 보는 하루</h4>
        <p class="big">${urgent.length}건</p><p class="cap">실제 악용이 확인됨</p>
        <p class="big">${items.filter((r) => isWatch(r, watchTypes)).length}건</p><p class="cap">관심 유형(권한 탈취 · 데이터 침해 · 원격 코드 실행 · 인증 우회)</p>
        <p class="big">${items.filter((r) => r.e === 'poc').length}건</p><p class="cap">공격코드가 공개됨</p></section>
    </div>
    ${
      items.length
        ? `<h4 class="full">전체 목록<span>${items.length}건</span></h4>
      <table role="table"><thead role="rowgroup"><tr role="row">${['등급', 'CVE', '제목', '제품', 'CVSS', '공격 유형'].map((h) => `<th role="columnheader">${h}</th>`).join('')}</tr></thead><tbody role="rowgroup">
      ${items.map((r) => `<tr role="row" data-id="${r.id}">${[TIER[r.tier].label, r.id, open(r), esc(productOf(r)), scoreText(r), (r.ty || []).map((t) => TYPE[t]).join(', ')].map((v, i) => `<td role="cell"${i === 1 ? ' class="mono"' : ''}>${v}</td>`).join('')}</tr>`).join('')}
      </tbody></table>`
        : ''
    }
    <p class="foot">등급 기준 — 긴급: 실제 악용 확인 / 높음: CVSS 9.0 이상, 또는 7.0 이상이면서 공격코드 공개 / 주의: CVSS 7.0 이상, 또는 4.0 이상이면서 공격코드 공개 / 보통: 그 외. 자료 갱신 ${new Date(Date.parse(meta.updatedAt) + 9 * 3600e3).toISOString().slice(0, 16).replace('T', ' ')} (한국 시간)</p>`;

  $('#paper').addEventListener('click', (e) => {
    const act = e.target.closest('[data-act]')?.dataset.act;
    if (act === 'print') return print();
    if (act === 'copy') {
      const url = `${location.origin}${location.pathname}?date=${date}`;
      return navigator.clipboard?.writeText(url).then(() => (e.target.textContent = '복사됨'));
    }
    const link = e.target.closest('a');
    // 다른 링크와, 새 탭·새 창으로 여는 누름은 브라우저에 맡긴다.
    if (link && (!link.classList.contains('open') || e.metaKey || e.ctrlKey || e.shiftKey)) return;
    const r = items.find((x) => x.id === e.target.closest('[data-id]')?.dataset.id);
    if (!r) return;
    e.preventDefault();
    openDetail(r, { notices, watchTypes });
  });
}
