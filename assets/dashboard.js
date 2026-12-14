import {
  $,
  esc as safe,
  loadJson,
  kstDay,
  dayOffset,
  fmtLongDay,
  fmtDateTime,
  TYPE as kinds,
  TIER,
  isNew as fresh,
  isWatch,
  titleOf as title,
  descOf as bodyText,
  productOf as product,
  scoreText as score,
  checkerFor,
  startSite,
  renderPins,
  isHidden,
  onMain,
  noteOf,
} from './common.js';
import { hidePins } from './site.js';
import { mountAccount, mountAdmin, effectiveWatchTypes, seenButton } from './account.js';
import { layoutRadar, countTable, WIDE, COMPACT } from './radar.js';

const $$ = (selector) => [...document.querySelectorAll(selector)];
const params = new URLSearchParams(location.search);
const today = kstDay();
const isReport = params.get('view') === 'report';
const reportLink = (date) => 'dashboard.html?view=report&date=' + date;
const homeLink = 'dashboard.html';
const requestedDate = params.get('date');
const displayDay =
  /^\d{4}-\d{2}-\d{2}$/.test(requestedDate) &&
  requestedDate <= today &&
  Number.isFinite(Date.parse(requestedDate)) &&
  dayOffset(requestedDate, 0) === requestedDate
    ? requestedDate
    : today;
const fallback = isReport ? 'report.html?date=' + displayDay : 'board.html';
const [meta, feature, kisa] = await Promise.all(['meta.json', 'featured.json', 'kisa.json'].map(loadJson)).catch((err) => {
  $('#loading').innerHTML = '데이터를 불러올 수 없습니다. <a href="' + fallback + '">기존 디자인으로 돌아가기</a>';
  throw err;
});
// 관리 페이지에서 정한 것: 공지 띠와 '관리자 고정' 묶음은 머리글 바로 아래에 두고, 숨긴 것은 첫 화면과 리포트에서 뺀다.
startSite(meta, $('main .wrap > header.top'))?.classList.add('in-dash');
const archive = { ...meta, feature: feature.filter((r) => !isHidden(r.id)), notices: kisa.notices.filter((n) => !n.pinned) };
const first = meta.days.at(-1)?.date || today;
const KIND_COLORS = ['#477cff', '#996aef', '#19b8ac', '#ff9852', '#5983a8', '#e0567a', '#c9a227', '#3fa7d6', '#7bb662', '#a8745a']; // 옆 메뉴의 관심 유형 점 색
const watch = effectiveWatchTypes(meta.config.watchTypes); // 로그인한 사람이 고른 관심 유형이 있으면 그것을 쓴다
const byID = new Map(feature.map((r) => [r.id, r]));
const daily = new Map();
const fromDate = () => dayOffset(today, 1 - Number($('#range').value));
const selectedDays = () => meta.days.filter((d) => d.date >= fromDate() && d.date <= today);
const localUpdate = fmtDateTime(meta.updatedAt);
const updateStamp = kstDay(meta.updatedAt).replaceAll('-', '.') + ' ' + localUpdate.slice(-5) + ' KST';
const saved = new Map();
mountAccount($('main .top .action'), 'btn'); // 로그인 버튼
mountAdmin($('.side .admin')); // 관리자에게만 보이는 '관리' 메뉴(왼쪽 메뉴의 KISA 보안공지 아래)

// 처음에는 메인 요약만 불러온다. 날짜별 전체 CVE는 목록을 열 때 가져온다.
async function loadDays() {
  const days = selectedDays();
  const groups = await Promise.all(
    days.map(({ date }) => {
      if (!daily.has(date)) {
        const request = loadJson('days/' + date + '.json')
          .then((records) => records.map((r) => ({ ...r, day: date })))
          .catch((err) => {
            daily.delete(date);
            throw err;
          });
        daily.set(date, request);
      }
      return daily.get(date);
    }),
  );
  return groups.flat();
}
function renderStatus() {
  $('.dates').innerHTML =
    safe(fmtLongDay(today)) +
    '<span class="sep"></span><span class="flex">' +
    icon('refresh') +
    safe(kstDay(meta.updatedAt) === today ? localUpdate.slice(-5) : localUpdate) +
    ' KST 업데이트</span>';
  $('.sources').innerHTML = items(['cve', 'kev', 'kisa'], (k) => {
    const ok = meta.sources?.[k]?.ok;
    return (
      '<span title="' +
      (ok ? '정상 수집' : '수집 실패') +
      '"><i class="dot ' +
      (ok ? '' : 'failed') +
      '"></i>' +
      (k === 'kev' ? 'CISA' : k.toUpperCase()) +
      '</span>'
    );
  });
  const { step, label, reason } = meta.threat;
  $('.level').style.color = ['#60dfbf', '#86c0ff', '#ffad72', '#ff848e'][step];
  $('.level span:first-child').textContent = label;
  $$('.signal i').forEach((el, i) => (el.style.background = i <= step ? 'currentColor' : '#ffffff35'));
  $('.hero p').textContent = reason;
  $('.official b').innerHTML = '<i class="dot"></i>' + safe(meta.kisaAlert?.label || '확인 불가');
  $('.official i').style.background = ['#60dfbf', '#86c0ff', '#ffd35c', '#ffad72', '#ff848e'][meta.kisaAlert?.step] || '#c9d4e4';
}
const paths = {
  link: 'M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7L12 5M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7L12 19',
  print: 'M6 9V3h12v6M6 17H3V9h18v8h-3M6 14h12v7H6zM17 11.5h1',
  grid: 'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
  box: 'M3 5h18v14H3Z M3 10h18 M8 10v9',
  star: 'm12 2 3 6.5 7 .9-5.2 5 1.4 7-6.2-3.5-6.2 3.5 1.4-7-5.2-5 7-.9Z',
  clock: 'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0M12 6v6l4 2',
  bell: 'M3 17h18c-2-2-2-4-2-8a7 7 0 0 0-14 0c0 4 0 6-2 8M10 21q2 2 4 0',
  mark: 'M5 4q0-1 1-1h12q1 0 1 1v17l-7-4-7 4Z',
  shield: 'M12 3 5 6v5q0 6.5 7 10 7-3.5 7-10V6ZM9 12l2 2 4-4',
  help: 'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0M9 9a3 3 0 1 1 4 2.8q-1 .4-1 2.2M12 17h.01',
  database: 'M3 6a9 3.5 0 0 0 18 0 9 3.5 0 0 0-18 0v12a9 3.5 0 0 0 18 0V6M3 12a9 3.5 0 0 0 18 0',
  menu: 'M3 6h18M3 12h18M3 18h18',
  refresh: 'M3 11a9 9 0 0 1 16-5l2 3m0-6v6h-6M21 13a9 9 0 0 1-16 5l-2-3m0 6v-6h6',
  calendar: 'M5 5h14q2 0 2 2v12q0 2-2 2H5q-2 0-2-2V7q0-2 2-2ZM3 10h18M8 3v4M16 3v4',
  file: 'M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8ZM14 2v6h6M8 12h8M8 16h6',
  search: 'M18 10.5a7.5 7.5 0 1 1-15 0 7.5 7.5 0 0 1 15 0M16 16l5 5',
  filter: 'M3 7h3m4 0h11M3 17h11m4 0h3M6 7a2 2 0 1 0 4 0 2 2 0 1 0-4 0M14 17a2 2 0 1 0 4 0 2 2 0 1 0-4 0',
  list: 'M3 5h.8M3 12h.8M3 19h.8M8 5h13M8 12h13M8 19h13',
  radar: 'M21.5 9A10 10 0 1 1 15 2.5M17.8 11A6 6 0 1 1 13 6.2M12 12l9-9M13 12a1 1 0 1 1-2 0 1 1 0 1 1 2 0',
  down: 'm6 9 6 6 6-6',
  prev: 'm15 6-6 6 6 6',
  next: 'm9 6 6 6-6 6',
  close: 'M5 5l14 14M5 19 19 5',
  sort: 'M7 4v16M3 8l4-4 4 4M17 20V4M13 16l4 4 4-4',
  chart: 'M3 4v16h18M6 15l5-6 4 3 6-8',
};
const icon = (k) => '<svg class="ic" viewBox="0 0 24 24" aria-hidden="true"><path d="' + paths[k] + '"/></svg>';
$$('[data-icon]').forEach((n) => (n.outerHTML = icon(n.dataset.icon)));
const tiers = ['전체', ...Object.values(TIER).map((t) => t.label)],
  colors = ['', '#f45061', '#ff934c', '#fac54b', '#93a9c4', '#acb6c4'];

const names = {
  home: '대시보드',
  all: '전체 취약점',
  watch: '관심 유형',
  unscored: '미평가',
  saved: '저장한 항목',
  kisa: 'KISA 보안공지',
};
const navIcons = ['grid', 'box', 'star', 'clock', 'mark', 'bell'];
const period = () => (+$('#range').value === 1 ? '오늘' : '최근 ' + $('#range').value + '일');
let view = 'home',
  mode = 'list',
  page = 1,
  featured = [],
  result = [],
  revision = 0;
// 첫 화면(주요 취약점)은 레이더가 기본이고, 거기서 마지막으로 고른 보기(목록/레이더)를 이 브라우저에 기억한다.
// 레이더는 첫 화면에만 둔다. 나머지 메뉴(전체 취약점·관심 유형·미평가·저장한 항목)는 목록만 보여 주고 목록/레이더 전환 단추도 숨긴다.
const MODE_KEY = 'cve-dash-mode';
const startMode = () => {
  if (view !== 'home') return 'list';
  try {
    return localStorage.getItem(MODE_KEY) === 'list' ? 'list' : 'radar';
  } catch {
    return 'radar';
  }
};
const keepMode = (m) => {
  if (view !== 'home') return;
  try {
    localStorage.setItem(MODE_KEY, m);
  } catch {}
};
const day = (r) => r.day || r.fa;
const fmt = (d) => d?.slice(5).replace('-', '.') || '–';
const pub = (r) => (r.p ? kstDay(r.p) : '미확인');
const count = (n) => n.toLocaleString('ko-KR');
const isWatched = (r) => isWatch(r, watch);
const items = (arr, fn) => arr.map(fn).join('');
// 글자색(--label, --fg)은 밝은/어두운 화면에서 달라지므로 CSS 변수(dashboard.css의 --label1…, --fg1…)를 가리킨다.
const tone = (t) => '--label:var(--label' + t + ');--c:' + colors[t] + ';--fg:var(--fg' + t + ');--soft:' + colors[t] + '1b';
const badge = (t) => '<span class="badge" style="' + tone(t) + '"><i class="dot"></i>' + tiers[t] + '</span>';
$('#kind').innerHTML =
  '<option value="">전체 유형</option>' + items(Object.keys(kinds), (k) => '<option value="' + k + '">' + kinds[k] + '</option>');
function terrain() {
  const el = $('#terrain'),
    ctx = el.getContext('2d');
  el.width = 900;
  el.height = 470;
  ctx.scale(2.5, 2.35);
  const ridge = (x, z) =>
    157 +
    z * 58 -
    104 * Math.exp(-Math.pow((x - 305 + z * 52) / 47, 2)) * (1 - z * 0.45) -
    29 * Math.exp(-Math.pow((x - 188 - z * 60) / 53, 2)) +
    8 * Math.sin(x * 0.037 + z * 5) -
    18 * Math.cos(x * 0.027 - z * 3);
  const fade = ctx.createLinearGradient(105, 0, 350, 0);
  fade.addColorStop(0, '#4f88ff00');
  fade.addColorStop(0.6, '#408cff95');
  fade.addColorStop(1, '#71afffcf');
  ctx.strokeStyle = fade;
  for (let j = 0; j <= 42; j++) {
    let z = j / 42;
    ctx.beginPath();
    ctx.globalAlpha = 0.9 - z * 0.68;
    ctx.lineWidth = 0.7;
    for (let x = 0; x <= 360; x += 2) ctx.lineTo(x, ridge(x, z));
    ctx.stroke();
  }
  for (let i = 0; i < 64; i++) {
    ctx.beginPath();
    ctx.globalAlpha = 0.35;
    ctx.lineWidth = 0.6;
    for (let j = 0; j <= 40; j++) {
      let z = j / 40,
        x = 120 + i * 5 - z * 50;
      ctx.lineTo(x, ridge(x, z));
    }
    ctx.stroke();
  }
  ctx.globalAlpha = 1;
  for (let [x, z, r] of [
    [300, 0.03, 3],
    [227, 0.43, 1.7],
    [338, 0.47, 1.5],
    [268, 0.22, 1.4],
    [190, 0.07, 1],
  ]) {
    let y = ridge(x, z),
      glow = ctx.createRadialGradient(x, y, 0, x, y, 8 * r);
    glow.addColorStop(0, '#6dccffff');
    glow.addColorStop(0.2, '#338dffb0');
    glow.addColorStop(1, '#035fff00');
    ctx.fillStyle = glow;
    ctx.fillRect(x - 8 * r, y - 8 * r, 16 * r, 16 * r);
    ctx.fillStyle = '#ecf7ff';
    ctx.beginPath();
    ctx.arc(x, y, r, 0, 7);
    ctx.fill();
  }
}
function trend() {
  const w = $('.chart').clientWidth;
  const totals = new Map(selectedDays().map((d) => [d.date, d.n]));
  const days = Array.from({ length: +$('#range').value }, (_, i) => {
    const date = dayOffset(fromDate(), i);
    return { date, n: totals.get(date) || 0 };
  });
  $('.num').innerHTML = count(days.reduce((sum, d) => sum + d.n, 0)) + '<small>건</small>';
  $('#span').textContent = fmt(days[0].date) + ' – ' + fmt(days.at(-1).date);
  if (!w) return;
  let max = Math.ceil(Math.max(1, ...days.map((d) => d.n)) / 300) * 300,
    base = 104,
    pts = days.map((d, i) => [40 + (w - 56) * (days.length === 1 ? 0.5 : i / (days.length - 1)), base - (d.n / max) * 82]);
  let line = 'M' + pts[0];
  pts.slice(1).forEach(([x, y], i) => {
    let [a, b] = pts[i],
      m = (x + a) / 2;
    line += ' C' + m + ' ' + b + ' ' + m + ' ' + y + ' ' + x + ' ' + y;
  });
  $('.chart').innerHTML =
    `<svg viewBox="0 0 ${w} 133" role="img" aria-label="전체 CVE 공개 건수 ${days.map((d) => fmt(d.date) + ' ' + d.n + '건').join(', ')}">
 <defs><linearGradient id="fill" x1="0" y1="0" x2="0" y2="1"><stop stop-color="#3975ff" stop-opacity=".24"/><stop offset="1" stop-color="#3975ff" stop-opacity=".015"/></linearGradient></defs>
 ${items([0, 1, 2, 3], (i) => `<path style="stroke:var(--grid)" stroke-dasharray="3 3" d="M40 ${base - (i * 82) / 3}H${w - 14}"/><text x="30" y="${base + 4 - (i * 82) / 3}" text-anchor="end">${count((max * i) / 3)}</text>`)}
 <path d="${line} L${pts.at(-1)[0]} ${base} L${pts[0][0]} ${base}Z" fill="url(#fill)"/><path d="${line}" stroke="#2b64ff" stroke-width="2.6" fill="none"/>
 ${items(
   pts,
   (
     [x, y],
     i,
   ) => `<g class="pt" tabindex="0"><text x="${x}" y="126" text-anchor="middle">${i % Math.ceil(days.length / 7) ? '' : fmt(days[i].date).replace('.', '/')}</text>
 <circle cx="${x}" cy="${y}" r="3.5" style="fill:var(--card)" stroke="#2b64ff" stroke-width="2.1"/>
 <g class="tip" transform="translate(${Math.min(x, w - 26)} ${y - 19})"><rect x="-23" width="46" height="21" y="-12" rx="5" fill="#225afa"/><text text-anchor="middle" y="3" style="fill:white;font-weight:600">${count(days[i].n)}</text></g>
 <rect x="${x - 16}" width="32" height="110" fill="transparent"/></g>`,
 )}
 </svg>`;
}
function summary() {
  const start = fromDate();
  featured = archive.feature.filter((r) => onMain(r, start)); // 고정한 것은 기간이 지나도 넣는다
  $('#period').textContent = $('#duration').textContent = period();
  let offset = 0,
    counts = [1, 2, 3, 4].map((t) => featured.filter((r) => r.tier === t).length);
  let arcs = items(counts, (n, i) => {
    let len = (n * 100) / Math.max(1, featured.length),
      start = offset;
    offset += len;
    return n
      ? `<circle r="42" cx="50" cy="50" fill="none" stroke="${colors[i + 1]}" stroke-width="12" pathLength="100" stroke-dasharray="${Math.max(0.1, len - 0.65)} 100" stroke-dashoffset="-${start}"/>`
      : '';
  });
  $('.stats').innerHTML =
    `<div class="donut"><svg viewBox="0 0 100 100">${arcs}</svg><button data-tier="0"><span class="sub">전체</span><b>${featured.length}</b></button></div><div class="legend">${items(counts, (n, i) => `<button data-tier="${i + 1}" style="${tone(i + 1)}"><i class="dot"></i>${tiers[i + 1]}<b>${n}</b></button>`)}</div>`;
  $('.quick').innerHTML = items(
    counts,
    (n, i) =>
      `<button data-tier="${i + 1}" style="${tone(i + 1)}"><span class="flex"><i class="dot"></i>${tiers[i + 1]}</span><b>${n}</b></button>`,
  );
  trend();
  nav();
}
function nav() {
  $('.nav').innerHTML = items(
    Object.keys(names),
    (v, i) =>
      `<button data-view="${v}" class="${view === v ? 'sel' : ''}">${icon(navIcons[i])}${names[v]}${v === 'saved' && saved.size ? '<small>' + saved.size + '</small>' : ''}</button>`,
  );
  $('.links').innerHTML =
    '<h3>관심 유형별 현황</h3>' +
    items(
      watch,
      (k, i) =>
        `<button data-kind="${k}" class="${view === 'home' && $('#kind').value === k ? 'sel' : ''}"><i class="dot" style="--c:${KIND_COLORS[i % KIND_COLORS.length]}"></i>${kinds[k]}<small>${featured.filter((r) => r.ty.includes(k)).length}</small></button>`,
    );
}
const logo = (r) => {
  let v = product(r).toLowerCase(),
    s = '';
  if (v.startsWith('vite'))
    s =
      '<path fill="#8358fc" d="M1 5 16 8 31 5 16 31Z"/><path fill="#41bcff" d="M1 5 16 8 12 24Z"/><path fill="#ffcb22" d="m14 3 10-2-5 12 4-1-10 15 2-10-5 1z"/>';
  if (v.includes('.net'))
    s =
      '<rect width="32" height="32" rx="7" fill="#5524cb"/><text fill="white" x="16" y="20" text-anchor="middle" font-size="12" font-weight="600">.NET</text>';
  else if (v.startsWith('microsoft'))
    s = items(
      ['#f25125', '#7fba00', '#00a4ef', '#ffb900'],
      (c, i) => `<rect x="${2 + (i % 2) * 15}" y="${2 + Math.floor(i / 2) * 15}" width="13" height="13" fill="${c}"/>`,
    );
  if (v.startsWith('fortinet'))
    s = items(
      [0, 1, 2, 3, 5, 6, 7, 8],
      (i) => `<rect x="${1 + (i % 3) * 10.5}" y="${6 + Math.floor(i / 3) * 7}" rx="1" width="9" height="5.8" fill="#e62932"/>`,
    );
  if (v.startsWith('f5 '))
    s =
      '<circle cx="16" cy="16" r="15" fill="#e32839"/><text fill="white" font-family="serif" font-weight="bold" font-size="24" x="6" y="24">f5</text>';
  if (v.startsWith('jetbrains'))
    s =
      '<path fill="#f72d75" d="m0 12 13-12 17 5 2 19-12 8-17-3z"/><path fill="#ffab19" d="M0 12 13 0l10 25-20 4z"/><path fill="#8652ff" d="M11 11 30 5l2 19-12 8z"/><path d="M5 5h22v22H5z"/><path stroke="white" stroke-width="2" d="M8 23h9"/><text fill="white" x="8" y="17" font-size="11" font-weight="800">JB</text>';
  if (!s)
    s = `<rect x="1" y="1" width="30" height="30" rx="8" fill="#edf2fc"/><text x="16" y="21" text-anchor="middle" font-size="15" fill="#516ca2" font-weight="700">${safe((v[0] || 'C').toUpperCase())}</text>`;
  return '<span class="mark"><svg viewBox="0 0 32 32" aria-hidden="true">' + s + '</svg></span>';
};

const src = (r) => [...(r.kev || r.e === 'active' ? ['CISA'] : []), ...(r.kisa?.length ? ['KISA'] : [])];
function row(r) {
  let t = r.tier,
    types = (r.ty || []).map((k) => kinds[k]),
    sources = src(r);
  return `<div class="line row" data-id="${r.id}" style="${tone(t)}">
 ${badge(t)}
 <button class="desc" title="${safe(title(r))}">${logo(r)}<span class="copy"><strong>${safe(title(r).replaceAll(String.fromCharCode(96), ''))}</strong><span class="code">${r.id}${fresh(r) ? '<span class="fresh">NEW</span>' : ''}</span></span></button>
 <span class="score">${score(r)}</span>
 <span class="tag" title="${types.join(', ')}">${types[0] || '미분류'}${types.length > 1 ? ' +' + (types.length - 1) : ''}</span>
 <span class="source">${items(sources.length ? sources : ['CVE'], (s) => '<span>' + s + '</span>')}</span>
 <time class="date" title="${day(r)}">${fmt(day(r))}</time>
 <button aria-label="${r.id} 저장" class="bookmark ${saved.has(r.id) ? 'saved' : ''}" aria-pressed="${saved.has(r.id)}" data-save="${r.id}">${icon('mark')}</button></div>`;
}
// 기존 목록에서 넘어온 복수 선택도 필터에서 확인하고 해제할 수 있다.
const extraFilters = new Map();
function restoreSelection(selector, selected, labels) {
  const el = $(selector);
  if (!selected.length || !selected.every((k) => Object.hasOwn(labels, k))) return;
  const value = selected.join(',');
  if (selected.length > 1) el.add(new Option(selected.map((k) => labels[k]).join(' · '), value));
  el.value = value;
}
async function render() {
  const current = ++revision;
  let grade = $('#grade').value,
    kind = $('#kind').value,
    query = $('#query').value.trim().toLowerCase(),
    sort = $('#sort').value;
  let notice = view === 'kisa',
    main = view === 'home';
  const grades = grade === '0' ? [] : grade.split(',').map(Number);
  const types = kind ? kind.split(',') : [];
  const words = query.split(/\s+/).filter(Boolean);
  $('.cards').hidden = view !== 'home';
  $('.top [data-act=trend]').hidden = view !== 'home';
  $('h1').textContent = view === 'home' ? '오늘의 보안 현황' : names[view];
  $('#caption').textContent = view === 'home' ? '주요 취약점' : view === 'kisa' ? '보안공지 목록' : '취약점 목록';
  $('.filterbox').hidden = notice;
  $('.tabs').hidden = !main; // 목록/레이더 전환은 첫 화면에만
  if (main) renderPins(archive.feature, detail); // '관리자 고정' 묶음도 첫 화면에만
  else hidePins();
  if (!main) mode = 'list';
  $('#query').placeholder = notice ? '공지 제목, CVE 번호 검색' : 'CVE 번호, 제품명 검색';
  $$('.tabs button').forEach((b) => {
    b.classList.toggle('active', b.dataset.mode === mode);
    b.setAttribute('aria-pressed', String(b.dataset.mode === mode));
  });
  $$('.legend button,.quick button').forEach((b) => b.classList.toggle('active', grades.includes(+b.dataset.tier)));
  let filters = [
    grades.length && view !== 'unscored' && ['grade', $('#grade').selectedOptions[0].text],
    kind && ['kind', $('#kind').selectedOptions[0].text],
    ...extraFilters,
    sort !== 'priority' && ['sort', $('#sort').selectedOptions[0].text],
  ].filter(Boolean);
  $('.filters').hidden = !filters.length;
  $('.filters').innerHTML = items(filters, ([k, v]) => `<button data-clear="${k}" class="chip">${v}${icon('close')}</button>`);
  const from = fromDate();
  let base = featured;
  if (view === 'saved') base = [...saved.values()].filter((r) => day(r) >= from);
  if (['all', 'watch', 'unscored'].includes(view)) {
    $('#results').innerHTML = '<div class="empty">불러오는 중…</div>';
    $('.count').textContent = '…';
    try {
      base = await loadDays();
    } catch {
      if (current === revision)
        $('#results').innerHTML =
          '<div class="empty">목록을 불러오지 못했습니다.<br><button class="btn" data-act="retry">다시 시도</button></div>';
      return;
    }
    if (current !== revision) return;
  }
  result = notice
    ? archive.notices.filter((n) => n.date >= from && (n.title + n.cves.join(' ')).toLowerCase().includes(query))
    : base.filter(
        (r) =>
          (!(view === 'watch' || extraFilters.has('watch')) || isWatched(r)) &&
          (!extraFilters.has('covered') || r.f) &&
          (view !== 'unscored' || r.tier === 5) &&
          (!grades.length || grades.includes(r.tier)) &&
          (!types.length || types.some((t) => r.ty.includes(t))) &&
          (!query ||
            words.every((w) =>
              [r.id, product(r), title(r), r.d, r.t, ...(r.pr || []).flat()].join(' ').toLowerCase().includes(w),
            )),
      );
  const priority = (a, b) =>
    a.tier - b.tier ||
    fresh(b) - fresh(a) ||
    isWatched(b) - isWatched(a) ||
    (b.s ?? -1) - (a.s ?? -1) ||
    a.id.localeCompare(b.id);
  if (!notice)
    result.sort(
      (a, b) =>
        (sort === 'score' ? (b.s ?? -1) - (a.s ?? -1) : sort === 'latest' ? day(b).localeCompare(day(a)) : 0) || priority(a, b),
    );
  $('.count').textContent = count(result.length);
  const out = $('#results'),
    n = Math.ceil(result.length / 10);
  page = Math.min(page, n || 1);
  let start = (page - 1) * 10,
    rows = result.slice(start, start + 10);
  if (!result.length) {
    out.innerHTML = `<div class="empty">${view === 'saved' && !saved.size ? '목록에서 북마크를 눌러 취약점을 저장하세요.' : '조건에 맞는 항목이 없습니다.'}<br><button class="btn" data-act="reset">조건 초기화</button></div>`;
    return;
  }
  if (main && mode === 'radar') {
    radar(out, result);
    return;
  }
  out.innerHTML =
    (notice
      ? items(
          rows,
          (r) =>
            `<button class="notice spread" data-notice="${r.id}">${safe(r.title)}<span class="sub">${fmt(r.date)} · CVE ${r.cves.length}건</span></button>`,
        )
      : `<div class="line head"><button data-sort="priority">등급 ${icon('sort')}</button><span>취약점 정보</span><button data-sort="score">CVSS ${icon('sort')}</button><span>공격 유형</span><span class="src">출처</span><button data-sort="latest">${main ? '등록일' : '날짜'} ${icon('sort')}</button><span></span></div>` +
        items(rows, row)) +
    `<div class="bottom"><span>전체 ${count(result.length)}건 중 ${start + 1}–${start + rows.length}건</span><div class="pages"><button data-page="${page - 1}" aria-label="이전" ${page === 1 ? 'disabled' : ''}>${icon('prev')}</button>${items(
      Array.from({ length: Math.min(5, n) }, (_, i) => Math.max(1, Math.min(n - 4, page - 2)) + i),
      (i) => `<button class="${page === i ? 'active' : ''}" data-page="${i}">${i}</button>`,
    )}<button data-page="${page + 1}" aria-label="다음" ${page === n ? 'disabled' : ''}>${icon('next')}</button></div></div>`;
}
// 레이더: 고리 = 등급(중심이 긴급), 방향 = 분류(OS·웹서버·DB·네트워크·하드웨어·기타).
// 분류와 자리 계산은 상황판과 같은 radar.js를 쓴다. 오른쪽 표는 같은 내용을 숫자로 보여 준다.
let radarShape = '';
const radarFit = (out) => {
  const split = out.clientWidth >= 980;
  return { split, compact: (split ? out.clientWidth - 440 : out.clientWidth - 32) < 520 };
};
function radar(out, rows) {
  const { split, compact } = radarFit(out);
  radarShape = split + '/' + compact;
  const rings = rows.some((r) => r.tier === 5) ? 5 : 4,
    list = Array.from({ length: rings }, (_, i) => i + 1),
    many = rows.length > 400,
    scale = rows.length <= 150 ? 1 : many ? (rows.length <= 1500 ? 0.5 : 0.34) : 0.8,
    base = compact ? COMPACT : WIDE;
  const L = layoutRadar(rows, { ...base, dot: base.dot * scale, rings });
  const { cx, cy, R, font } = L,
    n = (v) => v.toFixed(1),
    pt = (rr, a) => n(cx + rr * Math.cos(a)) + ' ' + n(cy + rr * Math.sin(a)),
    edge = R[rings],
    band = edge + 10,
    arc = (rr, a0, a1) => `A ${rr} ${rr} 0 ${a1 - a0 > Math.PI ? 1 : 0} 1 ${pt(rr, a1)}`;
  const table = countTable(rows, rings),
    sum = list.map((t) => table.reduce((a, row) => a + row.t[t - 1], 0));
  const ring = items(
    [...list].reverse(),
    (t) =>
      `<circle cx="${cx}" cy="${cy}" r="${n(R[t])}" fill="${colors[t]}" fill-opacity="${t === 1 ? 0.16 : 0.05}" style="stroke:${t === 1 ? colors[1] : 'var(--ring)'}" stroke-width="${t === 1 ? 1.5 : 1.2}"/>`,
  );
  const wedges = items(
    L.start,
    (a, i) => `<path class="rd-wedge" data-cat="${i}" d="M ${cx} ${cy} L ${pt(edge, a)} ${arc(edge, a, a + L.span[i])} Z"/>`,
  );
  const lines = items(L.edges, (e) => {
    const from = pt(R[1], e.a).split(' '),
      to = pt(edge + (e.major ? 16 : 0), e.a).split(' ');
    return `<line x1="${from[0]}" y1="${from[1]}" x2="${to[0]}" y2="${to[1]}" style="stroke:var(--ring)" stroke-width="${e.major ? 1.6 : 1.2}"${e.major ? '' : ' stroke-dasharray="3 6"'}/>`;
  });
  const bands = items(
    L.bands,
    (b) =>
      `<path d="M ${pt(band, b.a0)} ${arc(band, b.a0, b.a1)}" fill="none" stroke-linecap="round" stroke-width="5" style="stroke:var(${b.name === '기타' ? '--ring' : '--blue'})"/>`,
  );
  const ringLabels = items(
    list,
    (t) =>
      `<text class="rd-ring" x="${cx}" y="${n(cy - R[t] + font * 0.9)}" text-anchor="middle" font-size="${n(font * (compact ? 0.8 : 0.74))}" style="fill:var(--label${t})">${tiers[t]} ${count(sum[t - 1])}</text>`,
  );
  const labels = items(
    L.labels,
    (l) =>
      `<text class="rd-name${l.count ? '' : ' zero'}" x="${n(l.x)}" y="${n(l.y)}" text-anchor="middle" font-size="${font}"><tspan font-weight="700">${safe(l.name)}</tspan><tspan class="s" x="${n(l.x)}" y="${n(l.y2)}" font-size="${n(L.f2)}">${safe(l.second)}</tspan></text>`,
  );
  // 위험한 점이 위에 오도록 낮은 등급부터 그린다. 고리가 둘린 점은 최근 24시간 안에 새로 들어온 것.
  const dots = items(
    [...L.dots].sort((a, b) => b.r.tier - a.r.tier),
    ({ r, x, y, size, cat }) => {
      const t = r.tier,
        at = `cx="${n(x)}" cy="${n(y)}"`;
      if (many)
        return `<circle class="rd-dot" data-id="${r.id}" data-cat="${cat}" ${at} r="${n(t === 1 ? Math.max(size, 4.2) : size)}" fill="${colors[t]}"/>`;
      const halo = t === 1 ? `<circle ${at} r="${n(size + 7)}" fill="${colors[1]}" fill-opacity=".2"/>` : '';
      const isNew = !fresh(r)
        ? ''
        : `<circle class="${t === 1 ? 'rd-pulse' : ''}" ${at} r="${n(size + (t === 1 ? 9 : 5))}" fill="none" stroke="${colors[t]}" stroke-width="2"/>`;
      return `<g class="rd-dot" data-id="${r.id}" data-cat="${cat}" tabindex="0" role="button" aria-label="${r.id} ${tiers[t]} ${safe(title(r))}">${halo}${isNew}<circle class="core" ${at} r="${n(size)}" fill="${colors[t]}" style="stroke:var(--card)" stroke-width="1.5"/><circle ${at} r="${n(Math.max(size + 5, 13))}" fill="transparent"/></g>`;
    },
  );
  const brief = L.labels
    .filter((l) => l.count)
    .map((l) => l.name + ' ' + l.count + '건')
    .join(', ');
  const cell = (v, t) => `<td${v ? ` style="color:var(--label${t})"` : ' class="z"'}>${count(v)}</td>`;
  out.innerHTML = `<div id="radar" class="${split ? 'split' : ''}${rings === 5 ? ' five' : ''}">
<div class="rd-chart"><svg class="${compact ? 'compact' : ''}" viewBox="0 0 ${L.W} ${L.H}" role="group" aria-label="분류와 등급별 취약점 분포. ${brief}. 같은 내용이 옆의 표에 있습니다.">${ring}${wedges}${lines}${bands}${dots}${ringLabels}${labels}</svg><div class="rd-tip" role="status"></div></div>
<div class="rd-side"><div class="spread"><h3>분류별 현황</h3><span class="sub">중심에 가까울수록 위험</span></div>
<div class="rd-scroll"><table class="rd-table"><thead><tr><th scope="col">분류</th>${items(list, (t) => `<th scope="col" style="color:var(--label${t})">${tiers[t]}</th>`)}<th scope="col">합계</th></tr></thead>
<tbody>${items(
    table,
    (row, i) =>
      `<tr><th scope="row"><button type="button" data-cat="${i}" aria-pressed="false" title="${safe(row.name)}만 강조">${safe(row.name)}${row.group !== row.name ? `<small>${safe(row.group)}</small>` : ''}</button></th>${items(row.t, (v, j) => cell(v, j + 1))}<td class="sum">${count(row.n)}</td></tr>`,
  )}</tbody>
<tfoot><tr><th scope="row">합계</th>${items(sum, (v) => `<td>${count(v)}</td>`)}<td class="sum">${count(rows.length)}</td></tr></tfoot></table></div></div></div>`;

  // 점에 마우스를 올리거나 키보드로 옮겨 가면 작은 설명 상자를 띄운다.
  const byRow = new Map(rows.map((r) => [r.id, r])),
    box = $('.rd-chart', out),
    tip = $('.rd-tip', out);
  const show = (dot, x, y) => {
    const r = byRow.get(dot.dataset.id);
    tip.innerHTML = `<div class="flex">${badge(r.tier)}<span class="sub">${r.id} · CVSS ${score(r)}</span></div><b>${safe(title(r).replaceAll(String.fromCharCode(96), ''))}</b><span class="sub">${safe(product(r))}</span>`;
    tip.style.display = 'block';
    tip.style.left = Math.max(0, Math.min(x + 14, box.clientWidth - tip.offsetWidth)) + 'px';
    tip.style.top = (y + 18 + tip.offsetHeight > box.clientHeight ? y - tip.offsetHeight - 12 : y + 18) + 'px';
  };
  const hide = () => (tip.style.display = 'none');
  box.onpointermove = (e) => {
    const dot = e.target.closest('.rd-dot'),
      rect = box.getBoundingClientRect();
    dot ? show(dot, e.clientX - rect.left, e.clientY - rect.top) : hide();
  };
  box.onpointerleave = hide;
  box.addEventListener('focusin', (e) => {
    const dot = e.target.closest('.rd-dot');
    if (!dot) return;
    const a = dot.getBoundingClientRect(),
      rect = box.getBoundingClientRect();
    show(dot, a.left + a.width / 2 - rect.left, a.top + a.height / 2 - rect.top);
  });
  box.addEventListener('focusout', hide);
}
// 표에서 분류를 누르면 그 방향만 남기고 나머지 점을 흐리게 한다. 다시 누르면 풀린다.
function spotlight(i) {
  const root = $('#radar'),
    on = root.dataset.spot === i ? '' : i;
  root.dataset.spot = on;
  $$('#radar .rd-dot').forEach((el) => el.classList.toggle('off', on !== '' && el.dataset.cat !== on));
  $$('#radar .rd-wedge').forEach((el) => el.classList.toggle('on', el.dataset.cat === on));
  $$('#radar [data-cat][aria-pressed]').forEach((el) => el.setAttribute('aria-pressed', String(el.dataset.cat === on)));
}
function modal(label, html) {
  const m = $('#modal');
  m.innerHTML =
    `<div class="spread"><strong>${label}</strong><button class="close" aria-label="닫기" data-act="close">${icon('close')}</button></div>` +
    html;
  m.showModal();
  m.scrollTop = 0;
}
function detail(id) {
  let r = ($('#brief').hidden ? result : reportRows).find((r) => r.id === id) || byID.get(id);
  if (!r) return;

  modal(
    id,
    `<h2>${safe(title(r))}</h2><div class="flex">${badge(r.tier)} <b>CVSS ${score(r)}</b>${checkerFor(r)}</div><div class="facts"><span>공개일</span><b>${pub(r)}</b><span>제품</span><b>${safe(product(r) || '정보 없음')}</b><span>공격 유형</span><b>${r.ty.map((k) => kinds[k]).join(', ') || '미분류'}</b><span>출처</span><b>${src(r).join(' · ') || 'CVE'}</b>${r.ta ? `<span>등급 조정</span><b>관리자 지정 (자동 판정: ${tiers[r.ta]})</b>` : r.tier === 1 ? '<span>긴급 사유</span><b>실제 악용 확인</b>' : ''}</div>${noteOf(id) ? `<p class="site-memo"><b>관리자 메모</b>${safe(noteOf(id))}</p>` : ''}<p>${safe(bodyText(r) || '상세 설명이 없습니다.')}</p><div class="action"><a href="https://www.cve.org/CVERecord?id=${encodeURIComponent(id)}" target="_blank" rel="noopener">CVE 원문 ↗</a><button class="btn" data-save="${id}">${icon('mark')}${saved.has(id) ? '저장 취소' : '저장'}</button>${seenButton(id)}<button class="btn primary" data-act="close">확인</button></div>`,
  );
}

const reportTypes = (r) => r.ty.map((k) => kinds[k]).join(', ') || '미분류';
const reportProduct = (r) => (product(r) === 'vitejs vite' ? 'Vite' : product(r) || '정보 없음');
const headline = (r) => `<button data-id="${r.id}">${safe(title(r).replaceAll(String.fromCharCode(96), ''))}</button>`;
const reportIssue = (r) =>
  `<div class="bmeta">${badge(r.tier)}${r.tier === 1 ? '<strong>실제 악용 확인</strong>' : ''}<span>${r.id}</span><span>CVSS ${score(r)}</span></div>`;

let reportRows = [],
  currentDay = today;
function showReport(date) {
  currentDay = date;
  document.title = '취약점 일일 브리핑 · ' + date;
  reportRows = archive.feature
    .filter((r) => r.fa === date && r.tier <= 4)
    .sort((a, b) => a.tier - b.tier || (b.s ?? 0) - (a.s ?? 0) || a.id.localeCompare(b.id));
  const notices = archive.notices.filter((n) => n.date === date);
  const [lead, ...other] = reportRows,
    more = other.slice(2, 12);
  const total = archive.days.find((d) => d.date === date)?.n;
  const go = (n, k, label) =>
    (n === 1 ? date >= today : date <= first)
      ? `<span class="off btn" aria-disabled="true" aria-label="${label}">${icon(k)}</span>`
      : `<a class="btn" href="${reportLink(dayOffset(date, n))}" title="${label}" aria-label="${label}">${icon(k)}</a>`;
  const totals = `<section><h2 class="bheading">숫자로 보는 하루</h2>${items(
    [
      ['실제 악용 확인', (r) => r.tier === 1],
      ['관심 유형', isWatched],
      ['공격코드 공개', (r) => r.e === 'poc'],
    ],
    ([k, f]) => `<div class="bstat">${k}<b>${reportRows.filter(f).length}건</b></div>`,
  )}</section>`;
  const announcements = `<section><h2 class="bheading">KISA 보안공지<small>${notices.length}건</small></h2>${items(notices, (n) => `<div class="bnotice"><a target="_blank" rel="noopener noreferrer" href="https://www.boho.or.kr/kr/bbs/view.do?bbsId=B0000133&amp;menuNo=205020&amp;nttId=${encodeURIComponent(n.id)}">${n.special ? '[특별] ' : ''}${safe(n.title)} ↗</a>${n.cves.length ? '<small>CVE ' + count(n.cves.length) + '건</small>' : ''}</div>`) || '<p class="bnote">이날 등록된 보안공지가 없습니다.</p>'}</section>`;
  const next = `<section><h2 class="bheading">이어서 볼 취약점<small>${more.length}건</small></h2>${items(more, (r) => `<div class="bmore">${badge(r.tier)}<b>${score(r)}</b>${headline(r)}</div>`)}${reportRows.length > 13 ? '<p class="bnote">나머지 ' + (reportRows.length - 13) + '건은 아래 전체 목록에서 확인할 수 있습니다.</p>' : ''}</section>`;
  const logo = $('.side .brand').innerHTML;
  $('#brief').innerHTML = `<header class="bbar"><div class="spread">
 <div class="flex"><a class="brand" href="${homeLink}">${logo}</a><a class="home flex" href="${homeLink}">${icon('prev')}대시보드</a></div>
 <div class="action"><button class="btn design-switch" data-act="design" title="기존 디자인으로 보기">디자인 변경</button><button class="btn theme-switch" type="button" data-act="theme"></button><button class="btn" data-act="copy-report">${icon('link')}<span aria-live="polite">링크 복사</span></button><button class="btn primary" data-act="print">${icon('print')}인쇄 · PDF 저장</button></div>
 </div></header>
 <article class="paper">
 <input class="bcopyfield" readonly hidden aria-label="보고서 주소">
 <div class="spread bmast"><div><h1 tabindex="-1">취약점 일일 브리핑</h1><p>CVE · CISA KEV · KISA 보안공지 종합</p></div>
 <div class="flex bdate">${go(-1, 'prev', '전날')}<label class="flex picker">${icon('calendar')}${fmtLongDay(date)}<input type="date" aria-label="보고서 날짜" value="${date}" min="${first}" max="${today}"></label>${go(1, 'next', '다음 날')}</div></div>
 <div class="bstrip"><span>주요 취약점 <b>${reportRows.length}건</b></span>
 ${items([1, 2, 3, 4], (t) => `<span><i class="dot" style="--c:${colors[t]}"></i>${tiers[t]} <b>${reportRows.filter((r) => r.tier === t).length}</b></span>`)}
 <span>전체 CVE <b>${total == null ? '집계 없음' : count(total) + '건'}</b></span></div>
 ${date === today ? `<div class="balert"><strong>오늘의 위협 수준　<b>${safe(archive.threat.label)}</b></strong>${safe(archive.threat.reason)}<span>KISA 공식 경보　<b>${safe(archive.kisaAlert?.label || '미확인')}</b></span></div>` : ''}
 ${
   lead
     ? `<div class="bnews"><article>${reportIssue(lead)}<h2>${headline(lead)}</h2>
 <p>${safe(bodyText(lead).slice(0, 320))}${bodyText(lead).length > 320 ? '…' : ''}</p>
 <dl><div><dt>영향 제품</dt><dd>${safe(reportProduct(lead))}</dd></div><div><dt>공격 유형</dt><dd>${reportTypes(lead)}</dd></div><div><dt>공개일</dt><dd>${lead.p ? pub(lead) : '미확인'}</dd></div></dl></article>
 <aside>${items(other.slice(0, 2), (r) => `<article>${reportIssue(r)}<h3>${headline(r)}</h3><p>${safe(bodyText(r))}</p></article>`) || totals + announcements}</aside></div>`
     : '<p class="bnone">이날 KISA 또는 CISA가 새로 다룬 주요 취약점이 없습니다.</p>'
 }
 ${!lead || other.length ? `<div class="bcols ${more.length ? '' : 'only'}">${more.length ? next : ''}${announcements}${totals}</div>` : ''}
 ${
   lead
     ? `<h2 class="bheading">주요 취약점 전체 목록<small>${reportRows.length}건</small></h2>
 <table class="btable" aria-label="주요 취약점 전체 목록"><thead><tr>${items(['등급', 'CVE', '제목', '제품', 'CVSS', '공격 유형'], (h) => '<th scope="col">' + h + '</th>')}</tr></thead>
 <tbody>${items(reportRows, (r) => `<tr><td>${badge(r.tier)}</td><td>${r.id}</td><td>${headline(r)}</td><td>${safe(reportProduct(r))}</td><td><b>${score(r)}</b></td><td>${reportTypes(r)}</td></tr>`)}</tbody></table>`
     : ''
 }
 <div class="bfoot">주요 취약점은 이날 KISA 또는 CISA가 다룬 항목이며, 전체 CVE는 이날 공개된 건수입니다.<br>등급 기준　긴급 · 실제 악용 확인　 높음 · CVSS 9.0 이상 또는 7.0 이상이면서 공격코드 공개　 주의 · CVSS 7.0 이상 또는 4.0 이상이면서 공격코드 공개　 보통 · 그 외 평가 항목<br>자료 갱신　${safe(updateStamp)}</div>
 </article><footer>취약점 상황판 · 일일 보고서</footer>`;
  mountAccount($('#brief .bbar .action'), 'btn', true); // 로그인 버튼. 이 화면에는 왼쪽 메뉴가 없어 '관리'도 여기 둔다.
  $('.bdate input').onchange = (e) => {
    const v = e.target.value;
    if (v >= first && v <= today) location.href = reportLink(v);
    else e.target.value = date;
  };
}

async function copyReport(b) {
  const field = $('.bcopyfield'),
    label = b.querySelector('span');
  const link = new URL(reportLink(currentDay), location.href).href;
  try {
    await navigator.clipboard.writeText(link);
    label.textContent = '복사됨';
  } catch {
    field.hidden = false;
    field.value = link;
    field.focus();
    field.select();
    label.textContent = '주소 선택됨';
  }
  setTimeout(() => (label.textContent = '링크 복사'), 2300);
}

function reset() {
  extraFilters.clear();
  $('#query').value = '';
  $('#grade').value = 0;
  $('#kind').value = '';
  $('#sort').value = 'priority';
  page = 1;
}
function popup(show) {
  $('#filters').hidden = !show;
  $('[data-act=filters]').setAttribute('aria-expanded', show);
}
document.addEventListener('click', (e) => {
  let b = e.target.closest('button,[data-id],[data-act]');
  if (!e.target.closest('.filterbox')) popup(false);
  if (!b) return;
  const d = b.dataset;
  if (d.act === 'menu') return $('.side').classList.toggle('open');
  if (d.act === 'guide')
    return modal(
      '등급 기준 안내',
      '<h2>위험 등급은 어떻게 정하나요?</h2>' +
        items(
          tiers.slice(1),
          (t, i) =>
            '<h3>' +
            badge(i + 1) +
            '</h3><p>' +
            [
              'CISA가 실제 악용을 확인한 취약점',
              'CVSS 9.0 이상 또는 7.0 이상이면서 공격코드 공개',
              'CVSS 7.0 이상 또는 4.0 이상이면서 공격코드 공개',
              '그 외 점수가 있는 취약점',
              'CVSS 점수가 아직 없는 취약점',
            ][i] +
            '</p>',
        ) +
        '<h3>주요 취약점</h3><p>KISA 또는 CISA가 다룬 취약점 중 평가가 끝난 항목입니다. 등록일은 주요 목록에 포함된 날입니다. 북마크는 페이지를 떠나거나 새로고침할 때 초기화됩니다.</p>',
    );
  if (d.act === 'close') return $('#modal').close();
  if (d.act === 'design') return switchDesign();
  if (d.act === 'theme') return window.cveTheme?.toggle();
  if (d.act === 'report') return;
  if (d.act === 'copy-report') return copyReport(b);
  if (d.act === 'print') return window.print();
  if (d.act === 'trend') {
    $('.trend').classList.toggle('reveal');
    trend();
    return;
  }
  if (d.cat && b.closest('.rd-table')) return spotlight(d.cat);
  if (d.act === 'filters') return popup($('#filters').hidden);
  if (d.act === 'apply') return popup(false);
  if (d.act === 'reset') {
    reset();
    popup(false);
    if (!result.length) {
      $('#range').value = '7';
      summary();
    }
  }
  if (d.save) {
    const record = (isReport ? reportRows : result).find((r) => r.id === d.save) || byID.get(d.save);
    if (!record) return;
    saved.has(d.save) ? saved.delete(d.save) : saved.set(d.save, record);
    if ($('#modal').open) detail(d.save);
    if (!isReport) {
      render();
      nav();
    }
    return;
  }
  if (d.notice) {
    let n = archive.notices.find((n) => n.id == d.notice);
    return modal(
      'KISA 보안공지',
      `<h2>${safe(n.title)}</h2><p>${n.date} · 관련 CVE ${n.cves.length}건</p><h3>관련 취약점</h3><p>${safe(n.cves.join(', ') || '등록된 CVE가 없습니다.')}</p><a href="https://www.boho.or.kr/kr/bbs/view.do?bbsId=B0000133&amp;menuNo=205020&amp;nttId=${encodeURIComponent(n.id)}" rel="noopener" target="_blank">KISA 공지 원문 ↗</a>`,
    );
  }
  if (d.view || d.kind) {
    reset();
    view = d.view || 'home';
    mode = startMode();
    $('.side').classList.remove('open');
    if (d.kind) $('#kind').value = d.kind;
    $('#grade').parentElement.hidden = view === 'unscored';
    window.scrollTo(0, 0);
  }
  if (d.tier) {
    resetTier(+d.tier);
  }
  if (d.mode) keepMode((mode = d.mode));
  if (d.clear && !extraFilters.delete(d.clear)) $('#' + d.clear).selectedIndex = 0;
  if (d.sort) $('#sort').value = d.sort;
  const id = b.closest('[data-id]')?.dataset.id;
  if (id) return detail(id);
  if (d.page) page = +d.page;
  else page = 1;
  render();
  nav();
  trend();
  if (d.page) $('.table').scrollIntoView({ block: 'start' });
});
function resetTier(t) {
  $('#grade').value = +$('#grade').value === t ? 0 : t;
}
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    popup(false);
    if (!$('#modal').open) $('.side').classList.remove('open');
  }
  if ((e.key === 'Enter' || e.key === ' ') && e.target.matches('#radar .rd-dot')) {
    e.preventDefault();
    detail(e.target.dataset.id);
  }
});
$('#modal').onclick = (e) => {
  if (
    e.target === $('#modal') &&
    (e.offsetX < 0 || e.offsetY < 0 || e.offsetX > e.target.clientWidth || e.offsetY > e.target.clientHeight)
  )
    e.target.close();
};
$('#range').onchange = () => {
  page = 1;
  summary();
  render();
};
$('#query').oninput = () => {
  page = 1;
  render();
};
$$('#filters select').forEach(
  (el) =>
    (el.onchange = () => {
      page = 1;
      render();
      nav();
    }),
);
window.addEventListener('resize', trend);
// 레이더는 자리 너비에 따라 배치(옆에 표 / 아래에 표, 넓은 그림 / 좁은 그림)가 달라지므로, 바뀔 때만 다시 그린다.
window.addEventListener('resize', () => {
  const out = $('#results');
  if (mode !== 'radar' || !$('#radar')) return;
  const { split, compact } = radarFit(out);
  if (split + '/' + compact !== radarShape) render();
});
function switchDesign() {
  if (isReport) return location.assign(fallback);
  const q = new URLSearchParams();
  const list = ['all', 'watch', 'unscored'].includes(view);
  if (list) {
    q.set('view', view);
    q.set('days', $('#range').value);
    if (view !== 'unscored') q.set('tier', $('#grade').value !== '0' ? $('#grade').value : '1,2,3,4,5');
    if ($('#query').value) q.set('q', $('#query').value);
    if ($('#sort').value !== 'priority') q.set('sort', $('#sort').value === 'latest' ? 'new' : 'score');
  }
  if ($('#kind').value) q.set('type', $('#kind').value);
  for (const key of extraFilters.keys()) q.set(key, '1');
  location.assign((list ? 'list.html' : 'board.html') + (q.size ? '?' + q : ''));
}
function setup() {
  $('#loading').hidden = true;
  if (isReport) {
    $('#brief').hidden = false;
    showReport(displayDay);
    return;
  }
  $('main').hidden = false;
  $('.side').hidden = false;
  $('[data-act=report]').href = reportLink(today);
  const chosen = params.get('view');
  if (Object.hasOwn(names, chosen)) view = chosen;
  const range = $('#range');
  const periodDays = Number(params.get('days')) || meta.config.featuredWindowDays;
  if ([1, 3, 7, 14, 30, 90, meta.config.featuredWindowDays].includes(periodDays)) {
    if (![...range.options].some((o) => Number(o.value) === periodDays))
      range.add(new Option('최근 ' + periodDays + '일', String(periodDays)));
    range.value = periodDays;
  }
  $('#query').value = params.get('q') || '';
  if (view === 'watch' && params.get('watch') === '0') view = 'all';
  mode = startMode();
  if (view !== 'watch' && params.get('watch') === '1') extraFilters.set('watch', '관심 유형');
  if (params.get('covered') === '1') extraFilters.set('covered', 'KISA·CISA');
  if (params.get('type')) restoreSelection('#kind', params.get('type').split(','), kinds);
  if (params.get('tier') && params.get('tier') !== '1,2,3,4,5')
    restoreSelection(
      '#grade',
      params
        .get('tier')
        .split(',')
        .filter((t) => /^[1-5]$/.test(t)),
      tiers,
    );
  $('#grade').parentElement.hidden = view === 'unscored';
  if (params.get('sort') === 'new') $('#sort').value = 'latest';
  if (params.get('sort') === 'score') $('#sort').value = 'score';
  renderStatus();
  terrain();
  summary();
  render();
}
setup();

// ---- 밝은 화면 ↔ 어두운 화면 ----
// 실제 전환은 theme.js가 한다. 여기서는 해·달 버튼에 '누르면 바뀔 쪽'을 그려 둔다(밝을 때 달, 어두울 때 해).
function paintTheme() {
  const dark = document.documentElement.dataset.theme === 'dark';
  const label = dark ? '밝은 화면으로 바꾸기' : '어두운 화면으로 바꾸기';
  $$('.theme-switch').forEach((b) => {
    b.title = label;
    b.setAttribute('aria-label', label);
    b.innerHTML = dark
      ? '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="4.2"/><path d="M12 2.5v2.4M12 19.1v2.4M2.5 12h2.4M19.1 12h2.4M5.3 5.3l1.7 1.7M17 17l1.7 1.7M5.3 18.7L7 17M17 7l1.7-1.7"/></svg>'
      : '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linejoin="round" aria-hidden="true"><path d="M20 14.2A8.2 8.2 0 0 1 9.8 4a8.2 8.2 0 1 0 10.2 10.2z"/></svg>';
  });
}
paintTheme();
document.addEventListener('themechange', paintTheme);
