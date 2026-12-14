// Cloudflare Worker. 두 가지 일을 한다.
//  1) 정해 둔 시각(Cron Trigger)마다 GitHub의 '데이터 갱신 및 배포' 워크플로를 실행시킨다.
//  2) 로그인해야 열리는 관리 페이지를 보여 준다. 메인 화면에서 숨길 취약점을 고르면 저장소의 hidden.json을 고친다.
//     들어오는 길은 둘: 관리용 아이디·비밀번호(/login), 또는 관리자로 지정된 회원이 사이트의 '관리' 버튼으로(/sso).
// 필요한 시크릿: GITHUB_TOKEN(이 저장소의 Actions·Contents 쓰기 권한), ADMIN_USER, ADMIN_PASSWORD
const REPO = 'emmaptech/CVE_Build';
const BRANCH = 'main';
const SITE = 'https://emmaptech.github.io/CVE_Build';
const FILE = 'hidden.json';
const FIREBASE_PROJECT = 'cve-board'; // 사이트의 회원 로그인(assets/firebase-config.js의 projectId)
const SESSION_HOURS = 8;

const github = (env, path, init = {}) =>
  fetch(`https://api.github.com/repos/${REPO}/${path}`, {
    ...init,
    headers: { Authorization: `Bearer ${env.GITHUB_TOKEN}`, Accept: 'application/vnd.github+json', 'User-Agent': 'cve-board-admin' },
  });

// ---------- 로그인 ----------
const enc = new TextEncoder();
const sha256 = async (s) => new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(s)));

// 두 값이 같은지 본다. 어디서 달라지는지에 따라 걸리는 시간이 달라지지 않도록 해시끼리 끝까지 비교한다.
async function same(a, b) {
  const [x, y] = await Promise.all([sha256(a), sha256(b)]);
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}

// 로그인 표(쿠키)의 서명. 비밀번호나 토큰을 바꾸면 이전에 내준 표는 모두 무효가 된다.
async function sign(env, exp) {
  const key = await crypto.subtle.importKey('raw', enc.encode(`${env.ADMIN_PASSWORD}\n${env.GITHUB_TOKEN}`), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(`${env.ADMIN_USER}.${exp}`));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function loggedIn(request, env) {
  const m = /(?:^|;\s*)session=(\d+)\.([0-9a-f]{64})(?:;|$)/.exec(request.headers.get('cookie') || '');
  return Boolean(m) && Number(m[1]) > Date.now() && (await same(m[2], await sign(env, m[1])));
}

async function login(request, env) {
  const form = await request.formData().catch(() => null);
  const userOk = await same(String(form?.get('user') ?? ''), env.ADMIN_USER);
  const passOk = await same(String(form?.get('password') ?? ''), env.ADMIN_PASSWORD);
  if (!userOk || !passOk) {
    await new Promise((r) => setTimeout(r, 1000)); // 비밀번호를 연달아 찍어 보는 시도를 늦춘다.
    return html(loginPage('아이디 또는 비밀번호가 올바르지 않습니다.'), 401);
  }
  return redirect(await session(env));
}

async function session(env) {
  const exp = Date.now() + SESSION_HOURS * 3600e3;
  return `session=${exp}.${await sign(env, exp)}; Max-Age=${SESSION_HOURS * 3600}`;
}

// 사이트의 '관리' 버튼이 회원 로그인 증명(Firebase ID 토큰)을 보내오면, 관리자로 지정된 회원인지 확인하고 바로 들여보낸다.
// 확인은 Firestore에 맡긴다: 그 토큰으로 admins/{이메일} 문서를 읽어 본다. 규칙(firestore.rules)이 확인된 그 이메일 본인에게만
// 읽기를 허락하므로, 읽히면 토큰이 진짜이고 관리자 문서가 있다는 뜻이다. 토큰 안의 이메일은 읽을 문서를 고르는 데만 쓴다.
async function sso(request, env) {
  const token = String((await request.formData().catch(() => null))?.get('token') ?? '');
  let email = '';
  try {
    email = String(JSON.parse(atob(token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/'))).email).toLowerCase();
  } catch {}
  const ok = /^[^\s/]+@[^\s/]+$/.test(email) && (await fetch(`https://firestore.googleapis.com/v1/projects/${FIREBASE_PROJECT}/databases/(default)/documents/admins/${encodeURIComponent(email)}`, { headers: { Authorization: `Bearer ${token}` } })).status === 200;
  if (!ok) return html(loginPage('관리자로 지정된 계정이 아닙니다. 관리용 아이디와 비밀번호로 로그인해 주세요.'), 403);
  // 다른 사이트에서 넘어온 요청이라 주소를 옮기면(리디렉션) 방금 준 쿠키가 따라가지 않는다. 그래서 관리 화면을 여기서 바로 내준다.
  return html(adminPage, 200, `${await session(env)}; ${COOKIE}`);
}

// ---------- 응답 ----------
const text = (status, body) => new Response(body, { status, headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' } });
const json = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' } });
const COOKIE = 'Path=/; HttpOnly; Secure; SameSite=Strict';
const redirect = (cookie) => new Response(null, { status: 303, headers: { location: '/', 'set-cookie': `${cookie}; ${COOKIE}` } });
function html(page, status = 200, cookie) {
  const nonce = crypto.randomUUID();
  return new Response(page(nonce), {
    status,
    headers: {
      ...(cookie && { 'set-cookie': cookie }),
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      // no-referrer로 하면 브라우저가 로그인 양식을 보낼 때 Origin을 null로 보내 아래의 출처 검사에 걸린다.
      'referrer-policy': 'same-origin',
      'x-frame-options': 'DENY',
      'content-security-policy': `default-src 'none'; style-src 'unsafe-inline' ${new URL(SITE).origin}; font-src ${new URL(SITE).origin}; script-src 'nonce-${nonce}'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`,
    },
  });
}

// ---------- 숨김 목록 (저장소의 hidden.json) ----------
async function readHidden(env) {
  const res = await github(env, `contents/${FILE}?ref=${BRANCH}`);
  if (!res.ok) return json(502, { error: `GitHub ${res.status}` });
  const file = await res.json();
  return json(200, { hidden: JSON.parse(atob(file.content.replace(/\s/g, ''))), sha: file.sha });
}

async function saveHidden(request, env) {
  const body = await request.json().catch(() => null);
  const ids = body?.hidden;
  if (!Array.isArray(ids) || ids.length > 5000 || !ids.every((id) => typeof id === 'string' && /^CVE-\d{4}-\d{4,}$/.test(id)) || typeof body.sha !== 'string') return json(400, { error: 'bad request' });
  const hidden = [...new Set(ids)].sort();
  // sha는 화면이 읽어 간 시점의 파일 판이다. 그 사이 파일이 바뀌었으면 GitHub가 409로 거절한다.
  const res = await github(env, `contents/${FILE}`, {
    method: 'PUT',
    body: JSON.stringify({ message: `관리: 숨김 목록 변경 (${hidden.length}건)`, content: btoa(`${JSON.stringify(hidden, null, 2)}\n`), sha: body.sha, branch: BRANCH }),
  });
  if (res.status === 409) return json(409, { error: 'conflict' });
  if (!res.ok) return json(502, { error: `GitHub ${res.status}` });
  return json(200, { hidden, sha: (await res.json()).content.sha });
}

export default {
  async scheduled(event, env) {
    const res = await github(env, 'actions/workflows/update.yml/dispatches', { method: 'POST', body: JSON.stringify({ ref: BRANCH }) });
    if (!res.ok) throw new Error(`GitHub ${res.status}: ${await res.text()}`);
  },

  async fetch(request, env) {
    const url = new URL(request.url);
    const route = `${request.method} ${url.pathname}`;
    // 시크릿이 비어 있으면 빈 값끼리 맞아떨어져 로그인이 될 수 있으므로 아예 열지 않는다.
    if (!env.ADMIN_USER || !env.ADMIN_PASSWORD || !env.GITHUB_TOKEN) return text(503, '관리자 계정이 아직 설정되지 않았습니다. Worker의 시크릿(ADMIN_USER, ADMIN_PASSWORD, GITHUB_TOKEN)을 확인해 주세요.');
    // 다른 사이트에서 보낸 요청으로는 로그인하거나 목록을 바꾸지 못하게 한다.
    // 예외는 사이트의 '관리' 버튼이 보내는 /sso 하나뿐이다.
    const from = request.headers.get('origin');
    if (request.method !== 'GET' && from !== url.origin && !(route === 'POST /sso' && from === new URL(SITE).origin)) return text(403, '허용되지 않은 요청입니다.');
    if (route === 'POST /login') return login(request, env);
    if (route === 'POST /sso') return sso(request, env);
    const ok = await loggedIn(request, env);
    if (route === 'GET /') return html(ok ? adminPage : loginPage());
    if (route === 'POST /logout') return redirect('session=; Max-Age=0');
    if (!ok) return text(401, '로그인이 필요합니다.');
    if (route === 'GET /api/data/meta.json' || route === 'GET /api/data/featured.json') {
      // 공개 사이트의 데이터를 그대로 전달한다(주소 뒤 숫자는 CDN의 묵은 사본을 피하려는 것).
      const res = await fetch(`${SITE}/data/${url.pathname.split('/').pop()}?t=${Date.now()}`);
      return new Response(res.body, { status: res.status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' } });
    }
    if (route === 'GET /api/hidden') return readHidden(env);
    if (route === 'POST /api/hidden') return saveHidden(request, env);
    return text(404, '없는 주소입니다.');
  },
};

// ---------- 화면 ----------
// 모양은 사이트의 스타일(assets/base.css, board.css, list.css)을 그대로 불러 쓴다. 여기에는 관리 화면에만 있는 것만 적는다.
const STYLE = `
  .top .tools { margin-left: auto; } .top .tools form { margin: 0; }
  .list-bar { position: sticky; top: 0; z-index: 2; background: var(--bg); padding: 8px 0; }
  #status { font-size: 15px; font-weight: 700; color: var(--ok); } #status.bad, .err { color: var(--danger-ink); }
  .sec i.t1 { background: var(--t1); } .sec i.t2 { background: var(--t2); } .sec i.t3 { background: var(--t3); } .sec i.t4 { background: var(--t4); } .sec i.t5 { background: var(--t5); }
  .row.pick { grid-template-columns: 20px 40px minmax(0, 1fr); align-items: center; cursor: pointer; }
  .row.pick input { width: 18px; height: 18px; margin: 0; accent-color: var(--accent); }
  .row.pick.off .sc { opacity: .4; } .row.pick.off .tt > b { color: var(--ink-2); text-decoration: line-through; }
  .login { width: calc(100% - 24px); max-width: 400px; margin: 14vh auto 0; padding: 24px; display: flex; flex-direction: column; gap: 14px; }
  .login .err { font-size: 15px; font-weight: 700; }
`;

const CSS = ['base', 'board', 'list'].map((name) => `<link rel="stylesheet" href="${SITE}/assets/${name}.css">`).join('');
const shell = (body) => `<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex"><title>취약점 찾아보기 관리</title>${CSS}<style>${STYLE}</style></head><body>${body}</body></html>`;

const BRAND = '<i aria-hidden="true"><svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><circle cx="11" cy="11" r="6.5"/><path d="M20 20l-4.2-4.2"/></svg></i>';

const loginPage = (error = '') => () =>
  shell(`<form class="card login" method="post" action="/login">
    <span class="brand dh">${BRAND}취약점 찾아보기 관리</span>
    ${error ? `<p class="err" role="alert">${error}</p>` : ''}
    <label class="f"><span>아이디</span><input type="text" name="user" autocomplete="username" required autofocus></label>
    <label class="f"><span>비밀번호</span><input type="password" name="password" autocomplete="current-password" required></label>
    <button class="btn on">로그인</button>
  </form>`);

// 사이트 머리글(assets/common.js의 NAV)과 같은 메뉴. 누르면 공개 사이트로 간다.
const NAV = [['index.html', '찾아보기'], ['board.html', '상황판'], ['list.html?view=all', '전체 목록'], ['report.html', '일일 리포트']];

const adminPage = (nonce) =>
  shell(`<header class="top"><div class="in">
    <a class="brand dh" href="${SITE}/">${BRAND}취약점 찾아보기</a>
    <nav class="nav" aria-label="주 메뉴">${NAV.map(([href, label]) => `<a href="${SITE}/${href}">${label}</a>`).join('')}<a class="on" aria-current="page" href="/">관리</a></nav>
    <div class="tools"><form method="post" action="/logout"><button class="btn">로그아웃</button></form></div>
  </div></header>
  <main>
    <section class="band"><div class="in"><h1>숨김 관리</h1><p>최근 <span id="days">7</span>일 동안 주요 취약점으로 올라온 것입니다. 숨길 것에 체크하고 저장하면 찾아보기·상황판·대시보드와 일일 리포트에서 빠집니다. 전체 목록에는 그대로 남고, 체크를 풀고 저장하면 다시 보입니다.</p></div></section>
    <div class="listpage">
      <div class="filters card"><label class="f grow"><span>검색</span><input id="q" type="search" placeholder="CVE 번호 · 제목 · 제품"></label><div class="f"><span>보기</span><div><button class="chip" id="only" aria-pressed="false">숨긴 것만</button></div></div></div>
      <div class="list-bar"><b id="total"></b><span class="of" id="count"></span><span id="status" role="status">불러오는 중…</span><span class="acts"><button class="btn on" id="save" disabled>저장</button></span></div>
      <div id="list"></div>
    </div>
  </main>
  <script nonce="${nonce}">${CLIENT}</script>`);

// 관리 화면에서 도는 스크립트. 취약점 제목은 밖에서 온 글이므로 innerHTML을 쓰지 않고 textContent로만 넣는다.
const CLIENT = String.raw`
(async function () {
  history.replaceState(null, '', '/'); // 사이트의 '관리' 버튼으로 들어오면 주소가 /sso다. 새로고침해도 다시 보내지지 않게 고쳐 둔다.
  const $ = (s) => document.querySelector(s);
  const DAY = 864e5;
  const TIER = { 1: '긴급', 2: '높음', 3: '주의', 4: '보통' };
  const TYPE = { priv: '권한 탈취', rce: '원격 코드 실행', data: '데이터 침해', auth: '인증 우회', dos: '서비스 거부', mem: '메모리 손상', file: '파일 접근·경로 조작', inject: 'SQL 등 삽입', forge: '요청 위조', crypto: '암호화·인증서' }; // assets/types.js와 같게
  const kstDay = (t) => new Date(t + 9 * 3600e3).toISOString().slice(0, 10);
  const fmtDay = (day) => Number(day.slice(5, 7)) + '/' + Number(day.slice(8, 10));
  const el = (tag, props, kids) => {
    const node = Object.assign(document.createElement(tag), props || {});
    (kids || []).forEach((k) => node.append(k));
    return node;
  };
  const status = (message, bad) => {
    $('#status').textContent = message;
    $('#status').className = bad ? 'bad' : '';
  };
  const api = async (path, init) => {
    const res = await fetch(path, init);
    if (res.status === 401) {
      location.reload(); // 로그인이 만료되면 로그인 화면으로 돌아간다.
      throw new Error('로그인이 만료되었습니다.');
    }
    return res;
  };
  const load = async (path) => {
    const res = await api(path);
    if (!res.ok) throw new Error(path + ' 오류 ' + res.status);
    return res.json();
  };

  let items, saved, sha, checked, watch;
  let only = false;
  try {
    const [meta, featured, cur] = await Promise.all(['/api/data/meta.json', '/api/data/featured.json', '/api/hidden'].map(load));
    // 찾아보기·상황판(assets/find.js, main.js)과 같은 기준: 최근 N일 안에 주요 취약점으로 올라온 것, 미평가 제외.
    const from = kstDay(Date.now() - (meta.config.featuredWindowDays - 1) * DAY);
    items = featured.filter((r) => r.fa >= from && r.tier <= 4).sort((a, b) => a.tier - b.tier || (b.s ?? 0) - (a.s ?? 0) || a.id.localeCompare(b.id));
    watch = meta.config.watchTypes || [];
    saved = new Set(cur.hidden);
    sha = cur.sha;
    checked = new Set(saved);
    $('#days').textContent = meta.config.featuredWindowDays;
  } catch (e) {
    return status('불러오지 못했습니다: ' + e.message, true);
  }

  const title = (r) => (r.ko && r.ko.t) || r.t || (r.kev && r.kev.name) || (r.d || '').split(/(?<=[.!?])\s/)[0].slice(0, 110) || r.id;
  const product = (r) => (r.kev && r.kev.vp ? r.kev.vp : (r.pr && r.pr[0]) || []).filter(Boolean).join(' ');
  // 상황판 목록과 같은 표시: 악용·공격코드·KISA 배지와 공격 유형.
  function marks(r) {
    const tag = (className, textContent) => el('span', { className, textContent });
    const out = [];
    if (r.kev) out.push(tag('bd bd-kev', '악용 확인'));
    else if (r.e === 'active') out.push(tag('bd bd-kev', '악용 중'));
    if (r.e === 'poc') out.push(tag('bd bd-poc', '공격코드 공개'));
    if (r.kisa && r.kisa.length) out.push(tag('bd bd-kisa', 'KISA'));
    for (const t of r.ty || []) out.push(tag('ty' + (watch.includes(t) ? ' ty-on' : ''), TYPE[t] || t));
    return out;
  }

  function summary() {
    const changed = checked.size !== saved.size || [...checked].some((id) => !saved.has(id));
    $('#save').disabled = !changed;
    $('#total').textContent = '주요 ' + items.length + '건';
    $('#count').textContent = '중 ' + items.filter((r) => checked.has(r.id)).length + '건 숨김' + (changed ? ' · 저장 전' : '');
  }

  // 등급 제목과 그 아래 묶음 상자를 목록에 붙이고, 줄을 넣을 상자를 돌려준다.
  function section(tier, label, note) {
    const rows = el('div', { className: 'rows' + (tier === 1 ? ' urgent' : '') });
    $('#list').append(el('h3', { className: 'sec' }, [el('i', { className: 't' + tier }), label + ' ', el('small', { textContent: note })]), rows);
    return rows;
  }

  function row(id, tier, score, main, sub, extra) {
    const box = el('input', { type: 'checkbox', checked: checked.has(id) });
    const tt = el('span', { className: 'tt' }, [el('b', { textContent: main }), el('small', { textContent: sub })]);
    if (extra && extra.length) tt.append(el('span', null, extra));
    const line = el('label', { className: 'row pick' + (box.checked ? ' off' : '') }, [box, el('span', { className: 'sc t' + tier, textContent: score }), tt]);
    box.addEventListener('change', () => {
      box.checked ? checked.add(id) : checked.delete(id);
      line.classList.toggle('off', box.checked);
      summary();
    });
    return line;
  }

  function render() {
    const q = $('#q').value.trim().toLowerCase();
    const list = $('#list');
    list.textContent = '';
    let tier = 0;
    let group;
    for (const r of items) {
      if (only && !checked.has(r.id)) continue;
      if (q && !(r.id + ' ' + title(r) + ' ' + product(r)).toLowerCase().includes(q)) continue;
      if (r.tier !== tier) {
        tier = r.tier;
        group = section(tier, TIER[tier], items.filter((x) => x.tier === tier).length + '건');
      }
      group.append(row(r.id, r.tier, r.s == null ? '–' : r.s.toFixed(1), title(r), [r.id, fmtDay(r.fa), product(r)].filter(Boolean).join(' · '), marks(r)));
    }
    // 숨겨 둔 것 가운데 기간이 지나 메인에서 이미 내려간 것. 체크를 풀고 저장하면 목록에서 지워진다.
    const known = new Set(items.map((r) => r.id));
    const old = [...saved].filter((id) => !known.has(id) && (!q || id.toLowerCase().includes(q))).sort();
    if (old.length) {
      group = section(5, '기간이 지나 화면에서 내려간 숨김', old.length + '건 · 체크를 풀고 저장하면 숨김 목록에서 지워집니다');
      for (const id of old) group.append(row(id, 5, '–', id, '숨김 목록에만 남아 있음'));
    }
    if (!list.children.length) list.append(el('div', { className: 'empty', textContent: '해당하는 취약점이 없습니다.' }));
    summary();
  }

  $('#q').addEventListener('input', render);
  $('#only').addEventListener('click', () => {
    only = !only;
    $('#only').classList.toggle('on', only);
    $('#only').setAttribute('aria-pressed', only);
    render();
  });
  $('#save').addEventListener('click', async () => {
    $('#save').disabled = true;
    status('저장하는 중…');
    try {
      const res = await api('/api/hidden', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ hidden: [...checked], sha }) });
      if (res.status === 409) status('다른 곳에서 숨김 목록이 바뀌었습니다. 새로고침한 뒤 다시 해 주세요.', true);
      else if (!res.ok) status('저장하지 못했습니다 (오류 ' + res.status + ').', true);
      else {
        const out = await res.json();
        saved = new Set(out.hidden);
        sha = out.sha;
        checked = new Set(saved);
        render();
        status('저장했습니다. 1~2분 뒤 사이트에 반영됩니다.');
      }
    } catch (e) {
      status('저장하지 못했습니다: ' + e.message, true);
    }
    summary();
  });

  render();
  status('');
})();
`;
