// Cloudflare Worker: 관리 페이지. 로그인해야 열린다.
//  - 취약점 관리: 메인 화면에서 숨기기(hidden.json), 맨 위에 고정·메모·등급 조정(admin.json)
//  - 공지 띠, 검사기 제작 버튼을 숨길 장비 목록(admin.json), 관심 유형·기간·번역 설정(config.json)
//  - 수집 상태 보기, 지금 갱신, 특정 CVE 다시 가져오기(GitHub Actions 실행)
//  - 접속 현황: 방문자 수와 접속 중인 사람(접속 집계 Worker stats.js가 D1에 적어 둔 것을 읽는다)
// 고친 값은 저장소의 파일로 저장되고, 갱신이 한 번 돈 뒤(1~2분) 사이트에 반영된다.
// 들어오는 길은 둘: 관리용 아이디·비밀번호(/login), 또는 관리자로 지정된 회원이 사이트의 '관리' 버튼으로(/sso).
// 정해 둔 시각(Cron Trigger)을 걸어 두면 그때마다 갱신도 실행시킨다(걸지 않으면 하지 않는다).
// 필요한 시크릿: GITHUB_TOKEN(이 저장소의 Actions·Contents 쓰기 권한), ADMIN_USER, ADMIN_PASSWORD
// 선택 바인딩: DB(D1 데이터베이스, 표는 schema.sql). 없으면 접속 현황과 로그인 잠금만 빠진다.
const REPO = 'emmaptech/CVE_Build';
const BRANCH = 'main';
const SITE = 'https://emmaptech.github.io/CVE_Build';
const FIREBASE_PROJECT = 'cve-board'; // 사이트의 회원 로그인(assets/firebase-config.js의 projectId)
const SESSION_HOURS = 8;
const WORKFLOW = 'update.yml';
const LOCK = { tries: 5, minutes: 15 }; // 같은 곳에서 이만큼 연달아 틀리면 이 시간 동안 로그인을 막는다
const ONLINE = 150000; // 이 시간(2분 30초) 안에 소식이 있었으면 접속 중으로 본다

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

// 연달아 틀린 횟수를 세어 잠시 막는다(D1이 연결돼 있을 때만). 기록이 안 되어도 로그인 자체는 막지 않는다.
const clientIp = (request) => request.headers.get('cf-connecting-ip') || 'unknown';
async function locked(request, env) {
  if (!env.DB) return false;
  try {
    const row = await env.DB.prepare('SELECT COUNT(*) AS n FROM logins WHERE ip = ?1 AND at > ?2').bind(clientIp(request), Date.now() - LOCK.minutes * 60000).first();
    return (row?.n ?? 0) >= LOCK.tries;
  } catch {
    return false;
  }
}
async function noteFailure(request, env) {
  if (!env.DB) return;
  try {
    await env.DB.batch([env.DB.prepare('INSERT INTO logins (ip, at) VALUES (?1, ?2)').bind(clientIp(request), Date.now()), env.DB.prepare('DELETE FROM logins WHERE at < ?1').bind(Date.now() - 864e5)]);
  } catch {}
}

async function login(request, env) {
  if (await locked(request, env)) return html(loginPage(`여러 번 틀려서 잠시 막았습니다. ${LOCK.minutes}분 뒤에 다시 해 주세요.`), 429);
  const form = await request.formData().catch(() => null);
  const userOk = await same(String(form?.get('user') ?? ''), env.ADMIN_USER);
  const passOk = await same(String(form?.get('password') ?? ''), env.ADMIN_PASSWORD);
  if (!userOk || !passOk) {
    await noteFailure(request, env);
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
// 같은 Firebase를 쓰는 다른 사이트의 관리자가 넘어오지 못하도록, 그 문서에 이 관리 페이지의 주소가 적혀 있을 때만 들여보낸다.
export function adminUrlOf(doc, siteHost) {
  const f = doc?.fields || {};
  return f.urls?.mapValue?.fields?.[siteHost]?.stringValue ?? f.url?.stringValue ?? '';
}
async function sso(request, env) {
  const token = String((await request.formData().catch(() => null))?.get('token') ?? '');
  let email = '';
  try {
    email = String(JSON.parse(atob(token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/'))).email).toLowerCase();
  } catch {}
  let ok = false;
  if (/^[^\s/]+@[^\s/]+$/.test(email)) {
    const res = await fetch(`https://firestore.googleapis.com/v1/projects/${FIREBASE_PROJECT}/databases/(default)/documents/admins/${encodeURIComponent(email)}`, { headers: { Authorization: `Bearer ${token}` } });
    if (res.status === 200) {
      try {
        ok = new URL(adminUrlOf(await res.json(), new URL(SITE).hostname)).origin === new URL(request.url).origin;
      } catch {}
    }
  }
  if (!ok) return html(loginPage('이 관리 페이지의 관리자로 지정된 계정이 아닙니다. 관리용 아이디와 비밀번호로 로그인해 주세요.'), 403);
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

// ---------- 화면 ----------
// 모양은 사이트의 스타일(assets/base.css, board.css, list.css)을 그대로 불러 쓴다. 여기에는 관리 화면에만 있는 것만 적는다.
const STYLE = `
  .top .tools { margin-left: auto; } .top .tools form { margin: 0; }
  .login { width: calc(100% - 24px); max-width: 400px; margin: 14vh auto 0; padding: 24px; display: flex; flex-direction: column; gap: 14px; }
  .login .err, .err { font-size: 15px; font-weight: 700; color: var(--danger-ink); }
  .adm { max-width: 1224px; margin: 0 auto; padding: 20px 32px 64px; }
  .tabs { display: flex; flex-wrap: wrap; gap: 8px; }
  .bar { position: sticky; top: 0; z-index: 3; display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin: 14px 0 6px; padding: 8px 0; background: var(--bg); border-bottom: 2px solid var(--line); }
  .bar #status { font-size: 15px; font-weight: 700; color: var(--ok); } .bar #status.bad { color: var(--danger-ink); }
  .bar .acts { margin-left: auto; display: flex; gap: 8px; }
  .adm h2 { font: 400 26px/1.2 var(--head); margin: 26px 0 10px; } .adm h2 small { font: 400 14.5px var(--body); color: var(--ink-2); margin-left: 6px; }
  .hint { font-size: 15px; color: var(--ink-2); margin: 0 0 10px; }
  .cards { display: grid; gap: 12px; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); }
  .kpi { display: flex; flex-direction: column; gap: 2px; } .kpi b { font: 400 34px/1.15 var(--head); } .kpi span { font-size: 14.5px; font-weight: 700; color: var(--ink-2); } .kpi small { font-size: 13.5px; line-height: 1.4; color: var(--ink-2); }
  .kpi b.ok { color: var(--ok); } .kpi b.bad { color: var(--danger-ink); } .kpi b.txt { font: 700 21px/1.4 var(--body); }
  .two { display: grid; gap: 16px; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); margin-top: 14px; align-items: start; }
  .tbl { width: 100%; border-collapse: collapse; font-size: 15px; } .tbl th { text-align: left; font-size: 13.5px; color: var(--ink-2); padding: 0 8px 6px 0; white-space: nowrap; }
  .tbl td { padding: 7px 8px 7px 0; border-top: 1px solid var(--line); vertical-align: middle; } .tbl td.n { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; } .tbl th.n { text-align: right; }
  .tbl .barcell { width: 40%; } .tbl .barcell i { display: block; height: 10px; min-width: 2px; background: var(--accent); border-radius: 2px; }
  .who { display: inline-block; padding: 1px 8px; border: 2px solid var(--frame); border-radius: 2px; font-size: 13px; font-weight: 700; } .who.anon { border-color: var(--edge); color: var(--ink-2); }
  .run { display: flex; flex-wrap: wrap; gap: 10px; align-items: flex-end; margin-top: 14px; } .run .f { flex: 1 1 280px; } .run .f input { height: 44px; font-size: 16px; font-weight: 400; }
  .okc { color: var(--ok); font-weight: 700; } .badc { color: var(--danger-ink); font-weight: 700; } .mute { color: var(--ink-2); }
  .tools2 { display: flex; flex-wrap: wrap; gap: 14px 24px; align-items: flex-end; } .tools2 .grow { flex: 1 1 260px; } .tools2 .f input { height: 44px; font-size: 16px; font-weight: 400; }
  .tools2 .pair { flex-wrap: nowrap; gap: 8px; } .tools2 .pair input { flex: 1; min-width: 0; }
  .sec i.t1 { background: var(--t1); } .sec i.t2 { background: var(--t2); } .sec i.t3 { background: var(--t3); } .sec i.t4 { background: var(--t4); } .sec i.t5 { background: var(--t5); }
  .arow { display: grid; grid-template-columns: 40px minmax(0, 1fr) auto; gap: 6px 12px; align-items: start; padding: 10px 12px; border-top: 1px solid var(--line); }
  .arow:first-child { border-top: 0; } .arow.off .sc { opacity: .4; } .arow.off .tt > b { color: var(--ink-2); text-decoration: line-through; }
  .arow .sc { font-size: 17px; font-weight: 700; } .arow .tt { min-width: 0; } .arow .tt > b { display: block; font-size: 16px; line-height: 1.45; overflow-wrap: anywhere; }
  .arow .tt > small { display: block; color: var(--ink-2); font-size: 14px; overflow-wrap: anywhere; } .arow .tt > span { display: block; margin-top: 4px; line-height: 1.9; }
  .ctl { display: flex; flex-wrap: wrap; gap: 6px 12px; align-items: center; justify-content: flex-end; }
  .ctl label { display: inline-flex; align-items: center; gap: 6px; min-height: 40px; font-size: 15px; font-weight: 700; cursor: pointer; white-space: nowrap; }
  .ctl input[type=checkbox], .checks input { width: 20px; height: 20px; margin: 0; accent-color: var(--accent); }
  .ctl select { height: 40px; padding: 0 8px; border: 2px solid var(--frame); border-radius: 2px; background: var(--card); color: var(--ink); font-size: 15px; }
  .arow .memo { grid-column: 2 / -1; } .memo input { width: 100%; height: 40px; padding: 0 10px; border: 2px solid var(--edge); border-radius: 2px; background: var(--card); color: var(--ink); font-size: 15px; }
  .memo input:focus, .ctl select:focus { border-color: var(--frame); }
  .set { display: grid; gap: 16px; grid-template-columns: repeat(auto-fit, minmax(min(100%, 420px), 1fr)); align-items: start; }
  .set .card { display: grid; gap: 10px; } .set h3 { font: 400 21px/1.2 var(--head); } .set p { font-size: 14.5px; color: var(--ink-2); }
  .set textarea { width: 100%; min-height: 84px; padding: 10px 12px; border: 2px solid var(--frame); border-radius: 2px; background: var(--card); color: var(--ink); font: inherit; font-size: 16px; resize: vertical; }
  .checks { display: flex; flex-wrap: wrap; gap: 6px 18px; } .checks label { display: inline-flex; align-items: center; gap: 7px; min-height: 40px; font-size: 15.5px; font-weight: 700; cursor: pointer; }
  .nums { display: flex; flex-wrap: wrap; gap: 14px 24px; } .nums .f input { width: 120px; height: 44px; font-size: 17px; }
  [hidden] { display: none !important; }
  @media (max-width: 760px) { .adm { padding: 14px 12px 48px; } .two { grid-template-columns: minmax(0, 1fr); } .arow { grid-template-columns: 40px minmax(0, 1fr); } .ctl { grid-column: 1 / -1; justify-content: flex-start; } .arow .memo { grid-column: 1 / -1; } }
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
    <section class="band"><div class="in"><h1>관리</h1><p>접속 현황과 수집 상태를 보고, 사이트에 보이는 내용과 설정을 바꿉니다. 바꾼 것은 저장한 뒤 1~2분이 지나면 사이트에 반영됩니다.</p></div></section>
    <div class="adm">
      <div class="tabs" role="tablist"><button class="chip on" role="tab" data-tab="now" aria-selected="true">현황</button><button class="chip" role="tab" data-tab="items" aria-selected="false">취약점 관리</button><button class="chip" role="tab" data-tab="set" aria-selected="false">공지·설정</button></div>
      <div class="bar"><span id="status" role="status">불러오는 중…</span><span class="acts"><button class="btn on" id="save" disabled>저장</button></span></div>

      <section id="tab-now">
        <h2>접속 현황 <small id="stat-at"></small></h2>
        <div id="stat-off" class="card hint" hidden>접속 집계가 연결되어 있지 않습니다. (Worker에 D1 데이터베이스 DB가 연결되고, 사이트 설정에 집계 주소가 들어가면 표시됩니다.)</div>
        <div id="stat-on">
          <div class="cards">
            <div class="card kpi"><span>지금 접속 중</span><b id="s-online">–</b><small id="s-online-sub"></small></div>
            <div class="card kpi"><span>오늘 방문자</span><b id="s-today">–</b><small id="s-today-sub"></small></div>
            <div class="card kpi"><span>어제 방문자</span><b id="s-yday">–</b><small id="s-yday-sub"></small></div>
            <div class="card kpi"><span>최근 7일 방문자</span><b id="s-week">–</b><small>날짜별 방문자를 더한 수</small></div>
          </div>
          <div class="two">
            <div class="card"><h3 class="sec" style="margin-top:0">접속 중인 사람</h3><table class="tbl"><thead><tr><th>누구</th><th>보고 있는 화면</th><th class="n">접속한 시각</th></tr></thead><tbody id="online"></tbody></table></div>
            <div class="card"><h3 class="sec" style="margin-top:0">날짜별 방문 <small>최근 30일</small></h3><table class="tbl"><thead><tr><th>날짜</th><th class="barcell"></th><th class="n">방문자</th><th class="n">회원</th><th class="n">조회</th></tr></thead><tbody id="days"></tbody></table></div>
          </div>
        </div>

        <h2>수집 상태</h2>
        <div class="cards">
          <div class="card kpi"><span>마지막 갱신</span><b class="txt" id="c-updated">–</b><small id="c-updated-sub"></small></div>
          <div class="card kpi"><span>CVE 공식 목록</span><b class="txt" id="c-cve">–</b><small id="c-cve-sub"></small></div>
          <div class="card kpi"><span>CISA 악용 목록</span><b class="txt" id="c-kev">–</b><small id="c-kev-sub"></small></div>
          <div class="card kpi"><span>KISA 보안공지</span><b class="txt" id="c-kisa">–</b><small id="c-kisa-sub"></small></div>
          <div class="card kpi"><span>자동 번역</span><b class="txt" id="c-tr">–</b><small id="c-tr-sub"></small></div>
        </div>
        <div class="run">
          <button class="btn on" id="run">지금 갱신</button>
          <label class="f"><span>특정 CVE 다시 가져오기</span><input id="cves" type="text" placeholder="예: CVE-2026-12345 (여러 개는 띄어쓰기로)" autocomplete="off" spellcheck="false"></label>
          <button class="btn" id="refetch">다시 가져오기</button>
        </div>
        <p class="hint" id="run-msg" role="status" style="margin-top:8px"></p>
        <div class="card" style="margin-top:6px"><h3 class="sec" style="margin-top:0">최근 실행</h3><table class="tbl"><thead><tr><th>시각</th><th>시작한 곳</th><th>결과</th></tr></thead><tbody id="runs"></tbody></table></div>
      </section>

      <section id="tab-items" hidden>
        <h2>취약점 관리</h2>
        <p class="hint">최근 <span id="days-n">7</span>일 동안 주요 취약점으로 올라온 것입니다. <b>숨김</b>은 찾아보기·상황판·대시보드 첫 화면과 일일 리포트에서 빼고, <b>고정</b>은 첫 화면 맨 위에 올립니다. <b>등급</b>을 바꾸면 자동 판정 대신 그 등급으로 보이고, <b>메모</b>는 상세 창에 표시됩니다.</p>
        <div class="tools2 card">
          <label class="f grow"><span>검색</span><input id="q" type="search" placeholder="CVE 번호 · 제목 · 제품"></label>
          <div class="f"><span>보기</span><div><button class="chip" id="only" aria-pressed="false">손댄 것만</button></div></div>
          <div class="f grow"><span>목록에 없는 CVE 추가</span><div class="pair"><input id="add-id" type="text" aria-label="추가할 CVE 번호" placeholder="CVE-2026-12345" autocomplete="off" spellcheck="false"><button class="btn" id="add">추가</button></div></div>
        </div>
        <p class="hint" id="count" style="margin-top:10px"></p>
        <div id="list"></div>
      </section>

      <section id="tab-set" hidden>
        <h2>공지·설정</h2>
        <div class="set">
          <div class="card"><h3>공지 띠</h3><p>모든 화면 맨 위에 한 줄로 보입니다. 비워 두면 보이지 않습니다. (200자까지)</p>
            <textarea id="notice" maxlength="200" aria-label="공지 내용"></textarea>
            <div class="checks"><label><input type="radio" name="level" value="info">일반</label><label><input type="radio" name="level" value="warn">중요(주황색)</label></div></div>
          <div class="card"><h3>팀 공통 관심 유형</h3><p>로그인하지 않았거나 따로 고르지 않은 사람에게 강조해 보여 줄 공격 유형입니다. 하나 이상 고릅니다.</p><div class="checks" id="types"></div></div>
          <div class="card"><h3>기간</h3><p>첫 화면에 보여 줄 기간과 데이터를 보관할 기간입니다. 보관 기간을 줄이면 그보다 오래된 날짜의 데이터는 다음 갱신 때 지워지고 되돌릴 수 없습니다.</p>
            <div class="nums"><label class="f"><span>첫 화면 기간 (1~30일)</span><input id="window" type="number" min="1" max="30" inputmode="numeric"></label><label class="f"><span>보관 기간 (30~365일)</span><input id="retention" type="number" min="30" max="365" inputmode="numeric"></label></div></div>
          <div class="card"><h3>자동 번역</h3><p>수집할 때 한글로 번역해 둘 등급과, 한 번 갱신에 번역할 최대 건수입니다. 등급을 늘리면 번역 사용량이 늘어납니다.</p>
            <div class="checks" id="tr-tiers"></div><div class="nums"><label class="f"><span>한 번에 번역할 건수 (0~200)</span><input id="per-run" type="number" min="0" max="200" inputmode="numeric"></label></div></div>
          <div class="card"><h3>검사기 제작 버튼을 숨길 장비</h3><p>회사나 제품 이름에 아래 낱말이 들어 있으면 전용 장비로 보고 버튼을 숨깁니다. 한 줄에 하나씩 적습니다. (기본 목록은 그대로 적용됩니다.)</p>
            <textarea id="ap-add" aria-label="장비로 볼 낱말" placeholder="예: hikvision"></textarea>
            <p>반대로, 아래 낱말이 들어 있으면 장비가 아닌 것으로 보고 버튼을 보여 줍니다.</p>
            <textarea id="ap-skip" aria-label="장비가 아닌 것으로 볼 낱말" placeholder="예: cisco webex"></textarea></div>
        </div>
      </section>
    </div>
  </main>
  <script nonce="${nonce}">${CLIENT}</script>`);

// 관리 화면에서 도는 스크립트. 취약점 제목·회원 이름은 밖에서 온 글이므로 innerHTML을 쓰지 않고 textContent로만 넣는다.
const CLIENT = String.raw`
(async function () {
  history.replaceState(null, '', '/'); // 사이트의 '관리' 버튼으로 들어오면 주소가 /sso다. 새로고침해도 다시 보내지지 않게 고쳐 둔다.
  const $ = (s) => document.querySelector(s);
  const DAY = 864e5;
  const TIER = { 1: '긴급', 2: '높음', 3: '주의', 4: '보통', 5: '미평가' };
  const TYPE = { priv: '권한 탈취', rce: '원격 코드 실행', data: '데이터 침해', auth: '인증 우회', dos: '서비스 거부', mem: '메모리 손상', file: '파일 접근·경로 조작', inject: 'SQL 등 삽입', forge: '요청 위조', crypto: '암호화·인증서' }; // assets/types.js와 같게
  const PAGE = { index: '찾아보기', board: '상황판', list: '전체 목록', report: '일일 리포트', dashboard: '대시보드' };
  const VIEW = { all: '전체 취약점', watch: '관심 유형', unscored: '미평가', saved: '저장한 항목', kisa: 'KISA 보안공지', report: '일일 보고서', home: '첫 화면' };
  const CVE = /^CVE-\d{4}-\d{4,}$/;
  const kstDay = (t) => new Date(t + 9 * 3600e3).toISOString().slice(0, 10);
  const fmtDay = (day) => Number(day.slice(5, 7)) + '/' + Number(day.slice(8, 10));
  const hm = (t) => new Date(t + 9 * 3600e3).toISOString().slice(11, 16);
  const stamp = (iso) => { const t = Date.parse(iso); return fmtDay(kstDay(t)) + ' ' + hm(t); };
  const num = (n) => Number(n || 0).toLocaleString('ko-KR');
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
  const post = (path, body) => api(path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });

  // ---------- 탭 ----------
  let tab = 'now';
  document.querySelectorAll('[data-tab]').forEach((b) =>
    b.addEventListener('click', () => {
      tab = b.dataset.tab;
      document.querySelectorAll('[data-tab]').forEach((x) => {
        x.classList.toggle('on', x === b);
        x.setAttribute('aria-selected', x === b);
      });
      ['now', 'items', 'set'].forEach((name) => ($('#tab-' + name).hidden = name !== tab));
    }),
  );

  // ---------- 현황: 접속 ----------
  const pageLabel = (p) => {
    const parts = String(p || '').split(':');
    return (PAGE[parts[0]] || parts[0]) + (parts[1] ? ' · ' + (VIEW[parts[1]] || parts[1]) : '');
  };
  async function showStats() {
    let s;
    try {
      s = await load('/api/stats');
    } catch (e) {
      return;
    }
    $('#stat-off').hidden = !s.off;
    $('#stat-on').hidden = !!s.off;
    if (s.off) return;
    const byDay = new Map(s.days.map((d) => [d.day, d]));
    const day = (offset) => byDay.get(kstDay(s.now - offset * DAY)) || { visitors: 0, members: 0, views: 0 };
    const members = s.online.filter((o) => o.member).length;
    $('#s-online').textContent = num(s.online.length) + '명';
    $('#s-online-sub').textContent = '회원 ' + num(members) + ' · 비회원 ' + num(s.online.length - members);
    $('#s-today').textContent = num(day(0).visitors) + '명';
    $('#s-today-sub').textContent = '회원 ' + num(day(0).members) + ' · 조회 ' + num(day(0).views) + '회';
    $('#s-yday').textContent = num(day(1).visitors) + '명';
    $('#s-yday-sub').textContent = '회원 ' + num(day(1).members) + ' · 조회 ' + num(day(1).views) + '회';
    let week = 0;
    for (let i = 0; i < 7; i++) week += day(i).visitors;
    $('#s-week').textContent = num(week) + '명';
    $('#stat-at').textContent = hm(s.now) + ' 기준 · 30초마다 새로 고침';
    const online = $('#online');
    online.textContent = '';
    for (const o of s.online) online.append(el('tr', null, [el('td', null, [el('span', { className: 'who' + (o.member ? '' : ' anon'), textContent: o.member ? o.name || '회원' : '비회원' })]), el('td', { textContent: pageLabel(o.page) }), el('td', { className: 'n', textContent: hm(o.since) })]));
    if (!s.online.length) online.append(el('tr', null, [el('td', { colSpan: 3, className: 'mute', textContent: '지금 접속 중인 사람이 없습니다.' })]));
    const days = $('#days');
    days.textContent = '';
    const max = Math.max(1, ...s.days.map((d) => d.visitors));
    for (const d of s.days) {
      const bar = el('i');
      bar.style.width = Math.round((d.visitors / max) * 100) + '%';
      days.append(el('tr', null, [el('td', { textContent: fmtDay(d.day) }), el('td', { className: 'barcell' }, [bar]), el('td', { className: 'n', textContent: num(d.visitors) }), el('td', { className: 'n', textContent: num(d.members) }), el('td', { className: 'n', textContent: num(d.views) })]));
    }
    if (!s.days.length) days.append(el('tr', null, [el('td', { colSpan: 5, className: 'mute', textContent: '아직 집계된 방문이 없습니다.' })]));
  }

  // ---------- 현황: 수집 상태 ----------
  function showCollect(meta) {
    const src = meta.sources || {};
    const put = (id, s, extra) => {
      const b = $('#c-' + id);
      b.textContent = !s ? '–' : s.ok ? '정상' : '실패';
      b.className = 'txt ' + (!s ? '' : s.ok ? 'ok' : 'bad');
      $('#c-' + id + '-sub').textContent = !s ? '' : s.ok ? extra : '마지막 성공 ' + (s.lastOk ? stamp(s.lastOk) : '없음');
    };
    $('#c-updated').textContent = stamp(meta.updatedAt);
    $('#c-updated-sub').textContent = '주요 ' + num(meta.featuredCount) + '건 · ' + meta.days.length + '일치 보관';
    put('cve', src.cve, src.cve ? '이번에 ' + num(src.cve.fetched) + '건 받음' + (src.cve.failed ? ' · 실패 ' + src.cve.failed + '건(다음에 재시도)' : '') : '');
    put('kev', src.kev, src.kev ? '전체 ' + num(src.kev.count) + '건' : '');
    put('kisa', src.kisa, src.kisa ? '공지 ' + num(src.kisa.count) + '건' + (src.kisa.added ? ' · 새 공지 ' + src.kisa.added + '건' : '') : '');
    const tr = meta.translation || {};
    const why = { key: '키 문제', billing: '결제 문제', quota: '사용 한도', refusal: '번역 거절', fail: '일시 오류' };
    $('#c-tr').textContent = !tr.enabled ? '꺼짐' : tr.error ? '오류' : '정상';
    $('#c-tr').className = 'txt ' + (!tr.enabled ? '' : tr.error ? 'bad' : 'ok');
    $('#c-tr-sub').textContent = !tr.enabled ? '번역 키가 없거나 번역할 등급이 없음' : '이번에 ' + num(tr.done) + '건 · 남은 것 ' + num(Math.max(0, (tr.pending || 0) - (tr.done || 0))) + '건' + (tr.error ? ' · ' + (why[String(tr.error).split(' ')[0]] || tr.error) : '');
  }
  async function showRuns() {
    let out;
    try {
      out = await load('/api/runs');
    } catch (e) {
      return;
    }
    const body = $('#runs');
    body.textContent = '';
    const from = { workflow_dispatch: '예약·수동 갱신', push: '저장소 변경(설정 저장 포함)', schedule: '예약' };
    for (const r of out.runs) {
      const done = r.status === 'completed';
      const label = !done ? '진행 중' : r.conclusion === 'success' ? '성공' : r.conclusion === 'cancelled' ? '취소됨' : '실패';
      body.append(el('tr', null, [el('td', { textContent: stamp(r.at) }), el('td', { textContent: from[r.event] || r.event }), el('td', { className: !done ? 'mute' : r.conclusion === 'success' ? 'okc' : 'badc', textContent: label })]));
    }
    if (!out.runs.length) body.append(el('tr', null, [el('td', { colSpan: 3, className: 'mute', textContent: '실행 기록이 없습니다.' })]));
  }
  async function run(cves) {
    const msg = $('#run-msg');
    msg.className = 'hint';
    msg.textContent = '요청하는 중…';
    try {
      const res = await post('/api/run', { cves: cves || '' });
      if (res.status === 400) throw new Error('CVE 번호를 찾지 못했습니다. CVE-2026-12345처럼 적어 주세요.');
      if (!res.ok) throw new Error('요청하지 못했습니다 (오류 ' + res.status + ').');
      const out = await res.json();
      msg.textContent = (out.cves.length ? out.cves.join(', ') + '을(를) 다시 가져오도록 ' : '') + '갱신을 시작했습니다. 1~2분 뒤 사이트에 반영됩니다.';
      if (cves) $('#cves').value = '';
      setTimeout(showRuns, 4000);
    } catch (e) {
      msg.className = 'hint err';
      msg.textContent = e.message;
    }
  }
  $('#run').addEventListener('click', () => run(''));
  $('#refetch').addEventListener('click', () => ($('#cves').value.trim() ? run($('#cves').value) : $('#cves').focus()));

  // ---------- 불러오기 ----------
  let meta, featured, S;
  try {
    [meta, featured, S] = await Promise.all(['/api/data/meta.json', '/api/data/featured.json', '/api/state'].map(load));
  } catch (e) {
    return status('불러오지 못했습니다: ' + e.message, true);
  }
  showCollect(meta);
  showStats();
  showRuns();
  setInterval(() => tab === 'now' && document.visibilityState === 'visible' && showStats(), 30000);
  setInterval(() => tab === 'now' && document.visibilityState === 'visible' && showRuns(), 60000);

  // ---------- 고치는 값: W(작업 중인 값)와 S(저장소에 있는 값) ----------
  const lines = (text) => [...new Set(String(text).split('\n').map((s) => s.replace(/\s+/g, ' ').trim().toLowerCase()).filter((s) => s.length >= 2))].sort();
  const sortKeys = (obj) => Object.fromEntries(Object.entries(obj).sort(([a], [b]) => a.localeCompare(b)));
  const CONFIG_KEYS = ['watchTypes', 'featuredWindowDays', 'retentionDays', 'translateTiers', 'translatePerRun'];
  const canon = {
    hidden: (v) => [...new Set(v)].sort(),
    admin: (v) => ({ notice: { text: String(v.notice.text).replace(/\s+/g, ' ').trim(), level: v.notice.level === 'warn' ? 'warn' : 'info' }, pinned: [...new Set(v.pinned)].sort(), notes: sortKeys(v.notes), tiers: sortKeys(v.tiers), appliance: { add: [...v.appliance.add].sort(), skip: [...v.appliance.skip].sort() } }),
    config: (v) => Object.fromEntries(CONFIG_KEYS.map((k) => [k, Array.isArray(v[k]) ? [...v[k]].sort() : v[k]])),
  };
  const W = {};
  const reset = (file) => (W[file] = JSON.parse(JSON.stringify(canon[file](S[file].value))));
  ['hidden', 'admin', 'config'].forEach(reset);
  const value = (file) => canon[file](W[file]);
  const dirty = (file) => JSON.stringify(value(file)) !== JSON.stringify(canon[file](S[file].value));
  function bar() {
    const changed = ['hidden', 'admin', 'config'].filter(dirty);
    $('#save').disabled = !changed.length;
    if (changed.length) status('저장하지 않은 변경이 있습니다.', false);
    else if ($('#status').textContent === '저장하지 않은 변경이 있습니다.') status('');
  }
  addEventListener('beforeunload', (e) => ['hidden', 'admin', 'config'].some(dirty) && e.preventDefault());

  // ---------- 취약점 관리 ----------
  const from = kstDay(Date.now() - (meta.config.featuredWindowDays - 1) * DAY);
  const byId = new Map(featured.map((r) => [r.id, r]));
  const added = new Set(); // 이번에 번호로 추가한 것
  const auto = (r) => r.ta || r.tier; // 자동 판정 등급
  const shown = (r) => W.admin.tiers[r.id] || auto(r); // 지금 정해 둔 등급
  const touched = (id) => W.hidden.includes(id) || W.admin.pinned.includes(id) || id in W.admin.notes || id in W.admin.tiers;
  const title = (r) => (r.ko && r.ko.t) || r.t || (r.kev && r.kev.name) || (r.d || '').split(/(?<=[.!?])\s/)[0].slice(0, 110) || r.id;
  const product = (r) => (r.kev && r.kev.vp ? r.kev.vp : (r.pr && r.pr[0]) || []).filter(Boolean).join(' ');
  const watch = meta.config.watchTypes || [];
  let only = false;
  $('#days-n').textContent = meta.config.featuredWindowDays;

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
  const toggle = (list, id, on) => {
    const i = list.indexOf(id);
    if (on && i < 0) list.push(id);
    if (!on && i >= 0) list.splice(i, 1);
  };
  function check(label, on, change) {
    const box = el('input', { type: 'checkbox', checked: on });
    box.addEventListener('change', () => change(box.checked));
    return el('label', null, [box, label]);
  }
  // r: 취약점 레코드. 데이터에 없는 번호(직접 추가했거나 기간이 지난 것)는 { id }만 있다.
  function row(r) {
    const id = r.id;
    const known = r.tier != null;
    const tt = el('span', { className: 'tt' }, [el('b', { textContent: known ? title(r) : id }), el('small', { textContent: known ? [id, r.fa ? fmtDay(r.fa) : '', product(r)].filter(Boolean).join(' · ') : '사이트 데이터에 아직 없음 · 저장하면 다음 갱신 때 가져옵니다' })]);
    if (known) tt.append(el('span', null, marks(r)));
    const line = el('div', { className: 'arow' + (W.hidden.includes(id) ? ' off' : '') });
    const tier = el('select', { title: '등급' });
    tier.setAttribute('aria-label', id + ' 등급');
    tier.append(el('option', { value: '', textContent: known ? '자동 (' + TIER[auto(r)] + ')' : '자동' }));
    [1, 2, 3, 4].forEach((t) => tier.append(el('option', { value: String(t), textContent: TIER[t] + '(으)로' })));
    tier.value = W.admin.tiers[id] ? String(W.admin.tiers[id]) : '';
    tier.addEventListener('change', () => {
      const t = Number(tier.value);
      if (!t || (known && t === auto(r))) {
        delete W.admin.tiers[id];
        tier.value = '';
      } else W.admin.tiers[id] = t;
      summary();
    });
    const memo = el('input', { type: 'text', maxLength: 300, placeholder: '메모 (상세 창에 표시)', value: W.admin.notes[id] || '' });
    memo.setAttribute('aria-label', id + ' 메모');
    memo.addEventListener('input', () => {
      const v = memo.value.replace(/\s+/g, ' ').trim();
      if (v) W.admin.notes[id] = v;
      else delete W.admin.notes[id];
      summary();
    });
    const ctl = el('div', { className: 'ctl' }, [
      check('숨김', W.hidden.includes(id), (on) => {
        toggle(W.hidden, id, on);
        line.classList.toggle('off', on);
        summary();
      }),
      check('고정', W.admin.pinned.includes(id), (on) => {
        toggle(W.admin.pinned, id, on);
        summary();
      }),
      tier,
    ]);
    line.append(el('span', { className: 'sc t' + (known ? shown(r) : 5), textContent: known && r.s != null ? r.s.toFixed(1) : '–' }), tt, ctl, el('div', { className: 'memo' }, [memo]));
    return line;
  }
  function section(tier, label, note) {
    const rows = el('div', { className: 'rows' + (tier === 1 ? ' urgent' : '') });
    $('#list').append(el('h3', { className: 'sec' }, [el('i', { className: 't' + tier }), label + ' ', el('small', { textContent: note })]), rows);
    return rows;
  }
  const recent = () => featured.filter((r) => r.fa >= from && r.tier <= 4).sort((a, b) => auto(a) - auto(b) || (b.s == null ? 0 : b.s) - (a.s == null ? 0 : a.s) || a.id.localeCompare(b.id));
  function summary() {
    const n = (list) => list.length;
    $('#count').textContent = '숨김 ' + n(W.hidden) + '건 · 고정 ' + n(W.admin.pinned) + '건 · 등급 조정 ' + n(Object.keys(W.admin.tiers)) + '건 · 메모 ' + n(Object.keys(W.admin.notes)) + '건';
    bar();
  }
  function render() {
    const q = $('#q').value.trim().toLowerCase();
    const list = $('#list');
    list.textContent = '';
    const match = (r) => (!only || touched(r.id)) && (!q || (r.id + ' ' + (r.tier != null ? title(r) + ' ' + product(r) : '')).toLowerCase().includes(q));
    const items = recent();
    let tier = 0;
    let group;
    for (const r of items) {
      if (!match(r)) continue;
      if (auto(r) !== tier) {
        tier = auto(r);
        group = section(tier, TIER[tier], items.filter((x) => auto(x) === tier).length + '건');
      }
      group.append(row(r));
    }
    // 최근 목록 밖의 것: 기간이 지났거나, 주요 목록에 없거나, 방금 번호로 추가한 것
    const inList = new Set(items.map((r) => r.id));
    const extra = [...new Set([...W.hidden, ...W.admin.pinned, ...Object.keys(W.admin.notes), ...Object.keys(W.admin.tiers), ...added])].filter((id) => !inList.has(id)).sort().map((id) => byId.get(id) || { id }).filter(match);
    if (extra.length) {
      group = section(5, '최근 목록 밖', extra.length + '건 · 기간이 지났거나 직접 추가한 것. 모두 풀고 저장하면 여기서 사라집니다');
      for (const r of extra) group.append(row(r));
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
  const addId = () => {
    const id = $('#add-id').value.trim().toUpperCase();
    if (!CVE.test(id)) return status('CVE 번호를 CVE-2026-12345처럼 적어 주세요.', true);
    added.add(id);
    $('#add-id').value = '';
    $('#q').value = id;
    status('');
    render();
  };
  $('#add').addEventListener('click', addId);
  $('#add-id').addEventListener('keydown', (e) => e.key === 'Enter' && addId());

  // ---------- 공지·설정 ----------
  const typesBox = $('#types');
  Object.keys(TYPE).forEach((k) => typesBox.append(el('label', null, [el('input', { type: 'checkbox', value: k }), TYPE[k]])));
  const trBox = $('#tr-tiers');
  [1, 2, 3, 4].forEach((t) => trBox.append(el('label', null, [el('input', { type: 'checkbox', value: String(t) }), TIER[t]])));
  function fillSettings() {
    $('#notice').value = W.admin.notice.text;
    document.querySelectorAll('[name=level]').forEach((r) => (r.checked = r.value === W.admin.notice.level));
    typesBox.querySelectorAll('input').forEach((b) => (b.checked = (W.config.watchTypes || []).includes(b.value)));
    trBox.querySelectorAll('input').forEach((b) => (b.checked = (W.config.translateTiers || []).includes(Number(b.value))));
    $('#window').value = W.config.featuredWindowDays;
    $('#retention').value = W.config.retentionDays;
    $('#per-run').value = W.config.translatePerRun;
    $('#ap-add').value = W.admin.appliance.add.join('\n');
    $('#ap-skip').value = W.admin.appliance.skip.join('\n');
  }
  const whole = (input, min, max, fallback) => {
    const n = Number(input.value);
    return Number.isInteger(n) && n >= min && n <= max ? n : fallback;
  };
  $('#tab-set').addEventListener('input', () => {
    W.admin.notice = { text: $('#notice').value, level: document.querySelector('[name=level]:checked') ? document.querySelector('[name=level]:checked').value : 'info' };
    W.admin.appliance = { add: lines($('#ap-add').value), skip: lines($('#ap-skip').value) };
    const types = [...typesBox.querySelectorAll('input:checked')].map((b) => b.value);
    W.config.watchTypes = types.length ? types : S.config.value.watchTypes; // 하나도 없으면 저장된 값을 유지한다
    W.config.translateTiers = [...trBox.querySelectorAll('input:checked')].map((b) => Number(b.value));
    W.config.featuredWindowDays = whole($('#window'), 1, 30, S.config.value.featuredWindowDays);
    W.config.retentionDays = whole($('#retention'), 30, 365, S.config.value.retentionDays);
    W.config.translatePerRun = whole($('#per-run'), 0, 200, S.config.value.translatePerRun);
    bar();
  });

  // ---------- 저장 ----------
  const NAME = { hidden: '숨김 목록', admin: '공지·고정·메모·등급', config: '설정' };
  $('#save').addEventListener('click', async () => {
    const changed = ['hidden', 'admin', 'config'].filter(dirty);
    if (changed.includes('config') && W.config.retentionDays < S.config.value.retentionDays && !confirm('보관 기간을 ' + S.config.value.retentionDays + '일에서 ' + W.config.retentionDays + '일로 줄이면 그보다 오래된 데이터가 다음 갱신 때 지워지고 되돌릴 수 없습니다. 저장할까요?')) return;
    $('#save').disabled = true;
    try {
      for (const file of changed) {
        status(NAME[file] + ' 저장하는 중…');
        const res = await post('/api/save', { file, value: value(file), sha: S[file].sha });
        if (res.status === 409) throw new Error('다른 곳에서 ' + NAME[file] + '이(가) 바뀌었습니다. 새로고침한 뒤 다시 해 주세요.');
        if (!res.ok) throw new Error(NAME[file] + '을(를) 저장하지 못했습니다 (오류 ' + res.status + ').');
        S[file] = await res.json();
        reset(file);
      }
      added.clear();
      fillSettings();
      render();
      status('저장했습니다. 1~2분 뒤 사이트에 반영됩니다.');
      setTimeout(showRuns, 4000);
    } catch (e) {
      status(e.message, true);
      $('#save').disabled = false;
    }
  });

  fillSettings();
  render();
  status('');
})();
`;

// ---------- 값 다듬기 ----------
// lib/admin.mjs와 같은 함수다(Worker는 파일 하나로 올리기 때문에 여기에도 둔다). 한쪽을 고치면 다른 쪽도 같이 고친다.
const TYPE_KEYS = ['priv', 'rce', 'data', 'auth', 'dos', 'mem', 'file', 'inject', 'forge', 'crypto'];
const CVE = /^CVE-\d{4}-\d{4,}$/;
const line = (s, max) => (typeof s === 'string' ? s.replace(/\s+/g, ' ').trim().slice(0, max) : '');
const ids = (list, max) => [...new Set((Array.isArray(list) ? list : []).filter((id) => typeof id === 'string' && CVE.test(id)))].sort().slice(0, max);
const words = (list) => [...new Set((Array.isArray(list) ? list : []).map((s) => line(s, 60).toLowerCase()).filter((s) => s.length >= 2))].sort().slice(0, 200);
const int = (v, min, max, fallback) => (Number.isInteger(v) && v >= min && v <= max ? v : fallback);
const entries = (obj) => (obj && typeof obj === 'object' && !Array.isArray(obj) ? Object.entries(obj).filter(([id]) => CVE.test(id)).sort(([a], [b]) => a.localeCompare(b)) : []);

export function cleanAdmin(raw) {
  const text = line(raw?.notice?.text, 200);
  return {
    notice: { text, level: raw?.notice?.level === 'warn' ? 'warn' : 'info' },
    pinned: ids(raw?.pinned, 50),
    notes: Object.fromEntries(
      entries(raw?.notes)
        .map(([id, memo]) => [id, line(memo, 300)])
        .filter(([, memo]) => memo)
        .slice(0, 500),
    ),
    tiers: Object.fromEntries(
      entries(raw?.tiers)
        .filter(([, tier]) => [1, 2, 3, 4].includes(tier))
        .slice(0, 500),
    ),
    appliance: { add: words(raw?.appliance?.add), skip: words(raw?.appliance?.skip) },
  };
}

export function cleanConfig(raw, prev = {}) {
  const types = TYPE_KEYS.filter((t) => Array.isArray(raw?.watchTypes) && raw.watchTypes.includes(t));
  const tiers = [1, 2, 3, 4].filter((t) => Array.isArray(raw?.translateTiers) && raw.translateTiers.includes(t));
  return {
    ...prev,
    watchTypes: types.length ? types : prev.watchTypes,
    featuredWindowDays: int(raw?.featuredWindowDays, 1, 30, prev.featuredWindowDays),
    retentionDays: int(raw?.retentionDays, 30, 365, prev.retentionDays),
    translateTiers: Array.isArray(raw?.translateTiers) ? tiers : prev.translateTiers,
    translatePerRun: int(raw?.translatePerRun, 0, 200, prev.translatePerRun),
  };
}

export const parseIds = (text) => ids(String(text ?? '').toUpperCase().match(/CVE-\d{4}-\d{4,}/g), 50);

// ---------- 저장소의 설정 파일 ----------
// 한글이 들어가므로 글자를 UTF-8로 바꿔서 주고받는다.
const decode = (b64) => new TextDecoder().decode(Uint8Array.from(atob(b64.replace(/\s/g, '')), (c) => c.charCodeAt(0)));
const encode = (str) => btoa(Array.from(enc.encode(str), (b) => String.fromCharCode(b)).join(''));

// 관리 페이지가 고치는 파일 셋. clean: 저장하기 전에 값을 다듬는 함수(prev = 지금 저장소에 있는 값).
const FILES = {
  hidden: { path: 'hidden.json', empty: [], clean: (v) => (Array.isArray(v) && v.length <= 5000 && v.every((id) => typeof id === 'string' && CVE.test(id)) ? [...new Set(v)].sort() : null), message: (v) => `관리: 숨김 목록 변경 (${v.length}건)` },
  admin: { path: 'admin.json', empty: cleanAdmin({}), clean: (v) => (v && typeof v === 'object' ? cleanAdmin(v) : null), message: () => '관리: 공지·고정·메모·등급·장비 목록 변경' },
  config: { path: 'config.json', empty: {}, clean: (v, prev) => (v && typeof v === 'object' ? cleanConfig(v, prev) : null), message: () => '관리: 설정 변경' },
};

async function readFile(env, name) {
  const res = await github(env, `contents/${FILES[name].path}?ref=${BRANCH}`);
  if (res.status === 404) return { value: FILES[name].empty, sha: null }; // 아직 없는 파일: 처음 저장할 때 만든다
  if (!res.ok) throw new Error(`GitHub ${res.status}`);
  const file = await res.json();
  return { value: JSON.parse(decode(file.content)), sha: file.sha };
}

async function readState(env) {
  try {
    const [hidden, admin, config] = await Promise.all(Object.keys(FILES).map((name) => readFile(env, name)));
    return json(200, { hidden, admin: { ...admin, value: cleanAdmin(admin.value) }, config });
  } catch (e) {
    return json(502, { error: String(e.message || e) });
  }
}

async function saveFile(request, env) {
  const body = await request.json().catch(() => null);
  const spec = typeof body?.file === 'string' && Object.hasOwn(FILES, body.file) ? FILES[body.file] : null;
  if (!spec || !(typeof body.sha === 'string' || body.sha === null)) return json(400, { error: 'bad request' });
  let prev = {};
  if (body.file === 'config') {
    // 설정 파일은 관리 페이지가 다루지 않는 항목도 있으므로, 저장소에 있는 것을 바탕으로 고친다.
    const cur = await readFile(env, 'config').catch(() => null);
    if (!cur) return json(502, { error: 'GitHub' });
    if (cur.sha !== body.sha) return json(409, { error: 'conflict' });
    prev = cur.value;
  }
  const value = spec.clean(body.value, prev);
  if (value === null) return json(400, { error: 'bad value' });
  // sha는 화면이 읽어 간 시점의 파일 판이다. 그 사이 파일이 바뀌었으면 GitHub가 409로 거절한다.
  const res = await github(env, `contents/${spec.path}`, {
    method: 'PUT',
    body: JSON.stringify({ message: spec.message(value), content: encode(`${JSON.stringify(value, null, 2)}\n`), branch: BRANCH, ...(body.sha && { sha: body.sha }) }),
  });
  if (res.status === 409 || res.status === 422) return json(409, { error: 'conflict' });
  if (!res.ok) return json(502, { error: `GitHub ${res.status}` });
  return json(200, { value, sha: (await res.json()).content.sha });
}

// ---------- 갱신 실행과 실행 기록 ----------
async function dispatch(env, cves = []) {
  return github(env, `actions/workflows/${WORKFLOW}/dispatches`, { method: 'POST', body: JSON.stringify({ ref: BRANCH, ...(cves.length && { inputs: { cves: cves.join(' ') } }) }) });
}
async function runNow(request, env) {
  const body = await request.json().catch(() => null);
  const cves = parseIds(body?.cves);
  if (typeof body?.cves === 'string' && body.cves.trim() && !cves.length) return json(400, { error: 'no ids' });
  const res = await dispatch(env, cves);
  if (!res.ok) return json(502, { error: `GitHub ${res.status}` });
  return json(200, { cves });
}
async function runs(env) {
  const res = await github(env, `actions/workflows/${WORKFLOW}/runs?per_page=8`);
  if (!res.ok) return json(502, { error: `GitHub ${res.status}` });
  const list = (await res.json()).workflow_runs || [];
  return json(200, { runs: list.map((r) => ({ at: r.created_at, event: r.event, status: r.status, conclusion: r.conclusion, url: r.html_url })) });
}

// ---------- 접속 현황 ----------
const kstDay = (t) => new Date(t + 9 * 3600e3).toISOString().slice(0, 10);
async function stats(env, now = Date.now()) {
  if (!env.DB) return json(200, { off: true });
  try {
    const [days, online] = await env.DB.batch([
      env.DB.prepare('SELECT day, COUNT(*) AS visitors, COUNT(DISTINCT uid) AS members, SUM(views) AS views FROM visits WHERE day >= ?1 GROUP BY day ORDER BY day DESC').bind(kstDay(now - 29 * 864e5)),
      env.DB.prepare('SELECT name, uid IS NOT NULL AS member, page, since, seen FROM presence WHERE seen > ?1 ORDER BY member DESC, since LIMIT 200').bind(now - ONLINE),
    ]);
    return json(200, { now, today: kstDay(now), days: days.results, online: online.results.map((r) => ({ ...r, member: Boolean(r.member) })) });
  } catch (e) {
    return json(200, { off: true, error: String(e.message || e) });
  }
}

export default {
  // Cron Trigger를 걸어 둔 경우에만 돈다.
  async scheduled(event, env) {
    const res = await dispatch(env);
    if (!res.ok) throw new Error(`GitHub ${res.status}: ${await res.text()}`);
  },

  async fetch(request, env) {
    const url = new URL(request.url);
    const route = `${request.method} ${url.pathname}`;
    // 시크릿이 비어 있으면 빈 값끼리 맞아떨어져 로그인이 될 수 있으므로 아예 열지 않는다.
    if (!env.ADMIN_USER || !env.ADMIN_PASSWORD || !env.GITHUB_TOKEN) return text(503, '관리자 계정이 아직 설정되지 않았습니다. Worker의 시크릿(ADMIN_USER, ADMIN_PASSWORD, GITHUB_TOKEN)을 확인해 주세요.');
    // 다른 사이트에서 보낸 요청으로는 로그인하거나 값을 바꾸지 못하게 한다.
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
    if (route === 'GET /api/state') return readState(env);
    if (route === 'POST /api/save') return saveFile(request, env);
    if (route === 'GET /api/runs') return runs(env);
    if (route === 'POST /api/run') return runNow(request, env);
    if (route === 'GET /api/stats') return stats(env);
    return text(404, '없는 주소입니다.');
  },
};
