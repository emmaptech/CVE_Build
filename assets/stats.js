// 접속 집계: 관리 페이지의 '접속 현황'에 쓰인다.
// 보내는 것은 셋뿐이다: 이 브라우저에 만들어 둔 임의의 번호(누구인지 알 수 없는 값), 보고 있는 화면 이름,
// 그리고 로그인한 회원이면 로그인 증명(집계 쪽이 회원 이름을 확인하는 데만 쓰고 저장하지 않는다).
// 집계 주소(config.json의 statsUrl)가 없으면 아무것도 보내지 않는다. 실패해도 화면에는 영향을 주지 않는다.

const KEY = 'cveboard.vid';
const BEAT = 60000; // 접속 중 표시를 위해 1분마다 알린다(화면이 보일 때만)
let started = false;

function visitorId() {
  try {
    let id = localStorage.getItem(KEY);
    if (!/^[0-9a-f-]{36}$/.test(id || '')) localStorage.setItem(KEY, (id = crypto.randomUUID()));
    return id;
  } catch {
    return crypto.randomUUID(); // 저장을 막아 둔 브라우저: 이번 방문에만 쓴다
  }
}

// 화면 이름: 파일 이름과 대시보드의 메뉴(view)만. 검색어 같은 것은 보내지 않는다.
export function pageName(loc = location) {
  const file = (loc.pathname.split('/').pop() || 'index.html').replace(/\.html$/, '') || 'index';
  const view = new URLSearchParams(loc.search).get('view');
  return /^[a-z]{1,12}$/.test(view || '') ? `${file}:${view}` : file;
}

// url: 집계 주소. getToken: 로그인한 회원이면 로그인 증명을, 아니면 null을 돌려주는 함수. getUid: 지금 로그인한 회원 번호(없으면 빈 값).
export function startStats(url, getToken, getUid = () => '') {
  if (started || !url) return;
  started = true;
  const vid = visitorId();
  let last = 0;
  let uid = getUid() || '';
  // view: 방문 1회로 셀 것인가. who: 누구인지(회원 이름 또는 비회원)를 다시 알릴 것인가.
  const send = async (view, who = view) => {
    last = Date.now();
    const token = who ? await Promise.resolve(getToken?.()).catch(() => null) : null;
    const body = { vid, page: pageName(), view, ...(who && (token ? { token } : { anon: true })) };
    // 글자 형식(text/plain)으로 보내 브라우저의 사전 확인 요청을 줄인다.
    fetch(`${url}/hit`, { method: 'POST', body: JSON.stringify(body), headers: { 'content-type': 'text/plain' }, credentials: 'omit', keepalive: true }).catch(() => {});
  };
  send(true); // 화면을 열었을 때: 방문 1회로 센다
  setInterval(() => document.visibilityState === 'visible' && send(false), BEAT);
  document.addEventListener('visibilitychange', () => document.visibilityState === 'visible' && Date.now() - last > BEAT && send(false));
  // 로그인·로그아웃 직후 접속 중 표시를 맞춘다. 회원이 바뀐 때에만 보낸다(이 알림은 설정을 바꿀 때에도 온다).
  document.addEventListener('cve-account', () => {
    const now = getUid() || '';
    if (now === uid) return;
    uid = now;
    send(false, true);
  });
}
