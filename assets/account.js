// 로그인과 회원별 설정.
// - 로그인: Firebase 인증(이메일·비밀번호 가입/로그인, Google 로그인). 비밀번호는 Firebase가 보관하고 이 사이트는 다루지 않는다.
// - 회원별 설정: Firestore의 users/{회원 번호} 문서 하나. 내 관심 유형(watchTypes)과 확인한 취약점(seen)을 담는다.
// - Firebase 프로그램(assets/vendor/firebase)은 로그인 창을 열거나 로그인한 적이 있는 브라우저에서만 불러온다.
// - 이 파일은 두 디자인(기존 화면, 대시보드)이 함께 쓴다. 화면 쪽은 버튼을 달 자리만 알려 주면 된다.
import { firebaseConfig } from './firebase-config.js';
import { TYPE as TYPE_LABEL, TYPE_HINT, TYPE_KEYS } from './types.js';

const CACHE = 'cveboard.account'; // 로그인한 사람과 그 설정의 사본(화면을 바로 그리기 위한 것)
const HIDE = 'cveboard.hideSeen'; // '확인한 취약점 숨기기'는 기기마다 따로 둔다
const LATER = 'cveboard.setupLater'; // 첫 안내 창을 그냥 닫은 사람에게 이번 방문 동안은 다시 묻지 않는다
const CVE = /^CVE-\d{4}-\d{4,}$/;
const KEEP_SEEN_DAYS = 180;
const today = () => Math.floor(Date.now() / 864e5);

const session = {
  get(key) {
    try {
      return sessionStorage.getItem(key);
    } catch {
      return null;
    }
  },
  set(key, value) {
    try {
      sessionStorage.setItem(key, value);
    } catch {}
  },
};
const store = {
  get(key) {
    try {
      return localStorage.getItem(key);
    } catch {
      return null;
    }
  },
  set(key, value) {
    try {
      value == null ? localStorage.removeItem(key) : localStorage.setItem(key, value);
    } catch {}
  },
};

// 저장된 값은 믿지 않고 모양을 확인해서 쓴다.
function cleanPrefs(raw) {
  const types = Array.isArray(raw?.watchTypes) ? [...new Set(raw.watchTypes.filter((t) => TYPE_KEYS.includes(t)))] : null;
  const seen = {};
  if (raw?.seen && typeof raw.seen === 'object') for (const [id, day] of Object.entries(raw.seen)) if (CVE.test(id) && Number.isFinite(day)) seen[id] = day;
  // setup: 관심 유형을 고르는 첫 안내를 이미 마쳤는지(골랐거나, 팀 공통 설정을 그대로 쓰기로 했거나)
  return { watchTypes: types?.length ? TYPE_KEYS.filter((t) => types.includes(t)) : null, seen, setup: Boolean(raw?.setup) };
}
// 관리 페이지 주소. 관리자로 지정된 계정에만 값이 있다(loadAdmin).
const cleanAdmin = (url) => (typeof url === 'string' && /^https:\/\/[^\s"'<>]+$/.test(url) ? url : null);
function readCache() {
  try {
    const raw = JSON.parse(store.get(CACHE) || 'null');
    if (raw?.user?.uid) return { user: { uid: String(raw.user.uid), name: String(raw.user.name || ''), email: String(raw.user.email || '') }, prefs: cleanPrefs(raw.prefs), admin: cleanAdmin(raw.admin) };
  } catch {}
  return { user: null, prefs: cleanPrefs(null) };
}
let state = readCache();
const saveCache = () => store.set(CACHE, state.user ? JSON.stringify(state) : null);

// ---- 화면 쪽에서 쓰는 것 ----
export const currentUser = () => state.user;
// 로그인한 회원의 로그인 증명(Firebase ID 토큰). 로그인하지 않았으면 null. 접속 집계가 회원 이름을 확인하는 데 쓴다.
export async function memberToken() {
  if (!state.user) return null;
  const { a } = await loadSdk();
  await a.authStateReady();
  return a.currentUser ? a.currentUser.getIdToken() : null;
}
export const isSeen = (id) => Boolean(state.user && state.prefs.seen[id]);

// 관심 유형: 로그인한 사람이 따로 골랐으면 그것을, 아니면 팀 공통 설정을 쓴다.
// 화면은 이 값으로 한 번 그리므로, 나중에 값이 달라지면(로그인·로그아웃·다른 기기에서 변경) 화면을 새로 불러온다.
let team = null;
let drawnWith = null;
const effective = () => (state.user && state.prefs.watchTypes) || team || [];
export function effectiveWatchTypes(teamWatchTypes) {
  team = teamWatchTypes || [];
  drawnWith = JSON.stringify(effective());
  return effective();
}
function reloadIfWatchChanged() {
  if (drawnWith == null || JSON.stringify(effective()) === drawnWith) return;
  const last = Number(sessionStorage.getItem('cveboard.reloadAt') || 0);
  if (Date.now() - last < 3000) return; // 만약의 경우에도 새로 고침이 되풀이되지 않게 한다
  sessionStorage.setItem('cveboard.reloadAt', String(Date.now()));
  location.reload();
}

// 상세 창에 넣는 '확인함' 버튼. 로그인하지 않았으면 넣지 않는다.
export function seenButton(id, className = 'btn') {
  if (!state.user || !CVE.test(id)) return '';
  const on = isSeen(id);
  return `<button type="button" class="${className} acct-seen${on ? ' on' : ''}" data-seen="${id}" aria-pressed="${on}">${on ? '✓ 확인함' : '확인함으로 표시'}</button>`;
}

// 상세 창에 넣는 '검사기 제작' 버튼. 로그인하지 않았으면 넣지 않는다.
// 누르면 prompt(그 취약점의 검사기를 만들어 달라는 요청문. 화면 쪽이 만든다)를 창에 띄워 복사하게 한다.
export function checkerButton(id, prompt, className = 'btn') {
  if (!state.user || !CVE.test(id)) return '';
  return `<button type="button" class="${className} acct-checker" data-checker="${esc(prompt)}">검사기 제작</button>`;
}

// ---- Firebase ----
let sdkPromise = null;
let fb = null; // 불러오기가 끝난 뒤의 Firebase 묶음
function loadSdk() {
  sdkPromise ||= (async () => {
    const [app, auth, fs] = await Promise.all([import('./vendor/firebase/firebase-app.js'), import('./vendor/firebase/firebase-auth.js'), import('./vendor/firebase/firebase-firestore-lite.js')]);
    const instance = app.initializeApp(firebaseConfig);
    const a = auth.getAuth(instance);
    a.languageCode = 'ko'; // 확인 메일·재설정 메일을 한국어로 보낸다
    const db = fs.getFirestore(instance);
    // 개발용: 내 컴퓨터(localhost)에서 Firebase 에뮬레이터로 시험할 때만 쓴다. 값은 "인증 포트,데이터베이스 포트".
    const emu = ['localhost', '127.0.0.1'].includes(location.hostname) && /^(\d+),(\d+)$/.exec(store.get('cveboard.emulator') || '');
    if (emu) {
      auth.connectAuthEmulator(a, `http://localhost:${emu[1]}`, { disableWarnings: true });
      fs.connectFirestoreEmulator(db, 'localhost', Number(emu[2]));
    }
    fb = { auth, fs, a, db };
    auth.onAuthStateChanged(a, onUser);
    return fb;
  })().catch((err) => {
    sdkPromise = null;
    throw err;
  });
  return sdkPromise;
}

const prefsDoc = () => fb.fs.doc(fb.db, 'users', state.user.uid);
// 저장소가 거절한 경우: 대개 Firestore 규칙을 아직 게시하지 않았을 때다(저장소의 firestore.rules 참고).
const denied = (err) => err?.code === 'permission-denied';
const RULES_MISSING = '회원 설정 저장소가 요청을 거절했습니다. Firebase의 Firestore 규칙이 게시되었는지 확인해 주세요.';

async function onUser(user) {
  if (!user) {
    if (state.user) {
      state = { user: null, prefs: cleanPrefs(null) };
      saveCache();
      changed();
    }
    return;
  }
  const same = state.user?.uid === user.uid;
  state = { user: { uid: user.uid, name: user.displayName || (user.email || '').split('@')[0] || '회원', email: user.email || '' }, prefs: same ? state.prefs : cleanPrefs(null), admin: same ? state.admin : null };
  saveCache();
  changed({ reload: false }); // 설정을 받아 온 뒤에 한 번만 판단한다
  loadAdmin(user);
  try {
    const snap = await fb.fs.getDoc(prefsDoc());
    if (state.user?.uid !== user.uid) return; // 받아 오는 사이에 로그아웃했거나 다른 계정으로 바뀜
    state.prefs = cleanPrefs(snap.exists() ? snap.data() : null);
    saveCache();
    askSetupSoon();
  } catch (err) {
    console.warn('회원 설정을 불러오지 못했습니다.', err);
    toast(denied(err) ? RULES_MISSING : '회원 설정을 불러오지 못했습니다. 잠시 뒤 새로 고쳐 주세요.');
  }
  changed();
}

// 관리자 확인: Firestore의 admins/{이메일} 문서가 있으면 그 안의 관리 페이지 주소(url)를 받아 '관리' 메뉴를 보여 준다.
// 규칙(firestore.rules)이 확인된 이메일의 본인 문서만 읽게 하므로, 관리자 목록과 주소는 공개 코드에 들어가지 않는다.
async function loadAdmin(user) {
  let url = null;
  try {
    const snap = await fb.fs.getDoc(fb.fs.doc(fb.db, 'admins', user.email.toLowerCase()));
    // 사이트가 여러 곳이면 urls에 사이트 주소(예: example.github.io)별로 관리 페이지를 적어 둔다. 없으면 url 하나를 쓴다.
    if (snap.exists()) url = cleanAdmin(snap.data().urls?.[location.hostname] ?? snap.data().url);
  } catch (err) {
    if (!denied(err)) return; // 네트워크 문제 등: 전에 확인한 결과를 그대로 둔다
  }
  if (state.user?.uid !== user.uid || state.admin === url) return;
  state.admin = url;
  saveCache();
  paintButtons();
}

// '관리'를 눌렀을 때: 회원 로그인 증명(Firebase ID 토큰)을 관리 페이지의 /sso로 보낸다. 관리 페이지가 관리자인지 확인하고 바로 들여보낸다.
// 증명을 받지 못하면(네트워크 문제 등) 그냥 관리 페이지로 간다. 거기서 관리용 아이디·비밀번호로 로그인하면 된다.
async function openAdmin(e) {
  e.preventDefault();
  const url = state.admin;
  if (!url) return;
  try {
    const { a } = await loadSdk();
    await a.authStateReady();
    const token = await a.currentUser.getIdToken();
    const form = Object.assign(document.createElement('form'), { method: 'post', action: new URL('/sso', url).href, hidden: true });
    form.append(Object.assign(document.createElement('input'), { type: 'hidden', name: 'token', value: token }));
    document.body.append(form);
    form.submit();
  } catch {
    location.href = url;
  }
}

// 첫 로그인 안내: 관심 유형을 아직 고른 적이 없는 회원에게 한 번 고르게 한다.
// 서버에서 설정을 받아 온 직후에만 부른다(사본만 보고 묻지 않는다). 로그인 창이 닫히는 동안과 겹치지 않게 조금 뒤에 연다.
let setupTimer;
const needsSetup = () => Boolean(state.user) && !state.prefs.watchTypes && !state.prefs.setup;
function askSetupSoon() {
  clearTimeout(setupTimer);
  if (!needsSetup()) return;
  setupTimer = setTimeout(() => {
    if (!needsSetup() || session.get(LATER) === state.user.uid) return;
    if (busy) return askSetupSoon(); // 로그인 처리가 아직 끝나지 않았다
    if (dialog?.open && (mode === 'menu' || mode === 'setup')) return; // 이미 계정 창을 보고 있다
    openDialog('setup');
  }, 400);
}

// 설정 저장: 화면에 먼저 반영하고 서버에 쓴다. 실패하면 되돌린다.
async function writePrefs(patch, apply) {
  if (!state.user) return false;
  const before = JSON.stringify(state.prefs);
  apply(state.prefs);
  saveCache();
  changed({ reload: false });
  try {
    const { fs } = await loadSdk();
    await fs.setDoc(prefsDoc(), patch(fs), { merge: true });
    return true;
  } catch (err) {
    console.warn('회원 설정을 저장하지 못했습니다.', err);
    if (state.user) {
      state.prefs = cleanPrefs(JSON.parse(before));
      saveCache();
      changed({ reload: false });
    }
    toast(denied(err) ? RULES_MISSING : '저장하지 못했습니다. 네트워크를 확인하고 다시 눌러 주세요.');
    return false;
  }
}

function toggleSeen(id) {
  const on = !isSeen(id);
  const day = today();
  // 표시할 때 오래된 기록도 조금씩 지워서 문서가 계속 커지지 않게 한다.
  const old = on ? Object.entries(state.prefs.seen).filter(([, d]) => day - d > KEEP_SEEN_DAYS).map(([k]) => k).slice(0, 50) : [];
  return writePrefs(
    (fs) => ({ seen: { [id]: on ? day : fs.deleteField(), ...Object.fromEntries(old.map((k) => [k, fs.deleteField()])) } }),
    (prefs) => {
      if (on) prefs.seen[id] = day;
      else delete prefs.seen[id];
      for (const k of old) delete prefs.seen[k];
    },
  );
}

// ---- 화면 반영 ----
const buttons = new Set(); // 머리글에 달아 둔 로그인 버튼들
const adminLinks = new Set(); // 화면이 맡긴 '관리' 링크들(mountAdmin)
function paintButtons() {
  for (const btn of buttons) {
    if (!btn.isConnected) {
      buttons.delete(btn);
      continue;
    }
    const u = state.user;
    btn.classList.toggle('on', Boolean(u));
    btn.title = u ? `${u.email} · 내 계정` : '로그인 · 회원가입';
    btn.innerHTML = u
      ? `<span class="acct-av" aria-hidden="true">${esc([...u.name][0] || '회')}</span><span class="acct-name">${esc(u.name)}</span>${hideSeen() ? '<i class="acct-dot" title="확인한 취약점 숨김 중"></i>' : ''}`
      : '<span>로그인</span>';
  }
  const admin = (state.user && state.admin) || '';
  for (const link of adminLinks) {
    if (!link.isConnected) {
      adminLinks.delete(link);
      continue;
    }
    link.style.display = admin ? '' : 'none'; // hidden 속성은 화면마다 있는 display 규칙에 밀려서 쓰지 않는다
    link.href = admin || '#';
  }
}
// 목록의 항목(data-id가 CVE 번호인 것)에 '확인함' 표시를 붙인다. 화면이 다시 그려져도 따라간다.
function markSeen() {
  document.documentElement.toggleAttribute('data-hide-seen', Boolean(state.user) && hideSeen());
  for (const el of document.querySelectorAll('[data-id^="CVE-"]')) el.classList.toggle('is-seen', isSeen(el.dataset.id));
  for (const btn of document.querySelectorAll('[data-seen]')) {
    const on = isSeen(btn.dataset.seen);
    btn.classList.toggle('on', on);
    btn.setAttribute('aria-pressed', on);
    const text = on ? '✓ 확인함' : '확인함으로 표시';
    if (btn.textContent !== text) btn.textContent = text; // 같은 글을 다시 쓰면 화면 변화 감시가 끝없이 되돈다
  }
}
let markQueued = false;
const queueMark = () => {
  if (markQueued) return;
  markQueued = true;
  requestAnimationFrame(() => {
    markQueued = false;
    markSeen();
  });
};
function changed({ reload = true } = {}) {
  paintButtons();
  markSeen();
  document.dispatchEvent(new CustomEvent('cve-account'));
  if (reload) reloadIfWatchChanged();
}
const hideSeen = () => store.get(HIDE) === '1';
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

// 머리글에 로그인 버튼을 단다. className: 그 화면의 버튼 모양에 맞추는 이름.
// withAdmin: 그 앞에 '관리' 버튼도 둔다('관리'를 둘 메뉴가 따로 없는 화면에서 쓴다).
export function mountAccount(container, className = '', withAdmin = false) {
  if (!container) return;
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = `acct-btn ${className}`.trim();
  btn.addEventListener('click', (e) => {
    e.stopPropagation(); // 화면 쪽의 공통 누름 처리(목록 다시 그리기 등)가 따라 돌지 않게 한다
    openDialog(state.user ? 'menu' : 'login');
  });
  container.append(btn);
  buttons.add(btn);
  if (withAdmin) {
    const link = Object.assign(document.createElement('a'), { className: `acct-btn acct-admin ${className}`.trim(), textContent: '관리' });
    btn.before(link);
    mountAdmin(link);
  } else paintButtons();
}

// 화면이 만든 <a>를 '관리' 링크로 쓴다. 관리자에게만 보이고, 누르면 관리 페이지로 간다(openAdmin).
export function mountAdmin(link) {
  if (!link) return;
  link.addEventListener('click', (e) => {
    e.stopPropagation();
    openAdmin(e);
  });
  adminLinks.add(link);
  paintButtons();
}

// ---- 로그인 창 ----
let dialog;
let mode = 'login'; // login | signup | menu | setup(첫 로그인 때 관심 유형 고르기) | checker(검사기 제작 요청문)
let checkerText = ''; // checker 창: 화면 쪽이 만든 요청문(취약점과 검사기 조건)
let checkerTargets = [{ os: '', ver: '' }]; // checker 창에 적은 검사 대상. 창을 닫았다 열어도(다른 취약점이어도) 남는다
const OS_NAMES = ['Windows', 'Windows Server', 'Ubuntu', 'Debian', 'RHEL', 'Rocky Linux', 'CentOS', 'Amazon Linux', 'macOS'];
// 요청문 전체: 화면 쪽이 준 글 뒤에 검사 대상을 붙인다. 적은 것이 없으면 AI가 먼저 묻게 한다.
function checkerPrompt() {
  const list = checkerTargets.map((t) => `${t.os} ${t.ver}`.trim()).filter(Boolean);
  const tail = list.length
    ? `[검사 대상]\n${list.map((x) => `- ${x}`).join('\n')}\n\n위 운영체제${list.length > 1 ? '마다 각각' : '에서'} 바로 실행할 수 있는 검사기를 만들어 줘.`
    : '만들기 전에 검사할 시스템의 운영체제와 실행 환경(예: Windows PowerShell, Linux bash, Python)을 먼저 물어봐 줘.';
  return `${checkerText}\n\n${tail}`;
}
const readTargets = () => [...dialog.querySelectorAll('.acct-target')].map((row) => ({ os: row.querySelector('[name="os"]').value.trim(), ver: row.querySelector('[name="ver"]').value.trim() }));
// 칸에 적는 동안에는 창을 다시 그리지 않고(적던 자리를 잃지 않게) 요청문만 고친다.
function onDialogInput() {
  if (mode !== 'checker') return;
  checkerTargets = readTargets();
  dialog.querySelector('.acct-prompt').value = checkerPrompt();
}
let busy = false;
let notice = null; // { kind: 'error' | 'ok', text }
// 카카오톡·네이버 앱 등의 '앱 안 브라우저'에서는 Google이 로그인을 막는다. 미리 알려 준다.
const IN_APP = /KAKAOTALK|NAVER\(inapp|Instagram|FBAN|FBAV|FB_IAB|Line\/|DaumApps|everytimeApp/i.test(navigator.userAgent);
let draftTypes = null; // 계정 창에서 고르는 중인 관심 유형(저장 전). 창을 다시 그려도 고른 것이 남게 한다

function openDialog(next) {
  if (!dialog) {
    dialog = document.createElement('dialog');
    dialog.className = 'acct-dialog';
    dialog.setAttribute('aria-labelledby', 'acct-title');
    document.body.append(dialog);
    dialog.addEventListener('click', onDialogClick);
    dialog.addEventListener('submit', onSubmit);
    dialog.addEventListener('input', onDialogInput);
    dialog.addEventListener('cancel', (e) => {
      e.preventDefault(); // Esc: 직접 닫아서 뒤로 가기 기록도 함께 정리한다
      closeDialog();
    });
    // 상세 창 위에 뜬 경우(검사기 제작), Esc가 화면 쪽으로 넘어가 아래의 상세 창까지 닫지 않게 한다.
    // 창 안의 버튼을 누른 뒤 다시 그려지면 초점이 창 밖(body)에 놓이기도 하므로, 창이 아니라 맨 앞(window)에서 막는다.
    window.addEventListener('keydown', (e) => e.key === 'Escape' && dialog.open && e.stopPropagation(), true);
  }
  mode = next;
  dialog.classList.toggle('acct-wide', mode === 'checker');
  notice = null;
  busy = false;
  draftTypes = null;
  paintDialog();
  // 상세 창이 열려 있으면 화면 쪽이 뒤의 것들을 모두 비활성화해 둔다. 이 창이 그 전에 만들어져 있었다면 함께 묶여 눌리지 않으므로 풀어 준다.
  dialog.inert = false;
  if (!dialog.open) {
    dialog.showModal();
    history.pushState({ ...history.state, cveAccount: true }, ''); // 휴대폰의 뒤로 가기로 창만 닫히게 한다
  }
  loadSdk().catch(() => {}); // 미리 받아 둔다. Google 로그인 창은 누른 즉시 열어야 브라우저가 막지 않는다.
}
function closeDialog({ fromHistory = false } = {}) {
  if (!dialog?.open) return;
  if (mode === 'setup' && needsSetup()) session.set(LATER, state.user.uid); // 고르지 않고 닫음: 이번 방문에는 다시 묻지 않고 다음 방문 때 묻는다
  dialog.close();
  if (!fromHistory && history.state?.cveAccount) history.back();
}
addEventListener('popstate', () => {
  if (!history.state?.cveAccount) closeDialog({ fromHistory: true });
});

const GOOGLE_G = '<svg width="18" height="18" viewBox="0 0 48 48" aria-hidden="true"><path fill="#EA4335" d="M24 9.5c3.5 0 6.6 1.2 9.1 3.6l6.8-6.8C35.8 2.4 30.3 0 24 0 14.6 0 6.5 5.4 2.6 13.2l7.9 6.2C12.400 13.700 17.700 9.500 24 9.500z"/><path fill="#4285F4" d="M46.900 24.500c0-1.600-.100-3.100-.400-4.500H24v9h12.900c-.600 3-2.200 5.500-4.700 7.200l7.600 5.900c4.500-4.100 7.100-10.200 7.100-17.600z"/><path fill="#FBBC05" d="M10.500 28.600c-.500-1.400-.800-3-.800-4.600s.300-3.200.800-4.600l-7.900-6.200C1 16.500 0 20.100 0 24s1 7.500 2.600 10.800l7.900-6.200z"/><path fill="#34A853" d="M24 48c6.500 0 11.900-2.100 15.900-5.800l-7.600-5.900c-2.100 1.400-4.900 2.300-8.300 2.300-6.300 0-11.600-4.200-13.500-10l-7.900 6.200C6.500 42.600 14.600 48 24 48z"/></svg>';

function paintDialog() {
  const msg = notice ? `<p class="acct-msg ${notice.kind}" role="${notice.kind === 'error' ? 'alert' : 'status'}">${esc(notice.text)}</p>` : '';
  const dis = busy ? ' disabled' : '';
  const close = '<button type="button" class="acct-x" data-acct="close" aria-label="닫기">✕</button>';
  if (mode === 'setup' && state.user) {
    const mine = draftTypes || effective();
    dialog.innerHTML = `${close}<h2 id="acct-title">관심 유형을 골라 주세요</h2>
      <p class="acct-hint">고른 공격 유형을 화면에서 강조하고 '관심 유형만' 보기에서 모아 봅니다. 지금은 팀 공통 설정이 체크되어 있습니다. 나중에 <b>내 계정</b>에서 언제든 바꿀 수 있습니다.</p>
      <form class="acct-setup" data-form="setup">
        <fieldset${dis}><legend class="acct-vh">관심 유형</legend>
          <div class="acct-types">${TYPE_KEYS.map((t) => `<label><input type="checkbox" name="type" value="${t}"${mine.includes(t) ? ' checked' : ''}><span><b>${TYPE_LABEL[t]}</b><small>${TYPE_HINT[t]}</small></span></label>`).join('')}</div>
          ${msg}
          <div class="acct-row"><button type="submit" class="acct-primary">${busy ? '저장 중…' : '고른 유형으로 시작하기'}</button><button type="button" class="acct-plain" data-acct="setup-skip">팀 공통 설정 그대로 쓰기</button></div>
        </fieldset>
      </form>`;
    return;
  }
  if (mode === 'checker' && state.user) {
    dialog.innerHTML = `${close}<h2 id="acct-title">검사기 제작</h2>
      <p class="acct-hint">아래 요청문을 복사해 쓰시는 AI(Claude · ChatGPT · Gemini 등)에 붙여 넣으면, 이 취약점에 해당하는지 확인하는 검사기를 만들어 줍니다.</p>
      <div class="acct-set">
        <div class="acct-targets-head"><h3>검사할 시스템</h3><button type="button" class="acct-plain acct-add" data-acct="os-add" aria-label="운영체제 추가" title="운영체제 추가">+</button></div>
        <p class="acct-hint">운영체제 종류와 버전을 적으면 요청문에 들어갑니다. <b>+</b>를 눌러 여러 개를 넣을 수 있습니다. 비워 두면 AI가 먼저 물어봅니다.</p>
        <div class="acct-targets">${checkerTargets
          .map(
            (t, i) =>
              `<div class="acct-target"><input type="text" name="os" list="acct-os" value="${esc(t.os)}" placeholder="OS 종류 (예: Windows Server)" aria-label="OS 종류 ${i + 1}" autocomplete="off"><input type="text" name="ver" value="${esc(t.ver)}" placeholder="버전 (예: 2019)" aria-label="버전 ${i + 1}" autocomplete="off">${checkerTargets.length > 1 ? `<button type="button" class="acct-plain acct-del" data-acct="os-del" data-i="${i}" aria-label="${i + 1}번째 운영체제 빼기" title="빼기">✕</button>` : ''}</div>`,
          )
          .join('')}</div>
        <datalist id="acct-os">${OS_NAMES.map((name) => `<option value="${name}">`).join('')}</datalist>
      </div>
      <textarea class="acct-prompt" readonly aria-label="검사기 제작 요청문">${esc(checkerPrompt())}</textarea>
      ${msg}
      <div class="acct-row end"><button type="button" class="acct-primary" data-acct="copy-prompt">요청문 복사</button></div>`;
    return;
  }
  if (mode === 'menu' && state.user) {
    const mine = draftTypes || effective();
    const custom = Boolean(state.prefs.watchTypes);
    const seenCount = Object.keys(state.prefs.seen).length;
    dialog.innerHTML = `${close}<h2 id="acct-title">내 계정</h2>
      <p class="acct-who"><b>${esc(state.user.name)}</b><span>${esc(state.user.email)}</span></p>
      <form class="acct-set" data-form="watch">
        <fieldset${dis}><legend>내 관심 유형</legend>
          <p class="acct-hint">고른 유형을 화면에서 강조하고 '관심 유형만' 보기에서 모아 봅니다. ${custom ? '지금은 내가 고른 유형을 쓰고 있습니다.' : '지금은 팀 공통 설정을 쓰고 있습니다.'}</p>
          <div class="acct-checks">${TYPE_KEYS.map((t) => `<label title="${esc(TYPE_HINT[t])}"><input type="checkbox" name="type" value="${t}"${mine.includes(t) ? ' checked' : ''}>${TYPE_LABEL[t]}</label>`).join('')}</div>
          <div class="acct-row"><button type="submit" class="acct-primary">관심 유형 저장</button>${custom ? '<button type="button" class="acct-plain" data-acct="team">팀 공통 설정으로 되돌리기</button>' : ''}</div>
        </fieldset>
      </form>
      <div class="acct-set">
        <h3>확인한 취약점</h3>
        <p class="acct-hint">취약점 상세 창에서 '확인함으로 표시'를 누르면 목록에서 흐리게 보입니다. 지금까지 ${seenCount}건을 표시했습니다.</p>
        <label class="acct-switch"><input type="checkbox" data-acct="hide"${hideSeen() ? ' checked' : ''}>확인한 취약점은 목록에서 숨기기 <small>(이 기기에만 적용)</small></label>
      </div>
      ${msg}
      <div class="acct-row end">${state.admin ? `<a class="acct-plain" data-acct="admin" href="${esc(state.admin)}">관리 페이지</a>` : ''}<button type="button" class="acct-plain" data-acct="signout"${dis}>로그아웃</button></div>`;
    return;
  }
  const signup = mode === 'signup';
  dialog.innerHTML = `${close}<h2 id="acct-title">${signup ? '회원가입' : '로그인'}</h2>
    <p class="acct-hint">로그인하면 내 관심 유형과 확인한 취약점을 저장해 어느 기기에서나 이어서 볼 수 있습니다.</p>
    <button type="button" class="acct-google" data-acct="google"${dis}>${GOOGLE_G}<span>Google 계정으로 ${signup ? '가입' : '로그인'}</span></button>
    ${IN_APP ? '<p class="acct-inapp">지금처럼 앱 안에서 연 화면에서는 Google 로그인이 막힐 수 있습니다. 그럴 때는 Chrome이나 Safari로 이 페이지를 열어 주세요. 이메일 로그인은 그대로 쓸 수 있습니다.</p>' : ''}
    <p class="acct-or"><span>또는 이메일로</span></p>
    <form data-form="${signup ? 'signup' : 'login'}" novalidate>
      <label>이메일<input name="email" type="email" inputmode="email" autocomplete="${signup ? 'email' : 'username'}" autocapitalize="off" spellcheck="false" required${dis}></label>
      <label>비밀번호${signup ? ' <small>(6자 이상)</small>' : ''}<input name="password" type="password" autocomplete="${signup ? 'new-password' : 'current-password'}" minlength="6" required${dis}></label>
      ${msg}
      <button type="submit" class="acct-primary"${dis}>${busy ? '처리 중…' : signup ? '가입하기' : '로그인'}</button>
    </form>
    <p class="acct-links">${signup ? '<button type="button" class="acct-link" data-acct="to-login">이미 회원이신가요? 로그인</button>' : '<button type="button" class="acct-link" data-acct="to-signup">처음이신가요? 회원가입</button><button type="button" class="acct-link" data-acct="reset">비밀번호를 잊었어요</button>'}</p>
    ${signup ? '<p class="acct-fine">가입하면 이메일 주소와 위 설정이 저장됩니다. 설정을 보관하는 데에만 씁니다.</p>' : ''}
    ${document.documentElement.dataset.stats ? '<p class="acct-fine">로그인해 있는 동안에는 접속 여부와 보고 있는 화면 이름이 관리자에게 표시됩니다.</p>' : ''}`;
}

// Firebase 오류를 사람이 읽을 수 있는 말로 바꾼다.
function explain(err) {
  const code = err?.code || '';
  const map = {
    'auth/invalid-email': '이메일 주소 형식이 올바르지 않습니다.',
    'auth/missing-email': '이메일 주소를 입력해 주세요.',
    'auth/missing-password': '비밀번호를 입력해 주세요.',
    'auth/weak-password': '비밀번호는 6자 이상으로 정해 주세요.',
    'auth/password-does-not-meet-requirements': '비밀번호가 조건에 맞지 않습니다. 더 길고 복잡하게 정해 주세요.',
    'auth/email-already-in-use': '이미 가입된 이메일입니다. 로그인하거나, Google로 가입했다면 Google 계정으로 로그인해 주세요.',
    'auth/invalid-credential': '이메일 또는 비밀번호가 맞지 않습니다.',
    'auth/wrong-password': '이메일 또는 비밀번호가 맞지 않습니다.',
    'auth/user-not-found': '이메일 또는 비밀번호가 맞지 않습니다.',
    'auth/user-disabled': '사용이 중지된 계정입니다.',
    'auth/too-many-requests': '시도가 너무 많았습니다. 잠시 뒤 다시 해 주세요.',
    'auth/network-request-failed': '네트워크에 연결하지 못했습니다. 연결을 확인하고 다시 해 주세요.',
    'auth/popup-blocked': '브라우저가 Google 로그인 창을 막았습니다. 팝업을 허용한 뒤 다시 눌러 주세요.',
    'auth/account-exists-with-different-credential': '같은 이메일로 다른 방식의 계정이 이미 있습니다. 처음 가입한 방식으로 로그인해 주세요.',
    'auth/unauthorized-domain': '이 사이트 주소가 Firebase에 등록되지 않았습니다. (Authentication → 설정 → 승인된 도메인)',
    'auth/operation-not-allowed': '이 로그인 방식이 Firebase에서 꺼져 있습니다. (Authentication → 로그인 방법)',
    'auth/configuration-not-found': 'Firebase에서 로그인 기능이 아직 켜지지 않았습니다. (Authentication → 시작하기)',
    'auth/api-key-not-valid.-please-pass-a-valid-api-key.': 'Firebase 연결 정보(apiKey)가 올바르지 않습니다.',
    'auth/invalid-api-key': 'Firebase 연결 정보(apiKey)가 올바르지 않습니다.',
    'auth/internal-error': '로그인 서버에 연결하지 못했습니다. 네트워크나 광고 차단 프로그램을 확인하고 다시 해 주세요.',
    'auth/web-storage-unsupported': '이 브라우저에서는 로그인 정보를 저장할 수 없습니다. 사생활 보호 모드를 끄거나 다른 브라우저로 열어 주세요.',
    'auth/operation-not-supported-in-this-environment': '이 브라우저에서는 이 로그인 방식을 쓸 수 없습니다. Chrome이나 Safari로 열어 주세요.',
  };
  if (code === 'auth/popup-closed-by-user' || code === 'auth/cancelled-popup-request' || code === 'auth/user-cancelled') return '';
  return map[code] || `처리하지 못했습니다. 잠시 뒤 다시 해 주세요.${code ? ` (${code})` : ''}`;
}
const LOAD_FAILED = '로그인 기능을 불러오지 못했습니다. 네트워크를 확인하고 다시 눌러 주세요.';

// 한 번에 하나만 처리한다. work가 돌려준 글은 초록 안내로, 오류는 빨간 안내로 보여 준다.
async function run(work) {
  if (busy) return;
  const values = typed();
  busy = true;
  notice = null;
  paintDialog();
  restore(values, true);
  let done = null;
  try {
    done = await work();
  } catch (err) {
    const text = err?.code ? explain(err) : LOAD_FAILED;
    if (err && !err.code) console.warn(err);
    notice = text ? { kind: 'error', text } : null;
  }
  busy = false;
  if (done === 'close') return;
  if (typeof done === 'string') notice = { kind: 'ok', text: done };
  if (!dialog.open) return;
  paintDialog();
  restore(values, false);
}
// 창을 다시 그린 뒤 입력하던 값을 돌려놓는다. 비밀번호는 처리 중일 때와 입력 확인에 걸렸을 때만 남긴다.
function restore(values, withPassword) {
  for (const [name, value] of Object.entries(values)) {
    const input = dialog.querySelector(`input[name="${name}"]`);
    if (input && (name !== 'password' || withPassword)) input.value = value;
  }
}
const typed = () => Object.fromEntries([...dialog.querySelectorAll('input[name]')].filter((i) => i.type !== 'checkbox').map((i) => [i.name, i.value]));

function googleSignIn() {
  const start = ({ auth, a }) => {
    const provider = new auth.GoogleAuthProvider();
    provider.setCustomParameters({ prompt: 'select_account' });
    return auth.signInWithPopup(a, provider);
  };
  // 이미 받아 둔 상태면 누른 그 순간에 창을 연다(브라우저의 팝업 차단을 피하려면 기다림 없이 열어야 한다).
  const opening = fb ? start(fb) : loadSdk().then(start);
  return run(async () => {
    await opening;
    finishSignIn('로그인했습니다.');
    return 'close';
  });
}
function finishSignIn(text) {
  if (mode !== 'setup') closeDialog(); // 첫 안내 창이 이미 떠 있으면 그대로 둔다
  toast(text);
}

function onSubmit(e) {
  e.preventDefault();
  const form = e.target;
  const kind = form.dataset.form;
  if (kind === 'watch' || kind === 'setup') {
    const types = TYPE_KEYS.filter((t) => form.querySelector(`input[value="${t}"]`).checked);
    draftTypes = types;
    if (!types.length) {
      notice = { kind: 'error', text: '관심 유형을 하나 이상 골라 주세요.' };
      return paintDialog();
    }
    return run(async () => {
      const ok = await writePrefs(
        () => ({ watchTypes: types, setup: true }),
        (prefs) => ((prefs.watchTypes = types), (prefs.setup = true)),
      );
      if (!ok) return null;
      draftTypes = null;
      if (kind === 'setup') {
        closeDialog();
        toast('관심 유형을 저장했습니다. 내 계정에서 언제든 바꿀 수 있습니다.');
        reloadIfWatchChanged();
        return 'close';
      }
      reloadIfWatchChanged();
      return '관심 유형을 저장했습니다.';
    });
  }
  const email = form.elements.email.value.trim();
  const password = form.elements.password.value;
  if (!email) return showError('이메일 주소를 입력해 주세요.', form.elements.email);
  if (!password) return showError('비밀번호를 입력해 주세요.', form.elements.password);
  if (kind === 'signup' && password.length < 6) return showError('비밀번호는 6자 이상으로 정해 주세요.', form.elements.password);
  run(async () => {
    const { auth, a } = await loadSdk();
    if (kind === 'signup') {
      const { user } = await auth.createUserWithEmailAndPassword(a, email, password);
      auth.sendEmailVerification(user).catch(() => {}); // 확인 메일은 보내기만 하고, 못 보내도 가입은 유지한다
      finishSignIn('가입했습니다. 확인 메일을 보냈으니 메일함을 확인해 주세요.');
    } else {
      await auth.signInWithEmailAndPassword(a, email, password);
      finishSignIn('로그인했습니다.');
    }
    return 'close';
  });
}
function showError(text, input) {
  const values = typed();
  notice = { kind: 'error', text };
  paintDialog();
  restore(values, true);
  dialog.querySelector(`input[name="${input.name}"]`)?.focus();
}

function onDialogClick(e) {
  e.stopPropagation(); // 창 안의 누름은 화면 쪽 처리로 넘기지 않는다
  if (e.target === dialog) return closeDialog(); // 창 바깥(어두운 부분)을 누름
  const hide = e.target.closest('[data-acct="hide"]');
  if (hide) {
    store.set(HIDE, hide.checked ? '1' : null);
    paintButtons();
    markSeen();
    return;
  }
  if (e.target.closest('a[data-acct="admin"]')) return openAdmin(e);
  const pressed = e.target.closest('button[data-acct]');
  const act = pressed?.dataset.acct;
  if (!act) return;
  if (act === 'close') return closeDialog();
  if (act === 'os-add' || act === 'os-del') {
    checkerTargets = readTargets();
    if (act === 'os-add') checkerTargets.push({ os: '', ver: '' });
    else checkerTargets.splice(Number(pressed.dataset.i), 1);
    notice = null;
    paintDialog();
    dialog.querySelector(act === 'os-add' ? '.acct-target:last-child [name="os"]' : '[data-acct="os-add"]').focus();
    return;
  }
  if (act === 'copy-prompt') {
    return Promise.resolve()
      .then(() => navigator.clipboard.writeText(checkerPrompt()))
      .then(
        () => (notice = { kind: 'ok', text: '복사했습니다. 쓰시는 AI에 붙여 넣어 주세요.' }),
        () => (notice = { kind: 'error', text: '복사하지 못했습니다. 요청문을 직접 선택해 복사해 주세요.' }),
      )
      .then(paintDialog);
  }
  if (act === 'to-signup' || act === 'to-login') {
    const email = dialog.querySelector('input[name="email"]')?.value || '';
    mode = act === 'to-signup' ? 'signup' : 'login';
    notice = null;
    paintDialog();
    dialog.querySelector('input[name="email"]').value = email;
    dialog.querySelector(`input[name="${email ? 'password' : 'email'}"]`).focus();
    return;
  }
  if (act === 'google') return googleSignIn();
  if (act === 'reset') {
    const email = dialog.querySelector('input[name="email"]').value.trim();
    if (!email) return showError('비밀번호를 다시 정할 이메일 주소를 먼저 입력해 주세요.', dialog.querySelector('input[name="email"]'));
    return run(async () => {
      const { auth, a } = await loadSdk();
      await auth.sendPasswordResetEmail(a, email);
      return '가입된 이메일이라면 비밀번호를 다시 정하는 메일을 보냈습니다. 메일함을 확인해 주세요.';
    });
  }
  if (act === 'setup-skip') {
    draftTypes = null;
    return run(async () => {
      const ok = await writePrefs(() => ({ setup: true }), (prefs) => (prefs.setup = true));
      if (!ok) return null;
      closeDialog();
      toast('팀 공통 설정을 씁니다. 내 계정에서 언제든 바꿀 수 있습니다.');
      return 'close';
    });
  }
  if (act === 'team') {
    draftTypes = null;
    return run(async () => {
      const ok = await writePrefs((fs) => ({ watchTypes: fs.deleteField(), setup: true }), (prefs) => ((prefs.watchTypes = null), (prefs.setup = true)));
      if (!ok) return null;
      reloadIfWatchChanged();
      return '팀 공통 설정으로 되돌렸습니다.';
    });
  }
  if (act === 'signout') {
    return run(async () => {
      const { auth, a } = await loadSdk();
      await auth.signOut(a);
      closeDialog();
      toast('로그아웃했습니다.');
      return 'close';
    });
  }
}

// ---- 짧은 안내 ----
let toastEl;
let toastTimer;
function toast(text) {
  if (!toastEl) {
    toastEl = document.createElement('p');
    toastEl.className = 'acct-toast';
    toastEl.setAttribute('role', 'status');
    document.body.append(toastEl);
  }
  toastEl.textContent = text;
  toastEl.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toastEl.classList.remove('show'), 4500);
}

// ---- 시작 ----
const css = document.createElement('link');
css.rel = 'stylesheet';
css.href = new URL('./account.css', import.meta.url).href;
document.head.append(css);

// '확인함'·'검사기 제작' 버튼은 어느 화면의 상세 창에 있든 여기서 처리한다. 화면 쪽 처리보다 먼저 받아서 넘기지 않는다.
document.addEventListener(
  'click',
  (e) => {
    const checker = e.target.closest?.('[data-checker]');
    if (checker) {
      e.stopPropagation();
      checkerText = checker.dataset.checker;
      return openDialog('checker');
    }
    const btn = e.target.closest?.('[data-seen]');
    if (!btn || !CVE.test(btn.dataset.seen)) return;
    e.stopPropagation();
    toggleSeen(btn.dataset.seen);
  },
  true,
);
new MutationObserver(queueMark).observe(document.documentElement, { childList: true, subtree: true });
// 다른 탭에서 로그인·로그아웃하거나 설정을 바꾸면 이 탭도 따라간다.
addEventListener('storage', (e) => {
  if (e.key === CACHE) {
    state = readCache();
    changed();
  } else if (e.key === HIDE) {
    paintButtons();
    markSeen();
  }
});
markSeen();
if (state.user) loadSdk().catch((err) => console.warn('로그인 상태를 확인하지 못했습니다.', err)); // 로그인한 적이 있으면 상태를 확인하고 설정을 새로 받는다
