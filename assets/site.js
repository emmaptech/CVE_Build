// 관리 페이지에서 정한 것(숨김·고정·메모·공지·장비 목록)을 모든 화면이 함께 쓰는 곳.
// 값은 수집기가 data/meta.json의 config에 실어 준다. 화면은 데이터를 받은 직후 setSite(meta.config)를 한 번 부른다.
// 위쪽(값을 읽는 함수들)은 화면(DOM)을 건드리지 않아 그대로 테스트할 수 있다.

const CVE = /^CVE-\d{4}-\d{4,}$/;
const list = (v) => (Array.isArray(v) ? v.filter((x) => typeof x === 'string') : []);
const empty = () => ({ hidden: new Set(), pinned: new Set(), notes: {}, notice: { text: '', level: 'info' }, appliance: { add: [], skip: [] }, statsUrl: '' });
let site = empty();

export function setSite(config) {
  site = empty();
  site.hidden = new Set(list(config?.hidden));
  site.pinned = new Set(list(config?.pinned).filter((id) => CVE.test(id)));
  for (const [id, memo] of Object.entries(config?.notes || {})) if (CVE.test(id) && typeof memo === 'string' && memo) site.notes[id] = memo;
  if (typeof config?.notice?.text === 'string') site.notice = { text: config.notice.text.trim(), level: config.notice.level === 'warn' ? 'warn' : 'info' };
  site.appliance = { add: list(config?.appliance?.add), skip: list(config?.appliance?.skip) };
  site.statsUrl = typeof config?.statsUrl === 'string' && /^https:\/\/[^\s"'<>]+$/.test(config.statsUrl) ? config.statsUrl.replace(/\/+$/, '') : '';
  return site;
}

export const isHidden = (id) => site.hidden.has(id);
export const isPinned = (id) => site.pinned.has(id);
export const noteOf = (id) => site.notes[id] || '';
export const applianceExtra = () => site.appliance;
export const statsUrl = () => site.statsUrl;
export const noticeOf = () => site.notice;
// 첫 화면에 올릴 것: 최근 기간 안에 올라온 것(관리자가 고정한 것은 기간이 지나도). 미평가와 숨긴 것은 뺀다.
export const onMain = (r, from) => (r.fa >= from || isPinned(r.id)) && r.tier <= 4 && !isHidden(r.id);
// 고정한 것 가운데 화면에 보여 줄 것(숨긴 것은 빼고, 급한 등급부터)
export const pinnedOf = (records) => records.filter((r) => isPinned(r.id) && !isHidden(r.id)).sort((a, b) => a.tier - b.tier || a.id.localeCompare(b.id));

// ---- 화면: 공지 띠와 '관리자 고정' 묶음 ----
// 두 디자인에서 함께 쓰므로 모양은 site.css에 따로 둔다. 글은 모두 textContent로만 넣는다.
const TIER = { 1: '긴급', 2: '높음', 3: '주의', 4: '보통', 5: '미평가' };
const CLOSED = 'cveboard.noticeClosed';
let strip;
const el = (tag, props = {}, kids = []) => {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...kids);
  return node;
};

// 띠를 둘 자리를 정한다. anchor 바로 뒤에 놓는다. 한 번만 만든다.
export function mountStrip(anchor) {
  if (strip?.isConnected || !anchor) return strip;
  if (!document.querySelector('link[data-site-css]')) {
    const css = el('link', { rel: 'stylesheet', href: new URL('./site.css', import.meta.url).href });
    css.dataset.siteCss = '';
    document.head.append(css);
  }
  strip = el('div', { className: 'site-strip' }, [el('div', { className: 'site-notice', hidden: true }), el('section', { className: 'site-pins', hidden: true })]);
  strip.querySelector('.site-pins').setAttribute('aria-label', '관리자가 고정한 취약점');
  anchor.after(strip);
  showNotice();
  return strip;
}

// 공지: 닫으면 같은 글은 이 탭에서 다시 보이지 않는다.
export function showNotice() {
  const box = strip?.querySelector('.site-notice');
  if (!box) return;
  const { text, level } = site.notice;
  let closed = '';
  try {
    closed = sessionStorage.getItem(CLOSED) || '';
  } catch {}
  box.hidden = !text || closed === text;
  if (box.hidden) return;
  box.className = `site-notice ${level}`;
  box.setAttribute('role', level === 'warn' ? 'alert' : 'status');
  const close = el('button', { type: 'button', textContent: '✕', title: '공지 닫기' });
  close.setAttribute('aria-label', '공지 닫기');
  close.addEventListener('click', () => {
    try {
      sessionStorage.setItem(CLOSED, text);
    } catch {}
    box.hidden = true;
  });
  box.replaceChildren(el('b', { textContent: level === 'warn' ? '중요 공지' : '공지' }), el('span', { textContent: text }), close);
}

// 관리자 고정: rows = [{ id, tier, title, sub }], open(id) = 누르면 상세 창을 여는 함수. rows가 비면 숨긴다.
export function showPins(rows, open) {
  const box = strip?.querySelector('.site-pins');
  if (!box) return;
  box.hidden = !rows.length;
  if (box.hidden) return box.replaceChildren();
  box.replaceChildren(
    el('h2', { textContent: `관리자 고정 ${rows.length}건` }),
    el(
      'div',
      { className: 'site-pin-list' },
      rows.map((r) => {
        const memo = noteOf(r.id);
        const btn = el('button', { type: 'button', className: 'site-pin' }, [
          el('i', { className: `t${r.tier}`, textContent: TIER[r.tier] || '' }),
          el('span', {}, [el('b', { textContent: r.title }), el('small', { textContent: [r.id, r.sub].filter(Boolean).join(' · ') }), ...(memo ? [el('em', { textContent: `메모: ${memo}` })] : [])]),
        ]);
        btn.dataset.pin = r.id;
        btn.addEventListener('click', (e) => {
          e.stopPropagation(); // 화면 쪽의 목록 처리와 겹치지 않게
          open(r.id);
        });
        return btn;
      }),
    ),
  );
}
export const hidePins = () => strip?.querySelector('.site-pins')?.setAttribute('hidden', '');
