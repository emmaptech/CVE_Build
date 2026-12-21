// 번역 버튼: 누른 취약점 한 건만 Google 제미나이로 번역한다.
// 키는 방문자가 직접 입력해 그 브라우저에만 저장한다(공개 페이지에 키를 넣어 두지 않기 위해).
// 긴급 건은 수집할 때 미리 번역되어 데이터에 들어 있으므로(레코드의 ko) 이 버튼 없이 한글로 보인다.
import { createTranslator, sourceOf } from './gemini.js';

const KEY = 'cveboard.geminiKey';
const CACHE = 'cveboard.ko';
const MAX_CACHED = 500;

const store = {
  get(k) {
    try {
      return localStorage.getItem(k);
    } catch {
      return null;
    }
  },
  set(k, v) {
    try {
      v == null ? localStorage.removeItem(k) : localStorage.setItem(k, v);
    } catch {}
  },
};

store.set('cveboard.claudeKey', null); // 전에 쓰던 Claude 번역 키는 더 쓰이지 않으므로 브라우저에서 지운다
export const getKey = () => store.get(KEY) || '';
export const setKey = (key) => store.set(KEY, key ? key.trim() : null);

let cache = {};
try {
  cache = JSON.parse(store.get(CACHE) || '{}') || {};
} catch {}
export const cached = (id) => cache[id] || null;
function remember(id, value) {
  cache[id] = { ...value, at: Date.now() };
  const ids = Object.keys(cache);
  if (ids.length > MAX_CACHED) for (const old of ids.sort((a, b) => cache[a].at - cache[b].at).slice(0, ids.length - MAX_CACHED)) delete cache[old];
  store.set(CACHE, JSON.stringify(cache));
}

// code: 'key'(키 없음·잘못됨) | 'quota'(무료 한도) | 'fail'(그 외)
export class TranslateError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

const MESSAGE = {
  network: '제미나이에 연결하지 못했습니다. 네트워크를 확인해 주세요.',
  key: '제미나이 키가 올바르지 않습니다. 키를 다시 입력해 주세요.',
  quota: '제미나이 무료 사용 한도에 걸렸습니다. 잠시 뒤 다시 눌러 주세요.',
  nomodel: '이 키로 쓸 수 있는 제미나이 모델을 찾지 못했습니다.',
  empty: '번역 결과가 비어 있습니다. 다시 눌러 주세요.',
  parse: '번역 결과를 읽지 못했습니다. 다시 눌러 주세요.',
};

let translator;
let translatorKey;

export async function translateRecord(r) {
  const hit = cached(r.id);
  if (hit) return hit;
  const key = getKey();
  if (!key) throw new TranslateError('key', '제미나이 키를 먼저 입력해 주세요.');
  if (translatorKey !== key) [translator, translatorKey] = [createTranslator(key), key];
  try {
    const { t, d } = await translator(sourceOf(r));
    remember(r.id, { t, d });
    return cached(r.id);
  } catch (e) {
    const code = e.code === 'key' || e.code === 'quota' ? e.code : 'fail';
    throw new TranslateError(code, MESSAGE[e.code] || `번역에 실패했습니다${e.status ? ` (오류 ${e.status})` : ''}.`);
  }
}
