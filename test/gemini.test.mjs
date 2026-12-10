import test from 'node:test';
import assert from 'node:assert/strict';
import { createTranslator, pickModels, sourceOf, GeminiError } from '../assets/gemini.js';

const MODELS = [
  { name: 'models/gemini-2.5-flash', supportedGenerationMethods: ['generateContent'] },
  { name: 'models/gemini-2.5-flash-lite', supportedGenerationMethods: ['generateContent'] },
  { name: 'models/gemini-2.5-flash-preview-tts', supportedGenerationMethods: ['generateContent'] },
  { name: 'models/gemini-2.5-pro', supportedGenerationMethods: ['generateContent'] },
  { name: 'models/text-embedding-004', supportedGenerationMethods: ['embedContent'] },
];

// 가짜 제미나이: handler(model, 입력, 요청)가 응답 본문이나 [상태, 본문]을 돌려준다.
function fake(t, handler) {
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (url, init = {}) => {
    const path = new URL(url).pathname;
    calls.push({ path, key: init.headers['x-goog-api-key'] });
    const reply = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
    if (path.endsWith('/models')) return reply(200, { models: MODELS });
    const model = /models\/(.+):generateContent$/.exec(path)[1];
    const input = JSON.parse(JSON.parse(init.body).contents[0].parts[0].text);
    const out = handler(model, input);
    return Array.isArray(out) ? reply(...out) : reply(200, { candidates: [{ content: { parts: [{ text: out }] } }] });
  });
  return calls;
}

test('모델 고르기: 가벼운 flash 계열 우선, 음성·임베딩·미리보기 제외', () => {
  assert.deepEqual(pickModels(MODELS), ['gemini-2.5-flash-lite', 'gemini-2.5-flash']);
  assert.deepEqual(pickModels([...MODELS, { name: 'models/gemini-flash-lite-latest', supportedGenerationMethods: ['generateContent'] }])[0], 'gemini-flash-lite-latest');
  assert.deepEqual(pickModels([{ name: 'models/gemini-3-pro', supportedGenerationMethods: ['generateContent'] }]), ['gemini-3-pro']);
  assert.deepEqual(pickModels(undefined), []);
});

test('원문 고르기: 제목이 없으면 CISA 목록의 이름', () => {
  assert.deepEqual(sourceOf({ t: 'A', d: 'B', kev: { name: 'K' } }), { title: 'A', description: 'B' });
  assert.deepEqual(sourceOf({ t: '', d: 'B', kev: { name: 'K' } }), { title: 'K', description: 'B' });
  assert.deepEqual(sourceOf({ t: '' }), { title: '', description: '' });
});

test('번역: 키는 헤더로만 보내고, 모델 목록은 한 번만 조회한다', async (t) => {
  const calls = fake(t, (model, input) => JSON.stringify({ title: `번역:${input.title}`, description: `번역:${input.description}` }));
  const translate = createTranslator('KEY', { base: 'https://example.test/v1beta' });
  assert.deepEqual(await translate({ title: 'T', description: 'D' }), { t: '번역:T', d: '번역:D', model: 'gemini-2.5-flash-lite' });
  await translate({ title: 'T2', description: 'D2' });
  assert.deepEqual(calls.map((c) => c.path), ['/v1beta/models', '/v1beta/models/gemini-2.5-flash-lite:generateContent', '/v1beta/models/gemini-2.5-flash-lite:generateContent']);
  assert.ok(calls.every((c) => c.key === 'KEY'));
});

test('번역: 코드 블록으로 감싼 응답도 읽는다', async (t) => {
  fake(t, () => '```json\n{"title":"가","description":"나"}\n```');
  assert.deepEqual(await createTranslator('KEY')({ title: 'T', description: 'D' }), { t: '가', d: '나', model: 'gemini-2.5-flash-lite' });
});

test('번역: 한도 초과·형식 오류는 다음 모델로 넘어간다', async (t) => {
  const calls = fake(t, (model) => (model.includes('lite') ? [429, { error: { message: 'Resource exhausted' } }] : '{"title":"가","description":"나"}'));
  assert.equal((await createTranslator('KEY')({ title: 'T', description: 'D' })).model, 'gemini-2.5-flash');
  assert.equal(calls.length, 3);
});

test('번역: 모든 모델이 한도 초과면 quota, 빈 결과면 empty, 형식 오류면 parse', async (t) => {
  fake(t, () => [429, { error: { message: 'Resource exhausted' } }]);
  await assert.rejects(createTranslator('KEY')({ title: 'T' }), (e) => e instanceof GeminiError && e.code === 'quota');
  t.mock.restoreAll();
  fake(t, () => '{"title":"","description":""}');
  await assert.rejects(createTranslator('KEY')({ title: 'T' }), (e) => e.code === 'empty');
  t.mock.restoreAll();
  fake(t, () => 'not json');
  await assert.rejects(createTranslator('KEY')({ title: 'T' }), (e) => e.code === 'parse');
});

test('번역: 키가 틀리면 다른 모델을 시도하지 않고 바로 멈춘다', async (t) => {
  t.mock.method(globalThis, 'fetch', async () => new Response(JSON.stringify({ error: { message: 'API key not valid. Please pass a valid API key.' } }), { status: 400 }));
  await assert.rejects(createTranslator('BAD')({ title: 'T' }), (e) => e.code === 'key');
  assert.equal(globalThis.fetch.mock.callCount(), 1);
});

test('번역: 연결 실패는 network, 쓸 모델이 없으면 nomodel', async (t) => {
  t.mock.method(globalThis, 'fetch', async () => {
    throw new TypeError('fetch failed');
  });
  await assert.rejects(createTranslator('KEY')({ title: 'T' }), (e) => e.code === 'network');
  t.mock.restoreAll();
  t.mock.method(globalThis, 'fetch', async () => new Response(JSON.stringify({ models: [] }), { status: 200 }));
  await assert.rejects(createTranslator('KEY')({ title: 'T' }), (e) => e.code === 'nomodel');
});

test('번역: 한 모델만 한도 초과이고 다른 모델이 다른 오류면 한도 초과를 대표 오류로 알린다', async (t) => {
  const quota = { error: { status: 'RESOURCE_EXHAUSTED', message: 'Quota exceeded', details: [{ '@type': 'type.googleapis.com/google.rpc.QuotaFailure', violations: [{ quotaId: 'GenerateRequestsPerMinutePerProjectPerModel-FreeTier' }] }, { '@type': 'type.googleapis.com/google.rpc.RetryInfo', retryDelay: '37.5s' }] } };
  fake(t, (model) => (model.includes('lite') ? [429, quota] : [503, { error: { status: 'UNAVAILABLE', message: 'overloaded' } }]));
  await assert.rejects(createTranslator('KEY')({ title: 'T' }), (e) => {
    assert.deepEqual([e.code, e.status, e.retryAfter, e.daily], ['quota', 429, 38, undefined]);
    assert.deepEqual(e.tried, [
      { model: 'gemini-2.5-flash-lite', code: 'quota', status: 429, reason: 'RESOURCE_EXHAUSTED' },
      { model: 'gemini-2.5-flash', code: 'http', status: 503, reason: 'UNAVAILABLE' },
    ]);
    return true;
  });
});

test('번역: 모든 모델이 하루 한도일 때만 하루 한도로 알린다', async (t) => {
  const daily = { error: { status: 'RESOURCE_EXHAUSTED', details: [{ violations: [{ quotaId: 'GenerateRequestsPerDayPerProjectPerModel-FreeTier' }] }] } };
  fake(t, () => [429, daily]);
  await assert.rejects(createTranslator('KEY')({ title: 'T' }), (e) => e.code === 'quota' && e.daily === true && e.retryAfter === undefined);
  t.mock.restoreAll();
  fake(t, (model) => [429, model.includes('lite') ? daily : { error: { message: 'slow down' } }]);
  await assert.rejects(createTranslator('KEY')({ title: 'T' }), (e) => e.code === 'quota' && e.daily === undefined);
});
