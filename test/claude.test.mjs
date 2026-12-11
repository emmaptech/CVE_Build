import test from 'node:test';
import assert from 'node:assert/strict';
import { createTranslator, sourceOf, ClaudeError } from '../assets/claude.js';

// 가짜 Claude: handler(입력, 요청 본문)가 번역 결과 문자열, 응답 본문 객체, 또는 [상태, 본문, 헤더]를 돌려준다.
function fake(t, handler) {
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (url, init = {}) => {
    const body = JSON.parse(init.body);
    calls.push({ path: new URL(url).pathname, headers: init.headers, body });
    const reply = (status, data, headers = {}) => new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json', ...headers } });
    const out = handler(JSON.parse(body.messages[0].content), body);
    if (Array.isArray(out)) return reply(...out);
    if (typeof out === 'string') return reply(200, { model: body.model, stop_reason: 'end_turn', content: [{ type: 'thinking', thinking: '' }, { type: 'text', text: out }] });
    return reply(200, out);
  });
  return calls;
}

test('원문 고르기: 제목이 없으면 CISA 목록의 이름', () => {
  assert.deepEqual(sourceOf({ t: 'A', d: 'B', kev: { name: 'K' } }), { title: 'A', description: 'B' });
  assert.deepEqual(sourceOf({ t: '', d: 'B', kev: { name: 'K' } }), { title: 'K', description: 'B' });
  assert.deepEqual(sourceOf({ t: '' }), { title: '', description: '' });
});

test('번역: 키는 헤더로만 보내고, 생각 블록은 건너뛰고 글만 읽는다', async (t) => {
  const calls = fake(t, (input) => JSON.stringify({ title: `번역:${input.title}`, description: `번역:${input.description}` }));
  const translate = createTranslator('KEY', { base: 'https://example.test' });
  assert.deepEqual(await translate({ title: 'T', description: 'D' }), { t: '번역:T', d: '번역:D', model: 'claude-opus-5-5' });
  assert.equal(calls.length, 1);
  const [{ path, headers, body }] = calls;
  assert.equal(path, '/v1/messages');
  assert.equal(headers['x-api-key'], 'KEY');
  assert.equal(headers['anthropic-dangerous-direct-browser-access'], 'true');
  assert.ok(!JSON.stringify(body).includes('KEY'));
  assert.equal(body.output_config.format.type, 'json_schema');
  assert.equal(body.fallbacks, 'default');
});

test('번역: 대체 모델이 답하면 그 모델 이름을 돌려준다', async (t) => {
  fake(t, () => ({
    model: 'claude-opus-4-8',
    stop_reason: 'end_turn',
    content: [{ type: 'fallback', from: { model: 'claude-opus-5-5' }, to: { model: 'claude-opus-4-8' } }, { type: 'text', text: '{"title":"가","description":"나"}' }],
  }));
  assert.deepEqual(await createTranslator('KEY')({ title: 'T', description: 'D' }), { t: '가', d: '나', model: 'claude-opus-4-8' });
});

test('번역: 거절이면 refusal, 빈 결과면 empty, 형식 오류면 parse', async (t) => {
  fake(t, () => ({ model: 'claude-opus-5-5', stop_reason: 'refusal', stop_details: { type: 'refusal', category: 'cyber' }, content: [] }));
  await assert.rejects(createTranslator('KEY')({ title: 'T' }), (e) => e instanceof ClaudeError && e.code === 'refusal' && e.reason === 'cyber');
  t.mock.restoreAll();
  fake(t, () => '{"title":"","description":""}');
  await assert.rejects(createTranslator('KEY')({ title: 'T' }), (e) => e.code === 'empty');
  t.mock.restoreAll();
  fake(t, () => 'not json');
  await assert.rejects(createTranslator('KEY')({ title: 'T' }), (e) => e.code === 'parse');
  t.mock.restoreAll();
  // 출력이 길이 제한에 걸려 글 없이 끝난 경우
  fake(t, () => ({ model: 'claude-opus-5-5', stop_reason: 'max_tokens', content: [{ type: 'thinking', thinking: '' }] }));
  await assert.rejects(createTranslator('KEY')({ title: 'T' }), (e) => e.code === 'parse');
});

test('번역: 키 문제는 key, 결제 문제는 billing, 그 밖의 응답 오류는 http', async (t) => {
  fake(t, () => [401, { type: 'error', error: { type: 'authentication_error', message: 'invalid x-api-key' } }]);
  await assert.rejects(createTranslator('BAD')({ title: 'T' }), (e) => e.code === 'key' && e.status === 401 && e.reason === 'authentication_error');
  t.mock.restoreAll();
  fake(t, () => [403, { type: 'error', error: { type: 'permission_error', message: 'no' } }]);
  await assert.rejects(createTranslator('BAD')({ title: 'T' }), (e) => e.code === 'key' && e.status === 403);
  t.mock.restoreAll();
  fake(t, () => [402, { type: 'error', error: { type: 'billing_error', message: 'no' } }]);
  await assert.rejects(createTranslator('KEY')({ title: 'T' }), (e) => e.code === 'billing' && e.status === 402);
  t.mock.restoreAll();
  fake(t, () => [529, { type: 'error', error: { type: 'overloaded_error', message: 'Overloaded' } }]);
  await assert.rejects(createTranslator('KEY')({ title: 'T' }), (e) => e.code === 'http' && e.status === 529 && e.reason === 'overloaded_error');
});

test('번역: 한도 초과는 quota. 기다릴 시간과 월 사용 한도 여부를 알린다', async (t) => {
  fake(t, () => [429, { type: 'error', error: { type: 'rate_limit_error', message: 'slow down' } }, { 'retry-after': '37.5' }]);
  await assert.rejects(createTranslator('KEY')({ title: 'T' }), (e) => {
    assert.deepEqual([e.code, e.status, e.reason, e.retryAfter, e.capped], ['quota', 429, 'rate_limit_error', 38, undefined]);
    return true;
  });
  t.mock.restoreAll();
  fake(t, () => [429, { type: 'error', error: { type: 'rate_limit_error', message: 'cap', details: { error_code: 'enforced_spend_limit_reached' } } }]);
  await assert.rejects(createTranslator('KEY')({ title: 'T' }), (e) => e.code === 'quota' && e.capped === true && e.retryAfter === undefined);
});

test('번역: 연결 실패는 network', async (t) => {
  t.mock.method(globalThis, 'fetch', async () => {
    throw new TypeError('fetch failed');
  });
  await assert.rejects(createTranslator('KEY')({ title: 'T' }), (e) => e.code === 'network');
});
