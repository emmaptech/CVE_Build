import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { computeTier, classifyTypes, refreshTypes, TYPE_RULES, isSpecialNotice, computeThreat, severityOf } from '../lib/classify.mjs';

test('등급: 실제 악용이면 점수와 상관없이 긴급', () => {
  assert.equal(computeTier({ score: 3.5, expl: null, kev: { d: '2026-12-09' } }), 1);
  assert.equal(computeTier({ score: null, expl: 'active', kev: null }), 1);
});

test('등급: 점수와 공격코드 공개 여부로 높음·주의·보통을 나눈다', () => {
  assert.equal(computeTier({ score: 9.0 }), 2);
  assert.equal(computeTier({ score: 8.9 }), 3);
  assert.equal(computeTier({ score: 7.0, expl: 'poc' }), 2);
  assert.equal(computeTier({ score: 6.9, expl: 'poc' }), 3);
  assert.equal(computeTier({ score: 6.9 }), 4);
  assert.equal(computeTier({ score: 2.1, expl: 'poc' }), 4);
  assert.equal(computeTier({ score: 0 }), 4);
});

test('등급: 점수가 없으면 미평가', () => {
  assert.equal(computeTier({ score: null }), 5);
  assert.equal(computeTier({ score: undefined, expl: 'poc' }), 5);
  assert.equal(severityOf(null), null);
});

test('공격 유형: 설명 문구로 분류', () => {
  assert.deepEqual(classifyTypes({ title: 'Azure API Management Elevation of Privilege Vulnerability' }), ['priv']);
  assert.deepEqual(classifyTypes({ desc: 'allows an unauthenticated attacker to execute arbitrary code' }), ['rce', 'auth']);
  assert.deepEqual(classifyTypes({ title: 'Unauthenticated SQL injection in login form' }), ['data', 'auth', 'inject']);
  assert.deepEqual(classifyTypes({ desc: 'A crafted packet causes a denial-of-service.' }), ['dos']);
});

test('공격 유형: CWE 번호로 분류, 해당 없으면 빈 목록', () => {
  assert.deepEqual(classifyTypes({ desc: 'x', cwe: ['CWE-89'] }), ['data', 'inject']);
  assert.deepEqual(classifyTypes({ desc: 'x', cwe: ['CWE-269', 'CWE-306'] }), ['priv', 'auth']);
  assert.deepEqual(classifyTypes({ title: 'Reflected XSS in search page', cwe: ['CWE-79'] }), []);
});

test('공격 유형: 새로 더한 다섯 가지 (메모리 손상, 파일 접근, 삽입, 요청 위조, 암호화·인증서)', () => {
  assert.deepEqual(classifyTypes({ title: 'Node.js Use After Free Vulnerability' }), ['mem']);
  assert.deepEqual(classifyTypes({ desc: 'x', cwe: ['CWE-787'] }), ['mem']);
  assert.deepEqual(classifyTypes({ desc: 'A symlink following issue lets a local user overwrite files.' }), ['file']);
  assert.deepEqual(classifyTypes({ desc: 'x', cwe: ['CWE-22'] }), ['data', 'file']); // 경로 조작은 전부터 데이터 침해로도 본다
  assert.deepEqual(classifyTypes({ desc: 'XML external entity processing in the importer' }), ['inject']);
  assert.deepEqual(classifyTypes({ title: 'SonicWall SMA1000 Server-Side Request Forgery Vulnerability' }), ['forge']);
  assert.deepEqual(classifyTypes({ desc: 'x', cwe: ['CWE-352'] }), ['forge']);
  assert.deepEqual(classifyTypes({ title: 'Improper Certificate Validation in updater' }), ['crypto']);
  assert.deepEqual(classifyTypes({ desc: 'x', cwe: ['CWE-347'] }), ['crypto']);
});

test('저장해 둔 레코드의 유형 다시 매기기: 전에 붙은 것은 두고 새로 찾은 것만 더한다', () => {
  // 옛 규칙으로 붙은 유형(rce)은 저장본의 잘린 설명으로는 다시 못 찾아도 남긴다
  assert.deepEqual(refreshTypes({ t: 'Heap-based buffer overflow in parser', d: '', cw: [], ty: ['rce'] }), ['rce', 'mem']);
  assert.deepEqual(refreshTypes({ t: 'x', d: 'x', cw: ['CWE-918'], ty: ['data'] }), ['data', 'forge']);
  // CISA 실제 악용 목록의 이름도 단서로 쓴다
  assert.deepEqual(refreshTypes({ t: 'Vendor advisory', d: 'x', kev: { name: 'Vendor Product Path Traversal Vulnerability' } }), ['data', 'file']);
  // 바뀔 것이 없으면 그대로, 여러 번 해도 같다
  const once = refreshTypes({ t: 'x', d: 'A crafted packet causes a denial-of-service.', ty: ['dos'] });
  assert.deepEqual(once, ['dos']);
  assert.deepEqual(refreshTypes({ t: 'x', d: 'A crafted packet causes a denial-of-service.', ty: once }), once);
  assert.deepEqual(refreshTypes({ t: 'x', d: 'x' }), []);
});

test('화면의 유형 이름표(assets/types.js)와 분류 규칙의 유형이 같다', async () => {
  const { TYPE, TYPE_HINT, TYPE_KEYS } = await import('../assets/types.js');
  assert.deepEqual(Object.keys(TYPE), Object.keys(TYPE_RULES));
  assert.deepEqual(Object.keys(TYPE_HINT), Object.keys(TYPE_RULES));
  assert.deepEqual(TYPE_KEYS, Object.keys(TYPE_RULES));
  assert.equal(TYPE_KEYS.length, 10);
  const cfg = JSON.parse(readFileSync(new URL('../config.json', import.meta.url), 'utf8'));
  for (const t of cfg.watchTypes) assert.ok(TYPE[t], `config.json의 관심 유형 ${t}`);
});

test('KISA 특별 공지는 제목으로 구분', () => {
  assert.equal(isSpecialNotice('PHP 신규 취약점(CVE-2026-115560) 임시 조치 권고'), true);
  assert.equal(isSpecialNotice('Synology NAS 대상 랜섬웨어 공격 주의 권고'), true);
  assert.equal(isSpecialNotice('Fortinet 제품 보안 업데이트 권고'), false);
  assert.equal(isSpecialNotice('MS 12월 보안 위협에 따른 정기 보안 업데이트 권고'), false);
});

test('위협 수준: 특별 공지 > 긴급이 KISA 공지에 포함 > 긴급 발생 > 평시', () => {
  const urgent = { id: 'CVE-1', tier: 1 };
  const urgentInKisa = { id: 'CVE-2', tier: 1, kisa: ['100'] };
  assert.equal(computeThreat({}).label, '평시');
  assert.equal(computeThreat({ recentUrgent: [urgent] }).label, '관심');
  assert.equal(computeThreat({ recentUrgent: [urgent, urgentInKisa] }).label, '경계');
  assert.equal(computeThreat({ recentUrgent: [urgentInKisa], recentNotices: [{ id: '1', special: false }] }).label, '경계');
  const severe = computeThreat({ recentUrgent: [urgentInKisa], recentNotices: [{ id: '9', special: true }] });
  assert.equal(severe.label, '심각');
  assert.equal(severe.step, 3);
});
