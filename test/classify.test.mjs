import test from 'node:test';
import assert from 'node:assert/strict';
import { computeTier, classifyTypes, isSpecialNotice, computeThreat, severityOf } from '../lib/classify.mjs';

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
  assert.deepEqual(classifyTypes({ title: 'Unauthenticated SQL injection in login form' }), ['data', 'auth']);
  assert.deepEqual(classifyTypes({ desc: 'A crafted packet causes a denial-of-service.' }), ['dos']);
});

test('공격 유형: CWE 번호로 분류, 해당 없으면 빈 목록', () => {
  assert.deepEqual(classifyTypes({ desc: 'x', cwe: ['CWE-89'] }), ['data']);
  assert.deepEqual(classifyTypes({ desc: 'x', cwe: ['CWE-269', 'CWE-306'] }), ['priv', 'auth']);
  assert.deepEqual(classifyTypes({ title: 'Reflected XSS in search page', cwe: ['CWE-79'] }), []);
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
