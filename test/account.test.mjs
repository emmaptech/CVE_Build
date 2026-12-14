// 로그인에 쓰는 파일들의 기본 점검 (브라우저 동작은 Firebase 에뮬레이터로 따로 확인한다)
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { firebaseConfig } from '../assets/firebase-config.js';

const dir = new URL('../assets/vendor/firebase/', import.meta.url);

test('복사해 둔 Firebase 프로그램은 외부 주소의 파일을 불러오지 않는다', () => {
  const files = readdirSync(dir).filter((f) => f.endsWith('.js'));
  assert.deepEqual(files.sort(), ['firebase-app.js', 'firebase-auth.js', 'firebase-firestore-lite.js']);
  for (const f of files) {
    const src = readFileSync(new URL(f, dir), 'utf8');
    const remote = [...src.matchAll(/(?:from|import)\s*\(?\s*["'](https?:[^"']+)["']/g)].map((m) => m[1]);
    assert.deepEqual(remote, [], `${f}가 외부 파일을 불러옴`);
  }
});

test('Firebase 연결 정보에는 공개용 값만 있다', () => {
  assert.deepEqual(Object.keys(firebaseConfig).sort(), ['apiKey', 'appId', 'authDomain', 'messagingSenderId', 'projectId', 'storageBucket']);
  for (const v of Object.values(firebaseConfig)) assert.equal(typeof v, 'string');
  assert.match(firebaseConfig.authDomain, /^[a-z0-9-]+\.firebaseapp\.com$/);
  const all = JSON.stringify(firebaseConfig);
  assert.doesNotMatch(all, /private_key|client_secret|BEGIN [A-Z ]*KEY/); // 서비스 계정 키·클라이언트 보안 비밀이 섞여 들어가지 않게
});

test('Firestore 규칙은 본인 문서만 허용한다', () => {
  const rules = readFileSync(new URL('../firestore.rules', import.meta.url), 'utf8');
  assert.match(rules, /match \/users\/\{uid\}/);
  assert.match(rules, /request\.auth != null && request\.auth\.uid == uid/);
  // 관리자 문서는 확인된 이메일의 본인만 읽고, 아무도 쓰지 못한다.
  assert.match(rules, /match \/admins\/\{email\}/);
  assert.match(rules, /allow get: if request\.auth != null && request\.auth\.token\.email_verified == true && request\.auth\.token\.email\.lower\(\) == email;/);
  assert.equal((rules.match(/allow /g) || []).length, 2);
});
