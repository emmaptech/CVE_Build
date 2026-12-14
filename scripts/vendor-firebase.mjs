// Firebase 웹 프로그램(SDK)을 assets/vendor/firebase 로 복사한다. 판을 올릴 때만 쓴다.
// 사용: 임시 폴더에서 `npm install firebase@<판>` 한 뒤  node scripts/vendor-firebase.mjs <그 폴더>/node_modules/firebase
// 원본 파일은 서로를 Google 서버 주소로 불러오게 되어 있어, 같은 폴더의 파일을 불러오도록 그 주소만 바꾼다.
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const src = process.argv[2];
if (!src) throw new Error('firebase 패키지 폴더를 알려 주세요.');
const out = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../assets/vendor/firebase');
const { version, license } = JSON.parse(await fs.readFile(path.join(src, 'package.json'), 'utf8'));
await fs.mkdir(out, { recursive: true });
for (const name of ['firebase-app.js', 'firebase-auth.js', 'firebase-firestore-lite.js']) {
  let code = await fs.readFile(path.join(src, name), 'utf8');
  code = code.replaceAll(`https://www.gstatic.com/firebasejs/${version}/firebase-app.js`, './firebase-app.js').replace(/\n\/\/# sourceMappingURL=.*$/m, '');
  if (/from\s*"https?:/.test(code)) throw new Error(`${name}: 바꾸지 못한 외부 주소가 남아 있습니다.`);
  await fs.writeFile(path.join(out, name), code);
}
await fs.writeFile(path.join(out, 'README.md'), `# Firebase JavaScript SDK ${version}\n\nnpm의 \`firebase@${version}\` 패키지에 들어 있는 브라우저용 파일을 그대로 복사한 것입니다 (${license}, © Google LLC, https://github.com/firebase/firebase-js-sdk).\n파일끼리 불러오는 주소만 같은 폴더를 가리키도록 바꿨습니다. 판을 올리려면 \`scripts/vendor-firebase.mjs\`를 씁니다.\n`);
console.log(`firebase ${version} → ${out}`);
