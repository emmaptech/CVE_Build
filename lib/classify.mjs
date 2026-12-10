// 등급·공격 유형·위협 수준 판정 규칙. 화면과 수집 스크립트가 같은 규칙을 쓰도록 한곳에 모아 둔다.

export const TIERS = { URGENT: 1, HIGH: 2, CAUTION: 3, NORMAL: 4, UNSCORED: 5 };

export function severityOf(score) {
  if (score == null) return null;
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  return 'low';
}

// 종합 등급: 실제 악용 > CVSS + 공격코드 공개 여부. 점수가 없으면 미평가.
export function computeTier({ score, expl, kev }) {
  if (kev || expl === 'active') return TIERS.URGENT;
  const sev = severityOf(score);
  if (sev == null) return TIERS.UNSCORED;
  const poc = expl === 'poc';
  if (sev === 'critical' || (sev === 'high' && poc)) return TIERS.HIGH;
  if (sev === 'high' || (sev === 'medium' && poc)) return TIERS.CAUTION;
  return TIERS.NORMAL;
}

// 공격 유형: 설명 문구(rx)나 CWE 번호(cwe) 중 하나라도 맞으면 해당 유형으로 본다.
export const TYPE_RULES = {
  priv: {
    rx: /privilege escalation|elevation of privilege|escalat\w+ (of )?privileges?|gain\w* (root|admin\w*|system)|root (access|privileges?|shell)|(as|with) root|SYSTEM privileges?/i,
    cwe: ['CWE-269', 'CWE-250', 'CWE-266', 'CWE-268', 'CWE-272', 'CWE-273'],
  },
  rce: {
    rx: /remote code execution|\bRCE\b|arbitrary (code|commands?)|command injection|code injection|execut\w+ (arbitrary )?(code|commands)/i,
    cwe: ['CWE-94', 'CWE-78', 'CWE-77', 'CWE-502', 'CWE-434', 'CWE-95', 'CWE-96'],
  },
  data: {
    rx: /information disclosure|disclos\w+ (of )?(sensitive|information)|sensitive (information|data)|SQL injection|\bSQLi\b|data (leak|exfiltrat)|read arbitrary files|(path|directory) traversal|credentials?/i,
    cwe: ['CWE-89', 'CWE-200', 'CWE-22', 'CWE-918', 'CWE-639', 'CWE-798', 'CWE-522', 'CWE-532', 'CWE-312', 'CWE-359', 'CWE-201', 'CWE-209', 'CWE-538'],
  },
  auth: {
    rx: /authentication bypass|bypass\w* (the )?authentication|unauthenticated|missing authorization|improper access control|without authentication/i,
    cwe: ['CWE-287', 'CWE-306', 'CWE-288', 'CWE-862', 'CWE-863', 'CWE-284', 'CWE-285'],
  },
  dos: {
    rx: /denial[- ]of[- ]service|\bDoS\b|crash/i,
    cwe: ['CWE-400', 'CWE-770', 'CWE-476', 'CWE-835'],
  },
};

export function classifyTypes({ title = '', desc = '', cwe = [] }) {
  const text = `${title} ${desc}`;
  const out = [];
  for (const [key, rule] of Object.entries(TYPE_RULES)) {
    if (rule.rx.test(text) || cwe.some((c) => rule.cwe.includes(c))) out.push(key);
  }
  return out;
}

// KISA 공지 중 '보안 업데이트 권고'가 아닌 특별 공지(임시 조치, 공격 주의 등)를 제목으로 구분한다.
const SPECIAL_RX = /임시\s*조치|공격\s*주의|대응\s*수칙|긴급|랜섬웨어|제로데이/;
export function isSpecialNotice(title = '') {
  return SPECIAL_RX.test(title);
}

// 오늘의 위협 수준. recentNotices/recentUrgent는 최근 24시간 안에 새로 확인된 것만 넘긴다.
export const THREAT = [
  { key: 'normal', label: '평시' },
  { key: 'watch', label: '관심' },
  { key: 'alert', label: '경계' },
  { key: 'severe', label: '심각' },
];
export function computeThreat({ recentNotices = [], recentUrgent = [] }) {
  const special = recentNotices.filter((n) => n.special);
  if (special.length) {
    return { step: 3, ...THREAT[3], reason: `KISA 특별 공지 ${special.length}건이 올라왔습니다.`, notices: special.map((n) => n.id) };
  }
  const inKisa = recentUrgent.filter((r) => r.kisa?.length);
  if (inKisa.length) {
    return { step: 2, ...THREAT[2], reason: `실제 악용이 확인된 취약점 ${inKisa.length}건이 KISA 공지에 포함되었습니다.`, cves: inKisa.map((r) => r.id) };
  }
  if (recentUrgent.length) {
    return { step: 1, ...THREAT[1], reason: `실제 악용이 확인된 취약점이 ${recentUrgent.length}건 새로 확인되었습니다.`, cves: recentUrgent.map((r) => r.id) };
  }
  return { step: 0, ...THREAT[0], reason: '최근 24시간 동안 실제 악용이 확인된 새 취약점이 없습니다.' };
}
