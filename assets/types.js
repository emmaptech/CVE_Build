// 공격 유형의 이름과 한 줄 설명. 화면 여러 곳(목록, 찾아보기, 대시보드, 계정 창)이 함께 쓴다.
// 유형을 더하거나 뺄 때는 분류 규칙(lib/classify.mjs의 TYPE_RULES)과 열쇠 이름·순서를 맞춘다. (test/classify.test.mjs가 확인)
export const TYPE = {
  priv: '권한 탈취',
  rce: '원격 코드 실행',
  data: '데이터 침해',
  auth: '인증 우회',
  dos: '서비스 거부',
  mem: '메모리 손상',
  file: '파일 접근·경로 조작',
  inject: 'SQL 등 삽입',
  forge: '요청 위조',
  crypto: '암호화·인증서',
};
export const TYPE_HINT = {
  priv: '일반 계정이 관리자가 됨',
  rce: '멀리서 내 서버에 명령을 내림',
  data: '정보를 빼내거나 바꿈',
  auth: '로그인 없이 들어옴',
  dos: '서비스를 멈추게 함',
  mem: '버퍼 넘침 등 메모리를 망가뜨림',
  file: '서버의 파일을 마음대로 읽고 씀',
  inject: 'SQL·XML 등에 명령을 끼워 넣음',
  forge: '서버나 사용자가 원치 않는 요청을 보내게 함 (SSRF·CSRF)',
  crypto: '인증서·서명 확인이 빠지거나 암호가 약함',
};
export const TYPE_KEYS = Object.keys(TYPE);
