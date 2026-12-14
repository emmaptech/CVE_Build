// Firebase 프로젝트 연결 정보.
// 비밀 값이 아니다. 웹페이지에 그대로 넣어 공개하도록 만들어진 식별 정보이고,
// 보호는 Firebase의 '승인된 도메인'과 Firestore 규칙(본인만 자기 데이터를 읽고 쓴다)이 맡는다.
// 관리자용 서비스 계정 키는 비밀이므로 이 저장소에 넣지 않는다.
export const firebaseConfig = {
  apiKey: 'AIzaSyC8poRa6gIDPbe8-HtGa81AHhbO1UT1XlI',
  authDomain: 'cve-board.firebaseapp.com',
  projectId: 'cve-board',
  storageBucket: 'cve-board.firebasestorage.app',
  messagingSenderId: '419786008109',
  appId: '1:419786008109:web:618ef1ea01048a6100baa4',
};
