-- 접속 집계와 관리 페이지 로그인 잠금에 쓰는 D1 데이터베이스의 표.
-- 여러 번 실행해도 되는 문장만 둔다(이미 있으면 그대로 둔다).

-- 날짜별 방문: 하루에 브라우저 하나당 한 줄. vid는 브라우저가 만든 임의의 번호, uid는 로그인한 회원 번호(없으면 비회원).
CREATE TABLE IF NOT EXISTS visits (day TEXT NOT NULL, vid TEXT NOT NULL, uid TEXT, views INTEGER NOT NULL DEFAULT 0, first INTEGER NOT NULL, last INTEGER NOT NULL, PRIMARY KEY (day, vid));

-- 접속 중: 브라우저 하나당 한 줄. 1분마다 seen이 갱신되고, 한동안 소식이 없으면 접속이 끝난 것으로 본다.
CREATE TABLE IF NOT EXISTS presence (vid TEXT PRIMARY KEY, uid TEXT, name TEXT, page TEXT NOT NULL, since INTEGER NOT NULL, seen INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS presence_seen ON presence (seen);

-- 관리 페이지 로그인 실패 기록(연달아 틀리면 잠시 막는 데 쓴다).
CREATE TABLE IF NOT EXISTS logins (ip TEXT NOT NULL, at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS logins_ip ON logins (ip, at);
