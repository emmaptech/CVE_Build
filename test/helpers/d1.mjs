// 테스트용 가짜 D1: Node에 들어 있는 SQLite로 Cloudflare D1의 쓰는 부분(prepare·bind·first·all·run·batch)만 흉내 낸다.
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';

export function fakeD1() {
  const db = new DatabaseSync(':memory:');
  db.exec(readFileSync(new URL('../../cloudflare/schema.sql', import.meta.url), 'utf8'));
  const exec = (sql, args) => (/^\s*SELECT/i.test(sql) ? { results: db.prepare(sql).all(...args).map((r) => ({ ...r })) } : (db.prepare(sql).run(...args), { results: [] }));
  const statement = (sql, args = []) => ({
    sql,
    args,
    bind: (...next) => statement(sql, next),
    first: async () => exec(sql, args).results[0] ?? null,
    all: async () => exec(sql, args),
    run: async () => exec(sql, args),
  });
  return {
    prepare: (sql) => statement(sql),
    batch: async (list) => list.map((s) => exec(s.sql, s.args)),
    rows: (sql, ...args) => db.prepare(sql).all(...args).map((r) => ({ ...r })),
  };
}
