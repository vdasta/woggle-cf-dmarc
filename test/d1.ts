import { DatabaseSync } from "node:sqlite";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

/** A tiny in-memory stand-in for the D1 API surface this Worker uses, backed by node:sqlite. */
export function createTestD1(): D1Database {
  const db = new DatabaseSync(":memory:");
  const dir = join(__dirname, "..", "migrations");
  for (const f of readdirSync(dir).sort()) db.exec(readFileSync(join(dir, f), "utf8"));

  class Stmt {
    constructor(private sql: string, private params: unknown[] = []) {}
    bind(...params: unknown[]) {
      for (const value of params) {
        if (typeof value === "string" && Buffer.byteLength(value) > 2_000_000) {
          throw new Error("D1 bound string exceeds 2 MB");
        }
      }
      return new Stmt(this.sql, params);
    }
    async first<T>() {
      return (db.prepare(this.sql).get(...(this.params as any[])) as T) ?? null;
    }
    async all<T>() {
      return { results: db.prepare(this.sql).all(...(this.params as any[])) as T[], success: true, meta: {} };
    }
    async run() {
      db.prepare(this.sql).run(...(this.params as any[]));
      return { success: true, meta: {} };
    }
  }
  return {
    prepare: (sql: string) => new Stmt(sql),
    batch: async (stmts: Stmt[]) => {
      db.exec("BEGIN");
      try {
        const out = [];
        for (const s of stmts) out.push(await s.run());
        db.exec("COMMIT");
        return out;
      } catch (e) {
        db.exec("ROLLBACK");
        throw e;
      }
    },
    exec: async (sql: string) => db.exec(sql),
  } as unknown as D1Database;
}

export function createTestR2() {
  const objects = new Map<string, ArrayBuffer>();
  return {
    objects,
    get: async (key: string) => {
      const data = objects.get(key);
      return data ? { body: new Response(data).body } : null;
    },
    put: async (key: string, value: ArrayBuffer) => {
      objects.set(key, value);
      return {};
    },
  } as unknown as R2Bucket & { objects: Map<string, ArrayBuffer> };
}
