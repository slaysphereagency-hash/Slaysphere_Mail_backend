// Thin better-sqlite3-compatible wrapper over Node's built-in `node:sqlite` (Node >= 22.5).
// No native module to compile, so `npm install` never fails on build tools.
import { DatabaseSync, type StatementSync } from 'node:sqlite';

type Bindable = null | number | bigint | string | Uint8Array;

function norm(args: unknown[]): Bindable[] {
  return args.map((v) => {
    if (v === undefined || v === null) return null;
    if (typeof v === 'boolean') return v ? 1 : 0;
    return v as Bindable;
  });
}

class Statement {
  private readonly stmt: StatementSync;
  constructor(stmt: StatementSync) {
    this.stmt = stmt;
  }
  run(...args: unknown[]): { changes: number | bigint; lastInsertRowid: number | bigint } {
    return this.stmt.run(...norm(args));
  }
  get(...args: unknown[]): unknown {
    return this.stmt.get(...norm(args));
  }
  all(...args: unknown[]): unknown[] {
    return this.stmt.all(...norm(args));
  }
}

export class Database {
  private readonly conn: DatabaseSync;
  constructor(file: string) {
    this.conn = new DatabaseSync(file);
  }
  pragma(text: string): void {
    this.conn.exec(`PRAGMA ${text}`);
  }
  exec(sql: string): void {
    this.conn.exec(sql);
  }
  prepare(sql: string): Statement {
    return new Statement(this.conn.prepare(sql));
  }
  transaction<A extends unknown[], R>(fn: (...args: A) => R): (...args: A) => R {
    return (...args: A): R => {
      this.conn.exec('BEGIN');
      try {
        const result = fn(...args);
        this.conn.exec('COMMIT');
        return result;
      } catch (err) {
        try {
          this.conn.exec('ROLLBACK');
        } catch {
          // ignore
        }
        throw err;
      }
    };
  }
  close(): void {
    this.conn.close();
  }
}
export type { Database as Db };
