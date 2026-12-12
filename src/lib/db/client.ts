import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import { Pool, type PoolClient } from 'pg';
import { seedSystemTemplates } from './seed';

export type DatabaseDriver = 'sqlite' | 'postgres';

export interface DbExecuteResult {
  changes: number;
}

export interface DbExecutor {
  readonly driver: DatabaseDriver;
  query<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T[]>;
  queryOne<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T | null>;
  execute(sql: string, params?: unknown[]): Promise<DbExecuteResult>;
}

export interface DbHealthResult {
  ok: boolean;
  driver: DatabaseDriver;
  detail?: string;
}

export interface DbClient extends DbExecutor {
  transaction<T>(fn: (tx: DbExecutor) => Promise<T>): Promise<T>;
  healthCheck(): Promise<DbHealthResult>;
  close(): Promise<void>;
}

export interface CreateDbClientOptions {
  driver?: DatabaseDriver;
  sqlitePath?: string;
  databaseUrl?: string;
  skipMigrations?: boolean;
  skipSeed?: boolean;
}

/**
 * Converts `?` positional placeholders (outside single-quoted SQL literals) to PostgreSQL `$1, $2, ...`.
 */
export function convertPlaceholdersToPg(sql: string): string {
  let out = '';
  let paramIdx = 1;
  let inSingleQuote = false;

  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i]!;
    if (ch === "'") {
      out += ch;
      if (inSingleQuote && sql[i + 1] === "'") {
        out += "'";
        i++;
      } else {
        inSingleQuote = !inSingleQuote;
      }
    } else if (ch === '?' && !inSingleQuote) {
      out += `$${paramIdx++}`;
    } else {
      out += ch;
    }
  }

  return out;
}

function normalizeSqliteParams(params: unknown[]): SQLInputValue[] {
  return params.map((value): SQLInputValue => {
    if (value === undefined || value === null) {
      return null;
    }
    if (typeof value === 'boolean') {
      return value ? 1 : 0;
    }
    if (
      typeof value === 'number' ||
      typeof value === 'bigint' ||
      typeof value === 'string' ||
      ArrayBuffer.isView(value)
    ) {
      return value as SQLInputValue;
    }
    if (value instanceof Date) {
      return value.toISOString();
    }
    return JSON.stringify(value);
  });
}

function normalizePgParams(params: unknown[]): unknown[] {
  return params.map((value) => (value === undefined ? null : value));
}

function resolveMigrationPath(driver: DatabaseDriver): string {
  const filename = '001_init.sql';
  const cwdCandidate = path.resolve(process.cwd(), 'migrations', driver, filename);
  if (fs.existsSync(cwdCandidate)) {
    return cwdCandidate;
  }

  const moduleDir = path.dirname(fileURLToPath(import.meta.url));
  const relCandidate = path.resolve(moduleDir, '../../../migrations', driver, filename);
  if (fs.existsSync(relCandidate)) {
    return relCandidate;
  }

  throw new Error(
    `Migration file not found for driver "${driver}". Checked "${cwdCandidate}" and "${relCandidate}".`,
  );
}

class SqliteDbClient implements DbClient {
  public readonly driver: DatabaseDriver = 'sqlite';
  private readonly db: DatabaseSync;
  private txQueue: Promise<void> = Promise.resolve();
  private closed = false;

  constructor(sqlitePath: string) {
    const isMemory = sqlitePath === ':memory:' || sqlitePath.startsWith('file::memory:');
    if (!isMemory) {
      const resolved = path.resolve(sqlitePath);
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
      this.db = new DatabaseSync(resolved, {
        timeout: 5000,
        enableForeignKeyConstraints: true,
      });
    } else {
      this.db = new DatabaseSync(sqlitePath, {
        timeout: 5000,
        enableForeignKeyConstraints: true,
      });
    }

    this.db.exec(
      'PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;',
    );
  }

  public execRaw(sql: string): void {
    this.db.exec(sql);
  }

  public async query<T = Record<string, unknown>>(
    sql: string,
    params: unknown[] = [],
  ): Promise<T[]> {
    const stmt = this.db.prepare(sql);
    const bound = normalizeSqliteParams(params);
    return stmt.all(...bound) as T[];
  }

  public async queryOne<T = Record<string, unknown>>(
    sql: string,
    params: unknown[] = [],
  ): Promise<T | null> {
    const stmt = this.db.prepare(sql);
    const bound = normalizeSqliteParams(params);
    const row = stmt.get(...bound) as T | undefined;
    return row ?? null;
  }

  public async execute(sql: string, params: unknown[] = []): Promise<DbExecuteResult> {
    const stmt = this.db.prepare(sql);
    const bound = normalizeSqliteParams(params);
    const result = stmt.run(...bound);
    return { changes: Number(result.changes) };
  }

  public async transaction<T>(fn: (tx: DbExecutor) => Promise<T>): Promise<T> {
    // Serialize async transactions on the single SQLite DatabaseSync handle so
    // interleaved microtasks never overlap BEGIN IMMEDIATE blocks.
    let release!: () => void;
    const prev = this.txQueue;
    this.txQueue = new Promise<void>((resolve) => {
      release = resolve;
    });

    await prev;
    try {
      this.db.exec('BEGIN IMMEDIATE');
      const txExecutor: DbExecutor = {
        driver: 'sqlite',
        query: (sql, params) => this.query(sql, params),
        queryOne: (sql, params) => this.queryOne(sql, params),
        execute: (sql, params) => this.execute(sql, params),
      };
      try {
        const result = await fn(txExecutor);
        this.db.exec('COMMIT');
        return result;
      } catch (err) {
        try {
          if (this.db.isTransaction) {
            this.db.exec('ROLLBACK');
          }
        } catch {
          // Ignore rollback failure if connection already aborted
        }
        throw err;
      }
    } finally {
      release();
    }
  }

  public async healthCheck(): Promise<DbHealthResult> {
    try {
      const row = await this.queryOne<{ ok: number }>('SELECT 1 AS ok');
      return {
        ok: row?.ok === 1,
        driver: 'sqlite',
      };
    } catch (err) {
      return {
        ok: false,
        driver: 'sqlite',
        detail: err instanceof Error ? err.message : 'SQLite health check failed',
      };
    }
  }

  public async close(): Promise<void> {
    if (!this.closed) {
      this.closed = true;
      if (this.db.isOpen) {
        this.db.close();
      }
    }
  }
}

class PostgresExecutor implements DbExecutor {
  public readonly driver: DatabaseDriver = 'postgres';

  constructor(private readonly runner: Pool | PoolClient) {}

  public async query<T = Record<string, unknown>>(
    sql: string,
    params: unknown[] = [],
  ): Promise<T[]> {
    const pgSql = convertPlaceholdersToPg(sql);
    const res = await this.runner.query(pgSql, normalizePgParams(params));
    return res.rows as T[];
  }

  public async queryOne<T = Record<string, unknown>>(
    sql: string,
    params: unknown[] = [],
  ): Promise<T | null> {
    const rows = await this.query<T>(sql, params);
    return rows[0] ?? null;
  }

  public async execute(sql: string, params: unknown[] = []): Promise<DbExecuteResult> {
    const pgSql = convertPlaceholdersToPg(sql);
    const res = await this.runner.query(pgSql, normalizePgParams(params));
    return { changes: res.rowCount ?? 0 };
  }
}

class PostgresDbClient implements DbClient {
  public readonly driver: DatabaseDriver = 'postgres';
  private readonly pool: Pool;
  private readonly executor: PostgresExecutor;
  private closed = false;

  constructor(databaseUrl: string) {
    this.pool = new Pool({
      connectionString: databaseUrl,
      max: 20,
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 10_000,
    });
    this.executor = new PostgresExecutor(this.pool);
  }

  public async execRaw(sql: string): Promise<void> {
    await this.pool.query(sql);
  }

  public query<T = Record<string, unknown>>(
    sql: string,
    params: unknown[] = [],
  ): Promise<T[]> {
    return this.executor.query<T>(sql, params);
  }

  public queryOne<T = Record<string, unknown>>(
    sql: string,
    params: unknown[] = [],
  ): Promise<T | null> {
    return this.executor.queryOne<T>(sql, params);
  }

  public execute(sql: string, params: unknown[] = []): Promise<DbExecuteResult> {
    return this.executor.execute(sql, params);
  }

  public async transaction<T>(fn: (tx: DbExecutor) => Promise<T>): Promise<T> {
    const client = await this.pool.connect();
    const txExecutor = new PostgresExecutor(client);
    try {
      await client.query('BEGIN');
      const result = await fn(txExecutor);
      await client.query('COMMIT');
      return result;
    } catch (err) {
      try {
        await client.query('ROLLBACK');
      } catch {
        // Ignore rollback errors on dropped connections
      }
      throw err;
    } finally {
      client.release();
    }
  }

  public async healthCheck(): Promise<DbHealthResult> {
    try {
      const row = await this.queryOne<{ ok: number }>('SELECT 1 AS ok');
      return {
        ok: row?.ok === 1,
        driver: 'postgres',
      };
    } catch (err) {
      return {
        ok: false,
        driver: 'postgres',
        detail: err instanceof Error ? err.message : 'PostgreSQL health check failed',
      };
    }
  }

  public async close(): Promise<void> {
    if (!this.closed) {
      this.closed = true;
      await this.pool.end();
    }
  }
}

export function resolveDatabaseDriver(override?: DatabaseDriver): DatabaseDriver {
  const raw = (override ?? process.env.DATABASE_DRIVER ?? 'sqlite').trim().toLowerCase();
  if (raw === 'sqlite' || raw === 'postgres') {
    return raw;
  }
  throw new Error(
    `Unsupported DATABASE_DRIVER "${raw}". Expected "sqlite" or "postgres".`,
  );
}

export async function createDbClient(
  options: CreateDbClientOptions = {},
): Promise<DbClient> {
  const driver = resolveDatabaseDriver(options.driver);

  if (driver === 'sqlite') {
    const sqlitePath =
      options.sqlitePath ?? process.env.SQLITE_PATH ?? './data/cipherintake.db';
    const client = new SqliteDbClient(sqlitePath);
    if (!options.skipMigrations) {
      const migrationSql = fs.readFileSync(resolveMigrationPath('sqlite'), 'utf8');
      client.execRaw(migrationSql);
    }
    if (!options.skipSeed) {
      await seedSystemTemplates(client);
    }
    return client;
  }

  const databaseUrl = options.databaseUrl ?? process.env.DATABASE_URL;
  if (!databaseUrl) {
    throw new Error('DATABASE_URL is required when DATABASE_DRIVER=postgres.');
  }

  const client = new PostgresDbClient(databaseUrl);
  if (!options.skipMigrations) {
    const migrationSql = fs.readFileSync(resolveMigrationPath('postgres'), 'utf8');
    await client.execRaw(migrationSql);
  }
  if (!options.skipSeed) {
    await seedSystemTemplates(client);
  }
  return client;
}

interface GlobalDbHolder {
  __cipherintakeDbPromise?: Promise<DbClient>;
  __cipherintakeDbInstance?: DbClient;
}

const globalHolder = globalThis as unknown as GlobalDbHolder;

export async function getDb(): Promise<DbClient> {
  if (globalHolder.__cipherintakeDbInstance) {
    return globalHolder.__cipherintakeDbInstance;
  }
  if (!globalHolder.__cipherintakeDbPromise) {
    globalHolder.__cipherintakeDbPromise = createDbClient()
      .then((client) => {
        globalHolder.__cipherintakeDbInstance = client;
        return client;
      })
      .catch((err) => {
        globalHolder.__cipherintakeDbPromise = undefined;
        throw err;
      });
  }
  return globalHolder.__cipherintakeDbPromise;
}

export async function resetDbInstanceForTests(): Promise<void> {
  const pending = globalHolder.__cipherintakeDbPromise;
  const instance = globalHolder.__cipherintakeDbInstance;
  globalHolder.__cipherintakeDbPromise = undefined;
  globalHolder.__cipherintakeDbInstance = undefined;

  if (instance) {
    await instance.close();
  } else if (pending) {
    try {
      const resolved = await pending;
      await resolved.close();
    } catch {
      // Ignore initialization errors during test teardown
    }
  }
}
