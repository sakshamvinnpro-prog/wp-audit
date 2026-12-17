import { drizzle, type NodePgDatabase } from "drizzle-orm/node-postgres";
import { Pool } from "pg";
import * as schema from "./schema.js";

export type Database = NodePgDatabase<typeof schema>;

export interface DbConnection {
  db: Database;
  pool: Pool;
}

/**
 * Creates a PostgreSQL connection pool and Drizzle client bound to the WP Audit schema.
 */
export function createDb(databaseUrl: string): DbConnection {
  const pool = new Pool({ connectionString: databaseUrl });
  const db = drizzle(pool, { schema });
  return { db, pool };
}

/**
 * Creates a Drizzle client using `process.env.DATABASE_URL`.
 */
export function getDbFromEnv(): DbConnection {
  const databaseUrl = process.env.DATABASE_URL;
  if (!databaseUrl) {
    throw new Error("DATABASE_URL environment variable is not set.");
  }
  return createDb(databaseUrl);
}
