import { drizzle } from "drizzle-orm/postgres-js";
import postgres from "postgres";
import type { Env } from "../config/env.js";

export function createDb(env: Env) {
  const client = postgres(env.DATABASE_URL, {
    max: 10,
    idle_timeout: 20,
    connect_timeout: 10,
  });

  const db = drizzle(client);

  return { db, client };
}

export type Database = ReturnType<typeof createDb>["db"];
