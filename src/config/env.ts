import { z } from "zod";
import dotenv from "dotenv";

dotenv.config();

const envSchema = z.object({
  NODE_ENV: z.enum(["development", "production", "test"]).default("development"),
  HOST: z.string().default("0.0.0.0"),
  PORT: z.coerce.number().int().positive().default(3001),

  // PostgreSQL
  DATABASE_URL: z.string().url().default("postgres://miramira:miramira@localhost:5432/miramira"),

  // OpenFGA
  OPENFGA_API_URL: z.string().url().default("http://localhost:8080"),
  OPENFGA_STORE_ID: z.string().optional(),
  OPENFGA_MODEL_ID: z.string().optional(),

  // Supabase JWKS
  JWKS_URL: z.string().url().optional(),

  // Supabase Auth Hook signing secret (Standard Webhooks format, e.g. "v1,whsec_...")
  SUPABASE_WEBHOOK_SECRET: z.string().optional(),

  // Email of the bootstrap admin. On signup, this user is auto-granted the
  // admin role at the master tenant. Other unsolicited signups are rejected.
  SEED_ADMIN: z.string().email().optional(),
});

export type Env = z.infer<typeof envSchema>;

export function parseEnv(): Env {
  const result = envSchema.safeParse(process.env);
  if (!result.success) {
    const formatted = result.error.flatten().fieldErrors;
    console.error("Invalid environment variables:", formatted);
    process.exit(1);
  }
  return result.data;
}
