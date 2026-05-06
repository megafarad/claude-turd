import type { FastifyInstance, FastifyRequest, FastifyReply } from "fastify";
import fp from "fastify-plugin";
import { createRemoteJWKSet, jwtVerify } from "jose";
import { eq, and, isNull } from "drizzle-orm";
import { timingSafeEqual, createHash } from "node:crypto";
import { apiKeys } from "../db/schema/index.js";
import type { Env } from "../config/env.js";

export type Principal =
  | { kind: "user"; externalUserId: string }
  | { kind: "api_key"; apiKeyId: string };

function hashKey(raw: string): string {
  return createHash("sha256").update(raw).digest("hex");
}

async function authPlugin(app: FastifyInstance, opts: { env: Env }) {
  const jwks = opts.env.JWKS_URL
    ? createRemoteJWKSet(new URL(opts.env.JWKS_URL))
    : null;

  app.decorateRequest<Principal | null>("principal", null);

  app.decorate(
    "authenticate",
    async (request: FastifyRequest, _reply: FastifyReply) => {
      const header = request.headers.authorization;
      if (!header) {
        throw app.httpErrors.unauthorized("Missing Authorization header");
      }

      // ── Bearer token (Supabase JWT) ──────────────────────────────
      if (header.startsWith("Bearer ")) {
        if (!jwks) {
          throw app.httpErrors.unauthorized(
            "JWT authentication is not configured",
          );
        }
        const token = header.slice(7);
        try {
          const { payload } = await jwtVerify(token, jwks);
          if (!payload.sub) {
            throw app.httpErrors.unauthorized("JWT missing sub claim");
          }
          request.principal = { kind: "user", externalUserId: payload.sub };
          return;
        } catch (err) {
          // Re-throw our own HTTP errors; wrap everything else
          if (err && typeof err === "object" && "statusCode" in err) throw err;
          throw app.httpErrors.unauthorized("Invalid JWT");
        }
      }

      // ── API key ──────────────────────────────────────────────────
      if (header.startsWith("ApiKey ")) {
        const rawKey = header.slice(7);
        if (rawKey.length < 8) {
          throw app.httpErrors.unauthorized("Invalid API key");
        }

        const prefix = rawKey.slice(0, 8);
        const rows = await app.db
          .select()
          .from(apiKeys)
          .where(and(eq(apiKeys.keyPrefix, prefix), isNull(apiKeys.revokedAt)))
          .limit(1);
        const row = rows[0];

        if (!row) {
          throw app.httpErrors.unauthorized("Invalid API key");
        }

        if (row.expiresAt && row.expiresAt < new Date()) {
          throw app.httpErrors.unauthorized("API key expired");
        }

        // Timing-safe hash comparison
        const submittedHash = Buffer.from(hashKey(rawKey), "utf8");
        const storedHash = Buffer.from(row.keyHash, "utf8");
        if (
          submittedHash.length !== storedHash.length ||
          !timingSafeEqual(submittedHash, storedHash)
        ) {
          throw app.httpErrors.unauthorized("Invalid API key");
        }

        request.principal = { kind: "api_key", apiKeyId: row.id };

        // Update last-used timestamp (best-effort, non-blocking)
        app.db
          .update(apiKeys)
          .set({ lastUsedAt: new Date() })
          .where(eq(apiKeys.id, row.id))
          .then(
            () => {},
            (err) => {
              app.log.warn(
                { err, apiKeyId: row.id },
                "Failed to update API key lastUsedAt",
              );
            },
          );

        return;
      }

      throw app.httpErrors.unauthorized(
        "Unsupported Authorization scheme — use Bearer or ApiKey",
      );
    },
  );
}

export default fp(authPlugin, {
  name: "auth",
  dependencies: ["@fastify/sensible"],
});

// ── Module augmentation ──────────────────────────────────────────────
declare module "fastify" {
  interface FastifyRequest {
    principal: Principal | null;
  }
  interface FastifyInstance {
    authenticate: (
      request: FastifyRequest,
      reply: FastifyReply,
    ) => Promise<void>;
  }
}
