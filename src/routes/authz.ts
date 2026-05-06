import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { eq } from "drizzle-orm";
import { apiKeys, users } from "../db/schema/index.js";
import {
  checkTenantScope,
  listTenantScopes,
} from "../lib/authz.js";

const whoamiQuery = z.object({
  tenantId: z.string().uuid().optional(),
});

const checkBody = z.object({
  tenantId: z.string().uuid(),
  scope: z.string().min(1).max(255),
});

interface UserIdentity {
  kind: "user";
  id: string | null;
  externalUserId: string;
  email: string | null;
}

interface ApiKeyIdentity {
  kind: "api_key";
  id: string;
  tenantId: string;
  name: string;
  keyPrefix: string;
}

type Identity = UserIdentity | ApiKeyIdentity;

export default async function authzRoutes(app: FastifyInstance) {
  app.addHook("preHandler", app.authenticate);

  app.setErrorHandler((error, _request, reply) => {
    if (error instanceof z.ZodError) {
      return reply
        .status(400)
        .send({ error: "Validation error", details: error.issues });
    }
    throw error;
  });

  // ── GET /whoami[?tenantId=...] ────────────────────────────────────
  // Identity introspection. With tenantId, also returns the full set
  // of scopes the principal holds at that tenant (after walking the
  // ancestor chain and applying inherit/crosses-boundary semantics).
  app.get("/whoami", async (request) => {
    if (!request.principal) throw app.httpErrors.unauthorized();
    const { tenantId } = whoamiQuery.parse(request.query);

    const principal = request.principal;
    let identity: Identity;

    if (principal.kind === "user") {
      const [u] = await app.db
        .select({
          id: users.id,
          externalUserId: users.externalUserId,
          email: users.email,
        })
        .from(users)
        .where(eq(users.externalUserId, principal.externalUserId))
        .limit(1);
      identity = {
        kind: "user",
        id: u?.id ?? null,
        externalUserId: principal.externalUserId,
        email: u?.email ?? null,
      };
    } else {
      const [k] = await app.db
        .select({
          id: apiKeys.id,
          tenantId: apiKeys.tenantId,
          name: apiKeys.name,
          keyPrefix: apiKeys.keyPrefix,
        })
        .from(apiKeys)
        .where(eq(apiKeys.id, principal.apiKeyId))
        .limit(1);
      // Auth plugin already filtered out revoked keys; a missing row here
      // means the key was deleted between authentication and this query.
      if (!k) throw app.httpErrors.unauthorized();
      identity = {
        kind: "api_key",
        id: k.id,
        tenantId: k.tenantId,
        name: k.name,
        keyPrefix: k.keyPrefix,
      };
    }

    if (!tenantId) return { principal: identity };

    const scopes = await listTenantScopes(
      app.db,
      app.fga,
      principal,
      tenantId,
    );
    return { principal: identity, tenantId, scopes };
  });

  // ── POST /check ───────────────────────────────────────────────────
  // Single scope check. Body: { tenantId, scope }. Returns { allowed }.
  app.post("/check", async (request) => {
    if (!request.principal) throw app.httpErrors.unauthorized();
    const body = checkBody.parse(request.body);
    const allowed = await checkTenantScope(
      app.db,
      app.fga,
      request.principal,
      body.tenantId,
      body.scope,
    );
    return { allowed };
  });
}
