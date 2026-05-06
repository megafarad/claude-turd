import type { FastifyInstance } from "fastify";
import type { TupleKey, TupleKeyWithoutCondition } from "@openfga/sdk";
import { z } from "zod";
import { and, eq, isNull, sql } from "drizzle-orm";
import { createHash, randomBytes } from "node:crypto";
import {
  tenants,
  roles,
  scopes,
  roleScopeAssignments,
  apiKeys,
  apiKeyRoleAssignments,
} from "../db/schema/index.js";
import {
  checkTenantScope,
  fgaScopeObject,
  getAncestorChain,
} from "../lib/authz.js";
import type { Database } from "../db/index.js";

// ── Param / body schemas ─────────────────────────────────────────────

const tenantParam = z.object({
  tenantId: z.string().uuid(),
});

const tenantKeyParams = z.object({
  tenantId: z.string().uuid(),
  id: z.string().uuid(),
});

const keyRolesParams = z.object({
  tenantId: z.string().uuid(),
  apiKeyId: z.string().uuid(),
});

const grantParams = z.object({
  tenantId: z.string().uuid(),
  apiKeyId: z.string().uuid(),
  roleId: z.string().uuid(),
});

const createBody = z.object({
  name: z.string().min(1).max(255),
  expiresAt: z.string().datetime().optional(),
});

// ── Key generation ───────────────────────────────────────────────────
// Format: "mra_" + 43-char base64url (32 random bytes). Prefix = first 8.

const KEY_PREFIX_NS = "mra_";

function hashKey(raw: string): string {
  return createHash("sha256").update(raw).digest("hex");
}

function generateApiKey(): { raw: string; hash: string; prefix: string } {
  const raw = `${KEY_PREFIX_NS}${randomBytes(32).toString("base64url")}`;
  return { raw, hash: hashKey(raw), prefix: raw.slice(0, 8) };
}

// ── Helpers ──────────────────────────────────────────────────────────

interface ReachableRole {
  id: string;
  tenantId: string;
  crossesBoundary: boolean;
}

async function findReachableRole(
  db: Database,
  roleId: string,
  tenantId: string,
): Promise<ReachableRole | null> {
  const [role] = await db
    .select({
      id: roles.id,
      tenantId: roles.tenantId,
      crossesBoundary: roles.crossesBoundary,
    })
    .from(roles)
    .where(eq(roles.id, roleId))
    .limit(1);
  if (!role) return null;

  const chain = await getAncestorChain(db, tenantId);
  if (!chain.some((c) => c.id === role.tenantId)) return null;

  return role;
}

type DbHandle = Pick<Database, "select"> & { select: Database["select"] };

async function getRoleScopeNames(
  db: DbHandle,
  roleId: string,
): Promise<string[]> {
  const rows = await db
    .select({ name: scopes.name })
    .from(roleScopeAssignments)
    .innerJoin(scopes, eq(scopes.id, roleScopeAssignments.scopeId))
    .where(eq(roleScopeAssignments.roleId, roleId));
  return rows.map((r) => r.name);
}

// ── Routes ───────────────────────────────────────────────────────────

export default async function apiKeyRoutes(app: FastifyInstance) {
  app.addHook("preHandler", app.authenticate);

  app.setErrorHandler((error, _request, reply) => {
    if (error instanceof z.ZodError) {
      return reply
        .status(400)
        .send({ error: "Validation error", details: error.issues });
    }
    throw error;
  });

  // ── POST /:tenantId/api-keys ──────────────────────────────────────
  // Returns the raw key ONCE in the response — it's never recoverable.
  app.post("/:tenantId/api-keys", async (request, reply) => {
    if (!request.principal) throw app.httpErrors.unauthorized();
    const { tenantId } = tenantParam.parse(request.params);
    const body = createBody.parse(request.body);

    const allowed = await checkTenantScope(
      app.db,
      app.fga,
      request.principal,
      tenantId,
      "api_keys:create",
    );
    if (!allowed) {
      throw app.httpErrors.forbidden(
        "Not authorized to create API keys at this tenant",
      );
    }

    const [tenant] = await app.db
      .select({ id: tenants.id })
      .from(tenants)
      .where(eq(tenants.id, tenantId))
      .limit(1);
    if (!tenant) throw app.httpErrors.notFound("Tenant not found");

    const createdBy =
      request.principal.kind === "user"
        ? request.principal.externalUserId
        : `api_key:${request.principal.apiKeyId}`;

    // Retry on the (unlikely) prefix collision from the unique index.
    let inserted: typeof apiKeys.$inferSelect | undefined;
    let raw: string | undefined;
    for (let attempt = 0; attempt < 5; attempt++) {
      const generated = generateApiKey();
      try {
        const [row] = await app.db
          .insert(apiKeys)
          .values({
            tenantId,
            name: body.name,
            keyHash: generated.hash,
            keyPrefix: generated.prefix,
            expiresAt: body.expiresAt ? new Date(body.expiresAt) : null,
            createdBy,
          })
          .returning();
        if (!row) throw app.httpErrors.internalServerError();
        inserted = row;
        raw = generated.raw;
        break;
      } catch (err) {
        if (
          typeof err === "object" &&
          err !== null &&
          "code" in err &&
          (err as { code: string }).code === "23505"
        ) {
          continue;
        }
        throw err;
      }
    }
    if (!inserted || !raw) {
      throw app.httpErrors.internalServerError(
        "Failed to generate a unique API key prefix",
      );
    }

    return reply.status(201).send({
      id: inserted.id,
      tenantId: inserted.tenantId,
      name: inserted.name,
      keyPrefix: inserted.keyPrefix,
      expiresAt: inserted.expiresAt,
      createdBy: inserted.createdBy,
      createdAt: inserted.createdAt,
      key: raw, // ONLY returned at creation
    });
  });

  // ── GET /:tenantId/api-keys ───────────────────────────────────────
  // Active keys only (revokedAt IS NULL). Never returns the hash.
  app.get("/:tenantId/api-keys", async (request) => {
    if (!request.principal) throw app.httpErrors.unauthorized();
    const { tenantId } = tenantParam.parse(request.params);

    const allowed = await checkTenantScope(
      app.db,
      app.fga,
      request.principal,
      tenantId,
      "api_keys:read",
    );
    if (!allowed) {
      throw app.httpErrors.forbidden(
        "Not authorized to read API keys at this tenant",
      );
    }

    return app.db
      .select({
        id: apiKeys.id,
        tenantId: apiKeys.tenantId,
        name: apiKeys.name,
        keyPrefix: apiKeys.keyPrefix,
        expiresAt: apiKeys.expiresAt,
        lastUsedAt: apiKeys.lastUsedAt,
        createdBy: apiKeys.createdBy,
        createdAt: apiKeys.createdAt,
      })
      .from(apiKeys)
      .where(
        and(eq(apiKeys.tenantId, tenantId), isNull(apiKeys.revokedAt)),
      );
  });

  // ── DELETE /:tenantId/api-keys/:id ────────────────────────────────
  // Soft-delete: set revokedAt. Auth plugin already filters revoked keys.
  app.delete("/:tenantId/api-keys/:id", async (request, reply) => {
    if (!request.principal) throw app.httpErrors.unauthorized();
    const { tenantId, id } = tenantKeyParams.parse(request.params);

    const allowed = await checkTenantScope(
      app.db,
      app.fga,
      request.principal,
      tenantId,
      "api_keys:revoke",
    );
    if (!allowed) {
      throw app.httpErrors.forbidden(
        "Not authorized to revoke API keys at this tenant",
      );
    }

    const [updated] = await app.db
      .update(apiKeys)
      .set({ revokedAt: new Date() })
      .where(
        and(
          eq(apiKeys.id, id),
          eq(apiKeys.tenantId, tenantId),
          isNull(apiKeys.revokedAt),
        ),
      )
      .returning({ id: apiKeys.id });
    if (!updated) {
      throw app.httpErrors.notFound("API key not found or already revoked");
    }

    return reply.status(204).send();
  });

  // ── PUT /:tenantId/api-keys/:apiKeyId/roles/:roleId ──────────────
  app.put(
    "/:tenantId/api-keys/:apiKeyId/roles/:roleId",
    async (request, reply) => {
      if (!request.principal) throw app.httpErrors.unauthorized();
      const { tenantId, apiKeyId, roleId } = grantParams.parse(
        request.params,
      );

      const allowed = await checkTenantScope(
        app.db,
        app.fga,
        request.principal,
        tenantId,
        "roles:assign",
      );
      if (!allowed) {
        throw app.httpErrors.forbidden(
          "Not authorized to assign roles at this tenant",
        );
      }

      const [tenant] = await app.db
        .select({ id: tenants.id })
        .from(tenants)
        .where(eq(tenants.id, tenantId))
        .limit(1);
      if (!tenant) throw app.httpErrors.notFound("Tenant not found");

      const [key] = await app.db
        .select({ id: apiKeys.id })
        .from(apiKeys)
        .where(and(eq(apiKeys.id, apiKeyId), isNull(apiKeys.revokedAt)))
        .limit(1);
      if (!key) {
        throw app.httpErrors.notFound("API key not found or revoked");
      }

      const role = await findReachableRole(app.db, roleId, tenantId);
      if (!role) {
        throw app.httpErrors.badRequest(
          "Role not defined at this tenant or any ancestor",
        );
      }

      const fgaWrites: TupleKey[] = [];
      let fgaWritten = false;
      let alreadyExisted = false;

      try {
        const result = await app.db.transaction(async (tx) => {
          await tx.execute(
            sql`SELECT pg_advisory_xact_lock(hashtext(${`role-grant:${tenantId}:${roleId}`}))`,
          );

          const [existing] = await tx
            .select()
            .from(apiKeyRoleAssignments)
            .where(
              and(
                eq(apiKeyRoleAssignments.tenantId, tenantId),
                eq(apiKeyRoleAssignments.apiKeyId, apiKeyId),
                eq(apiKeyRoleAssignments.roleId, roleId),
              ),
            )
            .limit(1);
          if (existing) {
            alreadyExisted = true;
            return existing;
          }

          // Count any existing user OR api-key assignments for this
          // (tenant, role) — granted_by tuples are shared across both.
          const userPrior = await tx.execute<{ value: number }>(sql`
            SELECT
              (SELECT COUNT(*) FROM user_role_assignments
                WHERE tenant_id = ${tenantId} AND role_id = ${roleId})
              +
              (SELECT COUNT(*) FROM api_key_role_assignments
                WHERE tenant_id = ${tenantId} AND role_id = ${roleId})
              AS value
          `);
          const writeGrantedBy = (userPrior[0]?.value ?? 0) === 0;

          const [row] = await tx
            .insert(apiKeyRoleAssignments)
            .values({ apiKeyId, tenantId, roleId })
            .returning();
          if (!row) throw app.httpErrors.internalServerError();

          fgaWrites.push({
            user: `api_key:${apiKeyId}`,
            relation: "assignee",
            object: `role:${tenantId}/${roleId}`,
          });

          if (writeGrantedBy) {
            const scopeNames = await getRoleScopeNames(
              tx as unknown as DbHandle,
              roleId,
            );
            for (const scopeName of scopeNames) {
              fgaWrites.push({
                user: `role:${tenantId}/${roleId}`,
                relation: "granted_by",
                object: fgaScopeObject(tenantId, scopeName),
              });
              if (role.crossesBoundary) {
                fgaWrites.push({
                  user: `role:${tenantId}/${roleId}`,
                  relation: "granted_by_crossing",
                  object: fgaScopeObject(tenantId, scopeName),
                });
              }
            }
          }

          await app.fga.write({ writes: fgaWrites });
          fgaWritten = true;

          return row;
        });

        return reply.status(alreadyExisted ? 200 : 201).send(result);
      } catch (err) {
        if (fgaWritten) {
          try {
            const deletes: TupleKeyWithoutCondition[] = fgaWrites.map((t) => ({
              user: t.user,
              relation: t.relation,
              object: t.object,
            }));
            await app.fga.write({ deletes });
          } catch (compErr) {
            app.log.fatal(
              { compErr, tenantId, apiKeyId, roleId },
              "CRITICAL: FGA compensation write failed for api key role grant",
            );
          }
        }
        throw err;
      }
    },
  );

  // ── DELETE /:tenantId/api-keys/:apiKeyId/roles/:roleId ────────────
  app.delete(
    "/:tenantId/api-keys/:apiKeyId/roles/:roleId",
    async (request, reply) => {
      if (!request.principal) throw app.httpErrors.unauthorized();
      const { tenantId, apiKeyId, roleId } = grantParams.parse(
        request.params,
      );

      const allowed = await checkTenantScope(
        app.db,
        app.fga,
        request.principal,
        tenantId,
        "roles:assign",
      );
      if (!allowed) {
        throw app.httpErrors.forbidden(
          "Not authorized to revoke roles at this tenant",
        );
      }

      const assigneeTuple = {
        user: `api_key:${apiKeyId}`,
        relation: "assignee",
        object: `role:${tenantId}/${roleId}`,
      };
      let fgaDeleted = false;

      try {
        await app.db.transaction(async (tx) => {
          const [deleted] = await tx
            .delete(apiKeyRoleAssignments)
            .where(
              and(
                eq(apiKeyRoleAssignments.tenantId, tenantId),
                eq(apiKeyRoleAssignments.apiKeyId, apiKeyId),
                eq(apiKeyRoleAssignments.roleId, roleId),
              ),
            )
            .returning({ id: apiKeyRoleAssignments.id });
          if (!deleted) {
            throw app.httpErrors.notFound("Assignment not found");
          }

          await app.fga.write({ deletes: [assigneeTuple] });
          fgaDeleted = true;
        });

        return reply.status(204).send();
      } catch (err) {
        if (fgaDeleted) {
          try {
            await app.fga.write({ writes: [assigneeTuple] });
          } catch (compErr) {
            app.log.fatal(
              { compErr, tenantId, apiKeyId, roleId },
              "CRITICAL: FGA compensation write failed for api key role revoke",
            );
          }
        }
        throw err;
      }
    },
  );

  // ── GET /:tenantId/api-keys/:apiKeyId/roles ───────────────────────
  app.get(
    "/:tenantId/api-keys/:apiKeyId/roles",
    async (request) => {
      if (!request.principal) throw app.httpErrors.unauthorized();
      const { tenantId, apiKeyId } = keyRolesParams.parse(request.params);

      const allowed = await checkTenantScope(
        app.db,
        app.fga,
        request.principal,
        tenantId,
        "roles:assign",
      );
      if (!allowed) {
        throw app.httpErrors.forbidden(
          "Not authorized to view assignments at this tenant",
        );
      }

      return app.db
        .select({
          id: apiKeyRoleAssignments.id,
          roleId: apiKeyRoleAssignments.roleId,
          roleName: roles.name,
          createdAt: apiKeyRoleAssignments.createdAt,
        })
        .from(apiKeyRoleAssignments)
        .innerJoin(roles, eq(roles.id, apiKeyRoleAssignments.roleId))
        .where(
          and(
            eq(apiKeyRoleAssignments.tenantId, tenantId),
            eq(apiKeyRoleAssignments.apiKeyId, apiKeyId),
          ),
        );
    },
  );

}
