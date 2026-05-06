import type { FastifyInstance } from "fastify";
import type { TupleKey, TupleKeyWithoutCondition } from "@openfga/sdk";
import { z } from "zod";
import { and, eq, sql } from "drizzle-orm";
import {
  tenants,
  roles,
  scopes,
  roleScopeAssignments,
  userRoleAssignments,
  users,
} from "../db/schema/index.js";
import {
  checkTenantScope,
  fgaScopeObject,
  getAncestorChain,
} from "../lib/authz.js";
import type { Database } from "../db/index.js";

// ── Param schemas ────────────────────────────────────────────────────

const tenantParam = z.object({
  tenantId: z.string().uuid(),
});

const userTenantParams = z.object({
  tenantId: z.string().uuid(),
  externalUserId: z.string().min(1),
});

const grantParams = z.object({
  tenantId: z.string().uuid(),
  externalUserId: z.string().min(1),
  roleId: z.string().uuid(),
});

// ── Helpers ──────────────────────────────────────────────────────────

interface ReachableRole {
  id: string;
  tenantId: string;
  crossesBoundary: boolean;
}

/**
 * Verify the role exists and is defined at the target tenant or one of
 * its ancestors. Returns the role row, or null if not reachable.
 */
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

type DbHandle = Pick<Database, "select" | "execute"> & {
  select: Database["select"];
};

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

export default async function roleAssignmentRoutes(app: FastifyInstance) {
  app.addHook("preHandler", app.authenticate);

  app.setErrorHandler((error, _request, reply) => {
    if (error instanceof z.ZodError) {
      return reply
        .status(400)
        .send({ error: "Validation error", details: error.issues });
    }
    throw error;
  });

  // ── PUT /:tenantId/users/:externalUserId/roles/:roleId ────────────
  // Idempotent grant. 201 on first grant, 200 if already assigned.
  app.put(
    "/:tenantId/users/:externalUserId/roles/:roleId",
    async (request, reply) => {
      if (!request.principal) throw app.httpErrors.unauthorized();
      const { tenantId, externalUserId, roleId } = grantParams.parse(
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

      const [user] = await app.db
        .select({ externalUserId: users.externalUserId })
        .from(users)
        .where(eq(users.externalUserId, externalUserId))
        .limit(1);
      if (!user) throw app.httpErrors.notFound("User not found");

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
          // Serialize concurrent grants of (tenant, role) so the
          // first-grant decision and granted_by tuple writes are atomic.
          await tx.execute(
            sql`SELECT pg_advisory_xact_lock(hashtext(${`role-grant:${tenantId}:${roleId}`}))`,
          );

          const [existing] = await tx
            .select()
            .from(userRoleAssignments)
            .where(
              and(
                eq(userRoleAssignments.tenantId, tenantId),
                eq(userRoleAssignments.externalUserId, externalUserId),
                eq(userRoleAssignments.roleId, roleId),
              ),
            )
            .limit(1);
          if (existing) {
            alreadyExisted = true;
            return existing;
          }

          // Was this role previously applied at this tenant via *any*
          // principal? granted_by tuples are shared across users + api keys.
          const priorRows = await tx.execute<{ value: number }>(sql`
            SELECT
              (SELECT COUNT(*) FROM user_role_assignments
                WHERE tenant_id = ${tenantId} AND role_id = ${roleId})
              +
              (SELECT COUNT(*) FROM api_key_role_assignments
                WHERE tenant_id = ${tenantId} AND role_id = ${roleId})
              AS value
          `);
          const writeGrantedBy = (priorRows[0]?.value ?? 0) === 0;

          const [row] = await tx
            .insert(userRoleAssignments)
            .values({ externalUserId, tenantId, roleId })
            .returning();
          if (!row) throw app.httpErrors.internalServerError();

          fgaWrites.push({
            user: `user:${externalUserId}`,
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
              { compErr, tenantId, externalUserId, roleId },
              "CRITICAL: FGA compensation write failed for role grant",
            );
          }
        }
        throw err;
      }
    },
  );

  // ── DELETE /:tenantId/users/:externalUserId/roles/:roleId ─────────
  app.delete(
    "/:tenantId/users/:externalUserId/roles/:roleId",
    async (request, reply) => {
      if (!request.principal) throw app.httpErrors.unauthorized();
      const { tenantId, externalUserId, roleId } = grantParams.parse(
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
        user: `user:${externalUserId}`,
        relation: "assignee",
        object: `role:${tenantId}/${roleId}`,
      };
      let fgaDeleted = false;

      try {
        await app.db.transaction(async (tx) => {
          const [deleted] = await tx
            .delete(userRoleAssignments)
            .where(
              and(
                eq(userRoleAssignments.tenantId, tenantId),
                eq(userRoleAssignments.externalUserId, externalUserId),
                eq(userRoleAssignments.roleId, roleId),
              ),
            )
            .returning({ id: userRoleAssignments.id });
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
              { compErr, tenantId, externalUserId, roleId },
              "CRITICAL: FGA compensation write failed for role revoke",
            );
          }
        }
        throw err;
      }
    },
  );

  // ── GET /:tenantId/users/:externalUserId/roles ────────────────────
  app.get(
    "/:tenantId/users/:externalUserId/roles",
    async (request) => {
      if (!request.principal) throw app.httpErrors.unauthorized();
      const { tenantId, externalUserId } = userTenantParams.parse(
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
          "Not authorized to view assignments at this tenant",
        );
      }

      return app.db
        .select({
          id: userRoleAssignments.id,
          roleId: userRoleAssignments.roleId,
          roleName: roles.name,
          createdAt: userRoleAssignments.createdAt,
        })
        .from(userRoleAssignments)
        .innerJoin(roles, eq(roles.id, userRoleAssignments.roleId))
        .where(
          and(
            eq(userRoleAssignments.tenantId, tenantId),
            eq(userRoleAssignments.externalUserId, externalUserId),
          ),
        );
    },
  );

  // ── GET /:tenantId/role-assignments ───────────────────────────────
  // Tenant-wide overview of all user role assignments.
  app.get("/:tenantId/role-assignments", async (request) => {
    if (!request.principal) throw app.httpErrors.unauthorized();
    const { tenantId } = tenantParam.parse(request.params);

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
        id: userRoleAssignments.id,
        externalUserId: userRoleAssignments.externalUserId,
        roleId: userRoleAssignments.roleId,
        roleName: roles.name,
        createdAt: userRoleAssignments.createdAt,
      })
      .from(userRoleAssignments)
      .innerJoin(roles, eq(roles.id, userRoleAssignments.roleId))
      .where(eq(userRoleAssignments.tenantId, tenantId));
  });
}
