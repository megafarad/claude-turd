import type { FastifyInstance } from "fastify";
import type { TupleKey, TupleKeyWithoutCondition } from "@openfga/sdk";
import { z } from "zod";
import { and, eq } from "drizzle-orm";
import {
  tenants,
  roles,
  scopes,
  roleScopeAssignments,
  userRoleAssignments,
} from "../db/schema/index.js";
import {
  MASTER_TENANT_SLUG,
  ADMIN_ROLE_NAME,
} from "../lib/constants.js";
import { checkTenantScope, fgaScopeObject } from "../lib/authz.js";
import type { Database } from "../db/index.js";

// ── Request schemas ──────────────────────────────────────────────────

const createBody = z.object({
  name: z.string().min(1).max(255),
  slug: z.string().min(1).max(255).regex(/^[a-z0-9-]+$/, "Slug must be lowercase alphanumeric with hyphens"),
  parentId: z.string().uuid().optional(),
  inherit: z.boolean().optional(),
});

const updateBody = z.object({
  name: z.string().min(1).max(255).optional(),
  slug: z.string().min(1).max(255).regex(/^[a-z0-9-]+$/, "Slug must be lowercase alphanumeric with hyphens").optional(),
  inherit: z.boolean().optional(),
});

const idParams = z.object({
  id: z.string().uuid(),
});

const listQuery = z.object({
  parentId: z.string().uuid().optional(),
});

// ── Helpers ──────────────────────────────────────────────────────────

interface MasterConfig {
  masterId: string;
  adminRoleId: string;
  adminRoleCrossesBoundary: boolean;
  adminScopes: string[];
}

async function loadMasterConfig(db: Database): Promise<MasterConfig> {
  const [master] = await db
    .select({ id: tenants.id })
    .from(tenants)
    .where(eq(tenants.slug, MASTER_TENANT_SLUG))
    .limit(1);
  if (!master) {
    throw new Error(
      `Master tenant (slug="${MASTER_TENANT_SLUG}") not found — run npm run fga:setup`,
    );
  }

  const [adminRole] = await db
    .select({ id: roles.id, crossesBoundary: roles.crossesBoundary })
    .from(roles)
    .where(and(eq(roles.tenantId, master.id), eq(roles.name, ADMIN_ROLE_NAME)))
    .limit(1);
  if (!adminRole) {
    throw new Error(`Admin role not found on master tenant`);
  }

  const adminScopeRows = await db
    .select({ name: scopes.name })
    .from(roleScopeAssignments)
    .innerJoin(scopes, eq(scopes.id, roleScopeAssignments.scopeId))
    .where(eq(roleScopeAssignments.roleId, adminRole.id));

  return {
    masterId: master.id,
    adminRoleId: adminRole.id,
    adminRoleCrossesBoundary: adminRole.crossesBoundary,
    adminScopes: adminScopeRows.map((r) => r.name),
  };
}

// ── Routes ───────────────────────────────────────────────────────────

export default async function tenantRoutes(app: FastifyInstance) {
  // All tenant routes require authentication
  app.addHook("preHandler", app.authenticate);

  app.setErrorHandler((error, _request, reply) => {
    if (error instanceof z.ZodError) {
      return reply.status(400).send({
        error: "Validation error",
        details: error.issues,
      });
    }
    if (
      typeof error === "object" &&
      error !== null &&
      "code" in error &&
      (error as { code: string }).code === "23505"
    ) {
      return reply.status(409).send({ error: "Duplicate slug" });
    }
    throw error;
  });

  // ── POST / ─────────────────────────────────────────────────────────
  app.post("/", async (request, reply) => {
    // Tenant creation is restricted to user principals
    if (request.principal?.kind !== "user") {
      throw app.httpErrors.forbidden(
        "Tenant creation is restricted to user principals",
      );
    }
    const externalUserId = request.principal.externalUserId;

    const body = createBody.parse(request.body);
    const {
      masterId,
      adminRoleId,
      adminRoleCrossesBoundary,
      adminScopes,
    } = await loadMasterConfig(app.db);
    const parentId = body.parentId ?? masterId;

    // Authorization: creating under master is always allowed; creating
    // under any other tenant requires tenants:create at parent or ancestor.
    if (parentId !== masterId) {
      const allowed = await checkTenantScope(
        app.db,
        app.fga,
        request.principal,
        parentId,
        "tenants:create",
      );
      if (!allowed) {
        throw app.httpErrors.forbidden(
          "Not authorized to create tenants under this parent",
        );
      }
    }

    const fgaWrites: TupleKey[] = [];
    let fgaWritten = false;
    let insertedId: string | undefined;

    try {
      const tenant = await app.db.transaction(async (tx) => {
        const [parent] = await tx
          .select({ id: tenants.id })
          .from(tenants)
          .where(eq(tenants.id, parentId))
          .limit(1);
        if (!parent) {
          throw app.httpErrors.badRequest("Parent tenant not found");
        }

        const [row] = await tx
          .insert(tenants)
          .values({
            name: body.name,
            slug: body.slug,
            parentId,
            ...(body.inherit !== undefined ? { inherit: body.inherit } : {}),
          })
          .returning();
        if (!row) throw app.httpErrors.internalServerError();
        insertedId = row.id;

        // Auto-assign creator to admin role at new tenant
        await tx.insert(userRoleAssignments).values({
          externalUserId: externalUserId,
          tenantId: row.id,
          roleId: adminRoleId,
        });

        // Dual-write: parent + role assignee + scope grants
        fgaWrites.push({
          user: `tenant:${parentId}`,
          relation: "parent",
          object: `tenant:${row.id}`,
        });
        fgaWrites.push({
          user: `user:${externalUserId}`,
          relation: "assignee",
          object: `role:${row.id}/${adminRoleId}`,
        });
        for (const scopeName of adminScopes) {
          fgaWrites.push({
            user: `role:${row.id}/${adminRoleId}`,
            relation: "granted_by",
            object: fgaScopeObject(row.id, scopeName),
          });
          if (adminRoleCrossesBoundary) {
            fgaWrites.push({
              user: `role:${row.id}/${adminRoleId}`,
              relation: "granted_by_crossing",
              object: fgaScopeObject(row.id, scopeName),
            });
          }
        }

        await app.fga.write({ writes: fgaWrites });
        fgaWritten = true;

        return row;
      });

      return reply.status(201).send(tenant);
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
            { compErr, tenantId: insertedId },
            "CRITICAL: FGA compensation write failed for tenant creation",
          );
        }
      }
      throw err;
    }
  });

  // ── GET / ──────────────────────────────────────────────────────────
  app.get("/", async (request) => {
    const query = listQuery.parse(request.query);
    const condition = query.parentId
      ? eq(tenants.parentId, query.parentId)
      : undefined;
    return app.db.select().from(tenants).where(condition);
  });

  // ── GET /:id ───────────────────────────────────────────────────────
  app.get("/:id", async (request) => {
    const { id } = idParams.parse(request.params);
    const [tenant] = await app.db
      .select()
      .from(tenants)
      .where(eq(tenants.id, id))
      .limit(1);
    if (!tenant) throw app.httpErrors.notFound("Tenant not found");
    return tenant;
  });

  // ── PATCH /:id ─────────────────────────────────────────────────────
  // name, slug, and inherit may be updated. Reparenting is not supported.
  app.patch("/:id", async (request) => {
    if (!request.principal) {
      throw app.httpErrors.unauthorized();
    }
    const { id } = idParams.parse(request.params);
    const body = updateBody.parse(request.body);

    if (
      body.name === undefined &&
      body.slug === undefined &&
      body.inherit === undefined
    ) {
      throw app.httpErrors.badRequest("Nothing to update");
    }

    const allowed = await checkTenantScope(
      app.db,
      app.fga,
      request.principal,
      id,
      "tenants:update",
    );
    if (!allowed) {
      throw app.httpErrors.forbidden("Not authorized to update this tenant");
    }

    const [updated] = await app.db
      .update(tenants)
      .set(body)
      .where(eq(tenants.id, id))
      .returning();

    if (!updated) throw app.httpErrors.notFound("Tenant not found");
    return updated;
  });

  // ── DELETE /:id ────────────────────────────────────────────────────
  // PG FK with onDelete:"restrict" prevents deletion if children exist.
  app.delete("/:id", async (request, reply) => {
    if (!request.principal) {
      throw app.httpErrors.unauthorized();
    }
    const { id } = idParams.parse(request.params);

    const [existing] = await app.db
      .select()
      .from(tenants)
      .where(eq(tenants.id, id))
      .limit(1);

    if (!existing) throw app.httpErrors.notFound("Tenant not found");

    const allowed = await checkTenantScope(
      app.db,
      app.fga,
      request.principal,
      id,
      "tenants:delete",
    );
    if (!allowed) {
      throw app.httpErrors.forbidden("Not authorized to delete this tenant");
    }

    let fgaDeleted = false;

    try {
      await app.db.transaction(async (tx) => {
        const [deleted] = await tx
          .delete(tenants)
          .where(eq(tenants.id, id))
          .returning({ id: tenants.id });

        if (!deleted) throw app.httpErrors.notFound("Tenant not found");

        if (existing.parentId) {
          await app.fga.write({
            deletes: [
              {
                user: `tenant:${existing.parentId}`,
                relation: "parent",
                object: `tenant:${id}`,
              },
            ],
          });
          fgaDeleted = true;
        }
      });

      return reply.status(204).send();
    } catch (err) {
      if (
        typeof err === "object" &&
        err !== null &&
        "code" in err &&
        (err as { code: string }).code === "23503"
      ) {
        throw app.httpErrors.conflict(
          "Cannot delete tenant with children — delete children first",
        );
      }

      if (fgaDeleted && existing.parentId) {
        try {
          await app.fga.write({
            writes: [
              {
                user: `tenant:${existing.parentId}`,
                relation: "parent",
                object: `tenant:${id}`,
              },
            ],
          });
        } catch (compErr) {
          app.log.fatal(
            { compErr, tenantId: id, parentId: existing.parentId },
            "CRITICAL: FGA compensation write failed for tenant parent tuple",
          );
        }
      }
      throw err;
    }
  });
}
