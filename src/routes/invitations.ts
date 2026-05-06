import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { and, eq, gt, inArray, isNull, sql } from "drizzle-orm";
import {
  tenants,
  roles,
  userInvitations,
  userInvitationRoles,
} from "../db/schema/index.js";
import {
  checkTenantScope,
  getAncestorChain,
} from "../lib/authz.js";
import type { Database } from "../db/index.js";

// ── Param / body schemas ─────────────────────────────────────────────

const tenantParam = z.object({
  tenantId: z.string().uuid(),
});

const tenantInvitationParams = z.object({
  tenantId: z.string().uuid(),
  id: z.string().uuid(),
});

const DEFAULT_EXPIRES_IN_DAYS = 14;
const MAX_EXPIRES_IN_DAYS = 90;

const createBody = z.object({
  email: z.string().email(),
  roleIds: z.array(z.string().uuid()).min(1).max(50),
  expiresInDays: z.number().int().min(1).max(MAX_EXPIRES_IN_DAYS).optional(),
});

// ── Helpers ──────────────────────────────────────────────────────────

async function rolesReachableFrom(
  db: Database,
  roleIds: string[],
  tenantId: string,
): Promise<{ ok: true } | { ok: false; unreachable: string[] }> {
  const chain = await getAncestorChain(db, tenantId);
  const chainIds = new Set(chain.map((c) => c.id));

  const found = await db
    .select({ id: roles.id, tenantId: roles.tenantId })
    .from(roles)
    .where(inArray(roles.id, roleIds));

  const unreachable: string[] = [];
  const foundById = new Map(found.map((r) => [r.id, r]));
  for (const id of roleIds) {
    const r = foundById.get(id);
    if (!r || !chainIds.has(r.tenantId)) unreachable.push(id);
  }
  return unreachable.length === 0
    ? { ok: true }
    : { ok: false, unreachable };
}

// ── Routes ───────────────────────────────────────────────────────────

export default async function invitationRoutes(app: FastifyInstance) {
  app.addHook("preHandler", app.authenticate);

  app.setErrorHandler((error, _request, reply) => {
    if (error instanceof z.ZodError) {
      return reply
        .status(400)
        .send({ error: "Validation error", details: error.issues });
    }
    throw error;
  });

  // ── POST /:tenantId/invitations ───────────────────────────────────
  // Creates a pending invitation. All listed roles will be granted at
  // :tenantId when the invited user signs up. PG-only — no FGA writes
  // happen until the invitation is accepted in the signup hook.
  app.post("/:tenantId/invitations", async (request, reply) => {
    if (!request.principal) throw app.httpErrors.unauthorized();
    const { tenantId } = tenantParam.parse(request.params);
    const body = createBody.parse(request.body);

    const allowed = await checkTenantScope(
      app.db,
      app.fga,
      request.principal,
      tenantId,
      "invitations:create",
    );
    if (!allowed) {
      throw app.httpErrors.forbidden(
        "Not authorized to create invitations at this tenant",
      );
    }

    const [tenant] = await app.db
      .select({ id: tenants.id })
      .from(tenants)
      .where(eq(tenants.id, tenantId))
      .limit(1);
    if (!tenant) throw app.httpErrors.notFound("Tenant not found");

    const uniqueRoleIds = [...new Set(body.roleIds)];
    const reachability = await rolesReachableFrom(
      app.db,
      uniqueRoleIds,
      tenantId,
    );
    if (!reachability.ok) {
      throw app.httpErrors.badRequest(
        `Roles not defined at this tenant or any ancestor: ${reachability.unreachable.join(", ")}`,
      );
    }

    const invitedBy =
      request.principal.kind === "user"
        ? request.principal.externalUserId
        : `api_key:${request.principal.apiKeyId}`;

    const expiresAt = new Date(
      Date.now() +
        (body.expiresInDays ?? DEFAULT_EXPIRES_IN_DAYS) * 86_400_000,
    );

    const result = await app.db.transaction(async (tx) => {
      const [invitation] = await tx
        .insert(userInvitations)
        .values({
          email: body.email.trim().toLowerCase(),
          invitedBy,
          expiresAt,
        })
        .returning();
      if (!invitation) throw app.httpErrors.internalServerError();

      const roleRows = await tx
        .insert(userInvitationRoles)
        .values(
          uniqueRoleIds.map((roleId) => ({
            invitationId: invitation.id,
            tenantId,
            roleId,
          })),
        )
        .returning();

      return { invitation, roles: roleRows };
    });

    return reply.status(201).send(result);
  });

  // ── GET /:tenantId/invitations ────────────────────────────────────
  // Pending invitations with at least one role targeting :tenantId.
  app.get("/:tenantId/invitations", async (request) => {
    if (!request.principal) throw app.httpErrors.unauthorized();
    const { tenantId } = tenantParam.parse(request.params);

    const allowed = await checkTenantScope(
      app.db,
      app.fga,
      request.principal,
      tenantId,
      "invitations:read",
    );
    if (!allowed) {
      throw app.httpErrors.forbidden(
        "Not authorized to read invitations at this tenant",
      );
    }

    const invitations = await app.db
      .selectDistinct({
        id: userInvitations.id,
        email: userInvitations.email,
        invitedBy: userInvitations.invitedBy,
        expiresAt: userInvitations.expiresAt,
        acceptedAt: userInvitations.acceptedAt,
        revokedAt: userInvitations.revokedAt,
        createdAt: userInvitations.createdAt,
      })
      .from(userInvitations)
      .innerJoin(
        userInvitationRoles,
        eq(userInvitationRoles.invitationId, userInvitations.id),
      )
      .where(
        and(
          eq(userInvitationRoles.tenantId, tenantId),
          isNull(userInvitations.acceptedAt),
          isNull(userInvitations.revokedAt),
          gt(userInvitations.expiresAt, sql`now()`),
        ),
      );

    if (invitations.length === 0) return [];

    const ids = invitations.map((i) => i.id);
    const roleRows = await app.db
      .select({
        invitationId: userInvitationRoles.invitationId,
        tenantId: userInvitationRoles.tenantId,
        roleId: userInvitationRoles.roleId,
        roleName: roles.name,
      })
      .from(userInvitationRoles)
      .innerJoin(roles, eq(roles.id, userInvitationRoles.roleId))
      .where(inArray(userInvitationRoles.invitationId, ids));

    const rolesByInvitation = new Map<string, typeof roleRows>();
    for (const r of roleRows) {
      const list = rolesByInvitation.get(r.invitationId) ?? [];
      list.push(r);
      rolesByInvitation.set(r.invitationId, list);
    }

    return invitations.map((inv) => ({
      ...inv,
      roles: rolesByInvitation.get(inv.id) ?? [],
    }));
  });

  // ── DELETE /:tenantId/invitations/:id ─────────────────────────────
  // Soft-cancel: sets revokedAt. Caller must have invitations:revoke
  // at :tenantId, and the invitation must have at least one role row
  // targeting :tenantId (so a tenant admin can't revoke unrelated invites).
  app.delete("/:tenantId/invitations/:id", async (request, reply) => {
    if (!request.principal) throw app.httpErrors.unauthorized();
    const { tenantId, id } = tenantInvitationParams.parse(request.params);

    const allowed = await checkTenantScope(
      app.db,
      app.fga,
      request.principal,
      tenantId,
      "invitations:revoke",
    );
    if (!allowed) {
      throw app.httpErrors.forbidden(
        "Not authorized to revoke invitations at this tenant",
      );
    }

    const [link] = await app.db
      .select({ id: userInvitationRoles.id })
      .from(userInvitationRoles)
      .where(
        and(
          eq(userInvitationRoles.invitationId, id),
          eq(userInvitationRoles.tenantId, tenantId),
        ),
      )
      .limit(1);
    if (!link) {
      throw app.httpErrors.notFound("Invitation not found at this tenant");
    }

    const [updated] = await app.db
      .update(userInvitations)
      .set({ revokedAt: new Date() })
      .where(
        and(
          eq(userInvitations.id, id),
          isNull(userInvitations.acceptedAt),
          isNull(userInvitations.revokedAt),
        ),
      )
      .returning({ id: userInvitations.id });
    if (!updated) {
      throw app.httpErrors.conflict(
        "Invitation already accepted or revoked",
      );
    }

    return reply.status(204).send();
  });
}
