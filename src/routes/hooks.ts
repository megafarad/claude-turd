import type { FastifyInstance, FastifyRequest } from "fastify";
import type { TupleKey, TupleKeyWithoutCondition } from "@openfga/sdk";
import { createHmac, timingSafeEqual } from "node:crypto";
import { z } from "zod";
import { and, eq, gt, inArray, isNull, sql } from "drizzle-orm";
import {
  tenants,
  users,
  userRoleAssignments,
  userInvitations,
  userInvitationRoles,
  roles,
  scopes,
  roleScopeAssignments,
} from "../db/schema/index.js";
import { fgaScopeObject } from "../lib/authz.js";
import {
  ADMIN_ROLE_NAME,
  MASTER_TENANT_SLUG,
} from "../lib/constants.js";
import type { Env } from "../config/env.js";
import type { Database } from "../db/index.js";

// ── Payload shape ────────────────────────────────────────────────────
// Supabase sends { metadata, user } where user mirrors the auth row.
// We only need id + email; email may be absent for phone-only signups.

const hookSchema = z
  .object({
    user: z
      .object({
        id: z.string().min(1),
        email: z.email().nullable().optional(),
      })
        .loose(),
  })
    .loose();

// ── Standard Webhooks signature verification ─────────────────────────

const SIGNATURE_TOLERANCE_SECONDS = 5 * 60;

/**
 * Decode the signing key. Supabase stores the secret as `v1,whsec_<b64>`;
 * the `v1,` is a version tag and `whsec_` marks a base64-encoded key.
 */
function decodeSecret(raw: string): Buffer {
  let s = raw;
  if (s.startsWith("v1,")) s = s.slice(3);
  if (s.startsWith("whsec_")) {
    return Buffer.from(s.slice("whsec_".length), "base64");
  }
  return Buffer.from(s, "utf8");
}

function verifySignature(
  secret: string,
  id: string,
  timestamp: string,
  rawBody: string,
  signatureHeader: string,
): boolean {
  const ts = Number.parseInt(timestamp, 10);
  if (!Number.isFinite(ts)) return false;
  const now = Math.floor(Date.now() / 1000);
  if (Math.abs(now - ts) > SIGNATURE_TOLERANCE_SECONDS) return false;

  const expected = createHmac("sha256", decodeSecret(secret))
    .update(`${id}.${timestamp}.${rawBody}`)
    .digest("base64");
  const expectedBuf = Buffer.from(expected, "utf8");

  // Header may contain multiple space-separated "<version>,<sig>" entries.
  for (const entry of signatureHeader.split(" ")) {
    const comma = entry.indexOf(",");
    if (comma < 0) continue;
    const version = entry.slice(0, comma);
    const sig = entry.slice(comma + 1);
    if (version !== "v1" || !sig) continue;
    const received = Buffer.from(sig, "utf8");
    if (
      received.length === expectedBuf.length &&
      timingSafeEqual(received, expectedBuf)
    ) {
      return true;
    }
  }
  return false;
}

// ── Error helper ─────────────────────────────────────────────────────
// Supabase expects rejections as { error: { http_code, message } }.

function hookReject(httpCode: number, message: string) {
  return { error: { http_code: httpCode, message } };
}

// ── Helpers ──────────────────────────────────────────────────────────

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

export default async function hookRoutes(
  app: FastifyInstance,
  opts: { env: Env },
) {
  const secret = opts.env.SUPABASE_WEBHOOK_SECRET;

  // Capture raw body for signature verification. Scoped to this plugin,
  // so it does not affect JSON parsing for other routes.
  app.decorateRequest<string | null>("rawBody", null);
  app.addContentTypeParser(
    "application/json",
    { parseAs: "string" },
    (req, body, done) => {
      (req as FastifyRequest & { rawBody: string }).rawBody = body as string;
      try {
        done(null, body === "" ? {} : JSON.parse(body as string));
      } catch (err) {
        done(err as Error, undefined);
      }
    },
  );

  // ── POST /supabase/before-user-created ─────────────────────────────
  app.post("/supabase/before-user-created", async (request, reply) => {
    if (!secret) {
      app.log.error("SUPABASE_WEBHOOK_SECRET is not configured");
      return reply
        .status(500)
        .send(hookReject(500, "Webhook secret not configured"));
    }

    const id = request.headers["webhook-id"];
    const timestamp = request.headers["webhook-timestamp"];
    const signature = request.headers["webhook-signature"];
    if (
      typeof id !== "string" ||
      typeof timestamp !== "string" ||
      typeof signature !== "string"
    ) {
      return reply
        .status(400)
        .send(hookReject(400, "Missing webhook signature headers"));
    }

    const raw = (request as FastifyRequest & { rawBody: string | null })
      .rawBody;
    if (raw === null) {
      return reply.status(400).send(hookReject(400, "Empty request body"));
    }

    if (!verifySignature(secret, id, timestamp, raw, signature)) {
      return reply.status(401).send(hookReject(401, "Invalid signature"));
    }

    const parsed = hookSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply
        .status(400)
        .send(hookReject(400, "Invalid hook payload"));
    }
    const { user } = parsed.data;

    // Phone-only and other email-less signups are rejected: every account
    // must be either the seed admin or invited by email.
    if (!user.email) {
      return reply
        .status(403)
        .send(hookReject(403, "Email required to sign up"));
    }
    const normalizedEmail = user.email.trim().toLowerCase();
    const seedAdminEmail = opts.env.SEED_ADMIN?.trim().toLowerCase();
    const isSeedAdmin =
      !!seedAdminEmail && normalizedEmail === seedAdminEmail;

    const fgaWrites: TupleKey[] = [];
    let fgaWritten = false;
    // Holder object — assignments in async callbacks don't update CFA on
    // `let` variables, but property writes through a const reference do.
    const state: { rejection: { status: number; message: string } | null } = {
      rejection: null,
    };

    try {
      await app.db.transaction(async (tx) => {
        // 1. Find pending invitations addressed to this email.
        const pending = await tx
          .select({ id: userInvitations.id })
          .from(userInvitations)
          .where(
            and(
              eq(userInvitations.email, normalizedEmail),
              isNull(userInvitations.acceptedAt),
              isNull(userInvitations.revokedAt),
              gt(userInvitations.expiresAt, new Date()),
            ),
          );

        // 2. If this is the seed admin, prepare the master/admin grant.
        let seedAdminGrant:
          | { tenantId: string; roleId: string; crossesBoundary: boolean }
          | null = null;
        if (isSeedAdmin) {
          const [master] = await tx
            .select({ id: tenants.id })
            .from(tenants)
            .where(eq(tenants.slug, MASTER_TENANT_SLUG))
            .limit(1);
          const [adminRole] = master
            ? await tx
                .select({
                  id: roles.id,
                  crossesBoundary: roles.crossesBoundary,
                })
                .from(roles)
                .where(
                  and(
                    eq(roles.tenantId, master.id),
                    eq(roles.name, ADMIN_ROLE_NAME),
                  ),
                )
                .limit(1)
            : [];
          if (!master || !adminRole) {
            state.rejection = {
              status: 503,
              message:
                "Service not seeded — run npm run fga:setup before seeding admin signs up",
            };
            throw new Error("rollback: seed not initialized");
          }
          seedAdminGrant = {
            tenantId: master.id,
            roleId: adminRole.id,
            crossesBoundary: adminRole.crossesBoundary,
          };
        }

        // 3. Reject signups with no path to authorization.
        if (!seedAdminGrant && pending.length === 0) {
          state.rejection = {
            status: 403,
            message: "Email is not invited",
          };
          throw new Error("rollback: not invited");
        }

        // 4. Upsert user row.
        await tx
          .insert(users)
          .values({ externalUserId: user.id, email: user.email ?? null })
          .onConflictDoUpdate({
            target: users.externalUserId,
            set: {
              email: user.email ?? null,
              updatedAt: new Date(),
            },
          });

        // 5. Build deduped grants list (seed admin + invitations).
        const grantsByKey = new Map<
          string,
          { tenantId: string; roleId: string; crossesBoundary: boolean }
        >();
        if (seedAdminGrant) {
          grantsByKey.set(
            `${seedAdminGrant.tenantId}:${seedAdminGrant.roleId}`,
            seedAdminGrant,
          );
        }
        const pendingIds = pending.map((p) => p.id);
        if (pendingIds.length > 0) {
          const invGrants = await tx
            .selectDistinct({
              tenantId: userInvitationRoles.tenantId,
              roleId: userInvitationRoles.roleId,
              crossesBoundary: roles.crossesBoundary,
            })
            .from(userInvitationRoles)
            .innerJoin(roles, eq(roles.id, userInvitationRoles.roleId))
            .where(inArray(userInvitationRoles.invitationId, pendingIds));
          for (const g of invGrants) {
            grantsByKey.set(`${g.tenantId}:${g.roleId}`, g);
          }
        }

        // 6. Apply each grant idempotently. Advisory lock on (tenant, role)
        //    serializes the first-grant decision against concurrent grants.
        for (const grant of grantsByKey.values()) {
          await tx.execute(
            sql`SELECT pg_advisory_xact_lock(hashtext(${`role-grant:${grant.tenantId}:${grant.roleId}`}))`,
          );

          const priorRows = await tx.execute<{ value: number }>(sql`
            SELECT
              (SELECT COUNT(*) FROM user_role_assignments
                WHERE tenant_id = ${grant.tenantId} AND role_id = ${grant.roleId})
              +
              (SELECT COUNT(*) FROM api_key_role_assignments
                WHERE tenant_id = ${grant.tenantId} AND role_id = ${grant.roleId})
              AS value
          `);
          const writeGrantedBy = (priorRows[0]?.value ?? 0) === 0;

          const inserted = await tx
            .insert(userRoleAssignments)
            .values({
              externalUserId: user.id,
              tenantId: grant.tenantId,
              roleId: grant.roleId,
            })
            .onConflictDoNothing()
            .returning({ id: userRoleAssignments.id });
          if (inserted.length === 0) continue; // user already had this role

          fgaWrites.push({
            user: `user:${user.id}`,
            relation: "assignee",
            object: `role:${grant.tenantId}/${grant.roleId}`,
          });

          if (writeGrantedBy) {
            const scopeNames = await getRoleScopeNames(
              tx as unknown as DbHandle,
              grant.roleId,
            );
            for (const scopeName of scopeNames) {
              fgaWrites.push({
                user: `role:${grant.tenantId}/${grant.roleId}`,
                relation: "granted_by",
                object: fgaScopeObject(grant.tenantId, scopeName),
              });
              if (grant.crossesBoundary) {
                fgaWrites.push({
                  user: `role:${grant.tenantId}/${grant.roleId}`,
                  relation: "granted_by_crossing",
                  object: fgaScopeObject(grant.tenantId, scopeName),
                });
              }
            }
          }
        }

        // 7. Mark invitations as accepted.
        if (pendingIds.length > 0) {
          await tx
            .update(userInvitations)
            .set({ acceptedAt: new Date() })
            .where(inArray(userInvitations.id, pendingIds));
        }

        // 8. Write FGA tuples. If this fails, the surrounding tx rolls
        //    back; if the tx commit later fails, the catch issues
        //    compensation deletes.
        if (fgaWrites.length > 0) {
          await app.fga.write({ writes: fgaWrites });
          fgaWritten = true;
        }
      });
    } catch (err) {
      // Authorization gate (not invited / service not seeded): roll back
      // is the desired effect — return the rejection without compensation.
      if (state.rejection) {
        return reply
          .status(state.rejection.status)
          .send(hookReject(state.rejection.status, state.rejection.message));
      }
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
            { compErr, externalId: user.id },
            "CRITICAL: FGA compensation write failed for invitation acceptance",
          );
        }
      }
      app.log.error(
        { err, externalId: user.id },
        "Failed to process Supabase before-user-created hook",
      );
      return reply
        .status(500)
        .send(hookReject(500, "Internal error processing signup"));
    }

    // 204 No Content — Supabase treats this as "allow signup".
    return reply.status(204).send();
  });
}
