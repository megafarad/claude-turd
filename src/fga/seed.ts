/**
 * Seeds the master tenant, admin role, and admin scopes in PostgreSQL,
 * plus the role→scope grant tuples in OpenFGA. Idempotent: re-running
 * against an existing PG state will reuse existing rows.
 *
 * OpenFGA tuples are always written (they're cheap and the store is
 * typically fresh whenever this runs).
 */

import type { OpenFgaClient, TupleKey } from "@openfga/sdk";
import { and, eq } from "drizzle-orm";
import type { Database } from "../db/index.js";
import {
  tenants,
  roles,
  scopes,
  roleScopeAssignments,
} from "../db/schema/index.js";
import {
  MASTER_TENANT_SLUG,
  MASTER_TENANT_NAME,
  ADMIN_ROLE_NAME,
  ADMIN_ROLE_DESCRIPTION,
  ADMIN_ROLE_CROSSES_BOUNDARY,
  ADMIN_SCOPES,
} from "../lib/constants.js";
import { fgaScopeObject } from "../lib/authz.js";

export interface SeedResult {
  masterTenantId: string;
  adminRoleId: string;
  scopeIds: Record<string, string>;
}

export async function seedMasterTenant(
  db: Database,
  fga: OpenFgaClient,
): Promise<SeedResult> {
  // ── Master tenant ────────────────────────────────────────────────
  const master = await db.transaction(async (tx) => {
    const [existing] = await tx
      .select()
      .from(tenants)
      .where(eq(tenants.slug, MASTER_TENANT_SLUG))
      .limit(1);
    if (existing) return existing;

    const [inserted] = await tx
      .insert(tenants)
      .values({ name: MASTER_TENANT_NAME, slug: MASTER_TENANT_SLUG })
      .returning();
    if (!inserted) throw new Error("Failed to insert master tenant");
    return inserted;
  });
  console.log(`Master tenant:  ${master.id} (slug=${master.slug})`);

  // ── Admin role at master ─────────────────────────────────────────
  const adminRole = await db.transaction(async (tx) => {
    const [existing] = await tx
      .select()
      .from(roles)
      .where(
        and(eq(roles.tenantId, master.id), eq(roles.name, ADMIN_ROLE_NAME)),
      )
      .limit(1);
    if (existing) {
      // Reconcile crossesBoundary on re-runs in case it drifts.
      if (existing.crossesBoundary !== ADMIN_ROLE_CROSSES_BOUNDARY) {
        const [updated] = await tx
          .update(roles)
          .set({ crossesBoundary: ADMIN_ROLE_CROSSES_BOUNDARY })
          .where(eq(roles.id, existing.id))
          .returning();
        return updated ?? existing;
      }
      return existing;
    }

    const [inserted] = await tx
      .insert(roles)
      .values({
        tenantId: master.id,
        name: ADMIN_ROLE_NAME,
        description: ADMIN_ROLE_DESCRIPTION,
        crossesBoundary: ADMIN_ROLE_CROSSES_BOUNDARY,
      })
      .returning();
    if (!inserted) throw new Error("Failed to insert admin role");
    return inserted;
  });
  console.log(`Admin role:     ${adminRole.id}`);

  // ── Admin scopes at master ───────────────────────────────────────
  const scopeIds: Record<string, string> = {};
  for (const scopeName of ADMIN_SCOPES) {
    const scope = await db.transaction(async (tx) => {
      const [existing] = await tx
        .select()
        .from(scopes)
        .where(and(eq(scopes.tenantId, master.id), eq(scopes.name, scopeName)))
        .limit(1);
      if (existing) return existing;

      const [inserted] = await tx
        .insert(scopes)
        .values({ tenantId: master.id, name: scopeName })
        .returning();
      if (!inserted) throw new Error(`Failed to insert scope ${scopeName}`);
      return inserted;
    });
    scopeIds[scopeName] = scope.id;

    // Role-scope assignment (idempotent via unique index)
    await db
      .insert(roleScopeAssignments)
      .values({ roleId: adminRole.id, scopeId: scope.id })
      .onConflictDoNothing();
  }
  console.log(`Scopes:         ${ADMIN_SCOPES.join(", ")}`);

  // ── FGA tuples ──────────────────────────────────────────────────
  // For each scope, write granted_by; if the role crosses inheritance
  // boundaries, also write granted_by_crossing so support staff retain
  // access to isolated descendants.
  const fgaWrites: TupleKey[] = [];
  for (const scopeName of ADMIN_SCOPES) {
    fgaWrites.push({
      user: `role:${master.id}/${adminRole.id}`,
      relation: "granted_by",
      object: fgaScopeObject(master.id, scopeName),
    });
    if (adminRole.crossesBoundary) {
      fgaWrites.push({
        user: `role:${master.id}/${adminRole.id}`,
        relation: "granted_by_crossing",
        object: fgaScopeObject(master.id, scopeName),
      });
    }
  }
  await fga.write({ writes: fgaWrites });
  console.log(
    `FGA tuples:     ${fgaWrites.length} written (${ADMIN_SCOPES.length} granted_by, ${
      adminRole.crossesBoundary ? ADMIN_SCOPES.length : 0
    } granted_by_crossing)`,
  );

  return {
    masterTenantId: master.id,
    adminRoleId: adminRole.id,
    scopeIds,
  };
}
