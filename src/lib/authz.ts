import type { OpenFgaClient } from "@openfga/sdk";
import { sql } from "drizzle-orm";
import type { Database } from "../db/index.js";
import type { Principal } from "../plugins/auth.js";

/**
 * Convert a Principal to its OpenFGA user string (`user:<id>` or `api_key:<id>`).
 */
export function principalToFgaUser(p: Principal): string {
  return p.kind === "user"
    ? `user:${p.externalUserId}`
    : `api_key:${p.apiKeyId}`;
}

/**
 * Build an OpenFGA `scope:<tenantId>/<encodedScopeName>` object string.
 * OpenFGA object IDs cannot contain `:` (reserved as the type separator),
 * so our conventional `resource:action` scope names must be encoded.
 */
export function fgaScopeObject(tenantId: string, scopeName: string): string {
  return `scope:${tenantId}/${scopeName.replace(/:/g, ".")}`;
}

export interface AncestorLink {
  id: string;
  inherit: boolean;
}

/**
 * Fetch the full ancestor chain of a tenant (including the tenant itself)
 * using a recursive CTE. Returns links ordered from the tenant up to the
 * root, each carrying its `inherit` flag. Empty if the tenant doesn't exist.
 */
export async function getAncestorChain(
  db: Database,
  tenantId: string,
): Promise<AncestorLink[]> {
  const result = await db.execute<{ id: string; inherit: boolean }>(sql`
    WITH RECURSIVE ancestors AS (
      SELECT id, parent_id, inherit, 0 AS depth
      FROM tenants
      WHERE id = ${tenantId}
      UNION ALL
      SELECT t.id, t.parent_id, t.inherit, a.depth + 1
      FROM tenants t
      JOIN ancestors a ON t.id = a.parent_id
    )
    SELECT id, inherit FROM ancestors ORDER BY depth ASC
  `);
  return result.map((row) => ({ id: row.id, inherit: row.inherit }));
}

/**
 * Split an ancestor chain at the first isolation boundary.
 *
 * Walking from the target tenant upward: the target itself is always in
 * `normal`. We continue adding ancestors so long as the previous link's
 * `inherit` is true. The first link with `inherit=false` is itself in
 * `normal` (assignments at the boundary still apply to it), but its
 * parent and everything above go into `bypass` — reachable only through
 * boundary-crossing roles.
 */
export function splitChainAtBoundary(chain: AncestorLink[]): {
  normal: string[];
  bypass: string[];
} {
  const normal: string[] = [];
  const bypass: string[] = [];
  let crossed = false;
  for (const link of chain) {
    if (crossed) {
      bypass.push(link.id);
      continue;
    }
    normal.push(link.id);
    if (!link.inherit) crossed = true;
  }
  return { normal, bypass };
}

/**
 * Check whether a principal has a given scope at a tenant, walking the
 * ancestor chain. Tenants in the normal chain resolve via `check`;
 * tenants above an isolation boundary resolve via `check_crossing`,
 * which only matches roles flagged as boundary-crossing.
 */
export async function checkTenantScope(
  db: Database,
  fga: OpenFgaClient,
  principal: Principal,
  tenantId: string,
  scopeName: string,
): Promise<boolean> {
  const chain = await getAncestorChain(db, tenantId);
  if (chain.length === 0) return false;

  const { normal, bypass } = splitChainAtBoundary(chain);
  const fgaUser = principalToFgaUser(principal);

  const checks: Promise<{ allowed?: boolean }>[] = [];
  for (const tid of normal) {
    checks.push(
      fga.check({
        user: fgaUser,
        relation: "check",
        object: fgaScopeObject(tid, scopeName),
      }),
    );
  }
  for (const tid of bypass) {
    checks.push(
      fga.check({
        user: fgaUser,
        relation: "check_crossing",
        object: fgaScopeObject(tid, scopeName),
      }),
    );
  }

  const results = await Promise.all(checks);
  return results.some((r) => r.allowed === true);
}

/**
 * Strip the OpenFGA `<type>:` prefix if present. The SDK is inconsistent
 * about whether ListObjects results include the type prefix.
 */
function stripFgaTypePrefix(obj: string, type: string): string {
  const prefix = `${type}:`;
  return obj.startsWith(prefix) ? obj.slice(prefix.length) : obj;
}

/**
 * List every scope name the principal has at this tenant, considering
 * the full ancestor chain and isolation boundaries. Uses two FGA
 * `ListObjects` calls — one for the normal chain (`check`) and one for
 * the bypass chain above an isolation boundary (`check_crossing`) —
 * then filters results by the tenant ids in each chain partition.
 *
 * Returns an empty list if the tenant does not exist.
 */
export async function listTenantScopes(
  db: Database,
  fga: OpenFgaClient,
  principal: Principal,
  tenantId: string,
): Promise<string[]> {
  const chain = await getAncestorChain(db, tenantId);
  if (chain.length === 0) return [];

  const { normal, bypass } = splitChainAtBoundary(chain);
  const fgaUser = principalToFgaUser(principal);

  const [normalRes, bypassRes] = await Promise.all([
    normal.length > 0
      ? fga.listObjects({
          user: fgaUser,
          relation: "check",
          type: "scope",
        })
      : Promise.resolve({ objects: [] as string[] }),
    bypass.length > 0
      ? fga.listObjects({
          user: fgaUser,
          relation: "check_crossing",
          type: "scope",
        })
      : Promise.resolve({ objects: [] as string[] }),
  ]);

  const normalSet = new Set(normal);
  const bypassSet = new Set(bypass);
  const out = new Set<string>();

  const collect = (objects: string[], allowedTenants: Set<string>) => {
    for (const obj of objects) {
      const id = stripFgaTypePrefix(obj, "scope");
      const slash = id.indexOf("/");
      if (slash < 0) continue;
      const tid = id.slice(0, slash);
      if (!allowedTenants.has(tid)) continue;
      // Reverse the `:` → `.` encoding from fgaScopeObject.
      out.add(id.slice(slash + 1).replace(/\./g, ":"));
    }
  };
  collect(normalRes.objects ?? [], normalSet);
  collect(bypassRes.objects ?? [], bypassSet);

  return [...out].sort();
}
