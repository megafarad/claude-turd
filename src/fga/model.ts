import type { TypeDefinition } from "@openfga/sdk";

/**
 * OpenFGA authorization model for miramira.
 *
 * Types:
 *   user        — Supabase-authenticated users (object id = sub claim)
 *   api_key     — API key principals (object id = api_keys.id)
 *   tenant      — hierarchical; parent/ancestor relations enable inheritance
 *   role        — object id = "<tenantId>/<roleId>"; assignees are principals
 *   scope       — object id = "<tenantId>/<scopeName>"; granted via roles
 *
 * Primary check:
 *   scope:<tenantId>/<scopeName>#check@user:<userId>
 *   → resolves through granted_by → role assignee chain
 *
 * Tenant hierarchy is resolved in the application layer: when checking
 * authorization at a tenant, the app walks the ancestor chain and checks
 * each ancestor's scopes. OpenFGA's tenant#ancestor relation supports
 * ListObjects queries for ancestor resolution.
 */

export const schemaVersion = "1.1";

export const typeDefinitions: TypeDefinition[] = [
  // ── Principals ─────────────────────────────────────────────────────
  { type: "user" },
  { type: "api_key" },

  // ── Tenant ─────────────────────────────────────────────────────────
  {
    type: "tenant",
    relations: {
      parent: { this: {} },
      ancestor: {
        union: {
          child: [
            { computedUserset: { relation: "parent" } },
            {
              tupleToUserset: {
                tupleset: { relation: "parent" },
                computedUserset: { object: "", relation: "ancestor" },
              },
            },
          ],
        },
      },
    },
    metadata: {
      relations: {
        parent: {
          directly_related_user_types: [{ type: "tenant" }],
        },
        ancestor: {
          directly_related_user_types: [],
        },
      },
    },
  },

  // ── Role ───────────────────────────────────────────────────────────
  // Object id convention: "<tenantId>/<roleId>"
  // Tuples: role:<tenantId>/<roleId>#assignee@user:<userId>
  {
    type: "role",
    relations: {
      assignee: { this: {} },
    },
    metadata: {
      relations: {
        assignee: {
          directly_related_user_types: [
            { type: "user" },
            { type: "api_key" },
          ],
        },
      },
    },
  },

  // ── Scope ──────────────────────────────────────────────────────────
  // Object id convention: "<tenantId>/<scopeName>"
  // Tuples:
  //   scope:<tenantId>/<scopeName>#granted_by@role:<tenantId>/<roleId>
  //   scope:<tenantId>/<scopeName>#granted_by_crossing@role:<tenantId>/<roleId>
  //     (only written for roles flagged crosses_boundary=true)
  // Checks:
  //   scope:<tenantId>/<scopeName>#check@user:<userId>
  //     — used at tenants reachable via normal inheritance
  //   scope:<tenantId>/<scopeName>#check_crossing@user:<userId>
  //     — used at tenants above an isolation boundary; resolves only via
  //       roles flagged as boundary-crossing
  {
    type: "scope",
    relations: {
      granted_by: { this: {} },
      granted_by_crossing: { this: {} },
      check: {
        tupleToUserset: {
          tupleset: { relation: "granted_by" },
          computedUserset: { object: "", relation: "assignee" },
        },
      },
      check_crossing: {
        tupleToUserset: {
          tupleset: { relation: "granted_by_crossing" },
          computedUserset: { object: "", relation: "assignee" },
        },
      },
    },
    metadata: {
      relations: {
        granted_by: {
          directly_related_user_types: [{ type: "role" }],
        },
        granted_by_crossing: {
          directly_related_user_types: [{ type: "role" }],
        },
        check: {
          directly_related_user_types: [],
        },
        check_crossing: {
          directly_related_user_types: [],
        },
      },
    },
  },
];