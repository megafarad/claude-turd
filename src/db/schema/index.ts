import {
    pgTable,
    uuid,
    text,
    timestamp,
    boolean,
    uniqueIndex,
    index, foreignKey,
} from "drizzle-orm/pg-core";
import {uuidv7} from "uuidv7";

// ── Timestamps mixin ────────────────────────────────────────────────
const timestamps = {
    createdAt: timestamp("created_at", {withTimezone: true})
        .notNull()
        .defaultNow(),
    updatedAt: timestamp("updated_at", {withTimezone: true})
        .notNull()
        .defaultNow()
        .$onUpdateFn(() => new Date()),
};

// ── Tenants ─────────────────────────────────────────────────────────
// Hierarchical multi-tenancy: parent_id → self-referential FK.
export const tenants = pgTable(
    "tenants",
    {
        id: uuid("id").primaryKey().$defaultFn(() => uuidv7()),
        name: text("name").notNull(),
        slug: text("slug").notNull(),
        parentId: uuid("parent_id").references((): any => tenants.id, {
            onDelete: "restrict",
        }),
        // Whether this tenant inherits roles/scopes from its parent.
        // false = isolated; principals with bypass-flagged roles still pass through.
        inherit: boolean("inherit").notNull().default(true),
        ...timestamps,
    },
    (t) => [
        uniqueIndex("tenants_slug_idx").on(t.slug),
        index("tenants_parent_id_idx").on(t.parentId),
    ],
);

// ── Roles ───────────────────────────────────────────────────────────
// Named bundles of scopes, defined per-tenant.
export const roles = pgTable(
    "roles",
    {
        id: uuid("id").primaryKey().$defaultFn(() => uuidv7()),
        tenantId: uuid("tenant_id")
            .notNull()
            .references(() => tenants.id, {onDelete: "cascade"}),
        name: text("name").notNull(),
        description: text("description"),
        // True if assignments to this role grant access above an isolation
        // boundary (a tenant with inherit=false). Used for support/platform roles.
        crossesBoundary: boolean("crosses_boundary").notNull().default(false),
        ...timestamps,
    },
    (t) => [
        uniqueIndex("roles_tenant_id_name_idx").on(t.tenantId, t.name),
    ],
);

// ── Scopes ──────────────────────────────────────────────────────────
// Individual permissions (e.g. "documents:read", "billing:write").
export const scopes = pgTable(
    "scopes",
    {
        id: uuid("id").primaryKey().$defaultFn(() => uuidv7()),
        tenantId: uuid("tenant_id")
            .notNull()
            .references(() => tenants.id, {onDelete: "cascade"}),
        name: text("name").notNull(),
        description: text("description"),
        ...timestamps,
    },
    (t) => [
        uniqueIndex("scopes_tenant_id_name_idx").on(t.tenantId, t.name),
    ],
);

// ── Role ↔ Scope join ───────────────────────────────────────────────
export const roleScopeAssignments = pgTable(
    "role_scope_assignments",
    {
        id: uuid("id").primaryKey().$defaultFn(() => uuidv7()),
        roleId: uuid("role_id")
            .notNull()
            .references(() => roles.id, {onDelete: "cascade"}),
        scopeId: uuid("scope_id")
            .notNull()
            .references(() => scopes.id, {onDelete: "cascade"}),
        ...timestamps,
    },
    (t) => [
        uniqueIndex("role_scope_assignments_role_scope_idx").on(t.roleId, t.scopeId),
    ],
);

// ── Users ───────────────────────────────────────────────────────────
// Mirror of Supabase auth users, populated via the Before-User-Created
// hook. `id` is our internal uuidv7 (friendly for reporting), while
// `external_user_id` is the Supabase user id (Supabase `sub` claim).
export const users = pgTable(
    "users",
    {
        id: uuid("id").primaryKey().$defaultFn(() => uuidv7()),
        externalUserId: text("external_user_id").notNull().unique(),
        email: text("email"),
        ...timestamps,
    }
);

// ── User role assignments ───────────────────────────────────────────
// A user (Supabase subject) holds a role at a specific tenant.
export const userRoleAssignments = pgTable(
    "user_role_assignments",
    {
        id: uuid("id").primaryKey().$defaultFn(() => uuidv7()),
        externalUserId: text("external_user_id") // Supabase `sub` claim
            .notNull(),
        tenantId: uuid("tenant_id")
            .notNull()
            .references(() => tenants.id, {onDelete: "cascade"}),
        roleId: uuid("role_id")
            .notNull()
            .references(() => roles.id, {onDelete: "cascade"}),
        ...timestamps,
    },
    (t) => [
        uniqueIndex("user_role_assignments_unique_idx").on(
            t.externalUserId,
            t.tenantId,
            t.roleId,
        ),
        index("user_role_assignments_external_user_id_idx").on(t.externalUserId),
        foreignKey({
            columns: [t.externalUserId],
            foreignColumns: [users.externalUserId],
            name: "user_role_assignments_external_user_id_fk",
        }).onDelete("cascade")
    ],
);

// ── API keys ────────────────────────────────────────────────────────
// Custom API key authentication — key hash stored, never the raw key.
// Each key is homed at a tenant for listing/scoping; role assignments
// (apiKeyRoleAssignments) determine what the key can actually do.
export const apiKeys = pgTable(
    "api_keys",
    {
        id: uuid("id").primaryKey().$defaultFn(() => uuidv7()),
        tenantId: uuid("tenant_id")
            .notNull()
            .references(() => tenants.id, {onDelete: "cascade"}),
        name: text("name").notNull(),
        keyHash: text("key_hash").notNull(),
        keyPrefix: text("key_prefix").notNull(), // first 8 chars for identification
        expiresAt: timestamp("expires_at", {withTimezone: true}),
        revokedAt: timestamp("revoked_at", {withTimezone: true}),
        lastUsedAt: timestamp("last_used_at", {withTimezone: true}),
        createdBy: text("created_by").notNull(), // Supabase user id or "system"
        ...timestamps,
    },
    (t) => [
        uniqueIndex("api_keys_key_prefix_idx").on(t.keyPrefix),
        index("api_keys_tenant_id_idx").on(t.tenantId),
    ],
);

// ── API key role assignments ────────────────────────────────────────
// An API key holds a role at its tenant (same pattern as users).
export const apiKeyRoleAssignments = pgTable(
    "api_key_role_assignments",
    {
        id: uuid("id").primaryKey().$defaultFn(() => uuidv7()),
        apiKeyId: uuid("api_key_id")
            .notNull()
            .references(() => apiKeys.id, {onDelete: "cascade"}),
        tenantId: uuid("tenant_id")
            .notNull()
            .references(() => tenants.id, {onDelete: "cascade"}),
        roleId: uuid("role_id")
            .notNull()
            .references(() => roles.id, {onDelete: "cascade"}),
        ...timestamps,
    },
    (t) => [
        uniqueIndex("api_key_role_assignments_unique_idx").on(t.apiKeyId, t.tenantId, t.roleId),
    ],
);

export const userInvitations = pgTable(
    "user_invitations",
    {
        id: uuid("id").primaryKey().$defaultFn(() => uuidv7()),
        email: text("email").notNull(),
        invitedBy: text("invited_by").notNull(),
        // When the invitation stops being redeemable. Defaults set in route.
        expiresAt: timestamp("expires_at", {withTimezone: true}).notNull(),
        // Set when the invited user signs up and the invitation is consumed.
        acceptedAt: timestamp("accepted_at", {withTimezone: true}),
        // Set if an admin cancels the invitation before acceptance.
        revokedAt: timestamp("revoked_at", {withTimezone: true}),
        ...timestamps,
    },
    (t) => [
        index("user_invitations_email_idx").on(t.email),
    ],
)

export const userInvitationRoles = pgTable(
    "user_invitation_roles",
    {
        id: uuid("id").primaryKey().$defaultFn(() => uuidv7()),
        invitationId: uuid("invitation_id")
            .notNull()
            .references(() => userInvitations.id, {onDelete: "cascade"}),
        tenantId: uuid("tenant_id")
            .notNull()
            .references(() => tenants.id, {onDelete: "cascade"}),
        roleId: uuid("role_id")
            .notNull()
            .references(() => roles.id, {onDelete: "cascade"}),
        ...timestamps,
    },
    (t) => [
        uniqueIndex("user_invitation_roles_unique_idx").on(
            t.invitationId,
            t.tenantId,
            t.roleId,
        ),
    ],
)
