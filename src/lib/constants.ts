/**
 * Seeded identifiers for the bootstrap tenant/role/scope configuration.
 * These values are written by `npm run fga:setup` and referenced by route
 * handlers to look up the master tenant and admin role at runtime.
 */
export const MASTER_TENANT_SLUG = "master";
export const MASTER_TENANT_NAME = "Master";

export const ADMIN_ROLE_NAME = "admin";
export const ADMIN_ROLE_DESCRIPTION =
  "Full management access to this tenant and its descendants";
// Master's admin role bypasses tenant isolation (inherit=false) so support
// staff retain access to all descendants.
export const ADMIN_ROLE_CROSSES_BOUNDARY = true;

export const ADMIN_SCOPES = [
  "tenants:create",
  "tenants:update",
  "tenants:delete",
  "roles:assign",
  "api_keys:create",
  "api_keys:read",
  "api_keys:revoke",
  "invitations:create",
  "invitations:read",
  "invitations:revoke",
] as const;

export type AdminScope = (typeof ADMIN_SCOPES)[number];
