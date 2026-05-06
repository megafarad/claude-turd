# miramira — Authorization Service

## What this is

A standalone, relationship-based authorization service. It is **not** embedded middleware — all authorization state lives here. External services call miramira's REST API to check permissions, manage tenants, assign roles, and issue/validate API keys.

## Tech stack

| Layer                  | Choice                                               |
|------------------------|------------------------------------------------------|
| Runtime                | Node.js >= 20, ESM (`"type": "module"`)              |
| Framework              | Fastify 5                                            |
| Language               | TypeScript (strict mode, `Node16` module resolution) |
| Database               | PostgreSQL 16 via Drizzle ORM (`postgres` driver)    |
| Authorization engine   | OpenFGA (relationship-based access control)          |
| User authentication    | Supabase JWKS (JWT verification via `jose`)          |
| API key authentication | Custom, managed in PostgreSQL                        |
| Validation             | Zod (env vars, request bodies)                       |

## Folder structure

```
src/
├── index.ts              # Entry point — parse env, start server
├── app.ts                # Fastify builder — plugins, decorators, shutdown hooks
├── config/
│   └── env.ts            # Zod-validated environment config (Env type)
├── db/
│   ├── index.ts          # createDb() — postgres client + drizzle instance
│   └── schema/
│       └── index.ts      # Drizzle table definitions (barrel)
├── fga/
│   └── index.ts          # createFgaClient() — OpenFGA SDK wrapper
├── plugins/              # Fastify plugins (auth, etc.)
└── routes/               # Route modules registered on the Fastify instance

docker/
└── init-openfga-db.sql   # Init script: creates openfga user/db in shared Postgres

docker-compose.yml        # Local dev: Postgres + OpenFGA + migration sidecar
drizzle.config.ts         # Drizzle Kit config
```

## Domain model

### Hierarchical multi-tenancy

Tenants form a tree. Each tenant may have a `parent_id` pointing to another tenant. Roles and scopes assigned at a parent tenant propagate to all descendants. When checking authorization, the full ancestor chain must be considered.

### Principals

Both **users** (authenticated via Supabase JWT) and **API keys** (authenticated via hashed key lookup in PostgreSQL) are principals. A principal can hold one or more roles at one or more tenants.

### Roles and scopes

Roles are named bundles of scopes (permissions). They are defined per-tenant but inherited downward through the hierarchy. A root "master" tenant defines the base set of roles and scopes that all tenants inherit. Child tenants may define additional roles and scopes for themselves, but the master set is always available. When resolving roles/scopes for a tenant, the full ancestor chain is walked — the tenant's own definitions plus all ancestors' up to the master root. The OpenFGA model encodes the role-to-scope expansion and tenant hierarchy relationships.

## Dual-write compensation pattern

All state-changing operations must be consistent across PostgreSQL (source of record) and OpenFGA (authorization engine). The pattern:

```
1. BEGIN PostgreSQL transaction
2. Write to PostgreSQL (INSERT/UPDATE/DELETE)
3. Write to OpenFGA (WriteTuples / DeleteTuples)
4. If OpenFGA write succeeds → COMMIT PostgreSQL transaction
5. If OpenFGA write fails   → ROLLBACK PostgreSQL transaction
```

Key rules:
- PostgreSQL is always written **first** inside an open transaction.
- OpenFGA is written **second**, while the PG transaction is still open.
- If the OpenFGA call fails, the PG transaction is rolled back — no partial state.
- If the PG commit itself fails after a successful OpenFGA write, a **compensation write** must be issued to OpenFGA to undo the tuple change. Log compensation failures as critical alerts.
- Never fire-and-forget OpenFGA writes. Every write must be confirmed before the HTTP response is sent.
- Reads can query OpenFGA directly (via Check / ListObjects) without a PG transaction.

## Local development

```bash
npm install
docker compose up -d          # Postgres :5432, OpenFGA HTTP :8080, Playground :3000
npm run dev                   # Fastify on :3001 with hot reload (tsx watch)
```

### Useful commands

| Command               | Purpose                                        |
|-----------------------|------------------------------------------------|
| `npm run dev`         | Start dev server with hot reload               |
| `npm run build`       | Compile TypeScript to `dist/`                  |
| `npm run start`       | Run compiled output                            |
| `npm run typecheck`   | Type-check without emitting                    |
| `npm run db:generate` | Generate Drizzle migration from schema changes |
| `npm run db:migrate`  | Apply pending migrations                       |
| `npm run db:studio`   | Open Drizzle Studio GUI                        |
| `npm run fga:setup`   | Create OpenFGA store and write auth model      |

## Environment variables

Defined and validated in `src/config/env.ts`. See `.env.example` for defaults.

| Variable           | Required | Default                                                |
|--------------------|----------|--------------------------------------------------------|
| `DATABASE_URL`     | No       | `postgres://miramira:miramira@localhost:5432/miramira` |
| `OPENFGA_API_URL`  | No       | `http://localhost:8080`                                |
| `OPENFGA_STORE_ID` | No       | —                                                      |
| `OPENFGA_MODEL_ID` | No       | —                                                      |
| `JWKS_URL`         | No       | —                                                      |
| `PORT`             | No       | `3001`                                                 |
| `HOST`             | No       | `0.0.0.0`                                              |
| `NODE_ENV`         | No       | `development`                                          |

## Conventions

- All imports use `.js` extensions (required by Node16 ESM resolution).
- Fastify instance is decorated with `db` (Drizzle) and `fga` (OpenFGA client), typed via module augmentation in `src/app.ts`.
- Environment is parsed once at startup via `parseEnv()` and threaded through `buildApp(env)` — no global singletons.
- Docker Compose runs a single Postgres instance with two databases: `miramira` (app) and `openfga` (OpenFGA internal storage).
