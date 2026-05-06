import Fastify from "fastify";
import sensible from "@fastify/sensible";
import auth from "./plugins/auth.js";
import tenantRoutes from "./routes/tenants.js";
import roleAssignmentRoutes from "./routes/role-assignments.js";
import apiKeyRoutes from "./routes/api-keys.js";
import invitationRoutes from "./routes/invitations.js";
import authzRoutes from "./routes/authz.js";
import hookRoutes from "./routes/hooks.js";
import type { Env } from "./config/env.js";
import { createDb } from "./db/index.js";
import { createFgaClient } from "./fga/index.js";

export async function buildApp(env: Env) {
  const app = Fastify({
    logger: {
      level: env.NODE_ENV === "production" ? "info" : "debug",
    },
  });

  // --- infra singletons ---
  const { db, client: pgClient } = createDb(env);
  const fga = createFgaClient(env);

  // Decorate so routes/plugins can access them
  app.decorate("db", db);
  app.decorate("fga", fga);

  // --- plugins ---
  await app.register(sensible);
  await app.register(auth, { env });

  // Graceful shutdown
  app.addHook("onClose", async () => {
    await pgClient.end();
  });

  // --- routes ---
  app.get("/healthz", async () => ({ status: "ok" }));
  await app.register(tenantRoutes, { prefix: "/tenants" });
  await app.register(roleAssignmentRoutes, { prefix: "/tenants" });
  await app.register(apiKeyRoutes, { prefix: "/tenants" });
  await app.register(invitationRoutes, { prefix: "/tenants" });
  await app.register(authzRoutes, { prefix: "/authz" });
  await app.register(hookRoutes, { prefix: "/hooks", env });

  return app;
}

// Augment Fastify types so decorated properties are visible
declare module "fastify" {
  interface FastifyInstance {
    db: ReturnType<typeof createDb>["db"];
    fga: ReturnType<typeof createFgaClient>;
  }
}
