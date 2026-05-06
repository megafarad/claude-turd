/**
 * One-time setup script: creates an OpenFGA store, writes the
 * authorization model, and seeds the master tenant + admin role in PG.
 * Prints the store ID and model ID so they can be added to .env.
 *
 * Usage:  npm run fga:setup
 */

import { OpenFgaClient } from "@openfga/sdk";
import { parseEnv } from "../config/env.js";
import { createDb } from "../db/index.js";
import { schemaVersion, typeDefinitions } from "./model.js";
import { seedMasterTenant } from "./seed.js";

async function main() {
  const env = parseEnv();
  const client = new OpenFgaClient({ apiUrl: env.OPENFGA_API_URL });

  // 1. Create store
  const store = await client.createStore({ name: "miramira" });
  console.log(`Store created:  ${store.id}`);

  // 2. Write authorization model
  client.storeId = store.id;
  const model = await client.writeAuthorizationModel({
    schema_version: schemaVersion,
    type_definitions: typeDefinitions,
  });
  client.authorizationModelId = model.authorization_model_id;
  console.log(`Model written:  ${model.authorization_model_id}`);

  // 3. Seed master tenant + admin role + scope grants
  const { db, client: pgClient } = createDb(env);
  try {
    await seedMasterTenant(db, client);
  } finally {
    await pgClient.end();
  }

  console.log(
    `\nAdd to .env:\n  OPENFGA_STORE_ID=${store.id}\n  OPENFGA_MODEL_ID=${model.authorization_model_id}`,
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
