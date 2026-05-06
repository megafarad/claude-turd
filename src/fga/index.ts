import { OpenFgaClient } from "@openfga/sdk";
import type { Env } from "../config/env.js";

export function createFgaClient(env: Env): OpenFgaClient {
  const config: ConstructorParameters<typeof OpenFgaClient>[0] = {
    apiUrl: env.OPENFGA_API_URL,
  };
  if (env.OPENFGA_STORE_ID) {
    config.storeId = env.OPENFGA_STORE_ID;
  }
  if (env.OPENFGA_MODEL_ID) {
    config.authorizationModelId = env.OPENFGA_MODEL_ID;
  }
  return new OpenFgaClient(config);
}
