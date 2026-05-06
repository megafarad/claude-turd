import { parseEnv } from "./config/env.js";
import { buildApp } from "./app.js";

async function main() {
  const env = parseEnv();
  const app = await buildApp(env);

  try {
    await app.listen({ host: env.HOST, port: env.PORT });
  } catch (err) {
    app.log.error(err);
    process.exit(1);
  }
}

main();
