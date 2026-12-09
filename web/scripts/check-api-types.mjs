import { execSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const schemaPath = path.resolve("src/lib/api/schema.d.ts");
if (!fs.existsSync(schemaPath)) {
  console.error("ERROR: src/lib/api/schema.d.ts missing. Run `npm run gen:api`.");
  process.exit(1);
}

const tmpFile = path.join(os.tmpdir(), `schema-check-${process.pid}.d.ts`);
try {
  execSync(`npx openapi-typescript ../docs/openapi.json -o "${tmpFile}"`, {
    stdio: "inherit",
  });
  const current = fs.readFileSync(schemaPath, "utf8").replace(/\r\n/g, "\n");
  const fresh = fs.readFileSync(tmpFile, "utf8").replace(/\r\n/g, "\n");
  if (current !== fresh) {
    console.error("ERROR: src/lib/api/schema.d.ts is stale! Run `npm run gen:api`.");
    process.exit(1);
  }
  console.log("OK: src/lib/api/schema.d.ts is up-to-date with docs/openapi.json.");
} finally {
  if (fs.existsSync(tmpFile)) {
    fs.unlinkSync(tmpFile);
  }
}
