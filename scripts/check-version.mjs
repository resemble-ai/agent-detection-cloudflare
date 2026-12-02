// package.json, VERSION in src/worker.js, CHANGELOG.md and (when given) the release tag must all name the same version.
import { readFileSync } from "node:fs";

const pkg = JSON.parse(readFileSync("package.json", "utf8")).version;
const worker = readFileSync("src/worker.js", "utf8").match(/export const VERSION = "([^"]+)"/)?.[1];
const changelog = readFileSync("CHANGELOG.md", "utf8").match(/^## (\d+\.\d+\.\d+)/m)?.[1];
const tag = process.argv[2]?.replace(/^v/, "");

const seen = { "package.json": pkg, "src/worker.js": worker, "CHANGELOG.md (latest)": changelog, ...(tag ? { tag } : {}) };
if (new Set(Object.values(seen)).size !== 1) {
  console.error("Versions disagree:", seen);
  process.exit(1);
}
console.log(`Version ${pkg} everywhere.`);
