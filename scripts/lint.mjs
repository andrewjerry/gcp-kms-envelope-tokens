import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";

const root = process.cwd();
const errors = [];

function walk(dir) {
  const results = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      results.push(...walk(full));
    } else if (/\.(ts|mjs|js)$/.test(entry)) {
      results.push(full);
    }
  }
  return results;
}

const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
if (pkg.dependencies && Object.keys(pkg.dependencies).length > 0) {
  errors.push("package.json must have zero runtime dependencies");
}
if (pkg.license !== "Apache-2.0") {
  errors.push(`package.json license must be Apache-2.0, got ${pkg.license}`);
}

for (const file of walk(join(root, "src"))) {
  const rel = relative(root, file);
  const content = readFileSync(file, "utf8");
  if (/from\s+["']@pulumi\//.test(content)) {
    errors.push(`${rel}: runtime code must not import @pulumi/*`);
  }
  if (/process\.env\.[A-Z0-9_]+/.test(content)) {
    errors.push(`${rel}: runtime code must not read hardcoded process.env variable names`);
  }
  if (/\bconsole\.(log|warn|error)\b/.test(content)) {
    errors.push(`${rel}: runtime code must not emit console output`);
  }
  if (/\.js["']/.test(content) === false && /from\s+["']\.\//.test(content)) {
    errors.push(`${rel}: relative imports must use .js extension for NodeNext ESM`);
  }
}

if (errors.length > 0) {
  for (const err of errors) {
    console.error(`lint error: ${err}`);
  }
  process.exit(1);
}

console.log("lint ok");
