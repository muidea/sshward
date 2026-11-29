import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.dirname(fileURLToPath(import.meta.url));
const srcDir = path.join(root, "src");
const distDir = path.join(root, "dist");

fs.rmSync(distDir, { recursive: true, force: true });
fs.mkdirSync(distDir, { recursive: true });

for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
  const srcPath = path.join(srcDir, entry.name);
  const dstPath = path.join(distDir, entry.name);
  if (entry.isFile()) {
    fs.copyFileSync(srcPath, dstPath);
  }
}

console.log(`Built frontend assets into ${distDir}`);
