import { fileURLToPath } from "node:url";
import { build } from "esbuild";
import { cp, mkdir, readFile, writeFile, rm } from "node:fs/promises";
import { createHash } from "node:crypto";
const out = new URL("../internal/webassets/static/", import.meta.url);
await rm(out, { recursive: true, force: true });
await mkdir(out, { recursive: true });
await cp(new URL("public/", import.meta.url), out, { recursive: true });
const result = await build({
  entryPoints: { app: "src/app.ts", hasher: "src/hasher.ts" },
  outdir: fileURLToPath(out),
  bundle: true,
  minify: true,
  sourcemap: false,
  format: "esm",
  target: ["es2022"],
  metafile: true,
  legalComments: "eof",
  entryNames: "[name]",
  external: ["/fonts/*"],
  loader: { ".woff2": "file" },
});
await writeFile(
  new URL("build-meta.json", import.meta.url),
  JSON.stringify(result.metafile, null, 2),
);
const js = await readFile(new URL("app.js", out));
const css = await readFile(new URL("app.css", out));
const workerJS = await readFile(new URL("hasher.js", out));
const templates = ["index.html", "sw.js", "manifest.webmanifest"];
const digest = createHash("sha256").update(js).update(css).update(workerJS);
for (const file of [
  ...templates,
  "icon.svg",
  "icon-180.png",
  "icon-192.png",
  "icon-512.png",
]) {
  digest.update(await readFile(new URL(file, out)));
}
const version = digest.digest("hex").slice(0, 16);
for (const file of templates) {
  const url = new URL(file, out);
  const template = await readFile(url, "utf8");
  await writeFile(url, template.replaceAll("__BUILD__", version));
}
console.log(
  `Built ${js.length} byte JS + ${css.length} byte CSS; revision ${version}`,
);
