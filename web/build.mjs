// Bundle the app and its network profile into dist/. To switch profiles, run node build.mjs ../profiles/other.json
import { cpSync, mkdirSync } from "node:fs";
import path from "node:path";
import { build } from "esbuild";

const here = import.meta.dirname ?? path.dirname(new URL(import.meta.url).pathname);
const profile = path.resolve(here, process.argv[2] ?? "../profiles/local-a.json");
mkdirSync(path.join(here, "dist"), { recursive: true });
await build({ entryPoints: [path.join(here, "src/app.ts")], bundle: true, format: "esm", target: "es2022", minify: true, legalComments: "eof",
  outfile: path.join(here, "dist/app.js"), alias: { "@profile": profile }, logLevel: "warning" });
for (const f of ["index.html", "style.css"]) cpSync(path.join(here, "src", f), path.join(here, "dist", f));
