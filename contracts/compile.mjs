// Compiles the project contracts with the pinned solc and writes artifacts/<name>.json.
// `--check` compiles again and fails if the committed artifacts do not match the sources.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import solc from "solc";

const root = path.dirname(fileURLToPath(import.meta.url));
const names = ["PasskeyAccount", "PasskeyAccountFactory", "SponsorPaymaster", "TestToken"];
const check = process.argv.includes("--check");

const input = {
  language: "Solidity",
  sources: Object.fromEntries(
    names.map((n) => [`${n}.sol`, { content: fs.readFileSync(path.join(root, `${n}.sol`), "utf8") }]),
  ),
  settings: {
    evmVersion: "cancun",
    optimizer: { enabled: true, runs: 200 },
    metadata: { bytecodeHash: "none" },
    outputSelection: { "*": { "*": ["abi", "evm.bytecode.object", "evm.deployedBytecode.object"] } },
  },
};
const findImport = (p) => {
  for (const base of [root, path.join(root, "node_modules")]) {
    const file = path.join(base, p);
    if (fs.existsSync(file)) return { contents: fs.readFileSync(file, "utf8") };
  }
  return { error: `not found: ${p}` };
};

const out = JSON.parse(solc.compile(JSON.stringify(input), { import: findImport }));
// Fail on warnings from our sources. Ignore warnings in pinned dependencies.
const problems = (out.errors ?? []).filter((e) => e.severity === "error" || (e.severity === "warning" && names.includes(path.parse(e.sourceLocation?.file ?? "").name)));
for (const e of problems) console.error(e.formattedMessage);
if (problems.length) process.exit(1);

const artifacts = names.map((n) => {
  const c = out.contracts[`${n}.sol`][n];
  console.log(`${n}: ${c.evm.deployedBytecode.object.length / 2} bytes deployed`);
  return [n, { compiler: solc.version(), abi: c.abi, bytecode: `0x${c.evm.bytecode.object}` }];
});
// Use the maintainers' published EntryPoint bytecode so the local deployment matches it exactly.
const ep = JSON.parse(fs.readFileSync(path.join(root, "node_modules/@account-abstraction/contracts/artifacts/EntryPoint.json"), "utf8"));
artifacts.push(["EntryPoint", { compiler: "@account-abstraction/contracts@0.8.0 (published artifact)", abi: ep.abi, bytecode: ep.bytecode }]);

fs.mkdirSync(path.join(root, "artifacts"), { recursive: true });
let stale = 0;
for (const [name, artifact] of artifacts) {
  const file = path.join(root, "artifacts", `${name}.json`);
  const text = JSON.stringify(artifact, null, 1) + "\n";
  if (!check) fs.writeFileSync(file, text);
  else if (!fs.existsSync(file) || fs.readFileSync(file, "utf8") !== text) {
    console.error(`stale artifact: ${name}`);
    stale++;
  }
}
if (stale) process.exit(1);
console.log(check ? "artifacts match the sources" : "artifacts written");
