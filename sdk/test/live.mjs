// tests/sdk_test.go runs every SDK action against the local stack.
// The SDK rejects the quote if its encoding differs from go-ethereum's,
// so each successful action also checks that both encoders agree.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { webcrypto } from "node:crypto";
import { WalletClient } from "../dist/index.js";
import { Authenticator } from "../../sample/authenticator.mjs";

globalThis.crypto ??= webcrypto;
const [baseUrl, profileFile] = process.argv.slice(2);
const profile = JSON.parse(readFileSync(profileFile, "utf8"));
const origin = new URL(baseUrl).origin;
const device = (credentials) => {
  const m = new Map();
  return new WalletClient({ baseUrl, tenantKey: "pk_test_acme", profile, credentials, origin, storage: { getItem: (k) => m.get(k) ?? null, setItem: (k, v) => m.set(k, v) } });
};
const dev = (path, body) => fetch(`${baseUrl}/dev/${path}`, { method: "POST", body: JSON.stringify(body) }).then((r) => assert.ok(r.ok));
async function run(wallet, preview, session) {
  let s = await wallet.submit(preview, session);
  for (let i = 0; !["confirmed", "failed", "expired"].includes(s.state); i++) {
    assert.ok(i < 200, `stuck in ${s.state}`);
    await new Promise((r) => setTimeout(r, 50));
    s = await wallet.getStatus(preview.requestId);
  }
  assert.equal(s.state, "confirmed", s.reason);
  return s;
}
const code = (c) => (e) => e.code === c;

const phone = new Authenticator(origin);
const wallet = device(phone);
const account = await wallet.enroll();
await dev("fund", { account });
let backup;
const spare = new Authenticator(origin);
{
  const p = await wallet.enrollBackup();
  backup = p.terms.credentialId;
  await run(wallet, p);
}

const pay = (requestId, amountBaseUnits) => ({ requestId, token: "TEST6", recipient: "shop-1", amountBaseUnits });
const s = await run(wallet, await wallet.prepare(pay("buy-17", "12500000")));
assert.equal(s.accountState.balance, "27500000");
assert.equal(s.accountState.remainingToday, "7500000");
await assert.rejects(wallet.prepare(pay("buy-17", "12500001")), code("terms_changed"));

await wallet.shareMembership("buy-17");

const { preview, session } = await wallet.grantSession({ recipient: "shop-1", budgetBaseUnits: "2000000", seconds: 600 });
await run(wallet, preview);
const small = (requestId, amount) => ({ action: "sessionPay", ...pay(requestId, amount), sessionId: session.id });
const before = phone.prompts;
await run(wallet, await wallet.prepare(small("s-1", "1000000")), session);
assert.equal(phone.prompts, before, "a session payment must not ask for the passkey");
const p2 = await wallet.prepare(small("s-2", "1000000"));
await assert.rejects(wallet.submit(p2, { ...session, origin: "https://evil.example" }), code("wrong_origin"));
await run(wallet, await wallet.revoke(session.id));
await assert.rejects(wallet.prepare(small("s-3", "1000000")), code("session_inactive"));

// The second device starts with just the backup passkey.
phone.moveTo(spare, backup);
const second = device(spare);
const laterOwner = await second.recover();
assert.equal(second.account.toLowerCase(), account.toLowerCase());
await run(second, laterOwner);
await run(wallet, await wallet.cancelRecovery());
await assert.rejects(second.finishRecovery(), code("no_recovery"));
await run(second, await second.recover());
await assert.rejects(second.finishRecovery(), code("recovery_not_ready"));
await dev("advance", { seconds: 86400 });
await run(second, await second.finishRecovery());
await run(second, await second.prepare(pay("buy-20", "20000000"))); // signed by the new owner, on a new day
await assert.rejects(wallet.accountState(), code("unauthorized"));
console.log("live SDK run finished");
