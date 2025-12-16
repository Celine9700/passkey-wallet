// Use the SDK's public interface to enroll, skip membership sharing, pay and read the receipt.
import { readFileSync } from "node:fs";
import { webcrypto } from "node:crypto";
import { formatUnits, parseUnits, WalletClient, WalletError } from "@passkey-wallet/sdk";
import { Authenticator } from "./authenticator.mjs";

globalThis.crypto ??= webcrypto; // Node 18
const [baseUrl, profileFile] = process.argv.slice(2);
if (!baseUrl || !profileFile) throw new Error("usage: node index.mjs <service url> <profile.json>");
const profile = JSON.parse(readFileSync(profileFile, "utf8"));
const wallet = new WalletClient({ baseUrl, tenantKey: "pk_test_acme", profile, credentials: new Authenticator(new URL(baseUrl).origin), origin: new URL(baseUrl).origin });

async function finish(preview) {
  let status = await wallet.submit(preview);
  while (!["confirmed", "failed", "expired"].includes(status.state)) {
    await new Promise((r) => setTimeout(r, 100));
    status = await wallet.getStatus(preview.requestId);
  }
  if (status.state !== "confirmed") throw new Error(`${status.state}: ${status.reason}`);
  return status;
}

const account = await wallet.enroll();
await fetch(`${baseUrl}/dev/fund`, { method: "POST", body: JSON.stringify({ account }) }); // simulated network only
await finish(await wallet.enrollBackup());

const pay = await wallet.prepare({ requestId: "buy-17", token: "TEST6", recipient: "shop-1", amountBaseUnits: parseUnits("12.50", 6) });
console.log(`pay ${formatUnits(pay.terms.amountBaseUnits, 6)} TEST6 to ${pay.recipientAddress} on ${pay.network} (${pay.networkKind}), fee ${pay.maxUserFeeWei}`);
console.log("membership disclosure: declined"); // decline by skipping shareMembership
const receipt = await finish(pay);
console.log(`confirmed: operation ${receipt.operationHash}, transaction ${receipt.transactionHash}`);
console.log(`balance ${formatUnits(receipt.accountState.balance, 6)}, allowance left ${formatUnits(receipt.accountState.remainingToday, 6)}`);

try {
  await wallet.prepare({ requestId: "buy-18", token: "TEST6", recipient: "shop-1", amountBaseUnits: "7500001" });
  throw new Error("an over-limit payment was quoted");
} catch (e) {
  if (!(e instanceof WalletError) || e.code !== "over_daily_limit") throw e;
  console.log(`7.500001 declined: ${e.code}`);
}
