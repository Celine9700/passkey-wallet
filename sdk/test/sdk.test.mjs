// Give the SDK a dishonest service and check what it catches before asking the user to sign.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { webcrypto } from "node:crypto";
import test from "node:test";
import { formatUnits, parseUnits, WalletClient, WalletError } from "../dist/index.js";
import { accountAddress, operationHash, toHex } from "../dist/encoding.js";
import { lowS, parseDer } from "../dist/webauthn.js";
import { Authenticator } from "../../sample/authenticator.mjs";

globalThis.crypto ??= webcrypto;
const profile = JSON.parse(readFileSync(new URL("../../profiles/local-a.json", import.meta.url), "utf8"));
const origin = "http://localhost:8787";
const pay = { requestId: "buy-17", token: "TEST6", recipient: "shop-1", amountBaseUnits: "12500000" };
const expiresAt = 1893499500;
const hex = (n) => `0x${n.toString(16)}`;

/** Use lie to change the quote and recompute its hash so the two still agree. */
async function setup(lie = () => {}) {
  const authenticator = new Authenticator(origin);
  const calls = [];
  const stub = { live: structuredClone(profile), failSubmit: false };
  let account;
  const reply = (body, status = 200) => new Response(JSON.stringify(body), { status });
  const fetch = async (url, init) => {
    const path = new URL(url).pathname;
    calls.push(path);
    if (path === "/v1/login/challenge") return reply({ challenge: Buffer.alloc(32, 7).toString("base64url") });
    if (path === "/v1/accounts") {
      const { x, y } = JSON.parse(init.body);
      account = stub.wrongAccount ?? accountAddress(profile.factory, profile.implementation, x, y);
      return reply({ account, token: "t", role: "owner" });
    }
    if (path === "/v1/profile") return reply(stub.live);
    if (path === "/v1/quotes") {
      const q = {
        requestId: "buy-17", action: "pay", state: "prepared", chainId: profile.chainId, entryPoint: profile.entryPoint, quoteId: "q1", sponsor: "s",
        expiresAt, maxUserFeeWei: "0", epoch: 0, recoveryNonce: 0,
        userOp: {
          sender: account, nonce: "0x0", callData: stub.callData, callGasLimit: hex(250000), verificationGasLimit: hex(500000), preVerificationGas: hex(100000),
          maxFeePerGas: hex(3e9), maxPriorityFeePerGas: hex(1e9), paymaster: profile.paymaster, paymasterVerificationGasLimit: hex(100000),
          paymasterPostOpGasLimit: "0x0", paymasterData: `0x${expiresAt.toString(16).padStart(12, "0")}${"11".repeat(65)}`,
        },
      };
      lie(q);
      q.operationHash ??= operationHash(q.userOp, q.entryPoint, q.chainId);
      return reply(q);
    }
    if (path === "/v1/operations") {
      if (stub.failSubmit) throw new TypeError("connection reset");
      return reply({ requestId: "buy-17", action: "pay", state: "submitted" });
    }
    return reply({ error: { code: "not_found", message: path } }, 404);
  };
  const word = (v) => BigInt(v).toString(16).padStart(64, "0");
  stub.callData = `0x${Buffer.from((await import("@noble/hashes/sha3")).keccak_256("pay(uint32,address,address,uint256)")).toString("hex").slice(0, 8)}${word(0)}${word(profile.token.address)}${word(profile.recipients["shop-1"])}${word(12500000)}`;
  const store = new Map();
  const storage = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v) };
  const make = () => new WalletClient({ baseUrl: origin, tenantKey: "k", profile, credentials: authenticator, storage, fetch, origin });
  return { wallet: make(), make, authenticator, calls, stub };
}

const code = (c) => (e) => e instanceof WalletError && e.code === c;

test("P4-02 an honest quote becomes a frozen preview with the user's own terms", async () => {
  const { wallet, calls } = await setup();
  await wallet.enroll();
  const p = await wallet.prepare(pay);
  assert.equal(p.recipientAddress, profile.recipients["shop-1"]);
  assert.equal(p.maxUserFeeWei, "0");
  assert.ok(Object.isFrozen(p) && Object.isFrozen(p.terms));
  assert.equal((await wallet.submit(p)).state, "submitted");
  assert.equal(calls.filter((c) => c === "/v1/disclosures").length, 0);
});

test("P4-02 a lying service cannot change what is signed", async () => {
  const other = profile.recipients["shop-2"].slice(2).padStart(64, "0");
  const lies = {
    recipient: (q) => (q.userOp.callData = q.userOp.callData.replace(profile.recipients["shop-1"].slice(2).padStart(64, "0"), other)),
    amount: (q) => (q.userOp.callData = q.userOp.callData.slice(0, -1) + "1"),
    account: (q) => (q.userOp.sender = profile.recipients["shop-2"]),
    "no sponsor": (q) => { delete q.userOp.paymaster; delete q.userOp.paymasterData; },
    "other sponsor": (q) => (q.userOp.paymaster = profile.recipients["shop-2"]),
    fee: (q) => (q.maxUserFeeWei = "1"),
    expiry: (q) => (q.expiresAt += 1),
    hash: (q) => (q.operationHash = `0x${"ab".repeat(32)}`),
    deployment: (q) => Object.assign(q.userOp, { factory: profile.factory, factoryData: "0x1234" }),
  };
  for (const [name, lie] of Object.entries(lies)) {
    const { wallet, authenticator } = await setup(lie);
    await wallet.enroll();
    const before = authenticator.prompts;
    await assert.rejects(wallet.prepare(pay), code("quote_mismatch"), name);
    assert.equal(authenticator.prompts, before, name);
  }
});

test("P4-02 a wrong account address is refused at enrollment", async () => {
  const { wallet, stub } = await setup();
  stub.wrongAccount = profile.recipients["shop-2"];
  await assert.rejects(wallet.enroll(), code("account_mismatch"));
  assert.equal(wallet.account, undefined);
});

test("P4-02 a network change invalidates the approval before the passkey is asked", async () => {
  for (const change of [{ chainId: 11155111 }, { entryPoint: profile.recipients["shop-2"] }]) {
    const { wallet, authenticator, stub, calls } = await setup();
    await wallet.enroll();
    const p = await wallet.prepare(pay);
    const honest = stub.live;
    stub.live = { ...stub.live, ...change };
    const before = authenticator.prompts;
    await assert.rejects(wallet.submit(p), code("network_changed"));
    stub.live = honest; // switching back does not revive the old approval
    await assert.rejects(wallet.submit(p), code("quote_mismatch"));
    assert.equal(authenticator.prompts, before);
    assert.ok(!calls.includes("/v1/operations"));
  }
  const { wallet } = await setup((q) => (q.chainId = 1));
  await wallet.enroll();
  await assert.rejects(wallet.prepare(pay), code("network_changed"));
});

test("P4-02 declining the passkey sends nothing", async () => {
  const { wallet, authenticator, calls } = await setup();
  await wallet.enroll();
  const p = await wallet.prepare(pay);
  authenticator.decline = true;
  await assert.rejects(wallet.submit(p), code("user_declined"));
  assert.ok(!calls.includes("/v1/operations"));
  authenticator.decline = false;
  assert.equal((await wallet.submit(p)).state, "submitted"); // the user may still approve
});

test("P4-02 a lost answer is unknown and survives a reload", async () => {
  const { wallet, make, stub } = await setup();
  await wallet.enroll();
  const p = await wallet.prepare(pay);
  stub.failSubmit = true;
  assert.equal((await wallet.submit(p)).state, "unknown");
  assert.equal(make().pendingRequest, "buy-17");
});

test("P4-02 amounts convert exactly", () => {
  assert.equal(parseUnits("12.50", 6), "12500000");
  assert.equal(parseUnits("7.500001", 6), "7500001");
  assert.equal(formatUnits("7500001", 6), "7.500001");
  assert.equal(formatUnits("27500000", 6), "27.50");
  assert.equal(formatUnits("0", 6), "0.00");
  for (const bad of ["7.5000001", "-1", "1e3", "", ".5", "0", "0.000000", "1,5"]) assert.throws(() => parseUnits(bad, 6), WalletError, bad);
});

test("P4-02 signature parsing is strict and low-s", () => {
  const n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
  assert.equal(lowS(n - 5n), 5n);
  assert.deepEqual(parseDer(Uint8Array.from([0x30, 6, 2, 1, 1, 2, 1, 2])), { r: 1n, s: 2n });
  for (const bad of [[], [0x30, 7, 2, 1, 1, 2, 1, 2], [0x30, 6, 3, 1, 1, 2, 1, 2], [0x30, 7, 2, 1, 1, 2, 1, 2, 0]]) assert.throws(() => parseDer(Uint8Array.from(bad)));
  assert.equal(toHex(Uint8Array.from([0, 255])), "0x00ff");
});
