import {
  accountAddress, backupChallenge, call, createAccountData, fromB64, fromHex, operationHash, sessionId, sessionPayAction,
  SESSION_PAY, type Hex, type UserOp,
} from "./encoding.js";
import { assert, createPasskey, createSessionKey, signSession, type Passkey } from "./webauthn.js";

export type { Hex, UserOp } from "./encoding.js";
export type { Passkey } from "./webauthn.js";

/** Ship this network profile with the app. The service being checked must never supply it. */
export interface Profile {
  name: string;
  kind: string;
  chainId: number;
  entryPoint: Hex;
  factory: Hex;
  implementation: Hex;
  paymaster: Hex;
  token: { symbol: string; address: Hex; decimals: number };
  dailyLimitBaseUnits: string;
  recipients: Record<string, Hex> | null;
  rpId: string;
}

export type ErrorCode =
  // raised by the SDK
  | "network_changed" | "quote_mismatch" | "account_mismatch" | "user_declined" | "passkey_failed" | "offline" | "not_signed_in" | "wrong_origin"
  // raised by the service
  | "invalid_request" | "unauthorized" | "origin_not_allowed" | "not_found" | "network_mismatch" | "terms_changed" | "already_registered"
  | "credential_in_use" | "unresolved_operation" | "quote_expired" | "quote_superseded" | "assertion_rejected" | "sponsor_refused"
  | "sponsor_unavailable" | "unsupported_token" | "over_daily_limit" | "insufficient_balance" | "over_session_budget" | "session_inactive"
  | "session_expired" | "session_scope" | "not_enrolled" | "no_backup" | "no_recovery" | "recovery_not_ready" | "busy" | "unavailable";

export class WalletError extends Error {
  constructor(readonly code: ErrorCode, message: string, readonly details: Record<string, unknown> = {}) {
    super(message);
    this.name = "WalletError";
  }
}

export type Terms =
  | { action?: "pay"; requestId: string; token: string; recipient: string; amountBaseUnits: string }
  | { action: "sessionPay"; requestId: string; token: string; recipient: string; amountBaseUnits: string; sessionId: Hex }
  | { action: "grantSession"; requestId: string; recipient: string; budgetBaseUnits: string; validUntil: number; x: Hex; y: Hex }
  | { action: "revokeSession"; requestId: string; sessionId: Hex }
  | { action: "setBackup"; requestId: string; x: Hex; y: Hex; credentialId: string; proof: Hex }
  | { action: "startRecovery"; requestId: string; x: Hex; y: Hex; credentialId: string }
  | { action: "cancelRecovery" | "finalizeRecovery"; requestId: string };

export type OperationState = "prepared" | "approved" | "submitted" | "unknown" | "included" | "confirmed" | "failed" | "expired";

export interface AccountState {
  account: Hex;
  deployed: boolean;
  balance: string;
  remainingToday: string;
  dailyLimit: string;
  epoch: number;
  recoveryNonce: number;
  backupX: Hex;
  recoveryReadyAt: number;
  time: number;
}

export interface Status {
  requestId: string;
  action: string;
  state: OperationState;
  reason?: string;
  /** False if the service couldn't reach the chain. The status then reflects the last saved state. */
  reconciled: boolean;
  networkKind: string;
  operationHash: Hex;
  transactionHash?: Hex;
  blockNumber?: number;
  accountState?: AccountState;
}

interface Quote extends Status {
  chainId: number;
  entryPoint: Hex;
  quoteId: string;
  sponsor: string;
  expiresAt: number;
  maxUserFeeWei: string;
  epoch: number;
  recoveryNonce: number;
  userOp?: UserOp;
}

/** Show these terms for approval. The SDK checks them against the request and pinned network profile. */
export interface Preview {
  readonly requestId: string;
  readonly terms: Terms;
  readonly recipientAddress?: Hex;
  readonly network: string;
  readonly networkKind: string;
  readonly chainId: number;
  readonly entryPoint: Hex;
  readonly sponsor: string;
  readonly expiresAt: number;
  readonly maxUserFeeWei: "0";
  readonly operationHash: Hex;
  readonly quoteId: string;
}

export interface Session {
  readonly id: Hex;
  readonly origin: string;
  readonly privateKey: CryptoKey;
}

export interface Config {
  baseUrl: string;
  tenantKey: string;
  profile: Profile;
  credentials?: CredentialsContainer;
  storage?: Pick<Storage, "getItem" | "setItem">;
  fetch?: typeof fetch;
  origin?: string;
}

interface Saved {
  account?: Hex;
  token?: string;
  owner?: string;
  ownerKey?: { x: Hex; y: Hex };
  backup?: string;
  nextOwner?: string;
  pending?: string;
}

const same = (a: string | undefined, b: string | undefined): boolean => a?.toLowerCase() === b?.toLowerCase();

export function formatUnits(base: string, decimals: number): string {
  const s = BigInt(base).toString().padStart(decimals + 1, "0");
  const fraction = s.slice(-decimals).replace(/0+$/, "").padEnd(2, "0");
  return `${s.slice(0, -decimals)}.${fraction}`;
}

export function parseUnits(text: string, decimals: number): string {
  const m = /^(\d{1,20})(?:\.(\d+))?$/.exec(text.trim());
  if (!m || (m[2]?.length ?? 0) > decimals) throw new WalletError("invalid_request", `Enter an amount with at most ${decimals} decimals`);
  const v = BigInt(m[1] + (m[2] ?? "").padEnd(decimals, "0"));
  if (v === 0n) throw new WalletError("invalid_request", "Enter an amount above zero");
  return v.toString();
}

export class WalletClient {
  readonly profile: Profile;
  #c: Required<Omit<Config, "storage">> & Pick<Config, "storage">;
  #saved: Saved;
  #key: string;
  #previews = new WeakMap<Preview, Quote>();

  constructor(config: Config) {
    this.profile = config.profile;
    this.#c = {
      credentials: globalThis.navigator?.credentials,
      fetch: globalThis.fetch.bind(globalThis),
      origin: globalThis.location?.origin ?? "",
      ...config,
    };
    this.#key = `passkey-wallet:${config.profile.name}:${config.profile.chainId}`;
    this.#saved = JSON.parse(config.storage?.getItem(this.#key) ?? "{}") as Saved;
  }

  get account(): Hex | undefined {
    return this.#saved.token ? this.#saved.account : undefined;
  }
  /** The last submitted request, kept across reloads until the app reads its outcome. */
  get pendingRequest(): string | undefined {
    return this.#saved.pending;
  }

  /** Creates the owner passkey, proves it works and opens the account. */
  async enroll(label = "Wallet owner"): Promise<Hex> {
    const key = await this.#passkey(() => createPasskey(this.#c.credentials, { rpId: this.profile.rpId, label }));
    const expected = accountAddress(this.profile.factory, this.profile.implementation, key.x, key.y);
    const r = await this.#login("/v1/accounts", key);
    if (!same(r.account, expected)) throw new WalletError("account_mismatch", "The service returned an account this passkey does not own");
    this.#save({ account: expected, token: r.token, owner: key.credentialId, ownerKey: { x: key.x, y: key.y } });
    return expected;
  }

  /** Create a separate backup passkey and verify its signature. Confirm the preview to finish enrollment. */
  async enrollBackup(label = "Wallet backup"): Promise<Preview> {
    const st = await this.accountState();
    const exclude = this.#saved.owner ? [this.#saved.owner] : [];
    const key = await this.#passkey(() => createPasskey(this.#c.credentials, { rpId: this.profile.rpId, label, exclude }));
    const challenge = backupChallenge(this.profile.chainId, st.account, st.epoch, st.recoveryNonce, key.x, key.y);
    const { assertion } = await this.#assert(challenge, [key.credentialId]);
    this.#save({ backup: key.credentialId });
    return this.prepare({ action: "setBackup", requestId: this.#id("backup"), x: key.x, y: key.y, credentialId: key.credentialId, proof: assertion });
  }

  /** Signs in with any registered passkey. A second device uses the backup passkey here. */
  async signIn(): Promise<Hex> {
    const r = await this.#login("/v1/login");
    this.#save({ account: r.account, token: r.token, [r.role]: r.credentialId });
    return r.account;
  }

  /** Fetch and verify a quote. Show this preview to the user before calling submit. */
  async prepare(terms: Terms): Promise<Preview> {
    const q = await this.#api<Quote>("POST", "/v1/quotes", { ...terms, profile: this.profile.name });
    const p = this.profile;
    if (q.chainId !== p.chainId || !same(q.entryPoint, p.entryPoint)) throw new WalletError("network_changed", "The service is on another network");
    const op = q.userOp;
    if (!op) throw new WalletError("quote_mismatch", `This request is already ${q.state}`, { state: q.state });
    const refuse = (what: string): never => {
      throw new WalletError("quote_mismatch", `The quote does not match the request: ${what}`);
    };
    if (!same(op.sender, this.#saved.account)) refuse("account");
    if (!same(op.callData, this.#callData(terms, q))) refuse("call");
    if (op.factory) {
      const k = this.#saved.ownerKey ?? refuse("deployment");
      if (!same(op.factory, p.factory) || !same(op.factoryData, createAccountData(k.x, k.y))) refuse("deployment");
    }
    // The pinned paymaster pays, so the user cannot be charged a network fee.
    if (!same(op.paymaster, p.paymaster) || q.maxUserFeeWei !== "0") refuse("sponsor");
    if (parseInt((op.paymasterData ?? "0x").slice(2, 14), 16) !== q.expiresAt) refuse("expiry");
    const hash = operationHash(op, p.entryPoint, p.chainId);
    if (!same(hash, q.operationHash)) refuse("operation hash");
    const preview: Preview = Object.freeze({
      requestId: terms.requestId, terms: Object.freeze({ ...terms }), network: p.name, networkKind: p.kind, chainId: p.chainId, entryPoint: p.entryPoint,
      sponsor: q.sponsor, expiresAt: q.expiresAt, maxUserFeeWei: "0", operationHash: hash, quoteId: q.quoteId,
      ...("recipient" in terms ? { recipientAddress: this.resolve(terms.recipient) } : {}),
    });
    this.#previews.set(preview, q);
    return preview;
  }

  /** Sign and submit the preview. If the reply gets lost, report the outcome as unknown. */
  async submit(preview: Preview, session?: Session): Promise<Status> {
    if (!this.#previews.has(preview)) throw new WalletError("quote_mismatch", "This preview did not come from prepare");
    const live = await this.#api<Profile>("GET", "/v1/profile");
    if (live.chainId !== preview.chainId || !same(live.entryPoint, preview.entryPoint)) {
      this.#previews.delete(preview);
      throw new WalletError("network_changed", "The network changed after this preview. Review the request again.");
    }
    const hash = fromHex(preview.operationHash);
    let signature: Hex;
    if (preview.terms.action === "sessionPay") {
      if (session?.id !== preview.terms.sessionId) throw new WalletError("session_inactive", "This session key is not on this page");
      // Only this check and browser storage isolation restrict session origins. The chain can't see them.
      if (session.origin !== this.#c.origin) throw new WalletError("wrong_origin", "This session belongs to another site");
      signature = await signSession(session.privateKey, hash);
    } else {
      const recovery = preview.terms.action === "startRecovery" || preview.terms.action === "finalizeRecovery";
      const id = recovery ? this.#saved.backup : this.#saved.owner;
      if (!id) throw new WalletError("not_signed_in", recovery ? "The backup passkey is needed" : "The owner passkey is needed");
      signature = (await this.#assert(hash, [id])).assertion;
    }
    this.#save({ pending: preview.requestId }); // save the ID first so a reload can recover the result
    try {
      return this.#settle(await this.#api<Status>("POST", "/v1/operations", { requestId: preview.requestId, quoteId: preview.quoteId, signature }));
    } catch (e) {
      if (!(e instanceof WalletError) || (e.code !== "offline" && e.code !== "unavailable")) {
        this.#save({ pending: undefined }); // refused before submission
        throw e;
      }
      return {
        requestId: preview.requestId, action: preview.terms.action ?? "pay", state: "unknown", reason: "no answer from the service",
        reconciled: false, networkKind: preview.networkKind, operationHash: preview.operationHash,
      };
    }
  }

  async getStatus(requestId: string): Promise<Status> {
    return this.#settle(await this.#api<Status>("GET", `/v1/operations/${encodeURIComponent(requestId)}`));
  }

  /** Clear the pending request after showing the result so it won't reappear on reload. */
  acknowledge(): void {
    this.#save({ pending: undefined });
  }

  accountState(): Promise<AccountState> {
    return this.#api<AccountState>("GET", "/v1/account");
  }

  /** Creates a session key in this page and a preview for the owner to approve. */
  async grantSession(o: { recipient: string; budgetBaseUnits: string; seconds: number }): Promise<{ preview: Preview; session: Session }> {
    const st = await this.accountState();
    const { x, y, privateKey } = await createSessionKey();
    const preview = await this.prepare({
      action: "grantSession", requestId: this.#id("session"), recipient: o.recipient, budgetBaseUnits: o.budgetBaseUnits,
      validUntil: st.time + o.seconds, x, y,
    });
    return { preview, session: Object.freeze({ id: sessionId(x, y), origin: this.#c.origin, privateKey }) };
  }

  revoke(id: Hex): Promise<Preview> {
    return this.prepare({ action: "revokeSession", requestId: this.#id("revoke"), sessionId: id });
  }

  /**
   * On a new device, sign in with the backup passkey and create a new owner passkey for delayed recovery.
   * Both keys can share one authenticator so synced passkey providers can recover an account.
   */
  async recover(label = "Wallet owner (recovered)"): Promise<Preview> {
    if (!this.account || !this.#saved.backup) await this.signIn();
    if (!this.#saved.backup) throw new WalletError("not_signed_in", "Sign in with the backup passkey to recover");
    const key = await this.#passkey(() => createPasskey(this.#c.credentials, { rpId: this.profile.rpId, label }));
    this.#save({ nextOwner: key.credentialId });
    return this.prepare({ action: "startRecovery", requestId: this.#id("recover"), x: key.x, y: key.y, credentialId: key.credentialId });
  }

  finishRecovery(): Promise<Preview> {
    return this.prepare({ action: "finalizeRecovery", requestId: this.#id("finish") });
  }

  cancelRecovery(): Promise<Preview> {
    return this.prepare({ action: "cancelRecovery", requestId: this.#id("cancel") });
  }

  /** Share the optional membership claim. Skip this call to decline and continue paying. */
  async shareMembership(requestId: string): Promise<void> {
    await this.#api("POST", "/v1/disclosures", { requestId, claim: "membership" });
  }

  resolve(recipient: string): Hex {
    const a = this.profile.recipients?.[recipient] ?? recipient;
    if (!/^0x[0-9a-fA-F]{40}$/.test(a)) throw new WalletError("invalid_request", "Unknown recipient");
    return a as Hex;
  }

  // Internal helpers

  #callData(t: Terms, q: Quote): Hex {
    const p = this.profile;
    switch (t.action) {
      case undefined:
      case "pay":
        if (t.token !== p.token.symbol) throw new WalletError("unsupported_token", `Only ${p.token.symbol} can be spent`);
        return call("pay(uint32,address,address,uint256)", [q.epoch, p.token.address, this.resolve(t.recipient), t.amountBaseUnits]);
      case "sessionPay":
        if (t.token !== p.token.symbol) throw new WalletError("unsupported_token", `Only ${p.token.symbol} can be spent`);
        return call(SESSION_PAY, [t.sessionId, p.token.address, this.resolve(t.recipient), t.amountBaseUnits]);
      case "grantSession":
        return call("grantSession(uint32,bytes32,bytes32,bytes4,uint64,address,uint48,uint128)",
          [q.epoch, t.x, t.y, sessionPayAction(), p.chainId, this.resolve(t.recipient), t.validUntil, t.budgetBaseUnits]);
      case "revokeSession":
        return call("revokeSession(uint32,bytes32)", [q.epoch, t.sessionId]);
      case "setBackup":
        return call("setBackup(uint32,bytes32,bytes32,bytes)", [q.epoch, t.x, t.y, fromHex(t.proof)]);
      case "startRecovery":
        return call("startRecovery(uint32,uint32,bytes32,bytes32)", [q.epoch, q.recoveryNonce, t.x, t.y]);
      case "cancelRecovery":
        return call("cancelRecovery(uint32)", [q.epoch]);
      case "finalizeRecovery":
        return call("finalizeRecovery(uint32,uint32)", [q.epoch, q.recoveryNonce]);
    }
  }

  #settle(s: Status): Status {
    if (s.state === "confirmed" && s.action === "finalizeRecovery" && this.#saved.nextOwner) {
      this.#save({ owner: this.#saved.nextOwner, nextOwner: undefined });
    }
    return s;
  }

  #id(prefix: string): string {
    return `${prefix}-${Array.from(crypto.getRandomValues(new Uint8Array(8)), (b) => b.toString(16).padStart(2, "0")).join("")}`;
  }

  #save(change: Partial<Saved>): void {
    this.#saved = { ...this.#saved, ...change };
    this.#c.storage?.setItem(this.#key, JSON.stringify(this.#saved));
  }

  async #passkey<T>(f: () => Promise<T>): Promise<T> {
    try {
      return await f();
    } catch (e) {
      const declined = e instanceof Error && (e.name === "NotAllowedError" || e.name === "AbortError");
      throw new WalletError(declined ? "user_declined" : "passkey_failed", declined ? "The passkey request was cancelled" : `The passkey request failed: ${String(e)}`);
    }
  }

  #assert(challenge: Uint8Array, allow?: string[]): Promise<{ credentialId: string; assertion: Hex }> {
    return this.#passkey(() => assert(this.#c.credentials, { rpId: this.profile.rpId, challenge, ...(allow ? { allow } : {}) }));
  }

  async #login(path: string, key?: Passkey): Promise<{ account: Hex; token: string; role: "owner" | "backup"; credentialId: string }> {
    const { challenge } = await this.#api<{ challenge: string }>("POST", "/v1/login/challenge");
    const a = await this.#assert(fromB64(challenge), key && [key.credentialId]);
    const r = await this.#api<{ account: Hex; token: string; role: "owner" | "backup" }>("POST", path, { ...a, challenge, ...(key ? { x: key.x, y: key.y } : {}) });
    return { ...r, credentialId: a.credentialId };
  }

  async #api<T>(method: string, path: string, body?: unknown): Promise<T> {
    let r: Response;
    try {
      r = await this.#c.fetch(this.#c.baseUrl + path, {
        method,
        headers: { "Content-Type": "application/json", "X-Tenant-Key": this.#c.tenantKey, Authorization: `Bearer ${this.#saved.token ?? ""}` },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
    } catch {
      throw new WalletError("offline", "The service cannot be reached");
    }
    const v = await r.json().catch(() => null);
    if (r.ok && v) return v as T;
    const e = v?.error;
    throw new WalletError(e?.code ?? "unavailable", e?.message ?? `The service answered ${r.status}`, e?.details);
  }
}
