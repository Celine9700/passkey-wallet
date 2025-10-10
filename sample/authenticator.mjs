// Stand in for navigator.credentials in Node with two authenticators, like a phone and a security key.
// Use real signatures and reject unknown or excluded credentials and requests that skip user verification.
import { createHash, webcrypto } from "node:crypto";

const { subtle } = webcrypto;
const sha256 = (b) => createHash("sha256").update(b).digest();
const b64 = (b) => Buffer.from(b).toString("base64url");
const reject = (name) => Object.assign(new Error(name), { name });

function der(raw) {
  const int = (b) => {
    let v = [...b];
    while (v.length > 1 && v[0] === 0 && v[1] < 0x80) v = v.slice(1);
    if (v[0] >= 0x80) v = [0, ...v];
    return [2, v.length, ...v];
  };
  const body = [...int(raw.slice(0, 32)), ...int(raw.slice(32))];
  return Uint8Array.from([0x30, body.length, ...body]);
}

export class Authenticator {
  prompts = 0;
  decline = false;
  #stores = [new Map(), new Map()];
  #find = (id) => this.#stores.find((s) => s.has(id));
  constructor(origin) {
    this.origin = origin;
  }
  async create({ publicKey: o }) {
    this.prompts++;
    if (this.decline) throw reject("NotAllowedError");
    const store = this.#stores.find((s) => !(o.excludeCredentials ?? []).some((c) => s.has(b64(c.id))));
    if (!store) throw reject("InvalidStateError");
    const pair = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    const rawId = webcrypto.getRandomValues(new Uint8Array(16));
    store.set(b64(rawId), pair.privateKey);
    const spki = await subtle.exportKey("spki", pair.publicKey);
    return { rawId: rawId.buffer, response: { getPublicKey: () => spki } };
  }
  async get({ publicKey: o }) {
    this.prompts++;
    if (this.decline || o.userVerification !== "required") throw reject("NotAllowedError");
    const wanted = o.allowCredentials?.length ? o.allowCredentials.map((c) => b64(c.id)) : this.#stores.flatMap((s) => [...s.keys()]);
    const id = wanted.find((v) => this.#find(v));
    if (!id) throw reject("NotAllowedError");
    const clientDataJSON = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge: b64(o.challenge), origin: this.origin, crossOrigin: false }));
    const authenticatorData = Buffer.concat([sha256(o.rpId), Buffer.from([0x05, 0, 0, 0, 1])]);
    const raw = await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, this.#find(id).get(id), Buffer.concat([authenticatorData, sha256(clientDataJSON)]));
    return { rawId: new Uint8Array(Buffer.from(id, "base64url")).buffer, response: { clientDataJSON, authenticatorData, signature: der(new Uint8Array(raw)) } };
  }
  /** Move one passkey to another device to simulate a synced passkey or hardware backup. */
  moveTo(other, id) {
    const from = this.#find(id);
    other.#stores[0].set(id, from.get(id));
    from.delete(id);
  }
}
