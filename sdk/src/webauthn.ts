import { abiEncode, concat, fromB64, toB64, toHex, word, type Hex } from "./encoding.js";

export interface PublicKey {
  x: Hex;
  y: Hex;
}
export interface Passkey extends PublicKey {
  credentialId: string;
}

const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const buffer = (b: Uint8Array): ArrayBuffer => b.slice().buffer as ArrayBuffer;

/** Normalize s to the lower half of the curve order, as the contract requires to prevent malleability. */
export const lowS = (s: bigint): bigint => (s > N / 2n ? N - s : s);

/** Reads r and s from the DER signature an authenticator returns. */
export function parseDer(der: Uint8Array): { r: bigint; s: bigint } {
  const int = (at: number): [bigint, number] => {
    const length = der[at + 1];
    if (der[at] !== 0x02 || !length || length > 33 || at + 2 + length > der.length) throw new TypeError("malformed signature");
    return [BigInt(toHex(der.slice(at + 2, at + 2 + length))), at + 2 + length];
  };
  if (der[0] !== 0x30 || der[1] !== der.length - 2) throw new TypeError("malformed signature");
  const [r, next] = int(2);
  const [s, end] = int(next);
  if (end !== der.length) throw new TypeError("malformed signature");
  return { r, s };
}

/** Create a discoverable passkey with user verification. Use exclude to keep a backup off the owner's authenticator. */
export async function createPasskey(
  credentials: CredentialsContainer,
  o: { rpId: string; label: string; exclude?: string[] },
): Promise<Passkey> {
  const created = (await credentials.create({
    publicKey: {
      rp: { id: o.rpId, name: "Passkey wallet (test)" },
      user: { id: crypto.getRandomValues(new Uint8Array(16)), name: o.label, displayName: o.label },
      // We skip attestation. The next assertion proves control of the key, so nobody checks this challenge.
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: { residentKey: "required", userVerification: "required" },
      attestation: "none",
      excludeCredentials: (o.exclude ?? []).map((id) => ({ type: "public-key", id: buffer(fromB64(id)) })),
    },
  })) as PublicKeyCredential | null;
  const spki = (created?.response as AuthenticatorAttestationResponse | undefined)?.getPublicKey();
  if (!created || !spki) throw new TypeError("no public key was returned");
  const point = new Uint8Array(spki).slice(-65); // uncompressed P-256 point at the end of the SPKI structure
  if (point.length !== 65 || point[0] !== 4) throw new TypeError("not a P-256 key");
  return { credentialId: toB64(new Uint8Array(created.rawId)), x: toHex(point.slice(1, 33)), y: toHex(point.slice(33)) };
}

/** Sign a 32-byte challenge and encode the assertion for OpenZeppelin's WebAuthn verifier. */
export async function assert(
  credentials: CredentialsContainer,
  o: { rpId: string; challenge: Uint8Array; allow?: string[] },
): Promise<{ credentialId: string; assertion: Hex }> {
  const got = (await credentials.get({
    publicKey: {
      rpId: o.rpId,
      challenge: buffer(o.challenge),
      userVerification: "required",
      allowCredentials: (o.allow ?? []).map((id) => ({ type: "public-key", id: buffer(fromB64(id)) })),
    },
  })) as PublicKeyCredential | null;
  if (!got) throw new TypeError("no assertion was returned");
  const response = got.response as AuthenticatorAssertionResponse;
  const clientData = new Uint8Array(response.clientDataJSON);
  const text = new TextDecoder().decode(clientData);
  const { r, s } = parseDer(new Uint8Array(response.signature));
  const assertion = abiEncode([
    r, lowS(s), text.indexOf('"challenge":"'), text.indexOf('"type":"'),
    new Uint8Array(response.authenticatorData), clientData,
  ]);
  return { credentialId: toB64(new Uint8Array(got.rawId)), assertion: toHex(assertion) };
}

/** Create a session key for this page. The browser won't export the private key. */
export async function createSessionKey(): Promise<PublicKey & { privateKey: CryptoKey }> {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  const point = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  return { x: toHex(point.slice(1, 33)), y: toHex(point.slice(33)), privateKey: pair.privateKey };
}

export async function signSession(key: CryptoKey, hash: Uint8Array): Promise<Hex> {
  const raw = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, buffer(hash)));
  const s = lowS(BigInt(toHex(raw.slice(32))));
  return toHex(concat(raw.slice(0, 32), word(s)));
}
