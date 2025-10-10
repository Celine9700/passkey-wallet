// Rebuild the bytes to sign locally so we can check the service's work.
// test/live.mjs compares every action with the service's go-ethereum encoding.
import { keccak_256 } from "@noble/hashes/sha3";

export type Hex = `0x${string}`;

export const toHex = (b: Uint8Array): Hex => `0x${Array.from(b, (v) => v.toString(16).padStart(2, "0")).join("")}`;

export function fromHex(h: string): Uint8Array {
  if (!/^0x([0-9a-fA-F]{2})*$/.test(h)) throw new TypeError("malformed hex");
  return Uint8Array.from({ length: h.length / 2 - 1 }, (_, i) => parseInt(h.slice(2 + 2 * i, 4 + 2 * i), 16));
}

export const toB64 = (b: Uint8Array): string =>
  btoa(String.fromCharCode(...b)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");

export const fromB64 = (s: string): Uint8Array =>
  Uint8Array.from(atob(s.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

export const keccak = (...parts: Uint8Array[]): Uint8Array => keccak_256(concat(...parts));
export const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);

/** One 32-byte big-endian word. Accepts numbers, addresses and bytes32. */
export function word(v: bigint | number | string): Uint8Array {
  const n = BigInt(v);
  if (n < 0n || n >> 256n) throw new RangeError("value does not fit in 256 bits");
  return fromHex(`0x${n.toString(16).padStart(64, "0")}`);
}

/** ABI encoding treats Uint8Array as dynamic bytes or a string. All other inputs take one word. */
export function abiEncode(args: (bigint | number | string | Uint8Array)[]): Uint8Array {
  const head: Uint8Array[] = [];
  const tail: Uint8Array[] = [];
  let offset = args.length * 32;
  for (const a of args) {
    if (a instanceof Uint8Array) {
      const padded = concat(word(a.length), a, new Uint8Array((32 - (a.length % 32)) % 32));
      head.push(word(offset));
      tail.push(padded);
      offset += padded.length;
    } else head.push(word(a));
  }
  return concat(...head, ...tail);
}

const selector = (signature: string): Uint8Array => keccak(utf8(signature)).slice(0, 4);

export const call = (signature: string, args: (bigint | number | string | Uint8Array)[]): Hex =>
  toHex(concat(selector(signature), abiEncode(args)));

export interface UserOp {
  sender: Hex;
  nonce: Hex;
  factory?: Hex;
  factoryData?: Hex;
  callData: Hex;
  callGasLimit: Hex;
  verificationGasLimit: Hex;
  preVerificationGas: Hex;
  maxFeePerGas: Hex;
  maxPriorityFeePerGas: Hex;
  paymaster?: Hex;
  paymasterVerificationGasLimit?: Hex;
  paymasterPostOpGasLimit?: Hex;
  paymasterData?: Hex;
}

const half = (v: string | undefined): Uint8Array => {
  const w = word(v ?? 0);
  if (w.slice(0, 16).some((b) => b)) throw new RangeError("value does not fit in 128 bits");
  return w.slice(16);
};
const OP_TYPE = keccak(
  utf8("PackedUserOperation(address sender,uint256 nonce,bytes initCode,bytes callData,bytes32 accountGasLimits,uint256 preVerificationGas,bytes32 gasFees,bytes paymasterAndData)"),
);
const DOMAIN_TYPE = keccak(utf8("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"));

/** EntryPoint v0.8 operation hash. It binds the operation to one chain and one EntryPoint. */
export function operationHash(op: UserOp, entryPoint: Hex, chainId: number): Hex {
  const initCode = op.factory ? concat(fromHex(op.factory), fromHex(op.factoryData ?? "0x")) : new Uint8Array();
  const paymaster = op.paymaster
    ? concat(fromHex(op.paymaster), half(op.paymasterVerificationGasLimit), half(op.paymasterPostOpGasLimit), fromHex(op.paymasterData ?? "0x"))
    : new Uint8Array();
  const body = keccak(
    OP_TYPE, word(op.sender), word(op.nonce), keccak(initCode), keccak(fromHex(op.callData)),
    half(op.verificationGasLimit), half(op.callGasLimit), word(op.preVerificationGas),
    half(op.maxPriorityFeePerGas), half(op.maxFeePerGas), keccak(paymaster),
  );
  const domain = keccak(DOMAIN_TYPE, keccak(utf8("ERC4337")), keccak(utf8("1")), word(chainId), word(entryPoint));
  return toHex(keccak(new Uint8Array([0x19, 0x01]), domain, body));
}

/** Predict the ERC-1167 clone's CREATE2 address from the factory and owner key. */
export function accountAddress(factory: Hex, implementation: Hex, x: Hex, y: Hex): Hex {
  const code = concat(fromHex("0x3d602d80600a3d3981f3363d3d373d3d3d363d73"), fromHex(implementation), fromHex("0x5af43d82803e903d91602b57fd5bf3"));
  return toHex(keccak(new Uint8Array([0xff]), fromHex(factory), keccak(abiEncode([x, y, 0])), keccak(code)).slice(12));
}

export const createAccountData = (x: Hex, y: Hex): Hex => call("createAccount(bytes32,bytes32,uint256)", [x, y, 0]);

export const sessionId = (x: Hex, y: Hex): Hex => toHex(keccak(word(x), word(y)));

export const backupChallenge = (chainId: number, account: Hex, epoch: number, recoveryNonce: number, x: Hex, y: Hex): Uint8Array =>
  keccak(abiEncode([utf8("PasskeyAccount.setBackup"), chainId, account, epoch, recoveryNonce, x, y]));

export const SESSION_PAY = "sessionPay(bytes32,address,address,uint256)";
/** bytes4 is left-aligned in its word. */
export const sessionPayAction = (): Hex => `${toHex(selector(SESSION_PAY))}${"0".repeat(56)}`;
