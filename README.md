# Passkey smart wallet (project 4, core tasks P4-01 to P4-06)

An ERC-4337 account controlled by a passkey. It can spend 20.00 TEST6 per UTC day, delegate a small budget to a session
key, and replace a lost passkey after a 24 hour delay. A status service makes sure that a lost answer never turns into a
second payment.

**Every result here is simulated**: chain 1337 in memory, clock starting 2030-01-01, valueless tokens. Nothing has run on
a public network, and nobody but the author has reviewed the contracts. Do not use this with real value.

## Run

```
make setup    # pinned npm packages, no install scripts
make test     # contracts, service, SDK, sample app, artifact check
make demo     # the interview story in a terminal, with a real SIGKILL
make serve    # http://localhost:8787, use a real or virtual passkey
WALLET_DIR=/path/in/wsl e2e/run-from-windows.sh    # from Git Bash on Windows: the page in headless Chrome
```

Needs Go 1.26 (fetched automatically by an older Go), Node 18 and make. No Foundry, Docker or accounts.

## How it fits together

```
browser: page + SDK ── HTTP ──> status service (Go, SQLite) ── JSON-RPC ──> bundler + sponsor (Go) ──> EntryPoint 0.8
   recomputes every byte            saves before it sends,                 ERC-4337/7769 methods,        └> PasskeyAccount
   it signs                         reconciles by saved hash               replaceable                      (policy only)
```

| Path | Content |
|---|---|
| `contracts/` | `PasskeyAccount.sol` (the policy), factory, sponsor paymaster, test token, committed artifacts |
| `internal/service` | quotes, durable operations, reconciliation, sign-in |
| `internal/bundler` | minimal local bundler and sponsor |
| `sdk/`, `sample/`, `web/` | browser SDK, smallest app using the packed SDK, test page |
| `internal/softkey`, `internal/harness` | software authenticator and process harness, tests and demo only |

OpenZeppelin 5.6.1 supplies the account base and all P-256 and WebAuthn verification. The EntryPoint is the published
0.8 bytecode at its canonical address `0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108`.

## Trust boundaries

| Check | Chain | Service | Browser / SDK |
|---|---|---|---|
| Signature, challenge = operation hash, user presence and verification | yes | yes | authenticator |
| **Origin and relying party** | **no** | yes | yes |
| Amount, recipient, chain, account, nonce, fees are what was approved | signed hash | builds them | recomputes them and refuses a mismatch |
| Daily limit, session scope and budget, recovery delay | **yes, in execution** | early decline only | display only |
| Session limited to one origin | no | no | the key is not extractable and stays in the page |
| Payment outcome | source of truth | verifies the receipt on chain | shows it |

A phishing site cannot obtain an assertion for our relying party from a correct browser. The chain alone would not notice
one, and a test documents that (`TestP4_01_AssertionChecksOnChain`).

**Funding rules.** The sponsor signs a quote over the whole operation. It expires after 300 seconds and has a gas
ceiling. The user pays 0. Session and backup operations must be sponsored, because such a key could otherwise burn the
account's ether as gas. Only the owner can pay gas from the account, as a way out if the sponsor disappears.

**Fallback assumptions.** Without the P-256 precompile, OpenZeppelin's Solidity verifier is used, and both paths are
tested. If the bundler does not answer, the payment is `unknown` until its hash is found on chain or its quote has expired
without it. If the sponsor refuses, nothing is charged or saved. There is no automatic second sponsor or bundler.

## Security design review (by the author, not independent)

| Attack | Result | Test (`TestP4_03_` unless noted) |
|---|---|---|
| Batch, `execute`, `approve`, `transferFrom`, delegatecall, call to self or EntryPoint | no such function; unknown selectors fail validation | `Bypass_NoGenericCalls` |
| Call the account directly, use another token | refused | `Bypass_DirectCallersAndTokens` |
| Several operations in one bundle, all valid when checked | rules are checked again in execution | `ConcurrentRequestsShareOneAllowance` |
| Session raises its limits, pays someone else, returns after revocation | refused; a key can be granted once | `SessionScope`, `SessionExpiryAndRevocation` |
| Reverted purchase uses up allowance | the whole frame reverts | `RevertedPurchaseConsumesNoAllowance` |
| Replay on another account, chain or day | refused | `Bypass_ReplayAcrossTimeAccountAndChain` |
| Withheld recovery signature used after a cancellation | refused, `recoveryNonce` | `RecoveryCancellationAndStaleSignatures` |
| Old owner or session acts after replacement | refused, `epoch` | `RecoveryDelayAndReplacement` |
| Deploy the account first to break enrollment | factory accepts only the EntryPoint's creator | `TestP4_01_FactoryCannotBeFrontRun` |
| Lying service changes what is signed | SDK refuses | SDK unit test 2 |

`GeneratedSequences` compares 480 random steps with an independent model. As a check on the tests, 27 guards were broken
one at a time in a copy. 26 made a test fail; one of those (a replayed sign-in challenge) only after a missing test was
added. The survivor is the expiry check inside `sessionPay`, which repeats a check that EntryPoint makes in the same block.

**Known weaknesses**

- Recovery protects against *loss*, not *theft*. Someone who holds the owner passkey can cancel a recovery and replace
  the backup at once. The daily limit is then the only brake.
- The limit is per UTC day, so 40.00 can leave within minutes around midnight.
- The service serves the page. If it is compromised it can serve a page that lies. Only a separately shipped client fixes that.
- On a new device the SDK learns the account address from the service, and it trusts the service's chain time.
- A pending recovery is shown only in the page. There is no push or mail notice to the owner.
- Ether and other tokens sent to the account cannot be sent out. Ether can still pay for owner gas.
- Tenant keys are publishable identifiers, not secrets. There is no per-client rate limit. Everything binds to loopback.

## Acceptance

| Task | Evidence | Status |
|---|---|---|
| P4-01 pinned profile, one enrollment and call | `TestP4_01_*` (8 tests), boundaries above | pass, local |
| P4-02 SDK, preview, separate consent | `TestP4_02_CleanSampleAppImportsPackagedSDK`, `TestP4_02_SDKDrivesEveryAction`, 8 SDK unit tests | pass, local |
| P4-03 limits, sessions, recovery | `TestP4_03_*` (15 tests) | pass, local |
| P4-04 one ID, unknown until checked, restart | `TestP4_04_*` (8 tests), with real SIGKILL | pass, local |
| P4-05 integration and faults | `TestP4_05_LocalFaultScenarios`, `TestP4_05_WebAppIsServedWithStrictHeaders`, `TestP4_05_BrowserJourney` | local part pass; **testnet payment open** |
| P4-06 sample, setup, accessibility, review, walkthrough | this file, clean copy run | local part pass; **testnet walkthrough never run** |

Fixture: 40.00, pay 12.50, 27.50 left with 7.50 of allowance. Then 7.500000 succeeds and 7.500001 fails in separate runs
(`ExactLimit`).

**Browser and accessibility.** `TestP4_05_BrowserJourney` drives the page in Chrome 159 with CDP *virtual* authenticators.
It covers enrollment, a declined disclosure, a payment whose answer is lost, reload to the same operation, over-limit,
sponsor refusal, session use and revocation, and recovery in a second Chrome process. axe-core 4.10.3 found no violations
on 18 screens in light and dark, and focus moves to each new heading. axe finds only some problems: no screen reader, no
physical passkey and no user has tried it.

## Measured

i7-1370P, WSL2 Ubuntu 22.04, shared with other builds. Synthetic. The Go tests also pass under `-race`.

| | |
|---|---|
| `make test` | 28 to 62 s over five runs, all passing; 44 s in a clean copy with a warm Go module cache |
| `make demo` | 13 s |
| Browser journey | 21 to 25 s, 4 passes in 4 runs of the final page |
| Deployed code: account / factory / paymaster | 13,492 / 867 / 3,804 bytes |

## SDK

```
cd sdk && npm pack            # then, in your app: npm install passkey-wallet-sdk-0.1.0.tgz
```
```ts
const wallet = new WalletClient({ baseUrl, tenantKey, profile });   // the profile is compiled in, never fetched
const account = await wallet.enroll();
const preview = await wallet.prepare({ requestId: "buy-17", token: "TEST6", recipient: "shop-1", amountBaseUnits: "12500000" });
const status = await wallet.submit(preview);                        // asks for the passkey
await wallet.getStatus("buy-17");                                   // after a reload or a lost answer
```

`unknown` means "ask again later with the same id", never "retry with a new one". See `sample/index.mjs` for a whole app.

## Test network (opt-in, never run)

`wallet deploy` and `wallet bundler` accept only Sepolia, Base Sepolia and OP Sepolia, and need a funded, disposable key in
`TESTNET_KEY`. Expect to fix things on the first run. No address or transaction is claimed.

1. `./bin/wallet deploy -rpc $RPC` writes `profiles/sepolia-a.json`. Compare every address and the EntryPoint code in an explorer.
2. Add an entry under `recipients` in that file, and rebuild the page: `cd web && node build.mjs ../profiles/sepolia-a.json`.
3. `./bin/wallet bundler -rpc $RPC`, then `./bin/wallet serve -profile profiles/sepolia-a.json -rpc $RPC -web web/dist`.
4. Enroll at `http://localhost:8787`. As the deployer, call `mint` on the token for the new account (no command for this).
5. Pay, then check chain, account, token and transaction in the explorer before recording a link.

## Decisions and deviations

- **No Foundry, no React.** Contract tests are Go tests on geth's simulated chain, and the page is plain TypeScript.
- **Flat layout** instead of the spec's `apps/` and `packages/`.
- **No generic `execute`.** The account offers a closed list of typed calls, so there is one place where value leaves. A new
  feature needs a new account version, and there is deliberately no upgrade path.
- **The offline Aurora reference was not touched or copied**, as the brief for this build required.
- **Fixed gas ceilings** instead of estimation. A real bundler may refuse them (`shortcut:` in `service.go`).
- **One unresolved operation per account.** Slower, but a second payment can never race an unknown one.
- Sessions live in page memory, so a reload drops the key. The grant stays on chain until it expires or is revoked.

## License

The original wallet code, contracts and SDK are licensed under the [MIT License](LICENSE).
The bundled [EntryPoint bytecode](contracts/artifacts/EntryPoint.json) has separate terms.
See the [third-party notices](THIRD_PARTY_NOTICES.md) for the GPLv3 license, matching source and other credits.
