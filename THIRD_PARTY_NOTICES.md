# Third-party notices

The wallet's MIT license covers its original code. The components below retain their own licenses.

## EntryPoint v0.8.0

[EntryPoint.json](contracts/artifacts/EntryPoint.json) contains the unmodified ABI and creation
bytecode from the [published contracts package](https://registry.npmjs.org/@account-abstraction/contracts/-/contracts-0.8.0.tgz).
[The wallet build](contracts/compile.mjs#L43-L45) copies those two fields. The Go wallet embeds the result.

The [npm manifest](https://github.com/eth-infinitism/account-abstraction/blob/v0.8.0/contracts/package.json)
lists MIT for the package. The source headers and compiler metadata specify GPL-3.0 for
`EntryPoint.sol`, `NonceManager.sol`, `SenderCreator.sol` and `StakeManager.sol`.
This repository distributes the compiled EntryPoint under the
[GNU General Public License, version 3](LICENSES/EntryPoint-GPL-3.0.txt).

### Corresponding source and build

Download both source archives free of charge.

1. [Account Abstraction v0.8.0](https://codeload.github.com/eth-infinitism/account-abstraction/tar.gz/4cbc06072cdc19fd60f285c5997f4f7f57a588de)
   contains [EntryPoint and its supporting contracts](https://github.com/eth-infinitism/account-abstraction/tree/v0.8.0/contracts),
   the [compiler settings](https://github.com/eth-infinitism/account-abstraction/blob/v0.8.0/hardhat.config.ts),
   [dependency lockfile](https://github.com/eth-infinitism/account-abstraction/blob/v0.8.0/yarn.lock),
   [build and packaging scripts](https://github.com/eth-infinitism/account-abstraction/tree/v0.8.0/scripts)
   and [deployment script](https://github.com/eth-infinitism/account-abstraction/blob/v0.8.0/deploy/1_deploy_entrypoint.ts).
2. [OpenZeppelin Contracts v5.1.0](https://codeload.github.com/OpenZeppelin/openzeppelin-contracts/tar.gz/69c8def5f222ff96f2b5beff05dfba996368aa79)
   supplies the library sources that the upstream lockfile selects. See the
   [OpenZeppelin 5.1.0 MIT notice](LICENSES/OpenZeppelin-5.1.0-MIT.txt).

To rebuild, use Node.js 22 and Yarn Classic in the root of the first archive.
Run `yarn install --frozen-lockfile` and then `yarn compile`. Yarn installs OpenZeppelin
automatically. The build uses Solidity 0.8.28, the Cancun EVM target, IR compilation
and 1,000,000 optimizer runs. The [upstream deployment record](https://github.com/eth-infinitism/account-abstraction/blob/v0.8.0/deployments/ethereum/EntryPoint.json)
contains the ABI, bytecode and compiler metadata with hashes for all 31 source files.

## Other components

| Component | Where it appears | License |
| --- | --- | --- |
| [Account Abstraction v0.8.0](https://github.com/eth-infinitism/account-abstraction/tree/v0.8.0/contracts) | The MIT-marked interfaces, libraries and base contract imported by [SponsorPaymaster](contracts/SponsorPaymaster.sol). | [MIT](LICENSES/Account-Abstraction-MIT.txt) |
| [OpenZeppelin Contracts v5.6.1](https://github.com/OpenZeppelin/openzeppelin-contracts/tree/v5.6.1) | The wallet's own compiled contracts use this version. | [MIT](LICENSES/OpenZeppelin-5.6.1-MIT.txt) |
| [Deterministic Deployment Proxy](https://github.com/Arachnid/deterministic-deployment-proxy/tree/be3c5974db5028d502537209329ff2e730ed336c) | [Proxy bytecode](internal/aa/chain.go#L24-L27) for the simulated chain. | [Unlicense](LICENSES/Deployment-Proxy-Unlicense.txt) |
| [@noble/hashes 1.8.0](https://github.com/paulmillr/noble-hashes/tree/1.8.0) | The SDK imports the hash function and the web build bundles it. | [MIT](LICENSES/noble-hashes-1.8.0-MIT.txt) |

The Go wallet also links to the [Go Ethereum library](https://github.com/ethereum/go-ethereum/tree/v1.17.12#license).
Its [LGPL version 3 terms](https://github.com/ethereum/go-ethereum/blob/v1.17.12/COPYING.LESSER)
apply when distributing binaries that include the library.
