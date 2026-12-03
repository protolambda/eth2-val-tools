# Validator management tools

__*Warning: Use at your own RISK, this is all very EXPERIMENTAL*__

## Commands

### `keystores`

Builds keystores/secrets in every format, for a given mnemonic and account range.

```
Usage:
  eth2-val-tools keystores [flags]

Flags:
  -h, --help                     help for keystores
      --insecure                 Enable to output insecure keystores (faster generation, ONLY for ephemeral private testnets
      --out-loc string           Path of the output data for the host, where wallets, keys, secrets dir, etc. are written (default "assigned_data")
      --prysm-pass string        Password for all-accounts keystore file (Prysm only)
      --source-max uint          Maximum validator index in HD path range (excl.)
      --source-min uint          Minimum validator index in HD path range (incl.)
      --source-mnemonic string   The validators mnemonic to source account keys from.
```

### `mnemonic`

Outputs a bare 256 bit entropy BIP39 mnemonic, or stops with exit code 1.

```
Create a random mnemonic

Usage:
  eth2-val-tools mnemonic [flags]

Flags:
  -h, --help   help for mnemonic
```

### `deposit-data`

To quickly generate a list of deposit datas for a range of accounts. Supports different withdrawal credential types (0x00, 0x01, 0x02, 0xb0).

```
Create deposit data for the given range of validators with configurable withdrawal credentials. 1 json-encoded deposit data per line.

Usage:
  eth2-val-tools deposit-data [flags]

Flags:
      --amount uint                          Amount to deposit, in Gwei (default 32000000000)
      --as-json-list                         If the json datas should be wrapped with brackets and separated with commas, like a json list.
      --fork-version string                  Fork version, e.g. 0x11223344
  -h, --help                                 help for deposit-data
      --source-max uint                      Maximum validator index in HD path range (excl.)
      --source-min uint                      Minimum validator index in HD path range (incl.)
      --validators-mnemonic string           Mnemonic to use for validators.
      --withdrawal-address string            Withdrawal address for 0x01, 0x02, and 0xb0 withdrawal credentials. Hex encoded with prefix.
      --withdrawal-credentials-type string   Type of withdrawal credentials: 0x00 (BLS), 0x01 (execution address), 0x02 (compounding), or 0xb0 (builder) (default "0x00")
      --withdrawals-mnemonic string          Mnemonic to use for BLS withdrawal creds. Only required for 0x00 withdrawal credentials.
```

#### Withdrawal Credential Types

- **0x00 (BLS)**: Traditional BLS withdrawal credentials (default behavior). Requires `--withdrawals-mnemonic`.
- **0x01 (Execution Address)**: Direct execution address withdrawal credentials. Requires `--withdrawal-address`.
- **0x02 (Compounding)**: Compounding withdrawal credentials for future EIP-7002 support. Requires `--withdrawal-address`.
- **0xb0 (Builder)**: Builder withdrawal credentials for ePBS (EIP-7732). Requires `--withdrawal-address`.

#### Examples

Traditional BLS withdrawal credentials:
```shell script
eth2-val-tools deposit-data \
  --validators-mnemonic="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about" \
  --withdrawals-mnemonic="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about" \
  --source-min=0 --source-max=5 \
  --fork-version=0x00000000 \
  --withdrawal-credentials-type=0x00
```

Execution address withdrawal credentials:
```shell script
eth2-val-tools deposit-data \
  --validators-mnemonic="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about" \
  --withdrawal-address=0x742d35Cc6634C0532925a3b8D73e684B8F8832B2 \
  --source-min=0 --source-max=5 \
  --fork-version=0x00000000 \
  --withdrawal-credentials-type=0x01
```

Compounding withdrawal credentials:
```shell script
eth2-val-tools deposit-data \
  --validators-mnemonic="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about" \
  --withdrawal-address=0x742d35Cc6634C0532925a3b8D73e684B8F8832B2 \
  --source-min=0 --source-max=5 \
  --fork-version=0x00000000 \
  --withdrawal-credentials-type=0x02
```

Builder withdrawal credentials (ePBS):
```shell script
eth2-val-tools deposit-data \
  --validators-mnemonic="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about" \
  --withdrawal-address=0x742d35Cc6634C0532925a3b8D73e684B8F8832B2 \
  --source-min=0 --source-max=5 \
  --fork-version=0x00000000 \
  --withdrawal-credentials-type=0xb0
```

### `bls-address-change`

```
Create signed BLS to execution address change messages for the given range of validators. 1 json-encoded message per line.

Usage:
  eth2-val-tools bls-address-change [flags]

Flags:
      --as-json-list                     If the json datas should be wrapped with brackets and separated with commas, like a json list.
      --execution-address string         Execution address to withdraw to. Hex encoded with prefix.
      --fork-version string              Genesis fork version, e.g. 0x11223344
      --genesis-validators-root string   Genesis validators root. Hex encoded with prefix.
  -h, --help                             help for bls-address-change
      --source-max uint                  Maximum validator index in HD path range (excl.)
      --source-min uint                  Minimum validator index in HD path range (incl.)
      --withdrawals-mnemonic string      Mnemonic to use for BLS withdrawal creds. Withdrawal accounts are assumed to have standard paths relative to validators.
```

### `pubkeys`

```
List pubkeys of the given range of validators. Output encoded as one pubkey per line.

Usage:
  eth2-val-tools pubkeys [flags]

Flags:
  -h, --help                         help for pubkeys
      --source-max uint              Maximum validator index in HD path range (excl.)
      --source-min uint              Minimum validator index in HD path range (incl.)
      --validators-mnemonic string   Mnemonic to use for validators.
```

Example, list pubkeys (for a random new mnemonic), account range `[42, 123)`:
```shell script
eth2-val-tools pubkeys --validators-mnemonic="$(eth2-val-tools mnemonic)" --source-min=42 --source-max=123
```

### `pq-seeds`

Derives the post-quantum seeds of validators or builders from a mnemonic, following [ERC-8517](https://github.com/ethereum/ERCs/blob/master/ERCS/erc-8517.md).
The account seed is the key at path `m/5326/3600/<chain_id>/<role>/<account>`, the leanXMSS seed and the VRF seed are expanded from it. Builders have no VRF seed.

```
Derive ERC-8517 post-quantum seeds (account seed, leanXMSS seed, VRF seed) for the given range of accounts. 1 json-encoded entry per line.

Usage:
  eth2-val-tools pq-seeds [flags]

Flags:
      --as-json-list        If the json datas should be wrapped with brackets and separated with commas, like a json list.
      --chain-id uint       EIP-155 chain ID (DEPOSIT_CHAIN_ID) of the network the keys are used on, e.g. 1 for mainnet.
  -h, --help                help for pq-seeds
      --mnemonic string     Mnemonic to derive the post-quantum seeds from.
      --passphrase string   Optional BIP-39 passphrase of the mnemonic.
      --role string         Role of the accounts: validator or builder. Builders have no VRF seed. (default "validator")
      --source-max uint     Maximum account index in HD path range (excl.)
      --source-min uint     Minimum account index in HD path range (incl.)
```

Example, validator seeds on Hoodi, account range `[0, 2)`:
```shell script
eth2-val-tools pq-seeds --mnemonic="$(eth2-val-tools mnemonic)" --chain-id=560048 --source-min=0 --source-max=2
```

### `pq-keys`

Generates everything a post-quantum network needs for a range of accounts of a mnemonic, with the seeds of [ERC-8517](https://github.com/ethereum/ERCs/blob/master/ERCS/erc-8517.md).

**This is slow.** Every validator has a VRF tree of `2^31` leaves, which takes `3 * 2^31` (6.4 billion) hashes, two per leaf and one per inner node: minutes per validator on all cores of a fast machine, hours for a few hundred validators. Generate the keys of a network once, ahead of time, and hand the files to the tools that need them. A run that is stopped can be started again with the same `--out-loc`: finished VRF trees and keystores are kept. `--vrf=false` skips the VRF trees.

The VRF trees are hashed on a GPU when the machine has one, about 1 second per validator on an NVIDIA RTX 5090 and 5 to 7 seconds on an Apple M5 Max, against about 2 minutes on the CPU cores of the latter. `--gpu` is `auto` by default: Metal on macOS, CUDA on Linux, else the CPU. Each tree hashed on a GPU is checked against the CPU for its first subtree and its root.
- Metal needs a macOS build with cgo, which is what `go build` gives on a Mac with the Xcode command line tools.
- CUDA needs a Linux build with cgo and the NVIDIA driver (`libcuda.so.1`), which is loaded when the tool runs: the same binary uses the CPU where it is missing. In a container, the NVIDIA container toolkit provides the driver: `docker run --gpus all`. The kernel is shipped compiled, in `gpu/cuda/kernel.ptx`: after a change to `gpu/cuda/kernel.cu`, build it again with `nvcc -ptx -O3 gpu/cuda/kernel.cu -o gpu/cuda/kernel.ptx`.

Approximate times for 10,000 validators, from runs of 64 to 256 accounts:

| Machine | Public keys | Public keys and tree caches | VRF trees | Total |
| --- | --- | --- | --- | --- |
| 32 threads (Ryzen 9 9950X3D), NVIDIA RTX 5090 | 3 min | 9 min | 2.9 h (1.03 s each) | 2.9 h |
| 18 cores (Apple M5 Max), its GPU | 25 min | 1.3 h | 14 to 20 h (5 to 7 s each) | 14 to 20 h |
| 18 cores (Apple M5 Max), CPU only | 25 min | 1.3 h | 13.5 days (2 min each) | 2 weeks |

With a GPU, the public keys and tree caches are built on the CPU while the GPU hashes the VRF trees, so a run takes as long as the VRF trees. Without one, they are built first, then the VRF trees one after the other. Writing the keystores adds less than a minute.

Written to `--out-loc`, with `<name>` being `<mnemonic fingerprint>-<chain_id>-<role>` and the fingerprint the first 8 bytes of `sha256("leanxmss-erc8517-keys" | BIP-39 seed)` in hex:
- `keys/0x<pubkey>/voting-keystore.json`: the [ERC-8519](https://github.com/ethereum/ERCs/blob/master/ERCS/erc-8519.md) keystore of the account seed, and `secrets/0x<pubkey>`: its password
- `<name>.bin`: 64 bytes per account, at offset `64 * account`: the leanXMSS public key, then the VRF root (zero for builders). This is the layout of the key cache of `eth-beacon-genesis`
- `<name>.vrf`, validators only: 1028 bytes per account, at offset `1028 * account`: the VRF root, 4 zero bytes, then the 31 siblings of leaf 0 from the bottom up, the state a validator client starts from at slot 0
- `<name>.xmss`: 14696 bytes per account, at offset `14696 * account`: the leanXMSS tree cache of the key as leanVM's `CacheBytes` returns it, with the top tree and the bottom trees of leaves `2^15` and `2^15 + 2^29 + 2^30`, which a validator client loads instead of building the trees

leanXMSS keys and tree caches come from the [leanVM Go bindings](https://github.com/leanEthereum/leanVM/tree/main/bindings/go), which need cgo.

```
Generate the post-quantum keys of a range of accounts: ERC-8519 keystores, leanXMSS public keys, VRF roots and VRF tree states. SLOW: every validator's VRF tree takes minutes.

Usage:
  eth2-val-tools pq-keys [flags]

Flags:
      --chain-id uint       EIP-155 chain ID (DEPOSIT_CHAIN_ID) of the network the keys are used on, e.g. 1 for mainnet.
      --gpu string          GPU to hash the VRF trees on: auto (the first of metal and cuda this machine has, else the cpu), metal, cuda or off. (default "auto")
  -h, --help                help for pq-keys
      --keystores           Write an ERC-8519 keystore and its password for every account. (default true)
      --max-parallel int    Configure maximum number of worker routines deriving public keys.
      --mnemonic string     Mnemonic to derive the post-quantum seeds from.
      --out-loc string      Path of the output data: the key files, and the keys and secrets dirs of the keystores. An existing output is completed, not overwritten. (default "assigned_data")
      --passphrase string   Optional BIP-39 passphrase of the mnemonic.
      --role string         Role of the accounts: validator or builder. Builders have no VRF tree. (default "validator")
      --source-max uint     Maximum account index in HD path range (excl.)
      --source-min uint     Minimum account index in HD path range (incl.)
      --xmss-cache          Write the leanXMSS tree cache of every account: its top tree and the two bottom trees it signs in first, which a validator client loads instead of building them. (default true)
      --vrf                 Hash the VRF tree of every validator, for its VRF root and its VRF tree state. Disable to only get public keys and keystores. (default true)
```

Example, the first 4 validators of a mnemonic on Hoodi:
```shell script
eth2-val-tools pq-keys --mnemonic="$(eth2-val-tools mnemonic)" --chain-id=560048 --source-min=0 --source-max=4 --out-loc=pq_keys
```

## Output

Eth2 clients structure their validators differently, but this tool outputs all the required data for each of them.

### Prysm

Prysm is a special case, they are centric around the Ethdo wallet system. Instead of using the EIP 2335 key files directly, like all the other clients.

In the output directory, a `prysm` dir is placed, with the following contents:

- `keymanager_opts.json`: JSON file describing accounts and their passphrases. And the "Location" part can be configured with `--key-man-loc`,
 which will point to some "wallets" directory: where the actual wallets can be found.
  - Prysm requires Account names listed in the JSON to be prefixied with the wallet name, separated by a `/`. Like `Assigned/foobarvalidator`.
  - Ethdo wallets are in the same big store, and only one directory in this store per wallet. The directory must be named as UUID, and in the directory there must be a file with the same UUID name to describe the wallet.
  - Ethdo key files in the wallet must also be named as a UUID, so that they can be parsed in the `.Accounts()` call
- `wallets`: a directory which is an Ethdo store with a single non-deterministic wallet in it, covering all keys.
  - The wallet name is called `Assigned`, and the keys are `Assigned/val_<pubkey here>` (excluding `<` and `>`) The pubkey is hex encoded, without `0x`.
  - The wallet also contains an `index` file and all other ethdo-specific things

### Lighthouse

Lighthouse is key-centric, no wallets involved. Following EIP 2335.

The output is:

- `secrets` directory, containing one file per validator. Named after the pubkey (hex-encoded, `0x` prefix).
 Each file contains the passphrase for the `voting-keystore.json` of the validator.
- `keys` directory (equivalent of `.lighthouse/validators`, containing one directory per validator. Named after the pubkey (hex-encoded, `0x` prefix).
 Each directory contains a `voting-keystore.json`, an EIP 2335 keystore file, with `path` field set to empty string.
 The `voting-keystore.json` name is a requirement of Lighthouse.

If you use a custom `--datadir` value, a simple way to initialize your keys is to use the [automatic validator discovery](https://lighthouse-book.sigmaprime.io/validator-management.html#automatic-validator-discovery). Simply recursively copy your `secrets` directory into `$DATADIR` and recursively copy every files from the `keys` into `$DATADIR/validators`. Start the Lighthouse validator client with `--datadir $DATADIR`. If you start the validator client for the first time, you will need the `--init-slashing-protection` flag. After a successful validator key discovery and initialization for the first time, you can remove the `--init-slashing-protection` flag.

### Nimbus

Nimbus, a lot like lighthouse, expects a keys and secrets directory, which can be configured.
Each keystore is named `keystore.json` instead of `voting-keystore.json` however.
For ease of use, an additional `nimbus-keys` directory will be output, with this naming scheme.

### Teku

Like Lighthouse, Teku is also key-centric, but requires you to be explicit about finding keys. I.e. you need the CLI options:
```
--encrypted-keystore-validator-file=foobar/key.json
--encrypted-keystore-validator-password-file=secrets/foobar
```

This matches lighthouse close enough, but is clumsy. To make this easier,
 a teku configuration file is output, with the validator mappings configured for you.

### Lodestar

Lodestar is very similar to Lighthouse/Nimbus, but has 3 directories:
```
  --keystoresDir="{{keystores_relative_dir}}"
  --secretsDir="{{secrets_relative_dir}}"
  --validatorsDbDir="{{validators_db_relative_dir}}"
```

These directories are relative to the `--rootDir` directory.
The keystores dir has pubkey-named directories, each with a `voting-keystore.json`.
The secrets dir has pubkey-named files containing passwords, but the pubkey in the names are encoded without the `0x` prefix.
The validators-DB dir is unimportant, and can be left empty. This is managed by lodestar.

## License

MIT, see [`LICENSE`](./LICENSE) file.

