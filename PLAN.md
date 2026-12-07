# Post-quantum hybrid signatures

Branch `feature/pq-hybrid-signatures`. Local commits only. The #892 diff is a list of mistakes to avoid, not a design to copy: no ledger key objects, no reference keys, no refcounts.

## What the survey found

`PublicKey` and `SecretKey` are fixed at 33 and 32 bytes. `PublicKey::PublicKey` throws `LogicError` when `publicKeyType` rejects the slice, and if it accepted a longer slice it would keep only the first 33 bytes. Classic types stay in those classes. PQ keys are slices.

`publicKeyType` accepts only a 33-byte key whose first byte is `0xED`, `0x02`, or `0x03`. `preflightCheckSigningKey` rejects everything else before a signature check. `SetAccount` and `SetRegularKey` decide "signed with the master key" by constructing a `PublicKey` and comparing `calcAccountID` to the account. A key that does not survive that constructor is not treated as the master key.

`STTx::checkMultiSign` verifies each signer once. `Transactor::checkMultiSign` does not verify again; it only checks that the key's account id is the signer or that signer's regular key. #892 called `checkSign` once per reference-form signer, which re-verifies the whole array.

`checkValidity` caches signature results in `HashRouter` by transaction id. That cache stays. PQ verification also gets its own cache keyed by `(type, id)`, where `id` is `sha512Half(public key || signature || message)`, so two algorithms cannot share a hit.

`sfSigningPubKey` and `sfTxnSignature` are variable-length. The VL encoder allows 918,744 bytes. Overlay messages allow 64 MiB. A hybrid signature is about 4 KiB. An SLH-DSA-128s signature is 7,856 bytes. Thirty-two of those, the expanded signer-list maximum, is about 250 KiB. Preflight rejects a public key larger than the largest accepted key and a signature larger than the largest accepted signature, so a hostile blob never reaches the verifier.

`HookAPI::util_verify` requires a 33-byte classic key and does not add to the hook fee. The fee is the worst-case WASM instruction count stored on the hook at install (`sfFee`). A host call that runs SLH-DSA verify costs one WASM instruction. The guard counts each `call` as one instruction, and a hook may not exceed 65,535.

`Import` constructs `PublicKey` in three places. Two check `publicKeyType` first. The UNL-report comparison and the "was this import signed by the master key" check do not, and a non-classic key throws out of transaction apply.

Account ids are `RIPEMD160(SHA256(public key bytes))`. The master key is not stored. The account id is that hash, and every transaction carries the public key. That is the inline model. Regular keys on the ledger stay 20-byte account ids.

## Encoding

Amendment `PQHybrid`: `Supported::yes`, `VoteBehavior::DefaultNo`. Recognized PQ keys are rejected with `temDISABLED` while it is off, and accepted when it is on.

Type byte, reserved range `0xE0`–`0xEF` except `0xED` (classic Ed25519):

| First byte | On-wire public key | Signature | Role |
| --- | --- | --- | --- |
| `0xE1` | `0xE1` \|\| ML-DSA-44 pk (1,312) \|\| Ed25519 pk (32). 1,345 bytes | ML-DSA-44 sig (2,420) \|\| Ed25519 sig (64). 2,484 bytes | Standard account key |
| `0xE2` | `0xE2` \|\| SLH-DSA-128s pk (32). 33 bytes | SLH-DSA-128s sig (7,856) | Master and recovery keys |
| none, length 1,312 | raw ML-DSA-44 pk | raw ML-DSA-44 sig (2,420) | AlphaNet form, verify-only so Import / B2M can accept it later |
| `0xE3` | reserved for Falcon-512 | | not accepted |
| `0xE0`, `0xE4`–`0xEC`, `0xEE`, `0xEF` | reserved, including for a possible later reference form | | not accepted |

`0xE2` is 33 bytes but is not a classic key, because the first byte is not `0xED`, `0x02`, or `0x03`. `publicKeyType` stays classic-only, so `PublicKey` never truncates a PQ key.

The bare 1,312-byte key is AlphaNet's length discrimination (XLS discussion #295). It verifies as pure ML-DSA-44 over the message. It is not a native account key: preflight does not accept it for `sfSigningPubKey`. The verifier and the account-id helper understand it, so a later Import change can allow a burned XRPL transaction that carries the raw key, without a new encoding. A reference-signed transaction cannot be imported. See below.

Hybrid transcript, signed by both algorithms over the same bytes:

```
"XahauHybrid-MLDSA44-Ed25519-v1" || 0xE1 || mldsa_pk || ed25519_pk || message
```

The label and both public keys are inside the signed bytes. The account id is the hash of the full on-wire public key, so the Ed25519 half alone is a different account. Verification requires both signatures. There is no classic-only path for that account.

SLH-DSA-128s and bare ML-DSA-44 sign with the external FIPS function and an empty context. That is the domain-separator prefix `0x00 || 0x00` in front of the message. It is not the internal function over the raw message. SLH-DSA-128s may be a master key or a regular (recovery) key, including as a multisigner. It is not a second encoding of the hybrid account.

## Behaviour

`pq::accountFromKey` returns the account id for a classic key or a recognized PQ key, and never constructs `PublicKey` for a non-classic slice. `preflightCheckSigningKey`, `STTx::checkSign`, `Transactor::checkSingleSign`, `Transactor::checkMultiSign`, `SetAccount`, and `SetRegularKey` use it. Multisign cryptographic verification stays in `STTx::checkMultiSign`, one signature per signer. Preclaim only compares account ids.

`Import` checks `publicKeyType` before every `PublicKey` construction. The master-key test uses `pq::accountFromKey`, so a hybrid master is the master key.

`util_verify` accepts a PQ key only while `PQHybrid` is enabled. Each such verification adds a synthetic instruction cost (hybrid or ML-DSA-44: 4,096; SLH-DSA-128s: 16,384) to the hook's instruction count, and refuses the call when that cost would pass the hook's prepaid `sfFee` budget. The guard, when the amendment is enabled, adds the SLH-DSA cost to every `util_verify` call so a newly installed hook pays for the worst case up front. The 65,535 cap still applies, which limits how many of those calls a hook can contain.

Pricing tradeoff: with `PQHybrid` enabled, every `util_verify` call is priced at the SLH-DSA cost of 16,384 instructions against the 65,535 limit, so a newly installed hook fits at most 3 calls (65,535 / 16,384 is just under 4). Without the amendment a call counts as 1 instruction whatever the key, so a classic Ed25519 hook could in theory hold tens of thousands. The existing 11-call test hook is now rejected at install. Lighter pricing for classic keys, for example charging the PQ cost only when the key argument can be a PQ key, may be worth considering.

Open decision: whether classic keys should get a lighter `util_verify` price than the PQ path. The install guard and the runtime charge stay at the SLH-DSA cost for every call until that is decided.

RNG for key generation and signing uses `RAND_bytes`. Failure aborts the process. Secret buffers are wiped with `secure_erase` on destruction and after use.

The verification cache is a fixed-size map keyed by `(type byte, sha512Half(key || signature || message))`.

## XRPL PR 8815

XRPLF/rippled#8815 is a draft, not merged. It adds standalone ML-DSA-44 as `KeyType::Dilithium` behind `Quantum`. `PQKeySet` writes the key once into a `PQPublicKey` ledger entry, and later transactions put a 21-byte reference in `SigningPubKey`. A separate `WitnessSeparation` amendment stores transactions without their signature fields, and transaction ids stay the same. Validator manifests go on-ledger, so proposals and validations use a 33-byte key reference.

PR 8815 had not been considered when this plan was originally written; the inline approach was chosen before 8815 was reviewed. This branch keeps inline keys under `PQHybrid`. The account id is the hash of the on-wire key, verification needs no ledger read, and there is no key object, refcount, or reserve. That keeps the #892 bug class out of this amendment.

Import can use the bare 1,312-byte ML-DSA-44 path for an XRPL transaction that contains the raw key and signature. An 8815 reference-signed transaction cannot be imported. Its `SigningPubKey` is not the key, and checking it would require the `PQPublicKey` entry from XRPL state, which Import does not have.

The reserved type bytes stay unused, including `0xE3` for Falcon-512. A later amendment can add a reference form in that range without changing the `0xE1` or `0xE2` encodings. This branch does not take 8815's `KeyType` numbers or its reference layout. Re-check that encoding after 8815 merges, before Import of XRPL post-quantum transactions is implemented.

The signature, not the key, is most of the byte size. Omitting signatures from stored transactions, as `WitnessSeparation` does, saves more than a key reference and can be its own amendment. It does not change how a transaction is signed.

## Crypto

ML-DSA-44 is PQClean's clean implementation of FIPS 204, under `external/pqclean/`. It stays only if it matches the NIST ACVP FIPS 204 vectors. PQClean's SPHINCS+-SHA2-128s-simple is the round-3 submission. Those signatures are not FIPS 205, and the same sizes do not make them interchangeable, so that tree is not used.

SLH-DSA-SHA2-128s is `pq-code-package/slhdsa-c` commit `4d41884ab277ad7511fdc54123744a565b79b9a1`, under `external/slhdsa/`. It implements final FIPS 205. Public key 32 bytes, secret key 64, signature 7,856. The two libraries are built separately. Their SHAKE and Keccak symbols are not compiled in one translation unit.

Known-answer tests read a verbatim subset of `usnistgov/ACVP-Server` `gen-val/json-files` for revisions `FIPS204` and `FIPS205`, not the later `tr1` files and not a PQClean nistkat printer. The subset is every ML-DSA-44 and SLH-DSA-SHA2-128s keyGen case, plus pure signature cases for both: external with an empty context (accept and reject) and internal (accept and reject), deterministic and hedged. Pre-hash and external-μ cases are left out. The subset records the ACVP-Server commit and the sha256 of each source file. Tests compare against those bytes. Hedged signing draws `rnd` and `addrnd` from `RAND_bytes`. ACVP tests supply the vector seed and `rnd` instead. A hybrid round trip, in `src/test/protocol/PQKey_test.cpp`, fails if either half is stripped. The ACVP tests themselves are in `src/test/crypto/PQSig_test.cpp`.

## Commits

1. This plan.
2. Vendored FIPS 204 and FIPS 205 implementations, RNG abort, secret wiping, ACVP known-answer tests.
3. Key encoding, hybrid verification, cache, `PQHybrid` amendment.
4. Preflight, transaction signatures, multisign, master-key checks, size caps.
5. Import guards and priced `util_verify`.

A separate `fix:` commit, outside that series, patches the local RocksDB recipe and vendors the gRPC 1.50.1 recipe so both build with Apple clang 21 and libc++. The gRPC recipe is the Conan Center 1.50.1 recipe plus those portability patches. Export it before `conan install`, the same way as RocksDB.
