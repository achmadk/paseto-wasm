# Adapter guide

An adapter translates one library's public API into the benchmark's normalized inputs and outputs. It must not tune the library, cache work the library would do per call, or invent a measurement for an unsupported operation. The harness measures what the package ships.

The shared contract lives in [`contract.mjs`](contract.mjs). A runnable example lives in [`examples/template.mjs`](examples/template.mjs); [`../test/template-adapter.test.mjs`](../test/template-adapter.test.mjs) proves that example passes contract and round-trip conformance.

## Required shape

An adapter is an object with:

| Member | Purpose |
| --- | --- |
| `id` | Stable participant ID used in schedules, records, and reports. |
| `displayName` | Human-readable label. |
| `packageName`, `packageVersion` | Provenance identity; must match the installed artifact. |
| `capabilities()` | Versions, operations, key tiers, serialization, sync/async, claim validation. |
| `createKeys(version)` | Generate a fresh key pair outside the timed region. |
| `importKeys(version, fixtureKeys)` | Convert canonical fixture keys to the library's key types during setup. |
| `sign(version, keys, message, footer, implicit, tier)` | Sign the canonical message; return the token string. |
| `verify(version, keys, token, footer, implicit, options)` | Verify and return the canonical message string. |
| `wasmMemoryBytes()` | Optional; return WASM linear memory bytes or `null`. |

`assertAdapter()` rejects a missing required method, an empty ID, or malformed capabilities. `capabilityMatrix()` turns the descriptors into the report matrix.

### Capability descriptor

```js
capabilities() {
  return {
    versions: ['v3', 'v4'],
    operations: ['sign', 'verify', 'keygen'],
    keyTiers: {
      v3: ['stateful', 'stateless'],
      v4: ['default'],
    },
    serialization: ['string'],
    sync: true,
    claimValidation: true,
  }
}
```

- `versions` may contain only `v3` and/or `v4`.
- `operations` may contain only `sign`, `verify`, and/or `keygen`.
- Every version needs a non-empty key-tier list. Use `default` when there is only one tier.
- `sync` is `true` for synchronous APIs and `false` for async/WebCrypto APIs; the concurrency runner uses it for `parallel` versus `sequential-only` labeling.
- `claimValidation` is `true` when the adapter can validate `exp`/`nbf` and rejects expired or not-yet-valid tokens.

Anything omitted is a capability gap: the scheduler never creates a block for it, the gate reports it, and no timing is fabricated.

## Template

```js
import { assertAdapter } from '../contract.mjs'

export async function createMyAdapter({ load, packageVersion }) {
  const lib = await load.esm('my-package')

  const adapter = {
    id: 'my-package',
    displayName: 'my-package',
    packageName: 'my-package',
    packageVersion,
    capabilities() {
      return {
        versions: ['v4'],
        operations: ['sign', 'verify', 'keygen'],
        keyTiers: { v4: ['default'] },
        serialization: ['string'],
        sync: true,
        claimValidation: true,
      }
    },
    async createKeys(version) {
      return lib.generateKeyPair()
    },
    async importKeys(version, fixtureKeys) {
      return {
        secretKey: lib.importSecret(fixtureKeys.secretHex),
        publicKey: lib.importPublic(fixtureKeys.publicHex),
      }
    },
    async sign(version, keys, message, footer, implicit) {
      return lib.sign(keys.secretKey, message, { footer, assertion: implicit })
    },
    async verify(version, keys, token, footer, implicit, options = {}) {
      const result = lib.verify(keys.publicKey, token, {
        footer,
        assertion: implicit,
        validate: options.validateClaims,
      })
      return result.message
    },
  }
  return assertAdapter(adapter)
}
```

Register the factory in [`index.mjs`](index.mjs) with its exact published `packageName` and pinned `version`, then add the participant to the run with `--participants my-package`. The example in `examples/template.mjs` is the same shape wired to a real library.

## Key normalization

Fixtures store raw hex and PASERK forms in `bench/fixtures/keys.json`. Adapters normalize them **during setup**, not in the timed region:

- Raw hex is the common denominator for libraries that accept byte arrays or hex strings.
- PASERK/PEM conversion is allowed in `importKeys()`; it is setup work.
- If a conversion can only happen per call, record it in the adapter and in the timed-region notes. The report labels asymmetric tuning as non-equivalent instead of hiding it.
- V3 stateful tiers may cache parsed keys/derived public keys because the shipped API does so; stateless tiers must not. Both tiers are reported separately.
- Never cache signatures, verified messages, or any per-call library work that the participant itself would perform.

`bench/src/key-bridge.mjs` exposes the raw-hex ↔ PASERK bridge used by the tests. A bridge test signs with one representation and verifies with another for v3 and v4.

## Setup hooks and timing

`createKeys()` and `importKeys()` are called before the timed loop. The timed region contains only `sign()` or `verify()` plus the payload/footer/assertion arguments needed to describe the work. Token parsing, key parsing, and serialization that the participant performs per call remain inside the timed region because they are part of its shipped API.

Adapters are loaded once per isolated worker. Warm runs keep the initialized module; cold runs spawn a fresh worker per record and capture process spawn, module load, adapter init, and first-operation time.

## Tier rules

- `default` is the only tier for v4 and for single-tier v3 libraries.
- `paseto-wasm` v3 additionally exposes `stateful` (`V3Signer`/`V3Verifier`) and `stateless` (`sign_v3_public`/`verify_v3_public`). Both produce mutually verifiable tokens and are always reported separately.
- T2 library blocks are the headline. T0/T1 primitive/framing rows are diagnostic and are not scheduled as library blocks. T3 server rows are application measurements and never merge with T2.
- Key generation is a setup microbenchmark. It is never an HTTP server route and never appears in headline timing tables unless requested explicitly.

## Conformance

Run the adapter tests from the repository root:

```sh
pnpm --filter @paseto-wasm/bench test
```

The suite checks:

- `assertAdapter()` contract validation and missing-method rejection;
- capability matrix output and gap reporting;
- round-trip sign/verify for every supported version/operation/tier;
- v3 stateful/stateless mutual verification;
- cross-implementation verification and v4 byte equality;
- key bridging;
- canonical fixture hashes and payload limits.

A new adapter is ready when its supported combinations round-trip, its gaps are explicit, and the gate matrix contains it. The scheduler and report treat it like every other participant at the same tier and payload size.
