# rust-regl

RATS Evidence Generation Library (REGL) - collects attestation evidence from TEE platforms.

## Attesters

| Attester | Struct | Backend | Description |
|---|---|---|---|
| `cca-tsm` | `CcaTsmAttester` | Linux TSM (`/sys/kernel/config/tsm`) | Talks directly to the kernel TSM interface on Arm CCA hardware. Requires root. |
| `cca-ratsd` | `CcaRatsdAttester` | RATSD daemon | Posts a challenge to a [RATSD](https://github.com/veraison/ratsd) daemon and extracts the CCA attestation token from its CMW collection. |
| `cca-sim` | `CcaSimulatedAttester` | Pure Rust | Builds a CCA token from JSON claims and JWK keys with ES384 COSE_Sign1 signatures. Emits draft-ffm-rats-cca-token-04 framing (CBOR tag 907 CMW collection, 2024 profiles) by default; the legacy draft-01 framing (CBOR tag 399, 2023 profiles) is available via `CcaTokenFormat::Draft01`. No hardware needed. |
| `ratsd` | `RatsdAttester` | RATSD daemon | Posts a challenge to a RATSD daemon and returns the raw token bytes (COSE_Sign1-wrapped CMW collection, CBOR). No TEE-specific parsing. |

> **Note:** The `cca-ratsd` and `ratsd` attesters require
> [RATSD](https://github.com/veraison/ratsd) `v0.0.1` or later, which
> introduced the RATSD v2 token (COSE-signed EAT evidence, CBOR-only).
> Earlier RATSD versions are not supported.

## Usage

```rust
use regl::attesters::{cca, ratsd, Attester};

// Generic RATSD - returns the raw token bytes, no TEE-specific parsing
let attester = ratsd::RatsdAttester::with_url("http://localhost:8895").unwrap();
let response: Vec<u8> = attester.get_evidence(&challenge).unwrap();

// CCA-specific RATSD - parses the CMW collection, returns CCA token bytes
let attester = cca::CcaRatsdAttester::with_url("http://localhost:8895").unwrap();
let evidence = attester.get_evidence(&challenge).unwrap();

// TSM-backed attester (requires Linux CCA TSM hardware and root/sudo)
let attester = cca::CcaTsmAttester::default();
let evidence = attester.get_evidence(&challenge).unwrap();

// Simulated attester - builds a draft-ffm-rats-cca-token-04 token (CBOR tag 907 CMW
// collection, 2024 profiles) from JSON claims and JWK keys (no hardware needed)
let claims_json = std::fs::read_to_string("test-data/cca-claims-2024.json").unwrap();
let iak_jwk = std::fs::read_to_string("test-data/iak.jwk").unwrap();
let rak_jwk = std::fs::read_to_string("test-data/rak.jwk").unwrap();
let attester = cca::CcaSimulatedAttester::new(&claims_json, &iak_jwk, Some(&rak_jwk)).unwrap();
let evidence = attester.get_evidence(&challenge).unwrap();

// Legacy draft-01 tokens (CBOR tag 399, 2023 profiles) - the claims must
// match the selected profile era:
let legacy_claims = std::fs::read_to_string("test-data/cca-claims.json").unwrap();
let attester = cca::CcaSimulatedAttester::new_with_format(
    cca::CcaTokenFormat::Draft01,
    &legacy_claims,
    &iak_jwk,
    Some(&rak_jwk),
)
.unwrap();
```

> **Note:** The library itself does not read environment variables. The
> `RATSD_URL` env var is resolved only in the example binaries
> (`examples/attester.rs`) for convenience - they fall back to
> `http://localhost:8895` if the variable is not set. Production code
> should pass an explicit URL string to `with_url()`.

> **Note:** If a system HTTP proxy is configured, set `NO_PROXY=localhost`
> to prevent requests to the local RATSD daemon from being routed through
> the proxy.

## Prerequisites

### RATSD (for `cca-ratsd` and `ratsd` attesters)

A running [RATSD](https://github.com/veraison/ratsd) daemon (`v0.0.1` or
later) is required.

1. Clone and build RATSD:
   ```sh
   git clone https://github.com/veraison/ratsd.git
   cd ratsd
   make build
   ```

2. Start RATSD (requires root for configfs-tsm access):
   ```sh
   sudo ./ratsd --config config.yaml
   ```

   With the sample `config.yaml`, RATSD listens on `http://localhost:8895`.

> **Note:** RATSD must be running on a machine with TSM hardware support
> (Arm CCA-capable platform with `/sys/kernel/config/tsm/report`).
> The RATSD daemon dispatches evidence requests to its TSM plugin, which
> talks to the Linux kernel TSM interface. Without CCA hardware, the TSM
> plugin will fail and REGL will receive an HTTP 500 error from RATSD.

### TSM (for `cca-tsm` attester)

The `cca-tsm` attester talks directly to `/sys/kernel/config/tsm/report` and
requires root privileges (or write access granted via udev rules).

## RATSD client behaviour

This applies to the `ratsd` and `cca-ratsd` attesters.

- **Timeout.** A request to RATSD times out after 30 seconds. Change it with `with_timeout`:

  ```rust
  use std::time::Duration;

  let attester = cca::CcaRatsdAttester::with_url("http://localhost:8895")
      .unwrap()
      .with_timeout(Duration::from_secs(10));
  ```

- **Reply size.** A reply larger than 8 MiB is refused.
- **Nonce.** `cca-ratsd` refuses a token whose `eat_nonce` is not the challenge you sent.

Not supported:

- **A private CA over HTTPS.** HTTPS works with certificates that chain to the built-in web roots. There is
  no way to add a private certificate authority, and `SSL_CERT_FILE` is ignored.
- **A path in the base URL.** REGL posts to `/ratsd/chares` on the host and port you give and drops any path
  in the base URL, so a RATSD served under a path prefix, for example behind a reverse proxy, cannot be
  reached.
- **Two CCA reports in one reply.** `cca-ratsd` returns an error instead of choosing between them. Enable
  one CCA plugin in RATSD.

## Examples

```sh
# CCA evidence via RATSD (requires a running RATSD daemon)
NO_PROXY=localhost RATSD_URL=http://localhost:8895 \
  cargo run --example attester -- --attester cca-ratsd --out evidence.cbor

# CCA evidence via RATSD and pretty-print the decoded token
NO_PROXY=localhost RATSD_URL=http://localhost:8895 \
  cargo run --example attester -- --attester cca-ratsd --out evidence.cbor --print

# CCA simulated evidence (no hardware needed) - draft-ffm-rats-cca-token-04 default
# (CBOR tag 907 CMW collection, 2024-profile claims)
cargo run --example attester -- --attester cca-sim --out evidence.cbor

# CCA simulated evidence in the legacy draft-01 framing (CBOR tag 399) -
# the claims must use the 2023 profiles
CCA_CLAIMS_FILE=test-data/cca-claims.json CCA_TOKEN_FORMAT=draft-01 \
  cargo run --example attester -- --attester cca-sim --out legacy-evidence.cbor

# CCA evidence via TSM (requires CCA hardware and root)
sudo cargo run --example tsm -- --out tsm-evidence.cbor
```

> **Note:** `sudo cargo run` can fail with "command not found" if `cargo`
> was installed via rustup, since `~/.cargo/bin` is usually not on root's
> `PATH` under `sudo`. Build as your normal user first, then run the
> compiled binary with `sudo`:
> ```sh
> cargo build --example tsm
> sudo ./target/debug/examples/tsm --out tsm-evidence.cbor
> ```

Set `RUST_LOG=info` to see progress logs from the attester.

The `cca-sim` example reads `CCA_CLAIMS_FILE` (default
`test-data/cca-claims-2024.json`), `CCA_IAK_FILE`, and the optional
`CCA_RAK_FILE`. `CCA_TOKEN_FORMAT=draft-01` selects the legacy draft-01
framing (pair it with 2023-profile claims such as `test-data/cca-claims.json`);
any other value - or unset - uses the draft-ffm-rats-cca-token-04 default.

## Utilities

`regl::attesters::cca::utils` provides CCA evidence encoding, decoding, and pretty-printing:

- `regl::attesters::cca::utils::encode_cca_token_legacy()` - build a legacy CCA token (CBOR tag 399, draft-ffm-rats-cca-token-01 / 2023 profiles) from typed claims and signing keys
- `regl::attesters::cca::utils::encode_cca_token()` - build the default draft-ffm-rats-cca-token-04 CCA token (CBOR tag 907 CMW collection, 2024 profiles) from typed claims and signing keys
- `regl::attesters::cca::utils::CcaTokenFormat` - token framing selector: `Draft03` (default; CBOR tag 907, 2024 profiles) or `Draft01` (legacy; CBOR tag 399, 2023 profiles). The simulated attester emits `Draft03` by default; select `Draft01` via `CcaSimulatedAttester::new_with_format` / `with_keys_and_format`
- `regl::attesters::cca::utils::decode_cca_token()` - decode raw CBOR evidence to typed Rust structs (`CcaToken`, `PlatformClaims`, `RealmClaims`, `SwComponent`); accepts both the CBOR tag 399 collection (draft-ffm-rats-cca-token-01, 2023 profiles) and the CBOR tag 907 CMW collection (draft-ffm-rats-cca-token-04, 2024 profiles)
- `regl::attesters::cca::utils::pretty_print_token()` - decode and serialize a CCA token as indented JSON
- `CcaToken`, `PlatformClaims`, `RealmClaims`, `SwComponent`, `ExtensionDevice`, `TbbRotpkItem` - serde-enabled CCA evidence structs with human-readable field names (the draft-ffm-rats-cca-token-04 / 2024 profile claims - `client-id`, `mec-policy`, realm `instance-id`, extension devices, TBB RoTPK entries, ... - are optional fields, absent for draft-01 tokens). A TBB RoTPK entry carries `name`, `index` and `hash`; the removed `active-array-index` field is no longer accepted. An extension device's `hash-algo-id`, when present, must be `sha-256`, `sha-384` or `sha-512`.

## License

Apache-2.0
