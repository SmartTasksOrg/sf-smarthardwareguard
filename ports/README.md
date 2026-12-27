# Ports

Python (`src/sf_smarthardwareguard`) is the reference. Each port reproduces the shared conformance vectors
(`conformance/vectors.tsv`, generated from the real implementation) **byte-exact** — SHA-256, HMAC-SHA256,
the blinded commitment, and the full attestation verdict (all six reasons).

Verified languages (16/16 vectors each): **python, node, go, java, php, ruby, c, cpp, rust**.
The stdlib-crypto ports (node/go/java/php/ruby) use each platform's hash/HMAC; the systems ports
(c/cpp/rust) embed a compact SHA-256 + HMAC-SHA256 (`ports/c/sha256.h`, and an in-file core in Rust)
so they build with just a compiler and no external dependency. `bash run.sh` builds and runs every
port present; `csharp` follows the same TSV contract and is checked in CI where .NET is available.

Each port covers the security-critical core — SHA-256, HMAC-SHA256, the blinded commitment, and the
full attestation verdict (all six reasons). Full token/evidence JSON-canonical signing stays in the
Python reference.
