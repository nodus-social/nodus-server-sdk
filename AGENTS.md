# AGENTS.md — nodus-server-sdk

Server-side protocol SDK workspace (Rust **edition 2024**). Owns ActivityPub core/client, federation, implementation extensions (`mastodon`, `misskey`, `nodus`), and service auth.

## Key Rules & Invariants

- **Push order**: always push `nodus-server-sdk` **before** `nodus-backend` and `recommender` (downstream CI checks out `server-sdk@main`).
- **Warnings & CI**: `warnings = { level = "deny", priority = -1 }` in `Cargo.toml` and `RUSTFLAGS: -D warnings` in `.github/workflows/ci.yml`.
- **Rust 1.101 lint hygiene**: keep `#[cfg(test)] mod tests` at the **bottom** of source files (`clippy::items_after_test_module`).
- **Version tags only**: pin GitHub Actions and Docker base images to verified latest version tags (never commit hashes or `@sha256:` digests) with `Swatinem/rust-cache`.

## Local Checks

```bash
cargo fmt --all -- --check
RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
```
