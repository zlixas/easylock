# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Security
- Updated `serde_json` to 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659), `cookie` to 0.18.4
  (RUSTSEC-2026-0594) and `url` to 2.5.9 (RUSTSEC-2026-0592).
- Replaced yanked releases of `serde` (now 1.0.230) and `pin-project-lite` (now 0.2.19).

### Fixed
- The command-line tests no longer fail at random with "Broken pipe" when a command exits before it reads its input.

## [0.3.0] - 2026-11-18

### Performance
- **Curve25519, about 40x faster.** Radix-2^51 field arithmetic, an addition-chain inversion, ref10 point formats, a
  constant-time fixed-base multiply over a precomputed table (verified against a fresh computation by a test) and a
  sliding-window double-scalar multiply for verification. On an Apple M4: X25519 key generation 227 → 5.7 µs, key exchange
  227 → 15.6 µs, Ed25519 sign 388 → 8 µs, verify 894 → 21 µs. In the browser: sign 0.94 → 0.07 ms, verify 1.08 → 0.12 ms.
- **AES-256-GCM without AES hardware, including the website: about 116x faster.** Software AES is now bitsliced (four
  blocks per pass, Boyar–Peralta S-box circuit) and software GHASH uses constant-time 64-bit carry-less multiplication.
  Both remain constant-time. Encrypting 8 MiB in the browser went from 6.3 s to 54 ms.
- **SHA-512 about 3x faster** on ARMv8.2 CPUs (Apple M-series and others) using the SHA-512 instructions: 0.6 → 1.8 GiB/s.
- `easylock hash` and file hashing in the desktop app stream their input: hashing a 1 GiB file needs about 4 MB of memory
  instead of 1 GB.
- Terminal UI: pasting large text is instant (bracketed paste, one redraw per burst of keys instead of one per key).
- Desktop app: file encryption, decryption, hashing and Argon2 run off the main thread, so the window stays responsive,
  and progress updates are limited to about 200 per file instead of one per 8 KiB.
- Website: the WebAssembly engine is preloaded so it downloads in parallel with the page script.

### Added
- Website: installable **PWA** that works fully **offline** (service worker), a strict **Content-Security-Policy**
  (no inline scripts, no third-party requests), and a **Web Worker** that runs Argon2, file encryption and RSA
  key generation off the main thread so the page never freezes.
- Website: a new landing page with a live encrypt-and-hash demo, OS-aware install and desktop downloads,
  animated performance comparison, an `.elk` format diagram, a trust section and an FAQ, all in EN/TR/ES.
  Social preview image and Open Graph tags.
- README (EN/TR/ES): banner, feature grid, per-platform install table with direct downloads, screenshots, FAQ and roadmap.

### Changed
- Website: redesigned as a **macOS-style app**: a window with traffic lights over a wallpaper, a translucent inset sidebar
  with System Settings-style coloured icon tiles, a unified toolbar (back/forward, title and live status), native-looking
  buttons, fields and segmented controls, Spotlight-style search, and **light and dark mode** that follow the system.
- Website: the clipboard dock starts folded and opens on the first result, so it never covers the page.

## [0.2.0] - 2026-09-28

### Security
- **Ed25519 signature forgery with small-order public keys (high).** `verify` accepted the forged signature
  `R = B, S = 1` for *any* message under the identity public key `01 00…00` (and the other small-order points), and this was
  reachable through `POST /v1/ed25519/verify` and `easylock verify`. Verification is now strict (the same semantics as
  `ed25519-dalek::verify_strict`): small-order `A` or `R` and non-canonical `A` or `S` are rejected. Regression tests cover all 8
  small-order points. Thanks to the external review that reported it.
- Server: a failing OS RNG now aborts key generation instead of silently using all-zero randomness.
- Server: Argon2 and PBKDF2 costs are capped (m ≤ 1 GiB, t ≤ 16, p ≤ 16, PBKDF2 ≤ 10⁷ iterations, output ≤ 1 KiB), and the
  permissive CORS policy is gone. Cross-origin browser requests to the local API are now refused unless
  `EASYLOCK_CORS_ORIGIN` names a trusted origin.
- `RsaPrivateKey::decrypt_pkcs1v15` is deprecated, because it is a Bleichenbacher/Marvin padding-oracle hazard. Use OAEP.
- X25519: the new `diffie_hellman_checked` rejects small-order peers. The server and web `x25519` endpoints refuse an
  all-zero shared secret.
- Supply chain: GitHub Actions are pinned to commit SHAs, `curl | sh` has been replaced with checksum-verified installs,
  `.gitignore` now blocks key material, cargo-deny runs in CI, and Dependabot is enabled.

### Quality
- **Project Wycheproof**: 1,485 vectors (AES-GCM, ChaCha20-Poly1305, X25519, Ed25519, HKDF, HMAC-SHA-256/512) pass on
  ARM, x86-64 and the portable build.
- **Fuzzing** with cargo-fuzz: 5 targets (ELK headers, chunk streams, archives, decoders and keys, AEAD round-trip).
  21.7 million local runs found no crashes, and CI runs each target for 60 s.
- Line-coverage reporting in CI (currently ≈75%).

### Performance
- AES-256-GCM is 4.3× faster: 8-block interleaved hardware AES and aggregated GHASH with precomputed H¹…H⁸.
- ChaCha20-Poly1305 is 2.1× faster: 4-way NEON/SSE2 ChaCha20 and 44-bit-limb Poly1305.
- SHA-256 is 6.5× faster using ARMv8 SHA2 / Intel SHA-NI (HMAC, HKDF and PBKDF2 benefit too).
- Argon2id is 3.8× faster at p=4 because lanes run in parallel, and block copies were removed.
- Bulk zeroization runs at memory speed (memset plus an optimization barrier instead of per-byte volatile writes).
- End to end, `lock` on 500 MB now takes 0.10–0.15 s (was 1.41 s) and `unlock` 0.18 s (was 1.31 s).

### Added
- **Encrypted vaults** (`easylock vault init/add/ls/get/cat/rm/passwd/info`): files stay encrypted at rest, names and
  sizes live in an encrypted index, updates are atomic with a process lock, `vault passwd` re-keys instantly, and
  adding files can `--shred` the originals.
- **ELK2 file format**: a random file key held in key slots (a password and/or public keys), with an HMAC over the header.
  See [docs/FILE_FORMAT.md](docs/FILE_FORMAT.md).
- **Public-key file encryption** with a post-quantum X25519 + ML-KEM-768 hybrid: `easylock identity`, `lock -r KEY`
  (multiple recipients allowed), and `unlock` finds your identity automatically. The website has the same features plus a new
  "Key pair" tool. Browser and CLI can open each other's files.
- **Streaming, multi-core engine** (`container::stream`) with a read → encrypt → write pipeline. Memory use is constant
  (1 GB → ~120 MB for a 500 MB file). Encryption is ~4× faster: 0.34 s instead of 1.41 s for 500 MB, excluding the final `fsync`.
- **Folder encryption** with a hardened archive format that rejects path traversal and never overwrites or follows symlinks.
- `lock` accepts several inputs, stdin/stdout pipes and `--shred`. The new `inspect` command shows how a file can be unlocked.
  Outputs are atomic (written to a temp file, `fsync`ed, then renamed) and nothing is overwritten without `--force`.
- Argon2 parameter limits when reading files, so a hostile header can't exhaust memory.
- The desktop app uses the shared engine and can encrypt folders.
- **Terminal UI** (`easylock tui`): nine interactive tools, live hashing and HMAC, clipboard copy, and in-app language switching.
- **Spanish** in every front-end: CLI, TUI, website and desktop app. The CLI accepts `--lang en|tr|es`.
- New CLI commands: `lock` / `unlock` (password-based `.elk` files), `hmac`, `kdf` (with `--verify`), `password`,
  `keygen`, `sign` / `verify`, `info`, `tui`.
- `easylock-core::container`: the shared `.elk` file format and `elk1.` text tokens ([spec](docs/FILE_FORMAT.md)).
- Argon2 **PHC string** helpers `phc_string`, `hash_phc` and `verify_phc`, which interoperate with the reference `argon2` CLI.
- Redesigned website with a home page, a command palette (⌘/Ctrl-K), keyboard shortcuts, a phone layout, *Learn* panels for
  every tool, and new tools: file and message encryption, checksum verifier, HMAC, HKDF, Argon2 verify, X25519 exchange
  demo, JWT inspector, password strength estimator, and a random generator for UUIDs, PINs and passphrases.
- Project docs: architecture guide, file-format spec, security policy, contributing guide, code of conduct, citation file,
  CI workflow, and issue and PR templates. The README is available in EN, TR and ES.

### Changed
- Writers now produce ELK2. ELK1 files still decrypt everywhere.
- The CLI and desktop app get randomness from `getrandom` instead of `/dev/urandom`, in preparation for Windows builds.
- The Argon2 output of the web app, server and desktop app now uses standard PHC Base64 instead of URL-safe Base64.
- The desktop app's `.elk` streaming implementation has been checked against the core implementation.

### Removed
- A test RSA private key (`rsa2048.pem`) that had been committed by mistake. It was a throwaway key and was never used for anything.

## [0.1.0]

### Added
- `easylock-core`: SHA-2, SHA-3/SHAKE/Keccak, BLAKE2b, BLAKE3, HMAC, Poly1305, PBKDF2, HKDF, Argon2id/i/d, AES-256 (with HW
  acceleration), AES-GCM (with HW GHASH), ChaCha20-Poly1305, X25519, Ed25519, RSA (PKCS#1 v1.5, OAEP, keygen), ML-KEM,
  encodings, a constant-time big-integer engine, and a C FFI.
- `easylock-cli` in English and Turkish, `easylock-server` (axum), `easylock-gui` (Tauri v2), `easylock-wasm`, and the
  `easylock-web` dashboard deployed to GitHub Pages.
