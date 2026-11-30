# GlintAir iOS Release Pipeline (Hardened Public-Safe Template)

Self-contained, zero-leak GitHub Actions workflow and macOS signing/upload scripts for building obfuscated Flutter iOS `.ipa` releases (including embedded WidgetKit / Live Activities extensions) and uploading directly to App Store Connect without exposing private source code, signing keys, crash symbols, or build logs.

## Security Architecture

- **Manual trigger only (`workflow_dispatch` on `refs/heads/main`)**: Zero `pull_request`, `pull_request_target`, `push`, `tag`, `issue_comment`, `workflow_run`, or `schedule` triggers.
- **Zero GitHub Actions storage**: No `actions/cache` and no `actions/upload-artifact` anywhere (prevents fork cache leakage, cache poisoning, and public artifact exposure).
- **Protected Environment isolation**: All secrets live strictly inside a single `app-store-release` GitHub Environment restricted to `main` with **Required Reviewers** enabled. Zero repository-level secrets.
- **Debug-mode fail-fast guard**: Pre-flight guard refuses to execute before any step receives secrets if `RUNNER_DEBUG`, `ACTIONS_STEP_DEBUG`, or `ACTIONS_RUNNER_DEBUG` is enabled.
- **SHA-pinned tooling**: All GitHub Actions are pinned to immutable 40-character commit SHAs (`persist-credentials: false`, `package-manager-cache: false`), and the official Flutter SDK is cloned at its pinned tag (`3.47.2`) and verified against its exact 40-character commit SHA (`d3b14c876900e553bc736ca19295fc09e3853e8e`, Dart 3.13.2).
- **Zero-stdout subprocess isolation**: All `git`, `flutter`, `xcodebuild`, `security`, and `xcrun altool` output is redirected into a `0600` temp log inside a `0700` `$RUNNER_TEMP` directory. Public Actions logs receive only fixed phase markers.
- **Strict secret lifecycle & `env -i` compartmentalization**:
  - Read-only SSH deploy key is overwritten, deleted, and `unset` immediately after checkout (and after verifying zero git `120000` symlinks or `160000` submodules), before Flutter clone or `flutter pub get --enforce-lockfile`.
  - Apple Distribution certificate is imported non-extractably (`-x`) into a throwaway ephemeral macOS Keychain (never `login.keychain`) restricted solely to `/usr/bin/codesign`, and deleted immediately after `.ipa` signing and in an `EXIT` trap.
  - Multi-target manual signing validates both the main app and WidgetKit extension `.mobileprovision` profiles (Team ID, App Store distribution type, expiration, distinct UUIDs, matching App Groups entitlements, and distinct per-target Release `.xcconfig` files) and scrubs both installed profiles immediately after `.ipa` signing and in an `EXIT` trap.
  - `flutter pub get` and `flutter build ipa` run inside scrubbed `env -i` subshells with an isolated `TMPDIR`, `--dart-define=USE_NATIVE_OS_CRYPTO=true`, and zero repository, signing, or App Store Connect secrets.
  - Protected sky datasets are stripped by default (`strip_protected_sky_assets: true`), with `integrity_manifest.json` generated prior to stripping and a post-build `.ipa` audit verifying zero protected datasets leaked into the signed archive.
  - App Store Connect secrets (`ASC_*`) are omitted from dry-run workflows (`upload_to_app_store=false`); when uploading, the `.p8` key is decoded only after the build completes and immediately overwritten and deleted after upload.
- **Offline-key sealed diagnostics & symbols**: Failure logs and optional split Dart debug symbols are encrypted on the runner using only an RSA public key (`>= 3072`-bit `RSA-OAEP-SHA256` + ephemeral `AES-256-GCM` with AAD binding version and payload kind). Ciphertext is uploaded only to an operator-controlled HTTPS endpoint when configured, never to GitHub.

## Repository Settings Required (Public Repo Deployment)

1. Protect `main` (require pull requests or restrict pushes to repository owner; disable force pushes).
2. Disable GitHub Actions on pull requests from forks (or require maintainer approval for all outside collaborators).
3. Never set `ACTIONS_STEP_DEBUG` or `ACTIONS_RUNNER_DEBUG` on the repository, and never re-run jobs with "Enable debug logging".
4. Create a single GitHub Environment named `app-store-release`:
   - Deployment branches: **Selected branches -> `main` only**.
   - **Required reviewers**: Add the release maintainer(s).
5. Add all secrets below strictly to the `app-store-release` Environment (zero repository-level secrets).

## Required Environment Secrets (`app-store-release`)

Configure each secret individually (never pack multiple secrets into a JSON blob) so GitHub Actions masks every value natively:

| Secret Name | Purpose |
| :--- | :--- |
| `SOURCE_DEPLOY_KEY` | Dedicated **read-only** Ed25519 SSH deploy key for the private app repository |
| `SOURCE_KNOWN_HOSTS` | Pinned SSH host key(s) for the Git host (`StrictHostKeyChecking=yes`) |
| `SOURCE_REPOSITORY` | Private repository SSH URL (`git@github.com:<owner>/<repo>.git`) |
| `APPLE_DIST_CERT_P12_B64` | Base64-encoded Apple Distribution certificate (`.p12`) |
| `APPLE_DIST_CERT_PASSWORD` | Password protecting the `.p12` bundle |
| `APPLE_PROVISIONING_PROFILE_B64` | Base64-encoded App Store distribution `.mobileprovision` profile for the main app target |
| `APPLE_WIDGET_PROVISIONING_PROFILE_B64` | Base64-encoded App Store distribution `.mobileprovision` profile for the WidgetKit extension target |
| `APPLE_TEAM_ID` | 10-character Apple Developer Team ID |
| `APPLE_BUNDLE_ID` | Main app bundle identifier (e.g. `com.example.app`, validated against profile and Xcode project) |
| `APPLE_WIDGET_BUNDLE_ID` | WidgetKit extension bundle identifier (e.g. `com.example.app.widgets`, validated against extension profile, shared App Group, and Xcode project) |
| `ASC_KEY_ID` | App Store Connect API Key ID (required when `upload_to_app_store=true`) |
| `ASC_ISSUER_ID` | App Store Connect API Issuer UUID (required when `upload_to_app_store=true`) |
| `ASC_API_KEY_P8_B64` | Base64-encoded App Store Connect `.p8` private key (required when `upload_to_app_store=true`) |
| `OVERHEAD_API_BASE` | Production HTTPS gateway base URL passed via `--dart-define=OVERHEAD_API_BASE=...` |

### Optional Environment Secrets (Sealed Failure Logs & Split Dart Symbols)

| Secret Name | Purpose |
| :--- | :--- |
| `DIAGNOSTICS_PUBLIC_KEY_PEM` | Offline RSA public key PEM (`>= 3072`-bit modulus) for sealing logs/symbols |
| `SEALED_UPLOAD_URL` | Private write-only HTTPS `PUT` endpoint for ciphertext `.enc` envelopes (`Authorization: Bearer <token>`, `Content-Type: application/octet-stream`, `X-Sealed-Kind`, `X-GitHub-Run-Id`, `X-GitHub-Run-Attempt`) |
| `SEALED_UPLOAD_BEARER_TOKEN` | Scoped write-only bearer token for `SEALED_UPLOAD_URL` |

## Public Run-Metadata Note

On a public GitHub repository, `workflow_dispatch` input values (including `source_ref`) are displayed in the Actions run header. Prefer semantic release tags (e.g. `v1.0.0`) or opaque 40-character commit SHAs, and never pass descriptive internal branch names.

## Local Self-Test & Offline Unsealing

Run the zero-dependency cryptographic, provisioning-profile, and dry-run checks locally (Node.js 20+ & Python 3.9+):

```bash
node --test scripts/seal_diagnostics.test.mjs
python3 -B -m unittest scripts/validate_profile_test.py
/bin/bash -n scripts/build_and_upload_ios.sh
/bin/bash scripts/build_and_upload_ios.sh --dry-run
```

Decrypt a sealed failure log or split debug symbol archive locally using your offline RSA private key:

```bash
node scripts/unseal_diagnostics.mjs \
  --in failure-diagnostics.enc \
  --key /path/to/offline-diagnostics-private.pem \
  --out ./failure.log \
  --expected-kind failure-log
```
