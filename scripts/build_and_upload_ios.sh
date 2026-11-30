#!/bin/bash
set -euo pipefail
umask 077

# Hardened macOS release builder & App Store Connect uploader.
# Compatible with macOS /bin/bash 3.2+ (no bash 4+ syntax, no empty-array `${#arr[@]}`
# under `set -u`, and NEVER `set -x`).
#
# Security invariants:
# - Zero stdout/stderr from git, Flutter, Xcode, security, or xcrun altool reaches
#   public CI logs; all child output is captured to a 0600 log inside a 0700 temp dir.
# - Read-only SSH deploy key is overwritten and deleted + unset BEFORE cloning Flutter
#   or executing any pub/Xcode build code.
# - Git tree is verified free of symlinks (120000) and submodules/gitlinks (160000).
# - Flutter SDK is cloned from official GitHub at a pinned tag AND verified against its
#   exact 40-char commit SHA without invoking `flutter --version` tag fetches.
# - Signing uses a throwaway ephemeral Keychain (never login.keychain) with `-x`
#   (non-extractable) and `-T /usr/bin/codesign` (no `-A`), deleted immediately after build.
# - Multi-target manual signing injects each target's provisioning profile strictly into
#   its own verified Release xcconfig (main app and optional WidgetKit extension never
#   share a Release xcconfig) and enumerates all signed bundle IDs in ExportOptions.plist.
# - `flutter pub get` and `flutter build ipa` run inside scrubbed `env -i` environments
#   with an isolated `$WORK/tmp` TMPDIR and zero repository/signing/ASC secrets.
# - Zero GitHub Actions caches and zero GitHub Actions artifacts are ever used.

readonly FLUTTER_REPO_URL="https://github.com/flutter/flutter.git"
# Pinned Flutter 3.47.2 (Dart 3.13.2) official release tag & exact commit SHA.
readonly FLUTTER_PINNED_TAG="3.47.2"
readonly FLUTTER_PINNED_SHA="d3b14c876900e553bc736ca19295fc09e3853e8e"

readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly CLEAN_PATH_BASE="/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin"

# Heavy sky datasets stripped by default when served via authenticated HTTPS gateway.
readonly PROTECTED_SKY_FILES=(
  "milkyway_q0.webp"
  "milkyway_q1.webp"
  "milkyway_q2.webp"
  "milkyway_q3.webp"
  "milkyway_stars.bin"
  "milkyway_stars.bin.gz"
  "stars.bin"
  "stars.bin.gz"
  "constellation_vectors.json"
  "constellation_vectors.json.gz"
)

DRY_RUN=0
for arg in "$@"; do
  case "$arg" in
    --dry-run)
      DRY_RUN=1
      ;;
    *)
      printf '[release] ERROR (init): Unsupported argument.\n' >&2
      exit 2
      ;;
  esac
done

CURRENT_PHASE="init"
NODE_BIN=""
PYTHON_BIN=""
WORK=""
BUILD_TMPDIR=""
PRIVATE_LOG=""
EPHEMERAL_KEYCHAIN=""
INSTALLED_PROFILE_PATH=""
INSTALLED_WIDGET_PROFILE_PATH=""
KEYCHAINS_MODIFIED=0
PREV_KEYCHAINS=()
PREV_KEYCHAINS_COUNT=0

emit() {
  printf '[release] %s\n' "$1"
}

fail() {
  printf '[release] ERROR (%s): %s\n' "$CURRENT_PHASE" "$1" >&2
  exit 1
}

scrub_file() {
  local target="$1"
  if [ -n "$target" ] && [ -f "$target" ] && [ ! -L "$target" ]; then
    local sz
    sz="$(wc -c < "$target" 2>/dev/null | tr -d '[:space:]' || printf '0')"
    if [ -n "$sz" ] && [ "$sz" -gt 0 ] 2>/dev/null; then
      dd if=/dev/zero of="$target" bs=1 count="$sz" conv=notrunc >/dev/null 2>&1 || true
    fi
    rm -f "$target" >/dev/null 2>&1 || true
  fi
}

decode_env_b64_to_file() {
  local env_var_name="$1"
  local dest_path="$2"
  local raw_b64="${!env_var_name:-}"
  if [ -z "$raw_b64" ]; then
    fail "Missing required base64 secret input."
  fi
  env -i \
    PATH="$CLEAN_PATH_BASE" \
    B64_PAYLOAD="$raw_b64" \
    DEST_PATH="$dest_path" \
    "$NODE_BIN" --input-type=module -e '
      import fs from "node:fs";
      const cleaned = (process.env.B64_PAYLOAD || "").replace(/\s+/g, "");
      if (!cleaned || cleaned.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(cleaned)) {
        process.exit(1);
      }
      const buf = Buffer.from(cleaned, "base64");
      if (buf.length === 0) process.exit(1);
      fs.writeFileSync(process.env.DEST_PATH, buf, { mode: 0o600 });
    ' >/dev/null 2>&1 || fail "Failed to decode base64 secret material."
}

sealed_upload_is_configured() {
  [ -n "${SEALED_UPLOAD_URL:-}" ] && [ -n "${SEALED_UPLOAD_BEARER_TOKEN:-}" ]
}

upload_sealed_envelope() {
  local enc_path="$1"
  local kind="$2"
  if ! sealed_upload_is_configured || [ -z "$NODE_BIN" ]; then
    return 2
  fi
  env -i \
    PATH="$CLEAN_PATH_BASE" \
    ENC_PATH="$enc_path" \
    ENVELOPE_KIND="$kind" \
    UPLOAD_URL="$SEALED_UPLOAD_URL" \
    UPLOAD_TOKEN="$SEALED_UPLOAD_BEARER_TOKEN" \
    RUN_ID="${GITHUB_RUN_ID:-local}" \
    RUN_ATTEMPT="${GITHUB_RUN_ATTEMPT:-1}" \
    "$NODE_BIN" --input-type=module -e '
      import fs from "node:fs";
      const url = new URL(process.env.UPLOAD_URL || "");
      if (url.protocol !== "https:") process.exit(2);
      const body = fs.readFileSync(process.env.ENC_PATH);
      const res = await fetch(url, {
        method: "PUT",
        redirect: "error",
        signal: AbortSignal.timeout(60000),
        headers: {
          "Authorization": `Bearer ${process.env.UPLOAD_TOKEN || ""}`,
          "Content-Type": "application/octet-stream",
          "X-Sealed-Kind": process.env.ENVELOPE_KIND || "unknown",
          "X-GitHub-Run-Id": process.env.RUN_ID || "local",
          "X-GitHub-Run-Attempt": process.env.RUN_ATTEMPT || "1",
        },
        body,
      });
      if (!res.ok) process.exit(3);
    ' >/dev/null 2>&1
}

delete_ephemeral_keychain() {
  if [ -n "$EPHEMERAL_KEYCHAIN" ]; then
    security lock-keychain "$EPHEMERAL_KEYCHAIN" >/dev/null 2>&1 || true
    security delete-keychain "$EPHEMERAL_KEYCHAIN" >/dev/null 2>&1 || true
    EPHEMERAL_KEYCHAIN=""
  fi
  if [ "$KEYCHAINS_MODIFIED" -eq 1 ]; then
    if [ "$PREV_KEYCHAINS_COUNT" -gt 0 ]; then
      security list-keychains -d user -s "${PREV_KEYCHAINS[@]}" >/dev/null 2>&1 || true
    fi
    KEYCHAINS_MODIFIED=0
  fi
}

remove_installed_profiles() {
  if [ -n "$INSTALLED_PROFILE_PATH" ]; then
    rm -f "$INSTALLED_PROFILE_PATH" >/dev/null 2>&1 || true
    INSTALLED_PROFILE_PATH=""
  fi
  if [ -n "$INSTALLED_WIDGET_PROFILE_PATH" ]; then
    rm -f "$INSTALLED_WIDGET_PROFILE_PATH" >/dev/null 2>&1 || true
    INSTALLED_WIDGET_PROFILE_PATH=""
  fi
}

inject_manual_signing_xcconfig() {
  local target_xcconfig="$1"
  local team_id="$2"
  local profile_uuid="$3"
  local label="$4"
  if [ -z "$target_xcconfig" ] || [ ! -f "$target_xcconfig" ] || [ -L "$target_xcconfig" ]; then
    fail "Expected target Release xcconfig is missing or invalid ($label)."
  fi
  {
    printf '\n// Ephemeral CI manual release signing overrides (%s)\n' "$label"
    printf 'CODE_SIGN_STYLE = Manual\n'
    printf 'DEVELOPMENT_TEAM = %s\n' "$team_id"
    printf 'CODE_SIGN_IDENTITY = Apple Distribution\n'
    printf 'CODE_SIGN_IDENTITY[sdk=iphoneos*] = Apple Distribution\n'
    printf 'PROVISIONING_PROFILE_SPECIFIER = %s\n' "$profile_uuid"
  } >> "$target_xcconfig"
}

cleanup() {
  local rc=$?
  set +e

  if [ "$rc" -ne 0 ] && [ -n "${DIAGNOSTICS_PUBLIC_KEY_PEM:-}" ] && [ -n "$NODE_BIN" ] && [ -n "$PRIVATE_LOG" ] && [ -f "$PRIVATE_LOG" ]; then
    local sealed_fail="$WORK/failure-diagnostics.enc"
    if env -i \
      PATH="$CLEAN_PATH_BASE" \
      DIAGNOSTICS_PUBLIC_KEY_PEM="$DIAGNOSTICS_PUBLIC_KEY_PEM" \
      "$NODE_BIN" "$SCRIPT_DIR/seal_diagnostics.mjs" \
        --kind failure-log \
        --in "$PRIVATE_LOG" \
        --out "$sealed_fail" >/dev/null 2>&1; then
      if sealed_upload_is_configured; then
        if upload_sealed_envelope "$sealed_fail" "failure-log"; then
          emit "Sealed failure diagnostics uploaded to private endpoint."
        else
          emit "Warning: failed to upload sealed failure diagnostics to private endpoint."
        fi
      else
        emit "Sealed failure diagnostics generated (no private upload endpoint configured)."
      fi
      rm -f "$sealed_fail" >/dev/null 2>&1 || true
    else
      emit "Warning: unable to seal failure diagnostics."
    fi
  fi

  delete_ephemeral_keychain
  remove_installed_profiles

  if [ -n "$WORK" ] && [ -d "$WORK" ]; then
    scrub_file "$WORK/ssh_key"
    scrub_file "$WORK/known_hosts"
    scrub_file "$WORK/cert.p12"
    scrub_file "$WORK/profile.mobileprovision"
    scrub_file "$WORK/profile.plist"
    scrub_file "$WORK/widget_profile.mobileprovision"
    scrub_file "$WORK/widget_profile.plist"
    scrub_file "$WORK/profile_meta.json"
    scrub_file "$WORK/ExportOptions.plist"
    if [ -d "$WORK/private_keys" ]; then
      local pk
      for pk in "$WORK/private_keys"/*.p8; do
        [ -e "$pk" ] && scrub_file "$pk"
      done
    fi
    rm -rf "$WORK" >/dev/null 2>&1 || true
  fi

  unset SOURCE_DEPLOY_KEY SOURCE_KNOWN_HOSTS SOURCE_REPOSITORY \
        APPLE_DIST_CERT_P12_B64 APPLE_DIST_CERT_PASSWORD \
        APPLE_PROVISIONING_PROFILE_B64 APPLE_WIDGET_PROVISIONING_PROFILE_B64 \
        APPLE_BUNDLE_ID APPLE_WIDGET_BUNDLE_ID \
        ASC_API_KEY_P8_B64 ASC_KEY_ID ASC_ISSUER_ID \
        SEALED_UPLOAD_BEARER_TOKEN SEALED_UPLOAD_URL \
        DIAGNOSTICS_PUBLIC_KEY_PEM OVERHEAD_API_BASE

  if [ "$rc" -ne 0 ]; then
    printf '[release] Pipeline failed during phase "%s" (exit %d).\n' "$CURRENT_PHASE" "$rc" >&2
  fi
  exit "$rc"
}
trap cleanup EXIT

# ------------------------------------------------------------------------------
# Phase 0: Pre-flight guards & input validation
# ------------------------------------------------------------------------------
CURRENT_PHASE="preflight"
emit "Phase 0/7: Running pre-flight security and input checks."

if [ "${RUNNER_DEBUG:-0}" = "1" ] || [ "${ACTIONS_STEP_DEBUG:-false}" = "true" ] || [ "${ACTIONS_RUNNER_DEBUG:-false}" = "true" ]; then
  fail "Refusing to run with Actions debug logging enabled."
fi

sha_re='^[0-9a-f]{40}$'
tag_re='^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
ssh_scp_re='^git@[A-Za-z0-9][A-Za-z0-9._-]*:[A-Za-z0-9._/-]+(\.git)?$'
ssh_url_re='^ssh://git@[A-Za-z0-9][A-Za-z0-9._-]*(:[0-9]+)?/[A-Za-z0-9._/-]+(\.git)?$'
team_re='^[A-Z0-9]{10}$'
bundle_re='^[A-Za-z0-9]+(\.[A-Za-z0-9-]+)+$'
https_re='^https://[^[:space:]]+$'
key_id_re='^[A-Za-z0-9]{8,20}$'
issuer_re='^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'

UPLOAD_TO_ASC="${INPUT_UPLOAD_TO_APP_STORE:-false}"
STRIP_SKY="${INPUT_STRIP_PROTECTED_SKY_ASSETS:-true}"
SEAL_SYMBOLS="${INPUT_SEAL_SYMBOLS:-false}"
for bool_val in "$UPLOAD_TO_ASC" "$STRIP_SKY" "$SEAL_SYMBOLS"; do
  if [ "$bool_val" != "true" ] && [ "$bool_val" != "false" ]; then
    fail "Boolean workflow input must be 'true' or 'false'."
  fi
done

if [ "$DRY_RUN" -eq 1 ]; then
  for cmd in git node python3 tar; do
    command -v "$cmd" >/dev/null 2>&1 || fail "Required local tool missing: $cmd"
  done
  NODE_BIN="$(command -v node)"
  PYTHON_BIN="$(command -v python3)"
  env -i PATH="$CLEAN_PATH_BASE" "$NODE_BIN" -e '
    const major = Number.parseInt(process.versions.node.split(".")[0], 10);
    if (!Number.isFinite(major) || major < 20) process.exit(1);
  ' >/dev/null 2>&1 || fail "Node.js 20+ is required."
  [ -f "$SCRIPT_DIR/validate_profile.py" ] || fail "Missing scripts/validate_profile.py."
  [ -f "$SCRIPT_DIR/seal_diagnostics.mjs" ] || fail "Missing scripts/seal_diagnostics.mjs."

  if [ -n "${INPUT_SOURCE_REF:-}" ]; then
    if [[ ! "$INPUT_SOURCE_REF" =~ $sha_re ]] && [[ ! "$INPUT_SOURCE_REF" =~ $tag_re ]]; then
      fail "Invalid source_ref format."
    fi
  fi
  if [ -n "${APPLE_TEAM_ID:-}" ] && [[ ! "$APPLE_TEAM_ID" =~ $team_re ]]; then
    fail "APPLE_TEAM_ID must be a 10-character uppercase alphanumeric Apple Team ID."
  fi
  if [ -n "${APPLE_BUNDLE_ID:-}" ] && [[ ! "$APPLE_BUNDLE_ID" =~ $bundle_re ]]; then
    fail "APPLE_BUNDLE_ID format is invalid."
  fi
  if [ -n "${APPLE_WIDGET_BUNDLE_ID:-}" ]; then
    if [[ ! "$APPLE_WIDGET_BUNDLE_ID" =~ $bundle_re ]]; then
      fail "APPLE_WIDGET_BUNDLE_ID format is invalid."
    fi
    if [ -n "${APPLE_BUNDLE_ID:-}" ]; then
      case "$APPLE_WIDGET_BUNDLE_ID" in
        "${APPLE_BUNDLE_ID}".*) ;;
        *) fail "APPLE_WIDGET_BUNDLE_ID must be prefixed by APPLE_BUNDLE_ID." ;;
      esac
    fi
  fi
  if [ -n "${OVERHEAD_API_BASE:-}" ] && [[ ! "$OVERHEAD_API_BASE" =~ $https_re ]]; then
    fail "OVERHEAD_API_BASE must be an https:// URL without whitespace."
  fi

  emit "[dry-run] Pre-flight guards, helper scripts, and input regex checks passed."
  emit "[dry-run] Plan: Phase 1 (SSH fetch) -> Phase 2 (strip_protected_sky_assets=$STRIP_SKY + integrity_manifest.json) -> Phase 3 (Flutter $FLUTTER_PINNED_TAG @ $FLUTTER_PINNED_SHA) -> Phase 4 (ephemeral keychain + app/widget manual profiles) -> Phase 5 (flutter build ipa --obfuscate --dart-define=USE_NATIVE_OS_CRYPTO=true + IPA asset audit) -> Phase 6 (seal_symbols=$SEAL_SYMBOLS) -> Phase 7 (upload_to_app_store=$UPLOAD_TO_ASC)."
  exit 0
fi

if [ "$(uname -s)" != "Darwin" ]; then
  fail "iOS release pipeline requires a macOS host."
fi

for cmd in git ssh node python3 security xcrun tar; do
  command -v "$cmd" >/dev/null 2>&1 || fail "Required macOS tool missing: $cmd"
done

NODE_BIN="$(command -v node)"
PYTHON_BIN="$(command -v python3)"

env -i PATH="$CLEAN_PATH_BASE" "$NODE_BIN" -e '
  const major = Number.parseInt(process.versions.node.split(".")[0], 10);
  if (!Number.isFinite(major) || major < 20) process.exit(1);
' >/dev/null 2>&1 || fail "Node.js 20+ is required."

if [[ ! "${INPUT_SOURCE_REF:-}" =~ $sha_re ]] && [[ ! "${INPUT_SOURCE_REF:-}" =~ $tag_re ]]; then
  fail "Invalid source_ref format."
fi

for req_var in \
  SOURCE_DEPLOY_KEY \
  SOURCE_KNOWN_HOSTS \
  SOURCE_REPOSITORY \
  APPLE_DIST_CERT_P12_B64 \
  APPLE_DIST_CERT_PASSWORD \
  APPLE_PROVISIONING_PROFILE_B64 \
  APPLE_TEAM_ID \
  APPLE_BUNDLE_ID \
  OVERHEAD_API_BASE; do
  if [ -z "${!req_var:-}" ]; then
    fail "Required secret is unset: $req_var"
  fi
done

HAS_WIDGET_SIGNING=0
if [ -n "${APPLE_WIDGET_PROVISIONING_PROFILE_B64:-}" ] || [ -n "${APPLE_WIDGET_BUNDLE_ID:-}" ]; then
  if [ -z "${APPLE_WIDGET_PROVISIONING_PROFILE_B64:-}" ] || [ -z "${APPLE_WIDGET_BUNDLE_ID:-}" ]; then
    fail "APPLE_WIDGET_PROVISIONING_PROFILE_B64 and APPLE_WIDGET_BUNDLE_ID must both be set when configuring extension signing."
  fi
  HAS_WIDGET_SIGNING=1
fi

if [[ "$SOURCE_REPOSITORY" == *".."* ]] || { [[ ! "$SOURCE_REPOSITORY" =~ $ssh_scp_re ]] && [[ ! "$SOURCE_REPOSITORY" =~ $ssh_url_re ]]; }; then
  fail "SOURCE_REPOSITORY must be a valid SSH Git URL."
fi

if [[ ! "$APPLE_TEAM_ID" =~ $team_re ]]; then
  fail "APPLE_TEAM_ID must be a 10-character uppercase alphanumeric Apple Team ID."
fi

if [[ ! "$APPLE_BUNDLE_ID" =~ $bundle_re ]]; then
  fail "APPLE_BUNDLE_ID format is invalid."
fi

if [ "$HAS_WIDGET_SIGNING" -eq 1 ]; then
  if [[ ! "$APPLE_WIDGET_BUNDLE_ID" =~ $bundle_re ]]; then
    fail "APPLE_WIDGET_BUNDLE_ID format is invalid."
  fi
  case "$APPLE_WIDGET_BUNDLE_ID" in
    "${APPLE_BUNDLE_ID}".*) ;;
    *) fail "APPLE_WIDGET_BUNDLE_ID must be prefixed by APPLE_BUNDLE_ID." ;;
  esac
fi

if [[ ! "$OVERHEAD_API_BASE" =~ $https_re ]]; then
  fail "OVERHEAD_API_BASE must be an https:// URL without whitespace."
fi

if [ "$UPLOAD_TO_ASC" = "true" ]; then
  if [ -z "${ASC_KEY_ID:-}" ] || [[ ! "$ASC_KEY_ID" =~ $key_id_re ]]; then
    fail "ASC_KEY_ID is missing or malformed."
  fi
  if [ -z "${ASC_ISSUER_ID:-}" ] || [[ ! "$ASC_ISSUER_ID" =~ $issuer_re ]]; then
    fail "ASC_ISSUER_ID is missing or malformed."
  fi
  if [ -z "${ASC_API_KEY_P8_B64:-}" ]; then
    fail "ASC_API_KEY_P8_B64 is required when upload_to_app_store is true."
  fi
fi

if [ "$SEAL_SYMBOLS" = "true" ] && [ -z "${DIAGNOSTICS_PUBLIC_KEY_PEM:-}" ]; then
  fail "DIAGNOSTICS_PUBLIC_KEY_PEM is required when seal_symbols is true."
fi

if [ -n "${SEALED_UPLOAD_URL:-}" ] && [ -z "${SEALED_UPLOAD_BEARER_TOKEN:-}" ]; then
  fail "SEALED_UPLOAD_BEARER_TOKEN is required when SEALED_UPLOAD_URL is set."
fi
if [ -z "${SEALED_UPLOAD_URL:-}" ] && [ -n "${SEALED_UPLOAD_BEARER_TOKEN:-}" ]; then
  fail "SEALED_UPLOAD_URL is required when SEALED_UPLOAD_BEARER_TOKEN is set."
fi
if [ -n "${SEALED_UPLOAD_URL:-}" ] && [[ ! "$SEALED_UPLOAD_URL" =~ $https_re ]]; then
  fail "SEALED_UPLOAD_URL must be an https:// URL without whitespace."
fi

BASE_TMP="${RUNNER_TEMP:-/tmp}"
WORK="$(mktemp -d "${BASE_TMP%/}/ios-release-XXXXXXXXXX")"
chmod 700 "$WORK"
work_re='^[A-Za-z0-9_./-]+$'
if [[ ! "$WORK" =~ $work_re ]]; then
  fail "Temporary workspace path contains unsafe characters."
fi
BUILD_TMPDIR="$WORK/tmp"
mkdir -p "$BUILD_TMPDIR"
chmod 700 "$BUILD_TMPDIR"
PRIVATE_LOG="$WORK/private.log"
: > "$PRIVATE_LOG"
chmod 600 "$PRIVATE_LOG"

# ------------------------------------------------------------------------------
# Phase 1: Private source fetch (protocol-locked SSH, immediate key destruction)
# ------------------------------------------------------------------------------
CURRENT_PHASE="fetch-source"
emit "Phase 1/7: Fetching pinned private source commit via read-only deploy key."

SSH_KEY_FILE="$WORK/ssh_key"
KNOWN_HOSTS_FILE="$WORK/known_hosts"
SRC_DIR="$WORK/src"
mkdir -p "$SRC_DIR"
chmod 700 "$SRC_DIR"

printf '%s\n' "$SOURCE_DEPLOY_KEY" | tr -d '\r' > "$SSH_KEY_FILE"
chmod 600 "$SSH_KEY_FILE"
printf '%s\n' "$SOURCE_KNOWN_HOSTS" | tr -d '\r' > "$KNOWN_HOSTS_FILE"
chmod 600 "$KNOWN_HOSTS_FILE"

if [[ "$INPUT_SOURCE_REF" =~ $sha_re ]]; then
  FETCH_SPEC="$INPUT_SOURCE_REF"
else
  FETCH_SPEC="refs/tags/${INPUT_SOURCE_REF}:refs/tags/${INPUT_SOURCE_REF}"
fi

GIT_SSH_CMD="ssh -F /dev/null -i '${SSH_KEY_FILE}' -o IdentitiesOnly=yes -o IdentityAgent=none -o StrictHostKeyChecking=yes -o UserKnownHostsFile='${KNOWN_HOSTS_FILE}' -o GlobalKnownHostsFile=/dev/null -o BatchMode=yes -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -o ForwardAgent=no -o ClearAllForwardings=yes -o ControlMaster=no -o ConnectTimeout=30"

env -i \
  PATH="$CLEAN_PATH_BASE" \
  HOME="$WORK" \
  TMPDIR="$BUILD_TMPDIR" \
  GIT_TERMINAL_PROMPT=0 \
  GIT_CONFIG_NOSYSTEM=1 \
  GIT_CONFIG_GLOBAL=/dev/null \
  GIT_SSH_COMMAND="$GIT_SSH_CMD" \
  GIT_CONFIG_COUNT=6 \
  GIT_CONFIG_KEY_0=protocol.allow \
  GIT_CONFIG_VALUE_0=never \
  GIT_CONFIG_KEY_1=protocol.ssh.allow \
  GIT_CONFIG_VALUE_1=always \
  GIT_CONFIG_KEY_2=core.hooksPath \
  GIT_CONFIG_VALUE_2=/dev/null \
  GIT_CONFIG_KEY_3=submodule.recurse \
  GIT_CONFIG_VALUE_3=false \
  GIT_CONFIG_KEY_4=core.symlinks \
  GIT_CONFIG_VALUE_4=false \
  GIT_CONFIG_KEY_5=transfer.fsckObjects \
  GIT_CONFIG_VALUE_5=true \
  /bin/bash -c '
    set -euo pipefail
    git init -q "$1"
    git -C "$1" fetch --no-tags --depth=1 -- "$2" "$3"
    resolved="$(git -C "$1" rev-parse --verify "FETCH_HEAD^{commit}")"
    printf "%s\n" "$resolved" > "$4"
    git -C "$1" checkout --detach --force FETCH_HEAD
  ' _ "$SRC_DIR" "$SOURCE_REPOSITORY" "$FETCH_SPEC" "$WORK/resolved_sha" >>"$PRIVATE_LOG" 2>&1 \
  || fail "Private source checkout failed."

RESOLVED_SHA="$(tr -d '[:space:]' < "$WORK/resolved_sha")"
rm -f "$WORK/resolved_sha"
if [[ ! "$RESOLVED_SHA" =~ $sha_re ]]; then
  fail "Resolved source commit SHA is invalid."
fi
if [[ "$INPUT_SOURCE_REF" =~ $sha_re ]] && [ "$RESOLVED_SHA" != "$INPUT_SOURCE_REF" ]; then
  fail "Fetched commit SHA did not match requested source_ref."
fi

# Verify committed Git tree contains zero symlinks (120000) or submodules/gitlinks (160000)
# BEFORE deleting .git (since core.symlinks=false materializes 120000 as regular text files).
# Write to a temp file rather than piping into `grep -q` to avoid SIGPIPE + pipefail bypass.
git -C "$SRC_DIR" ls-tree -r HEAD > "$WORK/tree.list" 2>>"$PRIVATE_LOG" \
  || fail "Failed to inspect committed git tree."
if grep -Eq '^(120000|160000) ' "$WORK/tree.list"; then
  rm -f "$WORK/tree.list"
  fail "Refusing source tree containing git symlinks (120000) or submodules (160000)."
fi
rm -f "$WORK/tree.list"

# Destroy all Git metadata and SSH deploy credentials IMMEDIATELY before any build tool runs.
rm -rf "$SRC_DIR/.git"
scrub_file "$SSH_KEY_FILE"
scrub_file "$KNOWN_HOSTS_FILE"
unset SOURCE_DEPLOY_KEY SOURCE_KNOWN_HOSTS SOURCE_REPOSITORY RESOLVED_SHA FETCH_SPEC GIT_SSH_CMD

if [ -n "$(find "$SRC_DIR" -type l -print -quit)" ]; then
  fail "Refusing source tree containing symbolic links."
fi

# ------------------------------------------------------------------------------
# Phase 2: Proprietary sky asset stripping & integrity_manifest.json staging
# ------------------------------------------------------------------------------
CURRENT_PHASE="strip-assets"
if [ "$STRIP_SKY" = "true" ]; then
  emit "Phase 2/7: Generating integrity manifest and stripping protected sky datasets."
  SKY_DIR="$SRC_DIR/assets/sky"
  if [ -d "$SKY_DIR" ]; then
    # Hash protected datasets BEFORE removing them so the bundled integrity_manifest.json
    # matches server-staged assets cleanly for client-side verification & offline fallback.
    env -i \
      PATH="$CLEAN_PATH_BASE" \
      PYTHONDONTWRITEBYTECODE=1 \
      "$PYTHON_BIN" -B - "$SKY_DIR" "${PROTECTED_SKY_FILES[@]}" <<'PY' >>"$PRIVATE_LOG" 2>&1 \
      || fail "Failed to generate sky integrity manifest before stripping."
import datetime
import hashlib
import json
import os
import sys

sky_dir = os.path.abspath(sys.argv[1])
protected_files = set(sys.argv[2:])
manifest_path = os.path.join(sky_dir, "integrity_manifest.json")

targets = []
for name in sorted(protected_files):
    full = os.path.join(sky_dir, name)
    if os.path.isfile(full) and not os.path.islink(full):
        targets.append((name, full))

gaia_dir = os.path.join(sky_dir, "gaia")
if os.path.isdir(gaia_dir):
    for root, dirs, files in os.walk(gaia_dir):
        dirs.sort()
        for fname in sorted(files):
            if fname.startswith("."):
                continue
            full = os.path.join(root, fname)
            if os.path.isfile(full) and not os.path.islink(full):
                rel = os.path.relpath(full, sky_dir).replace(os.sep, "/")
                targets.append((rel, full))

assets = {}
for rel, full in sorted(targets, key=lambda item: item[0]):
    h = hashlib.sha256()
    total = 0
    with open(full, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
            total += len(chunk)
    assets[rel] = {"sha256": h.hexdigest(), "bytes": total}

payload = {
    "version": 1,
    "generatedAt": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "assets": assets,
}
with open(manifest_path, "w", encoding="utf-8") as out:
    json.dump(payload, out, indent=2, sort_keys=False)
    out.write("\n")
PY

    for rel in "${PROTECTED_SKY_FILES[@]}"; do
      rm -f "$SKY_DIR/$rel"
    done
    # Flutter requires directory entries listed in pubspec.yaml (assets/sky/gaia/)
    # to exist on disk, and bundles an empty directory cleanly.
    if [ -d "$SKY_DIR/gaia" ]; then
      rm -rf "$SKY_DIR/gaia"
      mkdir -p "$SKY_DIR/gaia"
    fi
  fi
else
  emit "Phase 2/7: Keeping bundled sky datasets (strip_protected_sky_assets=false)."
fi

# ------------------------------------------------------------------------------
# Phase 3: Pinned Flutter SDK clone & lockfile-enforced dependency resolution
# ------------------------------------------------------------------------------
CURRENT_PHASE="setup-flutter"
emit "Phase 3/7: Cloning pinned Flutter SDK tag and verifying commit SHA."

FLUTTER_DIR="$WORK/flutter"
PUB_CACHE_DIR="$WORK/pub-cache"
mkdir -p "$FLUTTER_DIR" "$PUB_CACHE_DIR"
chmod 700 "$FLUTTER_DIR" "$PUB_CACHE_DIR"

env -i \
  PATH="$CLEAN_PATH_BASE" \
  HOME="$WORK" \
  TMPDIR="$BUILD_TMPDIR" \
  GIT_TERMINAL_PROMPT=0 \
  GIT_CONFIG_NOSYSTEM=1 \
  GIT_CONFIG_GLOBAL=/dev/null \
  GIT_CONFIG_COUNT=5 \
  GIT_CONFIG_KEY_0=protocol.allow \
  GIT_CONFIG_VALUE_0=never \
  GIT_CONFIG_KEY_1=protocol.https.allow \
  GIT_CONFIG_VALUE_1=always \
  GIT_CONFIG_KEY_2=core.hooksPath \
  GIT_CONFIG_VALUE_2=/dev/null \
  GIT_CONFIG_KEY_3=submodule.recurse \
  GIT_CONFIG_VALUE_3=false \
  GIT_CONFIG_KEY_4=transfer.fsckObjects \
  GIT_CONFIG_VALUE_4=true \
  /bin/bash -c '
    set -euo pipefail
    git init -q "$1"
    git -C "$1" remote add origin "$2"
    git -C "$1" fetch --no-tags --depth=1 origin "refs/tags/${3}:refs/tags/${3}"
    git -C "$1" checkout --detach --force FETCH_HEAD
  ' _ "$FLUTTER_DIR" "$FLUTTER_REPO_URL" "$FLUTTER_PINNED_TAG" >>"$PRIVATE_LOG" 2>&1 \
  || fail "Pinned Flutter SDK clone failed."

ACTUAL_FLUTTER_SHA="$(git -C "$FLUTTER_DIR" rev-parse HEAD 2>>"$PRIVATE_LOG")"
if [ "$ACTUAL_FLUTTER_SHA" != "$FLUTTER_PINNED_SHA" ]; then
  fail "Flutter SDK commit SHA verification failed."
fi

FLUTTER_BUILD_ENV=(
  "PATH=${FLUTTER_DIR}/bin:${CLEAN_PATH_BASE}"
  "HOME=${HOME}"
  "TMPDIR=${BUILD_TMPDIR}"
  "USER=${USER:-runner}"
  "LANG=en_US.UTF-8"
  "LC_ALL=en_US.UTF-8"
  "PUB_CACHE=${PUB_CACHE_DIR}"
  "CI=true"
  "FLUTTER_SUPPRESS_ANALYTICS=true"
  "DART_SUPPRESS_ANALYTICS=true"
)
if [ -n "${DEVELOPER_DIR:-}" ]; then
  FLUTTER_BUILD_ENV+=("DEVELOPER_DIR=${DEVELOPER_DIR}")
fi

# Bootstrap directly via precache (intentionally omit `flutter --version` which
# invokes an unpinned `git fetch --tags -f` against upstream Flutter).
env -i "${FLUTTER_BUILD_ENV[@]}" \
  flutter --suppress-analytics precache --ios >>"$PRIVATE_LOG" 2>&1 \
  || fail "Flutter iOS precache failed."

env -i "${FLUTTER_BUILD_ENV[@]}" \
  /bin/bash -c 'cd "$1" && flutter --suppress-analytics pub get --enforce-lockfile' _ "$SRC_DIR" >>"$PRIVATE_LOG" 2>&1 \
  || fail "Lockfile-enforced flutter pub get failed."

# ------------------------------------------------------------------------------
# Phase 4: Ephemeral macOS Keychain, provisioning profile(s) & ExportOptions.plist
# ------------------------------------------------------------------------------
CURRENT_PHASE="setup-signing"
emit "Phase 4/7: Configuring ephemeral macOS Keychain and manual signing profiles."

CERT_P12="$WORK/cert.p12"
PROFILE_FILE="$WORK/profile.mobileprovision"
PROFILE_PLIST="$WORK/profile.plist"
WIDGET_PROFILE_FILE="$WORK/widget_profile.mobileprovision"
WIDGET_PROFILE_PLIST="$WORK/widget_profile.plist"
EXPORT_OPTIONS_PLIST="$WORK/ExportOptions.plist"
PROFILE_META_JSON="$WORK/profile_meta.json"

decode_env_b64_to_file "APPLE_DIST_CERT_P12_B64" "$CERT_P12"
decode_env_b64_to_file "APPLE_PROVISIONING_PROFILE_B64" "$PROFILE_FILE"

security cms -D -i "$PROFILE_FILE" > "$PROFILE_PLIST" 2>>"$PRIVATE_LOG" \
  || fail "Failed to decode app provisioning profile CMS signature."

VALIDATE_ARGS=(
  "--profile-plist" "$PROFILE_PLIST"
  "--pbxproj" "$SRC_DIR/ios/Runner.xcodeproj/project.pbxproj"
  "--export-plist" "$EXPORT_OPTIONS_PLIST"
  "--meta-out" "$PROFILE_META_JSON"
  "--team-id" "$APPLE_TEAM_ID"
  "--bundle-id" "$APPLE_BUNDLE_ID"
)

if [ "$HAS_WIDGET_SIGNING" -eq 1 ]; then
  decode_env_b64_to_file "APPLE_WIDGET_PROVISIONING_PROFILE_B64" "$WIDGET_PROFILE_FILE"
  security cms -D -i "$WIDGET_PROFILE_FILE" > "$WIDGET_PROFILE_PLIST" 2>>"$PRIVATE_LOG" \
    || fail "Failed to decode widget extension provisioning profile CMS signature."
  VALIDATE_ARGS+=(
    "--widget-profile-plist" "$WIDGET_PROFILE_PLIST"
    "--widget-bundle-id" "$APPLE_WIDGET_BUNDLE_ID"
  )
fi

env -i \
  PATH="$CLEAN_PATH_BASE" \
  PYTHONDONTWRITEBYTECODE=1 \
  "$PYTHON_BIN" -B "$SCRIPT_DIR/validate_profile.py" "${VALIDATE_ARGS[@]}" >>"$PRIVATE_LOG" 2>&1 \
  || fail "Provisioning profile validation failed (team, bundle ID, App Group, expiry, profile type, or project mismatch)."

PROFILE_UUID="$(env -i PATH="$CLEAN_PATH_BASE" META_PATH="$PROFILE_META_JSON" "$NODE_BIN" --input-type=module -e 'import fs from "node:fs"; process.stdout.write(JSON.parse(fs.readFileSync(process.env.META_PATH, "utf8")).uuid || "");')"
WIDGET_PROFILE_UUID="$(env -i PATH="$CLEAN_PATH_BASE" META_PATH="$PROFILE_META_JSON" "$NODE_BIN" --input-type=module -e 'import fs from "node:fs"; process.stdout.write(JSON.parse(fs.readFileSync(process.env.META_PATH, "utf8")).widget_uuid || "");')"
APP_RELEASE_XCCONFIG_REL="$(env -i PATH="$CLEAN_PATH_BASE" META_PATH="$PROFILE_META_JSON" "$NODE_BIN" --input-type=module -e 'import fs from "node:fs"; process.stdout.write(JSON.parse(fs.readFileSync(process.env.META_PATH, "utf8")).app_release_xcconfig || "Flutter/Release.xcconfig");')"
WIDGET_RELEASE_XCCONFIG_REL="$(env -i PATH="$CLEAN_PATH_BASE" META_PATH="$PROFILE_META_JSON" "$NODE_BIN" --input-type=module -e 'import fs from "node:fs"; process.stdout.write(JSON.parse(fs.readFileSync(process.env.META_PATH, "utf8")).widget_release_xcconfig || "");')"

if [ -z "$PROFILE_UUID" ]; then
  fail "Missing validated app profile UUID."
fi
printf '::add-mask::%s\n' "$PROFILE_UUID"
if [ -n "$WIDGET_PROFILE_UUID" ]; then
  printf '::add-mask::%s\n' "$WIDGET_PROFILE_UUID"
fi

# Create throwaway ephemeral Keychain (never modifies login.keychain).
KC_PASS="$(env -i PATH="$CLEAN_PATH_BASE" "$NODE_BIN" --input-type=module -e 'import crypto from "node:crypto"; process.stdout.write(crypto.randomBytes(32).toString("hex"));')"
printf '::add-mask::%s\n' "$KC_PASS"
EPHEMERAL_KEYCHAIN="$WORK/signing.keychain-db"

while IFS= read -r kc_line; do
  kc_trimmed="$(printf '%s' "$kc_line" | sed -e 's/^[[:space:]]*"//' -e 's/"[[:space:]]*$//')"
  if [ -n "$kc_trimmed" ]; then
    PREV_KEYCHAINS+=("$kc_trimmed")
    PREV_KEYCHAINS_COUNT=$((PREV_KEYCHAINS_COUNT + 1))
  fi
done < <(security list-keychains -d user 2>>"$PRIVATE_LOG")

security create-keychain -p "$KC_PASS" "$EPHEMERAL_KEYCHAIN" >>"$PRIVATE_LOG" 2>&1 \
  || fail "Failed to create ephemeral keychain."
security set-keychain-settings -lut 21600 "$EPHEMERAL_KEYCHAIN" >>"$PRIVATE_LOG" 2>&1 \
  || fail "Failed to configure ephemeral keychain settings."
security unlock-keychain -p "$KC_PASS" "$EPHEMERAL_KEYCHAIN" >>"$PRIVATE_LOG" 2>&1 \
  || fail "Failed to unlock ephemeral keychain."

security list-keychains -d user -s "$EPHEMERAL_KEYCHAIN" ${PREV_KEYCHAINS[@]+"${PREV_KEYCHAINS[@]}"} >>"$PRIVATE_LOG" 2>&1 \
  || fail "Failed to add ephemeral keychain to search list."
KEYCHAINS_MODIFIED=1

# Import PKCS#12 non-extractable (-x) and restricted solely to /usr/bin/codesign (no -A).
security import "$CERT_P12" \
  -k "$EPHEMERAL_KEYCHAIN" \
  -f pkcs12 \
  -P "$APPLE_DIST_CERT_PASSWORD" \
  -x \
  -T /usr/bin/codesign >>"$PRIVATE_LOG" 2>&1 \
  || fail "Failed to import Apple Distribution certificate."

security set-key-partition-list \
  -S apple-tool:,apple:,codesign: \
  -s -k "$KC_PASS" \
  "$EPHEMERAL_KEYCHAIN" >>"$PRIVATE_LOG" 2>&1 \
  || fail "Failed to configure ephemeral keychain partition list."

PROFILES_DIR="$HOME/Library/MobileDevice/Provisioning Profiles"
mkdir -p "$PROFILES_DIR"
INSTALLED_PROFILE_PATH="${PROFILES_DIR}/${PROFILE_UUID}.mobileprovision"
cp "$PROFILE_FILE" "$INSTALLED_PROFILE_PATH"
chmod 600 "$INSTALLED_PROFILE_PATH"

if [ "$HAS_WIDGET_SIGNING" -eq 1 ]; then
  if [ -z "$WIDGET_PROFILE_UUID" ] || [ -z "$WIDGET_RELEASE_XCCONFIG_REL" ]; then
    fail "Missing validated widget extension signing metadata."
  fi
  if [ "$WIDGET_RELEASE_XCCONFIG_REL" = "$APP_RELEASE_XCCONFIG_REL" ]; then
    fail "Widget extension and App targets cannot share the same Release xcconfig."
  fi
  INSTALLED_WIDGET_PROFILE_PATH="${PROFILES_DIR}/${WIDGET_PROFILE_UUID}.mobileprovision"
  cp "$WIDGET_PROFILE_FILE" "$INSTALLED_WIDGET_PROFILE_PATH"
  chmod 600 "$INSTALLED_WIDGET_PROFILE_PATH"
fi

# Inject manual Archive signing overrides strictly into each target's own Release xcconfig
# so the extension target never inherits the main app's PROVISIONING_PROFILE_SPECIFIER.
inject_manual_signing_xcconfig \
  "$SRC_DIR/ios/$APP_RELEASE_XCCONFIG_REL" \
  "$APPLE_TEAM_ID" \
  "$PROFILE_UUID" \
  "app"

if [ "$HAS_WIDGET_SIGNING" -eq 1 ]; then
  inject_manual_signing_xcconfig \
    "$SRC_DIR/ios/$WIDGET_RELEASE_XCCONFIG_REL" \
    "$APPLE_TEAM_ID" \
    "$WIDGET_PROFILE_UUID" \
    "widget-extension"
fi

# Destroy raw certificate & profile secrets before invoking Flutter/Xcode build.
scrub_file "$CERT_P12"
scrub_file "$PROFILE_FILE"
scrub_file "$PROFILE_PLIST"
scrub_file "$WIDGET_PROFILE_FILE"
scrub_file "$WIDGET_PROFILE_PLIST"
scrub_file "$PROFILE_META_JSON"
unset APPLE_DIST_CERT_P12_B64 APPLE_DIST_CERT_PASSWORD \
      APPLE_PROVISIONING_PROFILE_B64 APPLE_WIDGET_PROVISIONING_PROFILE_B64 \
      APPLE_BUNDLE_ID APPLE_WIDGET_BUNDLE_ID \
      KC_PASS PROFILE_UUID WIDGET_PROFILE_UUID

# ------------------------------------------------------------------------------
# Phase 5: Hardened obfuscated Flutter iOS .ipa build (scrubbed env -i)
# ------------------------------------------------------------------------------
CURRENT_PHASE="build-ipa"
emit "Phase 5/7: Building obfuscated release .ipa with OS CryptoKit and split debug symbols."

SYMBOLS_DIR="$WORK/symbols"
mkdir -p "$SYMBOLS_DIR"
chmod 700 "$SYMBOLS_DIR"

env -i "${FLUTTER_BUILD_ENV[@]}" \
  /bin/bash -c '
    set -euo pipefail
    cd "$1"
    flutter --suppress-analytics build ipa \
      --release \
      --obfuscate \
      --split-debug-info="$2" \
      --dart-define="OVERHEAD_API_BASE=$3" \
      --dart-define=USE_NATIVE_OS_CRYPTO=true \
      --export-options-plist="$4"
  ' _ "$SRC_DIR" "$SYMBOLS_DIR" "$OVERHEAD_API_BASE" "$EXPORT_OPTIONS_PLIST" >>"$PRIVATE_LOG" 2>&1 \
  || fail "Flutter IPA release build failed."

# Tear down signing keychain and provisioning profiles immediately once .ipa is signed.
delete_ephemeral_keychain
remove_installed_profiles
rm -f "$EXPORT_OPTIONS_PLIST"

IPA_COUNT=0
IPA_PATH=""
for candidate in "$SRC_DIR"/build/ios/ipa/*.ipa; do
  if [ -f "$candidate" ]; then
    IPA_COUNT=$((IPA_COUNT + 1))
    IPA_PATH="$candidate"
  fi
done
if [ "$IPA_COUNT" -ne 1 ] || [ -z "$IPA_PATH" ]; then
  fail "Expected exactly one signed .ipa output."
fi
if [ ! -s "$IPA_PATH" ]; then
  fail "Generated .ipa file is empty."
fi

if [ "$STRIP_SKY" = "true" ]; then
  env -i \
    PATH="$CLEAN_PATH_BASE" \
    PYTHONDONTWRITEBYTECODE=1 \
    "$PYTHON_BIN" -B - "$IPA_PATH" "${PROTECTED_SKY_FILES[@]}" <<'PY' >>"$PRIVATE_LOG" 2>&1 \
    || fail "Signed .ipa failed post-build protected sky dataset audit."
import sys
import zipfile

ipa_path = sys.argv[1]
protected = set(sys.argv[2:])
marker = "/App.framework/flutter_assets/assets/sky/"

found_manifest = False
leaked = []
with zipfile.ZipFile(ipa_path, "r") as zf:
    for name in zf.namelist():
        idx = name.find(marker)
        if idx == -1:
            continue
        rel = name[idx + len(marker):]
        if not rel or rel.endswith("/"):
            continue
        if rel == "integrity_manifest.json":
            found_manifest = True
        elif rel in protected or rel.startswith("gaia/"):
            leaked.append(rel)

if leaked:
    sys.stderr.write(f"Leaked protected sky assets in IPA: {leaked}\n")
    sys.exit(1)
if not found_manifest:
    sys.stderr.write("Missing integrity_manifest.json inside IPA flutter_assets/assets/sky/\n")
    sys.exit(1)
PY
fi

# ------------------------------------------------------------------------------
# Phase 6: Optional offline-key sealing of split Dart debug symbols
# ------------------------------------------------------------------------------
CURRENT_PHASE="seal-symbols"
if [ "$SEAL_SYMBOLS" = "true" ]; then
  emit "Phase 6/7: Sealing split Dart debug symbols with offline RSA public key."
  SYMBOLS_TAR="$WORK/symbols.tar.gz"
  SYMBOLS_ENC="$WORK/symbols.enc"
  tar -czf "$SYMBOLS_TAR" -C "$SYMBOLS_DIR" . >>"$PRIVATE_LOG" 2>&1 \
    || fail "Failed to archive split debug symbols."
  chmod 600 "$SYMBOLS_TAR"

  env -i \
    PATH="$CLEAN_PATH_BASE" \
    DIAGNOSTICS_PUBLIC_KEY_PEM="$DIAGNOSTICS_PUBLIC_KEY_PEM" \
    "$NODE_BIN" "$SCRIPT_DIR/seal_diagnostics.mjs" \
      --kind dart-symbols \
      --in "$SYMBOLS_TAR" \
      --out "$SYMBOLS_ENC" >>"$PRIVATE_LOG" 2>&1 \
    || fail "Failed to seal split debug symbols."

  rm -f "$SYMBOLS_TAR"
  rm -rf "$SYMBOLS_DIR"

  if sealed_upload_is_configured; then
    upload_sealed_envelope "$SYMBOLS_ENC" "dart-symbols" \
      || fail "Failed to upload sealed Dart debug symbols to private endpoint."
    emit "Sealed Dart debug symbols uploaded to private endpoint."
  else
    emit "Sealed Dart debug symbols generated (no private upload endpoint configured)."
  fi
  rm -f "$SYMBOLS_ENC"
else
  emit "Phase 6/7: Discarding split debug symbols (seal_symbols=false)."
  rm -rf "$SYMBOLS_DIR"
fi

# ------------------------------------------------------------------------------
# Phase 7: Optional direct App Store Connect upload via xcrun altool
# ------------------------------------------------------------------------------
CURRENT_PHASE="upload-asc"
if [ "$UPLOAD_TO_ASC" = "true" ]; then
  emit "Phase 7/7: Uploading signed .ipa directly to App Store Connect."
  ASC_KEYS_DIR="$WORK/private_keys"
  mkdir -p "$ASC_KEYS_DIR"
  chmod 700 "$ASC_KEYS_DIR"
  ASC_P8_FILE="${ASC_KEYS_DIR}/AuthKey_${ASC_KEY_ID}.p8"

  decode_env_b64_to_file "ASC_API_KEY_P8_B64" "$ASC_P8_FILE"
  unset ASC_API_KEY_P8_B64

  ALTOOL_ENV=(
    "PATH=${CLEAN_PATH_BASE}"
    "HOME=${HOME}"
    "TMPDIR=${BUILD_TMPDIR}"
    "USER=${USER:-runner}"
    "LANG=en_US.UTF-8"
    "LC_ALL=en_US.UTF-8"
    "API_PRIVATE_KEYS_DIR=${ASC_KEYS_DIR}"
  )
  if [ -n "${DEVELOPER_DIR:-}" ]; then
    ALTOOL_ENV+=("DEVELOPER_DIR=${DEVELOPER_DIR}")
  fi

  env -i "${ALTOOL_ENV[@]}" \
    xcrun altool --upload-app \
      --type ios \
      --file "$IPA_PATH" \
      --apiKey "$ASC_KEY_ID" \
      --apiIssuer "$ASC_ISSUER_ID" >>"$PRIVATE_LOG" 2>&1 \
    || fail "App Store Connect upload failed."

  scrub_file "$ASC_P8_FILE"
  unset ASC_KEY_ID ASC_ISSUER_ID
  rm -f "$IPA_PATH"
  emit "Signed .ipa uploaded directly to App Store Connect."
else
  emit "Phase 7/7: Dry-run signed build succeeded (upload_to_app_store=false)."
  rm -f "$IPA_PATH"
fi

CURRENT_PHASE="complete"
emit "Sealed iOS release pipeline completed cleanly."
