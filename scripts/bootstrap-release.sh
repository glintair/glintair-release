#!/usr/bin/env bash
# Hardened lite release bootstrap script (macOS bash 3.2+ and Linux bash compatible).
#
# Public-Repo Safety Invariant:
# - Contains ZERO hardcoded private repository slugs, bundle IDs, domains, or secrets.
# - All release library and source coordinates come strictly from GitHub Actions vars/secrets:
#     RELEASE_LIB_REPO       (SSH Git URL of private release CLI repo)
#     RELEASE_LIB_REF        (tag or commit SHA to fetch)
#     RELEASE_LIB_SHA        (pinned 40-hex commit SHA verified after fetch)
#     RELEASE_LIB_DEPLOY_KEY (read-only SSH deploy key for RELEASE_LIB_REPO)
#     RELEASE_LIB_KNOWN_HOSTS (pinned SSH host keys; falls back to SOURCE_KNOWN_HOSTS)
#     SOURCE_REPO            (SSH Git URL of private product source repo; optional with --no-source)
#     SOURCE_DEPLOY_KEY      (read-only SSH deploy key for SOURCE_REPO; optional with --no-source)
#     SOURCE_KNOWN_HOSTS     (pinned SSH host keys for SOURCE_REPO)
#
# Usage:
#   bootstrap-release.sh [--dry-run] [--no-source] -- <omnisolo-release args...>
set -euo pipefail
umask 077

if [ "${RUNNER_DEBUG:-0}" = "1" ] || [ "${ACTIONS_STEP_DEBUG:-false}" = "true" ] || [ "${ACTIONS_RUNNER_DEBUG:-false}" = "true" ]; then
  echo "[bootstrap] ERROR: Debug logging is not allowed." >&2
  exit 1
fi

DRY_RUN=0
REQUIRE_SOURCE=1
CLI_ARGS=()

while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --no-source)
      REQUIRE_SOURCE=0
      shift
      ;;
    --)
      shift
      while [ $# -gt 0 ]; do
        CLI_ARGS+=("$1")
        shift
      done
      ;;
    *)
      CLI_ARGS+=("$1")
      shift
      ;;
  esac
done

sha_re='^[0-9a-f]{40}$'
ref_re='^(v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?|[0-9a-f]{40}|[A-Za-z0-9][A-Za-z0-9._/-]{0,127})$'
ssh_scp_re='^git@[A-Za-z0-9][A-Za-z0-9._-]*:[A-Za-z0-9._/-]+(\.git)?$'
ssh_url_re='^ssh://git@[A-Za-z0-9][A-Za-z0-9._-]*(:[0-9]+)?/[A-Za-z0-9._/-]+(\.git)?$'
work_re='^[A-Za-z0-9_./-]+$'

validate_ssh_url() {
  local val="$1"
  local label="$2"
  if [ -z "$val" ]; then
    echo "[bootstrap] ERROR: Missing required variable ${label}." >&2
    exit 1
  fi
  if [[ "$val" == *".."* ]] || { [[ ! "$val" =~ $ssh_scp_re ]] && [[ ! "$val" =~ $ssh_url_re ]]; }; then
    echo "[bootstrap] ERROR: Invalid SSH Git URL in ${label}." >&2
    exit 1
  fi
}

# Support legacy SOURCE_REPOSITORY alias when SOURCE_REPO is unset.
if [ -z "${SOURCE_REPO:-}" ] && [ -n "${SOURCE_REPOSITORY:-}" ]; then
  export SOURCE_REPO="$SOURCE_REPOSITORY"
fi

KNOWN_HOSTS_LIB="${RELEASE_LIB_KNOWN_HOSTS:-${SOURCE_KNOWN_HOSTS:-}}"

if [ "$DRY_RUN" -eq 1 ]; then
  for cmd in git ssh cargo; do
    command -v "$cmd" >/dev/null 2>&1 || { echo "[bootstrap] ERROR: Missing required tool: $cmd" >&2; exit 1; }
  done
  if [ -n "${RELEASE_LIB_REPO:-}" ]; then
    validate_ssh_url "$RELEASE_LIB_REPO" "RELEASE_LIB_REPO"
  fi
  if [ -n "${RELEASE_LIB_REF:-}" ] && [[ ! "$RELEASE_LIB_REF" =~ $ref_re ]]; then
    echo "[bootstrap] ERROR: Invalid RELEASE_LIB_REF format." >&2
    exit 1
  fi
  if [ -n "${RELEASE_LIB_SHA:-}" ] && [[ ! "$RELEASE_LIB_SHA" =~ $sha_re ]]; then
    echo "[bootstrap] ERROR: RELEASE_LIB_SHA must be a 40-char lowercase hex SHA." >&2
    exit 1
  fi
  if [ "$REQUIRE_SOURCE" -eq 1 ] && [ -n "${SOURCE_REPO:-}" ]; then
    validate_ssh_url "$SOURCE_REPO" "SOURCE_REPO"
  fi
  echo "[bootstrap] Dry-run checks passed (require_source=${REQUIRE_SOURCE})."
  exit 0
fi

# Fail closed if any required release-library or source credential/coordinate is missing.
validate_ssh_url "${RELEASE_LIB_REPO:-}" "RELEASE_LIB_REPO"
if [ -z "${RELEASE_LIB_REF:-}" ] || [[ ! "$RELEASE_LIB_REF" =~ $ref_re ]] || [[ "$RELEASE_LIB_REF" == *".."* ]]; then
  echo "[bootstrap] ERROR: Missing or invalid RELEASE_LIB_REF." >&2
  exit 1
fi
if [ -z "${RELEASE_LIB_SHA:-}" ] || [[ ! "$RELEASE_LIB_SHA" =~ $sha_re ]]; then
  echo "[bootstrap] ERROR: Missing or invalid pinned RELEASE_LIB_SHA." >&2
  exit 1
fi
if [ -z "${RELEASE_LIB_DEPLOY_KEY:-}" ]; then
  echo "[bootstrap] ERROR: Missing required secret RELEASE_LIB_DEPLOY_KEY." >&2
  exit 1
fi
if [ -z "$KNOWN_HOSTS_LIB" ]; then
  echo "[bootstrap] ERROR: Missing required secret RELEASE_LIB_KNOWN_HOSTS." >&2
  exit 1
fi

if [ "$REQUIRE_SOURCE" -eq 1 ]; then
  validate_ssh_url "${SOURCE_REPO:-}" "SOURCE_REPO"
  if [ -z "${SOURCE_DEPLOY_KEY:-}" ]; then
    echo "[bootstrap] ERROR: Missing required secret SOURCE_DEPLOY_KEY." >&2
    exit 1
  fi
  if [ -z "${SOURCE_KNOWN_HOSTS:-}" ]; then
    echo "[bootstrap] ERROR: Missing required secret SOURCE_KNOWN_HOSTS." >&2
    exit 1
  fi
fi

BASE_TMP="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
BOOT_DIR="$(mktemp -d "${BASE_TMP%/}/omnisolo-boot-XXXXXXXXXX")"
chmod 700 "$BOOT_DIR"
BOOT_DIR="$(cd "$BOOT_DIR" && pwd -P)"
if [[ ! "$BOOT_DIR" =~ $work_re ]]; then
  rm -rf "$BOOT_DIR" >/dev/null 2>&1 || true
  echo "[bootstrap] ERROR: Unsafe temporary directory path." >&2
  exit 1
fi

scrub_file() {
  local f="$1"
  if [ -n "$f" ] && [ -f "$f" ] && [ ! -L "$f" ]; then
    local sz
    sz="$(wc -c < "$f" 2>/dev/null | tr -d '[:space:]' || printf '0')"
    if [ -n "$sz" ] && [ "$sz" -gt 0 ] 2>/dev/null; then
      dd if=/dev/zero of="$f" bs=1 count="$sz" conv=notrunc >/dev/null 2>&1 || true
    fi
    rm -f "$f" >/dev/null 2>&1 || true
  fi
}

cleanup_boot() {
  local rc=$?
  set +e
  scrub_file "$BOOT_DIR/lib_k"
  scrub_file "$BOOT_DIR/lib_kh"
  rm -rf "$BOOT_DIR" >/dev/null 2>&1 || true
  exit "$rc"
}
trap cleanup_boot EXIT INT TERM

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

BIN_PATH=""
BIN_CACHE_DIR=""
if [ -n "${RUNNER_TEMP:-}" ] && [ -d "$RUNNER_TEMP" ] && [ ! -L "$RUNNER_TEMP" ]; then
  RUNNER_TMP_CANON="$(cd "$RUNNER_TEMP" && pwd -P)"
  BIN_CACHE_DIR="${RUNNER_TMP_CANON}/omnisolo-release-bin"
  CACHED_BIN="${BIN_CACHE_DIR}/omnisolo-release-${RELEASE_LIB_SHA}"
  CACHED_SHA="${BIN_CACHE_DIR}/omnisolo-release-${RELEASE_LIB_SHA}.sha256"
  if [ -d "$BIN_CACHE_DIR" ] && [ ! -L "$BIN_CACHE_DIR" ] && [ -O "$BIN_CACHE_DIR" ] \
    && [ -f "$CACHED_BIN" ] && [ ! -L "$CACHED_BIN" ] && [ -x "$CACHED_BIN" ] && [ -O "$CACHED_BIN" ] \
    && [ -f "$CACHED_SHA" ] && [ ! -L "$CACHED_SHA" ] && [ -O "$CACHED_SHA" ]; then
    EXP_BIN_SHA="$(tr -d '[:space:]' < "$CACHED_SHA" 2>/dev/null || true)"
    ACT_BIN_SHA="$(sha256_file "$CACHED_BIN" 2>/dev/null || true)"
    if [ -n "$EXP_BIN_SHA" ] && [ "$EXP_BIN_SHA" = "$ACT_BIN_SHA" ]; then
      BIN_PATH="$CACHED_BIN"
    fi
  fi
fi

if [ -z "$BIN_PATH" ]; then
  printf '%s\n' "$RELEASE_LIB_DEPLOY_KEY" | tr -d '\r' > "$BOOT_DIR/lib_k"
  chmod 600 "$BOOT_DIR/lib_k"
  printf '%s\n' "$KNOWN_HOSTS_LIB" | tr -d '\r' > "$BOOT_DIR/lib_kh"
  chmod 600 "$BOOT_DIR/lib_kh"

  if [[ "$RELEASE_LIB_REF" =~ $sha_re ]]; then
    LIB_FETCH_SPEC="$RELEASE_LIB_REF"
  elif [[ "$RELEASE_LIB_REF" == v* ]]; then
    LIB_FETCH_SPEC="refs/tags/${RELEASE_LIB_REF}:refs/tags/${RELEASE_LIB_REF}"
  else
    LIB_FETCH_SPEC="refs/heads/${RELEASE_LIB_REF}"
  fi

  LIB_SSH_CMD="ssh -F /dev/null -i '${BOOT_DIR}/lib_k' -o IdentitiesOnly=yes -o IdentityAgent=none -o StrictHostKeyChecking=yes -o UserKnownHostsFile='${BOOT_DIR}/lib_kh' -o GlobalKnownHostsFile=/dev/null -o BatchMode=yes -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -o ForwardAgent=no -o ClearAllForwardings=yes -o ControlMaster=no -o ConnectTimeout=30"

  mkdir -p "$BOOT_DIR/lib" "$BOOT_DIR/cargo-home" "$BOOT_DIR/target"
  chmod 700 "$BOOT_DIR/lib" "$BOOT_DIR/cargo-home" "$BOOT_DIR/target"

  env -i \
    PATH="/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin" \
    HOME="$BOOT_DIR" \
    TMPDIR="$BOOT_DIR" \
    GIT_TERMINAL_PROMPT=0 \
    GIT_CONFIG_NOSYSTEM=1 \
    GIT_CONFIG_GLOBAL=/dev/null \
    GIT_SSH_COMMAND="$LIB_SSH_CMD" \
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
      git -C "$1" ls-tree -r FETCH_HEAD > "$5"
      git -C "$1" checkout --detach --force FETCH_HEAD
    ' _ "$BOOT_DIR/lib" "$RELEASE_LIB_REPO" "$LIB_FETCH_SPEC" "$BOOT_DIR/lib_sha" "$BOOT_DIR/lib_tree" >/dev/null 2>&1 \
    || { echo "[bootstrap] ERROR: Release library checkout failed." >&2; exit 1; }

  RESOLVED_LIB_SHA="$(tr -d '[:space:]' < "$BOOT_DIR/lib_sha")"
  rm -f "$BOOT_DIR/lib_sha"
  if [ "$RESOLVED_LIB_SHA" != "$RELEASE_LIB_SHA" ]; then
    echo "[bootstrap] ERROR: Release library commit SHA pin mismatch." >&2
    exit 1
  fi
  if grep -Eq '^(120000|160000) ' "$BOOT_DIR/lib_tree"; then
    echo "[bootstrap] ERROR: Refusing release library tree with symlinks or submodules." >&2
    exit 1
  fi
  rm -f "$BOOT_DIR/lib_tree"
  if [ -n "$(find "$BOOT_DIR/lib" -type l -print -quit)" ]; then
    echo "[bootstrap] ERROR: Refusing symbolic links in release library checkout." >&2
    exit 1
  fi

  # Scrub release-library deploy credentials BEFORE building with Cargo.
  rm -rf "$BOOT_DIR/lib/.git"
  scrub_file "$BOOT_DIR/lib_k"
  scrub_file "$BOOT_DIR/lib_kh"
  unset RELEASE_LIB_DEPLOY_KEY KNOWN_HOSTS_LIB LIB_SSH_CMD LIB_FETCH_SPEC RESOLVED_LIB_SHA

  RUSTUP_DIR="${RUSTUP_HOME:-${HOME:-$BOOT_DIR}/.rustup}"
  BUILD_PATH="${PATH}"
  env -i \
    PATH="$BUILD_PATH" \
    HOME="$BOOT_DIR" \
    TMPDIR="$BOOT_DIR" \
    RUSTUP_HOME="$RUSTUP_DIR" \
    CARGO_HOME="$BOOT_DIR/cargo-home" \
    CARGO_TARGET_DIR="$BOOT_DIR/target" \
    CARGO_NET_RETRY=5 \
    cargo build --locked --release --bin omnisolo-release --manifest-path "$BOOT_DIR/lib/Cargo.toml" \
    >/dev/null 2>&1 \
    || { echo "[bootstrap] ERROR: Release CLI compilation failed." >&2; exit 1; }

  BUILT_BIN="$BOOT_DIR/target/release/omnisolo-release"
  if [ ! -f "$BUILT_BIN" ] || [ ! -x "$BUILT_BIN" ]; then
    echo "[bootstrap] ERROR: Compiled release CLI binary missing." >&2
    exit 1
  fi
  rm -rf "$BOOT_DIR/lib"

  if [ -n "$BIN_CACHE_DIR" ]; then
    mkdir -p "$BIN_CACHE_DIR" && chmod 700 "$BIN_CACHE_DIR"
    BUILT_SHA="$(sha256_file "$BUILT_BIN")"
    cp "$BUILT_BIN" "${BIN_CACHE_DIR}/omnisolo-release-${RELEASE_LIB_SHA}"
    chmod 500 "${BIN_CACHE_DIR}/omnisolo-release-${RELEASE_LIB_SHA}"
    printf '%s\n' "$BUILT_SHA" > "${BIN_CACHE_DIR}/omnisolo-release-${RELEASE_LIB_SHA}.sha256"
    chmod 400 "${BIN_CACHE_DIR}/omnisolo-release-${RELEASE_LIB_SHA}.sha256"
    BIN_PATH="${BIN_CACHE_DIR}/omnisolo-release-${RELEASE_LIB_SHA}"
  else
    BIN_PATH="$BUILT_BIN"
  fi
else
  unset RELEASE_LIB_DEPLOY_KEY KNOWN_HOSTS_LIB
fi

if [ "${#CLI_ARGS[@]}" -eq 0 ]; then
  echo "[bootstrap] ERROR: No omnisolo-release subcommand provided." >&2
  exit 1
fi

export OMNISOLO_RELEASE_BIN="$BIN_PATH"
"$BIN_PATH" "${CLI_ARGS[@]}"
