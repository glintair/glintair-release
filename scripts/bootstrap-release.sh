#!/usr/bin/env bash
# Hardened lite release bootstrap script (macOS bash 3.2+ and Linux bash compatible).
#
# Public-Repo Safety Invariant:
# - Contains ZERO hardcoded private repository slugs, bundle IDs, domains, or secrets.
# - All release library and source coordinates come strictly from GitHub Actions vars/secrets:
#     RELEASE_LIB_REPO         (SSH Git URL of private release CLI repo)
#     RELEASE_LIB_REF          (tag or commit SHA to fetch)
#     RELEASE_LIB_SHA          (pinned 40-hex commit SHA verified after fetch)
#     RELEASE_LIB_DEPLOY_KEY   (read-only SSH deploy key for RELEASE_LIB_REPO)
#     RELEASE_LIB_KNOWN_HOSTS  (pinned SSH host keys; falls back to SOURCE_KNOWN_HOSTS)
#     RELEASE_LIB_BIN_SHA256   (optional 64-hex SHA-256 of prebuilt release archive)
#     RELEASE_LIB_BIN_URL      (optional HTTPS URL of prebuilt release archive)
#     RELEASE_LIB_BIN_TOKEN    (optional Bearer token for private release asset fetch)
#     RELEASE_LIB_BIN_REQUIRED (optional '1'/'true' to forbid source fallback on HTTP failure)
#     RELEASE_LIB_RUST_VERSION (optional X.Y.Z Rust toolchain for source build; default 1.95.0)
#     RELEASE_LIB_OCI_IMAGE    (optional private OCI image namespace/repo)
#     RELEASE_LIB_OCI_TAG      (optional OCI tag when RELEASE_LIB_OCI_IMAGE is set)
#     RELEASE_LIB_OCI_USERNAME (optional OCI registry read-only username)
#     RELEASE_LIB_OCI_TOKEN    (optional OCI registry read-only token)
#     SOURCE_REPO              (SSH Git URL of private product source repo; optional with --no-source)
#     SOURCE_DEPLOY_KEY        (read-only SSH deploy key for SOURCE_REPO; optional with --no-source)
#     SOURCE_KNOWN_HOSTS       (pinned SSH host keys for SOURCE_REPO)
#
# Usage:
#   bootstrap-release.sh [--dry-run] [--no-source] -- <omnisolo-release args...>
set -euo pipefail
umask 077

die() {
  echo "[bootstrap] ERROR: $1" >&2
  exit 1
}

if [ "${RUNNER_DEBUG:-0}" = "1" ] || [ "${ACTIONS_STEP_DEBUG:-false}" = "true" ] || [ "${ACTIONS_RUNNER_DEBUG:-false}" = "true" ]; then
  die "Debug logging is not allowed."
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
sha256_re='^[0-9a-f]{64}$'
rust_ver_re='^[0-9]+\.[0-9]+\.[0-9]+$'
ref_re='^(v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?|[0-9a-f]{40}|[A-Za-z0-9][A-Za-z0-9._/-]{0,127})$'
ssh_scp_re='^git@[A-Za-z0-9][A-Za-z0-9._-]*:[A-Za-z0-9._/-]+(\.git)?$'
ssh_url_re='^ssh://git@[A-Za-z0-9][A-Za-z0-9._-]*(:[0-9]+)?/[A-Za-z0-9._/-]+(\.git)?$'
work_re='^[A-Za-z0-9_./-]+$'
host_port_re='^([A-Za-z0-9.-]+|\[[0-9a-fA-F:]+\])(:[0-9]{1,5})?$'
loopback_port_re='^(127\.0\.0\.1|\[::1\]):[0-9]{1,5}$'
oci_image_re='^[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._/-]*$'
oci_tag_re='^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$'
oci_digest_re='^sha256:[0-9a-f]{64}$'

has_unsafe_chars() {
  local v="$1"
  local s
  s="$(printf '%s' "$v" | LC_ALL=C tr -d '\001-\037\177-\377[:space:]"\\')"
  [ "$s" != "$v" ]
}

is_truthy() {
  case "${1:-}" in
    1|true|TRUE|yes|YES) return 0 ;;
    *) return 1 ;;
  esac
}

validate_ssh_url() {
  local val="$1" label="$2"
  [ -n "$val" ] || die "Missing required variable ${label}."
  if has_unsafe_chars "$val" || [[ "$val" == *".."* ]] || { [[ ! "$val" =~ $ssh_scp_re ]] && [[ ! "$val" =~ $ssh_url_re ]]; }; then
    die "Invalid SSH Git URL in ${label}."
  fi
}

validate_bin_url() {
  local val="$1" label="$2" rest auth
  if has_unsafe_chars "$val" || [[ "$val" == *".."* ]] || [[ "$val" == *"'"* ]] || [[ "$val" == *'`'* ]]; then
    die "Invalid ${label} characters."
  fi
  if [[ "$val" == https://* ]]; then
    rest="${val#https://}"; auth="${rest%%[/?#]*}"
    if [ -z "$auth" ] || [[ "$auth" == *"@"* ]] || [[ ! "$auth" =~ $host_port_re ]]; then
      die "Invalid HTTPS authority in ${label}."
    fi
  elif [[ "$val" == http://* ]] && [ "${RELEASE_LIB_ALLOW_LOOPBACK_HTTP:-0}" = "1" ]; then
    rest="${val#http://}"; auth="${rest%%[/?#]*}"
    if [ -z "$auth" ] || [[ "$auth" == *"@"* ]] || [[ ! "$auth" =~ $loopback_port_re ]]; then
      die "Plaintext HTTP in ${label} is restricted to loopback addresses."
    fi
  else
    die "${label} must use https://."
  fi
}

resolve_os_arch() {
  local sys mach
  sys="$(uname -s)"
  mach="$(uname -m)"
  case "${sys}:${mach}" in
    Linux:x86_64) printf 'linux-x86_64' ;;
    Linux:aarch64|Linux:arm64) printf 'linux-aarch64' ;;
    Darwin:arm64|Darwin:aarch64) printf 'darwin-arm64' ;;
    MINGW*:x86_64|MSYS*:x86_64|CYGWIN*:x86_64|Windows_NT:x86_64|Windows_NT:AMD64) printf 'windows-x86_64' ;;
    *) return 1 ;;
  esac
}

get_mode_oct() {
  local p="$1"
  if [ "$(uname -s)" = "Darwin" ]; then
    stat -f '%Lp' "$p" 2>/dev/null || true
  else
    stat -c '%a' "$p" 2>/dev/null || true
  fi
}

is_private_mode() {
  local p="$1"
  local m
  m="$(get_mode_oct "$p")"
  [[ "$m" =~ ^[0-7]{3,4}$ ]] || return 1
  [ "$(( (8#$m) & 8#6077 ))" -eq 0 ]
}

# Support legacy SOURCE_REPOSITORY alias when SOURCE_REPO is unset.
if [ -z "${SOURCE_REPO:-}" ] && [ -n "${SOURCE_REPOSITORY:-}" ]; then
  export SOURCE_REPO="$SOURCE_REPOSITORY"
fi

KNOWN_HOSTS_LIB="${RELEASE_LIB_KNOWN_HOSTS:-${SOURCE_KNOWN_HOSTS:-}}"
RELEASE_LIB_RUST_VERSION="${RELEASE_LIB_RUST_VERSION:-1.95.0}"
RELEASE_LIB_BIN_SHA256="${RELEASE_LIB_BIN_SHA256:-}"
RELEASE_LIB_BIN_URL="${RELEASE_LIB_BIN_URL:-}"
RELEASE_LIB_BIN_TOKEN="${RELEASE_LIB_BIN_TOKEN:-}"
RELEASE_LIB_BIN_REQUIRED="${RELEASE_LIB_BIN_REQUIRED:-0}"
RELEASE_LIB_GITHUB_API_BASE="${RELEASE_LIB_GITHUB_API_BASE:-}"
RELEASE_LIB_OCI_IMAGE="${RELEASE_LIB_OCI_IMAGE:-}"
RELEASE_LIB_OCI_TAG="${RELEASE_LIB_OCI_TAG:-}"
RELEASE_LIB_OCI_USERNAME="${RELEASE_LIB_OCI_USERNAME:-}"
RELEASE_LIB_OCI_TOKEN="${RELEASE_LIB_OCI_TOKEN:-}"
RELEASE_LIB_OCI_REGISTRY_URL="${RELEASE_LIB_OCI_REGISTRY_URL:-}"
RELEASE_LIB_OCI_AUTH_URL="${RELEASE_LIB_OCI_AUTH_URL:-}"

if has_unsafe_chars "$RELEASE_LIB_RUST_VERSION" || [[ ! "$RELEASE_LIB_RUST_VERSION" =~ $rust_ver_re ]]; then
  die "Invalid RELEASE_LIB_RUST_VERSION format."
fi
if [ -n "$RELEASE_LIB_BIN_SHA256" ]; then
  if has_unsafe_chars "$RELEASE_LIB_BIN_SHA256" || [[ ! "$RELEASE_LIB_BIN_SHA256" =~ $sha256_re ]]; then
    die "RELEASE_LIB_BIN_SHA256 must be a 64-char lowercase hex SHA-256."
  fi
fi
if [ -n "$RELEASE_LIB_BIN_URL" ]; then
  [ -n "$RELEASE_LIB_BIN_SHA256" ] || die "RELEASE_LIB_BIN_SHA256 is required when RELEASE_LIB_BIN_URL is set."
  validate_bin_url "$RELEASE_LIB_BIN_URL" "RELEASE_LIB_BIN_URL"
fi
if [ -n "$RELEASE_LIB_BIN_TOKEN" ] && has_unsafe_chars "$RELEASE_LIB_BIN_TOKEN"; then
  die "RELEASE_LIB_BIN_TOKEN contains disallowed characters."
fi
if [ -n "$RELEASE_LIB_GITHUB_API_BASE" ]; then
  [ "${RELEASE_LIB_ALLOW_LOOPBACK_HTTP:-0}" = "1" ] || die "RELEASE_LIB_GITHUB_API_BASE override is only allowed in loopback test mode."
  validate_bin_url "$RELEASE_LIB_GITHUB_API_BASE" "RELEASE_LIB_GITHUB_API_BASE"
fi
if [ -n "$RELEASE_LIB_OCI_IMAGE" ]; then
  if [ -z "$RELEASE_LIB_BIN_SHA256" ] || [ -z "$RELEASE_LIB_OCI_TAG" ]; then
    die "RELEASE_LIB_BIN_SHA256 and RELEASE_LIB_OCI_TAG are required with RELEASE_LIB_OCI_IMAGE."
  fi
  if has_unsafe_chars "$RELEASE_LIB_OCI_IMAGE" || [[ "$RELEASE_LIB_OCI_IMAGE" == *".."* ]] || [[ "$RELEASE_LIB_OCI_IMAGE" == *"//"* ]] || [[ "$RELEASE_LIB_OCI_IMAGE" == */ ]] || [[ ! "$RELEASE_LIB_OCI_IMAGE" =~ $oci_image_re ]]; then
    die "Invalid RELEASE_LIB_OCI_IMAGE format."
  fi
fi
if [ -n "$RELEASE_LIB_OCI_TAG" ]; then
  if has_unsafe_chars "$RELEASE_LIB_OCI_TAG" || [[ "$RELEASE_LIB_OCI_TAG" == *".."* ]] || [[ ! "$RELEASE_LIB_OCI_TAG" =~ $oci_tag_re ]]; then
    die "Invalid RELEASE_LIB_OCI_TAG format."
  fi
fi
if [ -n "$RELEASE_LIB_OCI_USERNAME" ]; then
  if has_unsafe_chars "$RELEASE_LIB_OCI_USERNAME" || [[ "$RELEASE_LIB_OCI_USERNAME" == *":"* ]]; then
    die "RELEASE_LIB_OCI_USERNAME contains disallowed characters."
  fi
fi
if [ -n "$RELEASE_LIB_OCI_TOKEN" ] && has_unsafe_chars "$RELEASE_LIB_OCI_TOKEN"; then
  die "RELEASE_LIB_OCI_TOKEN contains disallowed characters."
fi
if { [ -n "$RELEASE_LIB_OCI_USERNAME" ] && [ -z "$RELEASE_LIB_OCI_TOKEN" ]; } || { [ -z "$RELEASE_LIB_OCI_USERNAME" ] && [ -n "$RELEASE_LIB_OCI_TOKEN" ]; }; then
  die "RELEASE_LIB_OCI_USERNAME and RELEASE_LIB_OCI_TOKEN must be set together."
fi
for oci_override in RELEASE_LIB_OCI_REGISTRY_URL RELEASE_LIB_OCI_AUTH_URL; do
  val="${!oci_override:-}"
  if [ -n "$val" ]; then
    [ "${RELEASE_LIB_ALLOW_LOOPBACK_HTTP:-0}" = "1" ] || die "${oci_override} override is only allowed in loopback test mode."
    validate_bin_url "$val" "$oci_override"
  fi
done
[ -n "${RELEASE_LIB_REPO:-}" ] && validate_ssh_url "$RELEASE_LIB_REPO" "RELEASE_LIB_REPO"
if [ -n "${RELEASE_LIB_REF:-}" ]; then
  if has_unsafe_chars "$RELEASE_LIB_REF" || [[ "$RELEASE_LIB_REF" == *".."* ]] || [[ ! "$RELEASE_LIB_REF" =~ $ref_re ]]; then
    die "Invalid RELEASE_LIB_REF format."
  fi
fi
if [ -n "${RELEASE_LIB_SHA:-}" ]; then
  if has_unsafe_chars "$RELEASE_LIB_SHA" || [[ ! "$RELEASE_LIB_SHA" =~ $sha_re ]]; then
    die "RELEASE_LIB_SHA must be a 40-char lowercase hex SHA."
  fi
fi

if [ "$DRY_RUN" -eq 1 ]; then
  if [ -n "$RELEASE_LIB_BIN_SHA256" ]; then
    for cmd in curl tar; do command -v "$cmd" >/dev/null 2>&1 || die "Missing required tool: $cmd"; done
    if { [ -z "$RELEASE_LIB_BIN_URL" ] && [ -n "$RELEASE_LIB_BIN_TOKEN" ]; } || [ -n "$RELEASE_LIB_OCI_IMAGE" ]; then
      if ! command -v python3 >/dev/null 2>&1 && ! command -v node >/dev/null 2>&1 && ! command -v jq >/dev/null 2>&1; then
        die "Missing JSON parser (python3, node, or jq)."
      fi
    fi
    if ! is_truthy "$RELEASE_LIB_BIN_REQUIRED" && [ -n "${RELEASE_LIB_DEPLOY_KEY:-}" ]; then
      for cmd in git ssh cargo; do command -v "$cmd" >/dev/null 2>&1 || die "Missing required tool: $cmd"; done
    fi
  else
    for cmd in git ssh cargo; do command -v "$cmd" >/dev/null 2>&1 || die "Missing required tool: $cmd"; done
  fi
  [ "$REQUIRE_SOURCE" -eq 1 ] && [ -n "${SOURCE_REPO:-}" ] && validate_ssh_url "$SOURCE_REPO" "SOURCE_REPO"
  echo "[bootstrap] Dry-run checks passed (require_source=${REQUIRE_SOURCE})."
  exit 0
fi

has_source_lib_creds() {
  [ -n "${RELEASE_LIB_REPO:-}" ] && [ -n "${RELEASE_LIB_REF:-}" ] && [ -n "${RELEASE_LIB_SHA:-}" ] \
    && [ -n "${RELEASE_LIB_DEPLOY_KEY:-}" ] && [ -n "${KNOWN_HOSTS_LIB:-}" ]
}

if [ -z "$RELEASE_LIB_BIN_SHA256" ]; then
  validate_ssh_url "${RELEASE_LIB_REPO:-}" "RELEASE_LIB_REPO"
  [ -n "${RELEASE_LIB_REF:-}" ] || die "Missing required variable RELEASE_LIB_REF."
  [ -n "${RELEASE_LIB_SHA:-}" ] || die "Missing required pinned RELEASE_LIB_SHA."
  [ -n "${RELEASE_LIB_DEPLOY_KEY:-}" ] || die "Missing required secret RELEASE_LIB_DEPLOY_KEY."
  [ -n "$KNOWN_HOSTS_LIB" ] || die "Missing required secret RELEASE_LIB_KNOWN_HOSTS."
elif [ -z "$RELEASE_LIB_BIN_URL" ] && [ -z "$RELEASE_LIB_OCI_IMAGE" ] && [ -n "$RELEASE_LIB_BIN_TOKEN" ]; then
  if [ -z "${RELEASE_LIB_REPO:-}" ] || [ -z "${RELEASE_LIB_REF:-}" ]; then
    die "RELEASE_LIB_REPO and RELEASE_LIB_REF are required for release asset lookup."
  fi
fi

if [ "$REQUIRE_SOURCE" -eq 1 ]; then
  validate_ssh_url "${SOURCE_REPO:-}" "SOURCE_REPO"
  [ -n "${SOURCE_DEPLOY_KEY:-}" ] || die "Missing required secret SOURCE_DEPLOY_KEY."
  [ -n "${SOURCE_KNOWN_HOSTS:-}" ] || die "Missing required secret SOURCE_KNOWN_HOSTS."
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
  scrub_file "$BOOT_DIR/curl.cfg"
  scrub_file "$BOOT_DIR/oci_auth.cfg"
  scrub_file "$BOOT_DIR/oci_bearer.cfg"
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

OS_ARCH="$(resolve_os_arch || true)"
CACHE_ARCH="${OS_ARCH:-$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)}"
CACHE_SHA_ID="${RELEASE_LIB_SHA:-$RELEASE_LIB_BIN_SHA256}"
if [ -n "$RELEASE_LIB_BIN_SHA256" ]; then
  EXPECTED_CACHE_BINDING="archive:${RELEASE_LIB_BIN_SHA256}"
else
  EXPECTED_CACHE_BINDING="source:${RELEASE_LIB_SHA}"
fi

BIN_PATH=""
BIN_CACHE_DIR=""
CACHE_USABLE=0
CACHED_BIN=""
CACHED_SHA=""

if [ -n "${RUNNER_TEMP:-}" ] && [ -d "$RUNNER_TEMP" ] && [ ! -L "$RUNNER_TEMP" ] && [ -n "$CACHE_SHA_ID" ]; then
  RUNNER_TMP_CANON="$(cd "$RUNNER_TEMP" && pwd -P)"
  BIN_CACHE_DIR="${RUNNER_TMP_CANON}/omnisolo-release-bin"
  CACHED_BIN="${BIN_CACHE_DIR}/omnisolo-release-${CACHE_SHA_ID}-${CACHE_ARCH}"
  CACHED_SHA="${BIN_CACHE_DIR}/omnisolo-release-${CACHE_SHA_ID}-${CACHE_ARCH}.sha256"

  if [ -L "$BIN_CACHE_DIR" ]; then
    BIN_CACHE_DIR=""
  elif [ -e "$BIN_CACHE_DIR" ]; then
    if [ -d "$BIN_CACHE_DIR" ] && [ -O "$BIN_CACHE_DIR" ] && is_private_mode "$BIN_CACHE_DIR"; then
      CACHE_USABLE=1
    else
      BIN_CACHE_DIR=""
    fi
  else
    CACHE_USABLE=1
  fi

  if [ "$CACHE_USABLE" -eq 1 ]; then
    if [ -L "$CACHED_BIN" ] || [ -L "$CACHED_SHA" ]; then
      CACHE_USABLE=0
      BIN_CACHE_DIR=""
    elif [ -f "$CACHED_BIN" ] && [ -x "$CACHED_BIN" ] && [ -O "$CACHED_BIN" ] && is_private_mode "$CACHED_BIN" \
      && [ -f "$CACHED_SHA" ] && [ -O "$CACHED_SHA" ] && is_private_mode "$CACHED_SHA"; then
      EXP_BIN_SHA="$(sed -n '1p' "$CACHED_SHA" 2>/dev/null | tr -d '[:space:]' || true)"
      EXP_BINDING="$(sed -n '2p' "$CACHED_SHA" 2>/dev/null | tr -d '[:space:]' || true)"
      ACT_BIN_SHA="$(sha256_file "$CACHED_BIN" 2>/dev/null || true)"
      if [[ "$EXP_BIN_SHA" =~ $sha256_re ]] && [ "$EXP_BIN_SHA" = "$ACT_BIN_SHA" ] && [ "$EXP_BINDING" = "$EXPECTED_CACHE_BINDING" ]; then
        BIN_PATH="$CACHED_BIN"
      fi
    fi
  fi
fi

write_cached_binary() {
  local src_bin="$1"
  local binding="$2"
  if [ "$CACHE_USABLE" -ne 1 ] || [ -z "$BIN_CACHE_DIR" ]; then
    return 1
  fi
  if [ -L "$BIN_CACHE_DIR" ]; then
    return 1
  fi
  if [ ! -e "$BIN_CACHE_DIR" ]; then
    mkdir -m 700 "$BIN_CACHE_DIR" 2>/dev/null || return 1
  fi
  if [ ! -d "$BIN_CACHE_DIR" ] || [ -L "$BIN_CACHE_DIR" ] || [ ! -O "$BIN_CACHE_DIR" ] || ! is_private_mode "$BIN_CACHE_DIR"; then
    return 1
  fi
  if [ -L "$CACHED_BIN" ] || [ -L "$CACHED_SHA" ]; then
    return 1
  fi
  local bin_sha tmp_bin tmp_sha
  bin_sha="$(sha256_file "$src_bin")"
  tmp_bin="$(mktemp "${BIN_CACHE_DIR}/.tmp-bin-XXXXXXXXXX")" || return 1
  tmp_sha="$(mktemp "${BIN_CACHE_DIR}/.tmp-sha-XXXXXXXXXX")" || { rm -f "$tmp_bin"; return 1; }
  cp "$src_bin" "$tmp_bin" || { rm -f "$tmp_bin" "$tmp_sha"; return 1; }
  chmod 500 "$tmp_bin" || { rm -f "$tmp_bin" "$tmp_sha"; return 1; }
  printf '%s\n%s\n' "$bin_sha" "$binding" > "$tmp_sha" || { rm -f "$tmp_bin" "$tmp_sha"; return 1; }
  chmod 400 "$tmp_sha" || { rm -f "$tmp_bin" "$tmp_sha"; return 1; }
  mv -f "$tmp_bin" "$CACHED_BIN" || { rm -f "$tmp_bin" "$tmp_sha"; return 1; }
  mv -f "$tmp_sha" "$CACHED_SHA" || { rm -f "$tmp_sha"; return 1; }
  BIN_PATH="$CACHED_BIN"
  return 0
}

install_unverified_to_boot() {
  local src_bin="$1"
  mkdir -p "$BOOT_DIR/bin"
  chmod 700 "$BOOT_DIR/bin"
  cp "$src_bin" "$BOOT_DIR/bin/omnisolo-release"
  chmod 500 "$BOOT_DIR/bin/omnisolo-release"
  BIN_PATH="$BOOT_DIR/bin/omnisolo-release"
}

write_cfg_file() {
  local cfg="$1"
  local line="$2"
  : > "$cfg"
  chmod 600 "$cfg"
  [ -n "$line" ] && printf '%s\n' "$line" > "$cfg"
}

json_extract() {
  local mode="$1" json_file="$2" arg1="${3:-}" arg2="${4:-}"
  if command -v python3 >/dev/null 2>&1; then
    python3 -B - "$mode" "$json_file" "$arg1" "$arg2" <<'PY'
import json, sys
mode, path, a1, a2 = sys.argv[1:5]
with open(path, "r", encoding="utf-8") as fh:
    data = json.load(fh)
if mode == "gh_asset":
    for item in data.get("assets") or []:
        if isinstance(item, dict) and item.get("name") == a1 and isinstance(item.get("url"), str):
            sys.stdout.write(item["url"]); sys.exit(0)
elif mode == "oci_token":
    tok = data.get("token") or data.get("access_token")
    if isinstance(tok, str) and tok:
        sys.stdout.write(tok); sys.exit(0)
elif mode == "oci_manifest":
    manifests = data.get("manifests")
    if isinstance(manifests, list):
        for m in manifests:
            plat = (m or {}).get("platform") or {}
            if plat.get("os") == a1 and plat.get("architecture") == a2 and isinstance(m.get("digest"), str):
                sys.stdout.write("INDEX|" + m["digest"]); sys.exit(0)
    layers = data.get("layers")
    if isinstance(layers, list) and len(layers) == 1 and isinstance((layers[0] or {}).get("digest"), str):
        sys.stdout.write("LAYER|" + layers[0]["digest"]); sys.exit(0)
sys.exit(1)
PY
  elif command -v node >/dev/null 2>&1; then
    node -e '
      const fs = require("fs");
      const [mode, path, a1, a2] = process.argv.slice(1);
      const data = JSON.parse(fs.readFileSync(path, "utf8"));
      if (mode === "gh_asset") {
        const hit = (data.assets || []).find((a) => a && a.name === a1);
        if (!hit || typeof hit.url !== "string") process.exit(1);
        process.stdout.write(hit.url);
      } else if (mode === "oci_token") {
        const tok = data.token || data.access_token;
        if (typeof tok !== "string" || !tok) process.exit(1);
        process.stdout.write(tok);
      } else if (mode === "oci_manifest") {
        if (Array.isArray(data.manifests)) {
          const hit = data.manifests.find((m) => m && m.platform && m.platform.os === a1 && m.platform.architecture === a2 && typeof m.digest === "string");
          if (!hit) process.exit(1);
          process.stdout.write("INDEX|" + hit.digest);
        } else if (Array.isArray(data.layers) && data.layers.length === 1 && data.layers[0] && typeof data.layers[0].digest === "string") {
          process.stdout.write("LAYER|" + data.layers[0].digest);
        } else { process.exit(1); }
      } else { process.exit(1); }
    ' "$mode" "$json_file" "$arg1" "$arg2"
  elif command -v jq >/dev/null 2>&1; then
    case "$mode" in
      gh_asset) jq -er --arg n "$arg1" '(.assets // [])[] | select(.name == $n) | .url' "$json_file" | head -n 1 ;;
      oci_token) jq -er '(.token // .access_token) | select(type == "string" and length > 0)' "$json_file" ;;
      oci_manifest) jq -er --arg os "$arg1" --arg arch "$arg2" 'if (.manifests | type) == "array" then ([.manifests[] | select(.platform.os == $os and .platform.architecture == $arch) | .digest][0] // error("m")) | "INDEX|" + . elif (.layers | type) == "array" and (.layers | length) == 1 then "LAYER|" + .layers[0].digest else error("l") end' "$json_file" ;;
      *) return 1 ;;
    esac
  else
    return 1
  fi
}

verify_and_extract_targz() {
  local archive_file="$1"
  local act_archive_sha tar_paths tar_verbose tar_member=""
  act_archive_sha="$(sha256_file "$archive_file" 2>/dev/null || true)"
  if [ "$act_archive_sha" != "$RELEASE_LIB_BIN_SHA256" ]; then
    rm -f "$archive_file"
    echo "[bootstrap] ERROR: Prebuilt release CLI archive SHA-256 mismatch." >&2
    exit 1
  fi
  tar_paths="$(tar -tzf "$archive_file" 2>/dev/null)" || { rm -f "$archive_file"; echo "[bootstrap] ERROR: Failed to inspect prebuilt release archive." >&2; exit 1; }
  tar_verbose="$(tar -tzvf "$archive_file" 2>/dev/null)" || { rm -f "$archive_file"; echo "[bootstrap] ERROR: Failed to audit prebuilt release archive entries." >&2; exit 1; }
  if [ -z "$tar_paths" ] || [ -z "$tar_verbose" ]; then rm -f "$archive_file"; echo "[bootstrap] ERROR: Prebuilt release archive is empty." >&2; exit 1; fi
  if printf '%s\n' "$tar_paths" | grep -Eq '(^/|(^|/)\.\.(/|$)|\\)'; then rm -f "$archive_file"; echo "[bootstrap] ERROR: Refusing prebuilt archive with unsafe path traversal." >&2; exit 1; fi
  if printf '%s\n' "$tar_verbose" | grep -Evq '^[-d]'; then rm -f "$archive_file"; echo "[bootstrap] ERROR: Refusing prebuilt archive containing symlinks, hardlinks, or special files." >&2; exit 1; fi
  if printf '%s\n' "$tar_paths" | grep -Fxq 'omnisolo-release'; then tar_member='omnisolo-release'; elif printf '%s\n' "$tar_paths" | grep -Fxq './omnisolo-release'; then tar_member='./omnisolo-release'; else rm -f "$archive_file"; echo "[bootstrap] ERROR: Prebuilt archive missing omnisolo-release binary." >&2; exit 1; fi
  if ! printf '%s\n' "$tar_verbose" | grep -Eq "^-.*( |\\./)omnisolo-release$"; then rm -f "$archive_file"; echo "[bootstrap] ERROR: omnisolo-release archive entry is not a regular file." >&2; exit 1; fi

  mkdir -p "$BOOT_DIR/extract" && chmod 700 "$BOOT_DIR/extract"
  tar -xzf "$archive_file" -C "$BOOT_DIR/extract" "$tar_member" >/dev/null 2>&1 || { rm -f "$archive_file"; rm -rf "$BOOT_DIR/extract"; echo "[bootstrap] ERROR: Prebuilt archive extraction failed." >&2; exit 1; }
  rm -f "$archive_file"
  if [ -n "$(find "$BOOT_DIR/extract" -type l -print -quit)" ]; then rm -rf "$BOOT_DIR/extract"; echo "[bootstrap] ERROR: Refusing extracted symbolic link." >&2; exit 1; fi
  local extracted_bin="$BOOT_DIR/extract/omnisolo-release"
  if [ ! -f "$extracted_bin" ] || [ -L "$extracted_bin" ]; then rm -rf "$BOOT_DIR/extract"; echo "[bootstrap] ERROR: Extracted release CLI binary missing or invalid." >&2; exit 1; fi
  chmod 500 "$extracted_bin"
  write_cached_binary "$extracted_bin" "archive:${RELEASE_LIB_BIN_SHA256}" || install_unverified_to_boot "$extracted_bin"
  rm -rf "$BOOT_DIR/extract"
}

fetch_oci_archive() {
  local oci_os="" oci_arch=""
  case "$OS_ARCH" in
    linux-x86_64) oci_os="linux"; oci_arch="amd64" ;;
    linux-aarch64) oci_os="linux"; oci_arch="arm64" ;;
    darwin-arm64) oci_os="darwin"; oci_arch="arm64" ;;
    *) return 2 ;;
  esac
  local oci_auth_host="auth.docker.io" oci_reg_host="registry-1.docker.io" oci_svc="registry.docker.io"
  local auth_base="https://${oci_auth_host}" reg_base="https://${oci_reg_host}"
  if [ "${RELEASE_LIB_ALLOW_LOOPBACK_HTTP:-0}" = "1" ]; then
    [ -n "$RELEASE_LIB_OCI_AUTH_URL" ] && auth_base="${RELEASE_LIB_OCI_AUTH_URL%/}"
    [ -n "$RELEASE_LIB_OCI_REGISTRY_URL" ] && reg_base="${RELEASE_LIB_OCI_REGISTRY_URL%/}"
  fi
  local auth_url="${auth_base}/token?service=${oci_svc}&scope=repository:${RELEASE_LIB_OCI_IMAGE}:pull"
  local auth_cfg="" auth_rc=0
  if [ -n "$RELEASE_LIB_OCI_USERNAME" ]; then
    auth_cfg="$BOOT_DIR/oci_auth.cfg"
    write_cfg_file "$auth_cfg" "user = \"${RELEASE_LIB_OCI_USERNAME}:${RELEASE_LIB_OCI_TOKEN}\""
    curl "${CURL_PROTO_ARGS[@]}" --tlsv1.2 -fsSL --max-redirs 5 --connect-timeout 30 --max-time 300 --config "$auth_cfg" -o "$BOOT_DIR/oci_tok.json" "$auth_url" >/dev/null 2>&1 || auth_rc=$?
    scrub_file "$auth_cfg"
  else
    curl "${CURL_PROTO_ARGS[@]}" --tlsv1.2 -fsSL --max-redirs 5 --connect-timeout 30 --max-time 300 -o "$BOOT_DIR/oci_tok.json" "$auth_url" >/dev/null 2>&1 || auth_rc=$?
  fi
  [ "$auth_rc" -eq 0 ] || { rm -f "$BOOT_DIR/oci_tok.json"; return 2; }
  local oci_bearer=""
  oci_bearer="$(json_extract oci_token "$BOOT_DIR/oci_tok.json" 2>/dev/null || true)"
  rm -f "$BOOT_DIR/oci_tok.json"
  if [ -z "$oci_bearer" ] || has_unsafe_chars "$oci_bearer"; then return 2; fi

  local bearer_cfg="$BOOT_DIR/oci_bearer.cfg"
  write_cfg_file "$bearer_cfg" "header = \"Authorization: Bearer ${oci_bearer}\""
  unset oci_bearer
  local accept_hdr="application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"
  local m_rc=0
  curl "${CURL_PROTO_ARGS[@]}" --tlsv1.2 -fsSL --max-redirs 5 --connect-timeout 30 --max-time 300 --config "$bearer_cfg" -H "Accept: ${accept_hdr}" -o "$BOOT_DIR/oci_manifest.json" "${reg_base}/v2/${RELEASE_LIB_OCI_IMAGE}/manifests/${RELEASE_LIB_OCI_TAG}" >/dev/null 2>&1 || m_rc=$?
  if [ "$m_rc" -ne 0 ]; then scrub_file "$bearer_cfg"; rm -f "$BOOT_DIR/oci_manifest.json"; return 2; fi

  local parsed="" kind="" digest=""
  parsed="$(json_extract oci_manifest "$BOOT_DIR/oci_manifest.json" "$oci_os" "$oci_arch" 2>/dev/null || true)"
  kind="${parsed%%|*}"; digest="${parsed#*|}"
  if [ "$kind" = "INDEX" ]; then
    if [[ ! "$digest" =~ $oci_digest_re ]]; then scrub_file "$bearer_cfg"; rm -f "$BOOT_DIR/oci_manifest.json"; echo "[bootstrap] ERROR: Invalid OCI manifest digest." >&2; exit 1; fi
    curl "${CURL_PROTO_ARGS[@]}" --tlsv1.2 -fsSL --max-redirs 5 --connect-timeout 30 --max-time 300 --config "$bearer_cfg" -H "Accept: ${accept_hdr}" -o "$BOOT_DIR/oci_manifest.json" "${reg_base}/v2/${RELEASE_LIB_OCI_IMAGE}/manifests/${digest}" >/dev/null 2>&1 || m_rc=$?
    if [ "$m_rc" -ne 0 ]; then scrub_file "$bearer_cfg"; rm -f "$BOOT_DIR/oci_manifest.json"; return 2; fi
    parsed="$(json_extract oci_manifest "$BOOT_DIR/oci_manifest.json" "$oci_os" "$oci_arch" 2>/dev/null || true)"
    kind="${parsed%%|*}"; digest="${parsed#*|}"
  fi
  rm -f "$BOOT_DIR/oci_manifest.json"
  if [ "$kind" != "LAYER" ] || [[ ! "$digest" =~ $oci_digest_re ]]; then
    scrub_file "$bearer_cfg"
    echo "[bootstrap] ERROR: OCI manifest must resolve to a single layer." >&2
    exit 1
  fi
  if [ "$digest" != "sha256:${RELEASE_LIB_BIN_SHA256}" ]; then
    scrub_file "$bearer_cfg"
    echo "[bootstrap] ERROR: OCI layer digest does not match pinned RELEASE_LIB_BIN_SHA256." >&2
    exit 1
  fi

  local archive_file="$BOOT_DIR/archive.tar.gz" dl_rc=0
  curl "${CURL_PROTO_ARGS[@]}" --tlsv1.2 -fsSL --max-redirs 5 --connect-timeout 30 --max-time 300 --config "$bearer_cfg" -o "$archive_file" "${reg_base}/v2/${RELEASE_LIB_OCI_IMAGE}/blobs/${digest}" >/dev/null 2>&1 || dl_rc=$?
  scrub_file "$bearer_cfg"
  if [ "$dl_rc" -ne 0 ] || [ ! -f "$archive_file" ]; then rm -f "$archive_file"; return 2; fi
  verify_and_extract_targz "$archive_file"
  return 0
}

fetch_prebuilt_archive() {
  local ext="tar.gz" target_url="" use_gh_accept=0
  if [ -z "$OS_ARCH" ] || [ "$OS_ARCH" = "windows-x86_64" ]; then return 2; fi
  if [ "${RELEASE_LIB_ALLOW_LOOPBACK_HTTP:-0}" = "1" ]; then
    CURL_PROTO_ARGS=(--proto '=https,http' --proto-redir '=https,http')
  else
    CURL_PROTO_ARGS=(--proto '=https' --proto-redir '=https')
  fi
  if [ -z "$RELEASE_LIB_BIN_URL" ] && [ -n "$RELEASE_LIB_OCI_IMAGE" ]; then
    fetch_oci_archive
    return $?
  fi
  if [ -n "$RELEASE_LIB_BIN_URL" ]; then
    target_url="$RELEASE_LIB_BIN_URL"
  elif [ -n "$RELEASE_LIB_BIN_TOKEN" ] && [[ "${RELEASE_LIB_REF:-}" == v* ]]; then
    local gh_host='github\.com' clean_repo="${RELEASE_LIB_REPO%.git}"
    local gh_scp_re="^git@${gh_host}:([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+)$"
    local gh_url_re="^ssh://git@${gh_host}(:[0-9]+)?/([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+)$"
    local gh_owner="" gh_repo=""
    if [[ "$clean_repo" =~ $gh_scp_re ]]; then gh_owner="${BASH_REMATCH[1]}"; gh_repo="${BASH_REMATCH[2]}";
    elif [[ "$clean_repo" =~ $gh_url_re ]]; then gh_owner="${BASH_REMATCH[2]}"; gh_repo="${BASH_REMATCH[3]}";
    else return 2; fi
    local api_base_host="api.github.com"
    local api_base="https://${api_base_host}" expected_prefix_re="^https://api\\.github\\.com"
    if [ "${RELEASE_LIB_ALLOW_LOOPBACK_HTTP:-0}" = "1" ] && [ -n "$RELEASE_LIB_GITHUB_API_BASE" ]; then
      api_base="${RELEASE_LIB_GITHUB_API_BASE%/}"
      expected_prefix_re="^http://(127\\.0\\.0\\.1|\\[::1\\]):[0-9]{1,5}"
    fi
    local asset_name="omnisolo-release-${RELEASE_LIB_REF}-${OS_ARCH}.${ext}"
    local meta_url="${api_base}/repos/${gh_owner}/${gh_repo}/releases/tags/${RELEASE_LIB_REF}"
    local auth_line=""
    [ -n "$RELEASE_LIB_BIN_TOKEN" ] && auth_line="header = \"Authorization: Bearer ${RELEASE_LIB_BIN_TOKEN}\""
    write_cfg_file "$BOOT_DIR/curl.cfg" "$auth_line"
    local meta_rc=0
    curl "${CURL_PROTO_ARGS[@]}" --tlsv1.2 -fsSL --max-redirs 5 --connect-timeout 30 --max-time 300 --config "$BOOT_DIR/curl.cfg" -H "Accept: application/vnd.github+json" -H "X-GitHub-Api-Version: 2022-11-28" -o "$BOOT_DIR/release.json" "$meta_url" >/dev/null 2>&1 || meta_rc=$?
    scrub_file "$BOOT_DIR/curl.cfg"
    [ "$meta_rc" -eq 0 ] || { rm -f "$BOOT_DIR/release.json"; return 2; }
    local resolved_url=""
    resolved_url="$(json_extract gh_asset "$BOOT_DIR/release.json" "$asset_name" 2>/dev/null || true)"
    rm -f "$BOOT_DIR/release.json"
    [ -n "$resolved_url" ] || return 2
    if has_unsafe_chars "$resolved_url" || [[ "$resolved_url" == *".."* ]]; then echo "[bootstrap] ERROR: Release metadata returned an unsafe asset URL." >&2; exit 1; fi
    local asset_re="${expected_prefix_re}/repos/${gh_owner}/${gh_repo}/releases/assets/[0-9]+$"
    if [[ ! "$resolved_url" =~ $asset_re ]]; then echo "[bootstrap] ERROR: Release metadata asset URL failed origin/repository validation." >&2; exit 1; fi
    target_url="$resolved_url"
    use_gh_accept=1
  else
    return 2
  fi

  local archive_file="$BOOT_DIR/archive.${ext}" dl_rc=0 curl_extra=() auth_line=""
  [ "$use_gh_accept" -eq 1 ] && curl_extra=(-H "Accept: application/octet-stream")
  [ -n "$RELEASE_LIB_BIN_TOKEN" ] && auth_line="header = \"Authorization: Bearer ${RELEASE_LIB_BIN_TOKEN}\""
  write_cfg_file "$BOOT_DIR/curl.cfg" "$auth_line"
  curl "${CURL_PROTO_ARGS[@]}" --tlsv1.2 -fsSL --max-redirs 5 --connect-timeout 30 --max-time 300 --config "$BOOT_DIR/curl.cfg" ${curl_extra[@]+"${curl_extra[@]}"} -o "$archive_file" "$target_url" >/dev/null 2>&1 || dl_rc=$?
  scrub_file "$BOOT_DIR/curl.cfg"
  if [ "$dl_rc" -ne 0 ] || [ ! -f "$archive_file" ]; then rm -f "$archive_file"; return 2; fi
  verify_and_extract_targz "$archive_file"
  return 0
}

if [ -z "$BIN_PATH" ] && [ -n "$RELEASE_LIB_BIN_SHA256" ]; then
  pb_rc=0
  fetch_prebuilt_archive || pb_rc=$?
  if [ "$pb_rc" -ne 0 ]; then
    if is_truthy "$RELEASE_LIB_BIN_REQUIRED"; then
      echo "[bootstrap] ERROR: Required prebuilt release CLI download failed." >&2
      exit 1
    fi
    if has_source_lib_creds; then
      echo "[bootstrap] WARN: Prebuilt release CLI unavailable; falling back to pinned-SHA source build." >&2
    else
      echo "[bootstrap] ERROR: Prebuilt release CLI unavailable and source fallback credentials are missing." >&2
      exit 1
    fi
  fi
fi

if [ -z "$BIN_PATH" ]; then
  validate_ssh_url "${RELEASE_LIB_REPO:-}" "RELEASE_LIB_REPO"
  if [ -z "${RELEASE_LIB_REF:-}" ] || [ -z "${RELEASE_LIB_SHA:-}" ] || [ -z "${RELEASE_LIB_DEPLOY_KEY:-}" ] || [ -z "${KNOWN_HOSTS_LIB:-}" ]; then
    echo "[bootstrap] ERROR: Missing release library source coordinates or credentials." >&2
    exit 1
  fi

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
  CARGO_CMD=(cargo)
  if command -v rustup >/dev/null 2>&1; then
    rust_ver_escaped="${RELEASE_LIB_RUST_VERSION//./\\.}"
    if ! env -i PATH="$BUILD_PATH" HOME="$BOOT_DIR" TMPDIR="$BOOT_DIR" RUSTUP_HOME="$RUSTUP_DIR" \
      rustup toolchain list 2>/dev/null | grep -Eq "^${rust_ver_escaped}(-|$)"; then
      env -i PATH="$BUILD_PATH" HOME="$BOOT_DIR" TMPDIR="$BOOT_DIR" RUSTUP_HOME="$RUSTUP_DIR" \
        rustup toolchain install "$RELEASE_LIB_RUST_VERSION" --profile minimal --no-self-update \
        >/dev/null 2>&1 \
        || { echo "[bootstrap] ERROR: Rust toolchain installation failed." >&2; exit 1; }
    fi
    CARGO_CMD=(rustup run "$RELEASE_LIB_RUST_VERSION" cargo)
  fi
  env -i \
    PATH="$BUILD_PATH" \
    HOME="$BOOT_DIR" \
    TMPDIR="$BOOT_DIR" \
    RUSTUP_HOME="$RUSTUP_DIR" \
    CARGO_HOME="$BOOT_DIR/cargo-home" \
    CARGO_TARGET_DIR="$BOOT_DIR/target" \
    CARGO_NET_RETRY=5 \
    "${CARGO_CMD[@]}" build --locked --release --bin omnisolo-release --manifest-path "$BOOT_DIR/lib/Cargo.toml" \
    >/dev/null 2>&1 \
    || { echo "[bootstrap] ERROR: Release CLI compilation failed." >&2; exit 1; }

  BUILT_BIN="$BOOT_DIR/target/release/omnisolo-release"
  if [ ! -f "$BUILT_BIN" ] || [ ! -x "$BUILT_BIN" ]; then
    echo "[bootstrap] ERROR: Compiled release CLI binary missing." >&2
    exit 1
  fi
  rm -rf "$BOOT_DIR/lib"

  if ! write_cached_binary "$BUILT_BIN" "source:${RELEASE_LIB_SHA}"; then
    install_unverified_to_boot "$BUILT_BIN"
  fi
  rm -rf "$BOOT_DIR/target" "$BOOT_DIR/cargo-home"
fi

unset RELEASE_LIB_REPO RELEASE_LIB_REF RELEASE_LIB_SHA RELEASE_LIB_DEPLOY_KEY RELEASE_LIB_KNOWN_HOSTS KNOWN_HOSTS_LIB
unset RELEASE_LIB_BIN_TOKEN RELEASE_LIB_BIN_URL RELEASE_LIB_BIN_SHA256 RELEASE_LIB_BIN_REQUIRED
unset RELEASE_LIB_RUST_VERSION RELEASE_LIB_GITHUB_API_BASE RELEASE_LIB_ALLOW_LOOPBACK_HTTP
unset RELEASE_LIB_OCI_IMAGE RELEASE_LIB_OCI_TAG RELEASE_LIB_OCI_USERNAME RELEASE_LIB_OCI_TOKEN
unset RELEASE_LIB_OCI_REGISTRY_URL RELEASE_LIB_OCI_AUTH_URL
if [ "$REQUIRE_SOURCE" -eq 0 ]; then
  unset SOURCE_DEPLOY_KEY SOURCE_KNOWN_HOSTS SOURCE_REPO SOURCE_REPOSITORY
fi

if [ "${#CLI_ARGS[@]}" -eq 0 ]; then
  echo "[bootstrap] ERROR: No omnisolo-release subcommand provided." >&2
  exit 1
fi

export OMNISOLO_RELEASE_BIN="$BIN_PATH"
"$BIN_PATH" "${CLI_ARGS[@]}"
