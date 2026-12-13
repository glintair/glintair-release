#!/usr/bin/env bash
# Zero-mock public-repo boundary and lite-bootstrap contract checks.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BOOTSTRAP="$REPO_ROOT/scripts/bootstrap-release.sh"

echo "[contracts] 1/5 Checking bash syntax and permissions of scripts/bootstrap-release.sh"
test -x "$BOOTSTRAP"
bash -n "$BOOTSTRAP"

echo "[contracts] 2/5 Checking --dry-run with valid synthetic coordinates"
RELEASE_LIB_REPO="git@github.com:example-org/release-lib.git" \
RELEASE_LIB_REF="v0.1.0" \
RELEASE_LIB_SHA="0123456789abcdef0123456789abcdef01234567" \
SOURCE_REPO="git@github.com:example-org/app-source.git" \
  bash "$BOOTSTRAP" --dry-run

echo "[contracts] 3/5 Checking fail-closed behavior on missing vars, debug mode, and prebuilt/rust validation"
if env -i PATH="$PATH" bash "$BOOTSTRAP" -- manifest validate >/dev/null 2>&1; then
  echo "[contracts] ERROR: Expected bootstrap-release.sh to fail closed when vars are missing." >&2
  exit 1
fi
if RUNNER_DEBUG=1 bash "$BOOTSTRAP" --dry-run >/dev/null 2>&1; then
  echo "[contracts] ERROR: Expected bootstrap-release.sh to refuse RUNNER_DEBUG=1." >&2
  exit 1
fi
if env -i PATH="$PATH" \
  RELEASE_LIB_REPO="git@github.com:example-org/release-lib.git" \
  RELEASE_LIB_REF="v0.1.0" \
  RELEASE_LIB_SHA="0123456789abcdef0123456789abcdef01234567" \
  RELEASE_LIB_RUST_VERSION="1.95.0;id" \
  bash "$BOOTSTRAP" --dry-run --no-source >/dev/null 2>&1; then
  echo "[contracts] ERROR: Expected bootstrap-release.sh to refuse invalid RELEASE_LIB_RUST_VERSION." >&2
  exit 1
fi
if env -i PATH="$PATH" \
  RELEASE_LIB_BIN_URL="https://example.com/omnisolo-release.tar.gz" \
  bash "$BOOTSTRAP" --dry-run --no-source >/dev/null 2>&1; then
  echo "[contracts] ERROR: Expected bootstrap-release.sh to refuse RELEASE_LIB_BIN_URL without RELEASE_LIB_BIN_SHA256 (--dry-run)." >&2
  exit 1
fi
if env -i PATH="$PATH" \
  RELEASE_LIB_BIN_URL="https://example.com/omnisolo-release.tar.gz" \
  bash "$BOOTSTRAP" --no-source -- --version >/dev/null 2>&1; then
  echo "[contracts] ERROR: Expected bootstrap-release.sh to refuse RELEASE_LIB_BIN_URL without RELEASE_LIB_BIN_SHA256." >&2
  exit 1
fi

echo "[contracts] 4/5 Checking workflow hardening, SHA pins, public boundary, and RED mutation contracts"
python3 -B - "$REPO_ROOT" <<'PY'
import pathlib, re, shutil, sys, tempfile

root = pathlib.Path(sys.argv[1])

forbidden = [
    ("private org repository slug", re.compile(r"\b(?:omnisolo-llc/(?!vibe-space\b)[a-z0-9._-]+|glintair/(?!glintair-release\b)[a-z0-9._-]+|omni" + r"solo/[a-z0-9._-]+)\b", re.I)),
    ("hardcoded SSH git URL", re.compile(r"(?:git@|ssh://git@)[A-Za-z0-9._-]+[:/](?!example-org/)", re.I)),
    ("local home path", re.compile(r"(?:/home/(?!runner\b|ubuntu\b)|/Users/(?!runner\b))")),
    ("private key literal", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
]

required_env_keys = (
    "RELEASE_LIB_OCI_IMAGE",
    "RELEASE_LIB_OCI_TAG",
    "RELEASE_LIB_OCI_USERNAME",
    "RELEASE_LIB_OCI_TOKEN",
    "RELEASE_LIB_BIN_SHA256",
    "RELEASE_LIB_BIN_REQUIRED",
    "RELEASE_LIB_BIN_TOKEN",
)


def audit_tree(tree_root: pathlib.Path) -> list[str]:
    errs: list[str] = []
    wf_dir = tree_root / ".github" / "workflows"
    for wf in sorted(wf_dir.glob("*.yml")):
        txt = wf.read_text(encoding="utf-8")
        if re.search(r"\bpull_request_target\b", txt):
            errs.append(f"Disallowed pull_request_target trigger in {wf.name}")
        for m in re.finditer(r"^\s*-?\s*uses:\s*([^\s#]+)", txt, re.MULTILINE):
            ref = m.group(1).strip("'\"")
            if ref.startswith("./"):
                continue
            if not re.fullmatch(r"[^@]+@[0-9a-f]{40}", ref):
                errs.append(f"Unpinned action in {wf.name}: {ref}")
        if wf.name in ("nightly.yml", "release.yml"):
            if "github.repository == 'glintair/glintair-release'" not in txt:
                errs.append(f"Missing github.repository == 'glintair/glintair-release' guard in {wf.name}")
            if "actions/cache" in txt:
                errs.append(f"Disallowed actions/cache usage in {wf.name}")
            if "actions/upload-artifact" in txt:
                errs.append(f"Disallowed actions/upload-artifact usage in {wf.name}")
            for key in required_env_keys:
                if f"{key}:" not in txt:
                    errs.append(f"Missing {key} env forwarding in {wf.name}")
            if "--allow-submodules" in txt:
                errs.append(f"Unexpected --allow-submodules in {wf.name}")

    for fp in tree_root.rglob("*"):
        if not fp.is_file() or ".git" in fp.parts or ".jj" in fp.parts:
            continue
        if fp.name == "test-contracts.sh":
            continue
        txt = fp.read_text(encoding="utf-8", errors="ignore")
        for label, pat in forbidden:
            if pat.search(txt):
                errs.append(f"Forbidden {label} in {fp.relative_to(tree_root)}")
    return errs


errors = audit_tree(root)
if errors:
    for e in errors:
        print(f"[contracts] ERROR: {e}", file=sys.stderr)
    sys.exit(1)

# RED-before-GREEN self-checks on mutated copies of nightly.yml and release.yml
mutations = [
    (
        "nightly.yml",
        "actions/cache mentioning release CLI",
        lambda s: s + "\n      - uses: actions/cache@0000000000000000000000000000000000000000\n        with:\n          key: omnisolo-release\n",
    ),
    (
        "release.yml",
        "actions/upload-artifact added",
        lambda s: s + "\n      - uses: actions/upload-artifact@0000000000000000000000000000000000000000\n",
    ),
    (
        "nightly.yml",
        "pull_request_target added",
        lambda s: s.replace("workflow_dispatch:", "pull_request_target:\n  workflow_dispatch:", 1),
    ),
    (
        "release.yml",
        "repository guard removed",
        lambda s: s.replace("github.repository == 'glintair/glintair-release' &&", "", 1),
    ),
    (
        "nightly.yml",
        "private Docker Hub slug leaked",
        lambda s: s + "\n          LEAKED_IMAGE: omni" + "solo/private\n",
    ),
]
for wf_name, desc, mutator in mutations:
    with tempfile.TemporaryDirectory() as tmp:
        troot = pathlib.Path(tmp)
        twf = troot / ".github" / "workflows"
        twf.mkdir(parents=True, exist_ok=True)
        for wf in (root / ".github" / "workflows").glob("*.yml"):
            shutil.copy2(wf, twf / wf.name)
        target = twf / wf_name
        target.write_text(mutator(target.read_text(encoding="utf-8")), encoding="utf-8")
        mut_errs = audit_tree(troot)
        if not mut_errs:
            print(f"[contracts] ERROR: RED mutation '{desc}' in {wf_name} was not rejected!", file=sys.stderr)
            sys.exit(1)

print("[contracts] RED workflow mutation self-checks passed (5/5 rejected).")
PY

echo "[contracts] 5/5 Checking no private Cargo/npm manifests committed"
for disallowed in Cargo.toml Cargo.lock package.json package-lock.json; do
  if [ -e "$REPO_ROOT/$disallowed" ]; then
    echo "[contracts] ERROR: Public release repo must not commit $disallowed" >&2
    exit 1
  fi
done

echo "[contracts] All public release contracts passed."
