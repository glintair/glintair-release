#!/usr/bin/env bash
# Zero-mock public-repo boundary and lite-bootstrap contract checks.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BOOTSTRAP="$REPO_ROOT/scripts/bootstrap-release.sh"

echo "[contracts] 1/5 Checking bash syntax of scripts/bootstrap-release.sh"
bash -n "$BOOTSTRAP"

echo "[contracts] 2/5 Checking --dry-run with valid synthetic coordinates"
RELEASE_LIB_REPO="git@github.com:example-org/release-lib.git" \
RELEASE_LIB_REF="v0.1.0" \
RELEASE_LIB_SHA="0123456789abcdef0123456789abcdef01234567" \
SOURCE_REPO="git@github.com:example-org/app-source.git" \
  bash "$BOOTSTRAP" --dry-run

echo "[contracts] 3/5 Checking fail-closed behavior on missing vars and debug mode"
if env -i PATH="$PATH" bash "$BOOTSTRAP" -- manifest validate >/dev/null 2>&1; then
  echo "[contracts] ERROR: Expected bootstrap-release.sh to fail closed when vars are missing." >&2
  exit 1
fi
if RUNNER_DEBUG=1 bash "$BOOTSTRAP" --dry-run >/dev/null 2>&1; then
  echo "[contracts] ERROR: Expected bootstrap-release.sh to refuse RUNNER_DEBUG=1." >&2
  exit 1
fi

echo "[contracts] 4/5 Checking 40-hex SHA-pinned GitHub Actions across workflows"
python3 -B - "$REPO_ROOT" <<'PY'
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])
wf_dir = root / ".github" / "workflows"
errors = []

for wf in sorted(wf_dir.glob("*.yml")):
    txt = wf.read_text(encoding="utf-8")
    for m in re.finditer(r"^\s*-?\s*uses:\s*([^\s#]+)", txt, re.MULTILINE):
        ref = m.group(1).strip("'\"")
        if ref.startswith("./"):
            continue
        if not re.fullmatch(r"[^@]+@[0-9a-f]{40}", ref):
            errors.append(f"Unpinned action in {wf.name}: {ref}")

# Public-Repo Safety Invariant: zero private repo slugs, SSH repo literals, or local paths.
forbidden = [
    ("private org repository slug", re.compile(r"\b(?:omnisolo-llc/(?!vibe-space\b)[a-z0-9._-]+|glintair/(?!glintair-release\b)[a-z0-9._-]+)\b", re.I)),
    ("hardcoded SSH git URL", re.compile(r"(?:git@|ssh://git@)[A-Za-z0-9._-]+[:/](?!example-org/)", re.I)),
    ("local home path", re.compile(r"(?:/home/(?!runner\b|ubuntu\b)|/Users/(?!runner\b))")),
    ("private key literal", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
]
for fp in root.rglob("*"):
    if not fp.is_file() or ".git" in fp.parts or ".jj" in fp.parts:
        continue
    if fp.name == "test-contracts.sh":
        continue
    txt = fp.read_text(encoding="utf-8", errors="ignore")
    for label, pat in forbidden:
        if pat.search(txt):
            errors.append(f"Forbidden {label} in {fp.relative_to(root)}")

if errors:
    for e in errors:
        print(f"[contracts] ERROR: {e}", file=sys.stderr)
    sys.exit(1)
PY

echo "[contracts] 5/5 Checking no private Cargo/npm manifests committed"
for disallowed in Cargo.toml Cargo.lock package.json package-lock.json; do
  if [ -e "$REPO_ROOT/$disallowed" ]; then
    echo "[contracts] ERROR: Public release repo must not commit $disallowed" >&2
    exit 1
  fi
done

echo "[contracts] All public release contracts passed."
