#!/usr/bin/env bash
# One-time git setup for the runtime host's MLX-only APPLEWORM node so the overseer can commit/land LOCALLY.
# Nothing leaves the box: the origin is a LOCAL bare repo (no push to another host's shared origin).
# Idempotent: safe to re-run.
set -euo pipefail
export PATH="/opt/homebrew/bin:/opt/homebrew/sbin:$PATH"
ROOT="$HOME/appleworm"
BARE="$HOME/appleworm-origin.git"
cd "$ROOT"

if [ ! -f .gitignore ]; then
  cat > .gitignore <<'EOF'
# Runtime state + large artifacts: the overseer manages these as STATE, not source, so keep the
# baseline lean and commit/land only source (runner/ scripts/ internal/ cmd/ skills/ config/ docs/ *.md).
/work/
/logs/
/tmp/
/submissions/
/findings/
/bin/
/data/
/assets/
/campaigns/
*.log
*.ips
*.ipsw
*.zip
*.dmg
*.tar
*.tar.*
*.gz
node_modules/
.gocache/
.cache/
EOF
fi

if [ ! -d .git ]; then
  git init -q
  git config user.name "APPLEWORM Overseer (runtime host)"
  git config user.email "overseer-runtime-host@local"
  git config commit.gpgsign false
  git add -A
  git commit -q -m "baseline: runtime-host MLX-only APPLEWORM node" || true
  git branch -M main
fi

if [ ! -d "$BARE" ]; then git init -q --bare "$BARE"; fi
if git remote | grep -qx origin; then git remote set-url origin "$BARE"; else git remote add origin "$BARE"; fi
git push -q -u origin main 2>&1 | tail -2 || true

echo "git setup done: ROOT=$ROOT origin=$BARE branch=$(git rev-parse --abbrev-ref HEAD) head=$(git rev-parse --short HEAD)"
echo "tracked files: $(git ls-files | wc -l | tr -d ' ')  dirty: $(git status --porcelain | wc -l | tr -d ' ')"
