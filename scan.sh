#!/bin/bash
# Scan complet des wallets, puis envoi du résultat dans la branche data (lue par l'app). Environ 9 minutes.
set -e
R=$(cd "$(dirname "$0")" && pwd); D=$(mktemp -d); cd "$R"
git fetch -q origin data && git worktree add -q --detach "$D/w" FETCH_HEAD
cp "$R/scan.mjs" "$D/scan.mjs"; cd "$D/w"
NODE_USE_ENV_PROXY=1 LISTEN=${LISTEN:-60} MAX=${MAX:-150} BUDGET=${BUDGET:-440} timeout 560 node --no-warnings "$D/scan.mjs"
git add wallets.json seen.json && git commit -qm "Scan des wallets" && git push -q origin HEAD:data && echo "ENVOYE"
cd "$R" && git worktree remove --force "$D/w"
