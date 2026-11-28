#!/usr/bin/env bash
# 端到端冒烟：把只读夹具复制到 target/smoke-store 后走完整隔离-恢复流程。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SMOKE="$ROOT/target/smoke-store"
BIN="$ROOT/target/debug/qart"

mkdir -p "$SMOKE"
cp -r "$ROOT/tests/fixtures/store-alpha/." "$SMOKE/"

echo "== quarantine =="
"$BIN" --store "$SMOKE" quarantine --artifact app --version 1.1.0 \
  --operator alice --reason "污染指纹"

echo "== frozen publish (expect E1004, exit 2) =="
"$BIN" --store "$SMOKE" publish --channel canary --artifact app \
  --version 1.1.0 --operator alice || true

echo "== recover-request =="
REQ=$("$BIN" --store "$SMOKE" recover-request --version app@1.1.0 \
  --channel stable --requester alice --reason "清理完成")
echo "$REQ"
RID=$(echo "$REQ" | sed -n 's/.*"requestId": *"\([^"]*\)".*/\1/p')

echo "== self-confirm (expect E1009, exit 2) =="
"$BIN" --store "$SMOKE" recover-decide --request "$RID" \
  --confirmer alice --approve || true

echo "== second-person approve =="
"$BIN" --store "$SMOKE" recover-decide --request "$RID" \
  --confirmer bob --approve --note "复核通过"

echo "== stable channel after recovery =="
"$BIN" --store "$SMOKE" catalog

echo "== audit evidence =="
"$BIN" --store "$SMOKE" quarantine-list
