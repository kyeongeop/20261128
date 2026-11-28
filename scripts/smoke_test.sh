#!/usr/bin/env bash
# 端到端冒烟测试：启动 uvicorn，跑通一次完整案件交接。
set -euo pipefail

cd "$(dirname "$0")/.."
SMOKE_DIR="$(mktemp -d)"
export DB_PATH="$SMOKE_DIR/smoke.db"

.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8123 \
    > "$SMOKE_DIR/uvicorn.log" 2>&1 &
SERVER_PID=$!
trap 'kill "$SERVER_PID" 2>/dev/null || true' EXIT

sleep 2
curl -sf http://127.0.0.1:8123/health

ALICE=$(curl -sf -X POST http://127.0.0.1:8123/analysts \
    -H 'Content-Type: application/json' \
    -d '{"username":"alice","display_name":"Alice"}' \
    | .venv/bin/python -c 'import sys,json;print(json.load(sys.stdin)["id"])')
BOB=$(curl -sf -X POST http://127.0.0.1:8123/analysts \
    -H 'Content-Type: application/json' \
    -d '{"username":"bob","display_name":"Bob"}' \
    | .venv/bin/python -c 'import sys,json;print(json.load(sys.stdin)["id"])')

CASE=$(curl -sf -X POST http://127.0.0.1:8123/cases \
    -H "X-Analyst-Id: $ALICE" -H 'Content-Type: application/json' \
    -d '{"title":"冒烟事故"}' \
    | .venv/bin/python -c 'import sys,json;print(json.load(sys.stdin)["id"])')

curl -sf -X POST "http://127.0.0.1:8123/cases/$CASE/events" \
    -H "X-Analyst-Id: $ALICE" -H 'Content-Type: application/json' \
    -d '{"title":"温度告警","occurred_at":"2026-11-28T09:00:00+08:00"}' > /dev/null

HID=$(curl -sf -X POST "http://127.0.0.1:8123/cases/$CASE/handovers" \
    -H "X-Analyst-Id: $ALICE" -H 'Content-Type: application/json' \
    -d "{\"incoming_analyst_id\":$BOB}" \
    | .venv/bin/python -c 'import sys,json;print(json.load(sys.stdin)["id"])')

curl -sf -X POST "http://127.0.0.1:8123/cases/$CASE/handovers/$HID/confirm" \
    -H "X-Analyst-Id: $BOB" > /dev/null

# 旧负责人确认后写入必须被拒（403）。
DENIED=$(curl -s -o /dev/null -w '%{http_code}' -X POST \
    "http://127.0.0.1:8123/cases/$CASE/events" \
    -H "X-Analyst-Id: $ALICE" -H 'Content-Type: application/json' \
    -d '{"title":"旧负责人写入","occurred_at":"2026-11-28T10:00:00+08:00"}')

if [[ "$DENIED" != "403" ]]; then
    echo "期望 403，实际 $DENIED"
    exit 1
fi
echo "冒烟测试通过：交接确认后旧负责人写访问已被拒绝 (403)"
