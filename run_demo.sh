#!/usr/bin/env bash
# End-to-end demo: start the hostile feed service, run the agent against it
# over HTTP, verify the audit chain, then run the test suite.
set -euo pipefail

cd "$(dirname "$0")"
PORT="${PORT:-8099}"
AUDIT="audit.log.jsonl"

rm -f "$AUDIT"

echo "==> starting mock warehouse feed on port $PORT"
python -m uvicorn mock_service.server:app --port "$PORT" --log-level warning &
SERVER_PID=$!
trap 'kill $SERVER_PID 2>/dev/null || true' EXIT

for _ in $(seq 1 40); do
  if curl -sf "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; then break; fi
  sleep 0.25
done

echo
echo "==> 1. agent against the live feed over HTTP"
python run.py --url "http://127.0.0.1:$PORT/feed/batch" --audit "$AUDIT"

echo
echo "==> 2. same agent, CSV feed (different format, identical guarantees)"
python run.py --url "http://127.0.0.1:$PORT/feed/batch.csv" --audit "$AUDIT"

echo
echo "==> 3. server lies about its content type; ingestion refuses to guess"
python run.py --url "http://127.0.0.1:$PORT/feed/lying" || true

echo
echo "==> 4. audit chain verification"
python run.py --verify-audit "$AUDIT"

echo
echo "==> 5. test suite"
python -m pytest -q

echo
echo "demo complete."
