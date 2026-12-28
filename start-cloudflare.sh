#!/bin/sh
set -eu
uvicorn api_server:app --host 127.0.0.1 --port 8000 &
API_PID=$!
streamlit run app.py --server.address=127.0.0.1 --server.port=8501 &
WEB_PID=$!
cleanup() { kill "$API_PID" "$WEB_PID" 2>/dev/null || true; }
trap cleanup TERM INT EXIT
exec caddy run --config /app/Caddyfile.cloudflare
