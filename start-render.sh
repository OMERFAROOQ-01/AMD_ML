#!/bin/sh
set -eu

uvicorn api_server:app --host 127.0.0.1 --port 8000 &
streamlit run app.py --server.address=127.0.0.1 --server.port=8501 --server.headless=true &
exec caddy run --config /app/Caddyfile.render --adapter caddyfile
