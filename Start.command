#!/bin/sh
set -eu
cd "$(dirname "$0")"
if ! docker info >/dev/null 2>&1; then
    echo "Start Docker Desktop, wait for it to be ready, then try again." >&2
    exit 1
fi
docker compose up --build --wait
url="http://$(docker compose port grafana 3000)/"
echo "LoGraph is ready at $url"
echo "To stop the demo, run docker compose down in this directory."
if [ "$(uname)" = Darwin ]; then
    open "$url"
elif command -v xdg-open >/dev/null 2>&1; then
    xdg-open "$url" || true
fi
