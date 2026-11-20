#!/usr/bin/env bash
# Reproduce the "real servers" section of the README.
# Each server is started by npx and confined to mcpfuzz's temporary sandbox.
# Usage: npm run build && bash scripts/scan-real-servers.sh
set -u
cd "$(dirname "$0")/.."
out=reports/real
mkdir -p "$out"

run() {
  local name=$1; shift
  node dist/cli.js --no-color --dynamic --min-severity low --fail-on none \
    --out "$out/$name.json" --sarif "$out/$name.sarif" "$@" > "$out/$name.txt" 2>&1
  echo "$name: exit $?"
}

run server-filesystem --allow-destructive npx -y @modelcontextprotocol/server-filesystem@2026.8.31 '{sandbox}'
run server-everything npx -y @modelcontextprotocol/server-everything@2.3.1
run server-memory --allow-destructive --env 'MEMORY_FILE_PATH={sandbox}/memory.jsonl' npx -y @modelcontextprotocol/server-memory@2.2.1

node scripts/summarize-reports.mjs "$out"/*.json
