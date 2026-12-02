#!/usr/bin/env bash
# run_batch.sh <list.txt> <outdir>   (resumable; macOS-safe)
set -u
LIST="${1:?usage: run_batch.sh <list.txt> <outdir>}"
OUT="${2:?usage: run_batch.sh <list.txt> <outdir>}"
mkdir -p "$OUT" packages artifacts
n=0; total=0
while read -r name version _; do
  [ -z "${name:-}" ] && continue
  case "$name" in \#*) continue;; esac
  total=$((total+1))
  safe=$(printf '%s@%s' "$name" "$version" | tr '/@' '__')
  if [ -f "$OUT/$safe.json" ]; then echo "skip (done): $name@$version"; continue; fi
  echo "=== [$total] $name@$version ==="
  rm -rf artifacts/* 2>/dev/null
  docker run --rm \
    -v "$PWD/packages/:/nodetaint/packageData:rw" \
    -v "$PWD/artifacts/:/nodetaint/analysisArtifacts:rw" \
    nodemedic-fine:latest \
    --package="$name" --version="$version" --mode=full \
    > "$OUT/$safe.log" 2>&1
  if [ -f artifacts/results.json ]; then cp artifacts/results.json "$OUT/$safe.json";
  else echo '{"rows":[]}' > "$OUT/$safe.json"; fi
  n=$((n+1))
done < "$LIST"
echo "Done — $n newly processed. Results in $OUT/"