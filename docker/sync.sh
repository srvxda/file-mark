#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
for pair in ws:servws sb:servsb xy:servxy; do
  short=${pair%%:*}
  src=${pair##*:}
  mkdir -p "docker/$short"
  sed -E "s/^([[:space:]]*v0[2-9]: ')[^']*(',)$/\1\2/" "$src/index.js" > "docker/$short/index.js.tmp"
  mv "docker/$short/index.js.tmp" "docker/$short/index.js"
  cp "$src/package.json" "docker/$short/package.json"
  grep -Eq "^[[:space:]]*v01: '11111111-1111-1111-1111-111111111111',$" "docker/$short/index.js"
  if grep -Eq "^[[:space:]]*v0[2-9]: '[^']+',$" "docker/$short/index.js"; then
    echo "ERROR: docker/$short/index.js config block not cleared" >&2
    exit 1
  fi
  echo "docker/$short synced from $src"
done
