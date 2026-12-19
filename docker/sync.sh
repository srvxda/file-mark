#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
test -f docker/launcher-go/main.go
test -f docker/launcher-go/index.html.gz
echo "docker go launcher ready"
