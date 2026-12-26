#!/bin/bash
# Build the oracles from the public Go code and compare their answers with the recorded ones.
# The images of the services are for x86_64 only, and so are the oracles.
set -euo pipefail
[ "$ARCH" = x86_64 ] || exit 0
oracle=tools/learnd-oracle
programs=$(mktemp -d)
"$oracle/build.sh" "$programs"
"$oracle/check.sh" "$programs"
