#!/bin/bash
# Build the oracles from the public Go code and compare their answers with the recorded ones. Then ask the
# released images of the services and compare with what docs/learnd/behaviour says.
# The images of the services are for x86_64 only, and so are the oracles.
set -euo pipefail
[ "$ARCH" = x86_64 ] || exit 0
oracle=tools/learnd-oracle
programs=$(mktemp -d)
"$oracle/build.sh" "$programs"
failed=0
"$oracle/check.sh" "$programs" || failed=1
"$oracle/services.py" "$OUT" || failed=1
exit "$failed"
