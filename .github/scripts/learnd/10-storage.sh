#!/bin/bash
# Run all tests of the storage, also the one that needs a small file system. It is 256 KiB in memory.
set -euo pipefail
disk=$(mktemp -d)
trap 'sudo umount "$disk" && rmdir "$disk"' EXIT
sudo mount -t tmpfs -o size=256k,mode=1777 tmpfs "$disk"
OAS_LEARND_SMALL_DISK="$disk" \
  cargo test --locked --release -p oas-learnd --test storage -- --include-ignored
