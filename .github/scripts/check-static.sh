#!/bin/sh
# Usage: check-static.sh FILE x86_64|aarch64
# Fails unless FILE is a statically linked program for that architecture.
set -eu

case "$2" in
  x86_64) arch='x86-64' ;;
  aarch64) arch='ARM aarch64' ;;
  *) echo "unknown architecture '$2'" >&2; exit 1 ;;
esac

info=$(file -b "$1")
echo "$1: $info"
case "$info" in
  ELF*", $arch, "*) ;;
  *) echo "not a program for $2" >&2; exit 1 ;;
esac
# file says "static-pie linked" when the program can also be loaded at any address
case "$info" in
  *", statically linked"* | *", static-pie linked"*) ;;
  *) echo "not statically linked" >&2; exit 1 ;;
esac
