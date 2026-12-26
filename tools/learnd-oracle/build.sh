#!/bin/bash
# Build learning-oracle and tuning-oracle from the public Go code of the learning services.
#   build.sh <directory for the programs>
# The code comes from fixed commits and is not changed: main.go is only laid over it while it is built.
# It needs git and docker, and only gives programs for x86_64, like the images of the services.
set -euo pipefail
GO=golang:1.27-alpine # as in the images
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"
out=$(cd "$1" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fetch() { # repository, commit, directory
  git init -q "$work/$3"
  git -C "$work/$3" fetch -q --depth 1 "https://github.com/benerages/$1.git" "$2"
  git -C "$work/$3" checkout -q FETCH_HEAD
}
go_build() { # directory, place of main.go in the code, arguments of go
  local source=$1 place=$2
  shift 2
  mkdir -p "$work/$source.overlay"
  cp "$here/$source/main.go" "$work/$source.overlay/main.go"
  echo "{\"Replace\":{\"/src/$place\":\"/overlay/main.go\"}}" > "$work/$source.overlay/overlay.json"
  docker run --rm --platform linux/amd64 --memory 4g --tmpfs /tmp:exec,mode=1777,size=3g --user "$(id -u):$(id -g)" \
    -e HOME=/tmp -e GOPATH=/tmp/go -e GOCACHE=/tmp/cache -e CGO_ENABLED=0 -e GOFLAGS=-mod=readonly \
    -v "$work/$source:/src:ro" -v "$work/$source.overlay:/overlay:ro" -v "$out:/out" -w /src "$GO" \
    go "$@"
  # the code is still the one of the commit
  test -z "$(git -C "$work/$source" status --porcelain)"
}

fetch openappsec-smartsync 6630ec0a100fe8e4e7e4f52c5153686b76be5e6e learning       # v1.1.38-5
fetch openappsec-smartsync-tuning a2fb84151faaf808f909516bb92213cf84d35bde tuning  # v1.1.38-3
go_build learning cmd/learning-oracle/main.go \
  build -trimpath -overlay /overlay/overlay.json -o /out/learning-oracle ./cmd/learning-oracle
go_build tuning internal/app/tuningdomain/v2/oracle_test.go \
  test -c -vet=off -trimpath -overlay /overlay/overlay.json -o /out/tuning-oracle ./internal/app/tuningdomain/v2

# for comparison: the compiler here, and the one of the released images
docker run --rm --memory 1g "$GO" go version
for image in openappsec-smartsync:1.1.38-5 openappsec-smartsync-tuning:1.1.38-3; do
  container=$(docker create "ghcr.io/benerages/$image")
  docker cp -q "$container:/go/bin/app" "$work/app"
  docker rm "$container" > /dev/null
  docker run --rm --memory 1g -v "$work/app:/app:ro" "$GO" go version -m /app | grep -E '^/app|vcs.revision'
done
