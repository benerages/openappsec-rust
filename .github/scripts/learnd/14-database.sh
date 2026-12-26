#!/bin/bash
# Test the database of the role `tuning` with PostgreSQL, and compare it with the service in Go: with its
# released image, and with its queries, which tools/learnd-oracle/database/main.go calls.
# The image and the program in Go are for x86_64. On aarch64 the comparisons do not run.
#   TUNING_IMAGE     another image of the service, for example one that was built from its code
#   DATABASE_ORACLE  the program in Go, if it was built before, with tableSchema.json next to it
set -euo pipefail
POSTGRES=postgres:18-alpine
GO=golang:1.27-alpine # as in the images
TUNING=${TUNING_IMAGE:-ghcr.io/benerages/openappsec-smartsync-tuning:1.1.38-3}
COMMIT=a2fb84151faaf808f909516bb92213cf84d35bde # v1.1.38-3
here=$PWD
prefix=learnd-14-$$-$RANDOM # a name is used once
work=$(mktemp -d)
containers=()
clean() {
  if [ ${#containers[@]} -gt 0 ]; then docker rm -f "${containers[@]}" > /dev/null 2>&1 || true; fi
  docker network rm "$prefix" > /dev/null 2>&1 || true
  rm -rf "$work"
}
trap clean EXIT

# all of ASCII that can be printed, a letter outside of it, and a space at both ends
password=$(printf ' %b\303\251 ' "$(printf '\\x%x' $(seq 32 126))")
export LEARND_DATABASE_PASSWORD=$password

database() { # name, time zone
  # the log of the transactions is in the memory too, so it gets less space than usual
  containers+=("$prefix-$1")
  docker run -d --rm --name "$prefix-$1" --network "$prefix" --memory 1g --tmpfs /var/lib/postgresql \
    -p 127.0.0.1::5432 -e POSTGRES_PASSWORD="$password" "$POSTGRES" -c timezone="$2" -c max_wal_size=128MB > /dev/null
}
address() { # name, port
  docker port "$prefix-$1" "$2" | head -n 1
}
wait_for_database() { # name
  for _ in $(seq 300); do
    # by the network address, as the server only listens there after its first start
    if docker exec "$prefix-$1" sh -c 'pg_isready -q -h "$(hostname -i)" -U postgres'; then return; fi
    sleep 0.2
  done
  docker logs "$prefix-$1" >&2
  echo "the database $1 does not answer" >&2
  exit 1
}
build_oracle() {
  local code=$work/code
  git init -q "$code"
  git -C "$code" fetch -q --depth 1 https://github.com/benerages/openappsec-smartsync-tuning.git "$COMMIT"
  git -C "$code" checkout -q FETCH_HEAD
  mkdir "$work/overlay"
  cp tools/learnd-oracle/database/main.go "$work/overlay/main.go"
  echo '{"Replace":{"/src/cmd/database-oracle/main.go":"/overlay/main.go"}}' > "$work/overlay/overlay.json"
  mkdir "$work/out"
  docker run --rm --memory 4g --tmpfs /tmp:exec,mode=1777,size=3g --user "$(id -u):$(id -g)" \
    -e HOME=/tmp -e GOPATH=/tmp/go -e GOCACHE=/tmp/cache -e CGO_ENABLED=0 -e GOFLAGS=-mod=readonly \
    -v "$code:/src:ro" -v "$work/overlay:/overlay:ro" -v "$work/out:/out" -w /src "$GO" \
    go build -trimpath -overlay /overlay/overlay.json -o /out/database-oracle ./cmd/database-oracle
  # the code is still the one of the commit
  test -z "$(git -C "$code" status --porcelain)"
}

docker network create "$prefix" > /dev/null
database utc UTC
database zurich Europe/Zurich
options=(--include-ignored --test-threads=1 --nocapture)
if [ "$ARCH" = x86_64 ]; then
  database go UTC
  if [ -n "${DATABASE_ORACLE:-}" ]; then
    # built before, with the schema next to it
    mkdir -p "$work/out" "$work/code/configs"
    cp "$DATABASE_ORACLE" "$work/out/database-oracle"
    cp "$(dirname "$DATABASE_ORACLE")/tableSchema.json" "$work/code/configs/"
  else
    build_oracle
  fi
  wait_for_database go
  containers+=("$prefix-tuning")
  docker run -d --rm --name "$prefix-tuning" --network "$prefix" --memory 1g -p 127.0.0.1::80 \
    -e SHARED_STORAGE_HOST=storage.example.com -e QUERY_DB_HOST="$prefix-go" -e QUERY_DB_PASSWORD="$password" \
    "$TUNING" > /dev/null
  LEARND_TUNING=$(address tuning 80)
  LEARND_DATABASE_GO=$(address go 5432)
  export LEARND_TUNING LEARND_DATABASE_GO
  export LEARND_DATABASE_ORACLE="$work/out/database-oracle" LEARND_DATABASE_SCHEMA="$work/code/configs/tableSchema.json"
  for _ in $(seq 300); do
    if curl -fsS -o /dev/null "http://$LEARND_TUNING/health/live" 2> /dev/null; then break; fi
    sleep 0.2
  done
  curl -fsS -o /dev/null "http://$LEARND_TUNING/health/live"
else
  for test in the_table_is_the_table_of_go the_rows_are_equal_to_those_of_go each_query_gives_the_rows_of_go; do
    echo "does not run on $ARCH: $test"
    options+=(--skip "$test")
  done
fi
wait_for_database utc
wait_for_database zurich
LEARND_DATABASE_UTC=$(address utc 5432)
LEARND_DATABASE_ZURICH=$(address zurich 5432)
export LEARND_DATABASE_UTC LEARND_DATABASE_ZURICH
cd "$here"
cargo test --locked --release -p oas-learnd --test database -- "${options[@]}"
