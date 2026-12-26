#!/bin/bash
# Creates a table, stores a row and reads it, once with tokio-postgres and once with lib/pq, for two
# time zones of the server. Both have to print the same.
set -euo pipefail

cargo build --locked --release --target "$TARGET" -p oas-learnd --example database
program="target/$TARGET/release/examples/database"
.github/scripts/check-static.sh "$program" "$ARCH"

folder=$(mktemp -d)
cp .github/scripts/learnd/database.go "$folder/main.go"
docker run --rm --memory 2g -v "$folder:/w" -w /w -e CGO_ENABLED=0 golang:1.27-alpine sh -c \
  'go mod init example.com/database && go get github.com/lib/pq@v1.10.7 && go build -o database .'

for zone in UTC Europe/Zurich; do
  docker run -d --rm --name db --memory 1g --tmpfs /var/lib/postgresql -p 127.0.0.1:5432:5432 \
    -e 'POSTGRES_PASSWORD=artificial/50%@#' postgres:18-alpine -c "timezone=$zone" > /dev/null
  for _ in $(seq 60); do
    if docker exec db pg_isready -q -h 127.0.0.1 -U postgres; then break; fi
    sleep 1
  done
  echo "== the server has $zone"
  TZ=America/New_York "$program" | tee rust.txt
  TZ=America/New_York "$folder/database" | tee go.txt
  diff rust.txt go.txt
  docker stop db > /dev/null
done
