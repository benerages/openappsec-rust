package main

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"

	"github.com/lib/pq"
)

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func main() {
	dsn := url.URL{Scheme: "postgres", User: url.UserPassword("postgres", "artificial/50%@#"),
		Host: "127.0.0.1:5432", Path: "/", RawQuery: "sslmode=disable"}
	db, err := sql.Open("postgres", dsn.String())
	must(err)
	db.SetMaxOpenConns(1)
	var zone, version string
	must(db.QueryRow("SHOW TimeZone").Scan(&zone))
	must(db.QueryRow("SHOW server_version").Scan(&version))
	fmt.Println("zone:", zone, "version:", version)
	var code *pq.Error
	if _, err = db.Exec("INSERT INTO probe VALUES (1)"); errors.As(err, &code) {
		fmt.Println("without the table:", code.Code)
	}
	_, err = db.Exec("CREATE TEMPORARY TABLE probe (at timestamp with time zone, title text, count integer)")
	must(err)
	_, err = db.Exec("INSERT INTO probe VALUES ($1, $2, $3)", "2026-12-26T01:02:03.004Z", `a"b\c`, 7)
	must(err)
	var at, title string
	var count int
	must(db.QueryRow("SELECT at::text, title, count FROM probe WHERE count = $1", 7).Scan(&at, &title, &count))
	fmt.Println("row:", at, title, count)
}
