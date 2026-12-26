// Asks the database with the Go code of the tuning service.
//
// It is laid over the code as cmd/database-oracle/main.go. QUERY_DB_HOST, QUERY_DB_PORT, QUERY_DB_USER and
// QUERY_DB_PASSWORD are as for the service, QUERY_SCHEMA_PATH is its configs/tableSchema.json.
//
// Each line of the input is {"logs":[{"asset":text,"eventType":text,"eventTitle":text,"severity":text}, ...]}.
// Each line of the output has the results of all queries:
// {"findings":{asset:[...]},"general":{...},"severities":{...},"exceptions":{hash:[...]},"logs":[...]}
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"openappsec.io/smartsync-tuning/internal/pkg/query"
	"openappsec.io/smartsync-tuning/internal/pkg/query/pg"
	"openappsec.io/smartsync-tuning/models"
)

// tenant is only a key in the results
const tenant = "T"

type settings struct{}

func (settings) GetString(key string) (string, error) {
	switch key {
	case "query.tenant":
		return tenant, nil
	case "query.db.sslmode":
		return "disable", nil
	}
	name := strings.ToUpper(strings.ReplaceAll(key, ".", "_"))
	value, there := os.LookupEnv(name)
	if !there {
		return "", fmt.Errorf("%s is not set", name)
	}
	return value, nil
}

func (settings) IsSet(string) bool { return true }

func (settings) GetDuration(string) (time.Duration, error) { return 5 * time.Minute, nil }

type question struct {
	Logs []struct {
		Asset string `json:"asset"`
		Type  string `json:"eventType"`
		Title string `json:"eventTitle"`
		// as in a suggestion, so in lower case
		Severity string `json:"severity"`
	} `json:"logs"`
}

type answer struct {
	Findings   models.TenantResponse `json:"findings"`
	General    models.TenantResponse `json:"general"`
	Severities models.TenantResponse `json:"severities"`
	Exceptions models.TenantResponse `json:"exceptions"`
	Logs       []models.Logs         `json:"logs"`
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func main() {
	ctx := context.Background()
	queries, err := pg.NewQueriesGen(settings{})
	check(err)
	adapter, err := query.NewAdapter(ctx, settings{}, queries, pg.NewPQDriver())
	check(err)

	// a tenant without rows is an empty object
	part := func(response models.QueryResponse, err error) models.TenantResponse {
		check(err)
		if response[tenant] == nil {
			return models.TenantResponse{}
		}
		return response[tenant]
	}
	input := bufio.NewScanner(os.Stdin)
	input.Buffer(nil, 16<<20)
	output := json.NewEncoder(os.Stdout)
	for input.Scan() {
		var asked question
		check(json.Unmarshal(input.Bytes(), &asked))
		result := answer{
			Findings:   part(adapter.TuneLogQuery(ctx, tenant)),
			General:    part(adapter.GeneralLogQuery(ctx, tenant)),
			Severities: part(adapter.SeverityLogQuery(ctx, tenant)),
			Exceptions: part(adapter.ExceptionsLogQuery(ctx, tenant)),
			Logs:       []models.Logs{},
		}
		for _, ask := range asked.Logs {
			logs, err := adapter.GetTuningLogs(ctx, ask.Asset, models.TuneEvent{
				EventType: ask.Type, EventTitle: ask.Title, Severity: ask.Severity})
			check(err)
			result.Logs = append(result.Logs, logs)
		}
		check(output.Encode(result))
	}
	check(input.Err())
}
