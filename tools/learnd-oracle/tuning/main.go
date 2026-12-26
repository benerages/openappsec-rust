// The tuning-oracle calls the rules of the Go tuning service with the cases of docs/learnd/behaviour/steps.md and
// writes the answers. Most of the rules are not exported, so build.sh puts this file into their package as a test.
//
//	tuning-oracle < cases.jsonl > answers.jsonl
package tuning

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"openappsec.io/log"
	s3repository "openappsec.io/smartsync-tuning/internal/pkg/db/s3"
	"openappsec.io/smartsync-tuning/internal/pkg/db/sharedstorage"
	"openappsec.io/smartsync-tuning/internal/pkg/policy"
	"openappsec.io/smartsync-tuning/internal/pkg/query/pg"
	"openappsec.io/smartsync-tuning/models"
)

const (
	oracleRuns   = 8
	oracleTenant = "T"
)

var oracleErr = errors.New("the oracle was told to fail here")

type oracleFinding struct {
	Kind        string   `json:"kind"`
	Title       string   `json:"title"`
	Severity    string   `json:"severity"`
	Count       int64    `json:"count"`
	Sources     int64    `json:"sources"`
	URLs        int64    `json:"urls"`
	AttackTypes []string `json:"attack_types"`
	Logs        []int64  `json:"logs"`
	AssetName   string   `json:"asset_name"`
}

func (f oracleFinding) row() models.TuningQueryData {
	return models.TuningQueryData{AssetName: f.AssetName, Severity: f.Severity, SourcesCount: f.Sources, URLsCount: f.URLs,
		Count: f.Count, AttackTypes: f.AttackTypes, LogIDs: f.Logs, ExtraFieldName: f.Kind, ExtraFieldValue: f.Title}
}

type oracleSeverity struct {
	Total    int64 `json:"total"`
	High     int64 `json:"high"`
	Critical int64 `json:"critical"`
}

func (s oracleSeverity) row() models.SeverityStatsData {
	return models.SeverityStatsData{TotalRequests: s.Total, HighSeverityRequests: s.High, CriticalSeverityRequests: s.Critical}
}

type oracleTrusted struct {
	Trusted []string `json:"trusted"`
	Wanted  int      `json:"wanted"`
}

func (t oracleTrusted) policy() models.TrustedSourcesPolicy {
	result := models.TrustedSourcesPolicy{NumOfSources: t.Wanted}
	for _, value := range t.Trusted {
		result.SourcesIdentifiers = append(result.SourcesIdentifiers, models.Identifier{Value: value})
	}
	return result
}

// oracleFiles is a storage with these files, some of which cannot be read or written
type oracleFiles struct {
	Files   map[string]string `json:"files"`
	FailGet []string          `json:"fail_get"`
	FailPut []string          `json:"fail_put"`
}

type oracleCase struct {
	ID   int64 `json:"id"`
	Runs *int  `json:"runs"`

	Collapse *[]oracleFinding `json:"collapse"`
	Enough   *struct {
		Severity string          `json:"severity"`
		Count    int64           `json:"count"`
		Requests *oracleSeverity `json:"requests"`
	} `json:"enough"`
	Level *struct {
		Level       int      `json:"level"`
		Hours       float64  `json:"hours"`
		Requests    int64    `json:"requests"`
		Previous    int64    `json:"previous"`
		Web         int64    `json:"web"`
		Ratio       float64  `json:"ratio"`
		Suggestions []string `json:"suggestions"` // severities
		Decisions   int      `json:"decisions"`
		oracleTrusted
	} `json:"level"`
	Trusted *[]string `json:"trusted"`
	Tooltip *struct {
		Level    int     `json:"level"`
		Hours    float64 `json:"hours"`
		Requests int64   `json:"requests"`
		Previous int64   `json:"previous"`
		oracleTrusted
	} `json:"tooltip"`
	Recommendation *struct {
		Level           int      `json:"level"`
		Suggestions     []string `json:"suggestions"` // severities
		MissingRequests bool     `json:"missing_requests"`
		MissingHours    bool     `json:"missing_hours"`
		Mode            string   `json:"mode"`
		Mitigation      string   `json:"mitigation"`
		Policy          *string  `json:"policy"`
	} `json:"recommendation"`
	Decide *struct {
		Asset   string          `json:"asset"`
		Request json.RawMessage `json:"request"`
		oracleFiles
	} `json:"decide"`
	Show *struct {
		What  string `json:"what"`
		Asset string `json:"asset"`
		oracleFiles
	} `json:"show"`
	Run *struct {
		Now      int64                      `json:"now"`
		Assets   []string                   `json:"assets"`
		Policy   *string                    `json:"policy"`
		Findings map[string][]oracleFinding `json:"findings"`
		General  map[string]struct {
			Count    int64 `json:"count"`
			URLs     int64 `json:"urls"`
			Sources  int64 `json:"sources"`
			Elapsed  int64 `json:"elapsed"`
			Begin    int64 `json:"begin"`
			Requests int64 `json:"requests"`
		} `json:"general"`
		Severity   map[string]oracleSeverity `json:"severity"`
		Exceptions []struct {
			ID     string `json:"id"`
			Asset  string `json:"asset"`
			Last   string `json:"last"`
			Hits   int64  `json:"hits"`
			Shared int64  `json:"shared"`
		} `json:"exceptions"`
		FailQuery string `json:"fail_query"`
		oracleFiles
	} `json:"run"`
}

type oracleAnswer struct {
	In    []int           `json:"in,omitempty"`
	Value json.RawMessage `json:"value"`
}

// oracleStorage answers the HTTP clients of the service
type oracleStorage struct {
	oracleFiles
	mu      sync.Mutex
	files   map[string][]byte
	written map[string]json.RawMessage
}

func newOracleStorage(files oracleFiles) *oracleStorage {
	s := &oracleStorage{oracleFiles: files, files: map[string][]byte{}, written: map[string]json.RawMessage{}}
	for name, text := range files.Files {
		s.files[name] = []byte(text)
	}
	return s
}

func (s *oracleStorage) RoundTrip(request *http.Request) (*http.Response, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name := path.Clean(strings.TrimLeft(strings.TrimPrefix(request.URL.Path, "/api/"), "/")) // like the real storage
	status, body := http.StatusOK, []byte(nil)
	switch request.Method {
	case http.MethodGet:
		data, found := s.files[name]
		body = data
		if slices.Contains(s.FailGet, name) {
			status, body = http.StatusInternalServerError, nil
		} else if !found {
			status = http.StatusNotFound
		}
	case http.MethodPut:
		data, err := io.ReadAll(request.Body)
		if err != nil {
			return nil, err
		}
		if slices.Contains(s.FailPut, name) {
			status = http.StatusInternalServerError
			break
		}
		var value bytes.Buffer
		if err := json.Compact(&value, data); err != nil {
			return nil, err
		}
		s.files[name], s.written[name] = data, s.withoutNewIDs(value.Bytes())
	default:
		status = http.StatusMethodNotAllowed
	}
	return &http.Response{StatusCode: status, Status: strconv.Itoa(status) + " " + http.StatusText(status),
		Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)), Request: request}, nil
}

var oracleID = regexp.MustCompile(`"id":"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"`)

// withoutNewIDs replaces the ids that were not in a file before, as they are different each time
func (s *oracleStorage) withoutNewIDs(data []byte) []byte {
	return oracleID.ReplaceAllFunc(data, func(id []byte) []byte {
		for _, text := range s.Files {
			if strings.Contains(text, string(id)) {
				return id
			}
		}
		return []byte(`"id":"new"`)
	})
}

type oracleSettings struct{ policyPath string }

func (c oracleSettings) GetString(key string) (string, error) {
	if key == "policy.path" {
		return c.policyPath, nil
	}
	return "storage", nil
}

func (oracleSettings) GetInt(string) (int, error) { return criteriaTuningCountThresholdDefault, nil }
func (oracleSettings) IsSet(string) bool          { return true }
func (oracleSettings) Get(string) interface{}     { return criteriaTuningRatioThresholdDefault }

// oracleQueries gives the answers of the case in the place of the database
type oracleQueries struct {
	LogRepositoryAdapter
	pg.QueriesGen
	tuning, general, severity, exceptions models.TenantResponse
	fail                                  string
}

func (q *oracleQueries) answer(name string, response models.TenantResponse) (models.QueryResponse, error) {
	if q.fail == name {
		return models.QueryResponse{}, oracleErr
	}
	return models.QueryResponse{oracleTenant: response}, nil
}

func (q *oracleQueries) TuneLogQuery(context.Context, string) (models.QueryResponse, error) {
	return q.answer("tuning", q.tuning)
}

func (q *oracleQueries) GeneralLogQuery(context.Context, string) (models.QueryResponse, error) {
	return q.answer("general", q.general)
}

func (q *oracleQueries) SeverityLogQuery(context.Context, string) (models.QueryResponse, error) {
	return q.answer("severity", q.severity)
}

func (q *oracleQueries) ExceptionsLogQuery(context.Context, string) (models.QueryResponse, error) {
	return q.answer("exceptions", q.exceptions)
}

func (q *oracleQueries) GenerateLogQuery(event models.TuneEvent, assetName string) string {
	return q.QueriesGen.GenerateLogQuery(event, assetName)
}

// oracleService is the service with the adapters that it uses itself, except for the database
func oracleService(t *testing.T, storage *oracleStorage, queries LogRepositoryAdapter, policyText *string) *StandAlone {
	http.DefaultTransport = storage // the clients of the adapters use it
	settings := oracleSettings{filepath.Join(t.TempDir(), "policy")}
	if policyText != nil {
		oracleCheck(os.WriteFile(settings.policyPath, []byte(*policyText), 0o600))
	}
	db, err := sharedstorage.NewAdapter(settings)
	oracleCheck(err)
	s3, err := s3repository.NewAdapter(settings)
	oracleCheck(err)
	details, err := policy.NewAdapter(settings)
	oracleCheck(err)
	return NewStandAlone(settings, queries, db, details, s3, details)
}

func oracleCheck(err error) {
	if err != nil {
		panic(err)
	}
}

func oracleSuggestions(severities []string) (events []models.TuneEvent) {
	for _, severity := range severities {
		events = append(events, models.TuneEvent{Severity: severity})
	}
	return events
}

func oracleShuffle[T any](id int64, run int, list []T) {
	if run > 0 {
		random := rand.New(rand.NewPCG(uint64(id), uint64(run)))
		random.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })
	}
}

type oracleWritten struct {
	Error   string                     `json:"error"`
	Written map[string]json.RawMessage `json:"written"`
}

func (s *oracleStorage) result(err error) oracleWritten {
	return oracleWritten{oracleText(err), s.written}
}

func oracleText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// run answers a case once. In the first run the findings have the order of the case, later any other.
func (c *oracleCase) run(t *testing.T, run int) any {
	ctx := context.Background()
	switch {
	case c.Collapse != nil:
		rows := []models.TuningQueryData{}
		for _, finding := range *c.Collapse {
			rows = append(rows, finding.row())
		}
		oracleShuffle(c.ID, run, rows)
		left := []oracleFinding{}
		for _, row := range collapse(rows) {
			left = append(left, oracleFinding{row.ExtraFieldName, row.ExtraFieldValue, row.Severity, row.Count, row.SourcesCount,
				row.URLsCount, row.AttackTypes, row.LogIDs, row.AssetName})
		}
		return left
	case c.Enough != nil:
		var requests models.GroupedResponse
		if c.Enough.Requests != nil {
			requests = append(requests, c.Enough.Requests.row())
		}
		return checkTuningCriteria(models.TuningQueryData{Severity: c.Enough.Severity, Count: c.Enough.Count}, requests,
			criteria{criteriaTuningCountThresholdDefault, criteriaTuningRatioThresholdDefault})
	case c.Level != nil: // the same choice as in processStats
		in := c.Level
		level, previous := in.Level, in.Previous
		if level == readinessNoData && in.Hours > readinessKindergartenTimeThreshold &&
			in.Requests > readinessKindergartenRequestsThreshold {
			level, previous = recoverReadiness(in.Hours, models.GeneralStatsData{TotalRequests: in.Requests, Count: in.Web}, in.policy())
		} else {
			next := readinessLevel(in.Level, int64(in.Hours), in.Requests, in.Previous, in.Ratio, oracleSuggestions(in.Suggestions),
				make([]models.TuneEvent, in.Decisions), in.policy())
			if next > level {
				level, previous = next, in.Requests
			}
		}
		return map[string]int64{"level": int64(level), "previous": previous}
	case c.Trusted != nil:
		return countTrustedSources(oracleTrusted{Trusted: *c.Trusted}.policy())
	case c.Tooltip != nil:
		in := c.Tooltip
		text, _ := readinessTooltip(in.Level, in.Requests, in.Previous, time.Duration(in.Hours*float64(time.Hour)), in.policy())
		return map[string]string{"name": readinessDisplayName(in.Level), "text": text}
	case c.Recommendation != nil:
		in := c.Recommendation
		number := recommendationLevel(in.Level, oracleSuggestions(in.Suggestions))
		missing := readinessNextLevelRequirements{}
		if in.MissingRequests {
			missing.requests = 1
		}
		if in.MissingHours {
			missing.learningHours = 1
		}
		stats := models.Statistics{AssetInfo: models.AssetInfo{TenantID: oracleTenant, AssetID: "A"}, Readiness: in.Level,
			Recommendation: number, MitigationMode: in.Mode, MitigationLevel: in.Mitigation}
		service := oracleService(t, newOracleStorage(oracleFiles{}), nil, in.Policy)
		return map[string]any{"number": number, "name": recommendationDisplayName(number),
			"text": service.recommendationToolTip(ctx, &stats, missing)}
	case c.Decide != nil:
		var events []models.TuneEvent
		if err := json.Unmarshal(c.Decide.Request, &events); err != nil {
			return oracleWritten{oracleText(err), nil}
		}
		storage := newOracleStorage(c.Decide.oracleFiles)
		err := oracleService(t, storage, nil, nil).PostTuningEvents(ctx, oracleTenant, c.Decide.Asset, "", events)
		return storage.result(err)
	case c.Show != nil:
		service := oracleService(t, newOracleStorage(c.Show.oracleFiles), nil, nil)
		var body []byte
		var err error
		switch c.Show.What {
		case "statistics":
			body, err = service.GetStats(ctx, oracleTenant, c.Show.Asset)
		case "tuning":
			body, err = service.GetTuningEvents(ctx, oracleTenant, c.Show.Asset)
		case "review":
			body, err = service.GetTuningEventsReview(ctx, oracleTenant, c.Show.Asset, "")
		default:
			panic("what is to be shown?")
		}
		if err != nil {
			body = nil
		}
		return map[string]any{"error": oracleText(err), "body": json.RawMessage(body)}
	case c.Run != nil:
		in := c.Run
		queries := &oracleQueries{tuning: models.TenantResponse{}, general: models.TenantResponse{},
			severity: models.TenantResponse{}, exceptions: models.TenantResponse{}, fail: in.FailQuery}
		for asset, findings := range in.Findings {
			rows := models.GroupedResponse{}
			for _, finding := range findings {
				rows = append(rows, finding.row())
			}
			oracleShuffle(c.ID, run, rows)
			queries.tuning[asset] = rows
		}
		for asset, row := range in.General {
			queries.general[asset] = models.GroupedResponse{models.GeneralStatsData{SourcesCount: row.Sources, URLsCount: row.URLs,
				Count: row.Count, ElapsedTime: row.Elapsed, StartupTime: row.Begin, TotalRequests: row.Requests}}
		}
		for asset, row := range in.Severity {
			queries.severity[asset] = models.GroupedResponse{row.row()}
		}
		for i, row := range in.Exceptions {
			queries.exceptions[strconv.Itoa(i)] = models.GroupedResponse{models.ExceptionsData{ExceptionID: row.ID, AssetID: row.Asset,
				LastHitEvent: row.Last, HitCountPerAsset: row.Hits, HitCountPerException: row.Shared}}
		}
		request := models.ProcessTenantNotification{TenantID: oracleTenant}
		for _, asset := range in.Assets {
			request.Assets = append(request.Assets, models.ProcessAsset{MgmtID: asset})
		}
		storage := newOracleStorage(in.oracleFiles)
		service := oracleService(t, storage, queries, in.Policy)
		time.Sleep(time.Until(time.Unix(in.Now, 0))) // the clock of a bubble begins on 2000-01-01
		return storage.result(service.ProcessTable(ctx, request))
	}
	panic("no kind of case")
}

func (c *oracleCase) check() error {
	kinds := 0
	for _, there := range []bool{c.Collapse != nil, c.Enough != nil, c.Level != nil, c.Trusted != nil, c.Tooltip != nil,
		c.Recommendation != nil, c.Decide != nil, c.Show != nil, c.Run != nil} {
		if there {
			kinds++
		}
	}
	if c.ID < 1 || kinds != 1 || c.Runs != nil && *c.Runs < 1 {
		return fmt.Errorf("a case needs an id from 1 on, exactly one kind, and at least one run")
	}
	return nil
}

func oracleEncode(value any) []byte {
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	oracleCheck(encoder.Encode(value))
	return bytes.TrimSpace(out.Bytes())
}

var oracleOut *bufio.Writer

func TestOracle(t *testing.T) {
	in := bufio.NewReaderSize(os.Stdin, 1<<20)
	for number := 1; ; number++ {
		line, err := in.ReadBytes('\n')
		if err == io.EOF && len(line) == 0 {
			return
		}
		c := &oracleCase{}
		if err == nil {
			decoder := json.NewDecoder(bytes.NewReader(line))
			decoder.DisallowUnknownFields()
			err = decoder.Decode(c)
		}
		if err == nil {
			err = c.check()
		}
		if err != nil {
			t.Fatalf("line %v: %v", number, err)
		}
		runs := oracleRuns
		if c.Runs != nil {
			runs = *c.Runs
		}
		var answers []oracleAnswer
		for run := range runs {
			var value []byte
			synctest.Test(t, func(t *testing.T) { value = oracleEncode(c.run(t, run)) })
			place := slices.IndexFunc(answers, func(answer oracleAnswer) bool { return bytes.Equal(answer.Value, value) })
			if place < 0 {
				place = len(answers)
				answers = append(answers, oracleAnswer{Value: value})
			}
			answers[place].In = append(answers[place].In, run)
		}
		if len(answers) == 1 {
			answers[0].In = nil
		}
		_, err = fmt.Fprintf(oracleOut, "%s\n", oracleEncode(struct {
			ID      int64          `json:"id"`
			Runs    int            `json:"runs"`
			Answers []oracleAnswer `json:"answers"`
		}{c.ID, runs, answers}))
		oracleCheck(err)
	}
}

func TestMain(m *testing.M) {
	oracleOut = bufio.NewWriterSize(os.Stdout, 1<<20)
	os.Stdout = os.Stderr // for the messages of the test program
	os.Args = append(os.Args[:1], "-test.run=^TestOracle$")
	log.SetOutput(io.Discard)
	oracleCheck(log.SetLevel("error"))
	code := m.Run()
	oracleCheck(oracleOut.Flush())
	os.Exit(code)
}
