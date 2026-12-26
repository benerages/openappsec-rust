// Command learning-oracle runs the steps of docs/learnd/behaviour/steps.md with the Go code of SmartSync and writes
// the answers. build.sh puts this file next to that code; the code itself stays as it is.
//
//	learning-oracle < steps.jsonl > answers.jsonl
package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"openappsec.io/errors"
	"openappsec.io/log"
	"openappsec.io/smartsync-service/internal/app/learning"
	"openappsec.io/smartsync-service/internal/app/learning/handlers"
	s3repository "openappsec.io/smartsync-service/internal/pkg/db/s3"
	"openappsec.io/smartsync-service/models"
)

const (
	defaultRuns   = 8
	lockSeconds   = 300
	learnAllPaths = "LEARN_ALL_PATHS"
)

// content is a text, or bytes in base64
type content struct {
	Text   *string `json:"text"`
	Base64 *string `json:"base64"`
}

func (c content) bytes() ([]byte, error) {
	if (c.Text == nil) == (c.Base64 == nil) {
		return nil, fmt.Errorf("exactly one of text and base64 is needed")
	}
	if c.Text != nil {
		return []byte(*c.Text), nil
	}
	return base64.StdEncoding.Strict().DecodeString(*c.Base64)
}

type step struct {
	ID    int64 `json:"id"`
	Step  int   `json:"step"`
	Start *struct {
		Runs          *int `json:"runs"`
		LearnAllPaths bool `json:"learn_all_paths"`
	} `json:"start"`
	Put *struct {
		Path string `json:"path"`
		content
	} `json:"put"`
	Delete *struct {
		Path string `json:"path"`
	} `json:"delete"`
	Fault *fault `json:"fault"`
	Wait  *struct {
		Seconds int `json:"seconds"`
	} `json:"wait"`
	Sync *struct {
		Tenant string `json:"tenant"`
		Asset  string `json:"asset"`
		Type   string `json:"type"`
		Window string `json:"window"`
	} `json:"sync"`
	Read *struct {
		Kind string `json:"kind"`
		content
	} `json:"read"`
	Never []string  `json:"never"`
	Ln    []int64   `json:"ln"`
	LnSum *[2]int64 `json:"ln_sum"`

	bytes []byte // of put and read
}

type fault struct {
	On   string `json:"on"`
	Path string `json:"path"`
	Kind string `json:"kind"`
}

type answer struct {
	In       []int        `json:"in,omitempty"`
	Error    *string      `json:"error,omitempty"`
	Locked   *bool        `json:"locked,omitempty"`
	Written  *[]writtenAs `json:"written,omitempty"`
	Encoding string       `json:"encoding,omitempty"`
	Value    any          `json:"value,omitempty"`
}

// writtenAs is a path, the encoding and the JSON value
type writtenAs [3]any

// check returns what is wrong with a step
func (s *step) check(number int) error {
	if s.ID < 1 {
		return fmt.Errorf("the id has to be at least 1")
	}
	if s.Step != number {
		return fmt.Errorf("step %v instead of %v", s.Step, number)
	}
	kinds := 0
	for _, there := range []bool{s.Start != nil, s.Put != nil, s.Delete != nil, s.Fault != nil, s.Wait != nil,
		s.Sync != nil, s.Read != nil, s.Never != nil, s.Ln != nil, s.LnSum != nil} {
		if there {
			kinds++
		}
	}
	if kinds != 1 {
		return fmt.Errorf("%v kinds of step in one line", kinds)
	}
	var err error
	switch {
	case s.Start != nil:
		if number != 0 {
			return fmt.Errorf("start is only allowed as step 0")
		}
		if s.Start.Runs != nil && *s.Start.Runs < 1 {
			return fmt.Errorf("at least one run is needed")
		}
	case s.Put != nil:
		if name, ok := clean(s.Put.Path); !ok || name != s.Put.Path {
			return fmt.Errorf("%q is not the name of a file in the storage", s.Put.Path)
		}
		s.bytes, err = s.Put.bytes()
	case s.Read != nil:
		if newTarget(s.Read.Kind) == nil {
			return fmt.Errorf("unknown kind of file %q", s.Read.Kind)
		}
		s.bytes, err = s.Read.bytes()
	case s.Fault != nil:
		known := s.Fault.Kind == "error" || s.Fault.Kind == "missing" && s.Fault.On != "put"
		if !known || !slices.Contains([]string{"get", "put", "list"}, s.Fault.On) {
			return fmt.Errorf("unknown fault %+v", *s.Fault)
		}
	case s.Wait != nil && s.Wait.Seconds < 0:
		return fmt.Errorf("the clock does not go back")
	case s.Ln != nil:
		for _, n := range s.Ln {
			if n < 1 {
				return fmt.Errorf("ln of %v", n)
			}
		}
	case s.LnSum != nil && s.LnSum[0] < 1:
		return fmt.Errorf("ln of %v", s.LnSum[0])
	}
	return err
}

// storage keeps the files of a sequence and answers the HTTP client of SmartSync
type storage struct {
	mu      sync.Mutex
	files   map[string][]byte
	faults  []fault
	written map[string][]byte // since the last step
}

type failed struct{}

func (failed) Error() string { return "the storage reports an error" }
func (failed) Timeout() bool { return true } // so that the client does not wait and try again

// clean returns the name of a file below the root of the storage
func clean(name string) (string, bool) {
	name = path.Clean(strings.TrimLeft(name, "/"))
	inside := name != "." && name != ".." && !strings.HasPrefix(name, "../") &&
		!strings.HasPrefix(name+"/", ".unfinished/")
	return name, inside
}

func (s *storage) hasFault(on, name, kind string) bool {
	return slices.Contains(s.faults, fault{on, name, kind})
}

func reply(status int, body []byte) (*http.Response, error) {
	return &http.Response{StatusCode: status, Status: strconv.Itoa(status) + " " + http.StatusText(status),
		Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body))}, nil
}

func (s *storage) RoundTrip(request *http.Request) (*http.Response, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.Contains(request.URL.RequestURI(), " ") {
		return reply(http.StatusBadRequest, nil) // like the server: this is no request line
	}
	requested := strings.TrimPrefix(request.URL.Path, "/api/")
	if request.Method == http.MethodGet && requested == "" {
		return s.list(request.URL.Query().Get("prefix"))
	}
	name, ok := clean(requested)
	if request.Method == http.MethodPut {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			return nil, err
		}
		if !ok || strings.HasSuffix(requested, "/") || s.hasFault("put", name, "error") {
			return nil, failed{}
		}
		s.files[name], s.written[name] = body, body
		return reply(http.StatusOK, nil)
	}
	if s.hasFault("get", name, "error") {
		return nil, failed{}
	}
	data, found := s.files[name]
	if !ok || !found || s.hasFault("get", name, "missing") {
		return reply(http.StatusNotFound, nil)
	}
	return reply(http.StatusOK, data)
}

func (s *storage) list(prefix string) (*http.Response, error) {
	end := strings.LastIndex(prefix, "/") + 1
	start := prefix[end:]
	if dir := path.Clean(strings.TrimLeft(prefix[:end], "/")); dir != "." {
		if _, ok := clean(dir); !ok {
			return reply(http.StatusInternalServerError, nil)
		}
		start = dir + "/" + start
	}
	names := map[string]bool{}
	for name := range s.files {
		names[name] = true
	}
	for _, fault := range s.faults {
		if fault.On == "get" && fault.Kind == "missing" {
			names[fault.Path] = true
		}
	}
	var found [][]string
	for name := range names {
		if strings.HasPrefix(name, start) {
			found = append(found, strings.Split(name, "/"))
		}
	}
	slices.SortFunc(found, slices.Compare) // like the walk through the directories
	var body bytes.Buffer
	body.WriteString("<ListBucketResult>")
	for _, parts := range found {
		body.WriteString("<Contents><Key>")
		if err := xml.EscapeText(&body, []byte(strings.Join(parts, "/"))); err != nil {
			return nil, err
		}
		body.WriteString("</Key></Contents>")
	}
	body.WriteString("</ListBucketResult>")
	return reply(http.StatusOK, body.Bytes())
}

// repository is the client of SmartSync; only the faults of lists are added, as their path is that of the job
type repository struct {
	*s3repository.Adapter
	storage *storage
}

func (r repository) GetFilesList(ctx context.Context, id models.SyncID) ([]string, error) {
	asset, err := url.PathUnescape(id.AssetID)
	if err != nil {
		asset = id.AssetID
	}
	window := fmt.Sprintf("%v/%v/%v/%v/", id.TenantID, asset, id.Type, id.WindowID)
	if r.storage.hasFault("list", window, "missing") {
		return nil, errors.New("nothing to list").SetClass(errors.ClassNotFound)
	}
	if r.storage.hasFault("list", window, "error") {
		return nil, errors.New("the storage reports an error")
	}
	return r.Adapter.GetFilesList(ctx, id)
}

type configuration struct{}

func (configuration) GetString(string) (string, error) { return "storage", nil }

func newRepository(s *storage) repository {
	adapter, err := s3repository.NewAdapter(configuration{})
	if err != nil {
		panic(err)
	}
	adapter.HTTPClient = &http.Client{Transport: s}
	return repository{adapter, s}
}

// locks has the time at which each lock was taken, by a clock that only the step wait moves
type locks struct {
	now   int
	taken map[string]int
}

func (l *locks) isTaken(key string) bool {
	since, ok := l.taken[key]
	return ok && l.now-since < lockSeconds
}

func (l *locks) Lock(_ context.Context, key string) bool {
	if l.isTaken(key) {
		return false
	}
	l.taken[key] = l.now
	return true
}

func (l *locks) Unlock(_ context.Context, key string) error {
	delete(l.taken, key)
	return nil
}

func newCalculator(kind models.SyncType, window string) *handlers.ConfidenceCalculator {
	return handlers.NewConfidenceCalculator(models.SyncID{Type: kind, WindowID: window},
		models.ConfidenceParams{MinSources: 3, MinIntervals: 5, RatioThreshold: 0.8, Interval: 2 * time.Hour},
		models.TuningEvents{}, nil)
}

// newTarget returns the object that SmartSync reads a kind of file into
func newTarget(kind string) any {
	switch kind {
	case "window":
		return newCalculator(models.IndicatorsConfidence, "").NewDataStruct()
	case "state":
		return newCalculator(models.IndicatorsConfidence, "").NewState()
	case "trust":
		return handlers.NewTrustedSources(models.SyncID{}).NewState()
	case "monitor":
		return handlers.NewScannersDetectorHandler().NewDataStruct()
	case "scanners":
		return handlers.NewScannersDetectorHandler().NewState()
	case "central":
		return handlers.NewCentralDataCollector(models.SyncID{}, nil).NewDataStruct()
	case "decisions":
		return &models.TuningEvents{}
	}
	return nil
}

func encode(value any) []byte {
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		panic(err)
	}
	return bytes.TrimSpace(out.Bytes())
}

func read(kind string, data []byte) answer {
	s := &storage{files: map[string][]byte{"read": data}}
	target := newTarget(kind)
	compressed, err := newRepository(s).GetFile(context.Background(), "T", "/read", target)
	text := ""
	if err != nil {
		text = "damaged"
		return answer{Error: &text}
	}
	return answer{Error: &text, Encoding: encoding(compressed), Value: json.RawMessage(encode(target))}
}

func encoding(compressed bool) string {
	if compressed {
		return "gzip"
	}
	return "plain"
}

// never tells which keys are never learned: they disappear from a state
func never(keys []string) answer {
	before := os.Getenv(learnAllPaths)
	_ = os.Setenv(learnAllPaths, "")
	defer func() { _ = os.Setenv(learnAllPaths, before) }()

	type levels struct {
		Levels []models.MapKeyValueLevel `json:"confidence_levels"`
	}
	var with levels
	for _, key := range keys {
		with.Levels = append(with.Levels, models.MapKeyValueLevel{Key: key, Value: []models.ValueWithLevel{{Key: "x", Value: 1}}})
	}
	calculator := newCalculator(models.TypesConfidence, "none")
	state := calculator.NewState()
	if err := json.Unmarshal(encode(with), state); err != nil {
		panic(err)
	}
	var after levels
	if err := json.Unmarshal(encode(calculator.ProcessData(context.Background(), state)), &after); err != nil {
		panic(err)
	}
	value := make([]bool, len(keys))
	for i, key := range keys {
		value[i] = !slices.ContainsFunc(after.Levels, func(level models.MapKeyValueLevel) bool { return level.Key == key })
	}
	return answer{Value: value}
}

func hexadecimal(bits uint64) string { return fmt.Sprintf("%016x", bits) }

func logarithms(numbers []int64) answer {
	value := []string{}
	for _, n := range numbers {
		value = append(value, hexadecimal(math.Float64bits(math.Log(float64(n)))))
	}
	return answer{Value: value}
}

func logarithmSum(first, last int64) answer {
	sum := fnv.New64a()
	var bits [8]byte
	for n := first; n <= last; n++ {
		binary.LittleEndian.PutUint64(bits[:], math.Float64bits(math.Log(float64(n))))
		_, _ = sum.Write(bits[:])
	}
	return answer{Value: hexadecimal(sum.Sum64())}
}

// report runs one report of a window and waits for all of its work
func report(s *storage, l *locks, id models.SyncID) answer {
	service, err := learning.NewLearnService(newRepository(s), l)
	if err != nil {
		panic(err)
	}
	s.written = map[string][]byte{}
	before := runtime.NumGoroutine()
	err = service.ProcessSyncRequest(context.Background(), id)
	for end := time.Now().Add(time.Minute); runtime.NumGoroutine() > before; { // the copy at a first sync
		if time.Now().After(end) {
			panic("the work in the background does not end")
		}
		runtime.Gosched()
	}
	s.faults = nil

	text := ""
	if err != nil {
		text = err.Error()
	}
	locked := l.isTaken(fmt.Sprintf("%v_%v_%v_%v_sync", id.TenantID, id.AssetID, id.Type, id.WindowID))
	files := []writtenAs{}
	names := make([]string, 0, len(s.written))
	for name := range s.written {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		data := s.written[name]
		compressed := bytes.HasPrefix(data, []byte("\x1f\x8b"))
		if compressed {
			reader, err := gzip.NewReader(bytes.NewReader(data))
			if err != nil {
				panic(err)
			}
			if data, err = io.ReadAll(reader); err != nil {
				panic(err)
			}
		}
		var value bytes.Buffer
		if err := json.Compact(&value, data); err != nil {
			panic(err)
		}
		files = append(files, writtenAs{name, encoding(compressed), json.RawMessage(value.Bytes())})
	}
	return answer{Error: &text, Locked: &locked, Written: &files}
}

// run goes through a sequence once, from an empty storage
func run(sequence []*step) (answers []answer) {
	s := &storage{files: map[string][]byte{}}
	l := &locks{taken: map[string]int{}}
	for _, step := range sequence {
		switch {
		case step.Put != nil:
			s.files[step.Put.Path] = step.bytes
		case step.Delete != nil:
			delete(s.files, step.Delete.Path)
		case step.Fault != nil:
			s.faults = append(s.faults, *step.Fault)
		case step.Wait != nil:
			l.now += step.Wait.Seconds
		case step.Sync != nil:
			answers = append(answers, report(s, l, models.SyncID{TenantID: step.Sync.Tenant, AssetID: step.Sync.Asset,
				Type: models.SyncType(step.Sync.Type), WindowID: step.Sync.Window}))
		case step.Read != nil:
			answers = append(answers, read(step.Read.Kind, step.bytes))
		case step.Never != nil:
			answers = append(answers, never(step.Never))
		case step.Ln != nil:
			answers = append(answers, logarithms(step.Ln))
		case step.LnSum != nil:
			answers = append(answers, logarithmSum(step.LnSum[0], step.LnSum[1]))
		}
	}
	return answers
}

// canonical returns a text that is the same for two answers that count as equal
func canonical(value any, sorted bool) string {
	switch value := value.(type) {
	case map[string]any:
		names := make([]string, 0, len(value))
		for name := range value {
			names = append(names, name)
		}
		slices.Sort(names)
		for i, name := range names {
			names[i] = strconv.Quote(name) + ":" + canonical(value[name], name != "LastMonitors")
		}
		return "{" + strings.Join(names, ",") + "}"
	case []any:
		parts := make([]string, len(value))
		for i, part := range value {
			parts[i] = canonical(part, true)
		}
		if sorted {
			slices.Sort(parts)
		}
		return "[" + strings.Join(parts, ",") + "]"
	case json.Number:
		number, _ := value.Float64()
		return hexadecimal(math.Float64bits(number))
	case string:
		return strconv.Quote(value)
	}
	return fmt.Sprint(value) // null, true, false
}

func (a answer) canonical() string {
	if a.Error != nil && *a.Error != "" {
		some := "error"
		a.Error = &some
	}
	decoder := json.NewDecoder(bytes.NewReader(encode(a)))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		panic(err)
	}
	return canonical(value, true)
}

// answer runs a sequence as often as it asks for and writes a line for each step with an answer
func answerSequence(sequence []*step, out *json.Encoder) error {
	runs, all := defaultRuns, false
	if start := sequence[0].Start; start != nil {
		all = start.LearnAllPaths
		if start.Runs != nil {
			runs = *start.Runs
		}
	}
	if err := os.Setenv(learnAllPaths, strconv.FormatBool(all)); err != nil {
		return err
	}
	var steps []int
	for _, step := range sequence {
		if step.Sync != nil || step.Read != nil || step.Never != nil || step.Ln != nil || step.LnSum != nil {
			steps = append(steps, step.Step)
		}
	}
	different := make([][]answer, len(steps))
	known := make([]map[string]int, len(steps))
	for number := range runs {
		for i, answer := range run(sequence) {
			key := answer.canonical()
			place, ok := known[i][key]
			if !ok {
				if known[i] == nil {
					known[i] = map[string]int{}
				}
				place = len(different[i])
				known[i][key] = place
				different[i] = append(different[i], answer)
			}
			different[i][place].In = append(different[i][place].In, number)
		}
	}
	for i, step := range steps {
		if len(different[i]) == 1 {
			different[i][0].In = nil
		}
		line := struct {
			ID      int64    `json:"id"`
			Step    int      `json:"step"`
			Runs    int      `json:"runs"`
			Answers []answer `json:"answers"`
		}{sequence[0].ID, step, runs, different[i]}
		if err := out.Encode(line); err != nil {
			return err
		}
	}
	return nil
}

func answerAll(in *bufio.Reader, out *json.Encoder) error {
	var sequence []*step
	seen := map[int64]bool{}
	for number := 1; ; number++ {
		line, err := in.ReadBytes('\n')
		if err == io.EOF && len(line) == 0 {
			break
		}
		if err != nil {
			return fmt.Errorf("line %v: %w", number, err)
		}
		decoder := json.NewDecoder(bytes.NewReader(line))
		decoder.DisallowUnknownFields()
		next := &step{}
		if err = decoder.Decode(next); err == nil && decoder.More() {
			err = fmt.Errorf("more than one value")
		}
		if err != nil {
			return fmt.Errorf("line %v: %w", number, err)
		}
		if len(sequence) > 0 && sequence[0].ID != next.ID {
			if err := answerSequence(sequence, out); err != nil {
				return err
			}
			sequence = nil
		}
		if err := next.check(len(sequence)); err != nil {
			return fmt.Errorf("line %v: %w", number, err)
		}
		if len(sequence) == 0 && seen[next.ID] {
			return fmt.Errorf("line %v: sequence %v was there before", number, next.ID)
		}
		seen[next.ID] = true
		sequence = append(sequence, next)
	}
	if len(sequence) == 0 {
		return nil
	}
	return answerSequence(sequence, out)
}

func main() {
	log.SetOutput(io.Discard)
	if err := log.SetLevel("error"); err != nil {
		panic(err)
	}
	buffer := bufio.NewWriterSize(os.Stdout, 1<<20)
	out := json.NewEncoder(buffer)
	out.SetEscapeHTML(false)
	err := answerAll(bufio.NewReaderSize(os.Stdin, 1<<20), out)
	if flushErr := buffer.Flush(); err == nil {
		err = flushErr
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
