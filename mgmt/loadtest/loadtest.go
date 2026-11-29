// Package loadtest simulates enrolled Portmaster computers against a
// management server: each enrolls with a token, then pulls its policy and
// sends a report with a full block summary every interval, as the client
// module does.
package loadtest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/safing/jess"

	"github.com/safing/portmaster/mgmt/policy"
)

// Operations measured.
const (
	OpEnroll = "enroll"
	OpPull   = "pull"
	OpReport = "report"
	OpScrape = "metrics"
)

// ErrNoTokens is returned without enrollment tokens.
var ErrNoTokens = errors.New("no enrollment tokens")

// Config configures Run.
type Config struct {
	// URL of the client API, e.g. https://pm.example.lan:8443.
	URL string
	// CA is the PEM of the server CA (ca.crt of the data directory).
	CA []byte
	// Tokens are enrollment tokens; each is used until the server refuses
	// it (used up or expired), then the next.
	Tokens []string
	// Clients is the number of simulated computers.
	Clients int
	// Enrollers is the number of enrollments at the same time.
	Enrollers int
	// Interval of pull and report per computer (the client: 5 minutes).
	Interval time.Duration
	// Duration of the run after the enrollment.
	Duration time.Duration
	// Blocks and Apps are the entries of the block summary and app list of
	// each report (the client sends at most policy.MaxBlocks and MaxApps).
	Blocks, Apps int
	// MetricsURL, if set, is scraped every ScrapeEvery; the scrape loads
	// every computer, like the computer list of the admin UI.
	MetricsURL  string
	ScrapeEvery time.Duration
	// Hostname prefix of the computers.
	Prefix string
	// Progress, if set, gets a line now and then.
	Progress func(string)
}

// Stats are the measurements of one operation.
type Stats struct {
	Count  int           `json:"count"`
	Errors int           `json:"errors"`
	P50    time.Duration `json:"p50"`
	P95    time.Duration `json:"p95"`
	P99    time.Duration `json:"p99"`
	Max    time.Duration `json:"max"`
	// FirstError is the first error, for the report.
	FirstError string `json:"firstError,omitempty"`
}

// Result is the result of a run.
type Result struct {
	Clients    int              `json:"clients"`
	EnrollTime time.Duration    `json:"enrollTime"`
	RunTime    time.Duration    `json:"runTime"`
	Ops        map[string]Stats `json:"ops"`
	// ReportBytes is the size of a report body.
	ReportBytes int `json:"reportBytes"`
	// Unfinished are the requests still running at the end of the run,
	// with the longest time they had run.
	Unfinished     int           `json:"unfinished"`
	UnfinishedTime time.Duration `json:"unfinishedTime"`
}

type recorder struct {
	mu         sync.Mutex
	unfinished int
	longest    time.Duration
	times      map[string][]time.Duration
	errs       map[string]int
	first      map[string]string
}

func newRecorder() *recorder {
	return &recorder{times: map[string][]time.Duration{}, errs: map[string]int{}, first: map[string]string{}}
}

func (r *recorder) add(op string, d time.Duration, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.times[op] = append(r.times[op], d)
	if err != nil {
		r.errs[op]++
		if r.first[op] == "" {
			r.first[op] = err.Error()
		}
	}
}

// cut records a request cut off by the end of the run.
func (r *recorder) cut(d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.unfinished++
	r.longest = max(r.longest, d)
}

func (r *recorder) stats() map[string]Stats {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]Stats, len(r.times))
	for op, times := range r.times {
		s := slices.Clone(times)
		slices.Sort(s)
		at := func(q float64) time.Duration { return s[min(len(s)-1, int(q*float64(len(s))))] }
		out[op] = Stats{
			Count: len(s), Errors: r.errs[op], FirstError: r.first[op],
			P50: at(0.50), P95: at(0.95), P99: at(0.99), Max: s[len(s)-1],
		}
	}
	return out
}

type client struct {
	id     string
	http   *http.Client
	key    *jess.Signet
	report *policy.Report
}

// Run enrolls the computers, then pulls and reports for Duration, and
// returns the measurements. A computer that fails to enroll is left out.
func Run(ctx context.Context, cfg Config) (*Result, error) {
	if len(cfg.Tokens) == 0 {
		return nil, ErrNoTokens
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(cfg.CA) {
		return nil, errors.New("no certificate in the CA file") //nolint:err113 // Configuration error.
	}
	if cfg.Enrollers <= 0 {
		cfg.Enrollers = 20
	}
	if cfg.Prefix == "" {
		cfg.Prefix = "load"
	}
	progress := cfg.Progress
	if progress == nil {
		progress = func(string) {}
	}
	rec := newRecorder()
	res := &Result{}

	// Enrollment.
	start := time.Now()
	var (
		tokenIdx atomic.Int64
		mu       sync.Mutex
		clients  []*client
		next     atomic.Int64
		wg       sync.WaitGroup
	)
	for range cfg.Enrollers {
		wg.Go(func() {
			for {
				i := int(next.Add(1)) - 1
				if i >= cfg.Clients || ctx.Err() != nil {
					return
				}
				c, err := enroll(ctx, cfg, pool, i, &tokenIdx, rec)
				if err != nil {
					continue
				}
				mu.Lock()
				clients = append(clients, c)
				if len(clients)%500 == 0 {
					progress(fmt.Sprintf("enrolled %d computers", len(clients)))
				}
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	res.EnrollTime = time.Since(start)
	res.Clients = len(clients)
	progress(fmt.Sprintf("enrolled %d of %d computers in %s", len(clients), cfg.Clients, res.EnrollTime.Round(time.Millisecond)))
	if len(clients) == 0 {
		res.Ops = rec.stats()
		return res, errors.New("no computer enrolled") //nolint:err113 // Result of the run.
	}
	if data, err := json.Marshal(clients[0].report); err == nil { //nolint:noinlineerr // Size only.
		res.ReportBytes = len(data)
	}

	// Pull and report, each computer at a random offset in the interval.
	runCtx, cancel := context.WithTimeout(ctx, cfg.Duration)
	defer cancel()
	start = time.Now()
	for _, c := range clients {
		wg.Go(func() { c.loop(runCtx, cfg, rec) })
	}
	if cfg.MetricsURL != "" {
		wg.Go(func() { scrape(runCtx, cfg, rec) })
	}
	wg.Wait()
	res.RunTime = time.Since(start)
	res.Ops = rec.stats()
	res.Unfinished, res.UnfinishedTime = rec.unfinished, rec.longest
	return res, nil
}

func enroll(ctx context.Context, cfg Config, pool *x509.CertPool, i int, tokenIdx *atomic.Int64, rec *recorder) (*client, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "load"}}, key)
	if err != nil {
		return nil, err
	}
	hostname := fmt.Sprintf("%s-%05d", cfg.Prefix, i)
	anon := &http.Client{
		Timeout:   time.Minute,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}, Proxy: nil},
	}
	defer anon.CloseIdleConnections()
	for {
		ti := int(tokenIdx.Load())
		if ti >= len(cfg.Tokens) {
			err = errors.New("all tokens used up") //nolint:err113 // Result of the run.
			rec.add(OpEnroll, 0, err)
			return nil, err
		}
		body, err := json.Marshal(&policy.EnrollRequest{
			Token:    cfg.Tokens[ti],
			CSR:      string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})),
			Hostname: hostname, OS: "linux", CoreVersion: "loadtest",
		})
		if err != nil {
			return nil, err
		}
		t0 := time.Now()
		var er policy.EnrollResponse
		status, err := do(ctx, anon, http.MethodPost, cfg.URL+"/v1/enroll", body, &er)
		if status == http.StatusForbidden {
			// Used up or expired: the next token (once per token).
			tokenIdx.CompareAndSwap(int64(ti), int64(ti+1))
			continue
		}
		rec.add(OpEnroll, time.Since(t0), err)
		if err != nil {
			return nil, err
		}
		block, _ := pem.Decode([]byte(er.Certificate))
		if block == nil {
			return nil, errors.New("no certificate in the answer") //nolint:err113 // Result of the run.
		}
		pub, err := jess.RecipientFromTextFormat(er.PolicyKey)
		if err != nil {
			return nil, err
		}
		cert := tls.Certificate{Certificate: [][]byte{block.Bytes}, PrivateKey: key}
		c := &client{
			id:     er.ComputerID,
			key:    pub,
			report: makeReport(cfg, i),
			http: &http.Client{
				Timeout: time.Minute,
				Transport: &http.Transport{
					TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}},
					Proxy:           nil,
				},
			},
		}
		return c, nil
	}
}

// do sends a request; out, if set, gets the decoded JSON answer.
func do(ctx context.Context, hc *http.Client, method, url string, body []byte, out any) (int, error) {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, r)
	if err != nil {
		return 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return resp.StatusCode, fmt.Errorf("%s %s: %s", method, url, resp.Status) //nolint:err113 // Result of the run.
	}
	if out != nil && resp.StatusCode == http.StatusOK {
		return resp.StatusCode, json.Unmarshal(data, out)
	}
	return resp.StatusCode, nil
}

// makeReport builds the report of computer i with a full block summary.
func makeReport(cfg Config, i int) *policy.Report {
	rnd := mrand.New(mrand.NewPCG(uint64(i), 42)) //nolint:gosec // Test data.
	r := &policy.Report{
		Type: policy.TypeReport, Time: time.Now().UTC(), CoreVersion: "loadtest",
		Status:      json.RawMessage(`{"ready":true,"interception":true,"problems":[]}`),
		BlocksSince: time.Now().UTC().Add(-cfg.Interval),
	}
	// Entries from a shared pool of 40 apps and 5,000 domains, skewed to
	// the first ones: most computers block the same trackers.
	seen := map[[2]int]bool{}
	for len(r.Blocks) < min(cfg.Blocks, policy.MaxBlocks) {
		app, domain := rnd.IntN(40), rnd.IntN(1+rnd.IntN(5000))
		if seen[[2]int{app, domain}] {
			continue
		}
		seen[[2]int{app, domain}] = true
		r.Blocks = append(r.Blocks, policy.Block{
			App: fmt.Sprintf("App %d", app), Reason: "filter/lists", Lists: "ADS,TRAC",
			Target: fmt.Sprintf("tracker-%d.example.com", domain), Count: 1 + rnd.IntN(50),
		})
	}
	for a := range min(cfg.Apps, policy.MaxApps) {
		r.Apps = append(r.Apps, policy.App{Name: fmt.Sprintf("App %d", a), ID: fmt.Sprintf("%032x", a)})
	}
	return r
}

func (c *client) loop(ctx context.Context, cfg Config, rec *recorder) {
	defer c.http.CloseIdleConnections()
	wait := time.Duration(mrand.Int64N(int64(cfg.Interval))) //nolint:gosec // Spread, not security.
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = cfg.Interval
		t0 := time.Now()
		var raw json.RawMessage
		_, err := do(ctx, c.http, http.MethodGet, cfg.URL+"/v1/policy", nil, &raw)
		if ctx.Err() != nil {
			rec.cut(time.Since(t0))
			return
		}
		if err == nil {
			// As the client: verify the signature, then report the version.
			var p *policy.Policy
			p, err = policy.Verify(raw, c.key, c.id)
			if err == nil {
				c.report.AppliedVersion = p.Version
			}
		}
		rec.add(OpPull, time.Since(t0), err)
		now := time.Now().UTC()
		c.report.BlocksSince, c.report.Time = c.report.Time, now
		body, err := json.Marshal(c.report)
		if err != nil {
			rec.add(OpReport, 0, err)
			continue
		}
		t0 = time.Now()
		_, err = do(ctx, c.http, http.MethodPost, cfg.URL+"/v1/report", body, nil)
		if ctx.Err() != nil {
			rec.cut(time.Since(t0))
			return
		}
		rec.add(OpReport, time.Since(t0), err)
	}
}

func scrape(ctx context.Context, cfg Config, rec *recorder) {
	every := cfg.ScrapeEvery
	if every <= 0 {
		every = 15 * time.Second
	}
	hc := &http.Client{Timeout: time.Minute}
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
		t0 := time.Now()
		_, err := do(ctx, hc, http.MethodGet, cfg.MetricsURL, nil, nil)
		if ctx.Err() != nil {
			return
		}
		rec.add(OpScrape, time.Since(t0), err)
	}
}

// Metric returns the value of a metric without labels from a Prometheus
// text endpoint.
func Metric(ctx context.Context, url, name string) (float64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	resp, err := (&http.Client{Timeout: time.Minute}).Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return 0, err
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, name+" "); ok {
			return strconv.ParseFloat(v, 64)
		}
	}
	return 0, fmt.Errorf("%s: no metric %s", url, name) //nolint:err113 // Result of the run.
}
