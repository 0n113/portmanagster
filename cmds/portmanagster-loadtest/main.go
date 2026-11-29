// Command portmanagster-loadtest simulates enrolled computers against a
// portmanagster management server and prints latencies, errors and, for a
// server on the same host, its CPU time, memory and database growth.
//
// The enrollment tokens are read from PORTMANAGSTER_LOADTEST_TOKENS (comma
// or space separated) or --tokens-file, never from the command line. Use a
// test server: the computers stay enrolled.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/safing/portmaster/mgmt/loadtest"
	"github.com/safing/portmaster/mgmt/policy"
)

const envTokens = "PORTMANAGSTER_LOADTEST_TOKENS" //nolint:gosec // The name of the variable, not a token.

// clockTicks is USER_HZ of /proc/PID/stat, 100 on Linux.
const clockTicks = 100

func main() {
	err := run()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		cfg        loadtest.Config
		caFile     string
		tokensFile string
		pid        int
		jsonOut    bool
	)
	flag.StringVar(&cfg.URL, "url", "https://127.0.0.1:8443", "URL of the client API")
	flag.StringVar(&caFile, "ca", "", "CA certificate of the server (ca.crt of its data directory)")
	flag.StringVar(&tokensFile, "tokens-file", "", "file with enrollment tokens, one per line (default: $"+envTokens+")")
	flag.IntVar(&cfg.Clients, "clients", 100, "simulated computers")
	flag.IntVar(&cfg.Enrollers, "enrollers", 20, "enrollments at the same time")
	flag.DurationVar(&cfg.Interval, "interval", 5*time.Minute, "pull and report interval per computer (the client: 5m)")
	flag.DurationVar(&cfg.Duration, "duration", 15*time.Minute, "run time after the enrollment")
	flag.IntVar(&cfg.Blocks, "blocks", policy.MaxBlocks, "block summary entries per report (needs group block-summary on)")
	flag.IntVar(&cfg.Apps, "apps", 50, "apps per report")
	flag.StringVar(&cfg.MetricsURL, "metrics-url", "", "metrics of the server (serve --metrics-listen), scraped during the run")
	flag.DurationVar(&cfg.ScrapeEvery, "scrape-every", 15*time.Second, "scrape interval of --metrics-url")
	flag.StringVar(&cfg.Prefix, "prefix", "load", "host name prefix of the computers")
	flag.IntVar(&pid, "pid", 0, "PID of the server on this host, for its CPU time and memory")
	flag.BoolVar(&jsonOut, "json", false, "print the result as JSON")
	flag.Parse()

	var err error
	cfg.CA, err = os.ReadFile(caFile) //nolint:gosec // The file the user names.
	if err != nil {
		return fmt.Errorf("--ca: %w", err)
	}
	cfg.Tokens, err = readTokens(tokensFile)
	if err != nil {
		return err
	}
	cfg.Progress = func(s string) { fmt.Fprintln(os.Stderr, s) }

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	dbBefore := dbBytes(ctx, cfg.MetricsURL)
	cpuBefore, _ := cpuTicks(pid)
	res, err := loadtest.Run(ctx, cfg)
	if res == nil {
		return err
	}
	out := &output{Result: res, DBBefore: dbBefore, DBAfter: dbBytes(context.Background(), cfg.MetricsURL)}
	if pid > 0 {
		cpuAfter, cerr := cpuTicks(pid)
		if cerr == nil {
			out.ServerCPU = time.Duration(cpuAfter-cpuBefore) * time.Second / clockTicks
		}
		out.ServerPeakRSS, _ = peakRSS(pid)
	}
	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return errors.Join(err, enc.Encode(out))
	}
	print(out, cfg)
	return err
}

type output struct {
	*loadtest.Result

	// ServerCPU is the CPU time of the server process during the whole run,
	// enrollment included.
	ServerCPU time.Duration `json:"serverCpu,omitempty"`
	// ServerPeakRSS is the peak resident memory of the server since its
	// start (VmHWM), in bytes.
	ServerPeakRSS int64 `json:"serverPeakRss,omitempty"`
	DBBefore      int64 `json:"dbBefore,omitempty"`
	DBAfter       int64 `json:"dbAfter,omitempty"`
}

func print(o *output, cfg loadtest.Config) { //nolint:predeclared // Local helper.
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintf(w, "computers\t%d enrolled in %s\n", o.Clients, o.EnrollTime.Round(time.Millisecond))
	_, _ = fmt.Fprintf(w, "run\t%s, interval %s, report %d bytes (%d blocks, %d apps)\n",
		o.RunTime.Round(time.Second), cfg.Interval, o.ReportBytes, cfg.Blocks, cfg.Apps)
	_, _ = fmt.Fprintln(w, "\nOP\tCOUNT\tERRORS\tP50\tP95\tP99\tMAX\tFIRST ERROR")
	for _, op := range []string{loadtest.OpEnroll, loadtest.OpPull, loadtest.OpReport, loadtest.OpScrape} {
		s, ok := o.Ops[op]
		if !ok {
			continue
		}
		_, _ = fmt.Fprintf(w, "%s\t%d\t%d\t%s\t%s\t%s\t%s\t%s\n", op, s.Count, s.Errors,
			ms(s.P50), ms(s.P95), ms(s.P99), ms(s.Max), s.FirstError)
	}
	if o.Unfinished > 0 {
		_, _ = fmt.Fprintf(w, "\nunfinished\t%d requests at the end, the longest running %s\n", o.Unfinished, ms(o.UnfinishedTime))
	}
	_, _ = fmt.Fprintln(w)
	if o.ServerCPU > 0 {
		total := o.EnrollTime + o.RunTime
		_, _ = fmt.Fprintf(w, "server CPU\t%s (%.1f%% of one core)\n", o.ServerCPU.Round(time.Millisecond),
			100*o.ServerCPU.Seconds()/total.Seconds())
	}
	if o.ServerPeakRSS > 0 {
		_, _ = fmt.Fprintf(w, "server peak memory\t%.1f MiB\n", float64(o.ServerPeakRSS)/(1<<20))
	}
	if o.DBAfter > 0 {
		// Block summaries add up per computer and hour: the growth of a run
		// within one hour is the cost of one hour, not a rate.
		_, _ = fmt.Fprintf(w, "database\t%.1f -> %.1f MiB (with write-ahead log)\n",
			float64(o.DBBefore)/(1<<20), float64(o.DBAfter)/(1<<20))
	}
	_ = w.Flush()
}

func ms(d time.Duration) string {
	return strconv.FormatFloat(float64(d)/float64(time.Millisecond), 'f', 1, 64) + "ms"
}

func readTokens(file string) ([]string, error) {
	data := os.Getenv(envTokens)
	if file != "" {
		b, err := os.ReadFile(file) //nolint:gosec // The file the user names.
		if err != nil {
			return nil, err
		}
		data = string(b)
	}
	tokens := strings.FieldsFunc(data, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' })
	if len(tokens) == 0 {
		return nil, errors.New("no tokens: set " + envTokens + " or --tokens-file (token create --uses 1000)") //nolint:err113 // CLI usage error.
	}
	return tokens, nil
}

// cpuTicks returns utime+stime of a process from /proc/PID/stat.
func cpuTicks(pid int) (int64, error) {
	if pid <= 0 {
		return 0, nil
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, err
	}
	// The command may contain spaces: the fields start after the last ')'.
	fields := strings.Fields(string(data[bytes.LastIndexByte(data, ')')+1:]))
	if len(fields) < 13 {
		return 0, errors.New("short /proc stat") //nolint:err113 // Unexpected format.
	}
	utime, err := strconv.ParseInt(fields[11], 10, 64)
	if err != nil {
		return 0, err
	}
	stime, err := strconv.ParseInt(fields[12], 10, 64)
	return utime + stime, err
}

// peakRSS returns VmHWM of a process in bytes.
func peakRSS(pid int) (int64, error) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "VmHWM:"); ok {
			kb, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimSpace(v), " kB"), 10, 64)
			return kb << 10, err
		}
	}
	return 0, sc.Err()
}

// dbBytes reads portmanagster_database_bytes from the metrics; 0 without.
func dbBytes(ctx context.Context, url string) int64 {
	if url == "" {
		return 0
	}
	v, err := loadtest.Metric(ctx, url, "portmanagster_database_bytes")
	if err != nil {
		return 0
	}
	return int64(v)
}
