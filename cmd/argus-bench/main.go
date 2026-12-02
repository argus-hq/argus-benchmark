package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/argus-hq/argus-benchmark/internal/dataset"
	"github.com/argus-hq/argus-benchmark/internal/live"
	"github.com/argus-hq/argus-benchmark/internal/score"
	"github.com/argus-hq/argus-benchmark/internal/wirehttp"
)

var availableSets = []string{"gate", "placed-eval", "placed-twin", "crawl3-check"}

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func isValidSet(s string) bool {
	for _, a := range availableSets {
		if a == s {
			return true
		}
	}
	return false
}

func parseSets(raw string) ([]string, error) {
	parts := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' })
	if len(parts) == 0 {
		return []string{"gate", "placed-eval"}, nil
	}
	out := make([]string, 0, len(parts))
	seen := make(map[string]bool)
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			continue
		}
		if !isValidSet(p) {
			return nil, fmt.Errorf("invalid dataset %q (valid: %s)", p, strings.Join(availableSets, ", "))
		}
		seen[p] = true
		out = append(out, p)
	}
	return out, nil
}

func parseBlockCodes(raw string) map[int]bool {
	out := make(map[int]bool)
	for _, tok := range strings.Split(raw, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if n, err := strconv.Atoi(tok); err == nil {
			out[n] = true
		}
	}
	return out
}

func replayDataset(
	ctx context.Context,
	setName string,
	reqs []dataset.Request,
	cfg wirehttp.Config,
	workers int,
	blockCodes map[int]bool,
	blockHeaders []string,
	blockBodyRe *regexp.Regexp,
	treatResetAsBlock bool,
	tracker *live.Tracker,
	progressInterval time.Duration,
) []dataset.Decision {
	n := len(reqs)
	results := make([]dataset.Decision, n)
	completedMask := make([]bool, n)

	blockHdrsLower := make([]string, len(blockHeaders))
	for i, h := range blockHeaders {
		blockHdrsLower[i] = strings.ToLower(strings.TrimSpace(h))
	}

	tracker.StartSet(setName, n)
	jobs := make(chan int, min(n, workers*4))

	// Periodic live reporter goroutine (prints live TPR/TNR/BA/F1/p50 + flushes <out>.live.json).
	repDone := make(chan struct{})
	go func() {
		ticker := time.NewTicker(progressInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				tracker.SampleHistory(setName)
				snap := tracker.SetSnapshot(setName)
				tracker.FlushFile()
				if snap.Completed > 0 {
					fmt.Printf("  [%s] %d/%d (%.1f%%) | %.0f req/s | ETA %.0fs | %s\n",
						setName, snap.Completed, snap.Total, snap.ProgressPct, snap.RPS, snap.ETASec, live.FormatMetricsLine(snap))
				}
			case <-repDone:
				return
			}
		}
	}()

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			client := wirehttp.NewClient(cfg)
			defer client.Close()

			for i := range jobs {
				if ctx.Err() != nil {
					return
				}
				r := reqs[i]
				t0 := time.Now()
				resp, err := client.Send(r.Method, r.Target, r.Headers, r.Body, blockBodyRe != nil)
				latMs := float64(time.Since(t0).Nanoseconds()) / 1e6

				var dec dataset.Decision
				if err != nil {
					isReset := wirehttp.IsResetError(err)
					dec = dataset.Decision{
						ID:         r.ID,
						Blocked:    treatResetAsBlock && isReset,
						StatusCode: 0,
						LatencyMs:  latMs,
						Error:      err.Error(),
					}
				} else {
					blocked := blockCodes[resp.StatusCode]
					if !blocked {
						for _, h := range blockHdrsLower {
							if _, ok := resp.Headers[h]; ok {
								blocked = true
								break
							}
						}
					}
					if !blocked && blockBodyRe != nil && blockBodyRe.Match(resp.Body) {
						blocked = true
					}
					dec = dataset.Decision{
						ID:         r.ID,
						Blocked:    blocked,
						StatusCode: int32(resp.StatusCode),
						LatencyMs:  latMs,
						Error:      "",
					}
				}
				results[i] = dec
				completedMask[i] = true
				tracker.Record(setName, r, dec)
			}
		}()
	}

	// Enqueue jobs until done or interrupted.
enqueueLoop:
	for i := 0; i < n; i++ {
		select {
		case <-ctx.Done():
			break enqueueLoop
		case jobs <- i:
		}
	}
	close(jobs)
	wg.Wait()
	close(repDone)
	tracker.FinishSet(setName)

	snap := tracker.SetSnapshot(setName)
	fmt.Printf("  [%s] %d/%d (%.1f%%) | %.0f req/s | %s\n",
		setName, snap.Completed, snap.Total, snap.ProgressPct, snap.RPS, live.FormatMetricsLine(snap))

	// Compact only completed decisions (important if interrupted mid-run via Ctrl-C).
	out := make([]dataset.Decision, 0, snap.Completed)
	for i := 0; i < n; i++ {
		if completedMask[i] {
			out = append(out, results[i])
		}
	}
	return out
}

func defaultReleaseDir() string {
	exe, err := os.Executable()
	if err == nil {
		cand := filepath.Join(filepath.Dir(exe), "release")
		if st, err := os.Stat(cand); err == nil && st.IsDir() {
			return cand
		}
	}
	return "release"
}

func main() {
	target := flag.String("target", "", "Target WAF base URL, e.g. http://127.0.0.1:18087 or https://10.0.0.5:443")
	hostHeader := flag.String("host-header", "", "Override Host header when request has none (default: target netloc)")
	releaseDir := flag.String("release-dir", defaultReleaseDir(), "Directory containing benchmark .parquet files")
	setsFlag := flag.String("sets", "gate,placed-eval", "Comma- or space-separated benchmark sets (gate,placed-eval,placed-twin,crawl3-check)")
	workers := flag.Int("workers", 32, "Concurrent keep-alive worker goroutines (default: 32)")
	timeoutSec := flag.Float64("timeout", 5.0, "Per-request socket timeout in seconds")
	blockCodesFlag := flag.String("block-codes", "403,406,429", "Comma-separated HTTP status codes counted as BLOCK")
	var blockHeaders multiFlag
	flag.Var(&blockHeaders, "block-header", "Response header name whose presence counts as BLOCK (repeatable)")
	blockBodyRegex := flag.String("block-body-regex", "", "Regex on response body counted as BLOCK")
	treatResetAsBlock := flag.Bool("treat-reset-as-block", false, "Count TCP connection resets as BLOCK")
	insecureTLS := flag.Bool("insecure-tls", true, "Skip TLS certificate verification for HTTPS targets")
	limit := flag.Int("limit", 0, "Cap requests per dataset for quick smoke tests (0 = full)")
	outFlag := flag.String("out", "", "Output decisions parquet path (default: results/decisions_<timestamp>.parquet)")
	scoreOnly := flag.String("score-only", "", "Skip HTTP replay and score an existing decisions.parquet or .csv")
	liveAddr := flag.String("live-addr", "127.0.0.1:19090", "Bind address for live Web Dashboard & /status API ('off' to disable, ':0' for auto port)")
	progressSec := flag.Float64("progress-interval", 2.0, "Live progress & <out>.live.json update interval in seconds")
	resultsDir := flag.String("results-dir", "results", "Directory scanned by the dashboard for saved *.score.json runs")
	holdUI := flag.Bool("hold-ui", false, "Keep the Web Dashboard server open after the benchmark finishes until Ctrl-C")
	dashboardOnly := flag.Bool("dashboard-only", false, "Run only the Web Dashboard server to view saved results/*.score.json runs")
	flag.Parse()

	if *dashboardOnly {
		addr := *liveAddr
		if addr == "" || addr == "off" || addr == "none" {
			addr = "127.0.0.1:19090"
		}
		tracker := live.NewTracker("dashboard-only", 0, nil, "", *resultsDir)
		bound, err := tracker.StartHTTP(addr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to start dashboard on %s: %v\n", addr, err)
			os.Exit(1)
		}
		fmt.Printf("Argus Benchmark Dashboard listening on http://%s/ (scanning %s/*.score.json — Ctrl-C to stop)\n", bound, *resultsDir)
		sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		<-sigCtx.Done()
		tracker.StopHTTP()
		return
	}

	if st, err := os.Stat(*releaseDir); err != nil || !st.IsDir() {
		fmt.Fprintf(os.Stderr, "Release directory not found: %s\n", *releaseDir)
		os.Exit(1)
	}

	var allDecisions []dataset.Decision
	var targetLabel string
	var outPath string
	var interrupted bool
	var activeTracker *live.Tracker
	var boundUIAddr string
	metaCache := make(map[string][]dataset.Request)
	fullCounts := make(map[string]int)

	if *scoreOnly != "" {
		decs, err := dataset.ReadDecisions(*scoreOnly)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to read decisions %s: %v\n", *scoreOnly, err)
			os.Exit(1)
		}
		allDecisions = decs
		targetLabel = "offline:" + filepath.Base(*scoreOnly)
		outPath = *scoreOnly
	} else {
		if *target == "" {
			fmt.Fprintln(os.Stderr, "Specify --target http://<ip>:<port> (or --score-only <decisions.parquet>)")
			os.Exit(1)
		}
		sets, err := parseSets(*setsFlag)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}

		rawTarget := *target
		if !strings.Contains(rawTarget, "://") {
			rawTarget = "http://" + rawTarget
		}
		u, err := url.Parse(rawTarget)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Invalid target URL %q: %v\n", *target, err)
			os.Exit(1)
		}
		useTLS := strings.EqualFold(u.Scheme, "https")
		host := u.Hostname()
		if host == "" {
			host = "127.0.0.1"
		}
		port := 80
		if useTLS {
			port = 443
		}
		if pStr := u.Port(); pStr != "" {
			if p, err := strconv.Atoi(pStr); err == nil {
				port = p
			}
		}
		hHdr := u.Host
		if *hostHeader != "" {
			hHdr = *hostHeader
		}
		blockCodes := parseBlockCodes(*blockCodesFlag)
		var bodyRe *regexp.Regexp
		if *blockBodyRegex != "" {
			bodyRe, err = regexp.Compile(*blockBodyRegex)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Invalid --block-body-regex: %v\n", err)
				os.Exit(1)
			}
		}

		targetLabel = fmt.Sprintf("%s://%s:%d", strings.ToLower(u.Scheme), host, port)
		if *outFlag != "" {
			outPath = *outFlag
		} else {
			ts := time.Now().Format("20060102_150405")
			outPath = filepath.Join("results", fmt.Sprintf("decisions_%s.parquet", ts))
		}
		liveJSONPath := strings.TrimSuffix(outPath, filepath.Ext(outPath)) + ".live.json"

		tracker := live.NewTracker(targetLabel, *workers, sets, liveJSONPath, *resultsDir)
		boundAddr, err := tracker.StartHTTP(*liveAddr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Warning: could not start live dashboard on %s: %v\n", *liveAddr, err)
		}
		activeTracker = tracker
		boundUIAddr = boundAddr
		defer tracker.StopHTTP()

		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		codesSorted := make([]int, 0, len(blockCodes))
		for c := range blockCodes {
			codesSorted = append(codesSorted, c)
		}
		sort.Ints(codesSorted)

		fmt.Printf("Running Argus Benchmark (Go, GOMAXPROCS=%d) against %s | sets=%v | workers=%d | block_codes=%v\n",
			runtime.GOMAXPROCS(0), targetLabel, sets, *workers, codesSorted)
		if boundAddr != "" {
			fmt.Printf("Live Web Dashboard: http://%s/  (JSON: /status | file: %s)\n", boundAddr, liveJSONPath)
		}

		cfg := wirehttp.Config{
			Host:              host,
			Port:              port,
			UseTLS:            useTLS,
			DefaultHostHeader: []byte(hHdr),
			Timeout:           time.Duration(*timeoutSec * float64(time.Second)),
			InsecureTLS:       *insecureTLS,
		}
		interval := time.Duration(*progressSec * float64(time.Second))
		if interval < 250*time.Millisecond {
			interval = 250 * time.Millisecond
		}

		for _, sname := range sets {
			if ctx.Err() != nil {
				interrupted = true
				break
			}
			p := filepath.Join(*releaseDir, sname+".parquet")
			reqs, fullN, err := dataset.LoadDataset(sname, p, *limit)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Failed loading %s: %v\n", p, err)
				os.Exit(1)
			}
			metaCache[sname] = reqs
			fullCounts[sname] = fullN

			decs := replayDataset(ctx, sname, reqs, cfg, *workers, blockCodes, blockHeaders, bodyRe, *treatResetAsBlock, tracker, interval)
			allDecisions = append(allDecisions, decs...)
			if ctx.Err() != nil {
				interrupted = true
				fmt.Println("\n[Interrupted] Saving partial decisions and computing partial scorecard...")
				break
			}
		}

		if err := dataset.WriteDecisionsParquet(outPath, allDecisions); err != nil {
			fmt.Fprintf(os.Stderr, "Failed writing %s: %v\n", outPath, err)
			os.Exit(1)
		}
		fmt.Printf("Saved %d decisions -> %s\n", len(allDecisions), outPath)
	}

	// Build decision index and score every present dataset.
	decMap := make(map[string]dataset.Decision, len(allDecisions))
	for _, d := range allDecisions {
		decMap[d.ID] = d
	}

	rep := score.Report{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Target:    targetLabel,
		IsPartial: *limit > 0 || interrupted,
		Sets:      make(map[string]interface{}),
	}

	for _, sname := range availableSets {
		prefix := sname + ":"
		var secDecs []dataset.Decision
		for _, d := range allDecisions {
			if strings.HasPrefix(d.ID, prefix) {
				secDecs = append(secDecs, d)
			}
		}
		if len(secDecs) == 0 {
			continue
		}

		meta, ok := metaCache[sname]
		fullN := fullCounts[sname]
		if !ok {
			p := filepath.Join(*releaseDir, sname+".parquet")
			var err error
			meta, fullN, err = dataset.LoadDataset(sname, p, 0)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Warning: could not load metadata %s: %v\n", p, err)
				continue
			}
		}

		lat := score.ComputeLatency(secDecs)
		switch sname {
		case "gate":
			isFull := len(secDecs) == fullN && fullN > 0
			rep.Sets[sname] = score.ScoreGate(meta, decMap, isFull, lat)
		case "placed-eval", "placed-twin":
			rep.Sets[sname] = score.ScorePlaced(meta, decMap, lat)
		case "crawl3-check":
			cr := score.ScoreCrawl3(meta, decMap, lat)
			rep.Sets[sname] = cr
			// Automatically log look (aggregates only).
			logLine := fmt.Sprintf("%s | target=%s | reqs=%d | fpr=%.6f | sites_blocked=%d/%d\n",
				rep.Timestamp, targetLabel, cr.Requests, cr.FPR, cr.SitesWithBlock, cr.SitesTotal)
			if f, err := os.OpenFile("crawl3_look_log.txt", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err == nil {
				_, _ = f.WriteString(logLine)
				_ = f.Close()
			}
		}
	}

	score.PrintScorecard(rep)

	scoreJSON := strings.TrimSuffix(outPath, filepath.Ext(outPath)) + ".score.json"
	if data, err := json.MarshalIndent(rep, "", "  "); err == nil {
		if err := os.WriteFile(scoreJSON, data, 0o644); err == nil {
			fmt.Printf("Saved full scorecard JSON -> %s\n", scoreJSON)
		}
	}

	if *holdUI && activeTracker != nil && boundUIAddr != "" && !interrupted {
		fmt.Printf("\nDashboard staying open at http://%s/ (press Ctrl-C to exit)...\n", boundUIAddr)
		waitCtx, stopWait := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stopWait()
		<-waitCtx.Done()
	}
}
