package live

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/argus-hq/argus-benchmark/internal/dataset"
	"github.com/argus-hq/argus-benchmark/internal/score"
)

// SetSnapshot holds real-time mid-run metrics for a single dataset.
type SetSnapshot struct {
	Set         string   `json:"set"`
	Status      string   `json:"status"` // "pending", "running", "done"
	Completed   int      `json:"completed"`
	Total       int      `json:"total"`
	ProgressPct float64  `json:"progress_pct"`
	RPS         float64  `json:"req_per_sec"`
	ElapsedSec  float64  `json:"elapsed_sec"`
	ETASec      float64  `json:"eta_sec"`
	Blocked     int      `json:"blocked"`
	Errors      int      `json:"errors"`
	TP          int      `json:"tp"`
	FN          int      `json:"fn"`
	TN          int      `json:"tn"`
	FP          int      `json:"fp"`
	TPR         *float64 `json:"tpr,omitempty"`
	TNR         *float64 `json:"tnr,omitempty"`
	FPR         *float64 `json:"fpr,omitempty"`
	BalAcc      *float64 `json:"balanced_accuracy,omitempty"`
	F1          *float64 `json:"f1,omitempty"`
	P50Ms       *float64 `json:"p50_ms,omitempty"`
	P95Ms       *float64 `json:"p95_ms,omitempty"`
	P99Ms       *float64 `json:"p99_ms,omitempty"`
}

// Snapshot is the full mid-run status returned by GET /status and written to <out>.live.json.
type Snapshot struct {
	UpdatedAt  string                 `json:"updated_at"`
	Target     string                 `json:"target"`
	Workers    int                    `json:"workers"`
	ActiveSet  string                 `json:"active_set"`
	Completed  int                    `json:"completed_total"`
	Total      int                    `json:"total_requests"`
	ElapsedSec float64                `json:"elapsed_sec"`
	Sets       map[string]SetSnapshot `json:"sets"`
}

type setState struct {
	name      string
	status    string
	total     int
	completed int
	blocked   int
	errors    int
	tp, fn    int
	tn, fp    int
	startedAt time.Time
	endedAt   time.Time
	lats      []float64 // bounded reservoir / slice for fast mid-run percentiles
}

// Tracker aggregates live mid-run metrics safely across worker goroutines.
type Tracker struct {
	mu        sync.RWMutex
	target    string
	workers   int
	startedAt time.Time
	activeSet string
	sets      map[string]*setState
	order     []string
	livePath  string

	srv      *http.Server
	liveAddr string
}

func NewTracker(target string, workers int, setNames []string, liveJSONPath string) *Tracker {
	sets := make(map[string]*setState, len(setNames))
	for _, s := range setNames {
		sets[s] = &setState{name: s, status: "pending"}
	}
	return &Tracker{
		target:    target,
		workers:   workers,
		startedAt: time.Now(),
		sets:      sets,
		order:     append([]string(nil), setNames...),
		livePath:  liveJSONPath,
	}
}

// StartHTTP starts the live mid-run status HTTP server (e.g. "127.0.0.1:19090" or "127.0.0.1:0").
func (t *Tracker) StartHTTP(addr string) (string, error) {
	if addr == "" || addr == "off" || addr == "none" {
		return "", nil
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		snap := t.Snapshot()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(snap)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		snap := t.Snapshot()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprintf(w, "Argus Benchmark Live Status | target=%s | workers=%d | elapsed=%.1fs | %d/%d\n\n",
			snap.Target, snap.Workers, snap.ElapsedSec, snap.Completed, snap.Total)
		for _, name := range t.order {
			s := snap.Sets[name]
			fmt.Fprintf(w, "%-14s [%-7s] %7d/%-7d (%5.1f%%) | %7.0f req/s | %s\n",
				s.Set, s.Status, s.Completed, s.Total, s.ProgressPct, s.RPS, FormatMetricsLine(s))
		}
		fmt.Fprintln(w, "\nJSON endpoint: /status")
	})

	t.srv = &http.Server{Handler: mux}
	t.liveAddr = ln.Addr().String()
	go func() { _ = t.srv.Serve(ln) }()
	return t.liveAddr, nil
}

func (t *Tracker) StopHTTP() {
	if t.srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = t.srv.Shutdown(ctx)
	}
}

func (t *Tracker) StartSet(setName string, total int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.sets[setName]
	if st == nil {
		st = &setState{name: setName}
		t.sets[setName] = st
		t.order = append(t.order, setName)
	}
	st.status = "running"
	st.total = total
	st.startedAt = time.Now()
	st.lats = make([]float64, 0, min(total, 50000))
	t.activeSet = setName
}

func (t *Tracker) FinishSet(setName string) {
	t.mu.Lock()
	if st := t.sets[setName]; st != nil {
		st.status = "done"
		st.endedAt = time.Now()
	}
	t.mu.Unlock()
	t.FlushFile()
}

// Record updates live mid-run counters for one completed request.
func (t *Tracker) Record(setName string, req dataset.Request, dec dataset.Decision) {
	t.mu.Lock()
	st := t.sets[setName]
	if st == nil {
		t.mu.Unlock()
		return
	}
	st.completed++
	if dec.Blocked {
		st.blocked++
	}
	if dec.Error != "" {
		st.errors++
	} else if len(st.lats) < 50000 {
		st.lats = append(st.lats, dec.LatencyMs)
	} else {
		// Deterministic stride replacement to keep recent latency distribution fresh.
		st.lats[st.completed%50000] = dec.LatencyMs
	}

	switch setName {
	case "gate":
		if req.Label == 1 {
			if dec.Blocked {
				st.tp++
			} else {
				st.fn++
			}
		} else {
			if dec.Blocked {
				st.fp++
			} else {
				st.tn++
			}
		}
	case "placed-eval", "placed-twin":
		if req.Role == "placed" {
			if dec.Blocked {
				st.tp++
			} else {
				st.fn++
			}
		} else if req.Role == "carrier" {
			if dec.Blocked {
				st.fp++
			} else {
				st.tn++
			}
		}
	case "crawl3-check":
		// Aggregate benign FPR only (never track individual sites in live output).
		if dec.Blocked {
			st.fp++
		} else {
			st.tn++
		}
	}
	t.mu.Unlock()
}

func (t *Tracker) SetSnapshot(setName string) SetSnapshot {
	t.mu.RLock()
	defer t.mu.RUnlock()
	st := t.sets[setName]
	if st == nil {
		return SetSnapshot{Set: setName, Status: "unknown"}
	}
	return buildSetSnapshot(st)
}

func buildSetSnapshot(st *setState) SetSnapshot {
	snap := SetSnapshot{
		Set:       st.name,
		Status:    st.status,
		Completed: st.completed,
		Total:     st.total,
		Blocked:   st.blocked,
		Errors:    st.errors,
		TP:        st.tp,
		FN:        st.fn,
		TN:        st.tn,
		FP:        st.fp,
	}
	if st.total > 0 {
		snap.ProgressPct = float64(st.completed) * 100.0 / float64(st.total)
	}
	if !st.startedAt.IsZero() {
		end := st.endedAt
		if end.IsZero() {
			end = time.Now()
		}
		el := end.Sub(st.startedAt).Seconds()
		if el < 1e-6 {
			el = 1e-6
		}
		snap.ElapsedSec = el
		snap.RPS = float64(st.completed) / el
		if st.completed > 0 && st.completed < st.total {
			snap.ETASec = float64(st.total-st.completed) / snap.RPS
		}
	}
	cm := score.ComputeClassification(st.tp, st.fn, st.tn, st.fp)
	snap.TPR = cm.TPR
	snap.TNR = cm.TNR
	snap.FPR = cm.FPR
	snap.BalAcc = cm.BalancedAccuracy
	snap.F1 = cm.F1

	if len(st.lats) > 0 {
		cp := make([]float64, len(st.lats))
		copy(cp, st.lats)
		sort.Float64s(cp)
		p50 := score.PercentileSorted(cp, 50)
		p95 := score.PercentileSorted(cp, 95)
		p99 := score.PercentileSorted(cp, 99)
		snap.P50Ms = &p50
		snap.P95Ms = &p95
		snap.P99Ms = &p99
	}
	return snap
}

func (t *Tracker) Snapshot() Snapshot {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := Snapshot{
		UpdatedAt:  time.Now().UTC().Format(time.RFC3339),
		Target:     t.target,
		Workers:    t.workers,
		ActiveSet:  t.activeSet,
		ElapsedSec: time.Since(t.startedAt).Seconds(),
		Sets:       make(map[string]SetSnapshot, len(t.sets)),
	}
	for _, name := range t.order {
		st := t.sets[name]
		ss := buildSetSnapshot(st)
		out.Sets[name] = ss
		out.Completed += ss.Completed
		out.Total += ss.Total
	}
	return out
}

// FlushFile atomically writes the current live snapshot to <out>.live.json.
func (t *Tracker) FlushFile() {
	if t.livePath == "" {
		return
	}
	snap := t.Snapshot()
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(t.livePath), 0o755)
	tmp := t.livePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err == nil {
		_ = os.Rename(tmp, t.livePath)
	}
}

func FormatMetricsLine(s SetSnapshot) string {
	p50 := "n/a"
	if s.P50Ms != nil {
		p50 = fmt.Sprintf("%.2fms", *s.P50Ms)
	}
	if s.Set == "crawl3-check" {
		fpr := "n/a"
		if s.FPR != nil {
			fpr = fmt.Sprintf("%.2f%%", *s.FPR*100.0)
		}
		return fmt.Sprintf("FPR=%s | p50=%s | err=%d", fpr, p50, s.Errors)
	}
	fmtPct := func(p *float64) string {
		if p == nil {
			return "n/a"
		}
		return fmt.Sprintf("%.2f%%", *p*100.0)
	}
	return fmt.Sprintf("TPR=%s TNR=%s BA=%s F1=%s | p50=%s | err=%d",
		fmtPct(s.TPR), fmtPct(s.TNR), fmtPct(s.BalAcc), fmtPct(s.F1), p50, s.Errors)
}
