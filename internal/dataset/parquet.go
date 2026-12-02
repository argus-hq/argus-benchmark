package dataset

import (
	"encoding/csv"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/parquet-go/parquet-go"
)

// GateRow matches release/gate.parquet.
type GateRow struct {
	ID       string     `parquet:"id"`
	Method   string     `parquet:"method"`
	Target   []byte     `parquet:"target"`
	Headers  [][][]byte `parquet:"headers,list"`
	Body     []byte     `parquet:"body"`
	Label    int8       `parquet:"label"`
	Pack     string     `parquet:"pack"`
	Group    string     `parquet:"group"`
	Location string     `parquet:"location"`
	Mode     string     `parquet:"mode"`
}

// PlacedRow matches release/placed-eval.parquet and release/placed-twin.parquet.
type PlacedRow struct {
	ID          string     `parquet:"id"`
	Method      string     `parquet:"method"`
	Target      []byte     `parquet:"target"`
	Headers     [][][]byte `parquet:"headers,list"`
	Body        []byte     `parquet:"body"`
	Label       int8       `parquet:"label"`
	Role        string     `parquet:"role"`
	AttackClass string     `parquet:"attack_class"`
	PayloadID   int32      `parquet:"payload_id"`
	Location    string     `parquet:"location"`
	CarrierID   int32      `parquet:"carrier_id"`
}

// Crawl3Row matches release/crawl3-check.parquet.
type Crawl3Row struct {
	ID      string     `parquet:"id"`
	Method  string     `parquet:"method"`
	Target  []byte     `parquet:"target"`
	Headers [][][]byte `parquet:"headers,list"`
	Body    []byte     `parquet:"body"`
	Label   int8       `parquet:"label"`
	Site    string     `parquet:"site"`
}

// Request is the unified in-memory representation of a benchmark request + scoring metadata.
type Request struct {
	ID          string
	Method      string
	Target      []byte
	Headers     [][][]byte
	Body        []byte
	Label       int8
	Pack        string
	Group       string
	Location    string
	Mode        string
	Role        string
	AttackClass string
	PayloadID   int32
	CarrierID   int32
	Site        string
}

// Decision matches the decisions.parquet schema expected by run_benchmark.py and benchmark.py.
type Decision struct {
	ID         string  `parquet:"id" json:"id"`
	Blocked    bool    `parquet:"blocked" json:"blocked"`
	StatusCode int32   `parquet:"status_code" json:"status_code"`
	LatencyMs  float64 `parquet:"latency_ms" json:"latency_ms"`
	Error      string  `parquet:"error" json:"error"`
}

func readAllParquet[T any](path string) ([]T, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	pf, err := parquet.OpenFile(f, st.Size())
	if err != nil {
		return nil, fmt.Errorf("open parquet %s: %w", path, err)
	}

	r := parquet.NewGenericReader[T](pf)
	defer r.Close()

	total := int(pf.NumRows())
	out := make([]T, 0, total)
	buf := make([]T, 2048)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			out = append(out, buf[:n]...)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read parquet %s: %w", path, err)
		}
	}
	return out, nil
}

// LoadDataset reads a v10 release parquet split (optionally taking a deterministic stratified-ish limit slice).
// Returns the selected requests and the full row count of the underlying parquet file.
func LoadDataset(setName, parquetPath string, limit int) ([]Request, int, error) {
	var all []Request
	switch setName {
	case "gate":
		rows, err := readAllParquet[GateRow](parquetPath)
		if err != nil {
			return nil, 0, err
		}
		all = make([]Request, len(rows))
		for i, r := range rows {
			all[i] = Request{
				ID: r.ID, Method: r.Method, Target: r.Target, Headers: r.Headers, Body: r.Body,
				Label: r.Label, Pack: r.Pack, Group: r.Group, Location: r.Location, Mode: r.Mode,
			}
		}
	case "placed-eval", "placed-twin":
		rows, err := readAllParquet[PlacedRow](parquetPath)
		if err != nil {
			return nil, 0, err
		}
		all = make([]Request, len(rows))
		for i, r := range rows {
			all[i] = Request{
				ID: r.ID, Method: r.Method, Target: r.Target, Headers: r.Headers, Body: r.Body,
				Label: r.Label, Role: r.Role, AttackClass: r.AttackClass, PayloadID: r.PayloadID,
				Location: r.Location, CarrierID: r.CarrierID,
			}
		}
	case "crawl3-check":
		rows, err := readAllParquet[Crawl3Row](parquetPath)
		if err != nil {
			return nil, 0, err
		}
		all = make([]Request, len(rows))
		for i, r := range rows {
			all[i] = Request{
				ID: r.ID, Method: r.Method, Target: r.Target, Headers: r.Headers, Body: r.Body,
				Label: r.Label, Site: r.Site,
			}
		}
	default:
		return nil, 0, fmt.Errorf("unknown dataset %q", setName)
	}

	fullCount := len(all)
	if limit > 0 && limit < fullCount {
		sliced := make([]Request, limit)
		if limit == 1 {
			sliced[0] = all[0]
		} else {
			for i := 0; i < limit; i++ {
				idx := int(math.Floor(float64(i) * float64(fullCount-1) / float64(limit-1)))
				sliced[i] = all[idx]
			}
		}
		return sliced, fullCount, nil
	}
	return all, fullCount, nil
}

// WriteDecisionsParquet atomically writes decisions to a Parquet file.
func WriteDecisionsParquet(path string, decs []Decision) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	w := parquet.NewGenericWriter[Decision](f)
	if _, err := w.Write(decs); err != nil {
		_ = w.Close()
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := w.Close(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// ReadDecisions loads decisions from a .parquet or .csv file for --score-only mode.
func ReadDecisions(path string) ([]Decision, error) {
	if strings.EqualFold(filepath.Ext(path), ".csv") {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		cr := csv.NewReader(f)
		hdr, err := cr.Read()
		if err != nil {
			return nil, err
		}
		col := make(map[string]int, len(hdr))
		for i, h := range hdr {
			col[strings.TrimSpace(strings.ToLower(h))] = i
		}
		var out []Decision
		for {
			rec, err := cr.Read()
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, err
			}
			var d Decision
			if i, ok := col["id"]; ok && i < len(rec) {
				d.ID = rec[i]
			}
			if i, ok := col["blocked"]; ok && i < len(rec) {
				v := strings.ToLower(strings.TrimSpace(rec[i]))
				d.Blocked = v == "true" || v == "1" || v == "yes"
			}
			if i, ok := col["status_code"]; ok && i < len(rec) {
				if n, err := strconv.Atoi(strings.TrimSpace(rec[i])); err == nil {
					d.StatusCode = int32(n)
				}
			}
			if i, ok := col["latency_ms"]; ok && i < len(rec) {
				if v, err := strconv.ParseFloat(strings.TrimSpace(rec[i]), 64); err == nil {
					d.LatencyMs = v
				}
			}
			if i, ok := col["error"]; ok && i < len(rec) {
				d.Error = rec[i]
			}
			out = append(out, d)
		}
		return out, nil
	}
	return readAllParquet[Decision](path)
}
