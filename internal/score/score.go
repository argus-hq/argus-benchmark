package score

import (
	"fmt"
	"math"
	"math/rand"
	"sort"
	"strings"

	"github.com/argus-hq/argus-benchmark/internal/dataset"
)

const GateUnsendableAttacks = 16

type LatencyStats struct {
	Errors int      `json:"errors"`
	P50Ms  *float64 `json:"p50_ms"`
	P95Ms  *float64 `json:"p95_ms"`
	P99Ms  *float64 `json:"p99_ms"`
}

type ClassificationMetrics struct {
	TP               int      `json:"tp"`
	FN               int      `json:"fn"`
	TN               int      `json:"tn"`
	FP               int      `json:"fp"`
	Attacks          int      `json:"attacks"`
	Benign           int      `json:"benign"`
	TPR              *float64 `json:"tpr"`
	TNR              *float64 `json:"tnr"`
	FPR              *float64 `json:"fpr"`
	Precision        *float64 `json:"precision"`
	BalancedAccuracy *float64 `json:"balanced_accuracy"`
	F1               *float64 `json:"f1"`
}

type GateLocStats struct {
	Attacks int      `json:"attacks"`
	TPR     *float64 `json:"tpr"`
	Benign  int      `json:"benign"`
	FPR     *float64 `json:"fpr"`
}

type GroupAtkStats struct {
	Blocked int     `json:"blocked"`
	Total   int     `json:"total"`
	TPR     float64 `json:"tpr"`
}

type GroupBenStats struct {
	FP    int     `json:"fp"`
	Total int     `json:"total"`
	FPR   float64 `json:"fpr"`
}

type GateReport struct {
	ClassificationMetrics
	UnsendableAttacksCountedMissed int                      `json:"unsendable_attacks_counted_missed"`
	TPRWilson95                    [2]float64               `json:"tpr_wilson_95"`
	FPRWilson95                    [2]float64               `json:"fpr_wilson_95"`
	ByLocation                     map[string]GateLocStats  `json:"by_location"`
	AttackFamilies                 map[string]GroupAtkStats `json:"attack_families"`
	WorstBenignGroups              map[string]GroupBenStats `json:"worst_benign_groups"`
	Latency                        LatencyStats             `json:"latency"`
}

type PlacedSliceStats struct {
	Total        int     `json:"total"`
	PlacedRecall float64 `json:"placed_recall"`
	NativeRecall float64 `json:"native_recall"`
	Delta        float64 `json:"delta"`
}

type PlacedReport struct {
	ClassificationMetrics
	NativeRecall *float64                    `json:"native_recall"`
	PlacedRecall *float64                    `json:"placed_recall"`
	CarrierFPR   *float64                    `json:"carrier_fpr"`
	ByLocation   map[string]PlacedSliceStats `json:"by_location"`
	ByClass      map[string]PlacedSliceStats `json:"by_class"`
	Latency      LatencyStats                `json:"latency"`
}

type Crawl3Report struct {
	Requests            int          `json:"requests"`
	Blocked             int          `json:"blocked"`
	FPR                 float64      `json:"fpr"`
	FPRSiteBoot95       [2]float64   `json:"fpr_site_boot_95"`
	SitesTotal          int          `json:"sites_total"`
	SitesWithBlock      int          `json:"sites_with_block"`
	SitesWithBlockShare float64      `json:"sites_with_block_share"`
	WorstSiteFPR        float64      `json:"worst_site_fpr"`
	Latency             LatencyStats `json:"latency"`
}

type Report struct {
	Timestamp string                 `json:"timestamp"`
	Target    string                 `json:"target"`
	IsPartial bool                   `json:"is_partial"`
	Sets      map[string]interface{} `json:"sets"`
}

func fptr(v float64) *float64 { return &v }

func WilsonCI(k, n int) [2]float64 {
	if n <= 0 {
		return [2]float64{0, 0}
	}
	const z = 1.959963984540054
	p := float64(k) / float64(n)
	nf := float64(n)
	denom := 1.0 + z*z/nf
	center := (p + z*z/(2.0*nf)) / denom
	half := (z * math.Sqrt((p*(1.0-p)+z*z/(4.0*nf))/nf)) / denom
	return [2]float64{math.Max(0, center-half), math.Min(1, center+half)}
}

func SiteBootstrapCI(siteBlocks, siteTotals []int, nBoot int, seed int64) [2]float64 {
	nSites := len(siteBlocks)
	if nSites == 0 {
		return [2]float64{0, 0}
	}
	rng := rand.New(rand.NewSource(seed))
	rates := make([]float64, nBoot)
	for b := 0; b < nBoot; b++ {
		var sb, st float64
		for i := 0; i < nSites; i++ {
			idx := rng.Intn(nSites)
			sb += float64(siteBlocks[idx])
			st += float64(siteTotals[idx])
		}
		if st < 1.0 {
			st = 1.0
		}
		rates[b] = sb / st
	}
	sort.Float64s(rates)
	return [2]float64{PercentileSorted(rates, 2.5), PercentileSorted(rates, 97.5)}
}

func PercentileSorted(sorted []float64, q float64) float64 {
	n := len(sorted)
	if n == 0 {
		return 0
	}
	if n == 1 {
		return sorted[0]
	}
	pos := (q / 100.0) * float64(n-1)
	lo := int(math.Floor(pos))
	hi := int(math.Ceil(pos))
	if lo == hi {
		return sorted[lo]
	}
	frac := pos - float64(lo)
	return sorted[lo]*(1.0-frac) + sorted[hi]*frac
}

func ComputeClassification(tp, fn, tn, fp int) ClassificationMetrics {
	pos := tp + fn
	neg := tn + fp
	m := ClassificationMetrics{
		TP: tp, FN: fn, TN: tn, FP: fp,
		Attacks: pos, Benign: neg,
	}
	if pos > 0 {
		m.TPR = fptr(float64(tp) / float64(pos))
	}
	if neg > 0 {
		m.TNR = fptr(float64(tn) / float64(neg))
		m.FPR = fptr(float64(fp) / float64(neg))
	}
	if tp+fp > 0 {
		m.Precision = fptr(float64(tp) / float64(tp+fp))
	}
	if m.TPR != nil && m.TNR != nil {
		m.BalancedAccuracy = fptr((*m.TPR + *m.TNR) / 2.0)
	}
	if 2*tp+fp+fn > 0 {
		m.F1 = fptr(float64(2*tp) / float64(2*tp+fp+fn))
	}
	return m
}

func ComputeLatency(decs []dataset.Decision) LatencyStats {
	lats := make([]float64, 0, len(decs))
	errs := 0
	for _, d := range decs {
		if d.Error != "" {
			errs++
			continue
		}
		lats = append(lats, d.LatencyMs)
	}
	if len(lats) == 0 {
		return LatencyStats{Errors: errs}
	}
	sort.Float64s(lats)
	return LatencyStats{
		Errors: errs,
		P50Ms:  fptr(PercentileSorted(lats, 50)),
		P95Ms:  fptr(PercentileSorted(lats, 95)),
		P99Ms:  fptr(PercentileSorted(lats, 99)),
	}
}

func ScoreGate(meta []dataset.Request, decMap map[string]dataset.Decision, isFull bool, lat LatencyStats) GateReport {
	var tp, fn, tn, fp int
	byLoc := make(map[string]*[4]int) // tp, fn, tn, fp
	byGrpAtk := make(map[string]*[2]int)
	byGrpBen := make(map[string]*[2]int)

	for _, r := range meta {
		d, ok := decMap[r.ID]
		if !ok {
			continue
		}
		loc := r.Location
		if loc == "" {
			loc = "unknown"
		}
		grp := r.Group
		if grp == "" {
			grp = "unknown"
		}
		lv := byLoc[loc]
		if lv == nil {
			lv = &[4]int{}
			byLoc[loc] = lv
		}
		if r.Label == 1 {
			ga := byGrpAtk[grp]
			if ga == nil {
				ga = &[2]int{}
				byGrpAtk[grp] = ga
			}
			ga[1]++
			if d.Blocked {
				tp++
				lv[0]++
				ga[0]++
			} else {
				fn++
				lv[1]++
			}
		} else {
			gb := byGrpBen[grp]
			if gb == nil {
				gb = &[2]int{}
				byGrpBen[grp] = gb
			}
			gb[1]++
			if d.Blocked {
				fp++
				lv[3]++
				gb[0]++
			} else {
				tn++
				lv[2]++
			}
		}
	}

	unsend := 0
	if isFull {
		unsend = GateUnsendableAttacks
	}
	fnAdj := fn + unsend
	cm := ComputeClassification(tp, fnAdj, tn, fp)

	locOut := make(map[string]GateLocStats, len(byLoc))
	for k, v := range byLoc {
		s := GateLocStats{Attacks: v[0] + v[1], Benign: v[2] + v[3]}
		if s.Attacks > 0 {
			s.TPR = fptr(float64(v[0]) / float64(s.Attacks))
		}
		if s.Benign > 0 {
			s.FPR = fptr(float64(v[3]) / float64(s.Benign))
		}
		locOut[k] = s
	}

	famOut := make(map[string]GroupAtkStats, len(byGrpAtk))
	for k, v := range byGrpAtk {
		famOut[k] = GroupAtkStats{Blocked: v[0], Total: v[1], TPR: float64(v[0]) / float64(v[1])}
	}

	type benKV struct {
		k   string
		fp  int
		tot int
		fpr float64
	}
	var benList []benKV
	for k, v := range byGrpBen {
		if v[0] > 0 {
			benList = append(benList, benKV{k: k, fp: v[0], tot: v[1], fpr: float64(v[0]) / float64(v[1])})
		}
	}
	sort.Slice(benList, func(i, j int) bool { return benList[i].fpr > benList[j].fpr })
	if len(benList) > 10 {
		benList = benList[:10]
	}
	benOut := make(map[string]GroupBenStats, len(benList))
	for _, b := range benList {
		benOut[b.k] = GroupBenStats{FP: b.fp, Total: b.tot, FPR: b.fpr}
	}

	return GateReport{
		ClassificationMetrics:          cm,
		UnsendableAttacksCountedMissed: unsend,
		TPRWilson95:                    WilsonCI(tp, tp+fnAdj),
		FPRWilson95:                    WilsonCI(fp, tn+fp),
		ByLocation:                     locOut,
		AttackFamilies:                 famOut,
		WorstBenignGroups:              benOut,
		Latency:                        lat,
	}
}

type nativeKey struct {
	cls string
	pid int32
}

func ScorePlaced(meta []dataset.Request, decMap map[string]dataset.Decision, lat LatencyStats) PlacedReport {
	nativeBlk := make(map[nativeKey]bool)
	var carFP, carTot, natBlk, natTot, plcBlk, plcTot int
	byLoc := make(map[string]*[3]int) // placed_blk, native_blk, total
	byCls := make(map[string]*[3]int)

	for _, r := range meta {
		d, ok := decMap[r.ID]
		if !ok {
			continue
		}
		switch r.Role {
		case "native":
			cls := r.AttackClass
			if cls == "" {
				cls = "unknown"
			}
			nativeBlk[nativeKey{cls: cls, pid: r.PayloadID}] = d.Blocked
			natTot++
			if d.Blocked {
				natBlk++
			}
		case "carrier":
			carTot++
			if d.Blocked {
				carFP++
			}
		}
	}

	for _, r := range meta {
		if r.Role != "placed" {
			continue
		}
		d, ok := decMap[r.ID]
		if !ok {
			continue
		}
		loc := r.Location
		if loc == "" {
			loc = "unknown"
		}
		cls := r.AttackClass
		if cls == "" {
			cls = "unknown"
		}
		nBlk := nativeBlk[nativeKey{cls: cls, pid: r.PayloadID}]
		plcTot++
		if d.Blocked {
			plcBlk++
		}
		lv := byLoc[loc]
		if lv == nil {
			lv = &[3]int{}
			byLoc[loc] = lv
		}
		cv := byCls[cls]
		if cv == nil {
			cv = &[3]int{}
			byCls[cls] = cv
		}
		lv[2]++
		cv[2]++
		if d.Blocked {
			lv[0]++
			cv[0]++
		}
		if nBlk {
			lv[1]++
			cv[1]++
		}
	}

	cm := ComputeClassification(plcBlk, plcTot-plcBlk, carTot-carFP, carFP)
	rep := PlacedReport{
		ClassificationMetrics: cm,
		ByLocation:            make(map[string]PlacedSliceStats, len(byLoc)),
		ByClass:               make(map[string]PlacedSliceStats, len(byCls)),
		Latency:               lat,
	}
	if natTot > 0 {
		rep.NativeRecall = fptr(float64(natBlk) / float64(natTot))
	}
	if plcTot > 0 {
		rep.PlacedRecall = fptr(float64(plcBlk) / float64(plcTot))
	}
	if carTot > 0 {
		rep.CarrierFPR = fptr(float64(carFP) / float64(carTot))
	}
	for k, v := range byLoc {
		rep.ByLocation[k] = PlacedSliceStats{
			Total:        v[2],
			PlacedRecall: float64(v[0]) / float64(v[2]),
			NativeRecall: float64(v[1]) / float64(v[2]),
			Delta:        float64(v[0]-v[1]) / float64(v[2]),
		}
	}
	for k, v := range byCls {
		rep.ByClass[k] = PlacedSliceStats{
			Total:        v[2],
			PlacedRecall: float64(v[0]) / float64(v[2]),
			NativeRecall: float64(v[1]) / float64(v[2]),
			Delta:        float64(v[0]-v[1]) / float64(v[2]),
		}
	}
	return rep
}

func ScoreCrawl3(meta []dataset.Request, decMap map[string]dataset.Decision, lat LatencyStats) Crawl3Report {
	// Aggregates ONLY — never output individual site names or blocked requests.
	siteCounts := make(map[string]*[2]int) // blocked, total
	var total, blocked int
	for _, r := range meta {
		d, ok := decMap[r.ID]
		if !ok {
			continue
		}
		sc := siteCounts[r.Site]
		if sc == nil {
			sc = &[2]int{}
			siteCounts[r.Site] = sc
		}
		sc[1]++
		total++
		if d.Blocked {
			sc[0]++
			blocked++
		}
	}
	siteB := make([]int, 0, len(siteCounts))
	siteT := make([]int, 0, len(siteCounts))
	sitesWithBlk := 0
	worstRate := 0.0
	// Sort site keys for deterministic bootstrap ordering.
	keys := make([]string, 0, len(siteCounts))
	for k := range siteCounts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := siteCounts[k]
		siteB = append(siteB, v[0])
		siteT = append(siteT, v[1])
		if v[0] > 0 {
			sitesWithBlk++
		}
		if v[1] > 0 {
			r := float64(v[0]) / float64(v[1])
			if r > worstRate {
				worstRate = r
			}
		}
	}
	nSites := len(siteCounts)
	fpr := 0.0
	if total > 0 {
		fpr = float64(blocked) / float64(total)
	}
	share := 0.0
	if nSites > 0 {
		share = float64(sitesWithBlk) / float64(nSites)
	}
	return Crawl3Report{
		Requests:            total,
		Blocked:             blocked,
		FPR:                 fpr,
		FPRSiteBoot95:       SiteBootstrapCI(siteB, siteT, 2000, 20261129),
		SitesTotal:          nSites,
		SitesWithBlock:      sitesWithBlk,
		SitesWithBlockShare: share,
		WorstSiteFPR:        worstRate,
		Latency:             lat,
	}
}

func pctPtr(x *float64) string {
	if x == nil {
		return "n/a"
	}
	return fmt.Sprintf("%.2f%%", *x*100.0)
}

func pctVal(x float64) string {
	return fmt.Sprintf("%.2f%%", x*100.0)
}

func PrintScorecard(rep Report) {
	line := strings.Repeat("=", 78)
	dash := strings.Repeat("-", 78)
	fmt.Println("\n" + line)
	fmt.Printf("WAF BENCHMARK SCORECARD  |  target=%s  |  partial=%v\n", rep.Target, rep.IsPartial)
	fmt.Println(line)
	fmt.Printf("%-14s %8s %8s %8s %8s %8s %8s %7s %5s\n", "Dataset", "Reqs", "TPR", "TNR", "FPR", "BalAcc", "F1", "p50ms", "Err")
	fmt.Println(dash)

	order := []string{"gate", "placed-eval", "placed-twin", "crawl3-check"}
	for _, name := range order {
		raw, ok := rep.Sets[name]
		if !ok {
			continue
		}
		switch sec := raw.(type) {
		case GateReport:
			p50 := "n/a"
			if sec.Latency.P50Ms != nil {
				p50 = fmt.Sprintf("%.2f", *sec.Latency.P50Ms)
			}
			fmt.Printf("%-14s %8d %8s %8s %8s %8s %8s %7s %5d\n",
				name, sec.Attacks+sec.Benign, pctPtr(sec.TPR), pctPtr(sec.TNR), pctPtr(sec.FPR),
				pctPtr(sec.BalancedAccuracy), pctPtr(sec.F1), p50, sec.Latency.Errors)
		case PlacedReport:
			p50 := "n/a"
			if sec.Latency.P50Ms != nil {
				p50 = fmt.Sprintf("%.2f", *sec.Latency.P50Ms)
			}
			fmt.Printf("%-14s %8d %8s %8s %8s %8s %8s %7s %5d\n",
				name, sec.Attacks+sec.Benign, pctPtr(sec.TPR), pctPtr(sec.TNR), pctPtr(sec.FPR),
				pctPtr(sec.BalancedAccuracy), pctPtr(sec.F1), p50, sec.Latency.Errors)
		case Crawl3Report:
			p50 := "n/a"
			if sec.Latency.P50Ms != nil {
				p50 = fmt.Sprintf("%.2f", *sec.Latency.P50Ms)
			}
			fmt.Printf("%-14s %8d %8s %8s %8s %8s %8s %7s %5d\n",
				name, sec.Requests, "n/a", pctVal(1.0-sec.FPR), pctVal(sec.FPR), "n/a", "n/a", p50, sec.Latency.Errors)
		}
	}
	fmt.Println(dash)

	if raw, ok := rep.Sets["gate"]; ok {
		g := raw.(GateReport)
		fmt.Printf("\n[gate] Attack Recall: %s (95%% CI %s-%s) | Benign FPR: %s (95%% CI %s-%s)\n",
			pctPtr(g.TPR), pctVal(g.TPRWilson95[0]), pctVal(g.TPRWilson95[1]),
			pctPtr(g.FPR), pctVal(g.FPRWilson95[0]), pctVal(g.FPRWilson95[1]))
		fmt.Println("  By location:")
		locs := make([]string, 0, len(g.ByLocation))
		for k := range g.ByLocation {
			locs = append(locs, k)
		}
		sort.Strings(locs)
		for _, loc := range locs {
			v := g.ByLocation[loc]
			fmt.Printf("    %-12s atk=%4d TPR=%7s | ben=%4d FPR=%7s\n", loc, v.Attacks, pctPtr(v.TPR), v.Benign, pctPtr(v.FPR))
		}
	}

	for _, pname := range []string{"placed-eval", "placed-twin"} {
		if raw, ok := rep.Sets[pname]; ok {
			p := raw.(PlacedReport)
			fmt.Printf("\n[%s] Placed Recall: %s vs Native Recall: %s | Carrier FPR: %s\n",
				pname, pctPtr(p.PlacedRecall), pctPtr(p.NativeRecall), pctPtr(p.CarrierFPR))
			fmt.Println("  By location (placed vs native):")
			locs := make([]string, 0, len(p.ByLocation))
			for k := range p.ByLocation {
				locs = append(locs, k)
			}
			sort.Strings(locs)
			for _, loc := range locs {
				v := p.ByLocation[loc]
				fmt.Printf("    %-12s n=%5d placed=%7s native=%7s delta=%+.2f%%\n",
					loc, v.Total, pctVal(v.PlacedRecall), pctVal(v.NativeRecall), v.Delta*100.0)
			}
		}
	}

	if raw, ok := rep.Sets["crawl3-check"]; ok {
		c := raw.(Crawl3Report)
		fmt.Printf("\n[crawl3-check] Request FPR: %s (site-boot 95%% CI %s-%s) | Sites with >=1 block: %d/%d (%s) | Worst site FPR: %s\n",
			pctVal(c.FPR), pctVal(c.FPRSiteBoot95[0]), pctVal(c.FPRSiteBoot95[1]),
			c.SitesWithBlock, c.SitesTotal, pctVal(c.SitesWithBlockShare), pctVal(c.WorstSiteFPR))
	}
	fmt.Println(line + "\n")
}
