package netdiag

import (
	"bufio"
	"context"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ProcessTrafficItem describes live network throughput and active remote connections for one macOS process.
type ProcessTrafficItem struct {
	PID            int      `json:"pid"`
	Name           string   `json:"name"`
	RxBytesPerSec  float64  `json:"rxBytesPerSec"`
	TxBytesPerSec  float64  `json:"txBytesPerSec"`
	TotalRxBytes   int64    `json:"totalRxBytes"`
	TotalTxBytes   int64    `json:"totalTxBytes"`
	ConnCount      int      `json:"connCount"`
	TopRemotes     []string `json:"topRemotes"`
	IsProxyProcess bool     `json:"isProxyProcess"`
}

// ProcessTrafficSnapshot is one 2-second streaming sample of per-process network usage.
type ProcessTrafficSnapshot struct {
	Seq             int                  `json:"seq"`
	Timestamp       time.Time            `json:"timestamp"`
	IntervalSec     float64              `json:"intervalSec"`
	TotalRxPerSec   float64              `json:"totalRxPerSec"`
	TotalTxPerSec   float64              `json:"totalTxPerSec"`
	ActiveProcesses int                  `json:"activeProcesses"`
	Processes       []ProcessTrafficItem `json:"processes"`
}

type nettopEntry struct {
	PID      int
	Name     string
	BytesIn  int64
	BytesOut int64
}

type lsofProcConns struct {
	Name    string
	Count   int
	Remotes []string
	seen    map[string]bool
}

// StreamProcessTraffic samples per-process external traffic via nettop and enriches active connections via lsof.
func StreamProcessTraffic(ctx context.Context, durationSec int, onSnap func(ProcessTrafficSnapshot) bool) error {
	if durationSec < 10 {
		durationSec = 60
	}
	if durationSec > 300 {
		durationSec = 300
	}

	const tickInterval = 2 * time.Second
	maxTicks := maxInt(1, durationSec/2)

	prevMap, err := queryNettopOnce(ctx)
	if err != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	prevAt := time.Now()

	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()

	for seq := 1; seq <= maxTicks; seq++ {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}

		var (
			curMap  map[int]nettopEntry
			connMap map[int]lsofProcConns
			wg      sync.WaitGroup
		)
		wg.Add(2)
		go func() {
			defer wg.Done()
			curMap, _ = queryNettopOnce(ctx)
		}()
		go func() {
			defer wg.Done()
			connMap = queryLsofConnections(ctx)
		}()
		wg.Wait()

		now := time.Now()
		dt := now.Sub(prevAt).Seconds()
		if dt <= 0.1 {
			dt = tickInterval.Seconds()
		}

		if len(curMap) > 0 {
			snap := buildTrafficSnapshot(seq, prevMap, curMap, dt, connMap)
			prevMap = curMap
			prevAt = now
			if onSnap != nil && !onSnap(snap) {
				return nil
			}
		} else {
			prevAt = now
		}
	}
	return nil
}

func queryNettopOnce(ctx context.Context) (map[int]nettopEntry, error) {
	qCtx, cancel := context.WithTimeout(ctx, 1800*time.Millisecond)
	defer cancel()
	out, err := runCmdOutput(qCtx, "nettop", "-P", "-L", "1", "-x", "-J", "bytes_in,bytes_out", "-t", "external")
	if err != nil && len(out) == 0 {
		return nil, err
	}
	return parseNettopCSV(string(out)), nil
}

func parseNettopCSV(out string) map[int]nettopEntry {
	res := make(map[int]nettopEntry)
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, ",") {
			continue
		}
		fields := strings.Split(line, ",")
		if len(fields) < 3 {
			continue
		}
		procCol := strings.TrimSpace(fields[0])
		dotIdx := strings.LastIndex(procCol, ".")
		if dotIdx <= 0 || dotIdx >= len(procCol)-1 {
			continue
		}
		name := strings.TrimSpace(procCol[:dotIdx])
		pid, err := strconv.Atoi(strings.TrimSpace(procCol[dotIdx+1:]))
		if err != nil || pid <= 0 {
			continue
		}
		inBytes, errIn := strconv.ParseInt(strings.TrimSpace(fields[1]), 10, 64)
		outBytes, errOut := strconv.ParseInt(strings.TrimSpace(fields[2]), 10, 64)
		if errIn != nil || errOut != nil {
			continue
		}
		if existing, ok := res[pid]; ok {
			existing.BytesIn += inBytes
			existing.BytesOut += outBytes
			res[pid] = existing
		} else {
			res[pid] = nettopEntry{
				PID:      pid,
				Name:     name,
				BytesIn:  inBytes,
				BytesOut: outBytes,
			}
		}
	}
	return res
}

func queryLsofConnections(ctx context.Context) map[int]lsofProcConns {
	qCtx, cancel := context.WithTimeout(ctx, 1300*time.Millisecond)
	defer cancel()
	out, _ := runCmdOutput(qCtx, "lsof", "-i", "-n", "-P", "-F", "pcn")
	return parseLsofFieldOutput(string(out))
}

func parseLsofFieldOutput(out string) map[int]lsofProcConns {
	res := make(map[int]lsofProcConns)
	var curPID int
	var curName string

	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		if len(line) < 2 {
			continue
		}
		tag := line[0]
		val := line[1:]
		switch tag {
		case 'p':
			pid, err := strconv.Atoi(val)
			if err == nil && pid > 0 {
				curPID = pid
				curName = ""
			} else {
				curPID = 0
			}
		case 'c':
			if curPID > 0 {
				curName = val
				entry := res[curPID]
				if entry.Name == "" {
					entry.Name = val
				}
				res[curPID] = entry
			}
		case 'n':
			if curPID <= 0 {
				continue
			}
			arrowIdx := strings.Index(val, "->")
			if arrowIdx < 0 {
				continue
			}
			remote := strings.TrimSpace(val[arrowIdx+2:])
			if remote == "" {
				continue
			}
			entry := res[curPID]
			if entry.Name == "" && curName != "" {
				entry.Name = curName
			}
			entry.Count++
			if entry.seen == nil {
				entry.seen = make(map[string]bool)
			}
			if !entry.seen[remote] && len(entry.Remotes) < 3 {
				entry.seen[remote] = true
				entry.Remotes = append(entry.Remotes, remote)
			}
			res[curPID] = entry
		}
	}
	return res
}

func buildTrafficSnapshot(
	seq int,
	prev, cur map[int]nettopEntry,
	dtSec float64,
	conns map[int]lsofProcConns,
) ProcessTrafficSnapshot {
	if dtSec <= 0 {
		dtSec = 2.0
	}
	items := make([]ProcessTrafficItem, 0, len(cur))
	var totalRx, totalTx float64

	for pid, c := range cur {
		var rxRate, txRate float64
		if p, ok := prev[pid]; ok {
			if c.BytesIn >= p.BytesIn {
				rxRate = float64(c.BytesIn-p.BytesIn) / dtSec
			}
			if c.BytesOut >= p.BytesOut {
				txRate = float64(c.BytesOut-p.BytesOut) / dtSec
			}
		}
		totalRx += rxRate
		totalTx += txRate

		lsofInfo := conns[pid]
		name := c.Name
		if name == "" && lsofInfo.Name != "" {
			name = lsofInfo.Name
		}

		items = append(items, ProcessTrafficItem{
			PID:            pid,
			Name:           name,
			RxBytesPerSec:  math.Round(rxRate),
			TxBytesPerSec:  math.Round(txRate),
			TotalRxBytes:   c.BytesIn,
			TotalTxBytes:   c.BytesOut,
			ConnCount:      lsofInfo.Count,
			TopRemotes:     lsofInfo.Remotes,
			IsProxyProcess: isKnownProxyProcess(name),
		})
	}

	slices.SortFunc(items, func(a, b ProcessTrafficItem) int {
		aRate := a.RxBytesPerSec + a.TxBytesPerSec
		bRate := b.RxBytesPerSec + b.TxBytesPerSec
		if aRate != bRate {
			if aRate > bRate {
				return -1
			}
			return 1
		}
		aTot := a.TotalRxBytes + a.TotalTxBytes
		bTot := b.TotalRxBytes + b.TotalTxBytes
		if aTot != bTot {
			if aTot > bTot {
				return -1
			}
			return 1
		}
		return a.PID - b.PID
	})

	activeCount := len(items)
	if len(items) > 25 {
		items = items[:25]
	}

	return ProcessTrafficSnapshot{
		Seq:             seq,
		Timestamp:       time.Now(),
		IntervalSec:     round2(dtSec),
		TotalRxPerSec:   math.Round(totalRx),
		TotalTxPerSec:   math.Round(totalTx),
		ActiveProcesses: activeCount,
		Processes:       items,
	}
}

func isKnownProxyProcess(name string) bool {
	low := strings.ToLower(name)
	for _, kw := range []string{
		"loon", "clash", "mihomo", "surge", "sing-box",
		"shadowrocket", "v2ray", "xray", "tailscaled", "wireguard", "neagent",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}
