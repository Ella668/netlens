package main

import (
	"context"
	"testing"
	"time"

	"netlens/internal/wifi"
)

func TestRunFullDiagnosisLive(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()

	svc := &NetLensService{}
	rep, err := svc.RunFullDiagnosis(ctx, DiagOptions{TargetWidth5G: 80, IncludeDFS: false}, nil)
	if err != nil {
		t.Fatalf("RunFullDiagnosis failed: %v", err)
	}
	if len(rep.WiFi.Band24.Candidates) == 0 {
		t.Fatalf("expected non-empty 2.4GHz candidates")
	}
	if len(rep.WiFi.Band5.Candidates) == 0 {
		t.Fatalf("expected non-empty 5GHz candidates")
	}
	if len(rep.WiFi.Band5.TopRecommendations) == 0 {
		t.Fatalf("expected 5GHz recommendations")
	}
	if rep.Diag.Proxy.Routing.PhysicalInterface == "" {
		t.Fatalf("expected non-empty physical interface")
	}
	if rep.Diag.Scores.Overall < 0 || rep.Diag.Scores.Overall > 100 {
		t.Fatalf("score out of range: %d", rep.Diag.Scores.Overall)
	}
	if rep.Diag.RootCause.Title == "" {
		t.Fatalf("expected non-empty RootCause.Title")
	}
	if rep.Markdown == "" {
		t.Fatalf("expected non-empty Markdown report")
	}

	// Also verify ReanalyzeWiFi re-evaluates cached scan cleanly
	reRep, err := svc.ReanalyzeWiFi(wifi.AnalyzeOptions{TargetWidth5G: 40, IncludeDFS: true})
	if err != nil {
		t.Fatalf("ReanalyzeWiFi failed: %v", err)
	}
	if reRep.Band5.TargetWidth != 40 {
		t.Fatalf("expected target width 40, got %d", reRep.Band5.TargetWidth)
	}

	t.Logf("Overall=%d WiFi=%d LAN=%d Proxy=%d DNS=%d Mode=%q Clients=%v Best5G=Ch%d(%d) FakeICMP=%v FakeIP=%v",
		rep.Diag.Scores.Overall, rep.Diag.Scores.WiFi, rep.Diag.Scores.LANAndISP,
		rep.Diag.Scores.Proxy, rep.Diag.Scores.DNS,
		rep.Diag.Proxy.ModeLabel, rep.Diag.Proxy.DetectedClients,
		rep.WiFi.Band5.BestChannel, rep.WiFi.Band5.BestScore,
		rep.Diag.Proxy.FakeICMPDetected, rep.Diag.Proxy.FakeIPDetected)

	leakRep := svc.RunLeakTest(ctx)
	if leakRep.OverallStatus == "" || leakRep.DNSLeak.Status == "" || leakRep.STUNLeak.Status == "" || leakRep.IPv6Leak.Status == "" {
		t.Fatalf("expected populated leak report statuses, got %+v", leakRep)
	}
	t.Logf("Leak Overall=%s DNS=%s(%v) STUN=%s(%q) IPv6=%s(%q) ProxyIPv4=%s PhysIPv4=%s",
		leakRep.OverallStatus, leakRep.DNSLeak.Status, leakRep.DNSLeak.SystemResolvers,
		leakRep.STUNLeak.Status, leakRep.STUNLeak.SystemSTUNIP,
		leakRep.IPv6Leak.Status, leakRep.IPv6Leak.IPv6Address,
		leakRep.ProxyExitIPv4.IP, leakRep.PhysicalExitIPv4.IP)
}
