package main

import (
	"context"
	"testing"
	"time"

	"github.com/egoist/mygo"

	"netlens/internal/wifi"
)

func TestRunFullDiagnosisLive(t *testing.T) {
	mygo.App.SetPath(mygo.PathUserData, t.TempDir())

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
	if rep.Diag.AWDL == nil || rep.Diag.AWDL.Status == "" {
		t.Fatalf("expected populated Diag.AWDL, got %+v", rep.Diag.AWDL)
	}
	if rep.Diag.RFCoex == nil || rep.Diag.RFCoex.Status == "" {
		t.Fatalf("expected populated Diag.RFCoex, got %+v", rep.Diag.RFCoex)
	}

	natRep, err := svc.RunNATTest(ctx)
	if err != nil || natRep.NATType == "" {
		t.Fatalf("RunNATTest failed: rep=%+v err=%v", natRep, err)
	}
	t.Logf("NAT=%s(%s) DoubleNAT=%v CGNAT=%v Pub=%s:%d",
		natRep.NATType, natRep.NATTypeLabel, natRep.DoubleNAT, natRep.CGNATDetected, natRep.PublicIP, natRep.PublicPort)

	dnsSec, err := svc.RunDNSSecurityCheck(ctx)
	if err != nil || dnsSec.OverallStatus == "" || len(dnsSec.EncryptedResults) == 0 {
		t.Fatalf("expected populated RunDNSSecurityCheck result, got %+v err=%v", dnsSec, err)
	}
	t.Logf("DNSSec=%s FastestDoH=%q FastestDoT=%q", dnsSec.OverallStatus, dnsSec.FastestDoH, dnsSec.FastestDoT)

	domRep, err := svc.InspectDomain(ctx, "www.baidu.com")
	if err != nil || domRep.Host != "www.baidu.com" || len(domRep.Probes) == 0 {
		t.Fatalf("expected populated InspectDomain result, got %+v err=%v", domRep, err)
	}
	t.Logf("DomainInspect=%s summary=%q", domRep.Host, domRep.Summary)

	pubRep, err := svc.RunPublicWiFiCheck(ctx)
	if err != nil || pubRep.OverallGrade == "" || len(pubRep.PortMatrix) == 0 {
		t.Fatalf("expected populated RunPublicWiFiCheck result, got %+v err=%v", pubRep, err)
	}
	t.Logf("PublicWiFi=%s summary=%q", pubRep.OverallGrade, pubRep.Summary)

	hist, err := svc.GetHistory()
	if err != nil || len(hist) != 1 {
		t.Fatalf("expected 1 persisted history entry after RunFullDiagnosis, got len=%d err=%v", len(hist), err)
	}
	wdSt := svc.GetWatchdogStatus()
	if wdSt.Running {
		t.Fatalf("expected watchdog initially stopped")
	}

	// Also verify ReanalyzeWiFi re-evaluates cached scan cleanly
	reRep, err := svc.ReanalyzeWiFi(wifi.AnalyzeOptions{TargetWidth5G: 40, IncludeDFS: true})
	if err != nil {
		t.Fatalf("ReanalyzeWiFi failed: %v", err)
	}
	if reRep.Band5.TargetWidth != 40 {
		t.Fatalf("expected target width 40, got %d", reRep.Band5.TargetWidth)
	}

	awdlRes, err := svc.RunAWDLCheck(ctx, wifi.AnalyzeOptions{TargetWidth5G: 80})
	if err != nil {
		t.Fatalf("RunAWDLCheck failed: %v", err)
	}
	if awdlRes.AWDL.Status == "" || awdlRes.WiFi == nil {
		t.Fatalf("expected populated RunAWDLCheck result, got %+v", awdlRes)
	}

	t.Logf("Overall=%d WiFi=%d LAN=%d Proxy=%d DNS=%d Mode=%q Clients=%v Best5G=Ch%d(%d) FakeICMP=%v FakeIP=%v AWDL=%s(affected=%v, rec=%d)",
		rep.Diag.Scores.Overall, rep.Diag.Scores.WiFi, rep.Diag.Scores.LANAndISP,
		rep.Diag.Scores.Proxy, rep.Diag.Scores.DNS,
		rep.Diag.Proxy.ModeLabel, rep.Diag.Proxy.DetectedClients,
		rep.WiFi.Band5.BestChannel, rep.WiFi.Band5.BestScore,
		rep.Diag.Proxy.FakeICMPDetected, rep.Diag.Proxy.FakeIPDetected,
		rep.Diag.AWDL.Status, rep.Diag.AWDL.Affected, rep.Diag.AWDL.RecommendedChannel)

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
