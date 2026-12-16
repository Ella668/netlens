package netdiag

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestParsePingSamples(t *testing.T) {
	sample := `PING 203.0.113.10 (203.0.113.10): 56 data bytes
64 bytes from 203.0.113.10: icmp_seq=0 ttl=50 time=42.100 ms
64 bytes from 203.0.113.10: icmp_seq=1 ttl=50 time=44.500 ms
Request timeout for icmp_seq 2
64 bytes from 203.0.113.10: icmp_seq=3 ttl=50 time=130.000 ms

--- 203.0.113.10 ping statistics ---
4 packets transmitted, 3 packets received, 25.0% packet loss
round-trip min/avg/max/stddev = 42.100/72.200/130.000/40.892 ms
`
	tx, rx, rtts := parsePingSamples(sample, 4)
	if tx != 4 || rx != 3 || len(rtts) != 3 {
		t.Fatalf("expected tx=4 rx=3 len=3, got tx=%d rx=%d len=%d", tx, rx, len(rtts))
	}

	tx0, rx0, rtts0 := parsePingSamples("4 packets transmitted, 0 packets received, 100.0% packet loss\n", 4)
	if tx0 != 4 || rx0 != 0 || len(rtts0) != 0 {
		t.Fatalf("expected 100%% loss, got tx=%d rx=%d len=%d", tx0, rx0, len(rtts0))
	}
}

func TestSummarizeVPSLatency(t *testing.T) {
	rtts := []float64{40.0, 42.0, 44.0, 46.0, 150.0}
	st := summarizeVPSLatency(6, 5, rtts)
	if st.Sent != 6 || st.Received != 5 {
		t.Fatalf("unexpected counts: %+v", st)
	}
	if st.LossPct < 16.6 || st.LossPct > 16.7 {
		t.Fatalf("expected loss ~16.67%%, got %.2f", st.LossPct)
	}
	if st.MinMs != 40.0 || st.P50Ms != 44.0 || st.MaxMs != 150.0 {
		t.Fatalf("unexpected min/p50/max: %+v", st)
	}
	if st.SpikeCount != 1 || st.SpikeThreshMs != 120.0 {
		t.Fatalf("expected 1 spike >120ms, got count=%d thresh=%.1f", st.SpikeCount, st.SpikeThreshMs)
	}
	if st.JitterMs <= 0 || st.StddevMs <= 0 {
		t.Fatalf("expected positive jitter & stddev, got %+v", st)
	}
}

func TestSummarizeVPSBandwidthRounds(t *testing.T) {
	r1 := []float64{20.0, 20.0, 10.0, 10.0}
	r2 := []float64{18.0, 18.0, 8.0, 8.0}
	st := summarizeVPSBandwidthRounds([][]float64{r1, r2}, 14_000_000, 8.0)
	if st.AvgMbps != 14.0 {
		t.Fatalf("expected avg 14.0 Mbps, got %.2f", st.AvgMbps)
	}
	if st.FirstHalfMbps <= st.SecondHalfMbps {
		t.Fatalf("expected firstHalf > secondHalf, got %.2f vs %.2f", st.FirstHalfMbps, st.SecondHalfMbps)
	}
	if st.MinMbps != 8.0 || st.MaxMbps != 20.0 || st.CVPct <= 0 {
		t.Fatalf("unexpected bandwidth stats: %+v", st)
	}
	if len(st.SeriesMbps) != 4 || st.SeriesMbps[0] != 19.0 {
		t.Fatalf("unexpected averaged series: %v", st.SeriesMbps)
	}
}

func TestGradeVPSNodeAndMarkdownSanitization(t *testing.T) {
	clean := VPSNodeResult{
		Spec:       VPSNodeSpec{Name: "node-b", Host: "198.51.100.20", SSHPort: 2200, TCPPort: 443, AuthType: "password", Password: "SECRET_SHOULD_NOT_LEAK"},
		ResolvedIP: "198.51.100.20",
		SSHOK:      true,
		Ping:       VPSLatencyStats{Sent: 30, Received: 30, LossPct: 0, P50Ms: 45, JitterMs: 8},
		TCP:        VPSLatencyStats{Sent: 16, Received: 16, P50Ms: 50},
		Download1:  VPSBandwidthStats{AvgMbps: 15.2, CVPct: 22.0, FirstHalfMbps: 14.0, SecondHalfMbps: 16.0},
	}
	g, _ := gradeVPSNode(clean, false)
	if g != "优秀" {
		t.Fatalf("expected 优秀, got %s", g)
	}

	throttled := VPSNodeResult{
		Spec:       VPSNodeSpec{Name: "node-a", Host: "203.0.113.10", SSHPort: 2222, TCPPort: 443},
		ResolvedIP: "203.0.113.10",
		SSHOK:      true,
		Ping:       VPSLatencyStats{Sent: 30, Received: 29, LossPct: 3.3, P50Ms: 43, JitterMs: 18},
		TCP:        VPSLatencyStats{Sent: 16, Received: 16, P50Ms: 44},
		Download1:  VPSBandwidthStats{AvgMbps: 2.3, CVPct: 78.0, FirstHalfMbps: 3.4, SecondHalfMbps: 1.4},
	}
	g2, v2 := gradeVPSNode(throttled, false)
	if g2 != "限速/波动" || !strings.Contains(v2, "衰减") {
		t.Fatalf("expected 限速/波动 with decay verdict, got grade=%s verdict=%s", g2, v2)
	}

	rep := VPSBenchReport{
		Timestamp:         time.Now(),
		PhysicalInterface: "en0",
		LocalIPv4:         "192.168.1.11",
		BypassProxy:       true,
		Results:           []VPSNodeResult{throttled, clean},
		Summary:           "测试汇总",
	}
	sanitizeVPSReportPasswords(&rep)
	if rep.Results[1].Spec.Password != "" {
		t.Fatalf("expected password cleared after sanitization")
	}
	md := formatVPSBenchMarkdown(rep, VPSBenchOptions{IncludeMultiStream: true, IncludeUpload: true})
	if !strings.Contains(md, "node-a") || !strings.Contains(md, "node-b") {
		t.Fatalf("markdown missing node names: %s", md)
	}
	if strings.Contains(md, "SECRET_SHOULD_NOT_LEAK") {
		t.Fatalf("markdown leaked plaintext password")
	}
}

func generateTestEd25519Key(t *testing.T) (string, ssh.Signer, ssh.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	pemBytes := pem.EncodeToMemory(block)
	keyPath := filepath.Join(t.TempDir(), "id_ed25519_test")
	if err := os.WriteFile(keyPath, pemBytes, 0600); err != nil {
		t.Fatalf("write temp key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("signer from key: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh public key: %v", err)
	}
	return keyPath, signer, sshPub
}

func TestBuildSSHAuthMethods(t *testing.T) {
	if _, err := buildSSHAuthMethods(VPSNodeSpec{AuthType: "password", Password: ""}); err == nil {
		t.Fatalf("expected error for empty password in password mode")
	}

	pwMethods, err := buildSSHAuthMethods(VPSNodeSpec{AuthType: "password", Password: "s3cr3t pass"})
	if err != nil {
		t.Fatalf("expected password auth methods, got error: %v", err)
	}
	if len(pwMethods) != 2 {
		t.Fatalf("expected 2 auth methods (password + keyboard-interactive), got %d", len(pwMethods))
	}

	keyPath, _, _ := generateTestEd25519Key(t)
	keyMethods, err := buildSSHAuthMethods(VPSNodeSpec{AuthType: "key", IdentityFile: keyPath})
	if err != nil {
		t.Fatalf("expected key auth methods, got error: %v", err)
	}
	if len(keyMethods) == 0 {
		t.Fatalf("expected at least 1 key auth method")
	}
}

func TestDialVPSSSHAuthModes(t *testing.T) {
	_, hostSigner, _ := generateTestEd25519Key(t)
	clientKeyPath, _, clientPub := generateTestEd25519Key(t)

	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "root" && string(pass) == "s3cr3t pass" {
				return &ssh.Permissions{}, nil
			}
			return nil, os.ErrPermission
		},
		KeyboardInteractiveCallback: func(c ssh.ConnMetadata, client ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			answers, err := client("auth", "", []string{"Password: "}, []bool{false})
			if err != nil {
				return nil, err
			}
			if c.User() == "kbduser" && len(answers) == 1 && answers[0] == "kbd-pass" {
				return &ssh.Permissions{}, nil
			}
			return nil, os.ErrPermission
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if c.User() == "root" && bytes.Equal(key.Marshal(), clientPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, os.ErrPermission
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				defer nc.Close()
				sc, chans, reqs, err := ssh.NewServerConn(nc, cfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					_ = ch.Reject(ssh.Prohibited, "no channels needed")
				}
			}(conn)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Password auth (including leading/trailing space preservation)
	c1, err := dialVPSSSH(ctx, VPSNodeSpec{
		User:     "root",
		SSHPort:  port,
		AuthType: "password",
		Password: "s3cr3t pass",
	}, "127.0.0.1", "lo0", false)
	if err != nil {
		t.Fatalf("password auth failed: %v", err)
	}
	_ = c1.Close()

	// 2. Keyboard-interactive auth
	c2, err := dialVPSSSH(ctx, VPSNodeSpec{
		User:     "kbduser",
		SSHPort:  port,
		AuthType: "password",
		Password: "kbd-pass",
	}, "127.0.0.1", "lo0", false)
	if err != nil {
		t.Fatalf("keyboard-interactive auth failed: %v", err)
	}
	_ = c2.Close()

	// 3. Key auth
	c3, err := dialVPSSSH(ctx, VPSNodeSpec{
		User:         "root",
		SSHPort:      port,
		AuthType:     "key",
		IdentityFile: clientKeyPath,
	}, "127.0.0.1", "lo0", false)
	if err != nil {
		t.Fatalf("public key auth failed: %v", err)
	}
	_ = c3.Close()

	// 4. Wrong password should fail
	if c4, err := dialVPSSSH(ctx, VPSNodeSpec{
		User:     "root",
		SSHPort:  port,
		AuthType: "password",
		Password: "wrong",
	}, "127.0.0.1", "lo0", false); err == nil {
		_ = c4.Close()
		t.Fatalf("expected auth failure on wrong password")
	}

	_ = ln.Close()
	<-done
}
