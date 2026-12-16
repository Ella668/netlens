package netdiag

import (
	"context"
	"testing"
	"time"
)

func TestParseMTUPingOutput(t *testing.T) {
	fragOut := `PING 223.5.5.5 (223.5.5.5): 1472 data bytes
556 bytes from 192.168.1.1: frag needed and DF set (MTU 1484)
--- 223.5.5.5 ping statistics ---
1 packets transmitted, 0 packets received, 100.0% packet loss`

	step := parseMTUPingOutput(fragOut, 1472)
	if step.Success || !step.FragNeeded || step.ReportedMTU != 1484 || step.MTU != 1500 {
		t.Fatalf("unexpected frag-needed parse: %+v", step)
	}

	okOut := `PING 223.5.5.5 (223.5.5.5): 1456 data bytes
1464 bytes from 223.5.5.5: icmp_seq=0 ttl=50 time=41.2 ms

--- 223.5.5.5 ping statistics ---
1 packets transmitted, 1 packets received, 0.0% packet loss
round-trip min/avg/max/stddev = 41.200/41.200/41.200/0.000 ms`

	stepOK := parseMTUPingOutput(okOut, 1456)
	if !stepOK.Success || stepOK.MTU != 1484 || stepOK.RTTMs != 41.2 {
		t.Fatalf("unexpected ok MTU parse: %+v", stepOK)
	}
}

func TestParseTracerouteOutput(t *testing.T) {
	sample := `traceroute to 223.5.5.5 (223.5.5.5), 15 hops max, 40 byte packets
 1  192.168.1.1  3.120 ms  2.980 ms  3.410 ms
 2  100.64.0.1  11.276 ms  *  14.120 ms
 3  * * *
 4  223.5.5.5  39.500 ms  40.100 ms  39.800 ms
`
	hops := parseTracerouteOutput(sample, "192.168.1.1")
	if len(hops) != 4 {
		t.Fatalf("expected 4 hops, got %d", len(hops))
	}
	if hops[0].IP != "192.168.1.1" || hops[0].LossPct != 0 || hops[0].Tag != "本地路由器网关" {
		t.Fatalf("unexpected hop 1: %+v", hops[0])
	}
	if hops[1].Received != 2 || hops[1].Sent != 3 || hops[1].Tag != "运营商 CGNAT 内网" {
		t.Fatalf("unexpected hop 2: %+v", hops[1])
	}
	if hops[2].LossPct != 100 || hops[2].IP != "*" {
		t.Fatalf("unexpected hop 3: %+v", hops[2])
	}
}

func TestParseARPAndConflicts(t *testing.T) {
	arpSample := `? (169.254.1.2) at 02:00:00:00:00:01 on en0 [ethernet]
? (192.168.1.1) at 50:d4:f7:00:00:01 on en0 ifscope [ethernet]
? (192.168.1.9) at 02:aa:bb:cc:dd:09 on en0 ifscope [ethernet]
? (192.168.1.11) at 02:aa:bb:cc:4:d on en0 ifscope permanent [ethernet]
? (192.168.1.12) at 02:aa:bb:cc:4:d on en0 ifscope [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
`
	devs := parseARPOutput(arpSample, "en0", "192.168.1.11", "192.168.1.1")
	if len(devs) != 5 {
		t.Fatalf("expected 5 unicast devices, got %d: %+v", len(devs), devs)
	}
	if devs[0].Role != "路由器网关" || devs[0].MAC != "50:d4:f7:00:00:01" {
		t.Fatalf("expected gateway first, got %+v", devs[0])
	}
	if devs[1].Role != "本机 Mac" || !devs[1].PrivateMAC || devs[1].MAC != "02:aa:bb:cc:04:0d" {
		t.Fatalf("expected normalized private MAC for local Mac, got %+v", devs[1])
	}

	conflicts := detectARPConflicts(devs, "192.168.1.1", "50:d4:f7:00:00:01", "aa:bb:cc:dd:ee:ff")
	if len(conflicts) != 2 {
		t.Fatalf("expected 2 conflicts (gateway changed + duplicate MAC), got %+v", conflicts)
	}
}

func TestParseLsofListeningPorts(t *testing.T) {
	sample := `COMMAND     PID USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
clash-ver 1234 user   11u  IPv4 0x0000000000001001      0t0  TCP 127.0.0.1:7890 (LISTEN)
Loon      5678 user   12u  IPv4 0x0000000000001002      0t0  TCP *:7222 (LISTEN)
`
	got := parseLsofListeningPorts(sample)
	if got[7890] != "clash-ver" || got[7222] != "Loon" {
		t.Fatalf("unexpected lsof parse: %+v", got)
	}
}

func TestLiveMTUAndLANSmoke(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	state := InspectProxy(ctx)
	mtuRep := RunMTUTest(ctx, state, "223.5.5.5")
	if mtuRep.Interface == "" || len(mtuRep.Steps) == 0 {
		t.Fatalf("expected MTU probe steps, got %+v", mtuRep)
	}
	t.Logf("MTU=%d status=%s blackhole=%v steps=%d", mtuRep.PathMTU, mtuRep.Status, mtuRep.BlackholeDetected, len(mtuRep.Steps))

	lanRep := ScanLAN(ctx, state, "")
	if lanRep.Interface == "" {
		t.Fatalf("expected LAN interface, got %+v", lanRep)
	}
	t.Logf("LAN subnet=%s devices=%d gwMAC=%s conflicts=%d", lanRep.Subnet, lanRep.DeviceCount, lanRep.GatewayMAC, len(lanRep.Conflicts))
}
