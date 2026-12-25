package netdiag

import (
	"time"

	"netlens/internal/wifi"
)

// ProxyMode categorizes the active macOS proxy / VPN / TUN state.
type ProxyMode string

const (
	ProxyModeNone       ProxyMode = "none"
	ProxyModeTUN        ProxyMode = "tun"
	ProxyModeSystem     ProxyMode = "system_proxy"
	ProxyModeTUNAndSys  ProxyMode = "tun_and_system_proxy"
	ProxyModeVPN        ProxyMode = "vpn"
	ProxyModeEnvOnly    ProxyMode = "env_only"
)

// UtunInterface describes an active utun tunnel interface on macOS.
type UtunInterface struct {
	Name   string `json:"name"`
	IP     string `json:"ip"`
	PeerIP string `json:"peerIp"`
	MTU    int    `json:"mtu"`
	Hint   string `json:"hint"` // e.g., "Fake-IP / 代理 TUN", "Tailscale", "系统隧道"
}

// VPNService represents a macOS NetworkExtension / VPN service from scutil --nc list.
type VPNService struct {
	Name      string `json:"name"`
	Status    string `json:"status"`
	BundleID  string `json:"bundleId"`
	Connected bool   `json:"connected"`
}

// SystemProxyInfo reflects macOS SystemConfiguration proxy settings from scutil --proxy.
type SystemProxyInfo struct {
	HTTPEnable    bool     `json:"httpEnable"`
	HTTPProxy     string   `json:"httpProxy"`
	HTTPPort      int      `json:"httpPort"`
	HTTPSEnable   bool     `json:"httpsEnable"`
	HTTPSProxy    string   `json:"httpsProxy"`
	HTTPSPort     int      `json:"httpsPort"`
	SOCKSEnable   bool     `json:"socksEnable"`
	SOCKSProxy    string   `json:"socksProxy"`
	SOCKSPort     int      `json:"socksPort"`
	PACEnable     bool     `json:"pacEnable"`
	PACURL        string   `json:"pacUrl"`
	Exceptions    []string `json:"exceptions"`
	Reachable     bool     `json:"reachable"`
	DeadProxyHint string   `json:"deadProxyHint,omitempty"`
}

// RoutingInfo holds physical and effective default route metadata.
type RoutingInfo struct {
	DefaultInterface   string `json:"defaultInterface"`
	DefaultGateway     string `json:"defaultGateway"`
	DefaultMTU         int    `json:"defaultMtu"`
	PhysicalInterface  string `json:"physicalInterface"`  // e.g. en0
	PhysicalService    string `json:"physicalService"`    // e.g. Wi-Fi
	PhysicalIP         string `json:"physicalIp"`         // e.g. 192.168.1.11
	SubnetMask         string `json:"subnetMask"`         // e.g. 255.255.255.0
	PhysicalGateway    string `json:"physicalGateway"`    // e.g. 192.168.1.1
	PhysicalMTU        int    `json:"physicalMtu"`        // e.g. 1500
	DHCPDNS            []string `json:"dhcpDns"`
	SystemDNS          []string `json:"systemDns"`
	SystemDNSInterface string `json:"systemDnsInterface"`
}

// ProxyState is the complete snapshot of proxy, VPN, TUN, and routing configuration.
type ProxyState struct {
	Mode              ProxyMode         `json:"mode"`
	ModeLabel         string            `json:"modeLabel"`
	Summary           string            `json:"summary"`
	DetectedClients   []string          `json:"detectedClients"`
	Routing           RoutingInfo       `json:"routing"`
	Utuns             []UtunInterface   `json:"utuns"`
	VPNServices       []VPNService      `json:"vpnServices"`
	SystemProxy       SystemProxyInfo   `json:"systemProxy"`
	EnvProxies        map[string]string `json:"envProxies"`
	TUNActive         bool              `json:"tunActive"`
	FakeIPDNS         bool              `json:"fakeIpDns"`
	FakeIPDetected    bool              `json:"fakeIpDetected"`
	FakeICMPDetected  bool              `json:"fakeIcmpDetected"`
	ConflictDetected  bool              `json:"conflictDetected"`
	ConflictReason    string            `json:"conflictReason,omitempty"`
}

// PingStats holds ICMP or TCP fallback probe statistics.
type PingStats struct {
	Target   string  `json:"target"`
	Label    string  `json:"label"`
	Method   string  `json:"method"` // "ICMP", "TCP:80", "TCP:443", "DNS:53"
	Sent     int     `json:"sent"`
	Received int     `json:"received"`
	LossPct  float64 `json:"lossPct"`
	MinMs    float64 `json:"minMs"`
	AvgMs    float64 `json:"avgMs"`
	MaxMs    float64 `json:"maxMs"`
	JitterMs float64 `json:"jitterMs"`
	TTL      int     `json:"ttl"`
	Success  bool    `json:"success"`
	Note     string  `json:"note,omitempty"`
}

// HTTPProbeResult records an HTTP/HTTPS reachability & timing probe on a specific path.
type HTTPProbeResult struct {
	Name        string  `json:"name"`
	URL         string  `json:"url"`
	Path        string  `json:"path"`     // "physical_direct" | "system_proxy"
	Category    string  `json:"category"` // "domestic" | "global"
	Success     bool    `json:"success"`
	StatusCode  int     `json:"statusCode"`
	DNSMs       float64 `json:"dnsMs"`
	TCPMs       float64 `json:"tcpMs"`
	TLSMs       float64 `json:"tlsMs"`
	TTFBMs      float64 `json:"ttfbMs"`
	TotalMs     float64 `json:"totalMs"`
	RemoteIP    string  `json:"remoteIp,omitempty"`
	Error       string  `json:"error,omitempty"`
}

// DNSResult holds the benchmark outcome for a single DNS server.
type DNSResult struct {
	Name       string  `json:"name"`
	Server     string  `json:"server"`
	Source     string  `json:"source"` // "dhcp" | "public_cn" | "public_global" | "system"
	Success    bool    `json:"success"`
	LatencyMs  float64 `json:"latencyMs"`
	ResolvedIP string  `json:"resolvedIp,omitempty"`
	IsFakeIP   bool    `json:"isFakeIp"`
	Error      string  `json:"error,omitempty"`
}

// SpeedResult summarizes a bandwidth and bufferbloat responsiveness test.
type SpeedResult struct {
	Timestamp        time.Time `json:"timestamp"`
	Mode             string    `json:"mode"` // "default" | "physical_bypass"
	InterfaceName    string    `json:"interfaceName"`
	DownloadMbps     float64   `json:"downloadMbps"`
	UploadMbps       float64   `json:"uploadMbps"`
	ResponsivenessRPM float64  `json:"responsivenessRpm"`
	BaseRTTMs        float64   `json:"baseRttMs"`
	BufferbloatGrade string    `json:"bufferbloatGrade"`
	Note             string    `json:"note"`
	UsedFallback     bool      `json:"usedFallback"`
	Error            string    `json:"error,omitempty"`
}

// AdviceItem is an actionable optimization recommendation for the user.
type AdviceItem struct {
	ID          string `json:"id"`
	Severity    string `json:"severity"` // "critical" | "warning" | "info" | "ok"
	Category    string `json:"category"` // "wifi" | "proxy" | "isp" | "dns" | "gateway"
	Title       string `json:"title"`
	Description string `json:"description"`
	ActionID    string `json:"actionId,omitempty"`
	ActionLabel string `json:"actionLabel,omitempty"`
	ActionParam string `json:"actionParam,omitempty"`
}

// RootCause identifies the primary bottleneck or status summary.
type RootCause struct {
	Severity string `json:"severity"` // "critical" | "warning" | "ok"
	Category string `json:"category"`
	Title    string `json:"title"`
	Summary  string `json:"summary"`
}

// HealthScores holds the overall and per-dimension 0-100 health scores.
type HealthScores struct {
	Overall   int  `json:"overall"`
	WiFi      int  `json:"wifi"`
	LANAndISP int  `json:"lanAndIsp"`
	Proxy     int  `json:"proxy"`
	DNS       int  `json:"dns"`
	HasProxy  bool `json:"hasProxy"`
}

// DiagReport contains all network probe, proxy, DNS, and scoring data.
type DiagReport struct {
	Timestamp     time.Time         `json:"timestamp"`
	Proxy         ProxyState        `json:"proxy"`
	GatewayPing   PingStats         `json:"gatewayPing"`
	PhysISPPing   PingStats         `json:"physIspPing"`
	DefaultISPPing *PingStats       `json:"defaultIspPing,omitempty"`
	HTTPProbes    []HTTPProbeResult `json:"httpProbes"`
	DNSBenchmarks []DNSResult       `json:"dnsBenchmarks"`
	SystemDNSCheck DNSResult        `json:"systemDnsCheck"`
	Scores         HealthScores      `json:"scores"`
	RootCause      RootCause         `json:"rootCause"`
	Advice         []AdviceItem      `json:"advice"`
	AWDL           *AWDLReport       `json:"awdl,omitempty"`
	RFCoex         *RFCoexReport     `json:"rfCoex,omitempty"`
}

// FullReport combines Wi-Fi optimization analysis and network diagnostics into one snapshot.
type FullReport struct {
	Timestamp time.Time       `json:"timestamp"`
	WiFi      wifi.WiFiReport `json:"wifi"`
	Diag      DiagReport      `json:"diag"`
	Markdown  string          `json:"markdown"`
}
