package wifi

import "time"

// ChannelCap represents a hardware/regulatory-supported Wi-Fi channel capability.
type ChannelCap struct {
	Channel int    `json:"channel"`
	Band    string `json:"band"`
	Width   int    `json:"width"`
}

// InterfaceInfo describes the active macOS Wi-Fi interface and current connection.
type InterfaceInfo struct {
	InterfaceName     string       `json:"interfaceName"`
	PowerOn           bool         `json:"powerOn"`
	Connected         bool         `json:"connected"`
	SSID              string       `json:"ssid"`
	BSSID             string       `json:"bssid"`
	RSSI              int          `json:"rssi"`
	Noise             int          `json:"noise"`
	SNR               int          `json:"snr"`
	TxRate            float64      `json:"txRate"`
	MCS               int          `json:"mcs"`
	Channel           int          `json:"channel"`
	Band              string       `json:"band"`
	ChannelWidth      int          `json:"channelWidth"`
	PHYMode           string       `json:"phyMode"`
	Security          string       `json:"security"`
	CountryCode       string       `json:"countryCode"`
	SupportedChannels []ChannelCap `json:"supportedChannels"`
}

// NetworkAP represents a scanned nearby Wi-Fi access point.
type NetworkAP struct {
	SSID           string `json:"ssid"`
	BSSID          string `json:"bssid"`
	RSSI           int    `json:"rssi"`
	Noise          int    `json:"noise"`
	SNR            int    `json:"snr"`
	Channel        int    `json:"channel"`
	Band           string `json:"band"`
	ChannelWidth   int    `json:"channelWidth"`
	Security       string `json:"security"`
	BeaconInterval int    `json:"beaconInterval"`
	IBSS           bool   `json:"ibss"`
	IsSelf         bool   `json:"isSelf"`
	IsMeshSibling  bool   `json:"isMeshSibling"`
	SiblingReason  string `json:"siblingReason,omitempty"`
	CenterFreqMHz  int    `json:"centerFreqMHz"`
	LowFreqMHz     int    `json:"lowFreqMHz"`
	HighFreqMHz    int    `json:"highFreqMHz"`
}

// AnalyzeOptions configures Wi-Fi channel scoring and recommendation preferences.
type AnalyzeOptions struct {
	TargetWidth5G     int  `json:"targetWidth5G"` // 20, 40, 80, 160 (0 = auto/current or 80)
	IncludeDFS        bool `json:"includeDFS"`
	MeshRepeaterMode  bool `json:"meshRepeaterMode"`
	PreferAWDLChannel int  `json:"preferAwdlChannel,omitempty"`
}

// ChannelScore represents the interference evaluation for a candidate channel.
type ChannelScore struct {
	Channel        int     `json:"channel"`
	Band           string  `json:"band"`
	Width          int     `json:"width"`
	CenterFreqMHz  int     `json:"centerFreqMHz"`
	LowFreqMHz     int     `json:"lowFreqMHz"`
	HighFreqMHz    int     `json:"highFreqMHz"`
	Score          int     `json:"score"` // 0-100 cleanliness score (100 = completely clean)
	CoChannelAPs   int     `json:"coChannelAPs"`
	OverlapAPs     int     `json:"overlapAPs"`
	MeshSiblingAPs int     `json:"meshSiblingAPs"`
	MaxRSSI        int     `json:"maxRssi"` // strongest interfering AP RSSI (-100 if none)
	Interference   float64 `json:"interference"`
	IsDFS          bool    `json:"isDfs"`
	IsCanonical    bool    `json:"isCanonical"` // 1, 6, 11 for 2.4GHz
	IsCurrent      bool    `json:"isCurrent"`
	Recommended    bool    `json:"recommended"`
	AWDLPreferred  bool    `json:"awdlPreferred,omitempty"`
	Note           string  `json:"note"`
}

// BandAnalysis summarizes all candidate channels and top recommendations for one band.
type BandAnalysis struct {
	Band                  string         `json:"band"`
	TargetWidth           int            `json:"targetWidth"`
	APCount               int            `json:"apCount"`
	MeshSiblingCount      int            `json:"meshSiblingCount"`
	CurrentChannel        int            `json:"currentChannel"`
	CurrentWidth          int            `json:"currentWidth"`
	CurrentScore          int            `json:"currentScore"`
	BestChannel           int            `json:"bestChannel"`
	BestScore             int            `json:"bestScore"`
	InterferenceReduction int            `json:"interferenceReduction"` // percentage 0-100
	ShouldSwitch          bool           `json:"shouldSwitch"`
	AWDLRecommended       bool           `json:"awdlRecommended,omitempty"`
	AWDLRecommendedWidth  int            `json:"awdlRecommendedWidth,omitempty"`
	AWDLCoChannelNote     string         `json:"awdlCoChannelNote,omitempty"`
	Summary               string         `json:"summary"`
	Candidates            []ChannelScore `json:"candidates"`
	TopRecommendations    []ChannelScore `json:"topRecommendations"`
}

// RawScan holds the raw scan output so AnalyzeOptions can be re-evaluated without re-scanning.
type RawScan struct {
	Timestamp        time.Time     `json:"timestamp"`
	Source           string        `json:"source"` // "corewlan" or "system_profiler"
	LocationStatus   string        `json:"locationStatus"`
	LocationRedacted bool          `json:"locationRedacted"`
	Interface        InterfaceInfo `json:"interface"`
	Networks         []NetworkAP   `json:"networks"`
	ScanError        string        `json:"scanError,omitempty"`
}

// WiFiReport is the complete Wi-Fi scan and channel optimization result.
type WiFiReport struct {
	Timestamp        time.Time     `json:"timestamp"`
	Source           string        `json:"source"`
	LocationStatus   string        `json:"locationStatus"`
	LocationRedacted bool          `json:"locationRedacted"`
	Interface        InterfaceInfo `json:"interface"`
	Networks         []NetworkAP   `json:"networks"`
	LinkRating       string        `json:"linkRating"`
	LinkSummary      string        `json:"linkSummary"`
	Band24           BandAnalysis  `json:"band24"`
	Band5            BandAnalysis  `json:"band5"`
	Band6            *BandAnalysis `json:"band6,omitempty"`
	ActiveBandBest   *ChannelScore `json:"activeBandBest,omitempty"`
	OverallAdvice    string        `json:"overallAdvice"`
	ScanError        string        `json:"scanError,omitempty"`
}
