import Foundation
import CoreWLAN
import CoreLocation

struct ChannelCapPayload: Codable {
    let channel: Int
    let band: String
    let width: Int
}

struct CurrentInterfacePayload: Codable {
    let interfaceName: String
    let powerOn: Bool
    let connected: Bool
    let ssid: String
    let bssid: String
    let rssi: Int
    let noise: Int
    let txRate: Double
    let channel: Int
    let band: String
    let channelWidth: Int
    let phyMode: String
    let security: String
    let countryCode: String
    let supportedChannels: [ChannelCapPayload]
}

struct NetworkPayload: Codable {
    let ssid: String
    let bssid: String
    let rssi: Int
    let noise: Int
    let channel: Int
    let band: String
    let channelWidth: Int
    let security: String
    let beaconInterval: Int
    let ibss: Bool
}

struct ScanOutputPayload: Codable {
    let locationStatus: String
    let interface: CurrentInterfacePayload?
    let networks: [NetworkPayload]
    let error: String?
}

func bandString(_ band: CWChannelBand?) -> String {
    guard let band = band else { return "unknown" }
    switch band {
    case .band2GHz:
        return "2.4GHz"
    case .band5GHz:
        return "5GHz"
    case .band6GHz:
        return "6GHz"
    case .bandUnknown:
        return "unknown"
    @unknown default:
        return "unknown"
    }
}

func widthMHz(_ width: CWChannelWidth?) -> Int {
    guard let width = width else { return 20 }
    switch width {
    case .width20MHz:
        return 20
    case .width40MHz:
        return 40
    case .width80MHz:
        return 80
    case .width160MHz:
        return 160
    case .widthUnknown:
        return 20
    @unknown default:
        return 20
    }
}

func phyModeString(_ mode: CWPHYMode) -> String {
    switch mode {
    case .modeNone:
        return "None"
    case .mode11a:
        return "802.11a"
    case .mode11b:
        return "802.11b"
    case .mode11g:
        return "802.11g"
    case .mode11n:
        return "802.11n"
    case .mode11ac:
        return "802.11ac"
    case .mode11ax:
        return "802.11ax"
    default:
        // Handle 802.11be on newer macOS SDKs by rawValue
        if mode.rawValue == 7 {
            return "802.11be"
        }
        return "802.11(\(mode.rawValue))"
    }
}

func interfaceSecurityString(_ sec: CWSecurity) -> String {
    switch sec {
    case .none:
        return "Open"
    case .WEP:
        return "WEP"
    case .wpaPersonal:
        return "WPA Personal"
    case .wpaPersonalMixed:
        return "WPA/WPA2 Personal"
    case .wpa2Personal:
        return "WPA2 Personal"
    case .personal:
        return "WPA2/WPA3 Personal"
    case .dynamicWEP:
        return "Dynamic WEP"
    case .wpaEnterprise:
        return "WPA Enterprise"
    case .wpaEnterpriseMixed:
        return "WPA/WPA2 Enterprise"
    case .wpa2Enterprise:
        return "WPA2 Enterprise"
    case .enterprise:
        return "WPA2/WPA3 Enterprise"
    case .wpa3Personal:
        return "WPA3 Personal"
    case .wpa3Enterprise:
        return "WPA3 Enterprise"
    case .wpa3Transition:
        return "WPA2/WPA3 Transition"
    case .OWE:
        return "OWE"
    case .oweTransition:
        return "OWE Transition"
    case .unknown:
        return "Unknown"
    @unknown default:
        return "Unknown"
    }
}

func networkSecurityString(_ net: CWNetwork) -> String {
    if net.supportsSecurity(.wpa3Personal) { return "WPA3 Personal" }
    if net.supportsSecurity(.wpa3Transition) { return "WPA2/WPA3 Transition" }
    if net.supportsSecurity(.wpa3Enterprise) { return "WPA3 Enterprise" }
    if net.supportsSecurity(.wpa2Personal) { return "WPA2 Personal" }
    if net.supportsSecurity(.personal) { return "WPA2/WPA3 Personal" }
    if net.supportsSecurity(.wpa2Enterprise) { return "WPA2 Enterprise" }
    if net.supportsSecurity(.wpaPersonalMixed) { return "WPA/WPA2 Personal" }
    if net.supportsSecurity(.wpaPersonal) { return "WPA Personal" }
    if net.supportsSecurity(.enterprise) || net.supportsSecurity(.wpaEnterprise) { return "WPA Enterprise" }
    if net.supportsSecurity(.WEP) { return "WEP" }
    if net.supportsSecurity(.none) { return "Open" }
    return "Unknown"
}

func locationStatusString() -> String {
    let manager = CLLocationManager()
    let status = manager.authorizationStatus
    switch status {
    case .authorizedAlways, .authorizedWhenInUse:
        return "authorized"
    case .denied:
        return "denied"
    case .restricted:
        return "restricted"
    case .notDetermined:
        return "notDetermined"
    @unknown default:
        return "unknown"
    }
}

func writeJSONAndExit(_ payload: ScanOutputPayload, exitCode: Int32) -> Never {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys]
    if let data = try? encoder.encode(payload), let str = String(data: data, encoding: .utf8) {
        print(str)
    } else {
        print("{\"locationStatus\":\"unknown\",\"networks\":[],\"error\":\"JSON encoding failed\"}")
    }
    exit(exitCode)
}

var targetIfaceName: String? = nil
let args = CommandLine.arguments
var idx = 1
while idx < args.count {
    if args[idx] == "--interface", idx + 1 < args.count {
        targetIfaceName = args[idx + 1]
        idx += 2
    } else {
        idx += 1
    }
}

let locStatus = locationStatusString()
let client = CWWiFiClient.shared()
let iface: CWInterface? = if let name = targetIfaceName {
    client.interface(withName: name)
} else {
    client.interface()
}

guard let wifiIface = iface else {
    writeJSONAndExit(
        ScanOutputPayload(
            locationStatus: locStatus,
            interface: nil,
            networks: [],
            error: "未检测到可用的 macOS Wi-Fi 网卡接口"
        ),
        exitCode: 1
    )
}

let supported: [ChannelCapPayload] = (wifiIface.supportedWLANChannels() ?? [])
    .map { ch in
        ChannelCapPayload(
            channel: ch.channelNumber,
            band: bandString(ch.channelBand),
            width: widthMHz(ch.channelWidth)
        )
    }
    .sorted {
        if $0.band != $1.band { return $0.band < $1.band }
        if $0.channel != $1.channel { return $0.channel < $1.channel }
        return $0.width < $1.width
    }

let curChannel = wifiIface.wlanChannel()
let isConnected = (curChannel != nil) || (wifiIface.rssiValue() != 0)
let currentPayload = CurrentInterfacePayload(
    interfaceName: wifiIface.interfaceName ?? "en0",
    powerOn: wifiIface.powerOn(),
    connected: isConnected,
    ssid: wifiIface.ssid() ?? "",
    bssid: wifiIface.bssid() ?? "",
    rssi: wifiIface.rssiValue(),
    noise: wifiIface.noiseMeasurement(),
    txRate: wifiIface.transmitRate(),
    channel: curChannel?.channelNumber ?? 0,
    band: bandString(curChannel?.channelBand),
    channelWidth: widthMHz(curChannel?.channelWidth),
    phyMode: phyModeString(wifiIface.activePHYMode()),
    security: interfaceSecurityString(wifiIface.security()),
    countryCode: wifiIface.countryCode() ?? "",
    supportedChannels: supported
)

var scannedNetworks: [NetworkPayload] = []
var scanErrMsg: String? = nil

if wifiIface.powerOn() {
    do {
        let nets = try wifiIface.scanForNetworks(withName: nil)
        scannedNetworks = nets.map { n in
            NetworkPayload(
                ssid: n.ssid ?? "",
                bssid: n.bssid ?? "",
                rssi: n.rssiValue,
                noise: n.noiseMeasurement,
                channel: n.wlanChannel?.channelNumber ?? 0,
                band: bandString(n.wlanChannel?.channelBand),
                channelWidth: widthMHz(n.wlanChannel?.channelWidth),
                security: networkSecurityString(n),
                beaconInterval: n.beaconInterval,
                ibss: n.ibss
            )
        }.sorted { $0.rssi > $1.rssi }
    } catch {
        scanErrMsg = error.localizedDescription
    }
} else {
    scanErrMsg = "Wi-Fi 开关当前已关闭"
}

writeJSONAndExit(
    ScanOutputPayload(
        locationStatus: locStatus,
        interface: currentPayload,
        networks: scannedNetworks,
        error: scanErrMsg
    ),
    exitCode: 0
)
