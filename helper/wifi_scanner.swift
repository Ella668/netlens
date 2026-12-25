import Foundation
import CoreWLAN
import CoreLocation
import CoreBluetooth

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

struct BLEDevicePayload: Codable {
    let id: String
    let name: String
    let rssi: Int
    let connectable: Bool
    let serviceUUIDs: [String]
    let manufacturerHex: String
    let manufacturerId: Int
    let seenCount: Int
}

struct BLEScanOutputPayload: Codable {
    let bluetoothStatus: String
    let bluetoothState: String
    let devices: [BLEDevicePayload]
    let error: String?
}

func bluetoothAuthString() -> String {
    switch CBManager.authorization {
    case .allowedAlways:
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

func bluetoothStateString(_ state: CBManagerState) -> String {
    switch state {
    case .poweredOn:
        return "poweredOn"
    case .poweredOff:
        return "poweredOff"
    case .unauthorized:
        return "unauthorized"
    case .unsupported:
        return "unsupported"
    case .resetting:
        return "resetting"
    case .unknown:
        return "unknown"
    @unknown default:
        return "unknown"
    }
}

func writeBLEJSONAndExit(_ payload: BLEScanOutputPayload, exitCode: Int32) -> Never {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys]
    if let data = try? encoder.encode(payload), let str = String(data: data, encoding: .utf8) {
        print(str)
    } else {
        print("{\"bluetoothStatus\":\"unknown\",\"bluetoothState\":\"unknown\",\"devices\":[],\"error\":\"JSON encoding failed\"}")
    }
    exit(exitCode)
}

final class BLEScannerDelegate: NSObject, CBCentralManagerDelegate, @unchecked Sendable {
    private struct MutableDevice {
        var id: String
        var name: String
        var rssi: Int
        var connectable: Bool
        var serviceUUIDs: Set<String>
        var manufacturerHex: String
        var manufacturerId: Int
        var seenCount: Int
    }

    private let lock = NSLock()
    private let readySemaphore = DispatchSemaphore(value: 0)
    private let targetSemaphore = DispatchSemaphore(value: 0)
    private let targetID: String?
    private var devices: [String: MutableDevice] = [:]
    private var currentState: CBManagerState = .unknown
    private var readySignaled = false
    private var targetMatched = false

    init(targetID: String?) {
        let trimmed = targetID?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.targetID = (trimmed?.isEmpty == false) ? trimmed?.uppercased() : nil
        super.init()
    }

    func waitForInitialState(timeout: TimeInterval) -> CBManagerState {
        _ = readySemaphore.wait(timeout: .now() + timeout)
        lock.lock()
        let st = currentState
        lock.unlock()
        return st
    }

    func waitForTarget(timeout: TimeInterval) -> Bool {
        return targetSemaphore.wait(timeout: .now() + timeout) == .success
    }

    func centralManagerDidUpdateState(_ central: CBCentralManager) {
        lock.lock()
        currentState = central.state
        let shouldSignal = !readySignaled && central.state != .unknown && central.state != .resetting
        if shouldSignal {
            readySignaled = true
        }
        lock.unlock()
        if shouldSignal {
            readySemaphore.signal()
        }
    }

    func centralManager(
        _ central: CBCentralManager,
        didDiscover peripheral: CBPeripheral,
        advertisementData: [String: Any],
        rssi RSSI: NSNumber
    ) {
        let rssiVal = RSSI.intValue
        if rssiVal == 127 {
            return
        }

        let devID = peripheral.identifier.uuidString.uppercased()
        let advName = (advertisementData[CBAdvertisementDataLocalNameKey] as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let periphName = peripheral.name?.trimmingCharacters(in: .whitespacesAndNewlines)
        let resolvedName = (advName?.isEmpty == false ? advName : periphName) ?? ""

        let connectable = (advertisementData[CBAdvertisementDataIsConnectable] as? NSNumber)?.boolValue ?? false

        var uuids: [String] = []
        if let serviceList = advertisementData[CBAdvertisementDataServiceUUIDsKey] as? [CBUUID] {
            uuids = serviceList.map { $0.uuidString }
        }

        var mfgHex = ""
        var mfgID = 0
        if let mfgData = advertisementData[CBAdvertisementDataManufacturerDataKey] as? Data, !mfgData.isEmpty {
            if mfgData.count >= 2 {
                mfgID = Int(mfgData[0]) | (Int(mfgData[1]) << 8)
            }
            let prefixData = mfgData.prefix(16)
            mfgHex = prefixData.map { String(format: "%02x", $0) }.joined()
        }

        var matchedTargetNow = false
        lock.lock()
        if var existing = devices[devID] {
            existing.rssi = rssiVal
            existing.seenCount += 1
            if !resolvedName.isEmpty {
                existing.name = resolvedName
            }
            if connectable {
                existing.connectable = true
            }
            for u in uuids {
                existing.serviceUUIDs.insert(u)
            }
            if !mfgHex.isEmpty {
                existing.manufacturerHex = mfgHex
                existing.manufacturerId = mfgID
            }
            devices[devID] = existing
        } else {
            devices[devID] = MutableDevice(
                id: devID,
                name: resolvedName,
                rssi: rssiVal,
                connectable: connectable,
                serviceUUIDs: Set(uuids),
                manufacturerHex: mfgHex,
                manufacturerId: mfgID,
                seenCount: 1
            )
        }
        if let target = targetID, !targetMatched, devID == target {
            targetMatched = true
            matchedTargetNow = true
        }
        lock.unlock()

        if matchedTargetNow {
            targetSemaphore.signal()
        }
    }

    func snapshot(filterTarget: String?) -> [BLEDevicePayload] {
        let targetUpper = filterTarget?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        lock.lock()
        let list = devices.values
            .filter { dev in
                if let t = targetUpper, !t.isEmpty {
                    return dev.id == t
                }
                return true
            }
            .map { dev in
                BLEDevicePayload(
                    id: dev.id,
                    name: dev.name,
                    rssi: dev.rssi,
                    connectable: dev.connectable,
                    serviceUUIDs: dev.serviceUUIDs.sorted(),
                    manufacturerHex: dev.manufacturerHex,
                    manufacturerId: dev.manufacturerId,
                    seenCount: dev.seenCount
                )
            }
            .sorted {
                if $0.rssi != $1.rssi { return $0.rssi > $1.rssi }
                return $0.id < $1.id
            }
        lock.unlock()
        return list
    }
}

func runBLEScan(durationSeconds: Double, targetID: String?) -> Never {
    let clampedDuration = min(max(durationSeconds, 0.8), 10.0)
    let authStatus = bluetoothAuthString()

    if CBManager.authorization == .denied || CBManager.authorization == .restricted {
        writeBLEJSONAndExit(
            BLEScanOutputPayload(
                bluetoothStatus: authStatus,
                bluetoothState: "unauthorized",
                devices: [],
                error: "未授予 NetLens 蓝牙访问权限，请在「系统设置 → 隐私与安全性 → 蓝牙」中开启授权"
            ),
            exitCode: 0
        )
    }

    let queue = DispatchQueue(label: "local.netlens.ble.scan")
    let delegate = BLEScannerDelegate(targetID: targetID)
    let manager = CBCentralManager(
        delegate: delegate,
        queue: queue,
        options: [CBCentralManagerOptionShowPowerAlertKey: false]
    )

    let state = delegate.waitForInitialState(timeout: 1.5)
    let stateStr = bluetoothStateString(state)

    guard state == .poweredOn else {
        let errMsg: String
        switch state {
        case .poweredOff:
            errMsg = "Mac 蓝牙开关当前已关闭，请在控制中心或系统设置中开启蓝牙"
        case .unauthorized:
            errMsg = "未授予 NetLens 蓝牙访问权限，请在「系统设置 → 隐私与安全性 → 蓝牙」中开启授权"
        case .unsupported:
            errMsg = "当前设备不支持低功耗蓝牙 (CoreBluetooth)"
        default:
            errMsg = "蓝牙初始化未就绪 (状态: \(stateStr))，请检查系统蓝牙状态或权限设置"
        }
        writeBLEJSONAndExit(
            BLEScanOutputPayload(
                bluetoothStatus: authStatus,
                bluetoothState: stateStr,
                devices: [],
                error: errMsg
            ),
            exitCode: 0
        )
    }

    queue.sync {
        manager.scanForPeripherals(
            withServices: nil,
            options: [CBCentralManagerScanOptionAllowDuplicatesKey: true]
        )
    }

    if let t = targetID, !t.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
        if delegate.waitForTarget(timeout: clampedDuration) {
            Thread.sleep(forTimeInterval: 0.25)
        }
    } else {
        Thread.sleep(forTimeInterval: clampedDuration)
    }

    queue.sync {
        manager.stopScan()
    }

    let results = delegate.snapshot(filterTarget: targetID)
    writeBLEJSONAndExit(
        BLEScanOutputPayload(
            bluetoothStatus: bluetoothAuthString(),
            bluetoothState: bluetoothStateString(manager.state),
            devices: results,
            error: nil
        ),
        exitCode: 0
    )
}

var targetIfaceName: String? = nil
var bleMode = false
var bleDuration: Double = 2.5
var bleTarget: String? = nil
var currentOnly = false

let args = CommandLine.arguments
var idx = 1
while idx < args.count {
    if args[idx] == "--interface", idx + 1 < args.count {
        targetIfaceName = args[idx + 1]
        idx += 2
    } else if args[idx] == "--ble" {
        bleMode = true
        idx += 1
    } else if args[idx] == "--current-only" {
        currentOnly = true
        idx += 1
    } else if args[idx] == "--duration", idx + 1 < args.count {
        if let val = Double(args[idx + 1]) {
            bleDuration = val
        }
        idx += 2
    } else if args[idx] == "--target", idx + 1 < args.count {
        bleTarget = args[idx + 1]
        idx += 2
    } else {
        idx += 1
    }
}

if bleMode {
    runBLEScan(durationSeconds: bleDuration, targetID: bleTarget)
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

if currentOnly {
    if !wifiIface.powerOn() {
        scanErrMsg = "Wi-Fi 开关当前已关闭"
    }
    writeJSONAndExit(
        ScanOutputPayload(
            locationStatus: locStatus,
            interface: currentPayload,
            networks: [],
            error: scanErrMsg
        ),
        exitCode: 0
    )
}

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
