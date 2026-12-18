import CoreWLAN
import Foundation

guard let radio = CWWiFiClient.shared().interface(withName: "en0"), radio.powerOn() else { exit(2) }
let start = ProcessInfo.processInfo.systemUptime
_ = try radio.scanForNetworks(withSSID: nil)
print(ProcessInfo.processInfo.systemUptime - start)
