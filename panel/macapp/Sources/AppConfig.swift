// Where the panel lives. build.sh writes these into Info.plist, so the app needs no settings UI
// and no environment: a GUI app gets a minimal PATH and none of the shell profile. The tunnel name
// and the two place labels come from the backend (/api/glance), i.e. from the panel's own config.

import Foundation

enum AppConfig {
    /// 8765 like panel/vpnpanel/config.py; `--port N` for a second instance or when 8765 is taken.
    static let port: Int = {
        let a = CommandLine.arguments
        if let i = a.firstIndex(of: "--port"), i + 1 < a.count, let p = Int(a[i + 1]), (1024...65535).contains(p) { return p }
        return 8765
    }()
    static let pollSeconds: TimeInterval = 10     // = config.BG_FAST_S: polling faster shows nothing new

    static var panelDir: URL {
        URL(fileURLWithPath: Bundle.main.object(forInfoDictionaryKey: "VPNPanelDir") as? String ?? "", isDirectory: true)
    }
    static var python: String {
        Bundle.main.object(forInfoDictionaryKey: "VPNPanelPython") as? String ?? "/usr/bin/python3"
    }
    static var logFile: URL { panelDir.appendingPathComponent(".run/menubar.log") }
    static var baseURL: URL { URL(string: "http://127.0.0.1:\(port)")! }
}
