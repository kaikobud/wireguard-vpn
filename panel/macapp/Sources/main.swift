// VPN Panel menu-bar app. `--demo` runs the backend on fixtures (no SSH, no network);
// `--render <glance.json> <out.png> <dark|light>` and `--icon <out.iconset>` draw without a menu
// bar, for screenshots and the build.

import AppKit

let args = CommandLine.arguments
if let i = args.firstIndex(of: "--render"), args.count > i + 3 {
    Render.header(json: args[i + 1], out: args[i + 2], dark: args[i + 3] == "dark")
    exit(0)
}
if let i = args.firstIndex(of: "--icon"), args.count > i + 1 {
    Render.iconset(dir: args[i + 1])
    exit(0)
}

// One instance only. Two would mean two backends fighting over the port and the SSH control socket
// (and the second one's failure overwriting the first one's log). Covers `open -n`, a double click
// while it's starting, and the build/ copy next to the installed one (same bundle id).
let me = ProcessInfo.processInfo.processIdentifier
let others = NSRunningApplication.runningApplications(withBundleIdentifier: Bundle.main.bundleIdentifier ?? "local.vpnpanel.menubar")
    .filter { $0.processIdentifier != me }
if let first = others.first {
    FileHandle.standardError.write(Data("VPN Panel is already running (pid \(first.processIdentifier)): look in the menu bar\n".utf8))
    exit(0)
}

let app = NSApplication.shared
let delegate = AppDelegate(demo: args.contains("--demo"))
app.delegate = delegate
app.setActivationPolicy(.accessory)      // menu bar only: no Dock icon, no app menu
app.run()
