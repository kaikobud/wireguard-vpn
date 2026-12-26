// The menu-bar item: owns the backend, polls /api/glance, and turns the answer into the icon and
// the menu. Every action goes to the panel's existing /api/action endpoints, so the menu can do
// nothing the page can't, and everything it does lands in panel/audit.log ("(menu bar)").

import AppKit
import ServiceManagement
import SwiftUI

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private let backend: Backend
    private let client: PanelClient
    private let model = MenuModel()
    private var statusItem: NSStatusItem!
    private let menu = NSMenu()
    private var timer: Timer?
    private var failures = 0
    private var startedAt = Date()
    private var noticeTask: Task<Void, Never>?
    private var polling = false

    // Menu items that change; built once, updated in place (safe while the menu is open).
    private let headerItem = NSMenuItem()
    private var warningItems: [NSMenuItem] = []
    private let warningsEnd = NSMenuItem.separator()
    private let trafficItem = NSMenuItem()
    private let adguardItem = NSMenuItem()
    private let jobItem = NSMenuItem()
    private let checkedItem = NSMenuItem()
    private let backendItem = NSMenuItem()
    private lazy var connectItem = item("Connect Tunnel", #selector(connectTunnel))
    private lazy var pauseItem = item("Pause AdGuard for 10 Minutes", #selector(pauseAdGuard))
    private lazy var resumeItem = item("Resume AdGuard Protection", #selector(resumeAdGuard))
    private lazy var refreshItem = item("Refresh Server Checks", #selector(refresh), key: "r")
    private lazy var restartItem = item("Restart Backend", #selector(restartBackend))
    private lazy var loginItem = item("Start at Login", #selector(toggleLogin))

    init(demo: Bool) {
        backend = Backend(demo: demo)
        client = PanelClient(token: backend.token)
        model.demo = demo
        super.init()
    }

    func applicationDidFinishLaunching(_ note: Notification) {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        statusItem.button?.imagePosition = .imageLeading
        statusItem.menu = menu
        buildMenu()
        render()

        backend.onChange = { [weak self] in self?.backendChanged() }
        backend.start()
        startedAt = Date()

        // Poll in .common mode so the menu keeps updating while it's open (menu tracking runs the
        // run loop in a different mode, and a default-mode timer would freeze).
        let t = Timer(timeInterval: AppConfig.pollSeconds, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.poll() }
        }
        t.tolerance = 1                      // let macOS batch wakeups (battery)
        RunLoop.main.add(t, forMode: .common)
        timer = t
        Task { try? await Task.sleep(for: .milliseconds(800)); poll() }

        let ws = NSWorkspace.shared.notificationCenter
        ws.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in self?.poll() }
        }
    }

    func applicationWillTerminate(_ note: Notification) {
        backend.stop(wait: true)             // closes the SSH master + AdGuard session cleanly
    }

    // MARK: polling

    private func poll() {
        guard !polling else { return }
        guard backend.state == .running else { return render() }
        polling = true
        Task {
            defer { polling = false }
            do {
                let g = try await client.glance()
                failures = 0
                model.glance = g
                render()
                // The collector was idle (app start, Mac woke): this answer is old, ask again soon.
                if g.resumed == true {
                    try? await Task.sleep(for: .seconds(2.5))
                    polling = false
                    poll()
                }
            } catch {
                failures += 1
                // The backend needs ~1 s to listen after start: refused connections then are normal.
                if Date().timeIntervalSince(startedAt) > 15 && failures >= 2 { model.glance = nil }
                render()
            }
        }
    }

    func menuWillOpen(_ menu: NSMenu) {
        loginItem.state = SMAppService.mainApp.status == .enabled ? .on : .off
        poll()                               // fresh numbers the moment the menu opens
    }

    // MARK: rendering

    private func currentLevel() -> Level {
        switch backend.state {
        case .exited, .stopped: return .offline
        case .running: break
        }
        guard let g = model.glance else {
            return Date().timeIntervalSince(startedAt) > 15 ? .offline : .starting
        }
        return Level(g.level)
    }

    private func render() {
        let level = currentLevel()
        let g = model.glance
        model.level = level
        switch (level, backend.state) {
        case (.offline, .exited(_, let reason)):
            model.title = "Panel stopped"
            model.subtitle = ""
            backendItem.attributedTitle = info("Backend", reason)
        case (.offline, _):
            model.title = "Panel not answering"
            model.subtitle = ""
            backendItem.attributedTitle = info("Backend", "no answer from 127.0.0.1:\(AppConfig.port), see the log")
        default:
            model.title = g?.title ?? "Starting…"
            if level == .down {
                model.subtitle = g?.tunnel?.state ?? ""  // server checks cannot run: do not count them
            } else if let s = g?.summary {
                model.subtitle = s.warn > 0 ? "\(s.ok) ok · \(s.warn) warn" : "\(s.ok) ok · \(s.info) info"
            } else { model.subtitle = "" }
        }
        backendItem.isHidden = level != .offline
        restartItem.isHidden = level != .offline

        // Icon + count. The count is text, not colour, so "2 warnings" survives any colour vision.
        let button = statusItem.button
        button?.image = StatusIcon.image(for: level)
        let warn = (level == .warn) ? (g?.summary?.warn ?? 0) : 0
        button?.title = warn > 0 ? " \(warn)" : ""
        button?.font = .monospacedDigitSystemFont(ofSize: 12, weight: .semibold)
        let a11y = "VPN: \(model.title)"
        button?.setAccessibilityLabel(a11y)
        button?.toolTip = a11y

        renderWarnings(g?.warnings ?? [], show: level == .warn)

        if let t = g?.traffic {
            let proj = t.projectedGb.map { " · ~\(fmt($0)) by month end" } ?? ""
            trafficItem.attributedTitle = info("Traffic", "\(fmt(t.usedGb)) of \(fmt(t.capGb)) GB (\(String(format: "%.1f", t.pct)) %)\(proj)")
            trafficItem.isHidden = false
        } else { trafficItem.isHidden = true }

        let agh = g?.adguard
        if let agh {
            adguardItem.attributedTitle = info("AdGuard", adguardText(agh))
            adguardItem.isHidden = false
        } else { adguardItem.isHidden = true }
        let canAgh = agh?.state == "ok" && level != .down && level != .offline
        pauseItem.isHidden = !(canAgh && agh?.protection == true)
        resumeItem.isHidden = !(canAgh && agh?.protection == false)

        if let j = g?.job {
            jobItem.attributedTitle = info("Running", "\(j.title)… (open the panel to watch)")
            jobItem.isHidden = false
        } else { jobItem.isHidden = true }

        if let at = g?.checkedAt, let now = g?.now {
            checkedItem.attributedTitle = info("Checked", "server \(ago(now - at)) · same checks as monthly-check.sh")
            checkedItem.isHidden = false
        } else { checkedItem.isHidden = true }

        connectItem.isHidden = !(level == .down)
        refreshItem.isHidden = level == .offline || level == .down
    }

    private func adguardText(_ a: Glance.AdGuard) -> String {
        switch a.state {
        case "ok":
            let pct = a.blockedPct.map { String(format: "%.1f %% blocked", $0) } ?? "—"
            if a.protection == false {
                if let until = a.pausedUntil {
                    return "\(pct) · paused until \(Date(timeIntervalSince1970: until).formatted(date: .omitted, time: .shortened))"
                }
                return "\(pct) · protection OFF"
            }
            return "\(pct) · protection on"
        case "no_key": return "not set up (Keychain item missing), see the panel"
        case "auth": return "login rejected, press Retry in the panel"
        case let s?: return s.replacingOccurrences(of: "_", with: " ")
        case nil: return "—"
        }
    }

    private func renderWarnings(_ warnings: [Glance.Warning], show: Bool) {
        for w in warningItems { menu.removeItem(w) }
        warningItems = []
        warningsEnd.isHidden = !show || warnings.isEmpty
        guard show else { return }
        var at = menu.index(of: warningsEnd)
        let maxShown = 6
        for w in warnings.prefix(maxShown) {
            let it = item("", #selector(openPanel))
            let s = NSMutableAttributedString(string: "▲ ", attributes: [.foregroundColor: Palette.warn, .font: NSFont.systemFont(ofSize: 10)])
            s.append(NSAttributedString(string: w.text, attributes: [.font: NSFont.menuFont(ofSize: 13)]))
            it.attributedTitle = s
            // Teach, don't hide: the exact command behind the check, like the panel's cards.
            it.toolTip = w.cmd.map { "Checked with: \($0)" }
            menu.insertItem(it, at: at)
            warningItems.append(it)
            at += 1
        }
        if warnings.count > maxShown {
            let more = item("…and \(warnings.count - maxShown) more in the panel", #selector(openPanel))
            menu.insertItem(more, at: at)
            warningItems.append(more)
        }
    }

    // MARK: menu

    private func buildMenu() {
        menu.delegate = self
        menu.autoenablesItems = false
        let host = NSHostingView(rootView: HeaderView(model: model))
        host.frame = NSRect(origin: .zero, size: NSSize(width: 330, height: 128))
        host.sizingOptions = [.intrinsicContentSize]
        headerItem.view = host
        menu.addItem(headerItem)
        menu.addItem(.separator())
        menu.addItem(warningsEnd)                      // warning items are inserted above this
        for it in [trafficItem, adguardItem, jobItem, checkedItem, backendItem] {
            it.target = self
            it.action = #selector(openPanel)           // every info line drills down into the panel
            menu.addItem(it)
        }
        menu.addItem(.separator())
        menu.addItem(item("Open Panel", #selector(openPanel), key: "o"))
        menu.addItem(connectItem)
        menu.addItem(pauseItem)
        menu.addItem(resumeItem)
        menu.addItem(refreshItem)
        menu.addItem(restartItem)
        menu.addItem(.separator())
        menu.addItem(loginItem)
        menu.addItem(item("Open Backend Log", #selector(openLog)))
        menu.addItem(item("Quit VPN Panel", #selector(quit), key: "q"))
    }

    private func item(_ title: String, _ action: Selector, key: String = "") -> NSMenuItem {
        let it = NSMenuItem(title: title, action: action, keyEquivalent: key)
        it.target = self
        return it
    }

    /// "Label   value" with the label dimmed and the value in tabular digits.
    private func info(_ label: String, _ value: String) -> NSAttributedString {
        let s = NSMutableAttributedString(string: label + "  ", attributes: [
            .foregroundColor: NSColor.secondaryLabelColor, .font: NSFont.systemFont(ofSize: 12, weight: .medium)])
        s.append(NSAttributedString(string: value, attributes: [
            .font: NSFont.monospacedDigitSystemFont(ofSize: 12.5, weight: .regular)]))
        return s
    }

    // MARK: actions

    @objc private func openPanel() {
        guard backend.state == .running else { return flash("The backend isn't running: Restart Backend first") }
        // One-time sign-in URL (same as run.sh opens): the panel swaps it for a cookie.
        NSWorkspace.shared.open(client.signInURL)
    }

    @objc private func connectTunnel() { run("tunnel-connect", done: "Tunnel connecting…") }
    @objc private func pauseAdGuard() { run("agh-pause", done: "AdGuard paused for 10 min · Resume undoes it") }
    @objc private func resumeAdGuard() { run("agh-resume", done: "AdGuard protection back on") }
    @objc private func refresh() { run("refresh-server", done: "Refreshing server checks…") }

    private func run(_ action: String, done: String) {
        Task {
            do {
                let r = try await client.action(action)
                flash(r.ok ? done : "Failed: \(r.detail ?? "no detail")")
            } catch {
                flash("Failed: \(error.localizedDescription)")
            }
            try? await Task.sleep(for: .seconds(1.5))
            poll()
        }
    }

    @objc private func restartBackend() {
        model.glance = nil
        failures = 0
        startedAt = Date()
        backend.restart()
        render()
        Task { try? await Task.sleep(for: .seconds(1.5)); poll() }
    }

    @objc private func toggleLogin() {
        let svc = SMAppService.mainApp
        do {
            if svc.status == .enabled { try svc.unregister() } else { try svc.register() }
            loginItem.state = svc.status == .enabled ? .on : .off
            if svc.status == .requiresApproval {
                flash("Approve it in System Settings → General → Login Items")
                SMAppService.openSystemSettingsLoginItems()
            }
        } catch {
            flash("Login item: \(error.localizedDescription)")
        }
    }

    @objc private func openLog() { NSWorkspace.shared.open(AppConfig.logFile) }

    @objc private func quit() { NSApp.terminate(nil) }

    private func backendChanged() { render() }

    private func flash(_ text: String) {
        model.notice = text
        noticeTask?.cancel()
        noticeTask = Task {
            try? await Task.sleep(for: .seconds(8))
            if !Task.isCancelled { model.notice = nil }
        }
    }
}

func fmt(_ gb: Double) -> String { gb >= 100 ? String(format: "%.0f", gb) : String(format: "%.1f", gb) }

func ago(_ s: Double) -> String {
    if s < 90 { return "\(max(0, Int(s))) s ago" }
    if s < 5400 { return "\(Int(s / 60)) min ago" }
    return "\(Int(s / 3600)) h ago"
}
