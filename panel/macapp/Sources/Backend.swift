// Starts and stops the Python panel (`run.sh --managed`) as a child process.
//
// Security notes (the panel is effectively root on the server, so its launcher matters too):
// - The token is made here (256 bits from the system CSPRNG) and written to the child's stdin.
//   Not argv, not an environment variable: both are visible to `ps` for the same user. Not a file.
// - The stdin pipe stays open as a *lifeline*: if this app quits or crashes, the kernel closes
//   our end, the panel reads EOF and stops (see vpnpanel/__main__.py). No orphan holding the
//   port and the SSH master connection.
// - The child's output goes to panel/.run/menubar.log (600). The backend never prints the token.

import Foundation
import Security

@MainActor
final class Backend {
    enum State: Equatable {
        case stopped
        case running
        case exited(code: Int32, reason: String)
    }

    let token: String = Backend.newToken()
    private(set) var state: State = .stopped
    private(set) var demo: Bool
    private var process: Process?
    private var lifeline: Pipe?
    var onChange: (() -> Void)?

    init(demo: Bool) { self.demo = demo }

    static func newToken() -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        let rc = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        precondition(rc == errSecSuccess, "no randomness: refusing to start without a strong token")
        return Data(bytes).base64EncodedString()           // URL-safe, no padding: 43 chars
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    func start() {
        guard process == nil else { return }
        let runSh = AppConfig.panelDir.appendingPathComponent("run.sh")
        guard FileManager.default.isExecutableFile(atPath: runSh.path) else {
            state = .exited(code: -1, reason: "run.sh not found at \(runSh.path): rebuild the app with panel/macapp/build.sh")
            onChange?()
            return
        }
        let p = Process()
        p.executableURL = runSh
        p.arguments = ["--managed", "--port", String(AppConfig.port)] + (demo ? ["--demo"] : [])
        p.currentDirectoryURL = AppConfig.panelDir
        // A minimal environment, not ours: the panel needs a home (ssh reads ~/.ssh/config), a
        // locale and a PATH, nothing else. Whatever launched this app doesn't leak into the backend.
        let inherited = ProcessInfo.processInfo.environment
        var env = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin",
                   "PYTHON": AppConfig.python,             // run.sh's own override: no PATH lookup
                   "LANG": "en_US.UTF-8"]
        for key in ["HOME", "USER", "LOGNAME", "TMPDIR", "SSH_AUTH_SOCK"] { env[key] = inherited[key] }
        p.environment = env

        let pipe = Pipe()
        p.standardInput = pipe
        if let log = Backend.openLog() {
            p.standardOutput = log
            p.standardError = log
        }
        p.terminationHandler = { [weak self] proc in
            let code = proc.terminationStatus
            Task { @MainActor in self?.exited(code: code) }
        }
        do {
            try p.run()
        } catch {
            state = .exited(code: -1, reason: "could not start run.sh: \(error.localizedDescription)")
            onChange?()
            return
        }
        // Hand over the token, then keep the write end open (that's the lifeline).
        pipe.fileHandleForWriting.write(Data((token + "\n").utf8))
        (process, lifeline, state) = (p, pipe, .running)
        onChange?()
    }

    /// SIGTERM = Ctrl-C for the panel: it closes the SSH master and the AdGuard session cleanly.
    func stop(wait: Bool = false) {
        guard let p = process else { return }
        p.terminate()
        try? lifeline?.fileHandleForWriting.close()
        if wait {
            let deadline = Date().addingTimeInterval(3)
            while p.isRunning && Date() < deadline { usleep(50_000) }
            if p.isRunning { kill(p.processIdentifier, SIGKILL) }
        }
    }

    func restart(demo: Bool? = nil) {
        if let d = demo { self.demo = d }
        stop(wait: true)
        process = nil
        lifeline = nil
        start()
    }

    private func exited(code: Int32) {
        guard process != nil else { return }
        process = nil
        try? lifeline?.fileHandleForWriting.close()
        lifeline = nil
        state = .exited(code: code, reason: Backend.reason(code: code))
        onChange?()
    }

    /// The last meaningful line of the log, so the menu can say *why* (e.g. port in use).
    private static func reason(code: Int32) -> String {
        let text = (try? String(contentsOf: AppConfig.logFile, encoding: .utf8)) ?? ""
        if text.contains("is in use") {
            return "Port \(AppConfig.port) is in use: is the panel already running in Terminal (run.sh)?"
        }
        let last = text.split(separator: "\n").last(where: { !$0.trimmingCharacters(in: .whitespaces).isEmpty })
        return last.map { String($0.prefix(160)) } ?? "exit code \(code)"
    }

    /// Fresh log per launch, created 600 (it can contain server hostnames and errors, never secrets).
    /// The previous launch's log is kept as menubar.log.1, so a restart doesn't erase the evidence.
    private static func openLog() -> FileHandle? {
        let url = AppConfig.logFile
        let dir = url.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let old = url.appendingPathExtension("1")
        try? FileManager.default.removeItem(at: old)
        try? FileManager.default.moveItem(at: url, to: old)
        let fd = open(url.path, O_WRONLY | O_CREAT | O_TRUNC, 0o600)
        return fd >= 0 ? FileHandle(fileDescriptor: fd, closeOnDealloc: true) : nil
    }
}
