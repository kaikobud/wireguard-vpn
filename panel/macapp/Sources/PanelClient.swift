// HTTP to the local panel. It goes through the same security gate as the browser:
// - GET sends the session cookie (the token) by hand; URLSession's cookie store is off, so the
//   token lives only in this process's memory.
// - POST also sends X-Panel-Token, Origin and JSON, exactly what the CSRF checks ask of the page.
//   A non-browser can set any header it likes, so these don't prove *who* we are; the token does.
//   We send them so the server keeps one rule for everyone instead of a "menu bar" exception.
// - No proxy (a system HTTP proxy must never see the token), no cache.

import Foundation

struct ActionResult: Decodable {
    var ok: Bool
    var detail: String?
}

enum ClientError: LocalizedError {
    case http(Int, String)
    var errorDescription: String? {
        switch self { case let .http(code, body): return "HTTP \(code): \(body.prefix(120))" }
    }
}

final class PanelClient: Sendable {
    private let token: String
    private let session: URLSession

    init(token: String) {
        self.token = token
        let cfg = URLSessionConfiguration.ephemeral
        cfg.connectionProxyDictionary = [:]
        cfg.httpShouldSetCookies = false
        cfg.httpCookieAcceptPolicy = .never
        cfg.urlCache = nil
        cfg.timeoutIntervalForRequest = 8
        session = URLSession(configuration: cfg)
    }

    private var cookie: String { "vpnpanel_\(AppConfig.port)=\(token)" }
    private var origin: String { "http://127.0.0.1:\(AppConfig.port)" }

    func glance() async throws -> Glance {
        var req = URLRequest(url: AppConfig.baseURL.appendingPathComponent("api/glance"))
        req.setValue(cookie, forHTTPHeaderField: "Cookie")
        return try Glance.decode(try await send(req))
    }

    func action(_ name: String) async throws -> ActionResult {
        var req = URLRequest(url: AppConfig.baseURL.appendingPathComponent("api/action/\(name)"))
        req.httpMethod = "POST"
        req.httpBody = Data("{}".utf8)
        for (k, v) in ["Cookie": cookie, "X-Panel-Token": token, "Origin": origin,
                       "Content-Type": "application/json", "X-Panel-Client": "menubar"] {
            req.setValue(v, forHTTPHeaderField: k)
        }
        let data = try await send(req, okOnly: false)       // 4xx/5xx carry {"ok": false, "detail": ...}
        return (try? JSONDecoder().decode(ActionResult.self, from: data)) ?? ActionResult(ok: false, detail: String(decoding: data, as: UTF8.self))
    }

    /// One-time sign-in URL for the browser: the panel swaps it for a cookie and redirects to "/".
    var signInURL: URL { URL(string: "\(origin)/?t=\(token)")! }

    private func send(_ req: URLRequest, okOnly: Bool = true) async throws -> Data {
        let (data, resp) = try await session.data(for: req)
        let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
        if okOnly && code != 200 {
            throw ClientError.http(code, String(decoding: data, as: UTF8.self))
        }
        return data
    }
}
