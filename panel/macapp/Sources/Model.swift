// What the menu bar knows: the backend's /api/glance answer, decoded as-is.
// Every field is optional on purpose: the Python side owns the verdict, and a missing field must
// degrade to "—" in the menu, never crash the app.

import Foundation

struct Glance: Decodable, Equatable {
    struct Summary: Decodable, Equatable { var ok = 0, warn = 0, info = 0, pending = 0 }
    struct Warning: Decodable, Equatable { var text: String; var card: String?; var cmd: String? }
    struct Tunnel: Decodable, Equatable { var connected = false; var state: String?; var since: String? }
    struct Rate: Decodable, Equatable { var down: Double?; var up: Double? }
    struct Traffic: Decodable, Equatable {
        var usedGb: Double; var capGb: Double; var pct: Double; var projectedGb: Double?; var warnPct: Double?
    }
    struct AdGuard: Decodable, Equatable {
        var state: String?; var protection: Bool?; var pausedUntil: Double?; var blockedPct: Double?; var queries: Int?
    }
    struct Job: Decodable, Equatable { var title: String; var tier: String? }
    struct Labels: Decodable, Equatable { var tunnel: String?; var here: String?; var server: String? }

    var level: String
    var title: String
    var mode: String?
    var labels: Labels?
    var summary: Summary?
    var warnings: [Warning]?
    var tunnel: Tunnel?
    var rttMs: Double?
    var rateMbps: Rate?
    var handshakeAgeS: Double?
    var sshOk: Bool?
    var checkedAt: Double?
    var traffic: Traffic?
    var adguard: AdGuard?
    var job: Job?
    var now: Double?
    var resumed: Bool?

    static func decode(_ data: Data) throws -> Glance {
        let d = JSONDecoder()
        d.keyDecodingStrategy = .convertFromSnakeCase
        return try d.decode(Glance.self, from: data)
    }
}

/// Level of the whole app: the backend's verdict, plus the states only the app can know
/// (backend not running, port taken).
enum Level: String {
    case starting, down, warn, pending, ok
    case offline          // the backend isn't answering: the app can't say anything about the VPN

    init(_ s: String) { self = Level(rawValue: s) ?? .pending }
}
