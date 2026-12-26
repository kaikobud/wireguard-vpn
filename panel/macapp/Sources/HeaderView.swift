// The top of the menu: a small version of the panel's hero. One glance answers "all good?":
// the verdict in words, then the link from here to the server with the RTT on it, packets moving
// at a speed tied to real throughput, and the line's colour showing health.

import SwiftUI

@MainActor @Observable
final class MenuModel {
    var glance: Glance?
    var level: Level = .starting
    var title = "Starting…"
    var subtitle = ""
    var notice: String?                 // result of the last menu action, shown for a few seconds
    var demo = false
}

struct HeaderView: View {
    let model: MenuModel
    var still = false                    // offscreen renders: no animation
    @Environment(\.accessibilityReduceMotion) private var systemReduceMotion
    private var reduceMotion: Bool { systemReduceMotion || still }

    var body: some View {
        let g = model.glance
        let color = Color(Palette.color(for: model.level))
        VStack(alignment: .leading, spacing: 9) {
            HStack(spacing: 6) {
                Text("VPN · \(g?.labels?.tunnel ?? "WireGuard")").font(.system(size: 10.5, weight: .semibold)).tracking(0.9)
                    .textCase(.uppercase).foregroundStyle(.secondary)
                Spacer()
                if model.demo {
                    Text("DEMO").font(.system(size: 9.5, weight: .bold, design: .monospaced))
                        .padding(.horizontal, 5).padding(.vertical, 1.5)
                        .overlay(RoundedRectangle(cornerRadius: 3).stroke(Color(Palette.accent), lineWidth: 1))
                        .foregroundStyle(Color(Palette.accent))
                }
            }
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Image(systemName: symbol).font(.system(size: 15, weight: .semibold)).foregroundStyle(color)
                    .contentTransition(.symbolEffect(.replace))
                Text(model.title).font(.system(size: 19, weight: .semibold))
                    .contentTransition(.numericText())
                Spacer(minLength: 8)
                Text(model.subtitle).font(.system(size: 11, design: .monospaced)).monospacedDigit()
                    .foregroundStyle(.secondary).lineLimit(1)
            }
            LinkView(level: model.level, rttMs: g?.rttMs, downMbps: g?.rateMbps?.down ?? 0, upMbps: g?.rateMbps?.up ?? 0,
                     here: g?.labels?.here ?? "Mac", server: g?.labels?.server ?? "VPN server", animate: !reduceMotion)
                .frame(height: 46)
                .accessibilityLabel(linkLabel(g))
            HStack(spacing: 14) {
                stat("↓", mbps(g?.rateMbps?.down))
                stat("↑", mbps(g?.rateMbps?.up))
                Spacer()
                stat("handshake", age(g?.handshakeAgeS))
            }
            if let n = model.notice {
                Text(n).font(.system(size: 11.5)).foregroundStyle(Color(Palette.accent)).lineLimit(2)
                    .transition(.opacity)
            }
        }
        .padding(.horizontal, 14).padding(.top, 6).padding(.bottom, 8)
        .frame(width: 330, alignment: .leading)
        .animation(reduceMotion ? nil : .easeOut(duration: 0.25), value: model.title)
        .animation(reduceMotion ? nil : .easeOut(duration: 0.25), value: model.notice)
    }

    private var symbol: String {
        switch model.level {
        case .ok: return "checkmark.circle.fill"
        case .warn: return "exclamationmark.triangle.fill"
        case .down: return "xmark.octagon.fill"
        case .offline: return "power.circle"
        case .starting, .pending: return "circle.dotted"
        }
    }

    private func stat(_ label: String, _ value: String) -> some View {
        HStack(spacing: 4) {
            Text(label).foregroundStyle(.tertiary)
            Text(value).monospacedDigit().foregroundStyle(.secondary)
        }.font(.system(size: 11, design: .monospaced))
    }

    private func linkLabel(_ g: Glance?) -> String {
        let here = g?.labels?.here ?? "Mac", server = g?.labels?.server ?? "the VPN server"
        guard let g, g.tunnel?.connected == true else { return "Tunnel to \(server): not connected" }
        return "Tunnel \(here) to \(server), round trip \(g.rttMs.map { "\(Int($0)) milliseconds" } ?? "unknown")"
    }
}

func mbps(_ v: Double?) -> String {
    guard let v else { return "—" }
    return v >= 10 ? String(format: "%.0f Mb/s", v) : String(format: "%.1f Mb/s", v)
}

func age(_ s: Double?) -> String {
    guard let s else { return "—" }
    return s < 120 ? "\(Int(s)) s" : "\(Int(s / 60)) min"
}

/// here ○━━━━ 92 ms ━━━━◆ server, with packets, the two names under the ends. Drawn in a Canvas:
/// it's a picture, not a layout.
struct LinkView: View {
    let level: Level
    let rttMs: Double?
    let downMbps: Double
    let upMbps: Double
    let here: String
    let server: String
    let animate: Bool

    var body: some View {
        let connected = level != .down && level != .offline
        TimelineView(.animation(minimumInterval: 1.0 / 30, paused: !animate || !connected)) { tl in
            Canvas { ctx, size in
                draw(ctx, size, t: tl.date.timeIntervalSinceReferenceDate, connected: connected)
            }
        }
    }

    /// Seconds for one packet to cross: idle drifts slowly, tens of Mb/s is quick.
    /// Log scale, because throughput spans 0.01 to 30 Mb/s and a linear speed would look frozen or frantic.
    private func period(_ mbps: Double) -> Double {
        let p = 3.2 - 0.85 * log2(1 + max(0, mbps))
        return min(3.2, max(0.55, p))
    }

    private func draw(_ ctx: GraphicsContext, _ size: CGSize, t: Double, connected: Bool) {
        let y = size.height * 0.5
        let color = Color(Palette.color(for: level))
        let muted = Color.secondary
        let r: CGFloat = 4, d: CGFloat = 6
        let hx: CGFloat = 2 + r, cx = size.width - 2 - d          // node centres
        let x0 = hx + r + 6, x1 = cx - d - 6                        // the line between them

        // Names under the ends, any length (they come from the panel's config).
        let nameFont = Font.system(size: 10, weight: .semibold, design: .monospaced)
        ctx.draw(Text(here.uppercased()).font(nameFont).foregroundStyle(muted), at: CGPoint(x: 0, y: y + 15), anchor: .leading)
        ctx.draw(Text(server.uppercased()).font(nameFont).foregroundStyle(muted), at: CGPoint(x: size.width, y: y + 15), anchor: .trailing)

        // Nodes.
        ctx.stroke(Path(ellipseIn: CGRect(x: hx - r, y: y - r, width: 2 * r, height: 2 * r)), with: .color(muted), lineWidth: 1.5)
        var diamond = Path()
        diamond.move(to: CGPoint(x: cx, y: y - d)); diamond.addLine(to: CGPoint(x: cx + d, y: y))
        diamond.addLine(to: CGPoint(x: cx, y: y + d)); diamond.addLine(to: CGPoint(x: cx - d, y: y)); diamond.closeSubpath()
        if connected && (level == .ok || level == .warn) {
            ctx.fill(diamond, with: .color(color))
        } else {
            ctx.stroke(diamond, with: .color(level == .down ? color : muted), lineWidth: 1.5)
        }

        // The link.
        var line = Path()
        line.move(to: CGPoint(x: x0, y: y)); line.addLine(to: CGPoint(x: x1, y: y))
        if connected {
            ctx.stroke(line, with: .color(color.opacity(0.45)), style: StrokeStyle(lineWidth: 2, lineCap: .round))
        } else {
            ctx.stroke(line, with: .color(color.opacity(0.6)), style: StrokeStyle(lineWidth: 1.5, lineCap: .round, dash: [3, 5]))
        }

        // Label above the line.
        let label: String
        if level == .offline { label = "panel not running" }
        else if !connected { label = "no tunnel" }
        else { label = rttMs.map { "\(Int($0.rounded())) ms" } ?? "— ms" }
        ctx.draw(Text(label).font(.system(size: 11, weight: .medium, design: .monospaced)).foregroundStyle(connected ? Color.primary : muted),
                 at: CGPoint(x: size.width / 2, y: y - 12), anchor: .center)

        // Packets: server → here for download, the other way for upload. When motion is reduced,
        // they sit still at fixed spots: the line still shows "packets flow here", without moving.
        guard connected else { return }
        let span = x1 - x0
        for (mbps, dir, count) in [(downMbps, -1.0, 3), (upMbps, 1.0, 2)] {
            let p = period(mbps)
            for i in 0..<count {
                var f = animate ? (t / p + Double(i) / Double(count)).truncatingRemainder(dividingBy: 1) : (Double(i) + 0.5) / Double(count)
                if dir < 0 { f = 1 - f }
                let x = x0 + span * f
                let fade = min(1, min(f, 1 - f) * 6)          // fade in/out at the ends
                let size: CGFloat = dir < 0 ? 3.6 : 2.6
                ctx.fill(Path(ellipseIn: CGRect(x: x - size / 2, y: y - size / 2, width: size, height: size)),
                         with: .color(color.opacity(0.95 * fade)))
            }
        }
    }
}
