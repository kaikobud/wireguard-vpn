// The panel's colours (static/css/app.css), dark and light. One accent (cyan) for what you can
// click, green/amber/red only for status, so colour always means the same thing.

import AppKit
import SwiftUI

enum Palette {
    private static func dynamic(_ dark: UInt32, _ light: UInt32) -> NSColor {
        NSColor(name: nil) { appearance in
            let isDark = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            return NSColor(hex: isDark ? dark : light)
        }
    }

    static let accent = dynamic(0x4FD8E0, 0x00727A)
    static let ok = dynamic(0x3DDC84, 0x0C7A41)
    static let warn = dynamic(0xFFB020, 0x9A5B00)
    static let bad = dynamic(0xFF5A5F, 0xC3242A)

    static func color(for level: Level) -> NSColor {
        switch level {
        case .ok: return ok
        case .warn: return warn
        case .down: return bad
        case .starting, .pending, .offline: return .tertiaryLabelColor
        }
    }
}

extension NSColor {
    convenience init(hex: UInt32) {
        self.init(srgbRed: CGFloat((hex >> 16) & 0xFF) / 255, green: CGFloat((hex >> 8) & 0xFF) / 255,
                  blue: CGFloat(hex & 0xFF) / 255, alpha: 1)
    }
}

extension Color {
    init(_ ns: NSColor) { self.init(nsColor: ns) }
}
