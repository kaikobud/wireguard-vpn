// The menu-bar glyph: the panel's hero in 22 points. Here (a ring) linked to the server (the
// panel's diamond). The link's shape carries the state, the colour only repeats it, so it reads
// for colour-blind eyes and in a monochrome screenshot too:
//   ok       solid line, filled green diamond
//   warn     solid line, filled amber diamond (+ the count as text next to it)
//   down     broken line, red outlined diamond
//   pending / starting / offline   faint line, hollow diamond

import AppKit

enum StatusIcon {
    static let size = NSSize(width: 30, height: 16)
    static let ringR: CGFloat = 2.2          // here
    static let diamondR: CGFloat = 4.6       // the server (half-diagonal)
    static let halfGap: CGFloat = 1.8        // broken link

    static func image(for level: Level) -> NSImage {
        // drawingHandler runs at every draw, so labelColor and the palette follow the menu bar's
        // current appearance (dark/light wallpaper tinting) without us watching for changes.
        let img = NSImage(size: size, flipped: false) { rect in
            draw(level: level, in: rect)
            return true
        }
        img.isTemplate = false
        return img
    }

    static func draw(level: Level, in rect: NSRect, scale: CGFloat = 1) {
        let s = scale
        let midY = rect.midY
        let fg = NSColor.labelColor
        let faint = level == .pending || level == .starting || level == .offline
        let lineColor = faint ? fg.withAlphaComponent(0.4) : fg.withAlphaComponent(0.85)

        // Here: a small ring on the left.
        let r: CGFloat = ringR * s
        let dot = NSBezierPath(ovalIn: NSRect(x: rect.minX + 2 * s, y: midY - r, width: 2 * r, height: 2 * r))
        dot.lineWidth = 1.4 * s
        lineColor.setStroke()
        dot.stroke()

        // The server: the diamond.
        let d: CGFloat = diamondR * s
        let cx = rect.maxX - 2 * s - d
        let diamond = NSBezierPath()
        diamond.move(to: NSPoint(x: cx, y: midY + d))
        diamond.line(to: NSPoint(x: cx + d, y: midY))
        diamond.line(to: NSPoint(x: cx, y: midY - d))
        diamond.line(to: NSPoint(x: cx - d, y: midY))
        diamond.close()

        // The link between them.
        let x0 = rect.minX + 2 * s + 2 * r + 1.2 * s, x1 = cx - d - 1.2 * s
        let link = NSBezierPath()
        link.lineWidth = 1.6 * s
        link.lineCapStyle = .round
        if level == .down {                       // broken link: two stubs with a gap
            let gap = halfGap * s, mid = (x0 + x1) / 2
            link.move(to: NSPoint(x: x0, y: midY)); link.line(to: NSPoint(x: mid - gap, y: midY))
            link.move(to: NSPoint(x: mid + gap, y: midY)); link.line(to: NSPoint(x: x1, y: midY))
        } else {
            link.move(to: NSPoint(x: x0, y: midY)); link.line(to: NSPoint(x: x1, y: midY))
        }
        lineColor.setStroke()
        link.stroke()

        switch level {
        case .ok, .warn:
            Palette.color(for: level).setFill()
            diamond.fill()
        case .down:
            diamond.lineWidth = 1.6 * s
            Palette.bad.setStroke()
            diamond.stroke()
        case .pending, .starting, .offline:
            diamond.lineWidth = 1.4 * s
            lineColor.setStroke()
            diamond.stroke()
        }
    }

    /// App icon (Finder, Login Items): the same link, large, on the panel's dark tile.
    static func appIcon(pixels: Int) -> NSBitmapImageRep {
        let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: pixels, pixelsHigh: pixels, bitsPerSample: 8,
                                   samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
                                   bytesPerRow: 0, bitsPerPixel: 0)!
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
        NSGraphicsContext.current?.cgContext.setShouldAntialias(true)
        let n = CGFloat(pixels)
        // macOS icon grid: the tile is ~80% of the canvas with a continuous-corner radius.
        let inset = n * 0.1
        let tile = NSRect(x: inset, y: inset, width: n - 2 * inset, height: n - 2 * inset)
        NSColor(hex: 0x0B0C0E).setFill()
        NSBezierPath(roundedRect: tile, xRadius: tile.width * 0.225, yRadius: tile.width * 0.225).fill()
        NSColor(hex: 0x23272E).setStroke()
        let edge = NSBezierPath(roundedRect: tile.insetBy(dx: n * 0.004, dy: n * 0.004), xRadius: tile.width * 0.22, yRadius: tile.width * 0.22)
        edge.lineWidth = n * 0.008
        edge.stroke()
        // Glyph: same geometry as the menu bar, scaled, in the panel's colours.
        let gw = tile.width * 0.72, scale = gw / size.width
        let g = NSRect(x: tile.midX - gw / 2, y: tile.midY - size.height * scale / 2, width: gw, height: size.height * scale)
        NSAppearance(named: .darkAqua)!.performAsCurrentDrawingAppearance {
            draw(level: .ok, in: g, scale: scale)
        }
        // Recolour the diamond cyan (brand) by drawing it again on top.
        let d = diamondR * scale, cx = g.maxX - 2 * scale - d, midY = g.midY
        let diamond = NSBezierPath()
        diamond.move(to: NSPoint(x: cx, y: midY + d)); diamond.line(to: NSPoint(x: cx + d, y: midY))
        diamond.line(to: NSPoint(x: cx, y: midY - d)); diamond.line(to: NSPoint(x: cx - d, y: midY)); diamond.close()
        NSColor(hex: 0x4FD8E0).setFill()
        diamond.fill()
        NSGraphicsContext.restoreGraphicsState()
        return rep
    }
}
