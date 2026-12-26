// Offscreen drawing for checks and the build: the header + icon for a given glance JSON as a PNG,
// and the app icon set. This is how the look gets verified without clicking the menu bar.

import AppKit
import SwiftUI

@MainActor
enum Render {
    static func header(json: String, out: String, dark: Bool) {
        let data = (try? Data(contentsOf: URL(fileURLWithPath: json))) ?? Data()
        let model = MenuModel()
        if let g = try? Glance.decode(data) {
            model.glance = g
            model.level = Level(g.level)
            model.title = g.title
            if g.level == "down" { model.subtitle = g.tunnel?.state ?? "" }
            else if let s = g.summary { model.subtitle = s.warn > 0 ? "\(s.ok) ok · \(s.warn) warn" : "\(s.ok) ok · \(s.info) info" }
            model.demo = g.mode == "demo"
        } else {
            model.level = .offline
            model.title = "Panel stopped"
        }
        let appearance = NSAppearance(named: dark ? .darkAqua : .aqua)!
        let view = VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                Image(nsImage: bigIcon(model.level, appearance: appearance))
                Text("menu bar icon (\(model.level.rawValue))").font(.system(size: 11)).foregroundStyle(.secondary)
            }.padding(.horizontal, 14).padding(.top, 10)
            HeaderView(model: model, still: true)
        }
        .background(dark ? Color(white: 0.16) : Color(white: 0.96))
        .environment(\.colorScheme, dark ? .dark : .light)
        appearance.performAsCurrentDrawingAppearance {
            let r = ImageRenderer(content: view)
            r.scale = 2
            guard let cg = r.cgImage else { fatalError("render failed") }
            let rep = NSBitmapImageRep(cgImage: cg)
            try? rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: out))
        }
    }

    private static func bigIcon(_ level: Level, appearance: NSAppearance) -> NSImage {
        let scale: CGFloat = 2
        let size = NSSize(width: StatusIcon.size.width * scale, height: StatusIcon.size.height * scale)
        let img = NSImage(size: size)
        img.lockFocus()
        appearance.performAsCurrentDrawingAppearance {
            StatusIcon.draw(level: level, in: NSRect(origin: .zero, size: size), scale: scale)
        }
        img.unlockFocus()
        return img
    }

    static func iconset(dir: String) {
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        for (pts, mult) in [(16, 1), (16, 2), (32, 1), (32, 2), (128, 1), (128, 2), (256, 1), (256, 2), (512, 1), (512, 2)] {
            let name = mult == 1 ? "icon_\(pts)x\(pts).png" : "icon_\(pts)x\(pts)@2x.png"
            let rep = StatusIcon.appIcon(pixels: pts * mult)
            try? rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: dir).appendingPathComponent(name))
        }
    }
}
