import AppKit
import CoreGraphics
import Foundation
import ImageIO
import UniformTypeIdentifiers

// Usage: swift build_app_icon.swift <source_jpg> <out_resources_dir>
guard CommandLine.arguments.count == 3 else {
    fputs("Usage: swift build_app_icon.swift <source_jpg> <out_resources_dir>\n", stderr)
    exit(2)
}

let srcURL = URL(fileURLWithPath: CommandLine.arguments[1])
let outDir = URL(fileURLWithPath: CommandLine.arguments[2], isDirectory: true)
let iconsetDir = outDir.appendingPathComponent("AppIcon.iconset", isDirectory: true)
let fm = FileManager.default
try fm.createDirectory(at: iconsetDir, withIntermediateDirectories: true)

guard let src = CGImageSourceCreateWithURL(srcURL as CFURL, nil),
      let fullCG = CGImageSourceCreateImageAtIndex(src, 0, nil) else {
    fputs("Failed to load source icon image at \(srcURL.path)\n", stderr)
    exit(1)
}

// Per Amy P1-1 measured geometry on icon1-sapphire-prism.jpg (1024x1024 opaque JPEG):
// The dark #14171E background surrounds a glass squircle spanning roughly (200, 200)-(823, 824).
// Crop tightly inside the outer rim so zero dark charcoal pixels leak around corners.
let cropRect = CGRect(x: 204, y: 204, width: 616, height: 616)
guard let croppedCG = fullCG.cropping(to: cropRect) else {
    fputs("Failed to crop source icon\n", stderr)
    exit(1)
}

func makeContinuousSquirclePath(in rect: CGRect, cornerRadius: CGFloat) -> CGPath {
    // NSBezierPath roundedRect on macOS gives a smooth Apple HIG-style continuous squircle look.
    let path = CGMutablePath()
    let x = rect.minX
    let y = rect.minY
    let w = rect.width
    let h = rect.height
    let r = min(cornerRadius, min(w, h) * 0.5)
    let k: CGFloat = 0.55228475 * 1.12 // slightly fuller superellipse curvature

    path.move(to: CGPoint(x: x + r, y: y))
    path.addLine(to: CGPoint(x: x + w - r, y: y))
    path.addCurve(
        to: CGPoint(x: x + w, y: y + r),
        control1: CGPoint(x: x + w - r + r * k, y: y),
        control2: CGPoint(x: x + w, y: y + r - r * k)
    )
    path.addLine(to: CGPoint(x: x + w, y: y + h - r))
    path.addCurve(
        to: CGPoint(x: x + w - r, y: y + h),
        control1: CGPoint(x: x + w, y: y + h - r + r * k),
        control2: CGPoint(x: x + w - r + r * k, y: y + h)
    )
    path.addLine(to: CGPoint(x: x + r, y: y + h))
    path.addCurve(
        to: CGPoint(x: x, y: y + h - r),
        control1: CGPoint(x: x + r - r * k, y: y + h),
        control2: CGPoint(x: x, y: y + h - r + r * k)
    )
    path.addLine(to: CGPoint(x: x, y: y + r))
    path.addCurve(
        to: CGPoint(x: x + r, y: y),
        control1: CGPoint(x: x, y: y + r - r * k),
        control2: CGPoint(x: x + r - r * k, y: y)
    )
    path.closeSubpath()
    return path
}

func renderMasterIcon(size: Int, includeShadow: Bool, marginRatio: CGFloat) -> CGImage {
    let colorSpace = CGColorSpaceCreateDeviceRGB()
    let ctx = CGContext(
        data: nil,
        width: size,
        height: size,
        bitsPerComponent: 8,
        bytesPerRow: 0,
        space: colorSpace,
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    )!
    ctx.interpolationQuality = .high
    ctx.clear(CGRect(x: 0, y: 0, width: size, height: size))

    let s = CGFloat(size)
    let margin = s * marginRatio
    let tileRect = CGRect(x: margin, y: margin, width: s - margin * 2, height: s - margin * 2)
    let cornerRadius = tileRect.width * 0.2237
    let squirclePath = makeContinuousSquirclePath(in: tileRect, cornerRadius: cornerRadius)

    if includeShadow {
        ctx.saveGState()
        ctx.setShadow(
            offset: CGSize(width: 0, height: -s * 0.012),
            blur: s * 0.028,
            color: CGColor(red: 0, green: 0, blue: 0, alpha: 0.42)
        )
        ctx.addPath(squirclePath)
        ctx.setFillColor(CGColor(red: 0.05, green: 0.14, blue: 0.30, alpha: 1.0))
        ctx.fillPath()
        ctx.restoreGState()
    }

    ctx.saveGState()
    ctx.addPath(squirclePath)
    ctx.clip()
    // Slightly overscan inside clip by 1.5% so zero source edge artifacts show.
    let drawRect = tileRect.insetBy(dx: -tileRect.width * 0.02, dy: -tileRect.height * 0.02)
    ctx.draw(croppedCG, in: drawRect)
    ctx.restoreGState()

    // Subtle crisp glass rim highlight
    ctx.saveGState()
    ctx.addPath(squirclePath)
    ctx.setStrokeColor(CGColor(red: 0.72, green: 0.90, blue: 1.0, alpha: 0.26))
    ctx.setLineWidth(max(1.0, s * 0.004))
    ctx.strokePath()
    ctx.restoreGState()

    return ctx.makeImage()!
}

func savePNG(_ image: CGImage, to url: URL) throws {
    guard let dest = CGImageDestinationCreateWithURL(url as CFURL, UTType.png.identifier as CFString, 1, nil) else {
        throw NSError(domain: "NetpaneIcon", code: 1, userInfo: [NSLocalizedDescriptionKey: "Failed to create PNG destination"])
    }
    CGImageDestinationAddImage(dest, image, nil)
    if !CGImageDestinationFinalize(dest) {
        throw NSError(domain: "NetpaneIcon", code: 2, userInfo: [NSLocalizedDescriptionKey: "Failed to finalize PNG"])
    }
}

// 1. All 10 Apple HIG .iconset PNG sizes -> iconutil -c icns
let sizes: [(String, Int)] = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024),
]
// macOS HIG canvas: 824x824 centered inside 1024x1024 -> 100/1024 = 0.09765625 margin
for (name, px) in sizes {
    let img = renderMasterIcon(size: px, includeShadow: px >= 64, marginRatio: 0.09765625)
    try savePNG(img, to: iconsetDir.appendingPathComponent(name))
}

let icnsURL = outDir.appendingPathComponent("AppIcon.icns")
let proc = Process()
proc.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
proc.arguments = ["-c", "icns", iconsetDir.path, "-o", icnsURL.path]
try proc.run()
proc.waitUntilExit()
guard proc.terminationStatus == 0 else {
    fputs("iconutil failed with status \(proc.terminationStatus)\n", stderr)
    exit(1)
}
try? fm.removeItem(at: iconsetDir)

// 2. Clean 128x128 (2x of 64pt) badge PNG for popover header & Settings About
let badge = renderMasterIcon(size: 128, includeShadow: false, marginRatio: 0.0)
try savePNG(badge, to: outDir.appendingPathComponent("NetpaneBadge.png"))

// 3. Crisp monochrome template prism icon (18x18 @1x, 36x36 @2x) for System Menu Bar
func renderMenuTemplate(size: Int) -> CGImage {
    let colorSpace = CGColorSpaceCreateDeviceRGB()
    let ctx = CGContext(
        data: nil,
        width: size,
        height: size,
        bitsPerComponent: 8,
        bytesPerRow: 0,
        space: colorSpace,
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    )!
    let s = CGFloat(size)
    ctx.clear(CGRect(x: 0, y: 0, width: s, height: s))
    ctx.setStrokeColor(CGColor(red: 1, green: 1, blue: 1, alpha: 1))
    ctx.setFillColor(CGColor(red: 1, green: 1, blue: 1, alpha: 1))
    ctx.setLineCap(.round)
    ctx.setLineJoin(.round)

    // Incoming beam
    ctx.setLineWidth(s * 0.085)
    ctx.move(to: CGPoint(x: s * 0.07, y: s * 0.44))
    ctx.addLine(to: CGPoint(x: s * 0.34, y: s * 0.44))
    ctx.strokePath()

    // Refracted outgoing beams
    ctx.setLineWidth(s * 0.075)
    ctx.move(to: CGPoint(x: s * 0.65, y: s * 0.50))
    ctx.addLine(to: CGPoint(x: s * 0.93, y: s * 0.62))
    ctx.strokePath()
    ctx.move(to: CGPoint(x: s * 0.68, y: s * 0.40))
    ctx.addLine(to: CGPoint(x: s * 0.93, y: s * 0.33))
    ctx.strokePath()

    // Crisp prism triangle outline
    ctx.setLineWidth(s * 0.095)
    let tri = CGMutablePath()
    tri.move(to: CGPoint(x: s * 0.50, y: s * 0.80))
    tri.addLine(to: CGPoint(x: s * 0.25, y: s * 0.22))
    tri.addLine(to: CGPoint(x: s * 0.75, y: s * 0.22))
    tri.closeSubpath()
    ctx.addPath(tri)
    ctx.strokePath()

    return ctx.makeImage()!
}

try savePNG(renderMenuTemplate(size: 18), to: outDir.appendingPathComponent("MenuBarPrism.png"))
try savePNG(renderMenuTemplate(size: 36), to: outDir.appendingPathComponent("MenuBarPrism@2x.png"))

print("Generated AppIcon.icns, NetpaneBadge.png, MenuBarPrism.png, MenuBarPrism@2x.png in \(outDir.path)")
