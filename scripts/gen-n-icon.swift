import Foundation
import CoreGraphics
import CoreText
import ImageIO
import UniformTypeIdentifiers

guard CommandLine.arguments.count >= 2 else {
    fputs("Usage: swift gen-n-icon.swift <output_png>\n", stderr)
    exit(1)
}

let outputPath = CommandLine.arguments[1]
let canvasSize = 1024
let colorSpace = CGColorSpace(name: CGColorSpace.sRGB)!

guard let ctx = CGContext(
    data: nil,
    width: canvasSize,
    height: canvasSize,
    bitsPerComponent: 8,
    bytesPerRow: canvasSize * 4,
    space: colorSpace,
    bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
) else {
    fputs("Failed to create CGContext\n", stderr)
    exit(1)
}

ctx.clear(CGRect(x: 0, y: 0, width: canvasSize, height: canvasSize))

let iconRect = CGRect(x: 96, y: 96, width: 832, height: 832)
let cornerRadius: CGFloat = 186
let squirclePath = CGPath(roundedRect: iconRect, cornerWidth: cornerRadius, cornerHeight: cornerRadius, transform: nil)

// Subtle macOS Dock ambient shadow
ctx.saveGState()
ctx.setShadow(offset: CGSize(width: 0, height: -14), blur: 28, color: CGColor(red: 0, green: 0, blue: 0, alpha: 0.34))
ctx.addPath(squirclePath)
ctx.setFillColor(CGColor(red: 0.11, green: 0.31, blue: 0.85, alpha: 1.0))
ctx.fillPath()
ctx.restoreGState()

// Clip to macOS squircle and paint 135deg gradient matching .brand-mark (#1d4ed8 -> #0ea5e9 65% -> #10b981)
ctx.saveGState()
ctx.addPath(squirclePath)
ctx.clip()

let colors: [CGColor] = [
    CGColor(red: 0x1d / 255.0, green: 0x4e / 255.0, blue: 0xd8 / 255.0, alpha: 1.0), // #1d4ed8 (top-left)
    CGColor(red: 0x0e / 255.0, green: 0xa5 / 255.0, blue: 0xe9 / 255.0, alpha: 1.0), // #0ea5e9 (65%)
    CGColor(red: 0x10 / 255.0, green: 0xb9 / 255.0, blue: 0x81 / 255.0, alpha: 1.0), // #10b981 (bottom-right)
]
let locations: [CGFloat] = [0.0, 0.65, 1.0]
let gradient = CGGradient(colorsSpace: colorSpace, colors: colors as CFArray, locations: locations)!

// Note: CoreGraphics origin (0,0) is bottom-left, so top-left -> bottom-right diagonal is (minX, maxY) -> (maxX, minY)
ctx.drawLinearGradient(
    gradient,
    start: CGPoint(x: iconRect.minX, y: iconRect.maxY),
    end: CGPoint(x: iconRect.maxX, y: iconRect.minY),
    options: [.drawsBeforeStartLocation, .drawsAfterEndLocation]
)

// Subtle top highlight glow for Apple glass depth
let topGlowColors: [CGColor] = [
    CGColor(red: 1, green: 1, blue: 1, alpha: 0.18),
    CGColor(red: 1, green: 1, blue: 1, alpha: 0.0),
]
let topGlow = CGGradient(colorsSpace: colorSpace, colors: topGlowColors as CFArray, locations: [0.0, 1.0])!
ctx.drawLinearGradient(
    topGlow,
    start: CGPoint(x: iconRect.midX, y: iconRect.maxY),
    end: CGPoint(x: iconRect.midX, y: iconRect.midY + 80),
    options: []
)

// Subtle inner rim highlight
let rimRect = iconRect.insetBy(dx: 1.5, dy: 1.5)
let rimPath = CGPath(roundedRect: rimRect, cornerWidth: cornerRadius - 1.5, cornerHeight: cornerRadius - 1.5, transform: nil)
ctx.addPath(rimPath)
ctx.setStrokeColor(CGColor(red: 1, green: 1, blue: 1, alpha: 0.24))
ctx.setLineWidth(2.5)
ctx.strokePath()

// Crisp centered bold white "N"
let font = CTFontCreateWithName("SFProRounded-Bold" as CFString, 490, nil)
let attrs: [NSAttributedString.Key: Any] = [
    NSAttributedString.Key(rawValue: kCTFontAttributeName as String): font,
    NSAttributedString.Key(rawValue: kCTForegroundColorAttributeName as String): CGColor(red: 1, green: 1, blue: 1, alpha: 1),
]
let attrStr = CFAttributedStringCreate(nil, "N" as CFString, attrs as CFDictionary)!
let line = CTLineCreateWithAttributedString(attrStr)
let glyphBounds = CTLineGetBoundsWithOptions(line, [.useGlyphPathBounds])

let drawX = iconRect.midX - glyphBounds.midX
let drawY = iconRect.midY - glyphBounds.midY

ctx.saveGState()
ctx.setShadow(offset: CGSize(width: 0, height: -10), blur: 22, color: CGColor(red: 0.04, green: 0.14, blue: 0.35, alpha: 0.28))
ctx.textMatrix = .identity
ctx.textPosition = CGPoint(x: drawX, y: drawY)
CTLineDraw(line, ctx)
ctx.restoreGState()

ctx.restoreGState()

guard let outImg = ctx.makeImage() else {
    fputs("Failed to make CGImage\n", stderr)
    exit(1)
}

let outURL = URL(fileURLWithPath: outputPath)
try? FileManager.default.createDirectory(at: outURL.deletingLastPathComponent(), withIntermediateDirectories: true)
guard let dest = CGImageDestinationCreateWithURL(outURL as CFURL, UTType.png.identifier as CFString, 1, nil) else {
    fputs("Failed to create PNG destination\n", stderr)
    exit(1)
}
CGImageDestinationAddImage(dest, outImg, nil)
if !CGImageDestinationFinalize(dest) {
    fputs("Failed to finalize PNG\n", stderr)
    exit(1)
}

print("Generated N icon -> \(outputPath)")
