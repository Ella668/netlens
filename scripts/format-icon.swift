import Foundation
import CoreGraphics
import ImageIO
import UniformTypeIdentifiers

guard CommandLine.arguments.count >= 3 else {
    fputs("Usage: swift format-icon.swift <input_image> <output_png>\n", stderr)
    exit(1)
}

let inputPath = CommandLine.arguments[1]
let outputPath = CommandLine.arguments[2]

let inputURL = URL(fileURLWithPath: inputPath)
guard let src = CGImageSourceCreateWithURL(inputURL as CFURL, nil),
      let img = CGImageSourceCreateImageAtIndex(src, 0, nil) else {
    fputs("Failed to load input image: \(inputPath)\n", stderr)
    exit(1)
}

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

ctx.interpolationQuality = .high
ctx.clear(CGRect(x: 0, y: 0, width: canvasSize, height: canvasSize))

// macOS HIG squircle dimensions inside 1024x1024 canvas
let iconRect = CGRect(x: 96, y: 96, width: 832, height: 832)
let cornerRadius: CGFloat = 186

// Outer soft ambient shadow (macOS dock shadow)
ctx.saveGState()
ctx.setShadow(offset: CGSize(width: 0, height: -14), blur: 28, color: CGColor(red: 0, green: 0, blue: 0, alpha: 0.42))
let shadowPath = CGPath(roundedRect: iconRect, cornerWidth: cornerRadius, cornerHeight: cornerRadius, transform: nil)
ctx.addPath(shadowPath)
ctx.setFillColor(CGColor(red: 0.05, green: 0.07, blue: 0.13, alpha: 1.0))
ctx.fillPath()
ctx.restoreGState()

// Clip to macOS rounded rect and draw center-cropped square artwork slightly zoomed so outer studio bg is cropped out cleanly
ctx.saveGState()
let clipPath = CGPath(roundedRect: iconRect, cornerWidth: cornerRadius, cornerHeight: cornerRadius, transform: nil)
ctx.addPath(clipPath)
ctx.clip()

let srcW = img.width
let srcH = img.height
let minSide = min(srcW, srcH)
// Crop tightly to the brushed metallic squircle bevel (~62.8% centered at 50.3% X, 49.4% Y)
let cropSide = Int(Double(minSide) * 0.628)
let cropX = max(0, Int(Double(srcW) * 0.503) - cropSide / 2)
let cropY = max(0, Int(Double(srcH) * 0.494) - cropSide / 2)
let cropRect = CGRect(x: cropX, y: cropY, width: cropSide, height: cropSide)
let cropped = img.cropping(to: cropRect) ?? img

ctx.draw(cropped, in: iconRect)

// Subtle 1.5px inner glass rim highlight for crisp dock contrast
let insetRect = iconRect.insetBy(dx: 1.0, dy: 1.0)
let rimPath = CGPath(roundedRect: insetRect, cornerWidth: cornerRadius - 1, cornerHeight: cornerRadius - 1, transform: nil)
ctx.addPath(rimPath)
ctx.setStrokeColor(CGColor(red: 1, green: 1, blue: 1, alpha: 0.22))
ctx.setLineWidth(2.0)
ctx.strokePath()
ctx.restoreGState()

guard let outImg = ctx.makeImage() else {
    fputs("Failed to render final CGImage\n", stderr)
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

print("Formatted macOS icon -> \(outputPath)")
