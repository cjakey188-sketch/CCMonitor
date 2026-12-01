import AppKit
import CoreGraphics

// 将全画幅图标原画裁剪为标准 macOS Tahoe 圆角超椭圆（Squircle 824/1024 留白比例 + 玻璃高光边 + 柔和投影），输出 2048x2048 透明底 PNG。
let args = CommandLine.arguments
guard args.count >= 3 else {
    fputs("Usage: make-app-icon.swift <input-image> <output-png>\n", stderr)
    exit(1)
}

let inputURL = URL(fileURLWithPath: args[1])
let outputURL = URL(fileURLWithPath: args[2])

guard let srcImage = NSImage(contentsOf: inputURL),
      let srcCG = srcImage.cgImage(forProposedRect: nil, context: nil, hints: nil) else {
    fputs("Failed to load source image: \(inputURL.path)\n", stderr)
    exit(1)
}

let canvasPx = 2048
let colorSpace = CGColorSpaceCreateDeviceRGB()
guard let ctx = CGContext(
    data: nil,
    width: canvasPx,
    height: canvasPx,
    bitsPerComponent: 8,
    bytesPerRow: 0,
    space: colorSpace,
    bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
) else {
    fputs("Failed to create CGContext\n", stderr)
    exit(1)
}

ctx.interpolationQuality = .high
ctx.setShouldAntialias(true)

// Apple HIG macOS Icon Grid: 824pt body inside 1024pt canvas -> 1648px inside 2048px, margin 200px, corner radius ~370px
let margin: CGFloat = 200
let bodySize: CGFloat = CGFloat(canvasPx) - margin * 2 // 1648
let bodyRect = CGRect(x: margin, y: margin, width: bodySize, height: bodySize)
let radius: CGFloat = 372
let squirclePath = CGPath(roundedRect: bodyRect, cornerWidth: radius, cornerHeight: radius, transform: nil)

// 1. 绘制柔和苹果图标底部投影
ctx.saveGState()
ctx.setShadow(
    offset: CGSize(width: 0, height: -26),
    blur: 54,
    color: CGColor(red: 0, green: 0, blue: 0, alpha: 0.42)
)
ctx.setFillColor(CGColor(red: 0.05, green: 0.07, blue: 0.12, alpha: 1.0))
ctx.addPath(squirclePath)
ctx.fillPath()
ctx.restoreGState()

// 2. 裁剪超椭圆并绘制居中全画幅原图（微放大 1.04 消除原图边缘暗角）
ctx.saveGState()
ctx.addPath(squirclePath)
ctx.clip()

let inset: CGFloat = -bodySize * 0.025
let drawRect = bodyRect.insetBy(dx: inset, dy: inset)
ctx.draw(srcCG, in: drawRect)

// 3. 叠加液态玻璃顶部微高光折射层与内发光边线
if let sheenGrad = CGGradient(
    colorsSpace: colorSpace,
    colors: [
        CGColor(red: 1, green: 1, blue: 1, alpha: 0.16),
        CGColor(red: 1, green: 1, blue: 1, alpha: 0.02),
        CGColor(red: 1, green: 1, blue: 1, alpha: 0.0),
    ] as CFArray,
    locations: [0.0, 0.35, 1.0]
) {
    ctx.drawLinearGradient(
        sheenGrad,
        start: CGPoint(x: bodyRect.midX, y: bodyRect.maxY),
        end: CGPoint(x: bodyRect.midX, y: bodyRect.minY),
        options: []
    )
}

let innerStrokeRect = bodyRect.insetBy(dx: 3, dy: 3)
let innerPath = CGPath(roundedRect: innerStrokeRect, cornerWidth: radius - 3, cornerHeight: radius - 3, transform: nil)
ctx.addPath(innerPath)
ctx.setLineWidth(6)
ctx.setStrokeColor(CGColor(red: 1, green: 1, blue: 1, alpha: 0.22))
ctx.strokePath()
ctx.restoreGState()

guard let outCG = ctx.makeImage() else {
    fputs("Failed to render output CGImage\n", stderr)
    exit(1)
}

let rep = NSBitmapImageRep(cgImage: outCG)
guard let pngData = rep.representation(using: .png, properties: [:]) else {
    fputs("Failed to encode PNG\n", stderr)
    exit(1)
}

try FileManager.default.createDirectory(at: outputURL.deletingLastPathComponent(), withIntermediateDirectories: true)
try pngData.write(to: outputURL, options: .atomic)
print("Generated \(outputURL.path) (\(canvasPx)x\(canvasPx))")
