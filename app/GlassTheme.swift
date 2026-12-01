import SwiftUI
import AppKit

// MARK: - 透底窗口背景（折射桌面壁纸与底层窗口）

struct UnderWindowBlurView: NSViewRepresentable {
    func makeNSView(context: Context) -> NSVisualEffectView {
        let view = NSVisualEffectView()
        view.material = .underWindowBackground
        view.blendingMode = .behindWindow
        view.state = .active
        view.isEmphasized = true
        return view
    }

    func updateNSView(_ nsView: NSVisualEffectView, context: Context) {
        nsView.material = .underWindowBackground
        nsView.blendingMode = .behindWindow
        nsView.state = .active
    }
}

// MARK: - 语义色彩映射

enum GlassPalette {
    static func color(for level: CheckLevel) -> Color {
        switch level {
        case .loading: return .secondary
        case .ok: return Color(red: 0.13, green: 0.72, blue: 0.42)
        case .info: return Color(red: 0.16, green: 0.56, blue: 0.96)
        case .warn: return Color(red: 0.92, green: 0.58, blue: 0.08)
        case .danger: return Color(red: 0.91, green: 0.24, blue: 0.26)
        case .neutral: return .secondary
        }
    }

    static func color(for tier: TrustTier) -> Color {
        switch tier {
        case .safe: return Color(red: 0.13, green: 0.72, blue: 0.42)
        case .info: return Color(red: 0.36, green: 0.68, blue: 0.16)
        case .warn: return Color(red: 0.92, green: 0.58, blue: 0.08)
        case .danger: return Color(red: 0.91, green: 0.24, blue: 0.26)
        case .neutral: return .secondary
        }
    }

    static func color(for health: OverallHealth) -> Color {
        switch health {
        case .checking: return Color(red: 0.16, green: 0.56, blue: 0.96)
        case .safe: return Color(red: 0.13, green: 0.72, blue: 0.42)
        case .warning: return Color(red: 0.92, green: 0.58, blue: 0.08)
        case .danger: return Color(red: 0.91, green: 0.24, blue: 0.26)
        case .cliBlocked: return Color(red: 0.95, green: 0.45, blue: 0.12)
        }
    }
}

// MARK: - 自适应 Liquid Glass（macOS 26+ 原生液态玻璃 / macOS 14-15 毛玻璃降级兼容）

struct AdaptiveGlassContainer<Content: View>: View {
    var spacing: CGFloat = 12
    @ViewBuilder var content: () -> Content

    var body: some View {
        #if compiler(>=6.2)
        if #available(macOS 26.0, *) {
            GlassEffectContainer(spacing: spacing) {
                content()
            }
        } else {
            content()
        }
        #else
        content()
        #endif
    }
}

extension View {
    @ViewBuilder
    func adaptiveGlassButton(prominent: Bool = false) -> some View {
        #if compiler(>=6.2)
        if #available(macOS 26.0, *) {
            if prominent {
                self.buttonStyle(.glassProminent)
            } else {
                self.buttonStyle(.glass)
            }
        } else {
            if prominent {
                self.buttonStyle(.borderedProminent)
            } else {
                self.buttonStyle(.bordered)
            }
        }
        #else
        if prominent {
            self.buttonStyle(.borderedProminent)
        } else {
            self.buttonStyle(.bordered)
        }
        #endif
    }
}

struct GlassCard<Content: View>: View {
    var tint: Color?
    var cornerRadius: CGFloat = 18
    var padding: CGFloat = 15
    var equalHeight: Bool = true
    @ViewBuilder var content: () -> Content

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        let inner = VStack(alignment: .leading, spacing: 10) {
            content()
        }
        .padding(padding)
        .frame(
            maxWidth: .infinity,
            maxHeight: equalHeight ? .infinity : nil,
            alignment: .topLeading
        )

        #if compiler(>=6.2)
        if #available(macOS 26.0, *) {
            let glass: Glass = if let tint { .regular.tint(tint) } else { .regular }
            inner
                .glassEffect(glass, in: shape)
                .overlay(
                    shape.strokeBorder(.primary.opacity(0.07), lineWidth: 0.6)
                )
        } else {
            inner
                .background {
                    shape.fill(.ultraThinMaterial)
                    if let tint { shape.fill(tint) }
                }
                .overlay(
                    shape.strokeBorder(.primary.opacity(0.10), lineWidth: 0.7)
                )
        }
        #else
        inner
            .background {
                shape.fill(.ultraThinMaterial)
                if let tint { shape.fill(tint) }
            }
            .overlay(
                shape.strokeBorder(.primary.opacity(0.10), lineWidth: 0.7)
            )
        #endif
    }
}

struct StatusTag: View {
    let text: String
    let level: CheckLevel

    var body: some View {
        let c = GlassPalette.color(for: level)
        Text(text)
            .font(.system(size: 11, weight: .semibold))
            .foregroundStyle(c)
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(c.opacity(0.14), in: Capsule())
            .overlay(Capsule().strokeBorder(c.opacity(0.28), lineWidth: 0.6))
    }
}

struct BoolRiskBadge: View {
    let value: Bool?
    let positiveLabel: String
    let negativeLabel: String

    var body: some View {
        if let value {
            if value {
                StatusTag(text: positiveLabel, level: .danger)
            } else {
                StatusTag(text: negativeLabel, level: .ok)
            }
        } else {
            StatusTag(text: L10n.tr("Unknown", "未知"), level: .neutral)
        }
    }
}

struct SkeletonBar: View {
    var width: CGFloat = 110
    var height: CGFloat = 14
    @State private var pulse = false

    var body: some View {
        RoundedRectangle(cornerRadius: height / 2, style: .continuous)
            .fill(.primary.opacity(pulse ? 0.14 : 0.06))
            .frame(width: width, height: height)
            .onAppear {
                withAnimation(.easeInOut(duration: 0.9).repeatForever(autoreverses: true)) {
                    pulse = true
                }
            }
    }
}

struct CardSectionHeader<Trailing: View>: View {
    let title: String
    let icon: String
    @ViewBuilder var trailing: () -> Trailing

    init(_ title: String, icon: String, @ViewBuilder trailing: @escaping () -> Trailing = { EmptyView() }) {
        self.title = title
        self.icon = icon
        self.trailing = trailing
    }

    var body: some View {
        HStack(spacing: 7) {
            Image(systemName: icon)
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(.secondary)
            Text(title)
                .font(.system(size: 12.5, weight: .semibold))
                .foregroundStyle(.secondary)
            Spacer(minLength: 6)
            trailing()
        }
    }
}

struct MetricRow<Trailing: View>: View {
    let label: String
    @ViewBuilder var trailing: () -> Trailing

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(label)
                .font(.system(size: 12.5))
                .foregroundStyle(.secondary)
            Spacer(minLength: 8)
            trailing()
        }
        .padding(.vertical, 2)
    }
}

// MARK: - 专属 macOS 顶部菜单栏矢量图标渲染器（18x18pt @Retina：盾牌 + >_ 终端提示符 + 状态宝石点）

enum MenuBarIconRenderer {
    static func makeStatusImage(health: OverallHealth) -> NSImage {
        let size = NSSize(width: 18, height: 18)
        let image = NSImage(size: size, flipped: true) { _ in
            guard let cg = NSGraphicsContext.current?.cgContext else { return false }
            cg.setShouldAntialias(true)
            cg.setAllowsAntialiasing(true)

            let glyphColor: NSColor = {
                switch health {
                case .safe, .checking:
                    return NSColor.labelColor.withAlphaComponent(0.92)
                case .warning, .cliBlocked:
                    return NSColor.systemOrange
                case .danger:
                    return NSColor.systemRed
                }
            }()

            let badgeColor: NSColor = {
                switch health {
                case .safe:
                    return NSColor(calibratedRed: 0.15, green: 0.84, blue: 0.46, alpha: 1.0)
                case .checking:
                    return NSColor.systemCyan
                case .warning, .cliBlocked:
                    return NSColor.systemOrange
                case .danger:
                    return NSColor.systemRed
                }
            }()

            // 1. 绘制现代几何盾牌轮廓 + 微透底衬
            let shield = CGMutablePath()
            shield.move(to: CGPoint(x: 9.0, y: 1.6))
            shield.addCurve(
                to: CGPoint(x: 15.2, y: 3.3),
                control1: CGPoint(x: 11.2, y: 2.2),
                control2: CGPoint(x: 13.5, y: 2.8)
            )
            shield.addLine(to: CGPoint(x: 15.2, y: 8.9))
            shield.addCurve(
                to: CGPoint(x: 9.0, y: 16.3),
                control1: CGPoint(x: 15.2, y: 12.5),
                control2: CGPoint(x: 12.2, y: 14.9)
            )
            shield.addCurve(
                to: CGPoint(x: 2.8, y: 8.9),
                control1: CGPoint(x: 5.8, y: 14.9),
                control2: CGPoint(x: 2.8, y: 12.5)
            )
            shield.addLine(to: CGPoint(x: 2.8, y: 3.3))
            shield.addCurve(
                to: CGPoint(x: 9.0, y: 1.6),
                control1: CGPoint(x: 4.5, y: 2.8),
                control2: CGPoint(x: 6.8, y: 2.2)
            )
            shield.closeSubpath()

            cg.saveGState()
            cg.addPath(shield)
            cg.setFillColor(glyphColor.withAlphaComponent(0.11).cgColor)
            cg.fillPath()

            cg.addPath(shield)
            cg.setStrokeColor(glyphColor.cgColor)
            cg.setLineWidth(1.45)
            cg.setLineJoin(.round)
            cg.setLineCap(.round)
            cg.strokePath()

            // 2. 绘制盾牌内部的 Claude Code CLI 终端符号 `>_`
            let prompt = CGMutablePath()
            // `>` 折线
            prompt.move(to: CGPoint(x: 5.6, y: 6.1))
            prompt.addLine(to: CGPoint(x: 8.1, y: 8.25))
            prompt.addLine(to: CGPoint(x: 5.6, y: 10.4))
            // `_` 光标横线
            prompt.move(to: CGPoint(x: 9.1, y: 10.4))
            prompt.addLine(to: CGPoint(x: 12.0, y: 10.4))

            cg.addPath(prompt)
            cg.setStrokeColor(glyphColor.cgColor)
            cg.setLineWidth(1.45)
            cg.setLineCap(.round)
            cg.setLineJoin(.round)
            cg.strokePath()
            cg.restoreGState()

            // 3. 右下角镂空切割环 + 状态宝石圆点
            let dotCenter = CGPoint(x: 14.2, y: 13.8)
            let cutoutRadius: CGFloat = 3.45
            let dotRadius: CGFloat = 2.4

            cg.saveGState()
            cg.setBlendMode(.clear)
            cg.fillEllipse(in: CGRect(
                x: dotCenter.x - cutoutRadius,
                y: dotCenter.y - cutoutRadius,
                width: cutoutRadius * 2,
                height: cutoutRadius * 2
            ))
            cg.restoreGState()

            cg.saveGState()
            cg.setFillColor(badgeColor.cgColor)
            cg.fillEllipse(in: CGRect(
                x: dotCenter.x - dotRadius,
                y: dotCenter.y - dotRadius,
                width: dotRadius * 2,
                height: dotRadius * 2
            ))

            // 断网保护态在橙色圆点中央刻一条清晰的短横杠以区分普通警告
            if health == .cliBlocked {
                cg.setBlendMode(.clear)
                cg.setLineWidth(1.1)
                cg.setLineCap(.round)
                cg.move(to: CGPoint(x: dotCenter.x - 1.15, y: dotCenter.y))
                cg.addLine(to: CGPoint(x: dotCenter.x + 1.15, y: dotCenter.y))
                cg.strokePath()
            }
            cg.restoreGState()

            return true
        }
        image.isTemplate = false
        return image
    }

    /// 生成右键菜单专用的圆角矩形状态徽章（开启=翠绿 / 关闭=中性灰，兼容深浅色、Liquid Glass 与悬停高亮）
    static func makeStatusPillBadge(text: String, isOn: Bool) -> NSImage {
        let font = NSFont.systemFont(ofSize: 10.5, weight: .semibold)
        let textAttrs: [NSAttributedString.Key: Any] = [
            .font: font,
            .foregroundColor: NSColor.white,
        ]
        let textSize = (text as NSString).size(withAttributes: textAttrs)
        let hPad: CGFloat = 6.5
        let width = max(28.0, ceil(textSize.width + hPad * 2.0))
        let height: CGFloat = 17.0
        let size = NSSize(width: width, height: height)

        let image = NSImage(size: size, flipped: false) { rect in
            let pillRect = rect.insetBy(dx: 0.5, dy: 0.5)
            let path = NSBezierPath(roundedRect: pillRect, xRadius: 4.5, yRadius: 4.5)

            let fillColor = isOn
                ? NSColor(calibratedRed: 0.14, green: 0.72, blue: 0.42, alpha: 0.92)
                : NSColor(calibratedWhite: 0.48, alpha: 0.55)
            let borderColor = isOn
                ? NSColor(calibratedRed: 0.10, green: 0.58, blue: 0.33, alpha: 0.45)
                : NSColor(calibratedWhite: 0.40, alpha: 0.35)

            fillColor.setFill()
            path.fill()

            borderColor.setStroke()
            path.lineWidth = 0.6
            path.stroke()

            let drawPoint = NSPoint(
                x: (rect.width - textSize.width) / 2.0,
                y: (rect.height - textSize.height) / 2.0 + 0.5
            )
            (text as NSString).draw(at: drawPoint, withAttributes: textAttrs)
            return true
        }
        image.isTemplate = false
        return image
    }

    static func makeSentinelMenuAttributedTitle(label: String, badgeText: String, isOn: Bool) -> NSAttributedString {
        let menuFont = NSFont.menuFont(ofSize: 0)
        let badgeImage = makeStatusPillBadge(text: badgeText, isOn: isOn)
        let attachment = NSTextAttachment()
        attachment.image = badgeImage
        let yOffset = floor((menuFont.capHeight - badgeImage.size.height) / 2.0)
        attachment.bounds = CGRect(x: 0, y: yOffset, width: badgeImage.size.width, height: badgeImage.size.height)

        let result = NSMutableAttributedString(
            string: "\(label)  ",
            attributes: [.font: menuFont]
        )
        result.append(NSAttributedString(attachment: attachment))
        return result
    }
}

// MARK: - 应用主图标直读加载器（避开 LSUIElement 无 Dock 模式下 LaunchServices 缓存缺失导致左上角空白）

@MainActor
enum AppIconLoader {
    static let image: NSImage = load()

    private static func load(sourceFile: String = #filePath) -> NSImage {
        var candidates: [URL] = []
        if let res = Bundle.main.resourceURL {
            candidates.append(res.appendingPathComponent("AppIcon.png"))
            candidates.append(res.appendingPathComponent("AppIcon.icns"))
        }
        if let exec = Bundle.main.executableURL {
            let resDir = exec.deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("Resources")
            candidates.append(resDir.appendingPathComponent("AppIcon.png"))
            candidates.append(resDir.appendingPathComponent("AppIcon.icns"))
        }
        let devAsset = URL(fileURLWithPath: sourceFile)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("assets/icon-2048.png")
        candidates.append(devAsset)

        for url in candidates where FileManager.default.isReadableFile(atPath: url.path) {
            if let img = NSImage(contentsOf: url), img.isValid {
                return img
            }
        }
        return NSApp.applicationIconImage
    }
}
