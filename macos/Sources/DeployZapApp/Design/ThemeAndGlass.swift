import SwiftUI
import AppKit
import Carbon
import CoreImage
import CoreImage.CIFilterBuiltins
import DeployZapCore

/// Typography scale (`19 brand / 22 / 16 / 14 / 13 / 12 / 11 pt`) for Pure Tahoe Glass v2.
public enum DZFont {
    public static let pageTitle: Font = .system(size: 22, weight: .bold)
    public static let brandTitle: Font = .system(size: 19, weight: .bold)
    public static let heroTitle: Font = .system(size: 16, weight: .bold)
    public static let heroMono: Font = .system(size: 16, weight: .bold, design: .monospaced)
    public static let cardTitle: Font = .system(size: 14, weight: .semibold)

    public static let body: Font = .system(size: 13, weight: .regular)
    public static let bodyMedium: Font = .system(size: 13, weight: .medium)
    public static let bodySemibold: Font = .system(size: 13, weight: .semibold)
    public static let inputMono: Font = .system(size: 13, weight: .regular, design: .monospaced)
    public static let valueMono: Font = .system(size: 13, weight: .semibold, design: .monospaced)

    public static let fieldLabel: Font = .system(size: 12, weight: .medium)
    public static let caption: Font = .system(size: 12, weight: .regular)
    public static let captionMedium: Font = .system(size: 12, weight: .medium)
    public static let control: Font = .system(size: 12, weight: .medium)
    public static let controlSemibold: Font = .system(size: 12, weight: .semibold)
    public static let metaMono: Font = .system(size: 12, weight: .regular, design: .monospaced)
    public static let metaMonoMedium: Font = .system(size: 12, weight: .medium, design: .monospaced)
    public static let metaMonoBold: Font = .system(size: 12, weight: .bold, design: .monospaced)

    public static let sectionLabel: Font = .system(size: 11, weight: .semibold)
    public static let badge: Font = .system(size: 11, weight: .medium)
    public static let badgeMono: Font = .system(size: 11, weight: .medium, design: .monospaced)
    public static let micro: Font = .system(size: 11, weight: .medium)
    public static let microSemibold: Font = .system(size: 11, weight: .semibold)
    public static let microMono: Font = .system(size: 11, weight: .regular, design: .monospaced)
    public static let microMonoMedium: Font = .system(size: 11, weight: .medium, design: .monospaced)
    public static let microMonoSemibold: Font = .system(size: 11, weight: .semibold, design: .monospaced)
    public static let microMonoBold: Font = .system(size: 11, weight: .bold, design: .monospaced)
}

public enum DZTheme {
    // Pure Tahoe Glass (Apple macOS 27 Liquid Glass) adaptive Light/Dark palette
    public static func accent(for scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.251, green: 0.612, blue: 1.000) // #409CFF
            : Color(red: 0.000, green: 0.478, blue: 1.000) // #007AFF
    }

    public static func accentSecondary(for scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.369, green: 0.361, blue: 0.902) // #5E5CE6
            : Color(red: 0.345, green: 0.337, blue: 0.839) // #5856D6
    }

    public static func accentGradient(
        for scheme: ColorScheme,
        contrast: ColorSchemeContrast = .standard
    ) -> LinearGradient {
        let colors: [Color]
        if contrast == .increased {
            colors = [
                Color(red: 0.000, green: 0.373, blue: 0.800), // #005FCC (>= 5.7:1 with white)
                Color(red: 0.263, green: 0.220, blue: 0.792)  // #4338CA
            ]
        } else if scheme == .dark {
            colors = [
                Color(red: 0.169, green: 0.498, blue: 1.000), // #2B7FFF
                accentSecondary(for: scheme)
            ]
        } else {
            colors = [accent(for: scheme), accentSecondary(for: scheme)]
        }
        return LinearGradient(
            colors: colors,
            startPoint: .topLeading,
            endPoint: .bottomTrailing
        )
    }

    public static func canvasBackground(for scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.071, green: 0.082, blue: 0.122) // #12151F
            : Color(red: 0.933, green: 0.949, blue: 0.976) // #EEF2F9
    }

    public static func cardBackground(for scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.118, green: 0.141, blue: 0.196).opacity(0.68)
            : Color.white.opacity(0.86)
    }

    public static func subtleCardBackground(for scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color.white.opacity(0.052)
            : Color(red: 0.059, green: 0.090, blue: 0.165).opacity(0.048)
    }

    public static func inputSurfaceBackground(for scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.047, green: 0.063, blue: 0.102).opacity(0.72)
            : Color.white.opacity(0.94)
    }

    public static func border(for scheme: ColorScheme) -> Color {
        scheme == .dark ? Color.white.opacity(0.11) : Color.black.opacity(0.095)
    }

    public static func strongBorder(for scheme: ColorScheme) -> Color {
        scheme == .dark ? Color.white.opacity(0.21) : Color.black.opacity(0.18)
    }

    public static func specularHighlight(for scheme: ColorScheme) -> LinearGradient {
        LinearGradient(
            colors: [
                Color.white.opacity(scheme == .dark ? 0.17 : 0.85),
                Color.white.opacity(scheme == .dark ? 0.04 : 0.20),
                Color.clear
            ],
            startPoint: .topLeading,
            endPoint: .bottomTrailing
        )
    }

    public static func okColor(for scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.188, green: 0.820, blue: 0.345) // #30D158
            : Color(red: 0.141, green: 0.541, blue: 0.239) // #248A3D
    }

    public static func warnColor(for scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 1.000, green: 0.839, blue: 0.039) // #FFD60A
            : Color(red: 0.698, green: 0.314, blue: 0.000) // #B25000
    }

    public static func errColor(for scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 1.000, green: 0.271, blue: 0.227) // #FF453A
            : Color(red: 0.843, green: 0.000, blue: 0.082) // #D70015
    }

    public static func terminalBackground(for scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.035, green: 0.047, blue: 0.078) // #090C14
            : Color(red: 0.059, green: 0.090, blue: 0.165) // #0F172A
    }
}

/// Soft ambient backdrop behind Liquid Glass surfaces so refraction reads naturally in Dark & Light modes.
public struct DZAmbientCanvasBackground: View {
    @Environment(\.colorScheme) private var scheme

    public init() {}

    public var body: some View {
        ZStack {
            DZTheme.canvasBackground(for: scheme)

            RadialGradient(
                colors: [
                    DZTheme.accent(for: scheme).opacity(scheme == .dark ? 0.13 : 0.09),
                    .clear
                ],
                center: UnitPoint(x: 0.14, y: 0.08),
                startRadius: 20,
                endRadius: 520
            )

            RadialGradient(
                colors: [
                    DZTheme.accentSecondary(for: scheme).opacity(scheme == .dark ? 0.10 : 0.07),
                    .clear
                ],
                center: UnitPoint(x: 0.88, y: 0.90),
                startRadius: 20,
                endRadius: 480
            )
        }
        .ignoresSafeArea()
    }
}

@MainActor
private enum DZAppIconAsset {
    static let image: NSImage? = {
        if let iconURL = Bundle.main.url(forResource: "AppIcon", withExtension: "icns"),
           let img = NSImage(contentsOf: iconURL) {
            return img
        }
        if Bundle.main.bundleURL.pathExtension == "app" {
            return NSApplication.shared.applicationIconImage
        }
        return nil
    }()
}

public struct DZBrandMark: View {
    @Environment(\.colorScheme) private var scheme
    public let size: CGFloat

    public init(size: CGFloat = 40) {
        self.size = size
    }

    public var body: some View {
        Group {
            if let icon = DZAppIconAsset.image {
                Image(nsImage: icon)
                    .resizable()
                    .interpolation(.high)
                    .antialiased(true)
                    .aspectRatio(contentMode: .fit)
            } else {
                ZStack {
                    RoundedRectangle(cornerRadius: size * 0.30, style: .continuous)
                        .fill(DZTheme.accentGradient(for: scheme))
                        .overlay(
                            RoundedRectangle(cornerRadius: size * 0.30, style: .continuous)
                                .strokeBorder(Color.white.opacity(0.28), lineWidth: 0.75)
                        )
                        .shadow(color: DZTheme.accent(for: scheme).opacity(0.36), radius: size * 0.24, y: size * 0.10)
                    ZStack {
                        Image(systemName: "shield.fill")
                            .font(.system(size: size * 0.56, weight: .semibold))
                            .foregroundStyle(.white.opacity(0.24))
                        Image(systemName: "bolt.fill")
                            .font(.system(size: size * 0.44, weight: .bold))
                            .foregroundStyle(.white)
                    }
                }
            }
        }
        .frame(width: size, height: size)
    }
}

public struct DZCard<Content: View>: View {
    @Environment(\.colorScheme) private var scheme
    private let padding: CGFloat
    private let content: Content

    public init(padding: CGFloat = 16, @ViewBuilder content: () -> Content) {
        self.padding = padding
        self.content = content()
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: 18, style: .continuous)
        content
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background {
                shape
                    .fill(DZTheme.cardBackground(for: scheme))
                    .overlay(shape.strokeBorder(DZTheme.border(for: scheme), lineWidth: 1))
                    .overlay(shape.strokeBorder(DZTheme.specularHighlight(for: scheme), lineWidth: 0.8))
                    .shadow(
                        color: scheme == .dark ? .black.opacity(0.24) : .black.opacity(0.05),
                        radius: 14,
                        y: 4
                    )
            }
    }
}

public struct DZSubtleCard<Content: View>: View {
    @Environment(\.colorScheme) private var scheme
    private let padding: CGFloat
    private let content: Content

    public init(padding: CGFloat = 12, @ViewBuilder content: () -> Content) {
        self.padding = padding
        self.content = content()
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)
        content
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background {
                shape
                    .fill(DZTheme.subtleCardBackground(for: scheme))
                    .overlay(shape.strokeBorder(DZTheme.border(for: scheme), lineWidth: 1))
            }
    }
}

public struct DZStatusBanner<Content: View>: View {
    @Environment(\.colorScheme) private var scheme
    public let tone: DZBadgeTone
    private let content: Content

    public init(tone: DZBadgeTone = .neutral, @ViewBuilder content: () -> Content) {
        self.tone = tone
        self.content = content()
    }

    private var tint: Color {
        switch tone {
        case .accent: return DZTheme.accent(for: scheme)
        case .ok: return DZTheme.okColor(for: scheme)
        case .warning: return DZTheme.warnColor(for: scheme)
        case .error: return DZTheme.errColor(for: scheme)
        case .neutral: return .secondary
        }
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)
        let fill: Color = tone == .neutral
            ? DZTheme.subtleCardBackground(for: scheme)
            : tint.opacity(scheme == .dark ? 0.12 : 0.08)
        let stroke: Color = tone == .neutral
            ? DZTheme.border(for: scheme)
            : tint.opacity(0.32)

        content
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background {
                shape
                    .fill(fill)
                    .overlay(shape.strokeBorder(stroke, lineWidth: 1))
            }
    }
}

public struct DZIconTile: View {
    @Environment(\.colorScheme) private var scheme
    public let size: CGFloat
    public let cornerRadius: CGFloat
    public let icon: String
    public let iconSize: CGFloat
    public let tint: Color
    public let bordered: Bool

    public init(
        size: CGFloat = 30,
        cornerRadius: CGFloat = 8,
        icon: String,
        iconSize: CGFloat = 13,
        tint: Color,
        bordered: Bool = false
    ) {
        self.size = size
        self.cornerRadius = cornerRadius
        self.icon = icon
        self.iconSize = iconSize
        self.tint = tint
        self.bordered = bordered
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        ZStack {
            shape
                .fill(tint.opacity(scheme == .dark ? 0.18 : 0.12))
                .overlay {
                    if bordered {
                        shape.strokeBorder(tint.opacity(0.34), lineWidth: 1)
                    }
                }
            Image(systemName: icon)
                .font(.system(size: iconSize, weight: .semibold))
                .foregroundStyle(tint)
        }
        .frame(width: size, height: size)
    }
}

/// Wrapping flow layout shared across status/artifact/policy badges.
public struct DZFlowLayout: Layout {
    public let horizontalSpacing: CGFloat
    public let verticalSpacing: CGFloat

    public init(horizontalSpacing: CGFloat = 6, verticalSpacing: CGFloat = 6) {
        self.horizontalSpacing = horizontalSpacing
        self.verticalSpacing = verticalSpacing
    }

    public func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let maxWidth = proposal.width ?? .infinity
        var currentX: CGFloat = 0
        var currentY: CGFloat = 0
        var lineHeight: CGFloat = 0
        var usedWidth: CGFloat = 0

        for subview in subviews {
            let size = subview.sizeThatFits(.unspecified)
            if currentX > 0 && currentX + size.width > maxWidth {
                currentX = 0
                currentY += lineHeight + verticalSpacing
                lineHeight = 0
            }
            usedWidth = max(usedWidth, currentX + size.width)
            currentX += size.width + horizontalSpacing
            lineHeight = max(lineHeight, size.height)
        }

        return CGSize(
            width: proposal.width ?? usedWidth,
            height: currentY + lineHeight
        )
    }

    public func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var currentX = bounds.minX
        var currentY = bounds.minY
        var lineHeight: CGFloat = 0

        for subview in subviews {
            let size = subview.sizeThatFits(.unspecified)
            if currentX > bounds.minX && currentX + size.width > bounds.maxX {
                currentX = bounds.minX
                currentY += lineHeight + verticalSpacing
                lineHeight = 0
            }
            subview.place(
                at: CGPoint(x: currentX, y: currentY),
                anchor: .topLeading,
                proposal: ProposedViewSize(size)
            )
            currentX += size.width + horizontalSpacing
            lineHeight = max(lineHeight, size.height)
        }
    }
}

public enum DZBadgeTone {
    case accent
    case ok
    case warning
    case error
    case neutral
}

public struct DZBadge: View {
    @Environment(\.colorScheme) private var scheme
    public let text: String
    public let icon: String?
    public let tone: DZBadgeTone
    public let monospaced: Bool
    public let lineLimit: Int
    public let fixedWidth: CGFloat?

    public init(
        _ text: String,
        icon: String? = nil,
        tone: DZBadgeTone = .neutral,
        monospaced: Bool = false,
        lineLimit: Int = 1,
        fixedWidth: CGFloat? = nil
    ) {
        self.text = text
        self.icon = icon
        self.tone = tone
        self.monospaced = monospaced
        self.lineLimit = lineLimit
        self.fixedWidth = fixedWidth
    }

    private var foreground: Color {
        switch tone {
        case .accent: return DZTheme.accent(for: scheme)
        case .ok: return DZTheme.okColor(for: scheme)
        case .warning: return DZTheme.warnColor(for: scheme)
        case .error: return DZTheme.errColor(for: scheme)
        case .neutral: return .secondary
        }
    }

    private var background: Color {
        switch tone {
        case .accent: return DZTheme.accent(for: scheme).opacity(scheme == .dark ? 0.16 : 0.10)
        case .ok: return DZTheme.okColor(for: scheme).opacity(scheme == .dark ? 0.16 : 0.10)
        case .warning: return DZTheme.warnColor(for: scheme).opacity(scheme == .dark ? 0.16 : 0.11)
        case .error: return DZTheme.errColor(for: scheme).opacity(scheme == .dark ? 0.16 : 0.10)
        case .neutral: return DZTheme.subtleCardBackground(for: scheme)
        }
    }

    public var body: some View {
        HStack(spacing: 5) {
            if let icon {
                Image(systemName: icon)
                    .font(.system(size: 11, weight: .semibold))
            }
            Text(verbatim: text)
                .font(monospaced ? DZFont.badgeMono : DZFont.badge)
                .lineLimit(lineLimit)
        }
        .foregroundStyle(foreground)
        .padding(.horizontal, fixedWidth == nil ? 10 : 8)
        .padding(.vertical, 4)
        .frame(width: fixedWidth, alignment: .center)
        .background(
            Capsule(style: .continuous)
                .fill(background)
                .overlay(
                    Capsule(style: .continuous)
                        .strokeBorder(foreground.opacity(tone == .neutral ? 0.16 : 0.30), lineWidth: 1)
                )
        )
    }
}

public struct DZSectionLabel: View {
    public let text: String
    public init(_ text: String) { self.text = text }

    public var body: some View {
        Text(text.uppercased())
            .font(DZFont.sectionLabel)
            .tracking(0.55)
            .foregroundStyle(.secondary)
    }
}

/// Primary Liquid Glass capsule button (`minHeight: 30`, Apple macOS 27 prominent style).
public struct DZPrimaryButtonStyle: ButtonStyle {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.isEnabled) private var isEnabled

    public init() {}

    public func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(DZFont.controlSemibold)
            .foregroundStyle(.white)
            .padding(.horizontal, 16)
            .frame(minHeight: 30)
            .background {
                Capsule(style: .continuous)
                    .fill(DZTheme.accentGradient(for: scheme, contrast: contrast))
                    .overlay(
                        Capsule(style: .continuous)
                            .strokeBorder(Color.white.opacity(0.28), lineWidth: 0.75)
                    )
                    .opacity(isEnabled ? (configuration.isPressed ? 0.84 : 1.0) : 0.40)
            }
            .shadow(
                color: isEnabled ? DZTheme.accent(for: scheme).opacity(0.32) : .clear,
                radius: 10,
                y: 4
            )
            .scaleEffect(configuration.isPressed ? 0.98 : 1.0)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.12), value: configuration.isPressed)
    }
}

/// Secondary Liquid Glass capsule button (native `.glassEffect(.regular.interactive(), in: Capsule())`).
public struct DZSecondaryButtonStyle: ButtonStyle {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.isEnabled) private var isEnabled
    public let compact: Bool

    public init(compact: Bool = false) {
        self.compact = compact
    }

    public func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(DZFont.control)
            .foregroundStyle(isEnabled ? Color.primary : Color.secondary)
            .padding(.horizontal, compact ? 11 : 13)
            .frame(minHeight: compact ? 26 : 30)
            .glassEffect(.regular.interactive(), in: Capsule(style: .continuous))
            .opacity(isEnabled ? (configuration.isPressed ? 0.76 : 1.0) : 0.50)
            .scaleEffect(configuration.isPressed ? 0.98 : 1.0)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.12), value: configuration.isPressed)
    }
}

/// Square Liquid Glass icon button (`30×30` regular or `26×26` compact) for eye, copy, and row delete actions.
public struct DZIconButtonStyle: ButtonStyle {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.isEnabled) private var isEnabled
    public let compact: Bool

    public init(compact: Bool = false) {
        self.compact = compact
    }

    public func makeBody(configuration: Configuration) -> some View {
        let side: CGFloat = compact ? 26 : 30
        configuration.label
            .font(.system(size: 12, weight: .medium))
            .foregroundStyle(isEnabled ? Color.primary : Color.secondary)
            .frame(width: side, height: side)
            .glassEffect(.regular.interactive(), in: Circle())
            .opacity(isEnabled ? (configuration.isPressed ? 0.76 : 1.0) : 0.45)
            .scaleEffect(configuration.isPressed ? 0.96 : 1.0)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.12), value: configuration.isPressed)
    }
}

/// Tinted Liquid Glass capsule button for secondary accent or destructive inline actions
/// so they never visually compete with the screen's single Primary CTA.
public struct DZTintedButtonStyle: ButtonStyle {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.isEnabled) private var isEnabled
    public let compact: Bool
    public let tone: DZBadgeTone

    public init(compact: Bool = false, tone: DZBadgeTone = .accent) {
        self.compact = compact
        self.tone = tone
    }

    private var tintColor: Color {
        switch tone {
        case .accent: return DZTheme.accent(for: scheme)
        case .error: return DZTheme.errColor(for: scheme)
        case .ok: return DZTheme.okColor(for: scheme)
        case .warning: return DZTheme.warnColor(for: scheme)
        case .neutral: return .primary
        }
    }

    public func makeBody(configuration: Configuration) -> some View {
        let tint = tintColor
        configuration.label
            .font(DZFont.controlSemibold)
            .foregroundStyle(isEnabled ? tint : Color.secondary)
            .padding(.horizontal, compact ? 11 : 13)
            .frame(minHeight: compact ? 26 : 30)
            .glassEffect(
                .regular.tint(tint.opacity(scheme == .dark ? 0.22 : 0.14)).interactive(),
                in: Capsule(style: .continuous)
            )
            .opacity(isEnabled ? (configuration.isPressed ? 0.78 : 1.0) : 0.50)
            .scaleEffect(configuration.isPressed ? 0.98 : 1.0)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.12), value: configuration.isPressed)
    }
}

/// Full-width equal-segment Pure Tahoe Glass segmented control (`height: 30`) replacing left-packed AppKit segments.
public struct DZSegmentedControl<Option: Hashable & Identifiable>: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    public let options: [Option]
    @Binding public var selection: Option
    private let titleBuilder: (Option) -> String

    public init(
        options: [Option],
        selection: Binding<Option>,
        title: @escaping (Option) -> String
    ) {
        self.options = options
        self._selection = selection
        self.titleBuilder = title
    }

    public var body: some View {
        HStack(spacing: 2) {
            ForEach(options) { option in
                let isSelected = option == selection
                Button {
                    withAnimation(reduceMotion ? nil : .spring(duration: 0.22)) {
                        selection = option
                    }
                } label: {
                    Text(titleBuilder(option))
                        .font(isSelected ? DZFont.controlSemibold : DZFont.control)
                        .foregroundStyle(isSelected ? Color.primary : Color.secondary)
                        .lineLimit(1)
                        .minimumScaleFactor(0.9)
                        .padding(.horizontal, 8)
                        .frame(maxWidth: .infinity)
                        .frame(height: 24)
                        .contentShape(Capsule(style: .continuous))
                        .background {
                            if isSelected {
                                Capsule(style: .continuous)
                                    .fill(scheme == .dark ? Color.white.opacity(0.19) : Color.white.opacity(0.96))
                                    .overlay(
                                        Capsule(style: .continuous)
                                            .strokeBorder(Color.white.opacity(scheme == .dark ? 0.24 : 0.90), lineWidth: 0.75)
                                    )
                                    .shadow(color: .black.opacity(scheme == .dark ? 0.25 : 0.08), radius: 3, y: 1)
                            }
                        }
                }
                .buttonStyle(.plain)
            }
        }
        .padding(3)
        .frame(height: 30)
        .background(
            Capsule(style: .continuous)
                .fill(scheme == .dark ? Color.white.opacity(0.07) : Color.black.opacity(0.055))
                .overlay(
                    Capsule(style: .continuous)
                        .strokeBorder(DZTheme.border(for: scheme), lineWidth: 0.8)
                )
        )
    }
}

/// Matching `height: 30` stepper box aligned visually with macOS `.roundedBorder` text inputs.
public struct DZStepperField: View {
    @Environment(\.colorScheme) private var scheme
    @Binding public var value: Int
    public let range: ClosedRange<Int>

    public init(value: Binding<Int>, range: ClosedRange<Int>) {
        self._value = value
        self.range = range
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: 7, style: .continuous)
        HStack(spacing: 6) {
            Text(verbatim: "\(value)")
                .font(DZFont.valueMono)
                .foregroundStyle(.primary)

            Spacer(minLength: 4)

            HStack(spacing: 1) {
                Button {
                    if value > range.lowerBound { value -= 1 }
                } label: {
                    Image(systemName: "minus")
                        .font(.system(size: 11, weight: .semibold))
                        .frame(width: 22, height: 22)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .disabled(value <= range.lowerBound)
                .opacity(value <= range.lowerBound ? 0.35 : 0.85)

                Divider()
                    .frame(height: 14)
                    .overlay(DZTheme.border(for: scheme))

                Button {
                    if value < range.upperBound { value += 1 }
                } label: {
                    Image(systemName: "plus")
                        .font(.system(size: 11, weight: .semibold))
                        .frame(width: 22, height: 22)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .disabled(value >= range.upperBound)
                .opacity(value >= range.upperBound ? 0.35 : 0.85)
            }
            .background(
                RoundedRectangle(cornerRadius: 5, style: .continuous)
                    .fill(DZTheme.subtleCardBackground(for: scheme))
                    .overlay(
                        RoundedRectangle(cornerRadius: 5, style: .continuous)
                            .strokeBorder(DZTheme.border(for: scheme), lineWidth: 0.8)
                    )
            )
        }
        .padding(.leading, 10)
        .padding(.trailing, 4)
        .frame(height: 30)
        .background(
            shape
                .fill(DZTheme.inputSurfaceBackground(for: scheme))
                .overlay(shape.strokeBorder(DZTheme.strongBorder(for: scheme), lineWidth: 0.8))
        )
    }
}

/// macOS 27 Liquid Glass capsule segmented pill control for sidebar Theme & Language switchers.
public struct DZGlassPillSegmentedControl<Option: Hashable & Identifiable, LabelContent: View>: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    public let options: [Option]
    @Binding public var selection: Option
    private let labelBuilder: (Option, Bool) -> LabelContent

    public init(
        options: [Option],
        selection: Binding<Option>,
        @ViewBuilder label: @escaping (Option, Bool) -> LabelContent
    ) {
        self.options = options
        self._selection = selection
        self.labelBuilder = label
    }

    public var body: some View {
        HStack(spacing: 2) {
            ForEach(options) { option in
                let isSelected = option == selection
                Button {
                    withAnimation(reduceMotion ? nil : .spring(duration: 0.22)) {
                        selection = option
                    }
                } label: {
                    labelBuilder(option, isSelected)
                        .frame(maxWidth: .infinity)
                        .frame(height: 24)
                        .contentShape(Capsule(style: .continuous))
                        .background {
                            if isSelected {
                                Capsule(style: .continuous)
                                    .fill(scheme == .dark ? Color.white.opacity(0.19) : Color.white.opacity(0.96))
                                    .overlay(
                                        Capsule(style: .continuous)
                                            .strokeBorder(Color.white.opacity(scheme == .dark ? 0.24 : 0.90), lineWidth: 0.75)
                                    )
                                    .shadow(color: .black.opacity(scheme == .dark ? 0.25 : 0.08), radius: 3, y: 1)
                            }
                        }
                }
                .buttonStyle(.plain)
            }
        }
        .padding(3)
        .frame(height: 30)
        .background(
            Capsule(style: .continuous)
                .fill(scheme == .dark ? Color.white.opacity(0.07) : Color.black.opacity(0.055))
                .overlay(
                    Capsule(style: .continuous)
                        .strokeBorder(DZTheme.border(for: scheme), lineWidth: 0.8)
                )
        )
    }
}

/// Subtle footnote callout aligned with the 16pt card inner text spine.
public struct DZFootnoteNote: View {
    public let icon: String
    public let text: String

    public init(icon: String, text: String) {
        self.icon = icon
        self.text = text
    }

    public var body: some View {
        HStack(alignment: .top, spacing: 7) {
            Image(systemName: icon)
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(.secondary)
                .padding(.top, 1)
            Text(text)
                .font(DZFont.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.horizontal, 16)
        .padding(.top, 2)
    }
}

/// Shared card header with title, subtitle, and unified `.small` macOS switch.
public struct DZToggleCardHeader: View {
    public let title: String
    public let subtitle: String
    @Binding public var isOn: Bool
    public var isDisabled: Bool

    public init(title: String, subtitle: String, isOn: Binding<Bool>, isDisabled: Bool = false) {
        self.title = title
        self.subtitle = subtitle
        self._isOn = isOn
        self.isDisabled = isDisabled
    }

    public var body: some View {
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                Text(title)
                    .font(DZFont.cardTitle)
                Text(subtitle)
                    .font(DZFont.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Spacer(minLength: 12)

            Toggle(title, isOn: $isOn)
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(.small)
                .disabled(isDisabled)
        }
    }
}

/// Shared right-aligned macOS Settings toggle row used in Steps 3 & 4.
public struct DZToggleRow: View {
    public let title: String
    @Binding public var isOn: Bool

    public init(title: String, isOn: Binding<Bool>) {
        self.title = title
        self._isOn = isOn
    }

    public var body: some View {
        HStack(alignment: .center, spacing: 12) {
            Text(title)
                .font(DZFont.bodyMedium)
                .foregroundStyle(.primary)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 12)
            Toggle(title, isOn: $isOn)
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(.small)
        }
    }
}

public struct DZMiniLogLine: Identifiable, Equatable, Sendable {
    public let id: UUID
    public let text: String

    public init(_ text: String, id: UUID = UUID()) {
        self.id = id
        self.text = text
    }
}

/// Shared compact terminal output box used for clean VPS system updates and server cleanup on Step 1.
public struct DZMiniLogView: View {
    @Environment(\.colorScheme) private var scheme
    public let lines: [DZMiniLogLine]

    public init(lines: [DZMiniLogLine]) {
        self.lines = lines
    }

    public var body: some View {
        ScrollViewReader { proxy in
            ScrollView {
                VStack(alignment: .leading, spacing: 2) {
                    ForEach(Array(lines.suffix(40))) { entry in
                        Text(entry.text)
                            .font(DZFont.badgeMono)
                            .foregroundStyle(Color.white.opacity(0.84))
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .id(entry.id)
                    }
                }
                .padding(8)
            }
            .frame(maxHeight: 96)
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(DZTheme.terminalBackground(for: scheme))
            )
            .onChange(of: lines.last?.id) { _, lastID in
                if let lastID {
                    proxy.scrollTo(lastID, anchor: .bottom)
                }
            }
        }
    }
}

public enum QRCodeGenerator {
    /// Loads a downloaded QR PNG from disk, falling back to native CoreImage QR generation from string content.
    public static func loadOrGenerate(imagePath: String?, fallbackContent: String?) -> NSImage? {
        if let imagePath, let img = NSImage(contentsOfFile: imagePath) {
            return img
        }
        guard let fallbackContent, !fallbackContent.isEmpty else { return nil }
        let context = CIContext()
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(fallbackContent.utf8)
        filter.correctionLevel = "M"
        guard let outputImage = filter.outputImage else { return nil }
        let scaled = outputImage.transformed(by: CGAffineTransform(scaleX: 8, y: 8))
        guard let cgImage = context.createCGImage(scaled, from: scaled.extent) else { return nil }
        return NSImage(cgImage: cgImage, size: NSSize(width: 240, height: 240))
    }
}

@MainActor
public enum ASCIIKeyboardEnforcer {
    /// Switches the active macOS keyboard layout to an ASCII-capable (English) layout if currently non-ASCII (e.g. Russian).
    public static func enforceASCIIInputSource() {
        if let current = TISCopyCurrentKeyboardInputSource()?.takeRetainedValue(),
           let prop = TISGetInputSourceProperty(current, kTISPropertyInputSourceIsASCIICapable) {
            let isASCII = CFBooleanGetValue(Unmanaged<CFBoolean>.fromOpaque(prop).takeUnretainedValue())
            if isASCII { return }
        }
        if let asciiSource = TISCopyCurrentASCIICapableKeyboardLayoutInputSource()?.takeRetainedValue() {
            TISSelectInputSource(asciiSource)
        }
    }
}

private final class ASCIIOnlyTextField: NSTextField {
    override func becomeFirstResponder() -> Bool {
        ASCIIKeyboardEnforcer.enforceASCIIInputSource()
        let became = super.becomeFirstResponder()
        if became, let textView = currentEditor() as? NSTextView {
            textView.inputContext?.allowedInputSourceLocales = [NSAllRomanInputSourcesLocaleIdentifier]
        }
        return became
    }
}

private final class ASCIIOnlySecureTextField: NSSecureTextField {
    override func becomeFirstResponder() -> Bool {
        ASCIIKeyboardEnforcer.enforceASCIIInputSource()
        let became = super.becomeFirstResponder()
        if became, let textView = currentEditor() as? NSTextView {
            textView.inputContext?.allowedInputSourceLocales = [NSAllRomanInputSourcesLocaleIdentifier]
        }
        return became
    }
}

/// Native macOS password field (plain or secure) that locks input to English/ASCII keyboard layout
/// using both macOS Input Sources (`NSAllRomanInputSourcesLocaleIdentifier` + Carbon TIS) and paste/keystroke filtering.
public struct DZASCIIPasswordField: NSViewRepresentable {
    @Binding public var text: String
    public var isRevealed: Bool
    public var isDisabled: Bool
    public var placeholder: String
    public var accessibilityLabel: String
    public var onNonASCIIAttempt: (() -> Void)?

    public init(
        text: Binding<String>,
        isRevealed: Bool,
        isDisabled: Bool = false,
        placeholder: String = "",
        accessibilityLabel: String = "",
        onNonASCIIAttempt: (() -> Void)? = nil
    ) {
        self._text = text
        self.isRevealed = isRevealed
        self.isDisabled = isDisabled
        self.placeholder = placeholder
        self.accessibilityLabel = accessibilityLabel
        self.onNonASCIIAttempt = onNonASCIIAttempt
    }

    public func makeCoordinator() -> Coordinator {
        Coordinator(parent: self)
    }

    public func makeNSView(context: Context) -> NSView {
        let container = NSView()
        let secureField = makeConfiguredField(secure: true, coordinator: context.coordinator)
        let plainField = makeConfiguredField(secure: false, coordinator: context.coordinator)

        for field in [secureField, plainField] {
            field.translatesAutoresizingMaskIntoConstraints = false
            container.addSubview(field)
            NSLayoutConstraint.activate([
                field.leadingAnchor.constraint(equalTo: container.leadingAnchor),
                field.trailingAnchor.constraint(equalTo: container.trailingAnchor),
                field.centerYAnchor.constraint(equalTo: container.centerYAnchor)
            ])
        }

        context.coordinator.secureField = secureField
        context.coordinator.plainField = plainField
        syncFields(coordinator: context.coordinator)
        return container
    }

    public func updateNSView(_ nsView: NSView, context: Context) {
        context.coordinator.parent = self
        syncFields(coordinator: context.coordinator)
    }

    private func makeConfiguredField(secure: Bool, coordinator: Coordinator) -> NSTextField {
        let field: NSTextField = secure ? ASCIIOnlySecureTextField() : ASCIIOnlyTextField()
        field.bezelStyle = .roundedBezel
        field.isBezeled = true
        field.controlSize = .large
        field.font = NSFont.monospacedSystemFont(ofSize: 13, weight: .regular)
        field.placeholderString = placeholder.isEmpty ? nil : placeholder
        field.lineBreakMode = .byTruncatingTail
        field.usesSingleLineMode = true
        field.delegate = coordinator
        return field
    }

    private func syncFields(coordinator: Coordinator) {
        guard let secure = coordinator.secureField, let plain = coordinator.plainField else { return }

        let targetPlaceholder = placeholder.isEmpty ? nil : placeholder
        if secure.placeholderString != targetPlaceholder {
            secure.placeholderString = targetPlaceholder
        }
        if plain.placeholderString != targetPlaceholder {
            plain.placeholderString = targetPlaceholder
        }
        let targetA11y = accessibilityLabel.isEmpty ? nil : accessibilityLabel
        if secure.accessibilityLabel() != targetA11y {
            secure.setAccessibilityLabel(targetA11y)
        }
        if plain.accessibilityLabel() != targetA11y {
            plain.setAccessibilityLabel(targetA11y)
        }

        let wasSecureFocused = secure.currentEditor() != nil
        let wasPlainFocused = plain.currentEditor() != nil

        if isDisabled && (wasSecureFocused || wasPlainFocused) {
            (secure.window ?? plain.window)?.makeFirstResponder(nil)
        }

        secure.isHidden = isRevealed
        plain.isHidden = !isRevealed
        secure.isEnabled = !isDisabled
        plain.isEnabled = !isDisabled

        if secure.stringValue != text {
            secure.stringValue = text
        }
        if plain.stringValue != text {
            plain.stringValue = text
        }

        // Preserve focus smoothly when toggling Show/Hide password eye button
        if isRevealed && wasSecureFocused && !isDisabled {
            plain.window?.makeFirstResponder(plain)
            if let editor = plain.currentEditor() {
                editor.selectedRange = NSRange(location: plain.stringValue.count, length: 0)
                coordinator.lockEditorToASCII(editor)
            }
        } else if !isRevealed && wasPlainFocused && !isDisabled {
            secure.window?.makeFirstResponder(secure)
            if let editor = secure.currentEditor() {
                editor.selectedRange = NSRange(location: secure.stringValue.count, length: 0)
                coordinator.lockEditorToASCII(editor)
            }
        }
    }

    @MainActor
    public final class Coordinator: NSObject, NSTextFieldDelegate {
        var parent: DZASCIIPasswordField
        weak var secureField: NSTextField?
        weak var plainField: NSTextField?

        init(parent: DZASCIIPasswordField) {
            self.parent = parent
        }

        func lockEditorToASCII(_ editor: NSText) {
            ASCIIKeyboardEnforcer.enforceASCIIInputSource()
            if let textView = editor as? NSTextView {
                textView.inputContext?.allowedInputSourceLocales = [NSAllRomanInputSourcesLocaleIdentifier]
            }
        }

        public func controlTextDidBeginEditing(_ obj: Notification) {
            if let field = obj.object as? NSTextField, let editor = field.currentEditor() {
                lockEditorToASCII(editor)
            } else {
                ASCIIKeyboardEnforcer.enforceASCIIInputSource()
            }
        }

        public func controlTextDidChange(_ obj: Notification) {
            guard let field = obj.object as? NSTextField else { return }
            let raw = field.stringValue
            let filtered = DeployConfig.filterASCIIPassword(raw)
            if filtered != raw {
                field.stringValue = filtered
                NSSound.beep()
                ASCIIKeyboardEnforcer.enforceASCIIInputSource()
                parent.onNonASCIIAttempt?()
            }
            if parent.text != filtered {
                parent.text = filtered
            }
            // Keep mirror field synced
            if field === secureField, let plainField, plainField.stringValue != filtered {
                plainField.stringValue = filtered
            } else if field === plainField, let secureField, secureField.stringValue != filtered {
                secureField.stringValue = filtered
            }
        }
    }
}
