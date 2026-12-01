import SwiftUI
import AppKit
import Carbon
import CoreImage
import CoreImage.CIFilterBuiltins
import DeployZapCore

/// APCA-calibrated typography scale (`22 / 19 / 16 / 14 / 13 / 12 pt` min; zero 11pt text) for Liquid Glass.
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

    public static let fieldLabel: Font = .system(size: 12, weight: .semibold)
    public static let caption: Font = .system(size: 12, weight: .medium)
    public static let captionMedium: Font = .system(size: 12, weight: .semibold)
    public static let control: Font = .system(size: 12, weight: .medium)
    public static let controlSemibold: Font = .system(size: 12, weight: .semibold)
    public static let metaMono: Font = .system(size: 12, weight: .medium, design: .monospaced)
    public static let metaMonoMedium: Font = .system(size: 12, weight: .medium, design: .monospaced)
    public static let metaMonoBold: Font = .system(size: 12, weight: .bold, design: .monospaced)

    public static let sectionLabel: Font = .system(size: 12, weight: .semibold)
    public static let badge: Font = .system(size: 12, weight: .semibold)
    public static let badgeMono: Font = .system(size: 12, weight: .semibold, design: .monospaced)
    public static let micro: Font = .system(size: 12, weight: .medium)
    public static let microSemibold: Font = .system(size: 12, weight: .semibold)
    public static let microMono: Font = .system(size: 12, weight: .medium, design: .monospaced)
    public static let microMonoMedium: Font = .system(size: 12, weight: .medium, design: .monospaced)
    public static let microMonoBold: Font = .system(size: 12, weight: .bold, design: .monospaced)
}

public enum DZTheme {
    // MARK: - APCA Text Tokens (BoW Light + WoB Anti-Halation Dark)

    public static func textHeading(
        for scheme: ColorScheme,
        contrast: ColorSchemeContrast = .standard
    ) -> Color {
        if scheme == .dark {
            return contrast == .increased
                ? .white
                : Color(red: 0.902, green: 0.925, blue: 0.961) // #E6ECF5 (Lc -94.0)
        }
        return Color(red: 0.094, green: 0.125, blue: 0.188) // #182030 (Lc +95.3)
    }

    public static func textPrimary(
        for scheme: ColorScheme,
        contrast: ColorSchemeContrast = .standard
    ) -> Color {
        if scheme == .dark {
            return contrast == .increased
                ? .white
                : Color(red: 0.867, green: 0.898, blue: 0.949) // #DDE5F2 (Lc -88.6 anti-halation)
        }
        return Color(red: 0.102, green: 0.133, blue: 0.196) // #1A2232 (Lc +100.2)
    }

    public static func textSecondary(
        for scheme: ColorScheme,
        contrast: ColorSchemeContrast = .standard
    ) -> Color {
        if scheme == .dark {
            return Color(red: 0.757, green: 0.804, blue: 0.878) // #C1CDE0 (Lc -73.7)
        }
        return contrast == .increased
            ? Color(red: 0.251, green: 0.302, blue: 0.388)
            : Color(red: 0.302, green: 0.349, blue: 0.431) // #4D596E (Lc +81.9)
    }

    public static func textSubtle(
        for scheme: ColorScheme,
        contrast: ColorSchemeContrast = .standard
    ) -> Color {
        if scheme == .dark {
            return Color(red: 0.788, green: 0.831, blue: 0.902) // #C9D4E6 (Lc -75.8)
        }
        return contrast == .increased
            ? Color(red: 0.220, green: 0.267, blue: 0.345)
            : Color(red: 0.271, green: 0.318, blue: 0.400) // #455166 (Lc +77.1)
    }

    public static func buttonPrimaryForeground(for scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.973, green: 0.980, blue: 1.000) // #F8FAFF
            : .white
    }

    // MARK: - Accents & Semantic Tones

    public static func accent(
        for scheme: ColorScheme,
        contrast: ColorSchemeContrast = .standard
    ) -> Color {
        if scheme == .dark {
            return contrast == .increased
                ? Color(red: 0.651, green: 0.831, blue: 1.000) // #A6D4FF (Lc -75.4, CR 10.46:1)
                : Color(red: 0.588, green: 0.792, blue: 1.000) // #96CAFF (Lc -69.8)
        }
        return contrast == .increased
            ? Color(red: 0.000, green: 0.322, blue: 0.706) // #0052B4 (Lc +84.6, CR 7.33:1)
            : Color(red: 0.000, green: 0.369, blue: 0.839) // #005ED6 (Lc +75.8)
    }

    public static func accentFill(for scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.086, green: 0.408, blue: 0.922) // #1668EB (Lc -75.7)
            : Color(red: 0.000, green: 0.400, blue: 0.902) // #0066E6 (Lc -80.2)
    }

    public static func accentSecondary(for scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.302, green: 0.290, blue: 0.878) // #4D4AE0 (Lc -82.2)
            : Color(red: 0.278, green: 0.267, blue: 0.808) // #4744CE (Lc -88.7)
    }

    public static func accentGradient(
        for scheme: ColorScheme,
        contrast: ColorSchemeContrast = .standard
    ) -> LinearGradient {
        let colors: [Color]
        if contrast == .increased {
            colors = [
                Color(red: 0.000, green: 0.322, blue: 0.706), // #0052B4
                Color(red: 0.231, green: 0.204, blue: 0.722)  // #3B34B8
            ]
        } else {
            colors = [accentFill(for: scheme), accentSecondary(for: scheme)]
        }
        return LinearGradient(
            colors: colors,
            startPoint: .topLeading,
            endPoint: .bottomTrailing
        )
    }

    // MARK: - Surfaces & Structural Dividers

    public static func canvasBackground(for scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.078, green: 0.094, blue: 0.133) // #141822
            : Color(red: 0.933, green: 0.949, blue: 0.976) // #EEF2F9
    }

    public static func cardBackground(for scheme: ColorScheme, opaque: Bool = false) -> Color {
        if scheme == .dark {
            return Color(red: 0.102, green: 0.125, blue: 0.176).opacity(opaque ? 1.0 : 0.84) // #1A202D
        }
        return Color(red: 0.980, green: 0.988, blue: 1.000).opacity(opaque ? 1.0 : 0.88) // #FAFCFF
    }

    public static func subtleCardBackground(for scheme: ColorScheme, opaque: Bool = false) -> Color {
        if scheme == .dark {
            return opaque
                ? Color(red: 0.129, green: 0.157, blue: 0.220) // #212838
                : Color(red: 0.145, green: 0.176, blue: 0.251).opacity(0.84) // #252D40
        }
        return opaque
            ? Color(red: 0.918, green: 0.937, blue: 0.969) // #EAEFF7
            : Color(red: 0.902, green: 0.925, blue: 0.965).opacity(0.88) // #E6ECF6
    }

    public static func chromeOpaqueBackground(for scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.082, green: 0.106, blue: 0.157) // #151B28
            : Color(red: 0.965, green: 0.976, blue: 1.000) // #F6F9FF
    }

    public static func inputSurfaceBackground(for scheme: ColorScheme, opaque: Bool = false) -> Color {
        scheme == .dark
            ? Color(red: 0.071, green: 0.090, blue: 0.133).opacity(opaque ? 1.0 : 0.90) // #121722
            : Color.white.opacity(opaque ? 1.0 : 0.96)
    }

    public static func segmentedTrackBackground(for scheme: ColorScheme, opaque: Bool = false) -> Color {
        if scheme == .dark {
            return Color(red: 0.110, green: 0.137, blue: 0.200).opacity(opaque ? 1.0 : 0.82) // #1C2333
        }
        return Color(red: 0.894, green: 0.922, blue: 0.961).opacity(opaque ? 1.0 : 0.90) // #E4EBF5
    }

    public static func segmentedActivePillBackground(for scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.169, green: 0.208, blue: 0.294) // #2B354B (Lc -84.1 with #DDE5F2)
            : Color.white // #FFFFFF (Lc +102.9 with #1A2232)
    }

    public static func border(for scheme: ColorScheme, highContrast: Bool = false) -> Color {
        if highContrast {
            return scheme == .dark
                ? Color(red: 0.486, green: 0.541, blue: 0.627) // #7C8AA0 (CR 5.07:1)
                : Color(red: 0.420, green: 0.463, blue: 0.522) // #6B7685 (CR 4.11:1)
        }
        return scheme == .dark
            ? Color(red: 0.337, green: 0.392, blue: 0.494).opacity(0.62) // #56647E (Lc ~20)
            : Color(red: 0.784, green: 0.824, blue: 0.882).opacity(0.88) // #C8D2E1 (Lc ~22)
    }

    public static func strongBorder(for scheme: ColorScheme, highContrast: Bool = false) -> Color {
        if highContrast {
            return scheme == .dark
                ? Color(red: 0.557, green: 0.620, blue: 0.722) // #8E9EB8
                : Color(red: 0.369, green: 0.408, blue: 0.467) // #5E6877
        }
        return scheme == .dark
            ? Color(red: 0.459, green: 0.518, blue: 0.624).opacity(0.85) // #75849F (Lc ~35)
            : Color(red: 0.553, green: 0.600, blue: 0.682).opacity(0.85) // #8D99AE (Lc ~55)
    }

    public static func specularHighlight(for scheme: ColorScheme) -> LinearGradient {
        LinearGradient(
            colors: [
                Color.white.opacity(scheme == .dark ? 0.14 : 0.85),
                Color.white.opacity(scheme == .dark ? 0.03 : 0.18),
                Color.clear
            ],
            startPoint: .topLeading,
            endPoint: .bottomTrailing
        )
    }

    public static func okColor(for scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.455, green: 0.922, blue: 0.573) // #74EB92 (Lc -77.3)
            : Color(red: 0.082, green: 0.435, blue: 0.192) // #156F31 (Lc +74.2)
    }

    public static func warnColor(for scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.980, green: 0.827, blue: 0.333) // #FAD355 (Lc -79.6)
            : Color(red: 0.588, green: 0.267, blue: 0.000) // #964400 (Lc +76.7)
    }

    public static func errColor(for scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 1.000, green: 0.710, blue: 0.690) // #FFB5B0 (Lc -71.9)
            : Color(red: 0.761, green: 0.094, blue: 0.145) // #C21825 (Lc +70.2)
    }

    public static func toneColor(
        for tone: DZBadgeTone,
        scheme: ColorScheme,
        contrast: ColorSchemeContrast = .standard
    ) -> Color {
        switch tone {
        case .accent: return accent(for: scheme, contrast: contrast)
        case .ok: return okColor(for: scheme)
        case .warning: return warnColor(for: scheme)
        case .error: return errColor(for: scheme)
        case .neutral: return textSubtle(for: scheme, contrast: contrast)
        }
    }

    public static func toneSurface(
        for tone: DZBadgeTone,
        scheme: ColorScheme,
        opaque: Bool = false
    ) -> Color {
        let alpha: Double = opaque ? 1.0 : 0.92
        switch tone {
        case .accent:
            return (scheme == .dark
                ? Color(red: 0.082, green: 0.157, blue: 0.259)  // #152842
                : Color(red: 0.910, green: 0.945, blue: 1.000)) // #E8F1FF
                .opacity(alpha)
        case .ok:
            return (scheme == .dark
                ? Color(red: 0.078, green: 0.161, blue: 0.118)  // #14291E
                : Color(red: 0.922, green: 0.969, blue: 0.937)) // #EBF7EF
                .opacity(alpha)
        case .warning:
            return (scheme == .dark
                ? Color(red: 0.161, green: 0.133, blue: 0.071)  // #292212
                : Color(red: 1.000, green: 0.957, blue: 0.890)) // #FFF4E3
                .opacity(alpha)
        case .error:
            return (scheme == .dark
                ? Color(red: 0.149, green: 0.075, blue: 0.094)  // #261318
                : Color(red: 0.992, green: 0.933, blue: 0.937)) // #FDEEEF
                .opacity(alpha)
        case .neutral:
            return subtleCardBackground(for: scheme, opaque: opaque)
        }
    }

    public static func toneBorder(
        for tone: DZBadgeTone,
        scheme: ColorScheme,
        highContrast: Bool = false
    ) -> Color {
        if highContrast {
            return tone == .neutral
                ? border(for: scheme, highContrast: true)
                : toneColor(for: tone, scheme: scheme, contrast: .increased)
        }
        switch tone {
        case .accent:
            return scheme == .dark
                ? Color(red: 0.212, green: 0.349, blue: 0.541) // #36598A
                : Color(red: 0.659, green: 0.792, blue: 0.980) // #A8CAFA
        case .ok:
            return scheme == .dark
                ? Color(red: 0.173, green: 0.369, blue: 0.251) // #2C5E40
                : Color(red: 0.718, green: 0.875, blue: 0.761) // #B7DFC2
        case .warning:
            return scheme == .dark
                ? Color(red: 0.380, green: 0.306, blue: 0.118) // #614E1E
                : Color(red: 0.949, green: 0.812, blue: 0.627) // #F2CFA0
        case .error:
            return scheme == .dark
                ? Color(red: 0.427, green: 0.188, blue: 0.231) // #6D303B
                : Color(red: 0.961, green: 0.749, blue: 0.769) // #F5BFC4
        case .neutral:
            return border(for: scheme)
        }
    }

    // MARK: - Terminal Log Colors (APCA WoB Verified)

    public static func terminalBackground(for scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.047, green: 0.063, blue: 0.094) // #0C1018
            : Color(red: 0.067, green: 0.086, blue: 0.133) // #111622
    }

    public static let terminalTimestamp = Color(red: 0.659, green: 0.714, blue: 0.800) // #A8B6CC (Lc -61.8)
    public static let terminalInfo = Color(red: 0.847, green: 0.886, blue: 0.941)      // #D8E2F0 (Lc -88.1)
    public static let terminalCommand = Color(red: 0.588, green: 0.792, blue: 1.000)   // #96CAFF (Lc -71.3)
    public static let terminalSuccess = Color(red: 0.455, green: 0.922, blue: 0.573)   // #74EB92 (Lc -79.8)
    public static let terminalWarning = Color(red: 0.980, green: 0.827, blue: 0.333)   // #FAD355 (Lc -81.7)
    public static let terminalError = Color(red: 1.000, green: 0.710, blue: 0.690)     // #FFB5B0 (Lc -72.7)
}

public enum DZGlassVariant {
    case regular
    case interactive
    case tintedInteractive(Color)
}

private struct DZLiquidGlassModifier<S: InsettableShape>: ViewModifier {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency

    let variant: DZGlassVariant
    let fallbackFill: Color?
    let fallbackBorder: Color?
    let shape: S

    func body(content: Content) -> some View {
        if reduceTransparency || contrast == .increased {
            let stroke = fallbackBorder ?? DZTheme.border(for: scheme, highContrast: contrast == .increased)
            content.background(
                shape
                    .fill(fallbackFill ?? DZTheme.chromeOpaqueBackground(for: scheme))
                    .overlay(shape.strokeBorder(stroke, lineWidth: 1.25))
            )
        } else {
            switch variant {
            case .regular:
                content.glassEffect(.regular, in: shape)
            case .interactive:
                content.glassEffect(.regular.interactive(), in: shape)
            case .tintedInteractive(let tint):
                content.glassEffect(
                    .regular.tint(tint.opacity(scheme == .dark ? 0.22 : 0.14)).interactive(),
                    in: shape
                )
            }
        }
    }
}

public extension View {
    func dzLiquidGlass<S: InsettableShape>(
        _ variant: DZGlassVariant = .regular,
        fallbackFill: Color? = nil,
        fallbackBorder: Color? = nil,
        in shape: S
    ) -> some View {
        modifier(
            DZLiquidGlassModifier(
                variant: variant,
                fallbackFill: fallbackFill,
                fallbackBorder: fallbackBorder,
                shape: shape
            )
        )
    }
}

/// Soft ambient backdrop behind Liquid Glass surfaces so refraction reads naturally in Dark & Light modes.
public struct DZAmbientCanvasBackground: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency

    public init() {}

    public var body: some View {
        ZStack {
            DZTheme.canvasBackground(for: scheme)

            if !reduceTransparency {
                RadialGradient(
                    colors: [
                        DZTheme.accentFill(for: scheme).opacity(scheme == .dark ? 0.14 : 0.08),
                        .clear
                    ],
                    center: UnitPoint(x: 0.14, y: 0.08),
                    startRadius: 20,
                    endRadius: 520
                )

                RadialGradient(
                    colors: [
                        DZTheme.okColor(for: scheme).opacity(scheme == .dark ? 0.06 : 0.05),
                        .clear
                    ],
                    center: UnitPoint(x: 0.88, y: 0.86),
                    startRadius: 20,
                    endRadius: 460
                )

                RadialGradient(
                    colors: [
                        DZTheme.accentSecondary(for: scheme).opacity(scheme == .dark ? 0.08 : 0.05),
                        .clear
                    ],
                    center: UnitPoint(x: 0.56, y: 0.92),
                    startRadius: 20,
                    endRadius: 440
                )
            }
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
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    private let padding: CGFloat
    private let content: Content

    public init(padding: CGFloat = 16, @ViewBuilder content: () -> Content) {
        self.padding = padding
        self.content = content()
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: 18, style: .continuous)
        let isHighContrast = contrast == .increased
        let isOpaque = reduceTransparency || isHighContrast

        content
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background {
                ZStack {
                    if !isOpaque {
                        shape.fill(.ultraThinMaterial)
                    }
                    shape.fill(DZTheme.cardBackground(for: scheme, opaque: isOpaque))
                }
                .overlay(
                    shape.strokeBorder(
                        DZTheme.border(for: scheme, highContrast: isHighContrast),
                        lineWidth: isHighContrast ? 1.25 : 1
                    )
                )
                .overlay {
                    if !isOpaque {
                        shape.strokeBorder(DZTheme.specularHighlight(for: scheme), lineWidth: 0.8)
                    }
                }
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
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    private let padding: CGFloat
    private let content: Content

    public init(padding: CGFloat = 12, @ViewBuilder content: () -> Content) {
        self.padding = padding
        self.content = content()
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)
        let isHighContrast = contrast == .increased
        let isOpaque = reduceTransparency || isHighContrast

        content
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background {
                shape
                    .fill(DZTheme.subtleCardBackground(for: scheme, opaque: isOpaque))
                    .overlay(
                        shape.strokeBorder(
                            DZTheme.border(for: scheme, highContrast: isHighContrast),
                            lineWidth: isHighContrast ? 1.25 : 1
                        )
                    )
            }
    }
}

public struct DZStatusBanner<Content: View>: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    public let tone: DZBadgeTone
    private let content: Content

    public init(tone: DZBadgeTone = .neutral, @ViewBuilder content: () -> Content) {
        self.tone = tone
        self.content = content()
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)
        let isHighContrast = contrast == .increased
        let isOpaque = reduceTransparency || isHighContrast
        let fill = DZTheme.toneSurface(for: tone, scheme: scheme, opaque: isOpaque)
        let stroke = DZTheme.toneBorder(for: tone, scheme: scheme, highContrast: isHighContrast)

        content
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background {
                shape
                    .fill(fill)
                    .overlay(shape.strokeBorder(stroke, lineWidth: isHighContrast ? 1.25 : 1))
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
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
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

    public var body: some View {
        let isHighContrast = contrast == .increased
        let isOpaque = reduceTransparency || isHighContrast
        let foreground = DZTheme.toneColor(for: tone, scheme: scheme, contrast: contrast)
        let background = DZTheme.toneSurface(for: tone, scheme: scheme, opaque: isOpaque)
        let border = DZTheme.toneBorder(for: tone, scheme: scheme, highContrast: isHighContrast)

        HStack(spacing: 5) {
            if let icon {
                Image(systemName: icon)
                    .font(.system(size: 12, weight: .semibold))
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
                        .strokeBorder(border, lineWidth: isHighContrast ? 1.25 : 1)
                )
        )
    }
}

public struct DZSectionLabel: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.colorSchemeContrast) private var contrast
    public let text: String
    public init(_ text: String) { self.text = text }

    public var body: some View {
        Text(text.uppercased())
            .font(DZFont.sectionLabel)
            .tracking(0.55)
            .foregroundStyle(DZTheme.textSecondary(for: scheme, contrast: contrast))
    }
}

/// Primary Liquid Glass capsule button (`minHeight: 30`, Apple macOS 26 prominent style).
public struct DZPrimaryButtonStyle: ButtonStyle {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.isEnabled) private var isEnabled

    public init() {}

    public func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(DZFont.controlSemibold)
            .foregroundStyle(DZTheme.buttonPrimaryForeground(for: scheme))
            .padding(.horizontal, 16)
            .frame(minHeight: 30)
            .background {
                Capsule(style: .continuous)
                    .fill(DZTheme.accentGradient(for: scheme, contrast: contrast))
                    .overlay(
                        Capsule(style: .continuous)
                            .strokeBorder(Color.white.opacity(0.28), lineWidth: 0.75)
                    )
                    .opacity(isEnabled ? (configuration.isPressed ? 0.84 : 1.0) : 0.45)
            }
            .shadow(
                color: isEnabled ? DZTheme.accentFill(for: scheme).opacity(0.32) : .clear,
                radius: 10,
                y: 4
            )
            .scaleEffect(configuration.isPressed ? 0.98 : 1.0)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.12), value: configuration.isPressed)
    }
}

/// Secondary Liquid Glass capsule button with opaque high-contrast fallback.
public struct DZSecondaryButtonStyle: ButtonStyle {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.isEnabled) private var isEnabled
    public let compact: Bool

    public init(compact: Bool = false) {
        self.compact = compact
    }

    public func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(DZFont.controlSemibold)
            .foregroundStyle(
                isEnabled
                    ? DZTheme.textPrimary(for: scheme, contrast: contrast)
                    : DZTheme.textSecondary(for: scheme, contrast: contrast)
            )
            .padding(.horizontal, compact ? 11 : 13)
            .frame(minHeight: compact ? 26 : 30)
            .dzLiquidGlass(
                .interactive,
                fallbackFill: DZTheme.chromeOpaqueBackground(for: scheme),
                in: Capsule(style: .continuous)
            )
            .opacity(isEnabled ? (configuration.isPressed ? 0.76 : 1.0) : 0.55)
            .scaleEffect(configuration.isPressed ? 0.98 : 1.0)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.12), value: configuration.isPressed)
    }
}

/// Square Liquid Glass icon button (`30×30` regular or `26×26` compact) for eye, copy, and row delete actions.
public struct DZIconButtonStyle: ButtonStyle {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.isEnabled) private var isEnabled
    public let compact: Bool

    public init(compact: Bool = false) {
        self.compact = compact
    }

    public func makeBody(configuration: Configuration) -> some View {
        let side: CGFloat = compact ? 26 : 30
        configuration.label
            .font(.system(size: 12, weight: .semibold))
            .foregroundStyle(
                isEnabled
                    ? DZTheme.textPrimary(for: scheme, contrast: contrast)
                    : DZTheme.textSecondary(for: scheme, contrast: contrast)
            )
            .frame(width: side, height: side)
            .dzLiquidGlass(
                .interactive,
                fallbackFill: DZTheme.chromeOpaqueBackground(for: scheme),
                in: Circle()
            )
            .opacity(isEnabled ? (configuration.isPressed ? 0.76 : 1.0) : 0.50)
            .scaleEffect(configuration.isPressed ? 0.96 : 1.0)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.12), value: configuration.isPressed)
    }
}

/// Tinted Liquid Glass capsule button for secondary accent or destructive inline actions
/// so they never visually compete with the screen's single Primary CTA.
public struct DZTintedButtonStyle: ButtonStyle {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.isEnabled) private var isEnabled
    public let compact: Bool
    public let tone: DZBadgeTone

    public init(compact: Bool = false, tone: DZBadgeTone = .accent) {
        self.compact = compact
        self.tone = tone
    }

    public func makeBody(configuration: Configuration) -> some View {
        let tint = tone == .neutral
            ? DZTheme.textPrimary(for: scheme, contrast: contrast)
            : DZTheme.toneColor(for: tone, scheme: scheme, contrast: contrast)
        let isHighContrast = contrast == .increased

        configuration.label
            .font(DZFont.controlSemibold)
            .foregroundStyle(isEnabled ? tint : DZTheme.textSecondary(for: scheme, contrast: contrast))
            .padding(.horizontal, compact ? 11 : 13)
            .frame(minHeight: compact ? 26 : 30)
            .dzLiquidGlass(
                .tintedInteractive(tint),
                fallbackFill: DZTheme.toneSurface(for: tone, scheme: scheme, opaque: true),
                fallbackBorder: DZTheme.toneBorder(for: tone, scheme: scheme, highContrast: isHighContrast),
                in: Capsule(style: .continuous)
            )
            .opacity(isEnabled ? (configuration.isPressed ? 0.78 : 1.0) : 0.55)
            .scaleEffect(configuration.isPressed ? 0.98 : 1.0)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.12), value: configuration.isPressed)
    }
}

/// Full-width equal-segment Pure Tahoe Glass segmented control (`height: 30`) replacing left-packed AppKit segments.
public struct DZSegmentedControl<Option: Hashable & Identifiable>: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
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
        let isHighContrast = contrast == .increased
        let isOpaque = reduceTransparency || isHighContrast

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
                        .foregroundStyle(
                            isSelected
                                ? DZTheme.textPrimary(for: scheme, contrast: contrast)
                                : DZTheme.textSubtle(for: scheme, contrast: contrast)
                        )
                        .lineLimit(1)
                        .minimumScaleFactor(0.9)
                        .padding(.horizontal, 8)
                        .frame(maxWidth: .infinity)
                        .frame(height: 24)
                        .contentShape(Capsule(style: .continuous))
                        .background {
                            if isSelected {
                                Capsule(style: .continuous)
                                    .fill(DZTheme.segmentedActivePillBackground(for: scheme))
                                    .overlay(
                                        Capsule(style: .continuous)
                                            .strokeBorder(
                                                isHighContrast
                                                    ? DZTheme.strongBorder(for: scheme, highContrast: true)
                                                    : Color.white.opacity(scheme == .dark ? 0.18 : 0.90),
                                                lineWidth: isHighContrast ? 1 : 0.75
                                            )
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
                .fill(DZTheme.segmentedTrackBackground(for: scheme, opaque: isOpaque))
                .overlay(
                    Capsule(style: .continuous)
                        .strokeBorder(
                            DZTheme.border(for: scheme, highContrast: isHighContrast),
                            lineWidth: isHighContrast ? 1.25 : 0.8
                        )
                )
        )
    }
}

/// Matching `height: 30` stepper box aligned visually with macOS `.roundedBorder` text inputs.
public struct DZStepperField: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Binding public var value: Int
    public let range: ClosedRange<Int>

    public init(value: Binding<Int>, range: ClosedRange<Int>) {
        self._value = value
        self.range = range
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: 7, style: .continuous)
        let isHighContrast = contrast == .increased
        let isOpaque = reduceTransparency || isHighContrast
        let fg = DZTheme.textPrimary(for: scheme, contrast: contrast)

        HStack(spacing: 6) {
            Text(verbatim: "\(value)")
                .font(DZFont.valueMono)
                .foregroundStyle(fg)

            Spacer(minLength: 4)

            HStack(spacing: 1) {
                Button {
                    if value > range.lowerBound { value -= 1 }
                } label: {
                    Image(systemName: "minus")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(fg)
                        .frame(width: 22, height: 22)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .disabled(value <= range.lowerBound)
                .opacity(value <= range.lowerBound ? 0.40 : 0.92)

                Divider()
                    .frame(height: 14)
                    .overlay(DZTheme.border(for: scheme, highContrast: isHighContrast))

                Button {
                    if value < range.upperBound { value += 1 }
                } label: {
                    Image(systemName: "plus")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(fg)
                        .frame(width: 22, height: 22)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .disabled(value >= range.upperBound)
                .opacity(value >= range.upperBound ? 0.40 : 0.92)
            }
            .background(
                RoundedRectangle(cornerRadius: 5, style: .continuous)
                    .fill(DZTheme.subtleCardBackground(for: scheme, opaque: isOpaque))
                    .overlay(
                        RoundedRectangle(cornerRadius: 5, style: .continuous)
                            .strokeBorder(DZTheme.border(for: scheme, highContrast: isHighContrast), lineWidth: 0.8)
                    )
            )
        }
        .padding(.leading, 10)
        .padding(.trailing, 4)
        .frame(height: 30)
        .background(
            shape
                .fill(DZTheme.inputSurfaceBackground(for: scheme, opaque: isOpaque))
                .overlay(
                    shape.strokeBorder(
                        DZTheme.strongBorder(for: scheme, highContrast: isHighContrast),
                        lineWidth: isHighContrast ? 1.25 : 0.8
                    )
                )
        )
    }
}

/// macOS 26 Liquid Glass capsule segmented pill control for sidebar Theme & Language switchers.
public struct DZGlassPillSegmentedControl<Option: Hashable & Identifiable, LabelContent: View>: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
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
        let isHighContrast = contrast == .increased
        let isOpaque = reduceTransparency || isHighContrast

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
                                    .fill(DZTheme.segmentedActivePillBackground(for: scheme))
                                    .overlay(
                                        Capsule(style: .continuous)
                                            .strokeBorder(
                                                isHighContrast
                                                    ? DZTheme.strongBorder(for: scheme, highContrast: true)
                                                    : Color.white.opacity(scheme == .dark ? 0.18 : 0.90),
                                                lineWidth: isHighContrast ? 1 : 0.75
                                            )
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
                .fill(DZTheme.segmentedTrackBackground(for: scheme, opaque: isOpaque))
                .overlay(
                    Capsule(style: .continuous)
                        .strokeBorder(
                            DZTheme.border(for: scheme, highContrast: isHighContrast),
                            lineWidth: isHighContrast ? 1.25 : 0.8
                        )
                )
        )
    }
}

/// Subtle footnote callout aligned with the 16pt card inner text spine.
public struct DZFootnoteNote: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.colorSchemeContrast) private var contrast
    public let icon: String
    public let text: String

    public init(icon: String, text: String) {
        self.icon = icon
        self.text = text
    }

    public var body: some View {
        let fg = DZTheme.textSecondary(for: scheme, contrast: contrast)
        HStack(alignment: .top, spacing: 7) {
            Image(systemName: icon)
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(fg)
                .padding(.top, 1)
            Text(text)
                .font(DZFont.caption)
                .foregroundStyle(fg)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.horizontal, 16)
        .padding(.top, 2)
    }
}

/// Shared card header with title, subtitle, and unified `.small` macOS switch.
public struct DZToggleCardHeader: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.colorSchemeContrast) private var contrast
    public let title: String
    public let subtitle: String
    @Binding public var isOn: Bool

    public init(title: String, subtitle: String, isOn: Binding<Bool>) {
        self.title = title
        self.subtitle = subtitle
        self._isOn = isOn
    }

    public var body: some View {
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                Text(title)
                    .font(DZFont.cardTitle)
                    .foregroundStyle(DZTheme.textPrimary(for: scheme, contrast: contrast))
                Text(subtitle)
                    .font(DZFont.caption)
                    .foregroundStyle(DZTheme.textSecondary(for: scheme, contrast: contrast))
                    .fixedSize(horizontal: false, vertical: true)
            }

            Spacer(minLength: 12)

            Toggle(title, isOn: $isOn)
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(.small)
        }
    }
}

/// Shared right-aligned macOS Settings toggle row used in Steps 3 & 4.
public struct DZToggleRow: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.colorSchemeContrast) private var contrast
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
                .foregroundStyle(DZTheme.textPrimary(for: scheme, contrast: contrast))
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
    @Environment(\.colorSchemeContrast) private var contrast
    public let lines: [DZMiniLogLine]

    public init(lines: [DZMiniLogLine]) {
        self.lines = lines
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: 8, style: .continuous)
        let isHighContrast = contrast == .increased
        ScrollViewReader { proxy in
            ScrollView {
                VStack(alignment: .leading, spacing: 2) {
                    ForEach(Array(lines.suffix(40))) { entry in
                        Text(entry.text)
                            .font(DZFont.badgeMono)
                            .foregroundStyle(DZTheme.terminalInfo)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .id(entry.id)
                    }
                }
                .padding(8)
            }
            .frame(maxHeight: 96)
            .background(
                shape
                    .fill(DZTheme.terminalBackground(for: scheme))
                    .overlay(
                        shape.strokeBorder(
                            DZTheme.border(for: scheme, highContrast: isHighContrast),
                            lineWidth: isHighContrast ? 1.25 : 0.8
                        )
                    )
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

public extension View {
    func dzInputField(monospaced: Bool = true) -> some View {
        self
            .textFieldStyle(.roundedBorder)
            .controlSize(.large)
            .font(monospaced ? DZFont.inputMono : DZFont.body)
            .frame(height: 30)
    }
}
