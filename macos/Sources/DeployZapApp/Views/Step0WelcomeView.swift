import SwiftUI
import DeployZapCore

struct Step0WelcomeView: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Bindable var vm: AppViewModel

    private var l10n: L10n { L10n(vm.language) }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            requirementsStrip
            featuresGrid
        }
    }

    // MARK: - Compact Requirements Strip (no duplicate DeployZap logo)

    private var requirementsStrip: some View {
        DZCard(padding: 16) {
            HStack(alignment: .center, spacing: 12) {
                Circle()
                    .fill(DZTheme.okColor(for: scheme))
                    .frame(width: 8, height: 8)

                Text(l10n.welcomeRequirements)
                    .font(DZFont.body)
                    .foregroundStyle(DZTheme.textPrimary(for: scheme, contrast: contrast))
                    .fixedSize(horizontal: false, vertical: true)

                Spacer(minLength: 8)

                DZBadge("AWG \(vm.displayedAWGProtocolVersion)", tone: .accent, monospaced: true)
                    .fixedSize()
            }
        }
    }

    // MARK: - Equal-Height 2x2 Feature Cards Grid

    private var featuresGrid: some View {
        let secondary = DZTheme.textSecondary(for: scheme, contrast: contrast)
        let accent = DZTheme.accent(for: scheme, contrast: contrast)
        return Grid(horizontalSpacing: 12, verticalSpacing: 12) {
            GridRow {
                featureCard(
                    icon: "lock.shield.fill",
                    tint: accent,
                    title: l10n.welcomeCard1Title
                ) {
                    Text(l10n.welcomeCard1Desc)
                        .font(DZFont.caption)
                        .foregroundStyle(secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                featureCard(
                    icon: "bolt.horizontal.circle.fill",
                    tint: DZTheme.accentSecondary(for: scheme),
                    title: l10n.welcomeCard2Title
                ) {
                    Text(card2AttributedDescription)
                        .font(DZFont.caption)
                        .foregroundStyle(secondary)
                        .tint(accent)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            GridRow {
                featureCard(
                    icon: "network.badge.shield.half.filled",
                    tint: DZTheme.okColor(for: scheme),
                    title: l10n.welcomeCard3Title
                ) {
                    Text(l10n.welcomeCard3Desc)
                        .font(DZFont.caption)
                        .foregroundStyle(secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                featureCard(
                    icon: "laptopcomputer.and.iphone",
                    tint: accent,
                    title: l10n.welcomeCard4Title
                ) {
                    Text(l10n.welcomeCard4Desc)
                        .font(DZFont.caption)
                        .foregroundStyle(secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }

    private func featureCard<BodyContent: View>(
        icon: String,
        tint: Color,
        title: String,
        @ViewBuilder body: () -> BodyContent
    ) -> some View {
        DZCard(padding: 16) {
            VStack(alignment: .leading, spacing: 9) {
                HStack(spacing: 10) {
                    DZIconTile(
                        size: 30,
                        cornerRadius: 8,
                        icon: icon,
                        iconSize: 13,
                        tint: tint
                    )

                    Text(title)
                        .font(DZFont.cardTitle)
                        .foregroundStyle(DZTheme.textPrimary(for: scheme, contrast: contrast))
                        .fixedSize(horizontal: false, vertical: true)
                }

                body()
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        }
    }

    private var card2AttributedDescription: AttributedString {
        var result = AttributedString(l10n.welcomeCard2DescPrefix)
        var link = AttributedString(l10n.welcomeCard2LinkLabel)
        link.link = L10n.bivlkedURL
        link.foregroundColor = DZTheme.accent(for: scheme, contrast: contrast)
        link.underlineStyle = .single
        result.append(link)
        result.append(AttributedString(l10n.welcomeCard2DescSuffix))
        return result
    }
}
