import SwiftUI
import DeployZapCore

struct Step2HardeningView: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Bindable var vm: AppViewModel

    private var l10n: L10n { L10n(vm.language) }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            passwordCard
            sshPortCard
            accessNoteCard
        }
    }

    // MARK: - Card 1: Root Password Hardening

    private var passwordCard: some View {
        DZCard(padding: 16) {
            VStack(alignment: .leading, spacing: 12) {
                DZToggleCardHeader(
                    title: l10n.p2ChangePassTitle,
                    subtitle: l10n.p2ChangePassSub,
                    isOn: $vm.config.changeRootPassword,
                    isDisabled: vm.isDeploying
                )

                if vm.config.changeRootPassword {
                    Divider()
                        .overlay(DZTheme.border(for: scheme))

                    VStack(alignment: .leading, spacing: 6) {
                        Text(l10n.p2NewPassLabel)
                            .font(DZFont.fieldLabel)
                            .foregroundStyle(.secondary)

                        HStack(spacing: 8) {
                            DZASCIIPasswordField(
                                text: $vm.config.newRootPassword,
                                isRevealed: vm.showNewPassword,
                                isDisabled: vm.isDeploying,
                                placeholder: "••••••••••••",
                                accessibilityLabel: l10n.p2NewPassLabel,
                                onNonASCIIAttempt: {
                                    vm.notifyPasswordNonASCII(step: 2)
                                }
                            )
                            .frame(height: 30)

                            Button {
                                vm.showNewPassword.toggle()
                            } label: {
                                Image(systemName: vm.showNewPassword ? "eye.slash" : "eye")
                                    .font(.system(size: 13, weight: .medium))
                            }
                            .buttonStyle(DZIconButtonStyle())
                            .disabled(vm.isDeploying)
                            .help(vm.showNewPassword ? l10n.hide : l10n.show)
                            .accessibilityLabel(vm.showNewPassword ? l10n.hide : l10n.show)

                            Button {
                                vm.copyToClipboard(vm.config.newRootPassword, toast: .copiedPassword)
                            } label: {
                                Image(systemName: "doc.on.doc")
                                    .font(.system(size: 12, weight: .medium))
                            }
                            .buttonStyle(DZIconButtonStyle())
                            .disabled(vm.config.newRootPassword.isEmpty)
                            .help(l10n.copy)
                            .accessibilityLabel(l10n.copy)

                            Button {
                                vm.regeneratePassword()
                            } label: {
                                HStack(spacing: 5) {
                                    Image(systemName: "arrow.triangle.2.circlepath")
                                        .font(.system(size: 11, weight: .semibold))
                                    Text(l10n.p2GeneratePass)
                                        .lineLimit(1)
                                }
                            }
                            .buttonStyle(DZSecondaryButtonStyle())
                            .disabled(vm.isDeploying)
                            .fixedSize()
                        }

                        passwordStrengthBar

                        if vm.step2PasswordNonASCIIWarning || !DeployConfig.isASCIIPassword(vm.config.newRootPassword) {
                            DZBadge(
                                l10n.passwordEnglishOnlyWarning,
                                icon: "keyboard",
                                tone: .warning
                            )
                        }

                        if vm.config.newRootPassword.count < 8 {
                            DZBadge(
                                l10n.p2PassTooShort,
                                icon: "xmark.octagon.fill",
                                tone: .error
                            )
                        }

                        HStack(alignment: .top, spacing: 6) {
                            Image(systemName: "doc.on.doc.fill")
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundStyle(.secondary)
                                .padding(.top, 1)
                            Text(l10n.p2CopyPasswordBeforeRunHint)
                                .font(DZFont.caption)
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
            }
        }
        .animation(reduceMotion ? nil : .easeInOut(duration: 0.18), value: vm.config.changeRootPassword)
    }

    private var passwordStrengthBar: some View {
        let bits = DeployConfig.passwordStrengthBits(vm.config.newRootPassword)
        let isTooShort = vm.config.newRootPassword.count < 8
        let fraction = min(1.0, max(0.0, Double(bits) / 128.0))

        let strengthLabel: String
        let strengthColor: Color
        if isTooShort || bits < 50 {
            strengthLabel = l10n.p2StrengthWeak
            strengthColor = DZTheme.errColor(for: scheme)
        } else if bits < 80 {
            strengthLabel = l10n.p2StrengthGood
            strengthColor = DZTheme.warnColor(for: scheme)
        } else {
            strengthLabel = l10n.p2StrengthStrong
            strengthColor = DZTheme.okColor(for: scheme)
        }

        return HStack(spacing: 10) {
            ZStack(alignment: .leading) {
                Capsule(style: .continuous)
                    .fill(DZTheme.border(for: scheme))
                    .frame(height: 6)

                Capsule(style: .continuous)
                    .fill(strengthColor)
                    .frame(maxWidth: .infinity)
                    .scaleEffect(x: max(0.04, fraction), y: 1, anchor: .leading)
                    .frame(height: 6)
            }
            .animation(reduceMotion ? nil : .easeOut(duration: 0.2), value: bits)

            Text(strengthLabel)
                .font(DZFont.microSemibold)
                .foregroundStyle(strengthColor)
                .fixedSize()
        }
        .padding(.top, 2)
    }

    // MARK: - Card 2: SSH Port Hardening

    private var sshPortCard: some View {
        DZCard(padding: 16) {
            VStack(alignment: .leading, spacing: 12) {
                DZToggleCardHeader(
                    title: l10n.p2ChangePortTitle,
                    subtitle: l10n.p2ChangePortSub,
                    isOn: $vm.config.changeSSHPort,
                    isDisabled: vm.isDeploying
                )

                if vm.config.changeSSHPort {
                    Divider()
                        .overlay(DZTheme.border(for: scheme))

                    VStack(alignment: .leading, spacing: 6) {
                        Text(l10n.p2NewPortLabel)
                            .font(DZFont.fieldLabel)
                            .foregroundStyle(.secondary)

                        HStack(spacing: 8) {
                            TextField("48291", text: $vm.config.newSSHPort)
                                .textFieldStyle(.roundedBorder)
                                .controlSize(.large)
                                .font(DZFont.inputMono)
                                .frame(width: 112, height: 30)
                                .disabled(vm.isDeploying)

                            Button {
                                vm.regenerateSSHPort()
                            } label: {
                                HStack(spacing: 5) {
                                    Image(systemName: "dice")
                                        .font(.system(size: 11, weight: .semibold))
                                    Text(l10n.p2PickPort)
                                        .lineLimit(1)
                                }
                            }
                            .buttonStyle(DZSecondaryButtonStyle())
                            .disabled(vm.isDeploying)
                            .fixedSize()

                            Spacer(minLength: 8)

                            portValidationBadge
                                .fixedSize()
                        }
                    }
                }
            }
        }
        .animation(reduceMotion ? nil : .easeInOut(duration: 0.18), value: vm.config.changeSSHPort)
    }

    @ViewBuilder
    private var portValidationBadge: some View {
        if vm.config.hasPortConflictWithAWG {
            DZBadge(
                l10n.p2PortConflictAWG,
                icon: "xmark.octagon.fill",
                tone: .error
            )
        } else if vm.config.isNewSSHPortValid {
            DZBadge(
                l10n.p2PortAvailable,
                icon: "checkmark.circle.fill",
                tone: .ok
            )
        } else {
            DZBadge(
                l10n.p2PortInvalid,
                icon: "exclamationmark.triangle.fill",
                tone: .error
            )
        }
    }

    // MARK: - Bottom Note

    private var accessNoteCard: some View {
        let note = l10n.p2AccessNote(
            saveServerAccessFile: vm.config.saveServerAccessFile,
            changeRootPassword: vm.config.changeRootPassword,
            changeSSHPort: vm.config.changeSSHPort
        )
        return DZFootnoteNote(icon: "lock.shield.fill", text: note)
    }
}
