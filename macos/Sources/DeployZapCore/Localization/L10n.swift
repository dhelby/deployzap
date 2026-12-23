import Foundation

/// Centralized, Sendable localization provider for DeployZap (Russian & English).
public struct L10n: Sendable {
    public let language: AppLanguage

    public static let bivlkedURL = URL(string: "https://bivlked.github.io/amneziawg-installer/")!

    public init(_ language: AppLanguage) {
        self.language = language
    }

    private var isRU: Bool { language == .ru }

    // MARK: - Wizard Steps & Progress

    public func stepShortTitle(_ step: WizardStep) -> String {
        switch (step, language) {
        case (.welcome, .ru): return "Старт"
        case (.welcome, .en): return "Welcome"
        case (.serverAccess, .ru): return "Сервер"
        case (.serverAccess, .en): return "Server"
        case (.hardening, .ru): return "Защита"
        case (.hardening, .en): return "Hardening"
        case (.vpnConfig, .ru): return "VPN и Firewall"
        case (.vpnConfig, .en): return "VPN & Firewall"
        case (.clientsExport, .ru): return "Устройства"
        case (.clientsExport, .en): return "Devices"
        case (.deployment, .ru): return "Установка"
        case (.deployment, .en): return "Deploy"
        case (.summary, .ru): return "Готово"
        case (.summary, .en): return "Summary"
        }
    }

    public func stepTitle(_ step: WizardStep) -> String {
        switch (step, language) {
        case (.welcome, .ru): return "Быстрая настройка AmneziaWG на вашем VPS"
        case (.welcome, .en): return "Fast AmneziaWG Setup on Your VPS"
        case (.serverAccess, .ru): return "Подключение к серверу"
        case (.serverAccess, .en): return "Server Connection"
        case (.hardening, .ru): return "Базовая защита SSH"
        case (.hardening, .en): return "SSH Hardening"
        case (.vpnConfig, .ru): return "Параметры VPN и Fail2ban"
        case (.vpnConfig, .en): return "VPN & Fail2ban Settings"
        case (.clientsExport, .ru): return "Устройства и экспорт"
        case (.clientsExport, .en): return "Devices & Export"
        case (.deployment, .ru): return "Развёртывание сервера"
        case (.deployment, .en): return "Deploying Server"
        case (.summary, .ru): return "Сервер полностью готов"
        case (.summary, .en): return "Server Ready"
        }
    }

    public func stepSubtitle(_ step: WizardStep) -> String {
        switch (step, language) {
        case (.welcome, .ru):
            return "Автоматический мастер: защита SSH, установка AmneziaWG, настройка Fail2ban и экспорт профилей на Mac."
        case (.welcome, .en):
            return "Automated wizard: SSH hardening, AmneziaWG installation, Fail2ban setup, and local profile export on Mac."
        case (.serverAccess, .ru):
            return "Укажите IP-адрес и исходные учётные данные свежего Ubuntu VPS для проверки доступа."
        case (.serverAccess, .en):
            return "Enter the IP address and initial credentials of your fresh Ubuntu VPS to verify access."
        case (.hardening, .ru):
            return "Смените пароль root и перенесите SSH на нестандартный порт до запуска установки VPN."
        case (.hardening, .en):
            return "Change the root password and move SSH to a custom port before installing VPN."
        case (.vpnConfig, .ru):
            return "Выберите протокол AmneziaWG, маршрутизацию трафика и политику защиты Fail2ban."
        case (.vpnConfig, .en):
            return "Configure the AmneziaWG protocol, traffic routing, and Fail2ban protection policy."
        case (.clientsExport, .ru):
            return "Сформируйте список устройств и выберите папку на Mac для сохранения конфигов и доступов."
        case (.clientsExport, .en):
            return "Build your device list and choose a folder on your Mac to save configs and access details."
        case (.deployment, .ru):
            return "Не закрывайте окно: мастер автоматически проходит все этапы, включая две перезагрузки сервера."
        case (.deployment, .en):
            return "Keep this window open: the wizard runs every stage automatically, including two server reboots."
        case (.summary, .ru):
            return "Все конфигурации проверены, лишние правила очищены, а файлы сохранены на ваш Mac."
        case (.summary, .en):
            return "All configurations are verified, obsolete rules removed, and files saved to your Mac."
        }
    }

    public func stepProgress(_ step: WizardStep) -> String {
        isRU
            ? "Шаг \(step.displayNumber) из \(WizardStep.allCases.count)"
            : "Step \(step.displayNumber) of \(WizardStep.allCases.count)"
    }

    public func pipelineStageTitle(_ stage: PipelineStageID) -> String {
        switch (stage, language) {
        case (.preflight, .ru): return "Проверка доступа и ОС"
        case (.preflight, .en): return "Access & OS Check"
        case (.hardening, .ru): return "Смена пароля и порта SSH"
        case (.hardening, .en): return "Root Password & SSH Port"
        case (.baseStep1Reboot1, .ru): return "Подготовка системы и перезагрузка"
        case (.baseStep1Reboot1, .en): return "System Preparation & Reboot"
        case (.baseStep2Reboot2, .ru): return "Установка AmneziaWG и перезагрузка"
        case (.baseStep2Reboot2, .en): return "Install AmneziaWG & Reboot"
        case (.baseFinalize, .ru): return "Финализация сервера AmneziaWG"
        case (.baseFinalize, .en): return "Finalize AmneziaWG Server"
        case (.postHardening, .ru): return "Настройка файрвола и защиты"
        case (.postHardening, .en): return "Firewall & Security Setup"
        case (.clientsAndExport, .ru): return "Профили устройств и экспорт на Mac"
        case (.clientsAndExport, .en): return "Client Profiles & Mac Export"
        }
    }

    // MARK: - Common Buttons

    public var back: String { isRU ? "Назад" : "Back" }
    public var next: String { isRU ? "Далее" : "Next" }
    public var startSetup: String { isRU ? "Начать настройку" : "Start Setup" }
    public var startDeployment: String { isRU ? "Запустить установку" : "Start Deployment" }
    public var openInFinder: String { isRU ? "Открыть в Finder" : "Open in Finder" }
    public var configureAnotherVPS: String { isRU ? "Настроить ещё один VPS" : "Configure Another VPS" }
    public var cancel: String { isRU ? "Отмена" : "Cancel" }
    public var retryFromCurrentStep: String { isRU ? "Повторить с текущего этапа" : "Retry from Failed Stage" }
    public var copy: String { isRU ? "Копировать" : "Copy" }
    public var show: String { isRU ? "Показать" : "Show" }
    public var hide: String { isRU ? "Скрыть" : "Hide" }
    public var close: String { isRU ? "Закрыть" : "Close" }
    public var chooseFolder: String { isRU ? "Выбрать папку..." : "Choose Folder..." }

    // MARK: - Sidebar

    public var sidebarTargetVPS: String { isRU ? "Целевой VPS" : "Target VPS" }
    public var themeSystemLabel: String { isRU ? "Как в системе" : "System" }
    public var themeDarkLabel: String { isRU ? "Тёмная тема" : "Dark" }
    public var themeLightLabel: String { isRU ? "Светлая тема" : "Light" }

    public func sidebarDevicesCount(_ count: Int) -> String {
        if isRU {
            let mod10 = count % 10
            let mod100 = count % 100
            let word: String
            if mod10 == 1 && mod100 != 11 {
                word = "устройство"
            } else if (2...4).contains(mod10) && !(12...14).contains(mod100) {
                word = "устройства"
            } else {
                word = "устройств"
            }
            return "\(count) \(word)"
        } else {
            return count == 1 ? "1 device" : "\(count) devices"
        }
    }

    // MARK: - Step 0: Welcome

    public var welcomeRequirements: String {
        isRU
            ? "Требования: чистый VPS на Ubuntu 24.04 LTS или 26.04 с доступом по root и паролю."
            : "Requirements: fresh Ubuntu 24.04 LTS or 26.04 VPS with root password access."
    }

    public var welcomeCard1Title: String {
        isRU ? "1. Защита SSH до установки" : "1. Pre-Install SSH Hardening"
    }
    public var welcomeCard1Desc: String {
        isRU
            ? "Генерирует надёжный пароль root и переносит SSH со стандартного 22 порта на случайный высокий порт."
            : "Generates a strong root password and moves SSH from port 22 to a randomized high port."
    }

    public var welcomeCard2Title: String {
        isRU ? "2. Автоматический AmneziaWG" : "2. Unattended AmneziaWG"
    }
    public var welcomeCard2DescPrefix: String {
        isRU
            ? "Ставит AWG-сервер актуальной версии. Автор скрипта bivlked ("
            : "Installs the latest AWG server version. Script by bivlked ("
    }
    public var welcomeCard2LinkLabel: String {
        "bivlked/amneziawg-installer"
    }
    public var welcomeCard2DescSuffix: String { ")." }

    public var welcomeCard3Title: String {
        isRU ? "3. Файрвол и Fail2ban" : "3. Firewall & Fail2ban"
    }
    public var welcomeCard3Desc: String {
        isRU
            ? "Удаляет старое правило порта 22 и настраивает Fail2ban для SSH с исключением подсети AWG и вашего IP."
            : "Removes the stale port 22 rule and configures Fail2ban for SSH, excluding the AWG subnet and your IP."
    }

    public var welcomeCard4Title: String {
        isRU ? "4. Устройства и экспорт" : "4. Devices & Export"
    }
    public var welcomeCard4Desc: String {
        isRU
            ? "Удаляет комплектные конфиги, создаёт выбранные устройства и сохраняет конфиги + доступы на Mac"
            : "Removes bundled configs, creates your selected devices and saves configs + access details on Mac"
    }

    // MARK: - Step 1: Server Access

    public var p1CardTitle: String {
        isRU ? "Данные для подключения по SSH" : "SSH Connection Details"
    }
    public var p1HostLabel: String {
        isRU ? "IP-адрес или домен VPS" : "VPS IP Address or Hostname"
    }
    public var p1HostPlaceholder: String { "203.0.113.10" }
    public var p1UserLabel: String {
        isRU ? "Пользователь" : "Username"
    }
    public var p1PassLabel: String {
        isRU ? "Текущий пароль root" : "Current Root Password"
    }
    public var p1PortLabel: String {
        isRU ? "Текущий SSH порт" : "Current SSH Port"
    }
    public var p1TestButton: String {
        isRU ? "Проверить соединение" : "Test Connection"
    }
    public var p1Testing: String {
        isRU ? "Проверка SSH и ОС..." : "Checking SSH & OS..."
    }
    public var p1UnsupportedOSWarn: String {
        isRU
            ? "Обнаружена неподдерживаемая ОС. Рекомендуется чистая Ubuntu 24.04 или 26.04."
            : "Unsupported OS detected. Fresh Ubuntu 24.04 or 26.04 is recommended."
    }
    public var p1NotRootWarn: String {
        isRU
            ? "Требуется вход под пользователем root."
            : "Root user access is required for setup."
    }
    public var p1TrustChangedHostKeyButton: String {
        isRU ? "Доверять новому ключу" : "Trust New Host Key"
    }
    public var p1HostKeyResetToast: String {
        isRU ? "Ключ сервера обновлён" : "Server host key updated"
    }
    public var p1ResumePasswordPrompt: String {
        isRU
            ? "Для продолжения настройки введите пароль root и выполните «Проверить соединение»."
            : "Enter the root password and click Test Connection to resume deployment."
    }
    public var p1ResumeNowButton: String {
        isRU ? "Продолжить установку" : "Resume Deployment"
    }
    public var p3InvalidDNSWarn: String {
        isRU
            ? "Укажите корректные IP-адреса DNS через запятую."
            : "Enter valid comma-separated DNS IP addresses."
    }
    public var p3InvalidPortWarn: String {
        isRU ? "Укажите порт от 1 до 65535." : "Enter a port between 1 and 65535."
    }
    public var p3EmptyServerNameWarn: String {
        isRU ? "Укажите название сервера." : "Enter a server name."
    }
    public var p3ServerNameTooLongWarn: String {
        isRU ? "Название сервера не должно превышать 128 байт (UTF-8)." : "Server name must not exceed 128 UTF-8 bytes."
    }
    public var p3InvalidRoutesWarn: String {
        isRU
            ? "Укажите корректные подсети CIDR через запятую (например, 10.0.0.0/8)."
            : "Enter valid comma-separated CIDR subnets (e.g. 10.0.0.0/8)."
    }
    public var p3InvalidSubnetWarn: String {
        isRU
            ? "Укажите корректную IPv4-подсеть (/16–/29 для AWG 3.1, адрес сети или .1), например 10.9.9.1/24."
            : "Enter a valid IPv4 subnet (/16–/29 for AWG 3.1, network or .1 host), e.g. 10.9.9.1/24."
    }
    public var p3InvalidEndpointWarn: String {
        isRU
            ? "Укажите корректный IPv4 или доменное имя без схемы и порта (например, vpn.example.com)."
            : "Enter a valid IPv4 address or hostname without scheme or port (e.g. vpn.example.com)."
    }
    public var p3InvalidFail2banDurationWarn: String {
        isRU
            ? "Укажите срок в формате Fail2ban (например, 1y, 2h, 30m, 3600 или -1)."
            : "Enter a valid Fail2ban duration (e.g. 1y, 2h, 30m, 3600, or -1)."
    }
    public var p3InvalidExtraIgnoreWarn: String {
        isRU
            ? "Укажите корректные IP-адреса или CIDR через пробел или запятую."
            : "Enter valid IP addresses or CIDRs separated by spaces or commas."
    }
    public var p1Hint: String {
        isRU
            ? "Данные хранятся локально на вашем Mac и используются только для настройки сервера."
            : "Credentials stay locally on your Mac and are used only to configure your server."
    }

    // MARK: - Step 2: Hardening

    public var p2ChangePassTitle: String {
        isRU ? "Сменить пароль root" : "Change Root Password"
    }
    public var p2ChangePassSub: String {
        isRU
            ? "Рекомендуется заменить выданный хостером пароль на длинный криптостойкий пароль."
            : "Recommended: replace the provider's initial password with a strong generated password."
    }
    public var p2NewPassLabel: String {
        isRU ? "Новый пароль root" : "New Root Password"
    }
    public var p2GeneratePass: String {
        isRU ? "Сгенерировать" : "Generate"
    }
    public var p2StrengthWeak: String { isRU ? "Слабый" : "Weak" }
    public var p2StrengthGood: String { isRU ? "Хороший" : "Good" }
    public var p2StrengthStrong: String { isRU ? "Надёжный" : "Strong" }
    public var p2PassTooShort: String {
        isRU ? "Минимум 8 символов для пароля root." : "Minimum 8 characters required for root password."
    }
    public var passwordEnglishOnlyWarning: String {
        isRU
            ? "Пароль root вводится только на английской раскладке."
            : "Root password must use English keyboard layout only."
    }

    public var p2ChangePortTitle: String {
        isRU ? "Изменить порт SSH" : "Change SSH Port"
    }
    public var p2ChangePortSub: String {
        isRU
            ? "Переносит SSH с 22 порта на нестандартный до установки VPN и закрывает старый порт после неё."
            : "Moves SSH from port 22 to a custom port before VPN setup and closes port 22 afterward."
    }
    public var p2NewPortLabel: String {
        isRU ? "Новый SSH порт" : "New SSH Port"
    }
    public var p2PickPort: String {
        isRU ? "Подобрать порт" : "Pick Port"
    }
    public var p2PortAvailable: String {
        isRU ? "Формат порта корректен" : "Valid port format"
    }
    public var p2PortInvalid: String {
        isRU ? "Укажите порт от 1 до 65535, кроме 22." : "Enter a port between 1 and 65535, except 22."
    }
    public var p2PortConflictAWG: String {
        isRU
            ? "Порт SSH совпадает с выбранным портом AmneziaWG."
            : "SSH port conflicts with the selected AmneziaWG port."
    }
    public var p2AccessSaveNote: String {
        isRU
            ? "Новый порт и пароль автоматически сохранятся в файл server-access.txt после установки."
            : "The new port and password will be automatically saved to server-access.txt after setup."
    }
    public var p2AccessKeepNote: String {
        isRU
            ? "Текущие учётные данные SSH сохранятся в server-access.txt после установки."
            : "Current SSH credentials will be saved to server-access.txt after setup."
    }
    public var p2AccessSaveDisabledNote: String {
        isRU
            ? "Пароль и порт SSH применяются уже на этапе 1, до экспорта. Запись server-access.txt сейчас отключена на шаге «Устройства» — при необходимости скопируйте пароль кнопкой выше."
            : "The SSH port and root password apply during Stage 1, before export. Saving server-access.txt is currently disabled on the Devices step — copy the password above if needed."
    }
    public var p2CopyPasswordBeforeRunHint: String {
        isRU
            ? "Скопируйте новый пароль до запуска — на сервере он применится на этапе 1, до экспорта."
            : "Copy the new password before starting — it applies on the server during Stage 1, before export."
    }
    public func p2AccessNote(
        saveServerAccessFile: Bool,
        changeRootPassword: Bool,
        changeSSHPort: Bool
    ) -> String {
        if saveServerAccessFile {
            switch (changeRootPassword, changeSSHPort) {
            case (true, true):
                return p2AccessSaveNote
            case (true, false):
                return isRU
                    ? "Новый пароль автоматически сохранится в файл server-access.txt после установки."
                    : "The new password will be automatically saved to server-access.txt after setup."
            case (false, true):
                return isRU
                    ? "Новый порт SSH автоматически сохранится в файл server-access.txt после установки."
                    : "The new SSH port will be automatically saved to server-access.txt after setup."
            case (false, false):
                return p2AccessKeepNote
            }
        } else {
            switch (changeRootPassword, changeSSHPort) {
            case (true, true):
                return p2AccessSaveDisabledNote
            case (true, false):
                return isRU
                    ? "Новый пароль применяется уже на этапе 1, до экспорта. Запись server-access.txt сейчас отключена на шаге «Устройства» — скопируйте пароль кнопкой выше до запуска."
                    : "The new password applies during Stage 1, before export. Saving server-access.txt is currently disabled on the Devices step — copy the password above before starting."
            case (false, true):
                return isRU
                    ? "Новый порт SSH применяется уже на этапе 1, до экспорта. Запись server-access.txt сейчас отключена на шаге «Устройства»."
                    : "The new SSH port applies during Stage 1, before export. Saving server-access.txt is currently disabled on the Devices step."
            case (false, false):
                return isRU
                    ? "Запись server-access.txt отключена на шаге «Устройства». Текущие реквизиты доступа останутся без изменений."
                    : "Saving server-access.txt is disabled on the Devices step. Current SSH credentials will remain unchanged."
            }
        }
    }

    // MARK: - Step 3: VPN & Firewall

    public var p3BaseCardTitle: String {
        isRU ? "Параметры AmneziaWG" : "AmneziaWG Configuration"
    }
    public var p3ProtocolLabel: String { isRU ? "Версия протокола" : "Protocol Version" }
    public var p3PresetLabel: String { isRU ? "Профиль обфускации" : "Obfuscation Preset" }
    public var p3PresetDefault: String { isRU ? "Стандартный" : "Default" }
    public var p3PresetMobile: String { isRU ? "Мобильный" : "Mobile" }
    public var p3UDPPortLabel: String { isRU ? "UDP порт сервера" : "Server UDP Port" }
    public var p3PortAuto: String { isRU ? "Случайный" : "Random" }
    public var p3PortCustom: String { isRU ? "Свой порт" : "Custom Port" }
    public var p3ServerNameLabel: String { isRU ? "Название сервера" : "Server Name" }
    public var p3RoutingLabel: String { isRU ? "Маршрутизация трафика" : "Traffic Routing" }
    public var p3RouteAll: String { isRU ? "Весь трафик" : "All traffic" }
    public var p3RouteAmnezia: String { isRU ? "Только список Amnezia" : "Amnezia split routes" }
    public var p3RouteCustom: String { isRU ? "Выбранные подсети" : "Selected subnets" }
    public var p3CustomCIDRsLabel: String { isRU ? "Подсети через запятую" : "Comma-separated subnets" }
    public var p3CustomCIDRsPlaceholder: String { "10.0.0.0/8, 192.168.0.0/16" }
    public var p3CleanPackagesLabel: String {
        isRU
            ? "Удалить лишние пакеты Ubuntu (рекомендуется)"
            : "Clean up unnecessary Ubuntu packages (recommended)"
    }

    public var p3F2bCardTitle: String {
        isRU ? "Защита SSH через Fail2ban" : "Fail2ban SSH Protection"
    }
    public var p3F2bAutoBadge: String {
        isRU ? "Автонастройка" : "Auto-configured"
    }

    public func p3F2bChips(banTime: String, maxRetry: Int, findTime: String) -> [String] {
        let formattedBan = formatDurationToken(banTime)
        let formattedFind = formatDurationToken(findTime)

        if isRU {
            let mod10 = maxRetry % 10
            let mod100 = maxRetry % 100
            let attemptWord = (mod10 == 1 && mod100 != 11) ? "попытки" : "попыток"
            return [
                "Защита SSH",
                "Бан: \(formattedBan) после \(maxRetry) \(attemptWord)",
                "Окно: \(formattedFind)",
                "Исключения: подсеть AWG + ваш IPv4"
            ]
        } else {
            let retryWord = maxRetry == 1 ? "retry" : "retries"
            return [
                "SSH Protection",
                "Ban: \(formattedBan) after \(maxRetry) \(retryWord)",
                "Find window: \(formattedFind)",
                "Exclusions: AWG subnet + your IPv4"
            ]
        }
    }

    public var p3AdvancedToggle: String {
        isRU ? "Расширенные параметры" : "Advanced Parameters"
    }
    public var p3AdvancedErrorBadge: String {
        isRU ? "Проверьте поля" : "Check fields"
    }
    public var p3SubNetwork: String {
        isRU ? "Сеть и туннель" : "Network & Tunnel"
    }
    public var p3SubProtocol: String {
        isRU ? "Параметры протокола" : "Protocol Options"
    }
    public var p3SubFail2ban: String {
        isRU ? "Политика Fail2ban" : "Fail2ban Policy"
    }
    public var p3SubnetLabel: String { isRU ? "Подсеть туннеля" : "Tunnel Subnet" }
    public var p3DNSLabel: String { isRU ? "DNS для клиентов" : "Client DNS" }
    public var p3IsolateLabel: String {
        isRU ? "Изолировать клиентов друг от друга" : "Isolate clients from each other"
    }
    public var p3NoCPSLabel: String {
        isRU ? "Для macOS (без CPS)" : "For macOS (no CPS)"
    }
    public var p3NoPSKLabel: String {
        isRU ? "Отключить дополнительный ключ шифрования" : "Disable extra encryption key"
    }
    public var p3EndpointLabel: String {
        isRU ? "Свой адрес подключения (необязательно)" : "Custom connection address (optional)"
    }
    public var p3EndpointPlaceholder: String {
        isRU ? "vpn.example.com или IP" : "vpn.example.com or IP"
    }
    public var p3F2bBanTimeLabel: String { isRU ? "Срок блокировки" : "Ban Duration" }
    public var p3F2bFindTimeLabel: String { isRU ? "Период подсчёта ошибок" : "Failure Window" }
    public var p3F2bMaxRetryLabel: String { isRU ? "Максимум ошибок входа" : "Max Login Attempts" }
    public var p3F2bExtraIgnoreLabel: String {
        isRU ? "Дополнительные IP-исключения" : "Additional Excluded IPs"
    }
    public var p3F2bExtraIgnorePlaceholder: String { "198.51.100.0/24 203.0.113.5" }
    public var p3PortConflictError: String {
        isRU
            ? "Выбранный порт AmneziaWG конфликтует с целевым портом SSH."
            : "Selected AmneziaWG port conflicts with the target SSH port."
    }

    // MARK: - Step 4: Clients & Export

    public var p4DevicesCardTitle: String {
        isRU ? "Устройства для подключения" : "Client Devices"
    }
    public var p4AddDevice: String {
        isRU ? "Добавить устройство" : "Add Device"
    }
    public var p4BundledRemovalNote: String {
        isRU
            ? "Комплектные профили будут автоматически удалены с сервера."
            : "Bundled profiles will be automatically removed from the server."
    }
    public var p4InvalidNameWarn: String {
        isRU
            ? "Имя может содержать только латинские буквы, цифры, «_» и «-» (до 63 символов)."
            : "Name may contain only ASCII letters, digits, '_' and '-' (max 63 chars)."
    }
    public var p4DuplicateNameWarn: String {
        isRU ? "Имена устройств должны быть уникальными." : "Device names must be unique."
    }
    public func p4TooManyClientsWarn(maxClients: Int, subnet: String) -> String {
        isRU
            ? "Подсеть \(subnet) вмещает максимум \(maxClients) клиентов."
            : "Subnet \(subnet) supports at most \(maxClients) clients."
    }
    public var p4ExportCardTitle: String {
        isRU ? "Локальный экспорт на Mac" : "Local Export on Mac"
    }
    public var p4FolderLabel: String {
        isRU ? "Папка сохранения" : "Destination Folder"
    }
    public var p4SaveAccessToggle: String {
        isRU ? "Сохранить доступы к серверу" : "Save server access details"
    }
    public var p4PasswordSaveDisabledWarning: String {
        isRU
            ? "Запись server-access.txt отключена, а новый пароль root применится уже на этапе 1 до экспорта — скопируйте пароль до запуска."
            : "Saving server-access.txt is disabled, while the new root password applies in Stage 1 before export — copy the password before starting."
    }
    public var p4CopyNewPasswordButton: String {
        isRU ? "Копировать пароль" : "Copy Password"
    }
    public var p4SaveConfToggle: String {
        isRU ? "Сохранить файлы конфигурации" : "Save configuration files"
    }
    public var p4SaveQRVpnToggle: String {
        isRU ? "Сохранить QR-коды и ссылки для AmneziaVPN" : "Save QR codes and AmneziaVPN links"
    }
    public var p4ExportEmptyFolderWarn: String {
        isRU ? "Укажите папку сохранения." : "Choose a destination folder."
    }
    public var p4ExportNothingSelectedWarn: String {
        isRU ? "Включите хотя бы один тип файлов для экспорта." : "Enable at least one export option."
    }
    public var p4ExportFolderNotWritableWarn: String {
        isRU
            ? "Нет прав на запись в выбранную папку — выберите другую папку на Mac."
            : "Selected destination folder is not writable — choose another folder on your Mac."
    }
    public var p4DeviceNameAccessibility: String {
        isRU ? "Имя устройства" : "Device name"
    }
    public var p4DeviceTypeAccessibility: String {
        isRU ? "Тип устройства" : "Device type"
    }
    public var p4RemoveDeviceAccessibility: String {
        isRU ? "Удалить устройство" : "Remove device"
    }
    public var p4LaunchSummaryTitle: String {
        isRU ? "Сводка перед запуском" : "Pre-Launch Summary"
    }
    public var p4LaunchSummaryServer: String { isRU ? "Сервер" : "Server" }
    public var p4LaunchSummarySSH: String { isRU ? "SSH" : "SSH" }
    public var p4LaunchSummaryProtocol: String { isRU ? "VPN" : "VPN" }
    public var p4LaunchSummaryPasswordRotated: String { isRU ? "новый пароль root" : "new root password" }
    public var p4LaunchSummaryPasswordUnchanged: String { isRU ? "пароль без смены" : "password unchanged" }
    public var p4LaunchSummaryPortRandom: String { isRU ? "случайный порт" : "random port" }
    public var p4LaunchSummaryCleanupNote: String {
        isRU ? "Комплектные профили (my_laptop, my_phone) будут удалены." : "Bundled profiles (my_laptop, my_phone) will be removed."
    }

    // MARK: - Step 5: Deployment

    public func p5ProgressHeader(_ currentStageIndex: Int, total: Int) -> String {
        isRU
            ? "Выполнение: этап \(currentStageIndex) из \(total)"
            : "Progress: stage \(currentStageIndex) of \(total)"
    }
    public func p5FailedHeader(_ stageIndex: Int, total: Int) -> String {
        isRU
            ? "Ошибка: этап \(stageIndex) из \(total)"
            : "Failed: stage \(stageIndex) of \(total)"
    }
    public var p5ShowLog: String { isRU ? "Показать лог" : "Show Log" }
    public var p5LogTitle: String { isRU ? "Журнал установки" : "Deployment Log" }
    public var p5CopyLog: String { isRU ? "Копировать лог" : "Copy Log" }
    public var p5ErrorPrefix: String { isRU ? "Ошибка на этапе:" : "Stage failed:" }
    public var p5CancelConfirm: String {
        isRU ? "Остановить установку?" : "Cancel deployment?"
    }
    public var p5CancelConfirmMessage: String {
        isRU
            ? "Текущая настройка сервера будет прервана. Вы сможете продолжить её позже с этого же этапа."
            : "Current server setup will be interrupted. You can resume from this stage later."
    }
    public var p5CancelConfirmAction: String {
        isRU ? "Остановить" : "Stop Deployment"
    }
    public var quitDuringDeploymentTitle: String {
        isRU ? "Установка ещё выполняется" : "Deployment in Progress"
    }
    public func quitDuringDeploymentMessage(stageTitle: String?) -> String {
        if let stageTitle, !stageTitle.isEmpty {
            return isRU
                ? "Сейчас выполняется этап «\(stageTitle)». Прерывание может оставить сервер в промежуточном состоянии. Точка восстановления будет сохранена, чтобы вы могли продолжить позже."
                : "Stage “\(stageTitle)” is currently running. Quitting now may leave the server in an intermediate state. A resume checkpoint will be saved so you can continue later."
        }
        return isRU
            ? "Сейчас выполняется операция на сервере. Прерывание может оставить его в промежуточном состоянии."
            : "A remote server operation is currently running. Quitting now may leave the server in an intermediate state."
    }
    public var quitStayAction: String {
        isRU ? "Вернуться к установке" : "Return to Deployment"
    }
    public var quitStopAndExitAction: String {
        isRU ? "Прервать и выйти" : "Stop & Quit"
    }

    // MARK: - Step 6: Summary

    public var p6StatusBadge: String {
        isRU ? "Развёртывание завершено" : "Deployment Complete"
    }
    public var p6AccessCardTitle: String {
        isRU ? "Доступ к серверу" : "Server Access"
    }
    public var p6SecurityCardTitle: String {
        isRU ? "Безопасность и сеть" : "Security & Network"
    }
    public var p6ClientsCardTitle: String {
        isRU ? "Экспортированные устройства" : "Exported Devices"
    }
    public var p6SSHLabel: String { "SSH" }
    public var p6PasswordLabel: String { isRU ? "Пароль root" : "Root Password" }
    public var p6CopySSHCommand: String {
        isRU ? "Копировать команду ssh" : "Copy ssh command"
    }
    public var p6UFWPort22Removed: String {
        isRU ? "Порт 22 закрыт" : "Port 22 closed"
    }
    public var p6UFWPort22Unconfirmed: String {
        isRU ? "Порт 22: проверьте UFW" : "Port 22: check UFW"
    }
    public var p6UFWPort22Kept: String {
        isRU ? "SSH защищён файрволом" : "SSH protected by firewall"
    }
    public var p6Fail2banLabel: String { "Fail2ban" }
    public var p6ExclusionsLabel: String {
        isRU ? "Исключения" : "Exclusions"
    }
    public var p6QRButton: String { isRU ? "QR-код" : "QR Code" }
    public var p6CopyVpnButton: String { isRU ? "Копировать vpn://" : "Copy vpn://" }
    public var p6ProtocolPortLabel: String { isRU ? "Протокол и порт" : "Protocol & Port" }
    public var p6AccessFileCompact: String { "server-access.txt" }
    public var p6QRModalSubtitle: String {
        isRU
            ? "Отсканируйте в приложении AmneziaVPN на телефоне"
            : "Scan with the AmneziaVPN mobile app"
    }
    public var p6QRModalConfSubtitle: String {
        isRU
            ? "Отсканируйте в приложении AmneziaWG"
            : "Scan with the AmneziaWG app"
    }
    public var p6NoResultTitle: String {
        isRU ? "Итоги установки недоступны" : "Deployment Summary Unavailable"
    }
    public var p6NoResultSubtitle: String {
        isRU
            ? "Завершённые данные текущей сессии отсутствуют. Вернитесь к настройке или выберите сервер из истории."
            : "No completed deployment data is loaded in this session. Return to setup or pick a server from history."
    }
    public var p6NoResultAction: String {
        isRU ? "К подключению" : "Back to Server Setup"
    }
    public var p6QRUnavailable: String {
        isRU ? "QR-код недоступен для этого профиля." : "QR code is unavailable for this profile."
    }
    public var p6CopiedInline: String { isRU ? "Скопировано" : "Copied" }
    public var p6CopiedSSH: String {
        isRU ? "Команда SSH скопирована" : "SSH command copied"
    }
    public var p6CopiedPassword: String {
        isRU ? "Пароль скопирован" : "Password copied"
    }
    public var p6CopiedVpn: String {
        isRU ? "Ссылка vpn:// скопирована" : "vpn:// URI copied"
    }
    public var p6CopiedLog: String {
        isRU ? "Журнал скопирован" : "Log copied"
    }

    public func p6Fail2banSummary(banTime: String, maxRetry: Int, findTime: String) -> String {
        let formattedBan = formatDurationToken(banTime)
        let formattedFind = formatDurationToken(findTime)
        if isRU {
            let mod10 = maxRetry % 10
            let mod100 = maxRetry % 100
            let word = (mod10 == 1 && mod100 != 11) ? "ошибки" : "ошибок"
            return "Блокировка на \(formattedBan) после \(maxRetry) \(word) за \(formattedFind)"
        } else {
            let word = maxRetry == 1 ? "attempt" : "attempts"
            return "Ban for \(formattedBan) after \(maxRetry) failed \(word) in \(formattedFind)"
        }
    }

    // MARK: - Dynamic Badges, Stage Details, Toasts & Duration Formatting

    public func inspectionBadgeText(_ info: ServerInspection) -> String {
        if info.clientPublicIPv4.isEmpty {
            return info.osPrettyName
        }
        return isRU
            ? "\(info.osPrettyName) · Ваш IP: \(info.clientPublicIPv4)"
            : "\(info.osPrettyName) · Your IP: \(info.clientPublicIPv4)"
    }

    public var p1CleanVPSBadge: String {
        isRU
            ? "Чистая VPS — следов AmneziaWG не найдено"
            : "Clean VPS — no AmneziaWG traces found"
    }

    public func p1ExistingTitle(_ report: ExistingInstallationReport) -> String {
        switch report.kind {
        case .clean:
            return p1CleanVPSBadge
        case .bivlkedInstaller:
            return isRU
                ? "Найдена предыдущая установка"
                : "Previous installation detected"
        case .bivlkedIncomplete:
            return isRU
                ? "Найдена незавершённая установка"
                : "Incomplete installation detected"
        case .thirdPartyAWG:
            return isRU
                ? "Найдена сторонняя установка AmneziaWG"
                : "Third-party AmneziaWG installation detected"
        }
    }

    public func p1ExistingSubtitle(_ report: ExistingInstallationReport) -> String {
        switch report.kind {
        case .clean:
            return ""
        case .bivlkedInstaller:
            return isRU
                ? "Рекомендуется удалить прежнюю установку перед началом настройки."
                : "We recommend removing the previous setup before deploying."
        case .bivlkedIncomplete:
            if !report.hasDeployZapInstaller {
                return isRU
                    ? "Обнаружена незавершённая ручная установка без скрипта DeployZap. Очистите сервер перед новой настройкой."
                    : "An incomplete manual setup was found without DeployZap's installer. Clean up the server before deploying."
            }
            return isRU
                ? "Рекомендуется удалить прежнюю установку перед началом настройки."
                : "We recommend removing the previous setup before deploying."
        case .thirdPartyAWG:
            return isRU
                ? "Рекомендуется очистить сервер перед началом настройки, чтобы избежать конфликтов."
                : "We recommend cleaning up the server before deploying to avoid conflicts."
        }
    }

    public func p1ArtifactLabel(_ artifact: DetectedAWGArtifact) -> String {
        switch artifact {
        case .interfaceAwg0: return isRU ? "Сеть VPN" : "VPN Network"
        case .serverConf: return isRU ? "Конфигурация" : "Configuration"
        case .systemdService: return isRU ? "Служба VPN" : "VPN Service"
        case .bivlkedConfig, .bivlkedManageScript, .bivlkedHelpers:
            return isRU ? "Файлы установщика" : "Installer Files"
        case .bivlkedSetupState: return isRU ? "Незавершённая установка" : "Incomplete Setup"
        case .kernelModule, .amneziaPackages:
            return isRU ? "Компоненты AmneziaWG" : "AmneziaWG Components"
        case .dockerContainer: return isRU ? "Docker-контейнер" : "Docker Container"
        }
    }

    /// Deduplicated, human-friendly artifact chip labels preserving discovery order.
    public func p1ArtifactLabels(_ artifacts: [DetectedAWGArtifact]) -> [String] {
        var seen: Set<String> = []
        var result: [String] = []
        for art in artifacts {
            let label = p1ArtifactLabel(art)
            if seen.insert(label).inserted {
                result.append(label)
            }
        }
        return result
    }

    public var p1UninstallBaseButton: String {
        isRU ? "Удалить прежнюю установку" : "Remove Previous Setup"
    }

    public var p1CleanThirdPartyButton: String {
        isRU ? "Очистить сервер" : "Clean Up Server"
    }

    public var p1CleaningInProgress: String {
        isRU ? "Очистка сервера и повторная проверка…" : "Cleaning server & re-checking…"
    }

    public var p1CleanupConfirmTitle: String {
        isRU ? "Удалить предыдущую установку AmneziaWG?" : "Remove previous AmneziaWG installation?"
    }

    public func p1DetectedTunnelsChip(_ tunnels: [String]) -> String {
        let joined = tunnels.joined(separator: ", ")
        return isRU ? "Туннели: \(joined)" : "Tunnels: \(joined)"
    }

    public func p1CleanupConfirmMessage(_ report: ExistingInstallationReport) -> String {
        if report.hasAdditionalTunnels || report.detectedTunnels.count > 1 {
            let tunnelsList = report.detectedTunnels.joined(separator: ", ")
            return isRU
                ? "Все обнаруженные туннели AmneziaWG (\(tunnelsList)) и связанные компоненты будут полностью удалены с сохранением резервной копии на сервере. Доступ по SSH не изменится."
                : "All detected AmneziaWG tunnels (\(tunnelsList)) and related components will be completely removed with a backup saved on the server. SSH access will remain unchanged."
        }
        if report.supportsBaseUninstall {
            return isRU
                ? "Старая установка AmneziaWG будет удалена с сохранением резервной копии на сервере. Доступ по SSH не изменится."
                : "The previous AmneziaWG installation will be removed with a backup saved on the server. SSH access will remain unchanged."
        } else {
            return isRU
                ? "Сторонние компоненты AmneziaWG будут удалены с сохранением резервной копии на сервере. Доступ по SSH не изменится."
                : "Third-party AmneziaWG components will be removed with a backup saved on the server. SSH access will remain unchanged."
        }
    }

    public var p1CleanupConfirmAction: String {
        isRU ? "Удалить и очистить" : "Clean Up Now"
    }

    public var p1CleanupDoneToast: String {
        isRU ? "Сервер очищен" : "Server cleaned"
    }

    public func waitingForServerAttempt(_ attempt: Int) -> String {
        isRU
            ? "Ожидаем сервер, попытка подключения #\(attempt)"
            : "Waiting for server, attempt #\(attempt)"
    }

    // MARK: - Step 5 Log Export & Server History

    public var p5SaveLogTxtButton: String {
        isRU ? "Сохранить лог" : "Save Log"
    }

    public var p5SavedLogToast: String {
        isRU ? "Лог сохранён" : "Log saved"
    }

    public var historyCardTitle: String {
        isRU ? "История серверов" : "Recent Servers"
    }

    public var historySubtitle: String {
        isRU
            ? "До 5 последних серверов · старые записи удаляются автоматически"
            : "Up to 5 recent servers · oldest are replaced automatically"
    }

    public var historyResumeButton: String {
        isRU ? "Продолжить" : "Resume"
    }

    public var historyLogButton: String {
        isRU ? "Лог" : "Log"
    }

    public var historyLogHelp: String {
        isRU ? "Сохранить полный лог установки (.txt)" : "Save full deployment log (.txt)"
    }

    public var historyClearAll: String {
        isRU ? "Очистить" : "Clear"
    }

    public var historyRemoveEntry: String {
        isRU ? "Удалить из истории" : "Remove from history"
    }

    public func historyStatusLabel(_ status: ServerHistoryStatus) -> String {
        switch status {
        case .completed:
            return isRU ? "Настроен" : "Completed"
        case .failed(let raw):
            return isRU ? "Сбой на этапе \(raw + 1)" : "Failed at stage \(raw + 1)"
        case .inProgress(let raw):
            return isRU ? "Прервано на этапе \(raw + 1)" : "Interrupted at stage \(raw + 1)"
        }
    }

    public func stageDetail(_ detail: StageDetail) -> String {
        switch detail {
        case .waitingForReboot(_, let attempt):
            return waitingForServerAttempt(attempt)
        }
    }

    public func toastText(_ kind: ToastKind) -> String {
        switch kind {
        case .copiedSSH: return p6CopiedSSH
        case .copiedPassword: return p6CopiedPassword
        case .copiedVpn: return p6CopiedVpn
        case .copiedLog: return p6CopiedLog
        case .serverCleaned: return p1CleanupDoneToast
        case .savedLogFile: return p5SavedLogToast
        case .hostKeyReset: return p1HostKeyResetToast
        }
    }

    public func formatDurationToken(_ token: String) -> String {
        let trimmed = token.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        let lower = trimmed.lowercased()

        guard let suffix = lower.last, suffix.isLetter else {
            return trimmed
        }

        let numberPart = String(lower.dropLast())
        guard let value = Int(numberPart), value >= 0 else {
            return trimmed
        }

        if isRU {
            switch suffix {
            case "y":
                let mod10 = value % 10
                let mod100 = value % 100
                let unit: String
                if mod10 == 1 && mod100 != 11 {
                    unit = "год"
                } else if (2...4).contains(mod10) && !(12...14).contains(mod100) {
                    unit = "года"
                } else {
                    unit = "лет"
                }
                return "\(value) \(unit)"
            case "w":
                return "\(value) нед."
            case "d":
                return "\(value) дн."
            case "h":
                return "\(value) ч"
            case "m":
                return "\(value) мин"
            case "s":
                return "\(value) сек"
            default:
                return trimmed
            }
        } else {
            switch suffix {
            case "y":
                return value == 1 ? "1 year" : "\(value) years"
            case "w":
                return value == 1 ? "1 week" : "\(value) weeks"
            case "d":
                return "\(value)d"
            case "h":
                return "\(value)h"
            case "m":
                return "\(value)m"
            case "s":
                return "\(value)s"
            default:
                return trimmed
            }
        }
    }

    // MARK: - Dynamic User-Facing Errors

    public func errorMessage(_ error: UserFacingError) -> String {
        switch error {
        case .invalidIPAddress:
            return isRU ? "Некорректный IP-адрес" : "Invalid IP address"
        case .hostNotFound:
            return isRU ? "Сервер не найден — проверьте IP или домен" : "Host not found — check IP or domain"
        case .hostKeyMismatch:
            return isRU
                ? "Ключ подлинности сервера изменился — если вы переустанавливали ОС, подтвердите новый ключ"
                : "Server identity key changed — if you reinstalled the OS, confirm the new key"
        case .knownHostsReadFailed(let path):
            return isRU
                ? "Не удалось прочитать файл known_hosts (\(path)) — проверка ключа сервера остановлена"
                : "Failed to read known_hosts (\(path)) — host key verification aborted"
        case .authenticationFailed:
            return isRU ? "Неверный логин или пароль" : "Invalid username or password"
        case .connectionRefused:
            return isRU ? "Порт закрыт — проверьте SSH-порт" : "Connection refused — check SSH port"
        case .connectionTimeout:
            return isRU ? "Сервер не отвечает" : "Server not responding"
        case .networkUnreachable:
            return isRU ? "Нет сети или сервер недоступен" : "Network unreachable or host down"
        case .connectionReset:
            return isRU ? "Соединение сброшено сервером" : "Connection reset by server"
        case .notRootUser:
            return isRU ? "Для настройки требуется пользователь root" : "Root user access is required"
        case .thirdPartyAWGBlocked:
            return isRU
                ? "На сервере найдена сторонняя установка AmneziaWG — сначала очистите сервер на шаге «Сервер»"
                : "Third-party AmneziaWG installation found — clean up the server on the Server step first"
        case .existingInstallationRequiresCleanup:
            return isRU
                ? "На сервере уже есть установка AmneziaWG — удалите её на шаге «Сервер» перед повторной настройкой"
                : "An existing AmneziaWG installation was found — remove it on the Server step before reinstalling"
        case .incompleteManualInstallationRequiresCleanup:
            return isRU
                ? "Найдена незавершённая ручная установка AmneziaWG без установщика DeployZap — сначала очистите сервер на шаге «Сервер»"
                : "An incomplete manual AmneziaWG installation was found without DeployZap's installer — clean up the server on the Server step first"
        case .cleanupResidualArtifactsDetected(let artifacts):
            let labels = artifacts.map { p1ArtifactLabel($0) }.joined(separator: ", ")
            let suffix = labels.isEmpty ? "" : " (\(labels))"
            return isRU
                ? "Скрипт очистки завершился, но повторная проверка всё ещё обнаружила следы AmneziaWG\(suffix) — проверьте журнал очистки"
                : "Cleanup script finished, but re-inspection still detected AmneziaWG traces\(suffix) — review the cleanup log"
        case .sshPortInUse(let port):
            return isRU
                ? "Порт \(port) уже занят другим сервисом на сервере — выберите другой SSH-порт"
                : "SSH port \(port) is already in use on the server — choose another port"
        case .sshPortReconnectFailed(let port):
            return isRU
                ? "Нет подключения к новому SSH-порту \(port)"
                : "Cannot connect to new SSH port \(port)"
        case .sshPortBlockedRolledBack(let port, let oldPort):
            return isRU
                ? "Новый порт \(port) заблокирован со стороны сети — доступ возвращён на порт \(oldPort)"
                : "New port \(port) is unreachable — SSH access was restored on port \(oldPort)"
        case .sshRollbackFailed(let reason, let snapshotPath):
            let detail = reason.isEmpty ? "" : (isRU ? " (\(reason))" : " (\(reason))")
            return isRU
                ? "Не удалось откатить конфигурацию SSH\(detail) — снимок конфигурации сохранён на сервере в \(snapshotPath)"
                : "Failed to roll back SSH configuration\(detail) — config snapshot preserved at \(snapshotPath)"
        case .rebootRequiredBeforeResume(let n):
            return isRU
                ? "Предыдущая перезагрузка #\(n) не была выполнена (boot_id не изменился) — перезагрузите VPS и повторите этап"
                : "Mandatory Reboot #\(n) did not occur (boot_id unchanged) — reboot the VPS before resuming"
        case .rebootVerificationRequired(let n):
            return isRU
                ? "Невозможно подтвердить обязательную перезагрузку #\(n) (отсутствует сохранённый boot_id) — перезагрузите VPS один раз и нажмите «Повторить»"
                : "Cannot verify mandatory Reboot #\(n) (missing saved boot_id) — reboot the VPS once and click Retry"
        case .rebootStateMismatch(let n, let expected, let actual):
            return isRU
                ? "Перезагрузка #\(n) произошла, но этап установщика не завершился (setup_state=\(actual), ожидался \(expected)) — повторите этап"
                : "Reboot #\(n) occurred, but the installer pass did not complete (setup_state=\(actual), expected \(expected)) — retry this stage"
        case .incompleteInstallStateDetected:
            return isRU
                ? "На сервере обнаружены следы незавершённой установки (manage_amneziawg.sh без активного сервиса или конфига awg0) — очистите сервер на шаге «Сервер» и запустите заново"
                : "Incomplete server installation detected (manage_amneziawg.sh without an active awg0 service/config) — clean up the server on the Server step and re-run"
        case .remoteStateReadFailed(let path):
            return isRU
                ? "Не удалось прочитать или сохранить файл состояния на сервере (\(path)) — проверьте доступ по SSH и повторите этап"
                : "Failed to read or save server state file (\(path)) — verify SSH access and retry"
        case .installerSignatureInvalid:
            return isRU
                ? "Не удалось подтвердить цифровую подпись установщика — запуск отменён"
                : "Installer digital signature verification failed — launch aborted"
        case .installerUnsupportedVersion(let version):
            let verSuffix = version.map { " (v\($0))" } ?? ""
            return isRU
                ? "Установщик AmneziaWG\(verSuffix) устарел (требуется v6.3.11+ с поддержкой --no-reboot) — очистите сервер на шаге «Сервер» и запустите установку заново"
                : "AmneziaWG installer\(verSuffix) is outdated (v6.3.11+ with --no-reboot required) — clean up the server on the Server step and run setup again"
        case .aptRepositoryUnavailable:
            return isRU
                ? "Репозиторий Ubuntu/Launchpad временно недоступен (ошибка 503 или загрузки пакетов) — повторите этап чуть позже"
                : "Ubuntu/Launchpad package repository is temporarily unavailable (HTTP 503 or fetch error) — retry this stage shortly"
        case .dnsUpdateFailed:
            return isRU
                ? "Не удалось сохранить настройки DNS на сервере"
                : "Failed to save DNS settings on the server"
        case .bundledProfilesRemovalFailed:
            return isRU
                ? "Не удалось удалить комплектные профили на сервере"
                : "Failed to remove bundled profiles on the server"
        case .fail2banVerificationFailed:
            return isRU
                ? "Не удалось подтвердить активный статус Fail2ban на сервере"
                : "Failed to verify active Fail2ban status on the server"
        case .liveAWGConfigReadFailed(let file, let field):
            return isRU
                ? "Не удалось прочитать параметр \(field) из \(file) на сервере"
                : "Failed to read required field \(field) from \(file) on the server"
        case .ufwRuleConflict(let ruleNumber, let portSpec):
            return isRU
                ? "Правило UFW #\(ruleNumber) блокирует порт \(portSpec) выше разрешающего правила — проверьте политику UFW вручную"
                : "UFW rule #\(ruleNumber) blocks port \(portSpec) before the allow rule — inspect UFW policy manually"
        case .ufwVerificationFailed:
            return isRU
                ? "Не удалось подтвердить правила файрвола на сервере"
                : "Failed to verify firewall rules on the server"
        case .rebootTimeout(let n):
            return isRU
                ? "Сервер не вернулся после перезагрузки #\(n)"
                : "Server did not return after Reboot #\(n)"
        case .configDownloadFailed(let name):
            return isRU
                ? "Не удалось скачать конфиг \(name)"
                : "Failed to download config for \(name)"
        case .clientStateMismatch(let name):
            return isRU
                ? "Профиль \(name) на сервере повреждён или не соответствует выбранным параметрам (PSK/файлы) — очистите сервер и повторите"
                : "Client profile \(name) on the server is incomplete or mismatches requested settings (PSK/files) — clean up and retry"
        case .exportFilesMissing(let name):
            return isRU
                ? "Не найдены выбранные файлы экспорта для \(name)"
                : "Selected export files are missing for \(name)"
        case .localExportFailed(let path):
            return isRU
                ? "Не удалось сохранить файлы в \(path) — проверьте права доступа папки в macOS"
                : "Failed to save files to \(path) — check macOS folder permissions"
        case .localExportDestinationConflict(let path):
            return isRU
                ? "Невозможно экспортировать файлы: путь \(path) уже занят каталогом или несовместимым объектом"
                : "Cannot export files: destination path \(path) is already occupied by a directory or non-regular entry"
        case .localExportRollbackFailed(let path, let backupPath, let leftoverPaths):
            var details: [String] = []
            if let backupPath {
                details.append(isRU ? "резервные копии сохранены в \(backupPath)" : "backups preserved at \(backupPath)")
            }
            if !leftoverPaths.isEmpty {
                let list = leftoverPaths.joined(separator: ", ")
                details.append(isRU ? "оставшиеся файлы: \(list)" : "leftover files: \(list)")
            }
            let suffix = details.isEmpty ? "" : " — " + details.joined(separator: "; ")
            return isRU
                ? "Ошибка сохранения файлов в \(path), и откат завершился не полностью\(suffix)"
                : "Failed to save files to \(path) and rollback was incomplete\(suffix)"
        case .unsupportedOS(let os):
            return isRU
                ? "Неподдерживаемая ОС: \(os) — нужна Ubuntu 24.04 или 26.04"
                : "Unsupported OS: \(os) — Ubuntu 24.04 or 26.04 required"
        case .invalidConfiguration:
            return isRU ? "Проверьте параметры подключения" : "Check connection settings"
        case .cancelled:
            return isRU ? "Отменено пользователем" : "Cancelled by user"
        case .sshOutputLimitExceeded:
            return isRU
                ? "Превышен безопасный лимит вывода SSH-команды (16 МБ) — процесс остановлен"
                : "SSH command output exceeded the 16 MB safety limit — process terminated"
        case .remoteCommandFailed:
            return isRU ? "Ошибка выполнения на сервере" : "Server command failed"
        case .connectionOther(let detail):
            let clean = detail.trimmingCharacters(in: .whitespacesAndNewlines)
            if clean.isEmpty {
                return isRU ? "Ошибка подключения по SSH" : "SSH connection error"
            }
            return isRU ? "Ошибка подключения: \(clean)" : "Connection error: \(clean)"
        }
    }

    // MARK: - Dynamic Orchestrator Log Events

    public func logText(_ message: LogMessage) -> String {
        switch message {
        case .raw(let text):
            return text
        case .stageError(let stageNumber, let error):
            return isRU
                ? "Ошибка на этапе \(stageNumber): \(errorMessage(error))"
                : "Stage \(stageNumber) error: \(errorMessage(error))"
        case .connecting(let user, let host, let port):
            return isRU
                ? "Подключение к \(user)@\(host):\(port)..."
                : "Connecting to \(user)@\(host):\(port)..."
        case .connected(let osPrettyName, let arch):
            return isRU
                ? "Подключено: \(osPrettyName) (\(arch))"
                : "Connected: \(osPrettyName) (\(arch))"
        case .detectedLocalIPv4(let ip):
            return isRU
                ? "Определён ваш публичный IPv4: \(ip)"
                : "Detected your public IPv4: \(ip)"
        case .unsupportedOSWarning(let osID, let osVersion):
            return isRU
                ? "Предупреждение: обнаружена \(osID) \(osVersion) (рекомендуется Ubuntu 24.04 или 26.04)"
                : "Warning: detected \(osID) \(osVersion) (Ubuntu 24.04 or 26.04 recommended)"
        case .vpsCleanConfirmed:
            return isRU
                ? "Проверка VPS: чистая система, следов AmneziaWG не найдено"
                : "VPS check: clean system, no previous AmneziaWG traces found"
        case .previousBivlkedDetected(let version, let proto, let incompleteStep):
            var metaParts: [String] = []
            if let version { metaParts.append("v\(version)") }
            if let proto { metaParts.append("AWG \(proto)") }
            if let incompleteStep {
                metaParts.append(isRU ? "шаг \(incompleteStep)" : "step \(incompleteStep)")
            }
            let meta = metaParts.isEmpty ? "" : " (\(metaParts.joined(separator: ", ")))"
            return isRU
                ? "Внимание: обнаружена предыдущая установка базового скрипта\(meta) — доступно --uninstall"
                : "Warning: previous base script installation detected\(meta) — supports --uninstall"
        case .thirdPartyAWGDetected(let artifacts):
            let list = artifacts.map { p1ArtifactLabel($0) }.joined(separator: ", ")
            return isRU
                ? "Внимание: обнаружена сторонняя установка AmneziaWG (\(list))"
                : "Warning: third-party AmneziaWG installation detected (\(list))"
        case .targetSSHAlreadyActive(let port):
            return isRU
                ? "Целевой SSH-порт \(port) уже активен"
                : "Target SSH port \(port) is already active"
        case .passwordAlreadyUpdatedResumingPort(let port):
            return isRU
                ? "Новый пароль уже активен на порту \(port) — продолжаем перенос SSH-порта"
                : "New password already active on port \(port) — resuming SSH port migration"
        case .updatingRootPassword(let user):
            return isRU
                ? "Обновление пароля для \(user)..."
                : "Updating password for \(user)..."
        case .rootPasswordUpdated:
            return isRU ? "Пароль root обновлён" : "Root password updated"
        case .configuringSSHPort(let port):
            return isRU
                ? "Перенос SSH на порт \(port)..."
                : "Configuring SSH on port \(port)..."
        case .verifyingSSHReconnect(let port):
            return isRU
                ? "Проверка подключения по новому SSH-порту \(port)..."
                : "Verifying SSH reconnect on port \(port)..."
        case .rollingBackSSHPort(let oldPort, let newPort):
            return isRU
                ? "Порт \(newPort) недоступен с Mac — откат SSH обратно на порт \(oldPort)..."
                : "Port \(newPort) unreachable from Mac — rolling SSH back to port \(oldPort)..."
        case .finalizingSSHPort(let port):
            return isRU
                ? "Новый порт \(port) подтверждён — закрытие старого SSH-порта..."
                : "New port \(port) verified — closing previous SSH port..."
        case .confirmingSSHPort(let port):
            return isRU
                ? "Подтверждение нового SSH-подключения на порту \(port)..."
                : "Confirming fresh strict SSH connection on port \(port)..."
        case .reconnectedSSHPort(let port):
            return isRU
                ? "SSH успешно переподключён на порту \(port)"
                : "SSH reconnected on port \(port)"
        case .sshPortUnchanged(let port):
            return isRU
                ? "SSH-порт оставлен без изменений (\(port))"
                : "SSH port unchanged (\(port))"
        case .skippingReboot1(let setupState):
            return isRU
                ? "Пропуск этапа 1 и перезагрузки #1 (состояние установки: \(setupState))"
                : "Skipping pass 1 and reboot #1 (setup state: \(setupState))"
        case .resumingPendingReboot(let rebootNumber):
            return isRU
                ? "Шаг \(rebootNumber) уже завершён на сервере — выполняем отложенную перезагрузку #\(rebootNumber)..."
                : "Pass \(rebootNumber) already completed on server — triggering pending reboot #\(rebootNumber)..."
        case .downloadingInstaller:
            return isRU ? "Загрузка установщика AmneziaWG..." : "Downloading AmneziaWG installer..."
        case .installerSignatureVerified(let comment, let scriptVersion, let blake2b512Hex):
            var extra: [String] = []
            if let scriptVersion, !scriptVersion.isEmpty {
                extra.append(isRU ? "версия \(scriptVersion)" : "v\(scriptVersion)")
            }
            if let blake2b512Hex, !blake2b512Hex.isEmpty {
                extra.append("BLAKE2b-512: \(blake2b512Hex)")
            }
            let suffix = extra.isEmpty ? "" : " (\(extra.joined(separator: ", ")))"
            return isRU
                ? "Подпись установщика подтверждена: \(comment)\(suffix)"
                : "Installer signature verified: \(comment)\(suffix)"
        case .preparingAptSources:
            return isRU
                ? "Настройка параметров отказоустойчивости APT..."
                : "Configuring APT resilience defaults..."
        case .aptSourcesUpdated:
            return isRU
                ? "Параметры отказоустойчивости APT настроены"
                : "APT resilience defaults configured"
        case .retryingTransientAptError(let attempt, let maxAttempts, let waitSeconds):
            return isRU
                ? "Временная ошибка репозитория (503 / сбой загрузки пакетов) — автоповтор \(attempt)/\(maxAttempts) через \(waitSeconds) сек..."
                : "Transient repository error (503 / package fetch failed) — automatic retry \(attempt)/\(maxAttempts) in \(waitSeconds)s..."
        case .retryingSSHRateLimit(let attempt, let maxAttempts, let waitSeconds):
            return isRU
                ? "Ограничение частоты SSH (UFW limit) — повтор подключения \(attempt)/\(maxAttempts) через \(waitSeconds) сек..."
                : "SSH rate limit reached (UFW limit) — retrying connection \(attempt)/\(maxAttempts) in \(waitSeconds)s..."
        case .retryingStateProbe(let target, let attempt, let maxAttempts, let reason, let elapsedSeconds, let waitSeconds):
            return isRU
                ? "Повтор SSH-зонда (\(target), попытка \(attempt)/\(maxAttempts), причина: \(reason), прошло \(elapsedSeconds) сек) через \(waitSeconds) сек..."
                : "Retrying SSH probe (\(target), attempt \(attempt)/\(maxAttempts), reason: \(reason), elapsed \(elapsedSeconds)s) in \(waitSeconds)s..."
        case .runningInstallerStep1(let args):
            return isRU
                ? "Запуск этапа 1 установщика (\(args))..."
                : "Running installer pass 1 (\(args))..."
        case .step1FinishedWaitingReboot1(let exitCode):
            return isRU
                ? "Этап 1 завершён (код \(exitCode)), запуск и ожидание перезагрузки #1..."
                : "Pass 1 finished (exit \(exitCode)), triggering and waiting for reboot #1..."
        case .skippingReboot2(let setupState):
            return isRU
                ? "Пропуск этапа 2 и перезагрузки #2 (состояние установки: \(setupState))"
                : "Skipping pass 2 and reboot #2 (setup state: \(setupState))"
        case .resumingInstallerStep2:
            return isRU ? "Продолжение установки AmneziaWG (этап 2)..." : "Resuming AmneziaWG installer (pass 2)..."
        case .step2FinishedWaitingReboot2(let exitCode):
            return isRU
                ? "Этап 2 завершён (код \(exitCode)), запуск и ожидание перезагрузки #2..."
                : "Pass 2 finished (exit \(exitCode)), triggering and waiting for reboot #2..."
        case .finalizingBaseInstaller:
            return isRU ? "Финализация базовой настройки AmneziaWG..." : "Finalizing AmneziaWG base setup..."
        case .baseInstallerCompleted:
            return isRU ? "Установка AmneziaWG завершена" : "AmneziaWG installation completed"
        case .removingBundledProfiles:
            return isRU ? "Удаление комплектных профилей…" : "Removing bundled profiles…"
        case .bundledProfilesCleaned(let exitCode):
            return isRU
                ? "Комплектные профили удалены (код \(exitCode))"
                : "Bundled profiles cleaned (exit \(exitCode))"
        case .liveAWGConfig(let protocolVersion, let port, let subnetCIDR):
            return isRU
                ? "Активная конфигурация AWG: v\(protocolVersion), UDP :\(port), подсеть \(subnetCIDR)"
                : "Live AWG config: v\(protocolVersion), UDP :\(port), subnet \(subnetCIDR)"
        case .auditingUFWRules:
            return isRU ? "Проверка и очистка правил UFW..." : "Auditing UFW rules..."
        case .ufwRulesVerified:
            return isRU ? "Правила UFW проверены" : "UFW rules verified"
        case .configuringFail2ban(let banTime, let maxRetry, let findTime):
            return isRU
                ? "Настройка Fail2ban (бан: \(formatDurationToken(banTime)), попыток: \(maxRetry), окно: \(formatDurationToken(findTime)))..."
                : "Configuring Fail2ban (ban: \(formatDurationToken(banTime)), maxretry: \(maxRetry), findtime: \(formatDurationToken(findTime)))..."
        case .fail2banActive(let exclusions):
            return isRU
                ? "Fail2ban активен (исключения: \(exclusions))"
                : "Fail2ban active (exclusions: \(exclusions))"
        case .creatingClients(let names):
            return isRU
                ? "Создание профилей устройств: \(names.joined(separator: ", "))..."
                : "Creating client profiles: \(names.joined(separator: ", "))..."
        case .downloadingClientConfigs(let name):
            return isRU
                ? "Загрузка конфигов для \(name)..."
                : "Downloading configs for \(name)..."
        case .savingFilesLocally(let path):
            return isRU
                ? "Сохранение файлов в \(path)..."
                : "Saving files to \(path)..."
        case .allFilesSavedLocally:
            return isRU ? "Все файлы сохранены на Mac" : "All files saved locally on Mac"
        case .rebootVerified(let rebootNumber):
            return isRU
                ? "Перезагрузка #\(rebootNumber) подтверждена, SSH снова доступен"
                : "Reboot #\(rebootNumber) verified, SSH is back online"
        case .historyPersistenceWarning(let detail):
            return isRU
                ? "Предупреждение: не удалось сохранить историю на диск (\(detail)) — после закрытия приложения этот этап может быть недоступен для продолжения."
                : "Warning: failed to save history to disk (\(detail)) — this stage may not be available to resume after closing the app."
        case .sessionLogWriteWarning(let detail):
            return isRU
                ? "Предупреждение: не удалось записать журнал сеанса на диск (\(detail))."
                : "Warning: failed to write the session log to disk (\(detail))."
        }
    }

    public var historyPersistenceFailedBanner: String {
        isRU
            ? "Не удалось обновить файл истории на диске — после закрытия приложения этот этап может быть недоступен для продолжения."
            : "Failed to update server history on disk — this stage may not be available to resume after closing the app."
    }
}
