using DeployZap.Core.Models;

namespace DeployZap.Core.Localization;

public sealed class L10n(AppLanguage language)
{
    private static readonly Dictionary<string, (string Ru, string En)> Values = new(StringComparer.Ordinal)
    {
        ["BrandSubtitle"] = ("Развёртывание AmneziaWG", "AmneziaWG deployment"),
        ["ThemeSystem"] = ("Как в системе", "System"), ["ThemeDark"] = ("Тёмная тема", "Dark"), ["ThemeLight"] = ("Светлая тема", "Light"),
        ["Step0Short"] = ("Старт", "Welcome"), ["Step1Short"] = ("Сервер", "Server"),
        ["Step2Short"] = ("Защита", "Hardening"), ["Step3Short"] = ("VPN и Firewall", "VPN & Firewall"),
        ["Step4Short"] = ("Устройства", "Devices"), ["Step5Short"] = ("Установка", "Deploy"), ["Step6Short"] = ("Готово", "Summary"),
        ["Step0Title"] = ("Быстрая настройка AmneziaWG на вашем VPS", "Fast AmneziaWG Setup on Your VPS"),
        ["Step0Subtitle"] = ("Автоматический мастер: защита SSH, установка AmneziaWG, настройка Fail2ban и экспорт профилей на ПК.", "Automated wizard: SSH hardening, AmneziaWG installation, Fail2ban setup, and local profile export on this PC."),
        ["Step1Title"] = ("Подключение к серверу", "Server Connection"),
        ["Step1Subtitle"] = ("Укажите IP-адрес и исходные учётные данные свежего Ubuntu VPS для проверки доступа.", "Enter the IP address and initial credentials of your fresh Ubuntu VPS to verify access."),
        ["Step2Title"] = ("Базовая защита SSH", "SSH Hardening"),
        ["Step2Subtitle"] = ("Смените пароль root и перенесите SSH на нестандартный порт до запуска установки VPN.", "Change the root password and move SSH to a custom port before installing VPN."),
        ["Step3Title"] = ("Параметры VPN и Fail2ban", "VPN & Fail2ban Settings"),
        ["Step3Subtitle"] = ("Выберите протокол AmneziaWG, маршрутизацию трафика и политику защиты Fail2ban.", "Configure the AmneziaWG protocol, traffic routing, and Fail2ban protection policy."),
        ["Step4Title"] = ("Устройства и экспорт", "Devices & Export"),
        ["Step4Subtitle"] = ("Сформируйте список устройств и выберите папку на ПК для сохранения конфигов и доступов.", "Build your device list and choose a folder on your PC to save configs and access details."),
        ["Step5Title"] = ("Развёртывание сервера", "Deploying Server"),
        ["Step5Subtitle"] = ("Не закрывайте окно: мастер автоматически проходит все этапы, включая две перезагрузки сервера.", "Keep this window open: the wizard runs every stage automatically, including two server reboots."),
        ["Step6Title"] = ("Сервер полностью готов", "Server Ready"),
        ["Step6Subtitle"] = ("Все конфигурации проверены, лишние правила очищены, а файлы сохранены на ваш ПК.", "All configurations are verified, obsolete rules removed, and files saved to your PC."),
        ["Back"] = ("Назад", "Back"), ["Next"] = ("Далее", "Next"), ["StartSetup"] = ("Начать настройку", "Start Setup"),
        ["StartDeployment"] = ("Запустить установку", "Start Deployment"), ["OpenFolder"] = ("Открыть папку", "Open Folder"),
        ["AnotherServer"] = ("Настроить ещё один VPS", "Configure Another VPS"), ["TargetServer"] = ("Целевой VPS", "Target VPS"),
        ["WelcomeRequirements"] = ("Требования: чистый VPS на Ubuntu 24.04 LTS или 26.04 с доступом по root и паролю.", "Requirements: fresh Ubuntu 24.04 LTS or 26.04 VPS with root password access."),
        ["WelcomeCard1Title"] = ("1. Защита SSH до установки", "1. Pre-Install SSH Hardening"),
        ["WelcomeCard1Desc"] = ("Генерирует надёжный пароль root и переносит SSH со стандартного 22 порта на случайный высокий порт.", "Generates a strong root password and moves SSH from port 22 to a randomized high port."),
        ["WelcomeCard2Title"] = ("2. Автоматический AmneziaWG", "2. Unattended AmneziaWG"),
        ["WelcomeCard2Prefix"] = ("Ставит AWG-сервер актуальной версии. Автор скрипта bivlked (", "Installs the latest AWG server version. Script by bivlked ("),
        ["WelcomeCard2Link"] = ("bivlked/amneziawg-installer", "bivlked/amneziawg-installer"), ["WelcomeCard2Suffix"] = (").", ")."),
        ["WelcomeCard3Title"] = ("3. Файрвол и Fail2ban", "3. Firewall & Fail2ban"),
        ["WelcomeCard3Desc"] = ("Удаляет старое правило порта 22 и настраивает Fail2ban для SSH с исключением подсети AWG и вашего IP.", "Removes the stale port 22 rule and configures Fail2ban for SSH, excluding the AWG subnet and your IP."),
        ["WelcomeCard4Title"] = ("4. Устройства и экспорт", "4. Devices & Export"),
        ["WelcomeCard4Desc"] = ("Удаляет комплектные конфиги, создаёт выбранные устройства и сохраняет конфиги + доступы на ПК", "Removes bundled configs, creates your selected devices and saves configs + access details on this PC"),
        ["WelcomeCardTitle"] = ("Полностью автоматическая установка", "Fully automated installation"),
        ["WelcomeCardBody"] = ("Проверка сервера, установка, две перезагрузки, UFW, Fail2ban и экспорт клиентов.", "Server inspection, installation, two reboots, UFW, Fail2ban and client export."),
        ["FeatureSecurity"] = ("Проверенный установщик и безопасная смена SSH-порта", "Verified installer and safe SSH port migration"),
        ["FeaturePrivacy"] = ("Ключи создаются на сервере. Пароли не сохраняются в истории.", "Keys stay on the server. Passwords are never stored in history."),
        ["FeatureExport"] = ("CONF, QR и Amnezia VPN URI для ваших устройств", "CONF, QR and Amnezia VPN URI for your devices"),
        ["RequirementsTitle"] = ("Что понадобится", "Requirements"), ["RequirementsBody"] = ("Ubuntu 24.04 / 26.04 LTS, root-пароль и открытый SSH-доступ.", "Ubuntu 24.04 / 26.04 LTS, root password and SSH access."),
        ["SSHConnectionDetails"] = ("Данные для подключения по SSH", "SSH Connection Details"),
        ["Host"] = ("IP-адрес или домен VPS", "VPS IP Address or Hostname"), ["SSHUser"] = ("Пользователь", "Username"),
        ["CurrentPassword"] = ("Текущий пароль root", "Current Root Password"), ["CurrentSSHPort"] = ("Текущий SSH порт", "Current SSH Port"),
        ["TestConnection"] = ("Проверить соединение", "Test Connection"), ["Testing"] = ("Проверка SSH и ОС...", "Checking SSH & OS..."),
        ["TrustHostKey"] = ("Доверять новому ключу", "Trust New Host Key"), ["P1Hint"] = ("Данные хранятся локально на вашем ПК и используются только для настройки сервера.", "Credentials stay locally on your PC and are used only to configure your server."),
        ["P1UnsupportedOSWarn"] = ("Обнаружена неподдерживаемая ОС. Рекомендуется чистая Ubuntu 24.04 или 26.04.", "Unsupported OS detected. Fresh Ubuntu 24.04 or 26.04 is recommended."),
        ["P1NotRootWarn"] = ("Требуется вход под пользователем root.", "Root user access is required for setup."),
        ["RecentServers"] = ("История серверов", "Recent Servers"), ["HistorySubtitle"] = ("До 5 последних серверов · старые записи удаляются автоматически", "Up to 5 recent servers · oldest are replaced automatically"),
        ["Resume"] = ("Продолжить", "Resume"), ["ResumeDeployment"] = ("Продолжить установку", "Resume Deployment"),
        ["ResumePrompt"] = ("Для продолжения настройки введите пароль root для этого сервера.", "Enter the root password for this server to resume deployment."),
        ["Delete"] = ("Удалить", "Delete"), ["ClearHistory"] = ("Очистить", "Clear"), ["HistoryLog"] = ("Лог", "Log"),
        ["InspectionTitle"] = ("Результат проверки", "Inspection result"), ["CleanServer"] = ("Чистая VPS — следов AmneziaWG не найдено", "Clean VPS — no AmneziaWG traces found"),
        ["CleanupRequired"] = ("Найдена предыдущая установка", "Previous installation detected"),
        ["CleanupConfirmTitle"] = ("Удалить предыдущую установку AmneziaWG?", "Remove previous AmneziaWG installation?"),
        ["CleanupConfirmBody"] = ("Старая установка AmneziaWG будет удалена с сохранением резервной копии на сервере. Доступ по SSH не изменится.", "The previous AmneziaWG installation will be removed with a backup saved on the server. SSH access will remain unchanged."),
        ["Cleanup"] = ("Удалить прежнюю установку", "Remove Previous Setup"), ["Cleaning"] = ("Очистка сервера и повторная проверка…", "Cleaning server & re-checking…"),
        ["Cancel"] = ("Отмена", "Cancel"), ["Close"] = ("Закрыть", "Close"),
        ["ChangePassword"] = ("Сменить пароль root", "Change Root Password"),
        ["ChangePasswordSub"] = ("Рекомендуется заменить выданный хостером пароль на длинный криптостойкий пароль.", "Recommended: replace the provider's initial password with a strong generated password."),
        ["NewPassword"] = ("Новый пароль root", "New Root Password"), ["Generate"] = ("Сгенерировать", "Generate"),
        ["StrengthWeak"] = ("Слабый", "Weak"), ["StrengthGood"] = ("Хороший", "Good"), ["StrengthStrong"] = ("Надёжный", "Strong"),
        ["PasswordTooShort"] = ("Минимум 8 символов для пароля root.", "Minimum 8 characters required for root password."),
        ["PasswordEnglishOnly"] = ("Пароль root вводится только на английской раскладке.", "Root password must use English keyboard layout only."),
        ["CopyPasswordHint"] = ("Скопируйте новый пароль до запуска — на сервере он применится на этапе 1, до экспорта.", "Copy the new password before starting — it applies on the server during Stage 1, before export."),
        ["ChangePort"] = ("Изменить порт SSH", "Change SSH Port"),
        ["ChangePortSub"] = ("Переносит SSH с 22 порта на нестандартный до установки VPN и закрывает старый порт после неё.", "Moves SSH from port 22 to a custom port before VPN setup and closes port 22 afterward."),
        ["NewSSHPort"] = ("Новый SSH порт", "New SSH Port"), ["PickPort"] = ("Подобрать порт", "Pick Port"),
        ["PortAvailable"] = ("Формат порта корректен", "Valid port format"), ["PortInvalid"] = ("Укажите порт от 1 до 65535, кроме 22.", "Enter a port between 1 and 65535, except 22."),
        ["PortConflictAWG"] = ("Порт SSH совпадает с выбранным портом AmneziaWG.", "SSH port conflicts with the selected AmneziaWG port."),
        ["PortWarning"] = ("Сначала откроются оба порта. Старый закроется после проверки нового.", "Both ports open first. The old port closes only after verification."),
        ["AmneziaConfiguration"] = ("Параметры AmneziaWG", "AmneziaWG Configuration"),
        ["Protocol"] = ("Версия протокола", "Protocol Version"), ["AWGPort"] = ("UDP порт сервера", "Server UDP Port"),
        ["PortRandom"] = ("Случайный", "Random"), ["Port443"] = ("443", "443"), ["PortCustom"] = ("Свой порт", "Custom Port"),
        ["Obfuscation"] = ("Профиль обфускации", "Obfuscation Preset"), ["PresetDefault"] = ("Стандартный", "Default"), ["PresetMobile"] = ("Мобильный", "Mobile"),
        ["Routing"] = ("Маршрутизация трафика", "Traffic Routing"), ["RouteAll"] = ("Весь трафик", "All traffic"),
        ["RouteAmnezia"] = ("Только список Amnezia", "Amnezia split routes"), ["RouteCustom"] = ("Выбранные подсети", "Selected subnets"),
        ["CustomRoutes"] = ("Подсети через запятую", "Comma-separated subnets"), ["CustomRoutesPlaceholder"] = ("10.0.0.0/8, 192.168.0.0/16", "10.0.0.0/8, 192.168.0.0/16"),
        ["ServerName"] = ("Название сервера", "Server Name"), ["Advanced"] = ("Расширенные параметры", "Advanced Parameters"),
        ["AdvancedError"] = ("Проверьте поля", "Check fields"), ["NetworkTunnel"] = ("Сеть и туннель", "Network & Tunnel"),
        ["ProtocolOptions"] = ("Параметры протокола", "Protocol Options"), ["Fail2banPolicy"] = ("Политика Fail2ban", "Fail2ban Policy"),
        ["TunnelSubnet"] = ("Подсеть туннеля", "Tunnel Subnet"), ["ClientDNS"] = ("DNS для клиентов", "Client DNS"), ["IPv6Policy"] = ("Политика IPv6", "IPv6 Policy"),
        ["IPv6Disable"] = ("Отключить IPv6", "Disable IPv6"), ["IPv6Host"] = ("Оставить на хосте", "Allow on Host"), ["IPv6Tunnel"] = ("Включить в туннеле", "Enable in Tunnel"),
        ["IsolateClients"] = ("Изолировать клиентов друг от друга", "Isolate clients from each other"),
        ["CleanPackages"] = ("Удалить лишние пакеты Ubuntu (рекомендуется)", "Clean up unnecessary Ubuntu packages (recommended)"),
        ["DisableCPS"] = ("Для macOS (без CPS)", "For macOS (no CPS)"), ["DisablePSK"] = ("Отключить дополнительный ключ шифрования", "Disable extra encryption key"),
        ["CustomEndpoint"] = ("Свой адрес подключения (необязательно)", "Custom connection address (optional)"), ["CustomEndpointPlaceholder"] = ("vpn.example.com или IP", "vpn.example.com or IP"),
        ["Fail2ban"] = ("Fail2ban", "Fail2ban"), ["F2bCardTitle"] = ("Защита SSH через Fail2ban", "Fail2ban SSH Protection"), ["F2bAutoBadge"] = ("Автонастройка", "Auto-configured"),
        ["BanTime"] = ("Срок блокировки", "Ban Duration"), ["FindTime"] = ("Период подсчёта ошибок", "Failure Window"), ["MaxRetry"] = ("Максимум ошибок входа", "Max Login Attempts"),
        ["IgnoreIPs"] = ("Дополнительные IP-исключения", "Additional Excluded IPs"), ["IgnoreIPsPlaceholder"] = ("198.51.100.0/24 203.0.113.5", "198.51.100.0/24 203.0.113.5"),
        ["InvalidDNS"] = ("Укажите корректные IP-адреса DNS через запятую.", "Enter valid comma-separated DNS IP addresses."),
        ["InvalidPort"] = ("Укажите порт от 1 до 65535.", "Enter a port between 1 and 65535."), ["EmptyServerName"] = ("Укажите название сервера.", "Enter a server name."),
        ["InvalidRoutes"] = ("Укажите корректные подсети CIDR через запятую (например, 10.0.0.0/8).", "Enter valid comma-separated CIDR subnets (e.g. 10.0.0.0/8)."),
        ["InvalidSubnet"] = ("Укажите корректную IPv4-подсеть (/16–/30), например 10.9.9.1/24.", "Enter a valid IPv4 subnet (/16–/30), e.g. 10.9.9.1/24."),
        ["InvalidFail2banDuration"] = ("Укажите срок в формате Fail2ban (например, 1y, 2h, 30m, 3600 или -1).", "Enter a valid Fail2ban duration (e.g. 1y, 2h, 30m, 3600, or -1)."),
        ["InvalidIgnoreIPs"] = ("Укажите корректные IP-адреса или CIDR через пробел или запятую.", "Enter valid IP addresses or CIDRs separated by spaces or commas."),
        ["PortConflictError"] = ("Выбранный порт AmneziaWG конфликтует с целевым портом SSH.", "Selected AmneziaWG port conflicts with the target SSH port."),
        ["Devices"] = ("Устройства", "Devices"), ["DevicesCardTitle"] = ("Устройства для подключения", "Client Devices"), ["AddDevice"] = ("Добавить устройство", "Add Device"),
        ["BundledRemovalNote"] = ("Комплектные профили будут автоматически удалены с сервера.", "Bundled profiles will be automatically removed from the server."),
        ["InvalidDeviceName"] = ("Имя может содержать только латинские буквы, цифры, «_» и «-» (до 63 символов).", "Name may contain only ASCII letters, digits, '_' and '-' (max 63 chars)."),
        ["DuplicateDeviceName"] = ("Имена устройств должны быть уникальными.", "Device names must be unique."),
        ["DeviceName"] = ("Имя устройства", "Device name"), ["DeviceType"] = ("Тип устройства", "Device type"), ["Formats"] = ("Файлы", "Formats"),
        ["ExportCardTitle"] = ("Локальный экспорт на ПК", "Local Export on PC"), ["ExportFolder"] = ("Папка сохранения", "Destination Folder"), ["Choose"] = ("Выбрать папку...", "Choose Folder..."),
        ["SaveAccess"] = ("Сохранить доступы к серверу", "Save server access details"), ["SaveConf"] = ("Сохранить файлы конфигурации", "Save configuration files"),
        ["SaveQR"] = ("Сохранить QR-коды и ссылки для AmneziaVPN", "Save QR codes and AmneziaVPN links"),
        ["PasswordSaveDisabledWarning"] = ("Запись server-access.txt отключена, а новый пароль root применится уже на этапе 1 до экспорта — скопируйте пароль до запуска.", "Saving server-access.txt is disabled, while the new root password applies in Stage 1 before export — copy the password before starting."),
        ["CopyPassword"] = ("Копировать пароль", "Copy Password"), ["ExportEmptyFolder"] = ("Укажите папку сохранения.", "Choose a destination folder."),
        ["ExportNotWritable"] = ("Нет прав на запись в выбранную папку — выберите другую папку на ПК.", "Selected destination folder is not writable — choose another folder on your PC."),
        ["ExportNothingSelected"] = ("Включите хотя бы один тип файлов для экспорта.", "Enable at least one export option."),
        ["ExportWarning"] = ("Файлы содержат приватные ключи. Храните их в защищённом месте.", "Files contain private keys. Store them securely."),
        ["LaunchSummaryTitle"] = ("Сводка перед запуском", "Pre-Launch Summary"), ["LaunchServer"] = ("Сервер", "Server"), ["LaunchSSH"] = ("SSH", "SSH"), ["LaunchVPN"] = ("VPN", "VPN"),
        ["NewRootPassword"] = ("новый пароль root", "new root password"), ["PasswordUnchanged"] = ("пароль без смены", "password unchanged"), ["RandomPort"] = ("случайный порт", "random port"),
        ["LaunchCleanupNote"] = ("Комплектные профили (my_laptop, my_phone) будут удалены.", "Bundled profiles (my_laptop, my_phone) will be removed."),
        ["StagePreflight"] = ("Проверка доступа и ОС", "Access & OS Check"), ["StageHardening"] = ("Смена пароля и порта SSH", "Root Password & SSH Port"),
        ["StageBase1"] = ("Подготовка системы и перезагрузка", "System Preparation & Reboot"), ["StageBase2"] = ("Установка AmneziaWG и перезагрузка", "Install AmneziaWG & Reboot"),
        ["StageFinalize"] = ("Финализация сервера AmneziaWG", "Finalize AmneziaWG Server"), ["StagePost"] = ("Настройка файрвола и защиты", "Firewall & Security Setup"),
        ["StageClients"] = ("Профили устройств и экспорт на ПК", "Client Profiles & PC Export"),
        ["ShowLog"] = ("Показать лог", "Show Log"), ["HideLog"] = ("Скрыть лог", "Hide Log"), ["DeploymentLog"] = ("Журнал установки", "Deployment Log"),
        ["CopyLog"] = ("Копировать лог", "Copy Log"), ["SaveLog"] = ("Сохранить лог", "Save Log"), ["CancelDeployment"] = ("Остановить", "Stop Deployment"),
        ["Retry"] = ("Повторить с текущего этапа", "Retry from Failed Stage"), ["CancelConfirmTitle"] = ("Остановить установку?", "Cancel deployment?"),
        ["CancelConfirmBody"] = ("Текущая настройка сервера будет прервана. Вы сможете продолжить её позже с этого же этапа.", "Current server setup will be interrupted. You can resume from this stage later."),
        ["CloseConfirmTitle"] = ("Установка ещё выполняется", "Deployment in Progress"),
        ["CloseConfirmBody"] = ("Сейчас выполняется операция на сервере. Прерывание может оставить его в промежуточном состоянии.", "A remote server operation is currently running. Quitting now may leave the server in an intermediate state."),
        ["ResultAccess"] = ("Доступ к серверу", "Server Access"), ["ResultVPN"] = ("Параметры VPN", "VPN settings"),
        ["ResultSecurity"] = ("Безопасность и сеть", "Security & Network"), ["ResultClients"] = ("Экспортированные устройства", "Exported Devices"),
        ["StatusDeploymentComplete"] = ("Развёртывание завершено", "Deployment Complete"), ["ShowQR"] = ("QR-код", "QR Code"),
        ["Copy"] = ("Копировать", "Copy"), ["Copied"] = ("Скопировано", "Copied"), ["CopySSHCommand"] = ("Копировать команду ssh", "Copy ssh command"),
        ["Password"] = ("Пароль root", "Root Password"), ["Show"] = ("Показать", "Show"), ["Hide"] = ("Скрыть", "Hide"),
        ["UFWPort22Removed"] = ("Порт 22 закрыт", "Port 22 closed"), ["UFWPort22Unconfirmed"] = ("Порт 22: проверьте UFW", "Port 22: check UFW"),
        ["UFWPort22Kept"] = ("SSH защищён файрволом", "SSH protected by firewall"), ["ProtocolPort"] = ("Протокол и порт", "Protocol & Port"), ["Exclusions"] = ("Исключения", "Exclusions"),
        ["QRModalSubtitle"] = ("Отсканируйте в приложении AmneziaVPN на телефоне", "Scan with the AmneziaVPN mobile app"),
        ["QRModalConfSubtitle"] = ("Отсканируйте в приложении AmneziaWG", "Scan with the AmneziaWG app"), ["QRUnavailable"] = ("QR-код недоступен для этого профиля.", "QR code is unavailable for this profile."),
        ["NoResultTitle"] = ("Итоги установки недоступны", "Deployment Summary Unavailable"),
        ["NoResultSubtitle"] = ("Завершённые данные текущей сессии отсутствуют. Вернитесь к настройке или выберите сервер из истории.", "No completed deployment data is loaded in this session. Return to setup or pick a server from history."),
        ["NoResultAction"] = ("К подключению", "Back to Server Setup"), ["AccessFileCompact"] = ("server-access.txt", "server-access.txt"),
        ["HistoryWarning"] = ("Не удалось обновить файл истории на диске — после закрытия приложения этот этап может быть недоступен для продолжения.", "Failed to update server history on disk — this stage may not be available to resume after closing the app."),
        ["LogWarning"] = ("Предупреждение: не удалось записать журнал сеанса на диск.", "Warning: failed to write the session log to disk."),
        ["InvalidConfiguration"] = ("Проверьте параметры подключения", "Check connection settings"), ["OperationCancelled"] = ("Отменено пользователем", "Cancelled by user"), ["UnknownError"] = ("Неизвестная ошибка.", "Unknown error."),
        ["CopiedSSH"] = ("Команда SSH скопирована", "SSH command copied"), ["CopiedPassword"] = ("Пароль скопирован", "Password copied"),
        ["CopiedVpn"] = ("Ссылка vpn:// скопирована", "vpn:// URI copied"), ["CopiedLog"] = ("Журнал скопирован", "Log copied"),
        ["SavedLog"] = ("Лог сохранён", "Log saved"), ["ServerCleaned"] = ("Сервер очищен", "Server cleaned"),
        ["HostKeyReset"] = ("Ключ сервера обновлён", "Server host key updated"),
        ["CleanupConfirmAction"] = ("Удалить и очистить", "Clean Up Now"),
        ["HistoryLogHelp"] = ("Сохранить полный лог установки (.txt)", "Save full deployment log (.txt)"),
        ["RemoveDevice"] = ("Удалить устройство", "Remove device"),
        ["QuitStay"] = ("Вернуться к установке", "Return to Deployment"), ["QuitStop"] = ("Прервать и выйти", "Stop & Quit"),
        ["Done"] = ("Готово", "Done"), ["Failed"] = ("Ошибка", "Failed"), ["Running"] = ("Выполняется", "Running"), ["Pending"] = ("Ожидает", "Pending"),
        ["WaitingReboot"] = ("Ожидаем сервер, попытка подключения", "Waiting for server, attempt"), ["Active"] = ("Активен", "Active"), ["Inactive"] = ("Не активен", "Inactive"),
        ["ErrorPrefix"] = ("Ошибка на этапе:", "Stage failed:"),
    };

    public AppLanguage Language { get; } = language;
    public string this[string key] => Values.TryGetValue(key, out var value)
        ? Language == AppLanguage.Ru ? value.Ru : value.En : key;

    public string StepTitle(WizardStep step) => this[$"Step{(int)step}Title"];
    public string StepShortTitle(WizardStep step) => this[$"Step{(int)step}Short"];
    public string StepSubtitle(WizardStep step) => this[$"Step{(int)step}Subtitle"];
    public string StepProgress(WizardStep step) => Language == AppLanguage.Ru
        ? $"Шаг {step.DisplayNumber()} из 7"
        : $"Step {step.DisplayNumber()} of 7";

    public string DevicesCount(int count)
    {
        if (Language != AppLanguage.Ru) return count == 1 ? "1 device" : $"{count} devices";
        var mod10 = count % 10;
        var mod100 = count % 100;
        var word = mod10 == 1 && mod100 != 11 ? "устройство" : mod10 is >= 2 and <= 4 && mod100 is < 12 or > 14 ? "устройства" : "устройств";
        return $"{count} {word}";
    }

    public string FormatDurationToken(string token)
    {
        var trimmed = token.Trim();
        if (trimmed.Length == 0 || !char.IsLetter(trimmed[^1])) return trimmed;
        var suffix = char.ToLowerInvariant(trimmed[^1]);
        if (!int.TryParse(trimmed[..^1], out var value) || value < 0) return trimmed;
        if (Language != AppLanguage.Ru) return suffix switch
        {
            'y' => value == 1 ? "1 year" : $"{value} years", 'w' => value == 1 ? "1 week" : $"{value} weeks",
            'd' => $"{value}d", 'h' => $"{value}h", 'm' => $"{value}m", 's' => $"{value}s", _ => trimmed
        };
        return suffix switch
        {
            'y' => $"{value} {(value % 10 == 1 && value % 100 != 11 ? "год" : value % 10 is >= 2 and <= 4 && value % 100 is < 12 or > 14 ? "года" : "лет")}",
            'w' => $"{value} нед.", 'd' => $"{value} дн.", 'h' => $"{value} ч", 'm' => $"{value} мин", 's' => $"{value} сек", _ => trimmed
        };
    }

    public IReadOnlyList<string> Fail2BanChips(string banTime, int maxRetry, string findTime)
    {
        var ban = FormatDurationToken(banTime);
        var find = FormatDurationToken(findTime);
        if (Language != AppLanguage.Ru)
            return ["SSH Protection", $"Ban: {ban} after {maxRetry} {(maxRetry == 1 ? "retry" : "retries")}", $"Find window: {find}", "Exclusions: AWG subnet + your IPv4"];
        var attempts = maxRetry % 10 == 1 && maxRetry % 100 != 11 ? "попытки" : "попыток";
        return ["Защита SSH", $"Бан: {ban} после {maxRetry} {attempts}", $"Окно: {find}", "Исключения: подсеть AWG + ваш IPv4"];
    }

    public string Fail2banSummary(string banTime, int maxRetry, string findTime)
    {
        var ban = FormatDurationToken(banTime);
        var find = FormatDurationToken(findTime);
        if (Language != AppLanguage.Ru) return $"Ban for {ban} after {maxRetry} failed {(maxRetry == 1 ? "attempt" : "attempts")} in {find}";
        var word = maxRetry % 10 == 1 && maxRetry % 100 != 11 ? "ошибки" : "ошибок";
        return $"Блокировка на {ban} после {maxRetry} {word} за {find}";
    }

    public string AccessNote(bool saveAccess, bool changePassword, bool changePort)
    {
        if (saveAccess)
        {
            if (changePassword && changePort) return Language == AppLanguage.Ru
                ? "Новый порт и пароль автоматически сохранятся в файл server-access.txt после установки."
                : "The new port and password will be automatically saved to server-access.txt after setup.";
            if (changePassword) return Language == AppLanguage.Ru
                ? "Новый пароль автоматически сохранится в файл server-access.txt после установки."
                : "The new password will be automatically saved to server-access.txt after setup.";
            if (changePort) return Language == AppLanguage.Ru
                ? "Новый порт SSH автоматически сохранится в файл server-access.txt после установки."
                : "The new SSH port will be automatically saved to server-access.txt after setup.";
            return Language == AppLanguage.Ru
                ? "Текущие учётные данные SSH сохранятся в server-access.txt после установки."
                : "Current SSH credentials will be saved to server-access.txt after setup.";
        }
        if (changePassword && changePort) return Language == AppLanguage.Ru
            ? "Пароль и порт SSH применяются уже на этапе 1, до экспорта. Запись server-access.txt сейчас отключена на Шаге 4 — при необходимости скопируйте пароль кнопкой выше."
            : "The SSH port and root password apply during Stage 1, before export. Saving server-access.txt is currently disabled on Step 4 — copy the password above if needed.";
        if (changePassword) return Language == AppLanguage.Ru
            ? "Новый пароль применяется уже на этапе 1, до экспорта. Запись server-access.txt сейчас отключена на Шаге 4 — скопируйте пароль кнопкой выше до запуска."
            : "The new password applies during Stage 1, before export. Saving server-access.txt is currently disabled on Step 4 — copy the password above before starting.";
        if (changePort) return Language == AppLanguage.Ru
            ? "Новый порт SSH применяется уже на этапе 1, до экспорта. Запись server-access.txt сейчас отключена на Шаге 4."
            : "The new SSH port applies during Stage 1, before export. Saving server-access.txt is currently disabled on Step 4.";
        return Language == AppLanguage.Ru
            ? "Запись server-access.txt отключена на Шаге 4. Текущие реквизиты доступа останутся без изменений."
            : "Saving server-access.txt is disabled on Step 4. Current SSH credentials will remain unchanged.";
    }

    public string HistoryStatus(ServerHistoryStatus status) => status.Kind switch
    {
        ServerHistoryStatusKind.Completed => Language == AppLanguage.Ru ? "Настроен" : "Completed",
        ServerHistoryStatusKind.Failed => Language == AppLanguage.Ru ? $"Сбой на этапе {(status.StageRaw ?? 0) + 1}" : $"Failed at stage {(status.StageRaw ?? 0) + 1}",
        _ => Language == AppLanguage.Ru ? $"Прервано на этапе {(status.StageRaw ?? 0) + 1}" : $"Interrupted at stage {(status.StageRaw ?? 0) + 1}"
    };

    public string StageTitle(PipelineStageId stage) => stage switch
    {
        PipelineStageId.Preflight => this["StagePreflight"], PipelineStageId.Hardening => this["StageHardening"],
        PipelineStageId.BaseStep1Reboot1 => this["StageBase1"], PipelineStageId.BaseStep2Reboot2 => this["StageBase2"],
        PipelineStageId.BaseFinalize => this["StageFinalize"], PipelineStageId.PostHardening => this["StagePost"],
        _ => this["StageClients"]
    };

    public string ArtifactLabel(DetectedAWGArtifact artifact) => artifact switch
    {
        DetectedAWGArtifact.InterfaceAwg0 => Language == AppLanguage.Ru ? "Сеть VPN" : "VPN Network",
        DetectedAWGArtifact.ServerConf => Language == AppLanguage.Ru ? "Конфигурация" : "Configuration",
        DetectedAWGArtifact.SystemdService => Language == AppLanguage.Ru ? "Служба VPN" : "VPN Service",
        DetectedAWGArtifact.BivlkedConfig or DetectedAWGArtifact.BivlkedManageScript or DetectedAWGArtifact.BivlkedHelpers =>
            Language == AppLanguage.Ru ? "Файлы установщика" : "Installer Files",
        DetectedAWGArtifact.BivlkedSetupState => Language == AppLanguage.Ru ? "Незавершённая установка" : "Incomplete Setup",
        DetectedAWGArtifact.KernelModule or DetectedAWGArtifact.AmneziaPackages =>
            Language == AppLanguage.Ru ? "Компоненты AmneziaWG" : "AmneziaWG Components",
        _ => Language == AppLanguage.Ru ? "Docker-контейнер" : "Docker Container"
    };

    public IReadOnlyList<string> ArtifactLabels(IEnumerable<DetectedAWGArtifact> artifacts)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var labels = new List<string>();
        foreach (var artifact in artifacts)
        {
            var label = ArtifactLabel(artifact);
            if (seen.Add(label)) labels.Add(label);
        }
        return labels;
    }

    private string CleanupResidualError(UserFacingError error, bool ru)
    {
        var labels = ArtifactLabels(error.Artifacts ?? []);
        var suffix = labels.Count == 0 ? string.Empty : $" ({string.Join(", ", labels)})";
        return ru
            ? $"Скрипт очистки завершился, но повторная проверка всё ещё обнаружила следы AmneziaWG{suffix} — проверьте журнал очистки"
            : $"Cleanup script finished, but re-inspection still detected AmneziaWG traces{suffix} — review the cleanup log";
    }

    public string DetectedTunnelsChip(IEnumerable<string> tunnels)
    {
        var joined = string.Join(", ", tunnels);
        return Language == AppLanguage.Ru ? $"Туннели: {joined}" : $"Tunnels: {joined}";
    }

    public string CleanupConfirmMessage(ExistingInstallationReport report)
    {
        var ru = Language == AppLanguage.Ru;
        if (report.HasAdditionalTunnels || report.TunnelList.Count > 1)
        {
            var tunnels = string.Join(", ", report.TunnelList);
            return ru
                ? $"Все обнаруженные туннели AmneziaWG ({tunnels}) и связанные компоненты будут полностью удалены с сохранением резервной копии на сервере. Доступ по SSH не изменится."
                : $"All detected AmneziaWG tunnels ({tunnels}) and related components will be completely removed with a backup saved on the server. SSH access will remain unchanged.";
        }
        if (report.SupportsBaseUninstall)
            return ru
                ? "Старая установка AmneziaWG будет удалена с сохранением резервной копии на сервере. Доступ по SSH не изменится."
                : "The previous AmneziaWG installation will be removed with a backup saved on the server. SSH access will remain unchanged.";
        return ru
            ? "Сторонние компоненты AmneziaWG будут удалены с сохранением резервной копии на сервере. Доступ по SSH не изменится."
            : "Third-party AmneziaWG components will be removed with a backup saved on the server. SSH access will remain unchanged.";
    }

    public string QuitMessage(string? stageTitle)
    {
        var ru = Language == AppLanguage.Ru;
        if (!string.IsNullOrWhiteSpace(stageTitle))
            return ru
                ? $"Сейчас выполняется этап «{stageTitle}». Прерывание может оставить сервер в промежуточном состоянии. Точка восстановления будет сохранена, чтобы вы могли продолжить позже."
                : $"Stage “{stageTitle}” is currently running. Quitting now may leave the server in an intermediate state. A resume checkpoint will be saved so you can continue later.";
        return this["CloseConfirmBody"];
    }

    public string Error(UserFacingError? error)
    {
        if (error is null) return string.Empty;
        var ru = Language == AppLanguage.Ru;
        var port = error.Port != 0 ? error.Port : error.Number;
        return error.Code switch
        {
            UserFacingErrorCode.InvalidIPAddress => ru ? "Некорректный IP-адрес" : "Invalid IP address",
            UserFacingErrorCode.HostNotFound => ru ? "Сервер не найден — проверьте IP или домен" : "Host not found — check IP or domain",
            UserFacingErrorCode.HostKeyMismatch => ru
                ? "Ключ подлинности сервера изменился — если вы переустанавливали ОС, подтвердите новый ключ"
                : "Server identity key changed — if you reinstalled the OS, confirm the new key",
            UserFacingErrorCode.KnownHostsReadFailed => ru
                ? $"Не удалось прочитать файл known_hosts ({error.Path}) — проверка ключа сервера остановлена"
                : $"Failed to read known_hosts ({error.Path}) — host key verification aborted",
            UserFacingErrorCode.AuthenticationFailed => ru ? "Неверный логин или пароль" : "Invalid username or password",
            UserFacingErrorCode.ConnectionRefused => ru ? "Порт закрыт — проверьте SSH-порт" : "Connection refused — check SSH port",
            UserFacingErrorCode.ConnectionTimeout => ru ? "Сервер не отвечает" : "Server not responding",
            UserFacingErrorCode.NetworkUnreachable => ru ? "Нет сети или сервер недоступен" : "Network unreachable or host down",
            UserFacingErrorCode.ConnectionReset => ru ? "Соединение сброшено сервером" : "Connection reset by server",
            UserFacingErrorCode.NotRootUser => ru ? "Для настройки требуется пользователь root" : "Root user access is required",
            UserFacingErrorCode.ThirdPartyAWGBlocked => ru
                ? "На сервере найдена сторонняя установка AmneziaWG — сначала очистите сервер на Шаге 1"
                : "Third-party AmneziaWG installation found — clean up the server on Step 1 first",
            UserFacingErrorCode.ExistingInstallationRequiresCleanup => ru
                ? "На сервере уже есть установка AmneziaWG — удалите её на Шаге 1 перед повторной настройкой"
                : "An existing AmneziaWG installation was found — remove it on Step 1 before reinstalling",
            UserFacingErrorCode.IncompleteManualInstallationRequiresCleanup => ru
                ? "Найдена незавершённая ручная установка AmneziaWG без установщика DeployZap — сначала очистите сервер на Шаге 1"
                : "An incomplete manual AmneziaWG installation was found without DeployZap's installer — clean up the server on Step 1 first",
            UserFacingErrorCode.CleanupResidualArtifactsDetected => CleanupResidualError(error, ru),
            UserFacingErrorCode.SSHPortInUse => ru
                ? $"Порт {port} уже занят другим сервисом на сервере — выберите другой SSH-порт"
                : $"SSH port {port} is already in use on the server — choose another port",
            UserFacingErrorCode.SSHPortReconnectFailed => ru
                ? $"Нет подключения к новому SSH-порту {port}"
                : $"Cannot connect to new SSH port {port}",
            UserFacingErrorCode.SSHPortBlockedRolledBack => ru
                ? $"Новый порт {error.Port} заблокирован со стороны сети — доступ возвращён на порт {error.OldPort}"
                : $"New port {error.Port} is unreachable — SSH access was restored on port {error.OldPort}",
            UserFacingErrorCode.SSHRollbackFailed => ru
                ? $"Не удалось откатить конфигурацию SSH{(string.IsNullOrWhiteSpace(error.Detail) ? "" : $" ({error.Detail})")} — снимок конфигурации сохранён на сервере в {error.Path}"
                : $"Failed to roll back SSH configuration{(string.IsNullOrWhiteSpace(error.Detail) ? "" : $" ({error.Detail})")} — config snapshot preserved at {error.Path}",
            UserFacingErrorCode.RebootRequiredBeforeResume => ru
                ? $"Предыдущая перезагрузка #{error.Number} не была выполнена (boot_id не изменился) — перезагрузите VPS и повторите этап"
                : $"Mandatory Reboot #{error.Number} did not occur (boot_id unchanged) — reboot the VPS before resuming",
            UserFacingErrorCode.RebootVerificationRequired => ru
                ? $"Невозможно подтвердить обязательную перезагрузку #{error.Number} (отсутствует сохранённый boot_id) — перезагрузите VPS один раз и нажмите «Повторить»"
                : $"Cannot verify mandatory Reboot #{error.Number} (missing saved boot_id) — reboot the VPS once and click Retry",
            UserFacingErrorCode.RebootStateMismatch => ru
                ? $"Перезагрузка #{error.Number} произошла, но этап установщика не завершился (setup_state={error.Actual}, ожидался {error.Expected}) — повторите этап"
                : $"Reboot #{error.Number} occurred, but the installer pass did not complete (setup_state={error.Actual}, expected {error.Expected}) — retry this stage",
            UserFacingErrorCode.IncompleteInstallStateDetected => ru
                ? "На сервере обнаружены следы незавершённой установки (manage_amneziawg.sh без активного сервиса или конфига awg0) — очистите сервер на Шаге 1 и запустите заново"
                : "Incomplete server installation detected (manage_amneziawg.sh without an active awg0 service/config) — clean up the server on Step 1 and re-run",
            UserFacingErrorCode.RemoteStateReadFailed => ru
                ? $"Не удалось прочитать или сохранить файл состояния на сервере ({error.Path}) — проверьте доступ по SSH и повторите этап"
                : $"Failed to read or save server state file ({error.Path}) — verify SSH access and retry",
            UserFacingErrorCode.InstallerSignatureInvalid => ru
                ? "Не удалось подтвердить цифровую подпись установщика — запуск отменён"
                : "Installer digital signature verification failed — launch aborted",
            UserFacingErrorCode.InstallerUnsupportedVersion => ru
                ? $"Установщик AmneziaWG{(string.IsNullOrWhiteSpace(error.Detail) ? "" : $" (v{error.Detail})")} устарел (требуется v6.3.11+ с поддержкой --no-reboot) — очистите сервер на шаге «Сервер» и запустите установку заново"
                : $"AmneziaWG installer{(string.IsNullOrWhiteSpace(error.Detail) ? "" : $" (v{error.Detail})")} is outdated (v6.3.11+ with --no-reboot required) — clean up the server on the Server step and run setup again",
            UserFacingErrorCode.AptRepositoryUnavailable => ru
                ? "Репозиторий Ubuntu/Launchpad временно недоступен (ошибка 503 или загрузки пакетов) — повторите этап чуть позже"
                : "Ubuntu/Launchpad package repository is temporarily unavailable (HTTP 503 or fetch error) — retry this stage shortly",
            UserFacingErrorCode.DnsUpdateFailed => ru ? "Не удалось сохранить настройки DNS на сервере" : "Failed to save DNS settings on the server",
            UserFacingErrorCode.BundledProfilesRemovalFailed => ru ? "Не удалось удалить комплектные профили на сервере" : "Failed to remove bundled profiles on the server",
            UserFacingErrorCode.Fail2banVerificationFailed => ru ? "Не удалось подтвердить активный статус Fail2ban на сервере" : "Failed to verify active Fail2ban status on the server",
            UserFacingErrorCode.LiveAWGConfigReadFailed => ru
                ? $"Не удалось прочитать параметр {error.Detail} из {error.Path} на сервере"
                : $"Failed to read required field {error.Detail} from {error.Path} on the server",
            UserFacingErrorCode.UfwRuleConflict => ru
                ? $"Правило UFW #{error.Number} блокирует порт {error.Detail} выше разрешающего правила — проверьте политику UFW вручную"
                : $"UFW rule #{error.Number} blocks port {error.Detail} before the allow rule — inspect UFW policy manually",
            UserFacingErrorCode.UfwVerificationFailed => ru ? "Не удалось подтвердить правила файрвола на сервере" : "Failed to verify firewall rules on the server",
            UserFacingErrorCode.RebootTimeout => ru ? $"Сервер не вернулся после перезагрузки #{error.Number}" : $"Server did not return after Reboot #{error.Number}",
            UserFacingErrorCode.ConfigDownloadFailed => ru ? $"Не удалось скачать конфиг {error.Detail}" : $"Failed to download config for {error.Detail}",
            UserFacingErrorCode.ClientStateMismatch => ru
                ? $"Профиль {error.Detail} на сервере повреждён или не соответствует выбранным параметрам (PSK/файлы) — очистите сервер и повторите"
                : $"Client profile {error.Detail} on the server is incomplete or mismatches requested settings (PSK/files) — clean up and retry",
            UserFacingErrorCode.ExportFilesMissing => ru ? $"Не найдены выбранные файлы экспорта для {error.Detail}" : $"Selected export files are missing for {error.Detail}",
            UserFacingErrorCode.LocalExportFailed => (ru
                ? $"Не удалось сохранить файлы в {error.Path} — проверьте права доступа папки в Windows"
                : $"Failed to save files to {error.Path} — check Windows folder permissions")
                + (string.IsNullOrWhiteSpace(error.Detail) ? string.Empty : $" ({error.Detail})"),
            UserFacingErrorCode.LocalExportDestinationConflict => ru
                ? $"Невозможно экспортировать файлы: путь {error.Path} уже занят каталогом или несовместимым объектом"
                : $"Cannot export files: destination path {error.Path} is already occupied by a directory or non-regular entry",
            UserFacingErrorCode.LocalExportRollbackFailed => FormatRollback(error, ru),
            UserFacingErrorCode.UnsupportedOS => ru
                ? $"Неподдерживаемая ОС: {error.Detail} — нужна Ubuntu 24.04 или 26.04"
                : $"Unsupported OS: {error.Detail} — Ubuntu 24.04 or 26.04 required",
            UserFacingErrorCode.InvalidConfiguration => this["InvalidConfiguration"],
            UserFacingErrorCode.Cancelled => this["OperationCancelled"],
            UserFacingErrorCode.SSHOutputLimitExceeded => ru
                ? "Превышен безопасный лимит вывода SSH-команды (16 МБ) — процесс остановлен"
                : "SSH command output exceeded the 16 MB safety limit — process terminated",
            UserFacingErrorCode.RemoteCommandFailed => ru ? "Ошибка выполнения на сервере" : "Server command failed",
            UserFacingErrorCode.ConnectionOther => string.IsNullOrWhiteSpace(error.Detail)
                ? ru ? "Ошибка подключения по SSH" : "SSH connection error"
                : ru ? $"Ошибка подключения: {error.Detail.Trim()}" : $"Connection error: {error.Detail.Trim()}",
            UserFacingErrorCode.OpenSSHClientMissing => ru
                ? "Не найден клиент SSH. В комплекте DeployZap нет ssh.exe, и системный клиент OpenSSH тоже не установлен."
                : "SSH client was not found. DeployZap's bundled ssh.exe is missing, and the Windows OpenSSH client is not installed.",
            UserFacingErrorCode.AskpassMissing => ru ? "DeployZap.Askpass.exe не найден рядом с приложением." : "DeployZap.Askpass.exe is missing next to the application.",
            _ => string.IsNullOrWhiteSpace(error.Detail) ? this["UnknownError"] : error.Detail
        };
    }

    private static string FormatRollback(UserFacingError error, bool ru)
    {
        var details = new List<string>();
        if (!string.IsNullOrWhiteSpace(error.Detail))
            details.Add(ru ? $"резервные копии сохранены в {error.Detail}" : $"backups preserved at {error.Detail}");
        if (error.Leftovers is { Count: > 0 })
        {
            var list = string.Join(", ", error.Leftovers);
            details.Add(ru ? $"оставшиеся файлы: {list}" : $"leftover files: {list}");
        }
        var suffix = details.Count == 0 ? string.Empty : " — " + string.Join("; ", details);
        return ru
            ? $"Ошибка сохранения файлов в {error.Path}, и откат завершился не полностью{suffix}"
            : $"Failed to save files to {error.Path} and rollback was incomplete{suffix}";
    }

    public string Log(LogMessage message)
    {
        if (message.Kind == LogMessageKind.Raw) return message.Text ?? string.Empty;
        var args = message.Arguments ?? [];
        string Arg(int index) => index < args.Count ? args[index] : string.Empty;
        var ru = Language == AppLanguage.Ru;
        return message.Kind switch
        {
            LogMessageKind.StageError => ru
                ? $"Ошибка на этапе {Arg(0)}: {(message.Error is null ? Arg(1) : Error(message.Error))}"
                : $"Stage {Arg(0)} error: {(message.Error is null ? Arg(1) : Error(message.Error))}",
            LogMessageKind.Connecting => ru ? $"Подключение к {Arg(0)}@{Arg(1)}:{Arg(2)}..." : $"Connecting to {Arg(0)}@{Arg(1)}:{Arg(2)}...",
            LogMessageKind.Connected => ru ? $"Подключено: {Arg(0)} ({Arg(1)})" : $"Connected: {Arg(0)} ({Arg(1)})",
            LogMessageKind.DetectedLocalIPv4 => ru ? $"Определён ваш публичный IPv4: {Arg(0)}" : $"Detected your public IPv4: {Arg(0)}",
            LogMessageKind.UnsupportedOSWarning => ru
                ? $"Предупреждение: обнаружена {Arg(0)} {Arg(1)} (рекомендуется Ubuntu 24.04 или 26.04)"
                : $"Warning: detected {Arg(0)} {Arg(1)} (Ubuntu 24.04 or 26.04 recommended)",
            LogMessageKind.VpsCleanConfirmed => ru ? "Проверка VPS: чистая система, следов AmneziaWG не найдено" : "VPS check: clean system, no previous AmneziaWG traces found",
            LogMessageKind.PreviousBivlkedDetected => FormatPreviousInstall(args, ru),
            LogMessageKind.ThirdPartyAWGDetected => FormatThirdParty(args, ru),
            LogMessageKind.TargetSSHAlreadyActive => ru ? $"Целевой SSH-порт {Arg(0)} уже активен" : $"Target SSH port {Arg(0)} is already active",
            LogMessageKind.PasswordAlreadyUpdatedResumingPort => ru
                ? $"Новый пароль уже активен на порту {Arg(0)} — продолжаем перенос SSH-порта"
                : $"New password already active on port {Arg(0)} — resuming SSH port migration",
            LogMessageKind.UpdatingRootPassword => ru ? $"Обновление пароля для {Arg(0)}..." : $"Updating password for {Arg(0)}...",
            LogMessageKind.RootPasswordUpdated => ru ? "Пароль root обновлён" : "Root password updated",
            LogMessageKind.ConfiguringSSHPort => ru ? $"Перенос SSH на порт {Arg(0)}..." : $"Configuring SSH on port {Arg(0)}...",
            LogMessageKind.VerifyingSSHReconnect => ru ? $"Проверка подключения по новому SSH-порту {Arg(0)}..." : $"Verifying SSH reconnect on port {Arg(0)}...",
            LogMessageKind.RollingBackSSHPort => ru
                ? $"Порт {Arg(1)} недоступен с этого ПК — откат SSH обратно на порт {Arg(0)}..."
                : $"Port {Arg(1)} unreachable from this PC — rolling SSH back to port {Arg(0)}...",
            LogMessageKind.FinalizingSSHPort => ru ? $"Новый порт {Arg(0)} подтверждён — закрытие старого SSH-порта..." : $"New port {Arg(0)} verified — closing previous SSH port...",
            LogMessageKind.ReconnectedSSHPort => ru ? $"SSH успешно переподключён на порту {Arg(0)}" : $"SSH reconnected on port {Arg(0)}",
            LogMessageKind.SSHPortUnchanged => ru ? $"SSH-порт оставлен без изменений ({Arg(0)})" : $"SSH port unchanged ({Arg(0)})",
            LogMessageKind.SkippingReboot1 => ru ? $"Пропуск этапа 1 и перезагрузки #1 (состояние установки: {Arg(0)})" : $"Skipping pass 1 and reboot #1 (setup state: {Arg(0)})",
            LogMessageKind.DownloadingInstaller => ru ? "Загрузка установщика AmneziaWG..." : "Downloading AmneziaWG installer...",
            LogMessageKind.InstallerSignatureVerified => (ru ? $"Подпись установщика подтверждена: {Arg(0)}" : $"Installer signature verified: {Arg(0)}") +
                SignatureVerificationSuffix(args, ru),
            LogMessageKind.PreparingAptSources => ru ? "Настройка параметров отказоустойчивости APT..." : "Configuring APT resilience defaults...",
            LogMessageKind.AptSourcesUpdated => ru ? "Параметры отказоустойчивости APT настроены" : "APT resilience defaults configured",
            LogMessageKind.RetryingTransientAptError => ru
                ? $"Временная ошибка репозитория (503 / сбой загрузки пакетов) — автоповтор {Arg(0)}/{Arg(1)} через {Arg(2)} сек..."
                : $"Transient repository error (503 / package fetch failed) — automatic retry {Arg(0)}/{Arg(1)} in {Arg(2)}s...",
            LogMessageKind.RetryingSSHRateLimit => ru
                ? $"Ограничение частоты SSH (UFW limit) — повтор подключения {Arg(0)}/{Arg(1)} через {Arg(2)} сек..."
                : $"SSH rate limit reached (UFW limit) — retrying connection {Arg(0)}/{Arg(1)} in {Arg(2)}s...",
            LogMessageKind.RunningInstallerStep1 => ru ? $"Запуск этапа 1 установщика ({Arg(0)})..." : $"Running installer pass 1 ({Arg(0)})...",
            LogMessageKind.Step1FinishedWaitingReboot1 => ru ? $"Этап 1 завершён (код {Arg(0)}), ожидание перезагрузки #1..." : $"Pass 1 finished (exit {Arg(0)}), waiting for reboot #1...",
            LogMessageKind.SkippingReboot2 => ru ? $"Пропуск этапа 2 и перезагрузки #2 (состояние установки: {Arg(0)})" : $"Skipping pass 2 and reboot #2 (setup state: {Arg(0)})",
            LogMessageKind.ResumingInstallerStep2 => ru ? "Продолжение установки AmneziaWG (этап 2)..." : "Resuming AmneziaWG installer (pass 2)...",
            LogMessageKind.Step2FinishedWaitingReboot2 => ru ? $"Этап 2 завершён (код {Arg(0)}), ожидание перезагрузки #2..." : $"Pass 2 finished (exit {Arg(0)}), waiting for reboot #2...",
            LogMessageKind.FinalizingBaseInstaller => ru ? "Финализация базовой настройки AmneziaWG..." : "Finalizing AmneziaWG base setup...",
            LogMessageKind.BaseInstallerCompleted => ru ? "Установка AmneziaWG завершена" : "AmneziaWG installation completed",
            LogMessageKind.RemovingBundledProfiles => ru ? "Удаление комплектных профилей…" : "Removing bundled profiles…",
            LogMessageKind.BundledProfilesCleaned => ru ? $"Комплектные профили удалены (код {Arg(0)})" : $"Bundled profiles cleaned (exit {Arg(0)})",
            LogMessageKind.LiveAWGConfig => ru ? $"Активная конфигурация AWG: v{Arg(0)}, UDP :{Arg(1)}, подсеть {Arg(2)}" : $"Live AWG config: v{Arg(0)}, UDP :{Arg(1)}, subnet {Arg(2)}",
            LogMessageKind.AuditingUFWRules => ru ? "Проверка и очистка правил UFW..." : "Auditing UFW rules...",
            LogMessageKind.UFWRulesVerified => ru ? "Правила UFW проверены" : "UFW rules verified",
            LogMessageKind.ConfiguringFail2ban => ru
                ? $"Настройка Fail2ban (бан: {FormatDurationToken(Arg(0))}, попыток: {Arg(1)}, окно: {FormatDurationToken(Arg(2))})..."
                : $"Configuring Fail2ban (ban: {FormatDurationToken(Arg(0))}, maxretry: {Arg(1)}, findtime: {FormatDurationToken(Arg(2))})...",
            LogMessageKind.Fail2banActive => ru ? $"Fail2ban активен (исключения: {Arg(0)})" : $"Fail2ban active (exclusions: {Arg(0)})",
            LogMessageKind.CreatingClients => ru ? $"Создание профилей устройств: {Arg(0)}..." : $"Creating client profiles: {Arg(0)}...",
            LogMessageKind.DownloadingClientConfigs => ru ? $"Загрузка конфигов для {Arg(0)}..." : $"Downloading configs for {Arg(0)}...",
            LogMessageKind.SavingFilesLocally => ru ? $"Сохранение файлов в {Arg(0)}..." : $"Saving files to {Arg(0)}...",
            LogMessageKind.AllFilesSavedLocally => ru ? "Все файлы сохранены на ПК" : "All files saved locally on this PC",
            LogMessageKind.RebootVerified => ru ? $"Перезагрузка #{Arg(0)} подтверждена, SSH снова доступен" : $"Reboot #{Arg(0)} verified, SSH is back online",
            LogMessageKind.HistoryPersistenceWarning => ru
                ? $"Предупреждение: не удалось сохранить историю на диск ({Arg(0)}) — после закрытия приложения этот этап может быть недоступен для продолжения."
                : $"Warning: failed to save history to disk ({Arg(0)}) — this stage may not be available to resume after closing the app.",
            LogMessageKind.SessionLogWriteWarning => ru
                ? $"Предупреждение: не удалось записать журнал сеанса на диск ({Arg(0)})."
                : $"Warning: failed to write the session log to disk ({Arg(0)}).",
            _ => message.Text ?? message.Kind.ToString()
        };
    }

    private string FormatPreviousInstall(IReadOnlyList<string> args, bool ru)
    {
        string Arg(int index) => index < args.Count ? args[index] : string.Empty;
        var parts = new List<string>();
        if (Arg(0).Length > 0) parts.Add($"v{Arg(0)}");
        if (Arg(1).Length > 0) parts.Add($"AWG {Arg(1)}");
        if (Arg(2).Length > 0) parts.Add(ru ? $"шаг {Arg(2)}" : $"step {Arg(2)}");
        var meta = parts.Count == 0 ? string.Empty : $" ({string.Join(", ", parts)})";
        return ru
            ? $"Внимание: обнаружена предыдущая установка базового скрипта{meta} — доступно --uninstall"
            : $"Warning: previous base script installation detected{meta} — supports --uninstall";
    }

    private string FormatThirdParty(IReadOnlyList<string> args, bool ru)
    {
        var labels = new List<string>();
        foreach (var name in args)
        {
            if (Enum.TryParse<DetectedAWGArtifact>(name, out var artifact)) labels.Add(ArtifactLabel(artifact));
            else if (name.Length > 0) labels.Add(name);
        }
        return ru
            ? $"Внимание: обнаружена сторонняя установка AmneziaWG ({string.Join(", ", labels)})"
            : $"Warning: third-party AmneziaWG installation detected ({string.Join(", ", labels)})";
    }

    private static string SignatureVerificationSuffix(IReadOnlyList<string> args, bool ru)
    {
        string Arg(int index) => index < args.Count ? args[index] : string.Empty;
        var extra = new List<string>();
        if (Arg(1).Length > 0) extra.Add(ru ? $"версия {Arg(1)}" : $"v{Arg(1)}");
        if (Arg(2).Length > 0) extra.Add($"BLAKE2b-512: {Arg(2)}");
        return extra.Count == 0 ? string.Empty : $" ({string.Join(", ", extra)})";
    }
}
