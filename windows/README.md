# DeployZap для Windows 11

Нативная WinUI 3-версия DeployZap 1.0.1 для Windows 11 25H2 x86-64 и новее. Интерфейс повторяет macOS-мастер из семи шагов. Поддерживаются системная, тёмная и светлая темы, а также русский и английский языки.

## Возможности

- Семь стадий установки AmneziaWG и две контролируемые перезагрузки.
- Проверка Minisign через BLAKE2b-512 и Ed25519.
- Журнал проверенной версии установщика и полного BLAKE2b-512-хеша.
- Смена root-пароля и SSH-порта с проверкой и откатом.
- UFW, Fail2ban, очистка прежней установки и резервное копирование.
- Повторный осмотр после очистки с сообщением об оставшихся артефактах.
- Экспорт CONF, QR, `vpn://` и `server-access.txt`.
- История без сохранения паролей и продолжение после сбоя.
- Журнал операции, копирование и сохранение в TXT.

## Требования

- Windows 11 25H2, сборка 26100 или новее, архитектура x86-64.
- Для сборки: .NET SDK 10.0 и Windows SDK 10.0.26100.
- Опубликованная сборка содержит .NET, Windows App SDK и клиент OpenSSH `ssh.exe`. Отдельные runtime-компоненты не нужны.

Клиент SSH лежит в комплекте (`third_party/OpenSSH/ssh.exe`, OpenSSH для Windows 9.5p2). Если в распакованном приложении его нет, используется системный `C:\Windows\System32\OpenSSH\ssh.exe`. Приложение не запрашивает права администратора Windows. Права root требуются на удалённом Ubuntu VPS.

## Portable EXE

Выполняйте команды в PowerShell на Windows:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
./scripts/build-portable.ps1
```

Скрипт восстанавливает пакеты, запускает тесты и создаёт `artifacts/portable-win-x64/DeployZap.exe`. Один EXE содержит .NET, Windows App SDK, Askpass, клиент OpenSSH `ssh.exe` и ресурсы. Установка и отдельные runtime-компоненты не нужны. При первом запуске Windows распакует зависимости в пользовательский `%TEMP%/.net`.

## Сборка в папку

```powershell
./scripts/build.ps1
```

Скрипт публикует самодостаточную сборку в `artifacts/win-x64`. Запускайте `DeployZap.exe`. Рядом с ним должны оставаться `DeployZap.Askpass.exe` и `ssh.exe`.

Отдельный запуск тестов:

```powershell
./scripts/test.ps1
```

## MSIX

Для установочного пакета нужен код-signing сертификат. Subject сертификата должен совпадать с `Publisher` в `Package.appxmanifest`. Сейчас там `CN=DeployZap`.

```powershell
$password = Read-Host "Certificate password" -AsSecureString
./scripts/package-msix.ps1 -CertificatePath ./deployzap.pfx -CertificatePassword $password
```

Готовый MSIX появится в `artifacts/msix`. Пакет не создаётся на macOS. Доверие к самоподписанному сертификату настраивается отдельно.

## Проверка на macOS

Локальный SDK уже находится в `.dotnet`. Команды ниже проверяют ядро и C#-код приложения:

```bash
python3 tools/validate_xaml.py
.dotnet/dotnet test tests/DeployZap.Core.Tests/DeployZap.Core.Tests.csproj -c Release
.dotnet/dotnet build tools/AppCompileCheck/AppCompileCheck.csproj -c Release
```

`AppCompileCheck` не заменяет WinUI-компилятор. Он использует stubs для сгенерированных XAML-полей. Полная XAML-компиляция, запуск интерфейса, MSIX и реальное SSH-развёртывание проверяются на Windows.

## Структура

- `src/DeployZap.Core` — конфигурация, SSH, Minisign, pipeline, экспорт и история.
- `src/DeployZap.Core/ServerScripts` — серверные сценарии из macOS-версии.
- `src/DeployZap.App` — WinUI-интерфейс и ViewModel.
- `src/DeployZap.Askpass` — изолированный helper для передачи пароля клиенту OpenSSH.
- `tests/DeployZap.Core.Tests` — автоматические тесты ядра.
- `tools` — извлечение сценариев, значки и кросс-платформенные проверки.

## Границы текущей проверки

Ядро и C#-код проверяются на macOS. Серверные сценарии проходят `bash -n`. Визуальный запуск и интеграционный VPS-тест требуют Windows и отдельного Ubuntu-сервера. Не считайте сборку выпущенной без этих проверок и подписи установочного пакета.
