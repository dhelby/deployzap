# DeployZap

**A native macOS 26+ (Apple Silicon) setup wizard for hardening a fresh Ubuntu 24.04 / 26.04 LTS VPS and deploying an [AmneziaWG](https://bivlked.github.io/amneziawg-installer/) VPN server end-to-end.**

Built with **Swift 6**, **SwiftUI**, and macOS Liquid Glass (with **APCA** `SAPC 0.0.98G-4g` contrast calibration), DeployZap automates the full server setup pipeline — from SSH hardening and cryptographically verified installation across mandatory reboots to firewall auditing, Fail2ban setup, and local client profile export — without leaving passwords on disk.

---

## Screenshots

<table>
  <tr>
    <th width="50%" align="center">Step 1 · Welcome</th>
    <th width="50%" align="center">Step 2 · Server Connection</th>
  </tr>
  <tr>
    <td width="50%" align="center"><img src="assets/screenshots/01-welcome.png" alt="Welcome" width="440"></td>
    <td width="50%" align="center"><img src="assets/screenshots/02-server-connection.png" alt="Server Connection" width="440"></td>
  </tr>
  <tr>
    <th width="50%" align="center">Step 3 · SSH Hardening</th>
    <th width="50%" align="center">Step 4 · VPN &amp; Fail2ban</th>
  </tr>
  <tr>
    <td width="50%" align="center"><img src="assets/screenshots/03-ssh-hardening.png" alt="SSH Hardening" width="440"></td>
    <td width="50%" align="center"><img src="assets/screenshots/04-vpn-firewall.png" alt="VPN &amp; Fail2ban" width="440"></td>
  </tr>
  <tr>
    <th width="50%" align="center">Step 5 · Devices &amp; Export</th>
    <th width="50%" align="center">Step 6 · Automated Deployment</th>
  </tr>
  <tr>
    <td width="50%" align="center"><img src="assets/screenshots/05-devices-export.png" alt="Devices &amp; Export" width="440"></td>
    <td width="50%" align="center"><img src="assets/screenshots/06-deployment.png" alt="Deployment Pipeline" width="440"></td>
  </tr>
  <tr>
    <th width="50%" align="center">Step 7 · Server Ready</th>
    <th width="50%" align="center">AmneziaWG QR Modal</th>
  </tr>
  <tr>
    <td width="50%" align="center"><img src="assets/screenshots/07-server-ready.png" alt="Server Ready" width="440"></td>
    <td width="50%" align="center"><img src="assets/screenshots/08-qr-modal.png" alt="QR Modal" width="440"></td>
  </tr>
</table>

---

## Features

- **7-Step Native macOS Wizard (Steps 1–7)**
  - Clean Liquid Glass interface with **APCA (`SAPC 0.0.98G-4g`)** calibrated contrast across Light, Dark, and System appearances, plus automatic opaque high-contrast fallbacks when macOS **Reduce Transparency** or **Increase Contrast** is enabled.
  - Automatic **English / Russian** localization based on macOS locale with instant in-app switching.
- **SSH Preflight, TOFU Pinning & Existing-Install Detection**
  - Uses an isolated, app-local `known_hosts` file (`0600`) with strict Trust-On-First-Use verification and automatic host-key migration when the SSH port changes.
  - Verifies Ubuntu 24.04 / 26.04 LTS and `root` access, detects your Mac's public IPv4 for Fail2ban exclusions, and inspects the VPS for existing `bivlked` or third-party/Docker AmneziaWG installations.
  - Built-in one-click cleanup creates and verifies a `0600` backup archive (configs, keys, and Docker container payloads) before deleting any files or containers.
- **Safe VPS Hardening**
  - Optional root password generation and rotation via `chpasswd` over `stdin` (never passed in command-line arguments or written to logs), with quick copy controls before deployment starts.
  - **Two-phase SSH port migration** with Ubuntu `systemd` `ssh.socket` support, root-only migration locking, fail-closed single-snapshot `ss` socket verification, and safe watchdog auto-rollback if reachability checks fail or an upstream firewall blocks the new port.
- **Verified & Resumable AmneziaWG Installation**
  - Downloads `releases/latest` of [`bivlked/amneziawg-installer`](https://github.com/bivlked/amneziawg-installer) and verifies its detached **`minisign` signature** natively on macOS (`CryptoKit` Ed25519 + BLAKE2b-512) before execution.
  - Configures resilient APT defaults with automatic retries for transient repository errors (e.g. HTTP `503`), enforces both mandatory VPS reboots via persistent `/proc/sys/kernel/random/boot_id` tracking, and supports resuming interrupted runs from host-bound server history (up to 5 servers, passwords stripped before saving).
- **Turnkey Post-Install Hardening**
  - Fail-closed removal of default bundled client profiles (`my_laptop`, `my_phone`) verified against live server peers.
  - Audits active UFW rules in first-match order (single ports, port lists, ranges, `OpenSSH` profile, IPv4 & IPv6) and prunes stale `22/tcp` / old SSH rules while preserving user-defined bans and policies.
  - Configures `/etc/fail2ban/jail.local` with UFW ban actions (default: `1y` ban after `2` failed attempts in `2h`) and whitelists the AmneziaWG subnet, your Mac's public IPv4, and any custom IPs.
- **100% Local Client Export (`chmod 0600`)**
  - Creates profiles with cryptographic client ownership verification (`managed_clients` + `status=created`) for your chosen devices (**iPhone / iPad**, **Android**, **macOS**, **Windows**, **Router**) and exports `.conf` files, `vpn://` URIs, and QR code PNGs — strictly verified for non-empty configs, valid URIs, and intact PNG/zlib/ImageIO QR images.
  - Optionally saves a local `server-access.txt` summary with `0600` permissions in your chosen folder.

---

## Repository Structure

```text
deployzap/
├── macos/      # Native macOS 26+ SwiftUI / Swift 6 app & tests
├── windows/    # Reserved for the Windows C# / .NET solution
├── assets/     # Shared icons and brand assets
├── .gitignore  # Rules for Xcode/Swift, .NET/VS, macOS, and local secrets
└── README.md
```

---

## Requirements

- **Mac:** macOS 26.0+ on Apple Silicon (`arm64`)
- **Build tools:** Swift 6 / Xcode Command Line Tools
- **Server:** Clean **Ubuntu 24.04 LTS** or **Ubuntu 26.04 LTS** VPS with `root` SSH access

---

## Build & Run

```bash
# Build a signed Release .app bundle for Apple Silicon (macOS 26+)
./macos/scripts/build_app.sh

# Launch the app
open ./macos/build/DeployZap.app
```

---

## Running Tests

```bash
cd macos && swift test -Xswiftc -plugin-path -Xswiftc /Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing
```

---

## Security & Privacy

- **Zero cloud backend:** DeployZap connects directly from your Mac to your VPS over OpenSSH (`ssh`) and saves all exported keys, configs, and logs locally.
- **No stored passwords:** Server history (`server_history.json`) strips root passwords before saving to disk; exported credentials, private configs, QR images, and `known_hosts` are written with strict `0600` permissions.
- **Offline signature verification:** Installer scripts are verified with Ed25519 + BLAKE2b-512 (`minisign`) before running on the VPS.

---

## Credits

- VPN server installer powered by [bivlked/amneziawg-installer](https://bivlked.github.io/amneziawg-installer/).
