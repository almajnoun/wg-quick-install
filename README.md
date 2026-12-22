# WireGuard Quick Installer

An automated installer and peer manager for WireGuard on Debian 11+, Ubuntu 20.04+, CentOS/Rocky/AlmaLinux 8+, Fedora, and openSUSE.

## Install

```bash
curl -fsSLO https://raw.githubusercontent.com/almajnoun/wg-quick-install/main/wg-quick-install.sh
chmod +x wg-quick-install.sh
sudo bash ./wg-quick-install.sh
```

## Quick setup

```bash
sudo bash ./wg-quick-install.sh --quick
```

Custom quick setup:

```bash
sudo bash ./wg-quick-install.sh --quick \
  --addr vpn.example.com \
  --port 51820 \
  --name laptop \
  --dns1 1.1.1.1 \
  --dns2 1.0.0.1
```

## Peer management

```bash
sudo bash ./wg-quick-install.sh --new-peer phone
sudo bash ./wg-quick-install.sh --list-peers
sudo bash ./wg-quick-install.sh --qr-peer phone
sudo bash ./wg-quick-install.sh --rm-peer phone
```

Peer names are sanitized to letters, numbers, `_`, and `-`, with a maximum length of 15 characters.

## Uninstall

```bash
sudo bash ./wg-quick-install.sh --uninstall
```

Use `-y` to skip the uninstall confirmation.

## Options

```text
--quick                 Automated setup
--addr [DNS/IP]         Server endpoint
--port [1-65535]        WireGuard UDP port (default: 51820)
--name [name]           First peer name (default: peer)
--dns1 [IPv4/IPv6]      Primary peer DNS
--dns2 [IPv4/IPv6]      Optional secondary peer DNS
--new-peer [name]       Add a peer
--list-peers            List peers
--rm-peer [name]        Remove a peer
--qr-peer [name]        Show a peer QR code
--uninstall             Remove WireGuard and its configuration
-y, --yes               Skip uninstall confirmation
-h, --help              Show help
```
