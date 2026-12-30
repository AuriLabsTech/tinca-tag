# tinca-tag

Scan-to-connect QR codes for ROS 2 robots.

`tinca-tag` runs on your robot, detects the ROS 2 bridge you already have running (rosbridge or foxglove_bridge), and prints a QR code. Scan it with your phone's camera and Tinca opens with the host, port, and protocol already filled in, so you just tap Connect. No reading off an IP, switching apps, and typing `host:port` by hand. The QR is built from the robot's live network address, so if that address changes, run it again. For a printed card, give the robot a fixed address first.

> Status: early. `qr` and `doctor` both work; options and output may still change before 1.0. See [ROADMAP.md](ROADMAP.md).

## Why

Connecting a phone to a robot usually means finding the robot's IP, switching to the app, and typing `host:port` correctly on a touch keyboard. A mistyped address is a classic first-connection failure. `tinca-tag` removes that step: scan the QR and the connection is pre-filled for you.

It is strictly optional. Tinca connects to any standard rosbridge or foxglove_bridge with nothing extra installed on the robot. `tinca-tag` is a convenience on top of that, never a requirement.

## Install

1. Install pipx, then open a new terminal so the `tinca-tag` command will be found.

   On Ubuntu 22.04 or newer, or Debian 12 or newer:

   <!-- install-check -->
   ```
   sudo apt update && sudo apt install pipx && pipx ensurepath
   ```

   On macOS, with Homebrew: `brew install pipx && pipx ensurepath`

2. Install tinca-tag:

   <!-- install-check -->
   ```
   pipx install tinca-tag
   ```

3. With your bridge running:

   ```
   tinca-tag qr
   ```

Already inside a virtual environment? Then `pip install tinca-tag` replaces steps 1 and 2. Outside one, a plain `pip install` is refused (`externally-managed-environment`) on Ubuntu 24.04 (the base of ROS 2 Jazzy), on Homebrew's Python and on other recent systems.

tinca-tag needs Python 3.9 or newer, so Ubuntu 20.04 (Python 3.8) is not supported. CI types steps 1 and 2 on fresh Ubuntu 24.04, Ubuntu 22.04 and Debian 12 containers on every change.

## Usage

```
tinca-tag qr        # detect the bridge and print a QR to connect
tinca-tag doctor    # check the setup and report what, if anything, is wrong
```

Both commands detect everything by default. To override what they find, use `--host`, `--port`, `--protocol`, `--secure` / `--no-secure`, or `--mdns` (emit `<hostname>.local` as the host). `qr` can also write a file with `--png` or `--svg` (and `--out <path>`), and label the robot with `--name`. The SVG is a Tinca card, ready to print: the code with the Tinca logo, the robot's name, the bridge and address it points at (to type in by hand if a scan fails), and where to get the app. The PNG is the plain code. `--no-hint` leaves out the line saying where to get Tinca, in the terminal and on the card.

`doctor` only reads and advises. When something is wrong, it prints the commands to fix it; it never runs them for you. It checks the robot's side only. When the `ufw` firewall is on, reading its rules needs `sudo`, so `doctor` prints the command that runs it again with `sudo`; that run says whether `ufw` allows the bridge's port. Run `tinca-tag <command> --help` for the full list.

## What the QR contains

The QR encodes a Tinca deep link:

```
tinca://connect?host=<host>&port=<port>&secure=<0|1>&protocol=<rosbridge|foxglove-ws>
```

You scan the QR with your phone's camera or any QR reader. Because it is a deep link, your phone offers to open it in Tinca, which fills in the connection for you; you then tap Connect. (Tinca's own scanner, in Connections, reads the same QR.) The link only opens Tinca if the app is installed, so `qr` prints a line in the terminal saying where to get it: https://aurilabs.tech/tinca. The SVG card prints the same line under the code; the PNG does not, so on a sticker made from the PNG add it yourself. Nothing in the link is secret; on a trusted LAN it simply tells the app where the bridge is. Treat the address as you would any other service address on your network.

## License

Apache-2.0. Copyright 2026 Auri Labs.

The license covers the code. It does not grant any right to use the Tinca name or logo (see section 6 of the license).
