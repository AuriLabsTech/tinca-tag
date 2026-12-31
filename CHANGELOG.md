# Changelog

All notable changes to this project are documented here. The format is based on Keep a Changelog, and this project aims to follow Semantic Versioning once it reaches 0.1.0.

## [Unreleased]

### Changed

- When `doctor` finds no ROS 2, it links to Tinca's Troubleshooting page, not to the front page of the docs.

## [0.3.0] - 2026-12-30

`tinca-tag doctor`, run with `sudo`, now says whether the robot's `ufw` firewall lets the phone reach the bridge.

### Added

- `doctor` run with `sudo` says whether the `ufw` firewall lets the phone reach the bridge: the port is allowed, it is blocked (exit code 1, with the commands that open it), or it depends on where the phone connects from, with the rules listed. When a rule cannot be judged, or Docker or Podman publishes the port, it says so instead of guessing. It only reads `ufw`'s files.

### Changed

- Run without `sudo` while `ufw` is on, `doctor` prints the full command that runs it again with `sudo`, in place of the `ufw` commands to check by hand.

## [0.2.1] - 2026-12-30

`tinca-tag doctor` no longer says that all is well when the robot's firewall may be blocking the phone.

### Fixed

- `doctor` said "Ready. The phone can reach this bridge." even when the robot's `ufw` firewall blocked the phone. It tests the bridge from the robot itself, and `ufw` never blocks the robot from itself. It now says "Ready on the robot's side", and when `ufw` is on it adds a `firewall` warning with the commands to check the port and open it. The exit code stays 0, because the port may already be allowed.
- `qr` prints `reachable yes, from this machine` instead of `reachable yes`, and a note when `ufw` is on.
- The README said that a scanner inside Tinca was still planned, and that a QR keeps working when the robot's address changes. Tinca has the scanner, and a changed address needs a new QR.

## [0.2.0] - 2026-12-29

A card you can print and stick on the robot: `tinca-tag qr --svg` now draws the QR with the Tinca logo, the robot's name and address, and where to get the app.

![The card that qr --svg writes: a QR code with the Tinca logo in the centre, and under it the robot name, the bridge address and where to get Tinca](https://raw.githubusercontent.com/AuriLabsTech/tinca-tag/v0.2.0/docs/images/card-0.2.0.png)

### Added

- `qr` prints a terminal line saying where to get Tinca (`https://aurilabs.tech/tinca`), because a phone without the app cannot open the link. The line goes to stderr, so the QR on stdout stays clean for piping, and nothing is fetched.
- `--no-hint` leaves that line out, in the terminal and on the SVG card.

### Changed

- `--svg` now writes a Tinca card ready to print: rounded dots, the Tinca logo in the centre, and under the code the `--name` label, the bridge it points at (e.g. "rosbridge · 192.168.1.50:9090", so two cards side by side are told apart, and the address can be typed into Tinca by hand if a scan fails), a scan line and where to get Tinca. It used to be the plain code. The PNG stays the plain code. For library callers, `render.save()` writes the same card for an SVG, and its `scale` and `border` now apply to the PNG only.
- A format flag that contradicts the `--out` name (`--svg --out robot.png`, `--png --out robot.svg`) is refused with exit 2, before detection runs, instead of writing a file that viewers refuse. For library callers, `render.save()` raises `render.FormatClash` in the same case.
- `qr --out` with another file format's extension (`sticker.jpg`, `robot.txt`, `card.pdf`) is refused with exit 2, before detection runs. It used to write a PNG under that name, which a viewer or print shop trusting the extension may refuse. A name with no extension, or whose last dot is not a file format (`qr-10.0.0.5`, `arm_v1.2`), still gets a PNG, or the format of `--png` / `--svg`. For library callers this is a breaking change: when `kind` is given, `render.save()` now raises `render.FormatClash` if the file name's extension is another format, so `save(url, "a.jpg", kind="png")`, which used to write, is refused. With no `kind`, an extension it cannot write (`save(url, "a.jpg")`) still raises `ValueError`, and a name that claims no format (`save(url, "qr-10.0.0.5")`) now writes a PNG instead of raising `ValueError`. `save(url, "a.txt")` still writes a text QR.

### Fixed

- `qr --out` into a folder that does not exist, or any path that cannot be written, prints `tinca-tag: could not write <path>: <reason>` and exits 1, instead of a Python traceback.

## [0.1.0] - 2026-12-02

First release.

### Added

- `tinca-tag qr`: detect a running ROS 2 bridge (rosbridge or foxglove_bridge) and render the Tinca connect QR, fully offline. Outputs an ASCII QR by default, or a PNG or SVG file.
- Bridge detection reads the actual running config instead of guessing: a WebSocket handshake probe distinguishes foxglove_bridge from rosbridge and detects TLS, listening-port enumeration finds bridges on nonstandard ports, and the host's primary LAN IP is used so the QR is reachable from a phone.
- Flags: `--host`, `--port`, `--protocol`, `--secure` / `--no-secure`, `--mdns`, `--name`, `--png`, `--svg`, `--out`.
- Listening-port enumeration on macOS (via the built-in `nettop`, no root needed), so a bridge on a nonstandard port is found on a Mac without `--port`. When this machine's ports cannot be listed, `qr` and `doctor` say so instead of reporting only what 9090 and 8765 show.
- When more than one bridge answers, `qr` and `doctor` list them as bullets, each with the command that picks it, instead of choosing one. `--protocol` narrows the list.
