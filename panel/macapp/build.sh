#!/usr/bin/env bash
# Build the VPN Panel menu-bar app from the Swift sources here. No Xcode project, no dependencies:
# swiftc + the system frameworks (AppKit, SwiftUI, ServiceManagement).
#   ./panel/macapp/build.sh             build into panel/macapp/build.noindex/VPN Panel.app (for --render / tests)
#   ./panel/macapp/build.sh --install   ...then move it to ~/Applications (the one real copy; Start at Login points there)
set -euo pipefail
cd "$(dirname "$0")"
HERE="$PWD"
PANEL_DIR="$(cd .. && pwd)"
# ".noindex": Spotlight skips the folder, so the build output doesn't show up as a second "VPN Panel".
APP="build.noindex/VPN Panel.app"
LSREGISTER=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister
INSTALL=0; [[ "${1:-}" == "--install" ]] && INSTALL=1

# The python3 the panel runs with, as an absolute path: a GUI app doesn't get the shell's PATH.
# The Homebrew symlink (not the versioned Cellar path) keeps working across `brew upgrade`.
PY="$(command -v python3)"
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' || { echo "need python3 >= 3.11 (found $PY)" >&2; exit 1; }

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

echo "compiling…"
swiftc -O -swift-version 6 -target arm64-apple-macos14.0 \
  -framework AppKit -framework SwiftUI -framework ServiceManagement -framework Security \
  -o "$APP/Contents/MacOS/VPNPanel" Sources/*.swift

echo "icon…"
ICONSET="$(mktemp -d)/AppIcon.iconset"
"$APP/Contents/MacOS/VPNPanel" --icon "$ICONSET"
iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/AppIcon.icns"
rm -rf "$(dirname "$ICONSET")"

# Info.plist. LSUIElement: menu-bar only (no Dock icon). NSAllowsLocalNetworking: plain http to
# 127.0.0.1 without weakening App Transport Security for anything else.
/usr/bin/plutil -create xml1 "$APP/Contents/Info.plist"
pl() { /usr/bin/plutil -insert "$1" -"$2" "$3" "$APP/Contents/Info.plist"; }
pl CFBundleIdentifier string local.vpnpanel.menubar
pl CFBundleName string "VPN Panel"
pl CFBundleDisplayName string "VPN Panel"
pl CFBundleExecutable string VPNPanel
pl CFBundlePackageType string APPL
pl CFBundleIconFile string AppIcon
pl CFBundleShortVersionString string 1.0
pl CFBundleVersion string "$(date +%Y%m%d%H%M)"
pl LSMinimumSystemVersion string 14.0
pl LSUIElement bool true
pl NSHumanReadableCopyright string "Personal tool. Talks only to 127.0.0.1."
pl NSAppTransportSecurity json '{"NSAllowsLocalNetworking": true}'
pl VPNPanelDir string "$PANEL_DIR"
pl VPNPanelPython string "$PY"

# Ad-hoc signature: required on Apple silicon to run at all, and lets macOS track the app as a
# login item. It proves nothing about who built it (that needs a Developer ID); it's a local build.
codesign --force --sign - --timestamp=none "$APP"
codesign --verify --strict "$APP"
echo "built: $HERE/$APP"

if [[ $INSTALL == 1 ]]; then
  DEST="$HOME/Applications/VPN Panel.app"
  mkdir -p "$HOME/Applications"
  if pgrep -f "VPN Panel.app/Contents/MacOS/VPNPanel" >/dev/null; then
    echo "VPN Panel is running: quit it from its menu first, then run --install again" >&2; exit 1
  fi
  rm -rf "$DEST"
  cp -R "$APP" "$DEST"
  # Leave exactly one copy: remove the build output and tell Launch Services to forget it.
  "$LSREGISTER" -u "$HERE/$APP" 2>/dev/null || true
  rm -rf "$APP"
  "$LSREGISTER" -f "$DEST"
  echo "installed: $DEST   (start: open \"$DEST\")"
fi
