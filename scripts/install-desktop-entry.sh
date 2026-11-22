#!/usr/bin/env bash
# Add (or with --uninstall, remove) a "Checker-Tool" entry in the desktop app menu.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
DESKTOP_FILE="$DATA_HOME/applications/checker-tool.desktop"
ICON_FILE="$DATA_HOME/icons/hicolor/scalable/apps/checker-tool.svg"

if [[ "${1:-}" == "--uninstall" ]]; then
  rm -f "$DESKTOP_FILE" "$ICON_FILE"
  echo "Removed the Checker-Tool app-menu entry."
  exit 0
fi

APP="$ROOT/.venv/bin/checker-app"
if [[ ! -x "$APP" ]]; then
  echo "Missing $APP. Run scripts/setup.sh first." >&2
  exit 1
fi

mkdir -p "$(dirname "$DESKTOP_FILE")" "$(dirname "$ICON_FILE")"
cp "$ROOT/src/checker/web/static/icon.svg" "$ICON_FILE"

# Path= makes the app start in the project folder so it picks up ./.env.
cat > "$DESKTOP_FILE" <<EOF
[Desktop Entry]
Type=Application
Name=Checker-Tool
GenericName=Threat Triage
Comment=Risk-score URLs, domains, IPs and file hashes
Exec="$APP"
Path=$ROOT
Icon=checker-tool
Terminal=false
Categories=Utility;
Keywords=threat;ioc;virustotal;abuseipdb;phishing;malware;soc;
StartupWMClass=CheckerTool
EOF
chmod 644 "$DESKTOP_FILE"
command -v update-desktop-database >/dev/null && update-desktop-database "$(dirname "$DESKTOP_FILE")" || true
echo "Installed app-menu entry: $DESKTOP_FILE"
