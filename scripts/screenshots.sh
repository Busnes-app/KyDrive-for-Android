#!/usr/bin/env bash
# Captures every screen in light and dark, on a phone and a tablet, into docs/screenshots/.
# Needs ANDROID_HOME and the API 36 google_apis x86_64 image. Creates its own AVDs
# (kydrive-phone, kydrive-tablet) on free console ports, so it leaves other emulators
# alone. Run from the repo root. With KYDRIVE_SERVER_BIN set, it also links each emulator to
# a throwaway server (scripts/screenshot-server.sh) and captures the linked screens.
set -euo pipefail
sdk=${ANDROID_HOME:?set ANDROID_HOME}
ADB=$sdk/platform-tools/adb
# shellcheck source=scripts/adb-limit.sh
. "$(dirname "${BASH_SOURCE[0]}")/adb-limit.sh"
# avdmanager and the emulator disagree on the default AVD directory on some hosts.
export ANDROID_AVD_HOME=${ANDROID_AVD_HOME:-$HOME/.android/avd}
mkdir -p "$ANDROID_AVD_HOME"
image="system-images;android-36;google_apis;x86_64"
variant=${1:-KrotriPlay}
case $variant in
  KrotriPlay)   brand_profile=krotri; brand_file=app/brand-build-krotri.json; apk_dir=krotriPlay;   apk_file=app-krotri-play-debug.apk ;;
  KrotriGithub) brand_profile=krotri; brand_file=app/brand-build-krotri.json; apk_dir=krotriGithub; apk_file=app-krotri-github-debug.apk ;;
  KrotriFdroid) brand_profile=krotri; brand_file=app/brand-build-krotri.json; apk_dir=krotriFdroid; apk_file=app-krotri-fdroid-debug.apk ;;
  KyFdroid)     brand_profile=ky;     brand_file=app/brand-build.json;        apk_dir=kyFdroid;     apk_file=app-ky-fdroid-debug.apk ;;
  *) echo "Variant must be KrotriPlay, KrotriGithub, KrotriFdroid, or KyFdroid." >&2; exit 1 ;;
esac
out="docs/screenshots/$apk_dir"
# The app's on-screen name, from the same ky-ui brand-build file Gradle reads for this brand.
brand=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["products"]["kydrive"]["native"]["name"])' "$brand_file")
mkdir -p "$out"

server=
ca=()
if [ -n "${KYDRIVE_SERVER_BIN:-}" ]; then
  server=$(mktemp -d)
  trap '[ -z "$server" ] || scripts/screenshot-server.sh stop "$server"' EXIT
  scripts/screenshot-server.sh start "$server"
  ca=("-PscreenshotCa=$server/ca.pem")
fi
./gradlew -q ":app:assemble${variant}Debug" -PallowScreenshots=true "${ca[@]}"
apk="app/build/outputs/apk/${apk_dir}/debug/${apk_file}"
key() { adb -s "$serial" shell input keyevent "$1"; }

# Taps the centre of the first node whose text or content-desc is exactly $1.
tap() {
  adb -s "$serial" shell uiautomator dump /sdcard/ui.xml > /dev/null
  bounds=$(adb -s "$serial" exec-out cat /sdcard/ui.xml |
    grep -oE "(text|content-desc)=\"$1\"[^>]*bounds=\"\[[0-9]+,[0-9]+\]\[[0-9]+,[0-9]+\]\"" |
    head -1 | grep -oE '[0-9]+' | tail -4 | tr '\n' ' ')
  [ -n "$bounds" ] || { echo "no node named '$1' on screen" >&2; exit 1; }
  read -r x1 y1 x2 y2 <<< "$bounds"
  adb -s "$serial" shell input tap $(((x1 + x2) / 2)) $(((y1 + y2) / 2))
}

# Saves screen $1 once text containing $2, unique to that screen, is in the view tree and
# the display has drawn it: a capture that differs from the previous screen's and is
# unchanged a second later. A cold activity is in the tree before its first frame.
shot() {
  file=$out/$form-$mode-$1.png
  found=
  for _ in $(seq 30); do
    adb -s "$serial" shell uiautomator dump /sdcard/ui.xml > /dev/null
    adb -s "$serial" exec-out cat /sdcard/ui.xml | grep -qF "text=\"$2" && { found=1; break; }
    sleep 1
  done
  [ -n "$found" ] || { echo "screen $1 never showed '$2' ($form, $mode)" >&2; exit 1; }
  rm -f "$file"
  for _ in $(seq 30); do
    adb -s "$serial" exec-out screencap -p > "$file.new"
    if ! cmp -s "$file.new" "$prev" && cmp -s "$file.new" "$file"; then
      rm "$file.new"
      prev=$file
      return
    fi
    mv "$file.new" "$file"
    sleep 1
  done
  rm -f "$file"
  echo "screen $1 never settled ($form, $mode)" >&2
  exit 1
}
prev=

for form in phone tablet; do
  case $form in
    phone) device=pixel_8 ;;
    tablet) device=pixel_tablet ;;
  esac
  # adb only discovers emulators on even console ports 5554-5584.
  port=
  for p in $(seq 5584 -2 5554); do
    if ! ss -Hltn "sport = :$p or sport = :$((p + 1))" | grep -q .; then port=$p; break; fi
  done
  [ -n "$port" ] || { echo "no free emulator port" >&2; exit 1; }
  avd=kydrive-$form
  serial=emulator-$port
  if ! "$sdk/emulator/emulator" -list-avds | grep -qx "$avd"; then
    echo no | "$sdk/cmdline-tools/latest/bin/avdmanager" create avd -n "$avd" -k "$image" -d "$device"
  fi
  "$sdk/emulator/emulator" -avd "$avd" -port "$port" -no-window -no-audio -no-boot-anim \
    -no-snapshot -gpu swiftshader_indirect > "/tmp/$avd.log" 2>&1 &
  emu=$!
  trap 'kill $emu 2>/dev/null || true; [ -z "$server" ] || scripts/screenshot-server.sh stop "$server"' EXIT
  booted() { [ "$(ADB_LIMIT=10 adb -s "$serial" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ]; }
  fail() { echo "$1; last emulator output:" >&2; tail -40 "/tmp/$avd.log" >&2; exit 1; }
  ADB_LIMIT=300 adb -s "$serial" wait-for-device || fail "adb never saw $serial"
  boot_end=$((SECONDS + 300))
  until booted; do
    [ "$SECONDS" -lt "$boot_end" ] || fail "boot timed out"
    kill -0 $emu || fail "emulator exited"
    sleep 2
  done
  adb -s "$serial" shell settings put global window_animation_scale 0
  adb -s "$serial" shell settings put global transition_animation_scale 0
  adb -s "$serial" shell settings put global animator_duration_scale 0
  # A frozen status bar, so captures differ only when the app's screen does.
  adb -s "$serial" shell settings put global sysui_demo_allowed 1
  for cmd in "enter" "clock -e hhmm 1200" "notifications -e visible false" \
    "battery -e level 100 -e plugged false" "network -e wifi show -e level 4 -e mobile hide"; do
    # shellcheck disable=SC2086 # each entry is a command and its extras
    adb -s "$serial" shell am broadcast -a com.android.systemui.demo -e command $cmd > /dev/null
  done
  ADB_LIMIT=180 adb -s "$serial" install -r "$apk" > /dev/null

  for mode in light dark; do
    if [ $mode = dark ]; then night=yes; else night=no; fi
    adb -s "$serial" shell cmd uimode night $night
    adb -s "$serial" shell pm clear org.kysecurity.drive > /dev/null
    adb -s "$serial" shell am start -W -n org.kysecurity.drive/.MainActivity > /dev/null
    if [ "$brand_profile" = krotri ]; then
      shot link "Sign in to $brand"
      tap "Try demo"
      shot demo-files "Budget 2026.xlsx"
      tap Shared
      shot demo-shared "Finance"
      tap Settings
      shot demo-settings "Exit demo"
      tap "Exit demo"
      adb -s "$serial" shell pm clear org.kysecurity.drive > /dev/null
      adb -s "$serial" shell am start -W -n org.kysecurity.drive/.MainActivity > /dev/null
    else
      shot link "On a computer, open $brand"
    fi
    if [ -z "$server" ]; then
      tap Settings
      shot settings "Appearance"
      continue
    fi
    # Linked: a fresh one-time code per mode, handed in as if scanned.
    link=$(scripts/screenshot-server.sh link "$server")
    adb -s "$serial" shell am force-stop org.kysecurity.drive
    adb -s "$serial" shell am start -W -n org.kysecurity.drive/.MainActivity --es screenshot_link "'$link'" > /dev/null
    shot confirm "This links the phone to"
    tap Link
    # Linking offers the lock once; the flow turns it on later, from Settings.
    shot offer "Anyone holding this phone"
    tap "Not now"
    shot files "Budget 2026.xlsx"
    tap "Actions for Notes.txt"
    shot actions "Save to this phone"
    key BACK
    tap Add
    shot add "Upload files"
    key BACK
    tap Projects
    shot folder "Roadmap.md"
    tap "More options"
    tap Trash
    shot trash "Old draft.docx"
    key BACK
    key BACK
    tap Shared
    shot shared "Finance"
    tap Team
    shot workspace "Shared plan.pdf"
    # A signed-in phone's encrypted workspace. This server has no hosted sign-in, so the results are made up.
    if [ "$brand_profile" = krotri ]; then
      vault() {
        adb -s "$serial" shell am force-stop org.kysecurity.drive
        adb -s "$serial" shell am start -W -n org.kysecurity.drive/.MainActivity --es screenshot_vault "$1" > /dev/null
      }
      vault ok
      shot vault-files "Draft.docx"
      tap "Actions for Budget 2026.xlsx"
      shot vault-actions "Save to this phone"
      key BACK
      tap Travel
      shot vault-folder "Tickets.pdf"
      vault first
      shot vault-first "Are these your own files?"
      vault not_own_workspace
      shot vault-not-own "This isn"
      vault ack_required
      shot vault-restored "This workspace was restored"
      vault rolled_back
      shot vault-older "These files are older than before"
      vault other
      shot vault-other "This isn"
      vault sign_in_again
      shot vault-sign-in "Sign in again"
      vault shared
      tap Shared
      shot vault-shared "Files shared with you open"
      adb -s "$serial" shell am force-stop org.kysecurity.drive
      adb -s "$serial" shell am start -W -n org.kysecurity.drive/.MainActivity > /dev/null
      shot files-again "Budget 2026.xlsx"
    fi
    tap Settings
    shot settings "Unlink this phone"
    # App lock: choose a PIN, see its settings, then a restart asks for it.
    tap "Lock $brand with a PIN"
    shot pin "8 to 12 digits"
    tap "New PIN"
    adb -s "$serial" shell input text 73915062
    tap "New PIN again"
    adb -s "$serial" shell input text 73915062
    tap OK
    shot lock "Lock after leaving the app"
    adb -s "$serial" shell am force-stop org.kysecurity.drive
    adb -s "$serial" shell am start -W -n org.kysecurity.drive/.MainActivity > /dev/null
    shot unlock "$brand is locked"
    tap PIN
    adb -s "$serial" shell input text 73915062
    # Enter, not the button: on a landscape tablet the keyboard covers it.
    key ENTER
    shot unlocked "Budget 2026.xlsx"
    # A wrong clock, then a stopped organization: only "Try again", and the files are back once it is active.
    scripts/screenshot-server.sh pause "$server" clock
    tap "More options"
    tap Refresh
    shot clock "Check this phone"
    scripts/screenshot-server.sh pause "$server"
    tap "Try again"
    shot stopped "Your organization isn"
    scripts/screenshot-server.sh resume "$server"
    tap "Try again"
    shot active-again "Budget 2026.xlsx"
    # An encrypted workspace, then a server that stores nothing else. Last: the phone remembers both.
    scripts/screenshot-server.sh encrypt "$server"
    tap Shared
    shot shared-encrypted "Board"
    tap Board
    shot encrypted-workspace "This workspace is encrypted"
    scripts/screenshot-server.sh encrypt "$server" server
    tap Files
    shot encrypted-server "This server stores only encrypted files"
    adb -s "$serial" shell "run-as org.kysecurity.drive sh -c 'echo damaged > no_backup/encrypted'"
    tap Shared
    shot marks-damaged "The list of encrypted workspaces"
    scripts/screenshot-server.sh resume "$server"
  done

  adb -s "$serial" emu kill > /dev/null || true
  with_limit 60 tail --pid="$emu" -f /dev/null || kill -9 "$emu" || true
  wait $emu || true
  trap '[ -z "$server" ] || scripts/screenshot-server.sh stop "$server"' EXIT
done

# Generate an offline HTML gallery and Markdown summary for PR review.
python3 -I - "$out" "$brand" "$variant" <<'PY'
import html
import sys
from pathlib import Path

out_dir = Path(sys.argv[1])
brand = sys.argv[2]
channel = sys.argv[3]
profiles = ["phone-light", "phone-dark", "tablet-light", "tablet-dark"]
pngs = sorted(p.name for p in out_dir.glob("*.png"))
screens = []
for name in pngs:
    for prof in profiles:
        prefix = prof + "-"
        if name.startswith(prefix) and name.endswith(".png"):
            screen = name[len(prefix):-4]
            if screen not in screens:
                screens.append(screen)

rows = []
for screen in screens:
    cells = []
    for prof in profiles:
        fname = f"{prof}-{screen}.png"
        if (out_dir / fname).is_file():
            cells.append(
                f'<figure><figcaption>{html.escape(prof)}</figcaption>'
                f'<a href="{html.escape(fname)}"><img src="{html.escape(fname)}" loading="lazy" alt="{html.escape(screen)} ({html.escape(prof)})"></a></figure>'
            )
        else:
            cells.append(f'<figure><figcaption>{html.escape(prof)}</figcaption><div class="missing">missing</div></figure>')
    rows.append(f'<section><h2>{html.escape(screen)}</h2><div class="grid">{"".join(cells)}</div></section>')

doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>{html.escape(brand)} ({html.escape(channel)}) Screen Gallery</title>
<style>
body{{font-family:system-ui,sans-serif;margin:24px;background:#111318;color:#eceef2}}
h1{{margin:0 0 8px}}p.meta{{color:#a7afbe;margin:0 0 24px}}
section{{margin:0 0 28px}}h2{{margin:0 0 10px;font-size:1.05rem;color:#c9d1e0}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px}}
figure{{margin:0;background:#1a1e26;border:1px solid #2b3140;border-radius:10px;padding:10px}}
figcaption{{font-size:.82rem;color:#b8c0d0;margin-bottom:8px}}
img{{width:100%;height:auto;border-radius:6px;display:block}}
.missing{{padding:24px;text-align:center;color:#e06c75;font-size:.85rem}}
</style></head><body>
<h1>{html.escape(brand)} ({html.escape(channel)}) Screen Gallery</h1>
<p class="meta">{len(pngs)} screenshots across {len(screens)} screens ({", ".join(profiles)}).</p>
{"".join(rows)}
</body></html>
"""
(out_dir / "index.html").write_text(doc, encoding="utf-8")

summary_lines = [
    f"### {brand} ({channel}) Screen Gallery",
    "",
    f"Captured **{len(pngs)}** PNGs across **{len(screens)}** screens (`phone-light`, `phone-dark`, `tablet-light`, `tablet-dark`) with offline `index.html`.",
    "",
    "| Screen | phone-light | phone-dark | tablet-light | tablet-dark |",
    "| --- | --- | --- | --- | --- |",
]
for screen in screens:
    marks = ["ok" if (out_dir / f"{prof}-{screen}.png").is_file() else "missing" for prof in profiles]
    summary_lines.append(f"| `{screen}` | " + " | ".join(marks) + " |")
(out_dir / "gallery-summary.md").write_text("\n".join(summary_lines) + "\n", encoding="utf-8")
PY

ls -1 "$out"
