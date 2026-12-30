#!/usr/bin/env bash
# Runs EndToEndTest on the connected emulator, against the server that server.sh started on this computer.
# Needs the KrotriPlay debug APK and its test APK, built with -Pe2eServer and -PscreenshotCa.
# Every step is a new process of the app and goes on with what the step before left on the phone, so
# this isn't a Gradle test run: that one uninstalls the app, and a killed app would fail it.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
# shellcheck source=scripts/adb-limit.sh
. scripts/adb-limit.sh
trap stop_frozen_emulator EXIT

app=org.kysecurity.drive
apks=app/build/outputs/apk

step() {
  echo "== $1"
  out=$(ADB_LIMIT=300 adb shell am instrument -w -r -e e2e true -e class "$app.EndToEndTest#$1" "$app.test/androidx.test.runner.AndroidJUnitRunner" | tr -d '\r') || true # want says what happened
}
codes() { sed -n 's/^INSTRUMENTATION_STATUS_CODE: //p' <<<"$out" | tr '\n' ' '; }
want() { [ "$(codes)" = "$1" ] || { echo "$out"; echo "expected the codes $1" >&2; exit 1; }; }
# 1 is a test's start and 0 its success; a skipped one has another code.
passes() { step "$1"; want '1 0 '; }
# 7 is what the test says right before it kills its own process.
is_killed() { step "$1"; want '1 7 '; }
stored() { adb shell run-as "$app" ls no_backup | tr -d '\r'; }

sh scripts/emulator-ready.sh settle
sh scripts/emulator-ready.sh windows
adb shell wm dismiss-keyguard
ADB_LIMIT=240 adb install -r "$apks/krotriPlay/debug/app-krotri-play-debug.apk"
ADB_LIMIT=240 adb install -r "$apks/androidTest/krotriPlay/debug/app-krotri-play-debug-androidTest.apk"

is_killed theAppIsKilledBehindTheBrowser
passes theSignInGoesOnAndFilesOpen
is_killed theAppIsKilledDuringADownload
passes nothingIsLeftOfADownloadThatEnded
passes onlyTheNewestFilesAreShown
is_killed theAppIsKilledDuringAnErase
# What the kill left: the note that an erase began, and what it had not reached yet.
left=$(stored)
for file in wiping session identity; do
  grep -qx "$file" <<<"$left" || { echo "no $file after the kill: $left" >&2; exit 1; }
done
passes theEraseGoesOnAndTheRecordStays
passes aRevokedPhoneSignsInAgain
echo "The app passed every step."
