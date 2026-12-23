#!/usr/bin/env bash
# Runs the KrotriPlay device tests on the connected emulator, with time limits. Arguments go to Gradle.
# Usage: scripts/device-tests.sh [gradle-argument...]
set -euo pipefail
# shellcheck source=scripts/adb-limit.sh
. "$(dirname "${BASH_SOURCE[0]}")/adb-limit.sh"
trap stop_frozen_emulator EXIT

adb shell wm dismiss-keyguard || case $? in 124 | 137) exit 124 ;; esac
# The tests take under two minutes in CI; Gradle would wait forever for a frozen emulator.
with_limit "${DEVICE_TEST_LIMIT:-600}" ./gradlew connectedKrotriPlayDebugAndroidTest "$@"
