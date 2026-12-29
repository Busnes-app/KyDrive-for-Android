#!/usr/bin/env bash
# Builds the Drive Go core AAR from the pinned kydrive-server source. Never downloads a prebuilt
# AAR: gomobile and gobind come from the source's own go.mod, the Go toolchain is the one installed
# (GOTOOLCHAIN=local), and the NDK is pinned by the caller.
# usage: build-gocore.sh <kydrive-server-source> <ndk-dir> <out.aar>
set -euo pipefail
src=$1 ndk=$2 out=$3
[ -x "$ndk/ndk-build" ] || { echo "build-gocore: no NDK at $ndk (install it, or set ANDROID_NDK_HOME)" >&2; exit 1; }
[ -f "$src/go.mod" ] || { echo "build-gocore: $src is empty (git submodule update --init)" >&2; exit 1; }
export GOTOOLCHAIN=local GOFLAGS=-mod=readonly
# gomobile calls javac: use the JDK that Gradle uses, also where only JAVA_HOME names it.
[ -z "${JAVA_HOME:-}" ] || export PATH="$JAVA_HOME/bin:$PATH"
work=$(dirname "$out")
mkdir -p "$work/bin"
bin=$(cd "$work/bin" && pwd)
cd "$src"
GOBIN="$bin" go install golang.org/x/mobile/cmd/gomobile golang.org/x/mobile/cmd/gobind
# 16 KB segments: phones with 16 KB memory pages cannot load less, and this NDK still links 4 KB ones.
ANDROID_NDK_HOME="$ndk" PATH="$bin:$PATH" gomobile bind -target=android/arm64,android/amd64 -androidapi 31 \
  -javapkg org.kysecurity.drive.gocore -trimpath \
  -ldflags="-s -w -buildid= -extldflags=-Wl,-z,max-page-size=16384" -o "$work/tmp-drivecore.aar" ./pkg/vaultmobile
# The commit stamp goes next to the AAR: checkGoCorePin compares it with the pinned gitlink.
git rev-parse HEAD > "$out.commit.tmp"
mv "$work/tmp-drivecore.aar" "$out"
rm -f "$work/tmp-drivecore-sources.jar"
mv "$out.commit.tmp" "$out.commit"
