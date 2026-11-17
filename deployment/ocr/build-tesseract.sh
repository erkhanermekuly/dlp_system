#!/usr/bin/env bash
#
# build-tesseract.sh: reproducible build of Tesseract OCR for University DLP (TZ CI-05, LC-01).
#
# Builds Tesseract 5 (Apache-2.0) with Leptonica (BSD-2-Clause) from source for linux-x64 and windows-x64,
# linked only against permissively licensed image libraries (zlib, libpng, libjpeg-turbo, libwebp). There is no
# libtiff (it pulls libjbig, GPL-2.0), no libarchive and no libcurl (they pull LGPL/GPL libraries), no giflib,
# no openjpeg, no OpenMP and no training tools. The language data are kaz, rus and eng of tessdata_fast
# (Apache-2.0).
#
# Each target is compiled inside a Debian build root made with debootstrap, so the result does not depend on the
# machine the script runs on:
#   linux-x64    Debian 11 "bullseye": native gcc 10 against glibc 2.31, libstdc++ and libgcc linked statically.
#                The program needs only glibc and no symbol newer than GLIBC_2.34, so it runs on Debian 11/12
#                (gcr.io/distroless/cc-debian12), Ubuntu 22.04/24.04 and RHEL/AlmaLinux 9. CMake comes as the
#                pinned Kitware binary (bullseye's cmake 3.18 is older than Tesseract needs).
#   windows-x64  Debian 12 "bookworm": mingw-w64 cross gcc 12 (posix threads), linked with -static: the program
#                needs only Windows system DLLs.
# Every source is pinned by version and SHA-256; a checksum that differs stops the build.
#
# Run as root on a Debian/Ubuntu machine with internet access, e.g. from Windows:
#   wsl.exe -d dlp-ubuntu -u root -- bash /mnt/c/<repo>/deployment/ocr/build-tesseract.sh
# Results: <repo>/output/ocr/linux-x64/ and <repo>/output/ocr/windows-x64/, each with the program, tessdata/,
# LICENSES/ and MANIFEST.txt (SHA-256 and licence of every file).
#
# Without debootstrap (NO_CHROOT=1): the script builds right where it runs, which must already be the Debian release
# of the target, e.g. the debian:bullseye-slim stage of deployment/Dockerfile:
#   NO_CHROOT=1 TARGETS=linux-x64 OUTPUT_DIR=/out bash build-tesseract.sh      (as root: it apt-installs the tools)
#
# Environment:
#   WORK_DIR=/root/ocr-build         build directory; must be on a Linux file system (not /mnt/c)
#   OUTPUT_DIR=<repo>/output/ocr     where the results are copied (NO_CHROOT=1: $BUILD_DIR/out)
#   JOBS=<number of CPUs>            parallel compile jobs
#   TARGETS="linux-x64 windows-x64"  what to build
#   DEBIAN_MIRROR=http://deb.debian.org/debian
#                                    Debian archive of the bookworm root; for a frozen archive use a snapshot, e.g.
#                                    http://snapshot.debian.org/archive/debian/20261115T000000Z
#   BULLSEYE_MIRROR, BULLSEYE_SECURITY_MIRROR
#                                    archives of the bullseye root (default: snapshot.debian.org at BULLSEYE_SNAPSHOT)
#   REBUILD_ROOT=1                   make the build roots anew
#   SKIP_OCR_TEST=1                  skip the OCR test on server/internal/inspect/testdata/kazakh-id.jpg
#   NO_CHROOT=1                      build in the running system (see above); BUILD_DIR=/build, SAMPLE=<picture>
#
set -Eeuo pipefail
umask 022

# ---------------------------------------------------------------------------------------------------------------
# Pinned sources
# ---------------------------------------------------------------------------------------------------------------
TESSERACT_VERSION=5.5.4
LEPTONICA_VERSION=1.87.0
ZLIB_VERSION=1.3.2
LIBPNG_VERSION=1.6.59
LIBJPEG_TURBO_VERSION=3.2.1
LIBWEBP_VERSION=1.6.0
# Only for the licence texts of the mingw-w64 runtime linked into tesseract.exe; it must be the version of the
# mingw-w64-x86-64-dev package of the bookworm root (10.0.0-3).
MINGW_W64_VERSION=10.0.0
TESSDATA_FAST_COMMIT=87416418657359cb625c412a48b6e1d6d41c29bd
# Build tool for linux-x64 (BSD-3-Clause, not shipped): Kitware's binary release, runs on glibc 2.17+.
CMAKE_VERSION=3.31.12

# name  archive  sha256  url
SOURCES=(
  "tesseract tesseract-$TESSERACT_VERSION.tar.gz a8dbf8b8c8ee427ff6ad1d99116502feaf59440af1adb893caf60a6576826cf4 https://github.com/tesseract-ocr/tesseract/archive/refs/tags/$TESSERACT_VERSION.tar.gz"
  "leptonica leptonica-$LEPTONICA_VERSION.tar.gz c73363397f96eb1295602bf44d708a994ad42046c791bf03ea0505d829bdb6a7 https://github.com/DanBloomberg/leptonica/releases/download/$LEPTONICA_VERSION/leptonica-$LEPTONICA_VERSION.tar.gz"
  "zlib zlib-$ZLIB_VERSION.tar.gz bb329a0a2cd0274d05519d61c667c062e06990d72e125ee2dfa8de64f0119d16 https://github.com/madler/zlib/releases/download/v$ZLIB_VERSION/zlib-$ZLIB_VERSION.tar.gz"
  "libpng libpng-$LIBPNG_VERSION.tar.gz 2540302a1844ad2b2b501977abecfa850f265f97b78f065a712ab4074a89f5b5 https://github.com/pnggroup/libpng/archive/refs/tags/v$LIBPNG_VERSION.tar.gz"
  "libjpeg-turbo libjpeg-turbo-$LIBJPEG_TURBO_VERSION.tar.gz c27ad72a68da151177929aa969ae773a2da5ac2af9ce946079314fdac8cece7f https://github.com/libjpeg-turbo/libjpeg-turbo/releases/download/$LIBJPEG_TURBO_VERSION/libjpeg-turbo-$LIBJPEG_TURBO_VERSION.tar.gz"
  "libwebp libwebp-$LIBWEBP_VERSION.tar.gz e4ab7009bf0629fd11982d4c2aa83964cf244cffba7347ecd39019a9e38c4564 https://storage.googleapis.com/downloads.webmproject.org/releases/webp/libwebp-$LIBWEBP_VERSION.tar.gz"
  "mingw-w64 mingw-w64-v$MINGW_W64_VERSION.tar.gz b0f94a32e91b011e53abc2d855139cc3f3cef87a65c04830345b0203c7d453cb https://github.com/mingw-w64/mingw-w64/archive/refs/tags/v$MINGW_W64_VERSION.tar.gz"
)
TOOLS=(
  "cmake cmake-$CMAKE_VERSION-linux-x86_64.tar.gz 0dc2e9a6860f06bf10bd8fadc03e35d9eeb4df46e33763a7e480e987758f385c https://github.com/Kitware/CMake/releases/download/v$CMAKE_VERSION/cmake-$CMAKE_VERSION-linux-x86_64.tar.gz"
)
# Language data of tesseract-ocr/tessdata_fast at the pinned commit: file  sha256
TESSDATA_URL=https://raw.githubusercontent.com/tesseract-ocr/tessdata_fast/$TESSDATA_FAST_COMMIT
TESSDATA=(
  "kaz.traineddata fcc01eed3815a42b9c6321c4c9d3606f39b166cbf95ade98b7d8d12063eae53d"
  "rus.traineddata e16e5e036cce1d9ec2b00063cf8b54472625b9e14d893a169e2b0dedeb4df225"
  "eng.traineddata 7d4322bd2a7749724879683fc3912cb542f19906c83bcc1a52132556427170b2"
  "LICENSE cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"
)
TESSDATA_DIR=tessdata_fast-$TESSDATA_FAST_COMMIT

# Build roots. bullseye is taken from snapshot.debian.org at the date of the debian:bullseye-slim image pinned in
# deployment/Dockerfile (main, -updates, -security as in the image), so the chroot and the Docker stage install the
# same compiler, and the build does not depend on bullseye moving to archive.debian.org. bookworm takes its point
# release from DEBIAN_MIRROR (main only).
LINUX_SUITE=bullseye
WINDOWS_SUITE=bookworm
BULLSEYE_SNAPSHOT=20260824T000000Z
# The newest glibc symbol version linux-x64 may need: RHEL/AlmaLinux 9 have glibc 2.34.
LINUX_GLIBC_LIMIT=2.34
declare -A SUITE_PACKAGES=(
  [bullseye]="build-essential ninja-build nasm pkg-config file ca-certificates curl"
  [bookworm]="build-essential cmake ninja-build nasm pkg-config file ca-certificates curl
    gcc-mingw-w64-x86-64-posix g++-mingw-w64-x86-64-posix binutils-mingw-w64-x86-64 mingw-w64-x86-64-dev"
)

# Licences, SPDX notation, of what goes into the executables.
LIC_STATIC="BSD-2-Clause (Leptonica), Zlib (zlib), libpng-2.0 (libpng), IJG AND BSD-3-Clause AND Zlib (libjpeg-turbo), BSD-3-Clause (libwebp), GPL-3.0-or-later WITH GCC-exception-3.1 (libstdc++, libgcc)"
LIC_MINGW="ZPL-2.1 and permissive notices (mingw-w64 runtime), MIT AND BSD-3-Clause (winpthreads)"

# Fixed time for anything that stamps the build (gcc __DATE__/__TIME__, PE header): the Tesseract 5.5.4 release day.
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-1793145600}   # 2026-10-28T00:00:00Z
export TZ=UTC LC_ALL=C.UTF-8 LANG=C.UTF-8

SELF=$(readlink -f "${BASH_SOURCE[0]}")
JOBS=${JOBS:-$(nproc)}
TARGETS=${TARGETS:-"linux-x64 windows-x64"}
SKIP_OCR_TEST=${SKIP_OCR_TEST:-0}
BASE_PATH=$PATH

log() { printf '[%s] %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
trap 'die "command failed (line $LINENO): $BASH_COMMAND"' ERR

suite_of() {
  case $1 in
    linux-x64) echo "$LINUX_SUITE" ;;
    windows-x64) echo "$WINDOWS_SUITE" ;;
    *) die "unknown target: $1" ;;
  esac
}

sha_ok() { [ "$(sha256sum "$1" | cut -d' ' -f1)" = "$2" ]; }

# fetch <file under DOWNLOADS> <sha256> <url>: download once, then the checksum must match, every run.
fetch() {
  local dest=$DOWNLOADS/$1 sum=$2 url=$3
  mkdir -p "${dest%/*}"
  if [ -f "$dest" ] && sha_ok "$dest" "$sum"; then return 0; fi
  rm -f "$dest" "$dest.part"
  log "download $url"
  curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 --retry-delay 5 -o "$dest.part" "$url" \
    || die "download failed: $url"
  if ! sha_ok "$dest.part" "$sum"; then
    mv -f "$dest.part" "$dest.mismatch"
    die "SHA-256 mismatch for $1: expected $sum, got $(sha256sum "$dest.mismatch" | cut -d' ' -f1) (kept as $dest.mismatch)"
  fi
  mv -f "$dest.part" "$dest"
}

fetch_all() {
  local entry name file sum url
  for entry in "${SOURCES[@]}" "${TOOLS[@]}"; do
    read -r name file sum url <<<"$entry"
    fetch "$file" "$sum" "$url"
  done
  for entry in "${TESSDATA[@]}"; do
    read -r file sum <<<"$entry"
    fetch "$TESSDATA_DIR/$file" "$sum" "$TESSDATA_URL/$file"
  done
}

verify_all() {
  local entry name file sum url
  for entry in "${SOURCES[@]}" "${TOOLS[@]}"; do
    read -r name file sum url <<<"$entry"
    sha_ok "$DOWNLOADS/$file" "$sum" || die "SHA-256 mismatch for $file"
  done
  for entry in "${TESSDATA[@]}"; do
    read -r file sum <<<"$entry"
    sha_ok "$DOWNLOADS/$TESSDATA_DIR/$file" "$sum" || die "SHA-256 mismatch for $TESSDATA_DIR/$file"
  done
}

apt_cmd() { echo apt-get -o DPkg::Lock::Timeout=900 -o Acquire::Retries=5 -o Dpkg::Use-Pty=0 -q; }

set_mirrors() {
  DEBIAN_MIRROR=${DEBIAN_MIRROR:-http://deb.debian.org/debian}
  BULLSEYE_MIRROR=${BULLSEYE_MIRROR:-http://snapshot.debian.org/archive/debian/$BULLSEYE_SNAPSHOT}
  BULLSEYE_SECURITY_MIRROR=${BULLSEYE_SECURITY_MIRROR:-http://snapshot.debian.org/archive/debian-security/$BULLSEYE_SNAPSHOT}
}

mirror_of() { # the archive debootstrap takes a suite from
  case $1 in
    bullseye) echo "$BULLSEYE_MIRROR" ;;
    *) echo "$DEBIAN_MIRROR" ;;
  esac
}

# The apt sources of a build root; bullseye: the archives of the debian:bullseye-slim image at its date (the
# snapshot's Release files are past their Valid-Until by design).
write_sources() { # <file> <suite>
  case $2 in
    bullseye)
      cat >"$1" <<EOF
deb [check-valid-until=no] $BULLSEYE_MIRROR bullseye main
deb [check-valid-until=no] $BULLSEYE_SECURITY_MIRROR bullseye-security main
deb [check-valid-until=no] $BULLSEYE_MIRROR bullseye-updates main
EOF
      ;;
    *) die "no apt sources are set for $2" ;;
  esac
}

# ===============================================================================================================
# Host side: tools, downloads, the build roots, results
# ===============================================================================================================
host_main() {
  [ "$(id -u)" = 0 ] || die "run as root: debootstrap and chroot need it"
  REPO_DIR=$(cd "$(dirname "$SELF")/../.." && pwd)
  WORK_DIR=${WORK_DIR:-/root/ocr-build}
  OUTPUT_DIR=${OUTPUT_DIR:-$REPO_DIR/output/ocr}
  set_mirrors
  DOWNLOADS=$WORK_DIR/downloads
  SAMPLE=$REPO_DIR/server/internal/inspect/testdata/kazakh-id.jpg
  case "$WORK_DIR" in /mnt/*) die "WORK_DIR must be on a Linux file system, not $WORK_DIR" ;; esac
  local t suite suites=""
  for t in $TARGETS; do
    suite=$(suite_of "$t")
    [[ " $suites " == *" $suite "* ]] || suites="$suites $suite"
  done
  mkdir -p "$WORK_DIR"

  host_tools
  fetch_all
  trap umount_roots EXIT
  for suite in $suites; do
    ROOT=$WORK_DIR/$suite-root
    make_root "$suite"
    run_in_root "$suite"
    umount_root
  done
  publish
}

host_tools() {
  local missing=()
  command -v debootstrap >/dev/null || missing+=(debootstrap)
  [ -f /usr/share/keyrings/debian-archive-keyring.gpg ] || missing+=(debian-archive-keyring)
  command -v curl >/dev/null || missing+=(curl ca-certificates)
  [ ${#missing[@]} -eq 0 ] && return 0
  command -v apt-get >/dev/null || die "install first: ${missing[*]}"
  log "installing on this machine: ${missing[*]}"
  DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=900 update
  DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=900 install -y --no-install-recommends "${missing[@]}"
}

umount_root() {
  [ -n "${ROOT:-}" ] || return 0
  if mountpoint -q "$ROOT/proc" 2>/dev/null; then umount "$ROOT/proc" || umount -l "$ROOT/proc"; fi
}

umount_roots() {
  local suite
  for suite in "$LINUX_SUITE" "$WINDOWS_SUITE"; do
    ROOT=$WORK_DIR/$suite-root umount_root
  done
}

remove_root() {
  umount_root
  if grep -q " $ROOT/" /proc/mounts; then die "something is still mounted under $ROOT; not removing it"; fi
  rm -rf --one-file-system "$ROOT"
}

in_root() {
  chroot "$ROOT" /usr/bin/env -i HOME=/root PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 LC_ALL=C.UTF-8 TZ=UTC \
    DEBIAN_FRONTEND=noninteractive "$@"
}

make_root() { # <suite>
  local suite=$1 mirror
  mirror=$(mirror_of "$suite")
  if [ -d "$ROOT" ] && { [ "${REBUILD_ROOT:-0}" = 1 ] || [ "$(cat "$ROOT/.debootstrap-done" 2>/dev/null)" != "$mirror" ]; }; then
    log "removing the old build root $ROOT"
    remove_root
  fi
  if [ ! -d "$ROOT" ]; then
    log "debootstrap $suite from $mirror into $ROOT"
    debootstrap --variant=minbase --keyring=/usr/share/keyrings/debian-archive-keyring.gpg "$suite" "$ROOT" "$mirror"
    echo "$mirror" >"$ROOT/.debootstrap-done"
  fi
  # Basic device nodes, in case debootstrap could not make them.
  [ -c "$ROOT/dev/null" ] || mknod -m 666 "$ROOT/dev/null" c 1 3
  [ -c "$ROOT/dev/zero" ] || mknod -m 666 "$ROOT/dev/zero" c 1 5
  [ -c "$ROOT/dev/urandom" ] || mknod -m 666 "$ROOT/dev/urandom" c 1 9
  mountpoint -q "$ROOT/proc" || mount -t proc proc "$ROOT/proc"
  cp -L /etc/resolv.conf "$ROOT/etc/resolv.conf"
  if [ "$suite" = bullseye ]; then write_sources "$ROOT/etc/apt/sources.list" bullseye; fi
  log "$suite root packages"
  local apt
  read -ra apt <<<"$(apt_cmd)"
  in_root "${apt[@]}" update
  # The image the Docker stage starts from carries all updates of its archives; so does this root.
  if [ "$suite" = bullseye ]; then in_root "${apt[@]}" -y upgrade; fi
  # shellcheck disable=SC2086
  in_root "${apt[@]}" install -y --no-install-recommends ${SUITE_PACKAGES[$suite]}
}

run_in_root() { # <suite>
  local suite=$1 t targets=""
  for t in $TARGETS; do
    if [ "$(suite_of "$t")" = "$suite" ]; then targets="$targets $t"; fi
  done
  rm -rf --one-file-system "$ROOT/build"
  mkdir -p "$ROOT/build/downloads"
  cp -a "$DOWNLOADS/." "$ROOT/build/downloads/"
  cp "$SELF" "$ROOT/build/build-tesseract.sh"
  if [ -f "$SAMPLE" ]; then cp "$SAMPLE" "$ROOT/build/sample.jpg"; fi
  log "building in the $suite root:$targets"
  in_root JOBS="$JOBS" TARGETS="${targets# }" SKIP_OCR_TEST="$SKIP_OCR_TEST" SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" \
    BUILD_DIR=/build SAMPLE=/build/sample.jpg /bin/bash /build/build-tesseract.sh --in-root
}

publish() {
  local t
  mkdir -p "$OUTPUT_DIR"
  for t in $TARGETS; do
    rm -rf "${OUTPUT_DIR:?}/$t"
    cp -r "$WORK_DIR/$(suite_of "$t")-root/build/stage/$t" "$OUTPUT_DIR/$t"
  done
  if [[ " $TARGETS " == *" linux-x64 "* ]]; then
    log "linux-x64 on this machine ($(ldd --version | head -1)):"
    env -i TESSDATA_PREFIX="$OUTPUT_DIR/linux-x64/tessdata" "$OUTPUT_DIR/linux-x64/tesseract" --list-langs >&2 2>/dev/null
  fi
  log "done:"
  for t in $TARGETS; do
    du -sh "$OUTPUT_DIR/$t" >&2
  done
}

# ===============================================================================================================
# NO_CHROOT=1: this system is the build root (e.g. a debian:bullseye-slim container)
# ===============================================================================================================
local_main() {
  BUILD_DIR=${BUILD_DIR:-/build}
  OUTPUT_DIR=${OUTPUT_DIR:-$BUILD_DIR/out}
  SAMPLE=${SAMPLE:-$(dirname "$SELF")/../../server/internal/inspect/testdata/kazakh-id.jpg}
  set_mirrors
  local codename t
  codename=$(. /etc/os-release && echo "${VERSION_CODENAME:-}")
  for t in $TARGETS; do
    [ "$(suite_of "$t")" = "$codename" ] \
      || die "$t is built in Debian $(suite_of "$t"), this system is ${codename:-not Debian}; run without NO_CHROOT=1 to get the build root made"
  done
  local missing="" p
  for p in ${SUITE_PACKAGES[$codename]}; do
    dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q 'install ok installed' || missing="$missing $p"
  done
  if [ -n "$missing" ]; then
    [ "$(id -u)" = 0 ] || die "missing packages:$missing (run as root to have them installed)"
    log "installing:$missing"
    local apt
    read -ra apt <<<"$(apt_cmd)"
    if [ "$codename" = bullseye ]; then
      # The archives of the build root, not those of the system (the image's bullseye-security on deb.debian.org
      # lists packages that are gone from its pool); the system's apt configuration is left as it is.
      mkdir -p "$BUILD_DIR/apt/sources.list.d"
      write_sources "$BUILD_DIR/apt/sources.list" bullseye
      apt+=(-o "Dir::Etc::SourceList=$BUILD_DIR/apt/sources.list" -o "Dir::Etc::SourceParts=$BUILD_DIR/apt/sources.list.d")
    fi
    DEBIAN_FRONTEND=noninteractive "${apt[@]}" update
    # shellcheck disable=SC2086
    DEBIAN_FRONTEND=noninteractive "${apt[@]}" install -y --no-install-recommends $missing
  fi
  DOWNLOADS=$BUILD_DIR/downloads
  fetch_all
  root_main
  mkdir -p "$OUTPUT_DIR"
  for t in $TARGETS; do
    rm -rf "${OUTPUT_DIR:?}/$t"
    cp -r "$BUILD_DIR/stage/$t" "$OUTPUT_DIR/$t"
  done
  log "done: $(du -sh "$OUTPUT_DIR" | cut -f1) in $OUTPUT_DIR"
}

# ===============================================================================================================
# Build root side
# ===============================================================================================================
root_main() {
  BUILD_DIR=${BUILD_DIR:-/build}
  DOWNLOADS=${DOWNLOADS:-$BUILD_DIR/downloads}
  SAMPLE=${SAMPLE:-$BUILD_DIR/sample.jpg}
  SUITE=$(. /etc/os-release && echo "${VERSION_CODENAME:-}")
  verify_all
  local t
  for t in $TARGETS; do
    build_target "$t"
    stage_target "$t"
    check_target "$t"
    write_manifest "$t"
  done
}

toolchain_report() {
  echo "Debian $(cat /etc/debian_version) ($SUITE) build root, packages:"
  dpkg-query -W -f='  ${Package} ${Version}\n' "$@"
  echo "  cmake $(cmake --version | head -1 | awk '{print $3}'), ninja $(ninja --version), nasm $(nasm -v | awk '{print $3}')"
}

cmake_build() { # <component> [cmake arguments...]
  local name=$1 dir=$B/build/$1
  shift
  log "[$TARGET] $name"
  cmake -S "$B/src/$name" -B "$dir" "${CMAKE_COMMON[@]}" "$@" >"$dir.configure.log" 2>&1 \
    || { tail -n 60 "$dir.configure.log" >&2; die "configure of $name failed ($dir.configure.log)"; }
  cmake --build "$dir" -j "$JOBS" >"$dir.build.log" 2>&1 \
    || { tail -n 60 "$dir.build.log" >&2; die "build of $name failed ($dir.build.log)"; }
  cmake --install "$dir" >"$dir.install.log" 2>&1 \
    || { tail -n 60 "$dir.install.log" >&2; die "install of $name failed"; }
}

one_file() { # the single file matching a glob, or die
  local matches=()
  # shellcheck disable=SC2206
  matches=($1)
  [ ${#matches[@]} -eq 1 ] && [ -e "${matches[0]}" ] || die "expected one file for $1, got: ${matches[*]}"
  echo "${matches[0]}"
}

build_target() {
  TARGET=$1
  B=$BUILD_DIR/$TARGET
  P=$B/prefix
  rm -rf "$B"
  mkdir -p "$B/src" "$B/build" "$P"
  local entry name file sum url
  for entry in "${SOURCES[@]}"; do
    read -r name file sum url <<<"$entry"
    [ "$name" = mingw-w64 ] && continue
    mkdir -p "$B/src/$name"
    tar -xf "$DOWNLOADS/$file" -C "$B/src/$name" --strip-components=1 --no-same-owner
  done
  export PATH=$BASE_PATH

  # Paths of the build tree do not end up in the program (assert messages carry __FILE__).
  local flags="-ffile-prefix-map=$B=/ocr"
  CMAKE_COMMON=(-G Ninja -DCMAKE_BUILD_TYPE=Release "-DCMAKE_INSTALL_PREFIX=$P" "-DCMAKE_PREFIX_PATH=$P"
    -DCMAKE_INSTALL_LIBDIR=lib -DBUILD_SHARED_LIBS=OFF -DCMAKE_POSITION_INDEPENDENT_CODE=ON)
  case $TARGET in
    windows-x64)
      local mingw_version
      mingw_version=$(dpkg-query -W -f='${Version}' mingw-w64-x86-64-dev)
      [[ $mingw_version == "$MINGW_W64_VERSION"-* ]] \
        || die "mingw-w64-x86-64-dev is $mingw_version, the licence texts are pinned for $MINGW_W64_VERSION"
      cat >"$B/toolchain.cmake" <<EOF
set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_PROCESSOR AMD64)
set(CMAKE_C_COMPILER x86_64-w64-mingw32-gcc-posix)
set(CMAKE_CXX_COMPILER x86_64-w64-mingw32-g++-posix)
set(CMAKE_RC_COMPILER x86_64-w64-mingw32-windres)
set(CMAKE_FIND_ROOT_PATH /usr/x86_64-w64-mingw32 $P)
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
EOF
      CMAKE_COMMON+=("-DCMAKE_TOOLCHAIN_FILE=$B/toolchain.cmake")
      EXE=tesseract.exe
      STRIP=x86_64-w64-mingw32-strip
      # Tesseract links "Ws2_32", the mingw-w64 import library is libws2_32.a and file names are case-sensitive here.
      mkdir -p "$P/lib"
      ln -sf /usr/x86_64-w64-mingw32/lib/libws2_32.a "$P/lib/libWs2_32.a"
      EXE_LDFLAGS="-L$P/lib -static -static-libgcc -static-libstdc++ -Wl,--no-insert-timestamp -Wl,--dynamicbase -Wl,--nxcompat -Wl,--high-entropy-va"
      ;;
    linux-x64)
      # Tesseract needs CMake >= 3.22, bullseye has 3.18: the pinned Kitware binary is used instead.
      local tool=$BUILD_DIR/tools/cmake
      rm -rf "$tool"
      mkdir -p "$tool"
      tar -xf "$DOWNLOADS/cmake-$CMAKE_VERSION-linux-x86_64.tar.gz" -C "$tool" --strip-components=1 --no-same-owner
      export PATH=$tool/bin:$BASE_PATH
      flags="$flags -fstack-protector-strong -D_FORTIFY_SOURCE=2"
      EXE=tesseract
      STRIP=strip
      EXE_LDFLAGS="-static-libgcc -static-libstdc++ -Wl,-z,relro -Wl,-z,now -Wl,--as-needed"
      ;;
  esac
  CFLAGS_USED=$flags
  CMAKE_COMMON+=("-DCMAKE_C_FLAGS=$flags" "-DCMAKE_CXX_FLAGS=$flags")
  # Only the libraries built here are visible to pkg-config.
  export PKG_CONFIG_LIBDIR=$P/lib/pkgconfig PKG_CONFIG_PATH=$P/lib/pkgconfig

  cmake_build zlib -DZLIB_BUILD_SHARED=OFF -DZLIB_BUILD_STATIC=ON -DZLIB_BUILD_TESTING=OFF
  local zlib_lib png_lib jpeg_lib
  zlib_lib=$(one_file "$P/lib/libz*.a")
  local zlib_args=("-DZLIB_LIBRARY=$zlib_lib" "-DZLIB_INCLUDE_DIR=$P/include")

  cmake_build libpng -DPNG_SHARED=OFF -DPNG_STATIC=ON -DPNG_TESTS=OFF -DPNG_TOOLS=OFF -DPNG_EXECUTABLES=OFF \
    -DPNG_FRAMEWORK=OFF "${zlib_args[@]}"
  png_lib=$(one_file "$P/lib/libpng16*.a")

  cmake_build libjpeg-turbo -DENABLE_SHARED=OFF -DENABLE_STATIC=ON -DWITH_TURBOJPEG=OFF -DWITH_TOOLS=OFF \
    -DWITH_TESTS=OFF -DREQUIRE_SIMD=ON -DCMAKE_ASM_NASM_COMPILER=nasm
  jpeg_lib=$(one_file "$P/lib/libjpeg.a")

  # libwebp 1.6.0 uses _mm256_cvtsi256_si32, which gcc has only since 11 (bullseye has 10): its gcc 11 definition
  # is given to the AVX2 files of libwebp.
  local webp_flags=()
  if [ "$TARGET" = linux-x64 ] && [ "$(gcc_major)" -lt 11 ]; then
    mkdir -p "$B/compat"
    cat >"$B/compat/webp-gcc10.h" <<'EOF'
#if defined(__AVX2__) && defined(__GNUC__) && !defined(__clang__) && __GNUC__ < 11
#include <immintrin.h>
#define _mm256_cvtsi256_si32(a) _mm_cvtsi128_si32(_mm256_castsi256_si128(a))
#endif
EOF
    webp_flags=("-DCMAKE_C_FLAGS=$flags -include $B/compat/webp-gcc10.h")
    CFLAGS_USED="$flags (libwebp also: -include webp-gcc10.h, a definition of _mm256_cvtsi256_si32 for gcc 10)"
  fi
  cmake_build libwebp -DWEBP_BUILD_ANIM_UTILS=OFF -DWEBP_BUILD_CWEBP=OFF -DWEBP_BUILD_DWEBP=OFF \
    -DWEBP_BUILD_GIF2WEBP=OFF -DWEBP_BUILD_IMG2WEBP=OFF -DWEBP_BUILD_VWEBP=OFF -DWEBP_BUILD_WEBPINFO=OFF \
    -DWEBP_BUILD_WEBPMUX=OFF -DWEBP_BUILD_EXTRAS=OFF -DWEBP_BUILD_LIBWEBPMUX=ON "${webp_flags[@]}"

  cmake_build leptonica -DSW_BUILD=OFF -DBUILD_PROG=OFF -DSTRICT_CONF=ON \
    -DENABLE_ZLIB=ON -DENABLE_PNG=ON -DENABLE_JPEG=ON -DENABLE_WEBP=ON \
    -DENABLE_TIFF=OFF -DENABLE_GIF=OFF -DENABLE_OPENJPEG=OFF \
    -DCMAKE_DISABLE_FIND_PACKAGE_TIFF=ON -DCMAKE_DISABLE_FIND_PACKAGE_GIF=ON -DCMAKE_DISABLE_FIND_PACKAGE_OpenJPEG=ON \
    "${zlib_args[@]}" "-DPNG_LIBRARY=$png_lib" "-DPNG_PNG_INCLUDE_DIR=$P/include" \
    "-DJPEG_LIBRARY=$jpeg_lib" "-DJPEG_INCLUDE_DIR=$P/include" \
    -DLIBWEBP_SUPPORT=1 -DOPENJPEG_SUPPORT=0
  # LIBWEBP_SUPPORT: Leptonica 1.87.0 never sets it, so its LeptonicaConfig.cmake would not load WebP and a static
  # libleptonica could not be linked by CMake users (tesseract) at all.

  local leptonica_dir
  leptonica_dir=$(dirname "$(one_file "$P/lib/cmake/leptonica/LeptonicaConfig.cmake")")
  TESSERACT_ARGS=(-DBUILD_TRAINING_TOOLS=OFF -DBUILD_TESTS=OFF -DDISABLE_ARCHIVE=ON -DDISABLE_CURL=ON -DDISABLE_TIFF=ON
    -DGRAPHICS_DISABLED=ON -DOPENMP_BUILD=OFF -DENABLE_NATIVE=OFF -DENABLE_LTO=OFF -DENABLE_CCACHE=OFF
    -DENABLE_PRECOMPILED_HEADERS=OFF -DINSTALL_CONFIGS=OFF
    -DCMAKE_DISABLE_FIND_PACKAGE_TIFF=ON -DCMAKE_DISABLE_FIND_PACKAGE_LibArchive=ON -DCMAKE_DISABLE_FIND_PACKAGE_CURL=ON
    -DCMAKE_DISABLE_FIND_PACKAGE_OpenMP=ON)
  # Tesseract runs a test program to see whether Leptonica writes TIFF; a cross build cannot run it, so the
  # answer is given: it does not (Leptonica is built without libtiff).
  if [ "$TARGET" = windows-x64 ]; then
    TESSERACT_ARGS+=(-DLEPT_TIFF_RESULT=1 -DLEPT_TIFF_RESULT__TRYRUN_OUTPUT=)
  fi
  local dir=$B/build/tesseract
  log "[$TARGET] tesseract"
  cmake -S "$B/src/tesseract" -B "$dir" "${CMAKE_COMMON[@]}" "${TESSERACT_ARGS[@]}" \
    "-DLeptonica_DIR=$leptonica_dir" "-DCMAKE_EXE_LINKER_FLAGS=$EXE_LDFLAGS" >"$dir.configure.log" 2>&1 \
    || { tail -n 60 "$dir.configure.log" >&2; die "configure of tesseract failed ($dir.configure.log)"; }
  cmake --build "$dir" -j "$JOBS" --target tesseract >"$dir.build.log" 2>&1 \
    || { tail -n 60 "$dir.build.log" >&2; die "build of tesseract failed ($dir.build.log)"; }
  BUILT_EXE=$(one_file "$dir/bin/$EXE")
}

gcc_major() { gcc -dumpversion | cut -d. -f1; }

stage_target() {
  local t=$1 S=$BUILD_DIR/stage/$1 L
  L=$S/LICENSES
  rm -rf "$S"
  mkdir -p "$S/tessdata" "$L"
  "$STRIP" --strip-all -o "$S/$EXE" "$BUILT_EXE"
  chmod 755 "$S/$EXE"
  local lang
  for lang in kaz rus eng; do
    install -m 644 "$DOWNLOADS/$TESSDATA_DIR/$lang.traineddata" "$S/tessdata/$lang.traineddata"
  done
  install -m 644 "$B/src/tesseract/LICENSE" "$L/tesseract.txt"
  install -m 644 "$B/src/leptonica/leptonica-license.txt" "$L/leptonica.txt"
  install -m 644 "$B/src/zlib/LICENSE" "$L/zlib.txt"
  install -m 644 "$B/src/libpng/LICENSE" "$L/libpng.txt"
  install -m 644 "$B/src/libjpeg-turbo/LICENSE.md" "$L/libjpeg-turbo.md"
  install -m 644 "$B/src/libjpeg-turbo/README.ijg" "$L/libjpeg-turbo-README.ijg.txt"
  install -m 644 "$B/src/libwebp/COPYING" "$L/libwebp.txt"
  install -m 644 "$B/src/libwebp/PATENTS" "$L/libwebp-PATENTS.txt"
  install -m 644 "$DOWNLOADS/$TESSDATA_DIR/LICENSE" "$L/tessdata_fast.txt"

  local gcc_copyright gcc_name
  case $t in
    windows-x64)
      gcc_copyright=/usr/share/doc/gcc-mingw-w64-base/copyright
      gcc_name="mingw-w64 GCC $(dpkg-query -W -f='${Version}' gcc-mingw-w64-x86-64-posix)"
      local m=$B/src/mingw-w64
      mkdir -p "$m"
      tar -xf "$DOWNLOADS/mingw-w64-v$MINGW_W64_VERSION.tar.gz" -C "$m" --strip-components=1 --no-same-owner \
        --wildcards '*/COPYING.MinGW-w64-runtime/COPYING.MinGW-w64-runtime.txt' '*/mingw-w64-libraries/winpthreads/COPYING'
      install -m 644 "$m/COPYING.MinGW-w64-runtime/COPYING.MinGW-w64-runtime.txt" "$L/mingw-w64-runtime.txt"
      install -m 644 "$m/mingw-w64-libraries/winpthreads/COPYING" "$L/winpthreads.txt"
      ;;
    linux-x64)
      gcc_copyright=/usr/share/doc/gcc-$(gcc_major)-base/copyright
      gcc_name="GCC $(dpkg-query -W -f='${Version}' "gcc-$(gcc_major)")"
      ;;
  esac
  {
    echo "libstdc++ and libgcc of $gcc_name are linked statically into $EXE. They are licensed under"
    echo "GPL-3.0-or-later WITH the GCC Runtime Library Exception 3.1 below, which allows the compiled program to be"
    echo "distributed under terms of one's choice: $EXE stays under Apache-2.0 and the licences of the"
    echo "libraries listed in MANIFEST.txt. No GPL obligations apply to the program."
    echo
    sed -n '/^GCC RUNTIME LIBRARY EXCEPTION$/,/requirements of the license of GCC\.$/p' "$gcc_copyright"
  } >"$L/gcc-runtime-library-exception.txt"
  grep -q 'Grant of Additional Permission' "$L/gcc-runtime-library-exception.txt" \
    || die "could not extract the GCC Runtime Library Exception from $gcc_copyright"
}

# check_target: dynamic dependencies must be system libraries only; the Linux program must not need a glibc newer
# than LINUX_GLIBC_LIMIT and must read the sample.
check_target() {
  local t=$1 S=$BUILD_DIR/stage/$1 bad=""
  case $t in
    windows-x64)
      DEPS=$(x86_64-w64-mingw32-objdump -p "$S/$EXE" | awk '/DLL Name:/ {print $3}' | sort -fu | tr '\n' ' ')
      local dll
      for dll in $DEPS; do
        case "${dll,,}" in
          kernel32.dll | msvcrt.dll | user32.dll | gdi32.dll | advapi32.dll | ws2_32.dll | shell32.dll | ole32.dll) ;;
          api-ms-win-*) ;;
          *) bad="$bad $dll" ;;
        esac
      done
      GLIBC_MAX=""
      ;;
    linux-x64)
      DEPS=$(readelf -d "$S/$EXE" | awk '/\(NEEDED\)/ {gsub(/\[|\]/, "", $5); print $5}' | sort -u | tr '\n' ' ')
      local so
      for so in $DEPS; do
        case "$so" in
          libc.so.6 | libm.so.6 | ld-linux-x86-64.so.2 | libpthread.so.0 | libdl.so.2 | librt.so.1) ;;
          *) bad="$bad $so" ;;
        esac
      done
      GLIBC_MAX=$(objdump -T "$S/$EXE" | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)*' | sort -uV | tail -1)
      local newest
      newest=$(printf '%s\n%s\n' "${GLIBC_MAX#GLIBC_}" "$LINUX_GLIBC_LIMIT" | sort -V | tail -1)
      [ "$newest" = "$LINUX_GLIBC_LIMIT" ] || die "$t: $EXE needs $GLIBC_MAX, newer than glibc $LINUX_GLIBC_LIMIT"
      ;;
  esac
  [ -z "$bad" ] || die "$t: $EXE needs libraries that are not system libraries:$bad"
  log "[$t] dynamic dependencies: $DEPS${GLIBC_MAX:+(newest symbol $GLIBC_MAX)}"

  [ "$t" = linux-x64 ] || return 0
  local run=(env -i OMP_THREAD_LIMIT=1 "TESSDATA_PREFIX=$S/tessdata" "$S/$EXE")
  "${run[@]}" --version >&2 2>/dev/null
  local langs
  langs=$("${run[@]}" --list-langs 2>&1)
  for lang in kaz rus eng; do grep -qx "$lang" <<<"$langs" || die "$t: language $lang is not listed: $langs"; done
  if [ "$SKIP_OCR_TEST" = 1 ] || [ ! -f "$SAMPLE" ]; then
    log "[$t] OCR test skipped"
    return 0
  fi
  local from_file from_stdin
  from_file=$("${run[@]}" "$SAMPLE" stdout -l kaz+rus+eng --psm 3 2>/dev/null)
  from_stdin=$("${run[@]}" stdin stdout -l kaz+rus+eng --psm 3 <"$SAMPLE" 2>/dev/null)
  [ "$from_file" = "$from_stdin" ] || die "$t: OCR from stdin differs from OCR of the file"
  local flat=${from_file//[[:space:]]/}
  for want in 012345678 900515300018; do
    [[ $flat == *"$want"* ]] || { printf '%s\n' "$from_file" >&2; die "$t: OCR of the sample did not find $want"; }
  done
  log "[$t] OCR test passed (file and stdin)"
}

write_manifest() {
  local t=$1 S=$BUILD_DIR/stage/$1 lic_exe pkgs m
  case $t in
    windows-x64)
      lic_exe="Apache-2.0 (Tesseract); statically linked: $LIC_STATIC, $LIC_MINGW"
      pkgs="gcc-mingw-w64-x86-64-posix g++-mingw-w64-x86-64-posix binutils-mingw-w64-x86-64 mingw-w64-x86-64-dev cmake"
      ;;
    linux-x64)
      lic_exe="Apache-2.0 (Tesseract); statically linked: $LIC_STATIC"
      m=$(gcc_major)
      pkgs="gcc-$m g++-$m libstdc++-$m-dev libgcc-$m-dev binutils libc6-dev"
      ;;
  esac
  local entry name file sum url
  {
    echo "Tesseract OCR $TESSERACT_VERSION for $t: OCR bundle of University DLP"
    echo "Made by deployment/ocr/build-tesseract.sh. Only permissive licences (TZ LC-01); no libtiff/libjbig,"
    echo "libarchive, libcurl, giflib, openjpeg, OpenMP; no training tools."
    echo
    echo "Sources (SHA-256 of the archive):"
    for entry in "${SOURCES[@]}"; do
      read -r name file sum url <<<"$entry"
      if [ "$name" = mingw-w64 ] && [ "$t" != windows-x64 ]; then continue; fi
      printf '  %-14s %s  %s\n' "$name" "$sum" "$url"
    done
    echo "  tessdata_fast  commit $TESSDATA_FAST_COMMIT (https://github.com/tesseract-ocr/tessdata_fast)"
    if [ "$t" = linux-x64 ]; then
      echo "Build tool (not shipped):"
      for entry in "${TOOLS[@]}"; do
        read -r name file sum url <<<"$entry"
        printf '  %-14s %s  %s\n' "$name" "$sum" "$url"
      done
    fi
    echo
    # shellcheck disable=SC2086
    toolchain_report $pkgs ninja-build nasm
    echo
    echo "Compiler flags: CMAKE_BUILD_TYPE=Release (-O3 -DNDEBUG) $CFLAGS_USED"
    echo "Link flags of the program: $EXE_LDFLAGS"
    echo "Tesseract options: ${TESSERACT_ARGS[*]}"
    echo "Leptonica options: static, ENABLE_ZLIB/PNG/JPEG/WEBP=ON, ENABLE_TIFF/GIF/OPENJPEG=OFF, LIBWEBP_SUPPORT=1"
    echo "Input formats: PNG, JPEG, WebP, BMP, PNM (no TIFF, GIF, JPEG 2000). Leptonica prints 'Error in bmfCreate'"
    echo "  on stderr at start: its debug fonts are stored as TIFF; it does not affect recognition."
    echo
    echo "Dynamic dependencies of $EXE: $DEPS"
    if [ "$t" = windows-x64 ]; then
      echo "  (all of them are Windows system DLLs; nothing else has to be shipped)"
    else
      echo "  (glibc only, a system library, not shipped; newest symbol version needed: $GLIBC_MAX)"
    fi
    echo
    echo "Files (SHA-256, bytes, path, licence):"
    (cd "$S" && find . -type f ! -name MANIFEST.txt | sed 's#^\./##' | LC_ALL=C sort) | while read -r f; do
      local lic
      case "$f" in
        "$EXE") lic=$lic_exe ;;
        tessdata/*) lic="Apache-2.0 (tessdata_fast)" ;;
        LICENSES/*) lic="licence text" ;;
        *) lic="?" ;;
      esac
      printf '%s  %9d  %-42s %s\n' "$(sha256sum "$S/$f" | cut -d' ' -f1)" "$(stat -c %s "$S/$f")" "$f" "$lic"
    done
  } >"$S/MANIFEST.txt"
  log "[$t] $(du -sh "$S" | cut -f1) in $S"
}

case "${1:-}" in
  --in-root) root_main ;;
  "") if [ "${NO_CHROOT:-0}" = 1 ]; then local_main; else host_main; fi ;;
  *) die "usage: $0 (run as root; see the header of this file)" ;;
esac
