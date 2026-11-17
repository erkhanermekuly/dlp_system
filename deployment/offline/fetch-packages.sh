#!/bin/bash
# Downloads the operating system packages University DLP needs, for an installation without internet access
# (TZ 2.1, LC-04). Run it on a machine WITH internet that runs the same system as the server:
#
#   Ubuntu 24.04                      ->  <output>/ubuntu-24.04/   (*.deb, Packages, Release)
#   AlmaLinux 9 (also Rocky/RHEL 9)   ->  <output>/el9/            (*.rpm, repodata/ with module metadata)
#
#   sudo bash fetch-packages.sh <output folder>
#
# The system of this machine is not changed: apt works with a private, empty package state and dnf with an empty
# installation root, so the whole dependency closure is downloaded, as for a server with nothing installed.
# The server takes from it only what it lacks. Packages come from the official repositories and are checked
# against their signatures here (apt: signed Release; dnf: rpm signature against the distribution key), and
# again by dnf on the server.
#
# Needs: Ubuntu - apt-utils (apt-ftparchive); EL9 - dnf-plugins-core (dnf download), createrepo_c.
# Mirrors: UBUNTU_MIRROR / UBUNTU_SECURITY_MIRROR override archive.ubuntu.com / security.ubuntu.com.
set -euo pipefail

output="${1:?usage: fetch-packages.sh <output folder>}"
[ "$(id -u)" -eq 0 ] || { echo "Run as root (sudo): apt and dnf need it even for a private state." >&2; exit 1; }
. /etc/os-release
major="${VERSION_ID%%.*}"

# What the server needs. Ansible itself comes as distribution packages as well, so the bundle runs its playbook
# without anything from the internet. Tesseract is deliberately not here: the distribution packages pull in
# libtiff -> libjbig (GPL-2.0), which TZ LC-01 forbids; the bundle carries the licence-clean build of
# deployment/ocr/build-tesseract.sh instead (output/ocr/linux-x64).
ubuntu_packages=(postgresql nginx ufw ansible-core python3-apt curl)
el9_packages=(postgresql-server nginx firewalld ansible-core policycoreutils-python-utils python3-libselinux tar)
el9_modules=(postgresql:16 nginx:1.24)

work=$(mktemp -d /var/tmp/dlp-fetch.XXXXXX)
trap 'rm -rf "$work"' EXIT

fetch_ubuntu() {
    local dest="$output/ubuntu-24.04"
    command -v apt-ftparchive >/dev/null || { echo "apt-ftparchive is missing: apt-get install apt-utils" >&2; exit 1; }
    rm -rf "$dest"
    mkdir -p "$dest" "$work/state/lists/partial" "$work/cache/archives/partial" "$work/parts" "$work/prefs"
    : > "$work/state/status"   # nothing installed: apt resolves every dependency down to libc6
    # apt downloads as the unprivileged user _apt when it can write the target folders.
    chmod 0755 "$work"
    if id _apt >/dev/null 2>&1; then chown _apt "$work/state/lists/partial" "$work/cache/archives/partial"; fi
    local mirror="${UBUNTU_MIRROR:-http://archive.ubuntu.com/ubuntu}" security="${UBUNTU_SECURITY_MIRROR:-http://security.ubuntu.com/ubuntu}"
    local keyring=/usr/share/keyrings/ubuntu-archive-keyring.gpg
    cat > "$work/sources.list" <<EOF
deb [arch=amd64 signed-by=$keyring] $mirror noble main universe
deb [arch=amd64 signed-by=$keyring] $mirror noble-updates main universe
deb [arch=amd64 signed-by=$keyring] $security noble-security main universe
EOF
    local apt=(apt-get -q -o "Dir::State=$work/state" -o "Dir::State::status=$work/state/status"
        -o "Dir::Cache=$work/cache" -o "Dir::Etc::SourceList=$work/sources.list" -o "Dir::Etc::SourceParts=$work/parts"
        -o "Dir::Etc::Preferences=$work/prefs/none" -o "Dir::Etc::PreferencesParts=$work/prefs"
        -o APT::Architecture=amd64 -o APT::Architectures=amd64 -o APT::Install-Recommends=false
        -o APT::Install-Suggests=false -o Debug::NoLocking=true)
    "${apt[@]}" update
    "${apt[@]}" install --download-only -y "${ubuntu_packages[@]}"
    mv "$work"/cache/archives/*.deb "$dest/"
    (cd "$dest" && apt-ftparchive packages . > Packages && gzip -9kn Packages \
        && apt-ftparchive -o APT::FTPArchive::Release::Origin=University-DLP-offline release . > Release)
    printf '%s\n' "${ubuntu_packages[@]}" > "$dest/PACKAGES-REQUESTED"
    echo "Ubuntu 24.04: $(ls "$dest"/*.deb | wc -l) packages, $(du -sh "$dest" | cut -f1) in $dest"
}

fetch_el9() {
    local dest="$output/el9"
    dnf download --help >/dev/null 2>&1 || { echo "dnf download is missing: dnf install dnf-plugins-core" >&2; exit 1; }
    command -v createrepo_c >/dev/null || { echo "createrepo_c is missing: dnf install createrepo_c" >&2; exit 1; }
    local key
    case "$ID" in
        almalinux) key=/etc/pki/rpm-gpg/RPM-GPG-KEY-AlmaLinux-9 ;;
        rocky) key=/etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9 ;;
        rhel) key=/etc/pki/rpm-gpg/RPM-GPG-KEY-redhat-release ;;
        *) echo "Unknown EL9 distribution $ID" >&2; exit 1 ;;
    esac
    rm -rf "$dest"
    mkdir -p "$dest" "$work/root"
    # An empty installation root: dnf sees no installed package and resolves the whole closure. The repositories
    # are the ones of this machine; the module streams are enabled inside the empty root only.
    local dnf=(dnf -y -q --installroot="$work/root" --releasever="$major" --setopt=reposdir=/etc/yum.repos.d
        --setopt=module_platform_id="platform:el$major" --setopt=install_weak_deps=False --setopt=cachedir="$work/cache")
    "${dnf[@]}" makecache
    "${dnf[@]}" module enable "${el9_modules[@]}"
    "${dnf[@]}" download --resolve --alldeps --arch=x86_64,noarch --destdir="$dest" "${el9_packages[@]}"
    # Every package must carry a valid signature of the distribution.
    mkdir -p "$work/keys"
    rpmkeys --root "$work/keys" --import "$key"
    local bad
    bad=$(rpmkeys --root "$work/keys" -K "$dest"/*.rpm | grep -v 'digests signatures OK' || true)
    [ -z "$bad" ] || { echo "Packages without a valid signature:" >&2; echo "$bad" >&2; exit 1; }
    cp "$key" "$dest/RPM-GPG-KEY"
    createrepo_c -q "$dest"
    # The module metadata, so that the server can enable postgresql:16 and nginx:1.24 from this repository.
    local modules
    modules=$( (find "$work/cache" "$work/root/var/cache" -name '*modules.yaml*' 2>/dev/null || true) | head -1)
    [ -n "$modules" ] || { echo "No module metadata found in the dnf cache" >&2; exit 1; }
    case "$modules" in
        *.gz) gzip -dc "$modules" ;; *.xz) xz -dc "$modules" ;; *.zst) zstd -dcq "$modules" ;; *) cat "$modules" ;;
    esac > "$work/modules.yaml"
    modifyrepo_c --mdtype=modules "$work/modules.yaml" "$dest/repodata" >/dev/null
    printf '%s\n' "${el9_packages[@]}" > "$dest/PACKAGES-REQUESTED"
    printf '%s\n' "${el9_modules[@]}" > "$dest/MODULES"
    echo "EL$major: $(ls "$dest"/*.rpm | wc -l) packages, $(du -sh "$dest" | cut -f1) in $dest"
}

mkdir -p "$output"
case "$ID:$major" in
    ubuntu:24) fetch_ubuntu ;;
    almalinux:9|rocky:9|rhel:9) fetch_el9 ;;
    *) echo "Supported: Ubuntu 24.04 and AlmaLinux/Rocky/RHEL 9; this is $PRETTY_NAME" >&2; exit 1 ;;
esac
