#!/bin/bash
# University DLP: installation from the offline bundle (TZ 2.1, LC-04). It does not use the network at all:
# packages, Ansible, programs and console all come from this folder.
#
#   sudo ./install.sh                     install, or bring an installation up to the version of this bundle
#   sudo ./install.sh -e '{"dlp_server_names": ["dlp.university.example", "10.10.20.15"]}'
#
# Other arguments go to ansible-playbook as they are (-e, --check, -v). The settings are in
# ansible/inventory/group_vars/all.yml; the procedure is in docs/offline-install.md of the source tree and in
# README.txt next to this script. A repeated run changes nothing.
set -euo pipefail
export LC_ALL=C.UTF-8 LANG=C.UTF-8
here=$(cd "$(dirname "$0")" && pwd)
started=$(date +%s)

say() { printf '\n== %s\n' "$*"; }
die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "запустите от имени root: sudo ./install.sh"
case "$here" in *[[:space:]]*) die "в пути к комплекту есть пробел ($here); распакуйте его, например, в /opt" ;; esac
[ "$(uname -m)" = x86_64 ] || die "комплект собран для x86_64, а это $(uname -m)"
. /etc/os-release
case "$ID:${VERSION_ID%%.*}" in
    ubuntu:24) os=ubuntu-24.04 ;;
    almalinux:9 | rocky:9 | rhel:9) os=el9 ;;
    *) die "поддерживаются Ubuntu 24.04 и AlmaLinux 9 (Rocky/RHEL 9); здесь $PRETTY_NAME" ;;
esac
repo="$here/packages/$os"
[ -d "$repo" ] || die "в комплекте нет пакетов для $PRETTY_NAME ($repo)"

say "Проверка целостности комплекта ($(cat "$here/VERSION"))"
(cd "$here" && sha256sum --quiet --strict -c SHA256SUMS) || die "файлы комплекта не совпадают с SHA256SUMS: перенесите архив заново"

if ! command -v ansible-playbook >/dev/null 2>&1; then
    say "Ansible из комплекта"
    case "$os" in
        ubuntu-24.04)
            # apt sees only the folder of the bundle; the sources and package lists of the system stay untouched.
            state=$(mktemp -d)
            mkdir -p "$state/lists/partial" "$state/parts"
            echo "deb [trusted=yes] file:$repo ./" > "$state/sources.list"
            apt=(apt-get -q -o "Dir::Etc::SourceList=$state/sources.list" -o "Dir::Etc::SourceParts=$state/parts"
                -o "Dir::State::Lists=$state/lists" -o APT::Install-Recommends=false -o Acquire::Languages=none)
            "${apt[@]}" update
            DEBIAN_FRONTEND=noninteractive "${apt[@]}" install -y ansible-core python3-apt
            rm -rf "$state"
            ;;
        el9)
            # Only the repository of the bundle; every package is checked against the distribution key.
            dnf -y -q --disablerepo='*' --repofrompath="university-dlp-offline,file://$repo" \
                --enablerepo=university-dlp-offline --setopt=university-dlp-offline.gpgcheck=1 \
                --setopt="university-dlp-offline.gpgkey=file://$repo/RPM-GPG-KEY" \
                install ansible-core python3-libselinux
            ;;
    esac
fi

say "Установка University DLP (ansible-playbook)"
export ANSIBLE_CONFIG="$here/ansible/ansible.cfg"
ansible-playbook -i "$here/ansible/inventory/local.ini" "$here/ansible/site.yml" \
    -e "dlp_offline_bundle=$here" "$@"

elapsed=$(( $(date +%s) - started ))
say "Готово за $((elapsed / 60)) мин $((elapsed % 60)) с"
