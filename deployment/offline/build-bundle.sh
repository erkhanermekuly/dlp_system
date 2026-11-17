#!/bin/bash
# Builds the offline installation bundle of University DLP (TZ 2.1, DP-02 and LC-04): one .tar.gz with
#
#   bin/        Linux (x86_64) builds of dlp-server, dlp-backup-report, dlp-collector, dlp-session-recorder
#   console/    the built console (frontend/dist)
#   ocr/        Tesseract with kaz/rus/eng built from source with permissive licences only (TZ LC-01)
#   ansible/    the playbook (deployment/ansible) and nginx.conf it derives the gateway from
#   packages/   PostgreSQL, nginx, firewall, Ansible and their dependencies: ubuntu-24.04/ and/or el9/
#   extras/     the SSH session recorder kit for protected Linux servers (deployment/linux)
#   install.sh  the installer; SHA256SUMS; README.txt
#
#   bash build-bundle.sh --packages <folder from fetch-packages.sh> [--binaries <folder>] [--console <folder>]
#                        [--ocr <folder>] [--out <folder>] [--version <x.y.z>]
#
# Without --binaries the programs are built here with Go (CGO off, static). Without --console frontend/dist is
# taken; build it first (npm ci && npm run build in frontend/). Without --ocr output/ocr/linux-x64 is taken, made by
# deployment/ocr/build-tesseract.sh. The packages are fetched beforehand on a machine with internet:
# fetch-packages.sh on Ubuntu 24.04 and/or on AlmaLinux 9 (docs/offline-install.md).
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
packages="" binaries="" console="$root/frontend/dist" ocr="$root/output/ocr/linux-x64" out="$root/output/offline" version=""
while [ $# -gt 0 ]; do
    case "$1" in
        --packages) packages=$2; shift 2 ;;
        --binaries) binaries=$2; shift 2 ;;
        --console) console=$2; shift 2 ;;
        --ocr) ocr=$2; shift 2 ;;
        --out) out=$2; shift 2 ;;
        --version) version=$2; shift 2 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done
[ -n "$packages" ] || { echo "--packages is required (the output folder of fetch-packages.sh)" >&2; exit 2; }
[ -d "$packages/ubuntu-24.04" ] || [ -d "$packages/el9" ] || { echo "$packages has neither ubuntu-24.04/ nor el9/" >&2; exit 1; }
[ -f "$console/index.html" ] || { echo "No built console in $console (npm run build in frontend/)" >&2; exit 1; }
for file in tesseract tessdata/kaz.traineddata tessdata/rus.traineddata tessdata/eng.traineddata MANIFEST.txt; do
    [ -f "$ocr/$file" ] || { echo "No $ocr/$file: build Tesseract with deployment/ocr/build-tesseract.sh" >&2; exit 1; }
done
if [ -z "$version" ]; then
    version=$(sed -n 's/^const Version = "\([^"]*\)".*/\1/p' "$root/server/internal/core/http.go")
fi
[ -n "$version" ] || { echo "Cannot tell the version; pass --version" >&2; exit 1; }

name="university-dlp-$version-offline"
work=$(mktemp -d /var/tmp/dlp-bundle.XXXXXX)
trap 'rm -rf "$work"' EXIT
stage="$work/$name"
mkdir -p "$stage/bin" "$stage/extras"

tools=(dlp-server dlp-backup-report dlp-collector dlp-session-recorder)
if [ -z "$binaries" ]; then
    command -v go >/dev/null || { echo "No Go here: pass --binaries with Linux builds of ${tools[*]}" >&2; exit 1; }
    for tool in "${tools[@]}"; do
        (cd "$root/server" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' \
            -o "$stage/bin/$tool" "./cmd/$tool")
    done
else
    for tool in "${tools[@]}"; do cp "$binaries/$tool" "$stage/bin/$tool"; done
fi
chmod 0755 "$stage"/bin/*

cp -r "$console" "$stage/console"
mkdir -p "$stage/ocr"
cp -r "$ocr/tesseract" "$ocr/tessdata" "$ocr/LICENSES" "$ocr/MANIFEST.txt" "$stage/ocr/"
mkdir -p "$stage/ansible"
(cd "$root/deployment/ansible" && tar -cf - --exclude='inventory/hosts.ini' --exclude='*.retry' .) | tar -xf - -C "$stage/ansible"
cp "$root/deployment/nginx.conf" "$stage/nginx.conf"
cp -r "$root/deployment/linux" "$stage/extras/session-recorder"
cp "$stage/bin/dlp-session-recorder" "$stage/extras/session-recorder/"
mkdir -p "$stage/packages"
for os in ubuntu-24.04 el9; do
    [ -d "$packages/$os" ] && cp -r "$packages/$os" "$stage/packages/$os"
done
cp "$root/deployment/offline/install.sh" "$stage/install.sh"
chmod 0755 "$stage/install.sh"
echo "University DLP $version, offline bundle built $(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$stage/VERSION"

cat > "$stage/README.txt" <<EOF
University DLP $version — комплект для установки без доступа в интернет (ТЗ 2.1: DP-02, LC-04).

Подходит для Ubuntu 24.04 и AlmaLinux 9 (x86_64): пакеты есть для$( [ -d "$stage/packages/ubuntu-24.04" ] && printf ' Ubuntu 24.04')$( [ -d "$stage/packages/el9" ] && printf ' AlmaLinux 9').

1. Скопируйте архив на сервер и проверьте его:  sha256sum -c $name.tar.gz.sha256
2. Распакуйте:      sudo tar -xzf $name.tar.gz -C /opt
3. Настройте имя сервера и сеть администраторов в /opt/$name/ansible/inventory/group_vars/all.yml
   (или передайте их через -e, пример в docs/offline-install.md).
4. Установите:      sudo /opt/$name/install.sh
5. Войдите:         https://<имя сервера>/  логин admin, пароль:  sudo cat /etc/university-dlp/secrets/admin.password

Сеть при установке не используется. Повторный запуск install.sh ничего не меняет; запуск install.sh из нового
комплекта обновляет установку. Подробно: docs/offline-install.md в исходниках University DLP.
EOF

# Plain modes whatever the source file system said (a Windows checkout shows everything as 0777).
find "$stage" -type d -exec chmod 0755 {} +
find "$stage" -type f -exec chmod 0644 {} +
chmod 0755 "$stage"/bin/* "$stage/install.sh" "$stage/extras/session-recorder/dlp-session-recorder" "$stage/ocr/tesseract"

# Checksums of every file, so that install.sh notices a damaged or altered bundle.
(cd "$stage" && find . -type f ! -name SHA256SUMS -printf '%P\n' | LC_ALL=C sort | xargs -d '\n' sha256sum > SHA256SUMS)

mkdir -p "$out"
tar -C "$work" --owner=0 --group=0 --numeric-owner --sort=name -czf "$out/$name.tar.gz" "$name"
(cd "$out" && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
echo "Bundle: $out/$name.tar.gz ($(du -h "$out/$name.tar.gz" | cut -f1))"
cat "$out/$name.tar.gz.sha256"
