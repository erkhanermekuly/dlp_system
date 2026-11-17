# Tesseract OCR для University DLP

`build-tesseract.sh` собирает из исходников Tesseract для сервера (linux-x64) и агента Windows (windows-x64) только
из компонентов с разрешительными лицензиями (ТЗ LC-01) и кладёт результат в `output/ocr/<платформа>/`.

## Что входит

| Компонент | Версия | Лицензия |
|---|---|---|
| Tesseract | 5.5.4 | Apache-2.0 |
| Leptonica | 1.87.0 | BSD-2-Clause |
| zlib | 1.3.2 | Zlib |
| libpng | 1.6.59 | libpng-2.0 |
| libjpeg-turbo | 3.2.1 | IJG, BSD-3-Clause, Zlib |
| libwebp | 1.6.0 | BSD-3-Clause |
| kaz, rus, eng из tessdata_fast | commit `8741641` | Apache-2.0 |

Библиотеки картинок связаны статически. Не собраны: libtiff (и с ней libjbig), libarchive, libcurl, giflib,
openjpeg, OpenMP, программы обучения. Читаются PNG, JPEG, WebP, BMP, PNM; TIFF, GIF и JPEG 2000 — нет.

- **linux-x64** собран в Debian 11 bullseye (gcc 10, glibc 2.31), libstdc++ и libgcc вшиты статически. Нужна только
  glibc (`libc.so.6`, `libm.so.6`, `libpthread.so.0`, `ld-linux-x86-64.so.2`). Самая новая версия символа —
  `GLIBC_2.29`, поэтому программа работает на любой glibc от 2.29: Debian 11/12 и `gcr.io/distroless/cc-debian12`,
  Ubuntu 22.04/24.04, RHEL/AlmaLinux 9. Проверено распознаванием в AlmaLinux 9.8 (WSL `dlp-alma`, glibc 2.34),
  Ubuntu 22.04 (glibc 2.35), Ubuntu 24.04 (2.39) и Debian 11. Скрипт останавливается, если понадобится символ новее
  `GLIBC_2.34`.
- **windows-x64** собран в Debian 12 bookworm кросс-компилятором mingw-w64 (gcc 12) с `-static`: нужны только
  `KERNEL32.dll` и `msvcrt.dll`, свои DLL не поставляются.

В каждой папке есть `tessdata/`, `LICENSES/` (тексты всех лицензий) и `MANIFEST.txt` (версии, SHA-256 исходников,
компилятор, флаги, зависимости, SHA-256 и лицензия каждого файла).

## Почему не готовые сборки

Пакет Debian `tesseract-ocr` и сборка UB-Mannheim для Windows тянут libtiff → libjbig (GPL-2.0), а также libcurl и
libarchive с их зависимостями под LGPL/GPL (libidn2, libunistring, nettle, gnutls, libiconv). По LC-01 такие
компоненты в поставке запрещены, поэтому всё собирается из исходников без них.

Остаётся только среда выполнения GCC (libstdc++, libgcc; в Windows ещё runtime mingw-w64 и winpthreads под ZPL/MIT).
libstdc++ и libgcc распространяются под GPL-3.0 с исключением GCC Runtime Library Exception 3.1, которое прямо
разрешает поставлять скомпилированную программу на любых условиях. Текст исключения лежит в
`LICENSES/gcc-runtime-library-exception.txt`.

## Как пересобрать

```
wsl.exe -d dlp-ubuntu -u root -- bash /mnt/c/<репозиторий>/deployment/ocr/build-tesseract.sh
```

Нужны root, Debian или Ubuntu с интернетом и около 3 ГБ диска. Если на машине нет debootstrap, скрипт поставит его сам
через apt. Скрипт разворачивает через debootstrap в `/root/ocr-build` два корня сборки:

- **bullseye** — для linux-x64. Пакеты берутся со snapshot.debian.org на дату образа `debian:bullseye-slim`,
  закреплённого в Dockerfile (`20260824T000000Z`, main + updates + security). Поэтому chroot и стадия Docker ставят один
  и тот же компилятор, а сборка не зависит от переезда bullseye на archive.debian.org. Его cmake 3.18 слишком стар для
  Tesseract, поэтому берётся закреплённый бинарный CMake 3.31.12 от Kitware: только для сборки, в поставку не входит.
- **bookworm** — для windows-x64, точечный выпуск с `DEBIAN_MIRROR`.

Первый запуск занимает около 10–15 минут (snapshot.debian.org отдаёт пакеты медленно), следующие — около 4 минут.
Версии и SHA-256 всех исходников, CMake и языковых файлов закреплены в начале скрипта: если контрольная сумма не
совпала, сборка останавливается. После сборки скрипт сам проверяет зависимости программ и версию glibc и
распознаёт `server/internal/inspect/testdata/kazakh-id.jpg` (из файла и через stdin).

Сборки побайтно воспроизводимы: независимые сборки дали одинаковые файлы, включая `MANIFEST.txt`. Для linux-x64
сравнивались сборка в chroot и сборка с нуля в образе `debian:bullseye-slim` по стадии Dockerfile, для windows-x64 —
сборки в существующем и в новом корне.

Переменные: `WORK_DIR`, `OUTPUT_DIR`, `JOBS`, `TARGETS="linux-x64 windows-x64"`, `DEBIAN_MIRROR`, `BULLSEYE_MIRROR`,
`BULLSEYE_SECURITY_MIRROR`, `REBUILD_ROOT=1`, `SKIP_OCR_TEST=1`.

### Без debootstrap (`NO_CHROOT=1`)

Если скрипт уже запущен в нужном выпуске Debian (bullseye для linux-x64, bookworm для windows-x64), например в
контейнере, он собирает прямо там. Недостающие пакеты он ставит через apt; для bullseye используются источники
snapshot из скрипта, а настройка apt системы не меняется. Сборка идёт в `BUILD_DIR` (по умолчанию `/build`), результат
кладётся в `OUTPUT_DIR` (по умолчанию `/build/out`), картинку для проверки задаёт `SAMPLE`:

```
NO_CHROOT=1 TARGETS=linux-x64 SAMPLE=/build/sample.jpg OUTPUT_DIR=/out bash build-tesseract.sh
```

## Размеры

| | Программа | tessdata (kaz+rus+eng) | Всего |
|---|---|---|---|
| linux-x64 | `tesseract` 7,8 МБ | 12,1 МБ | 20 МБ |
| windows-x64 | `tesseract.exe` 7,9 МБ | 12,1 МБ | 21 МБ |

Одна картинка (`kazakh-id.jpg`, с запуском процесса и загрузкой трёх моделей) распознаётся примерно за 0,3 с:
0,28 с на Linux (AlmaLinux 9.8 в WSL) и 0,34 с на Windows (Ryzen 7 260). С tessdata_best текст на образце тот же,
но работа примерно на треть медленнее, а модели в три раза больше (38 МБ), поэтому выбран tessdata_fast.

## Образ сервера

Стадия `ocr` в `deployment/Dockerfile` сама собирает linux-x64 этим скриптом в
`debian:bullseye-slim@sha256:e5b6442d…` (`NO_CHROOT=1`, как в примере выше) и кладёт результат в `/out/ocr`. Итоговый
образ (`gcr.io/distroless/cc-debian12`) копирует его в `/app/ocr`. Переменные окружения образа:

- `DLP_TESSERACT=/app/ocr/tesseract`
- `TESSDATA_PREFIX=/app/ocr/tessdata` — папка с `*.traineddata`
- `DLP_OCR_LANGUAGES=kaz+rus+eng`

`LD_LIBRARY_PATH` больше не задаётся: своих `.so` у программы нет. Для установки на сервер без Docker хватит папки
`output/ocr/linux-x64` и тех же переменных.

Сервер вызывает `tesseract --list-langs`, а потом `tesseract stdin stdout -l kaz+rus+eng --psm 3`: картинка подаётся
на stdin, текст читается из stdout, задаётся `OMP_THREAD_LIMIT=1`.

## Агент Windows

Содержимое `output/ocr/windows-x64` кладут в папку `ocr` рядом с `UniversityDlp.Agent.exe`: `ocr\tesseract.exe`,
`ocr\tessdata\`, `ocr\LICENSES\`, `ocr\MANIFEST.txt`. Агент находит программу там сам (или по `DLP_TESSERACT`),
задаёт `TESSDATA_PREFIX=ocr\tessdata`, запускает её с очищенным окружением и передаёт картинку через stdin.
Дополнительные DLL и `PATH` не нужны.

## Особенности

- При каждом запуске Leptonica пишет в stderr `Error in pixReadMemTiff … Error in bmfCreate: font pixa not made`.
  Её отладочные шрифты хранятся в формате TIFF, а TIFF не собран. На распознавание это не влияет; сервер и агент
  stderr не используют.
- В Windows вывод в stdout идёт с переводами строк CRLF.
- libwebp 1.6.0 использует `_mm256_cvtsi256_si32`, которого нет в gcc 10. Для linux-x64 скрипт подключает к
  AVX2-файлам libwebp его определение из gcc 11 (`-include webp-gcc10.h`, видно в `MANIFEST.txt`).
- Leptonica 1.87.0 не подключает WebP в своём `LeptonicaConfig.cmake`, поэтому скрипт передаёт ей
  `-DLIBWEBP_SUPPORT=1`. Без этого статическую Leptonica нельзя слинковать.
