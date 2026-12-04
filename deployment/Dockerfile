# The server image: one statically linked Go program, the built console and Tesseract for text on pictures.
# No interpreter and no shell in the final image (TZ LC-03); every component has a permissive licence (LC-01):
# Tesseract is built from pinned sources with permissively licensed image libraries only (deployment/ocr).
FROM node:24-bookworm-slim AS ui
WORKDIR /build
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM golang:1.27-bookworm AS server
WORKDIR /src
# Modules first: this layer is rebuilt only when the dependencies change.
COPY server/go.mod server/go.sum ./
COPY server/thirdparty/ ./thirdparty/
RUN go mod download
COPY server/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/dlp-server ./cmd/dlp-server \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/dlp-collector ./cmd/dlp-collector \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/dlp-backup-report ./cmd/dlp-backup-report \
 && mkdir -p /out/data /out/recordings /out/inspect

# Text on pictures and scans (CI-05): Tesseract with Kazakh, Russian and English, built from pinned sources with
# permissively licensed libraries only (LC-01, deployment/ocr/README.md). Built in Debian 11 so that the program
# needs nothing but glibc 2.31 or newer; the script checks it and reads a sample picture before the stage ends.
FROM debian:bullseye-slim@sha256:e5b6442dd2e9684cf5e87d8338b5968f3b348636fc0be6d7850a381e3731a2bd AS ocr
COPY deployment/ocr/build-tesseract.sh /build/build-tesseract.sh
COPY server/internal/inspect/testdata/kazakh-id.jpg /build/sample.jpg
RUN NO_CHROOT=1 TARGETS=linux-x64 SAMPLE=/build/sample.jpg OUTPUT_DIR=/out bash /build/build-tesseract.sh \
 && mv /out/linux-x64 /out/ocr

# glibc for Tesseract (its C++ runtime is linked in); the Go programs need nothing of it.
FROM gcr.io/distroless/cc-debian12:nonroot
WORKDIR /app
COPY --from=ocr /out/ocr /app/ocr
COPY --from=server /out/dlp-server /out/dlp-collector /out/dlp-backup-report /app/
COPY --from=server --chown=nonroot:nonroot /out/data /app/data
# Screen recordings of special control live on a volume of their own; the folder exists in the image so that
# a new volume takes its owner from it.
COPY --from=server --chown=nonroot:nonroot /out/recordings /var/lib/dlp/recordings
# The socket of the isolated parsers (CI-10), on a volume shared by the server and the container «inspect».
COPY --from=server --chown=nonroot:nonroot /out/inspect /run/inspect
COPY --from=ui /build/dist/ /app/frontend/dist/
ENV DLP_LISTEN=0.0.0.0:8000 DLP_STATIC_DIR=/app/frontend/dist DLP_TRUST_PROXY=true DLP_RECORDINGS_DIR=/var/lib/dlp/recordings \
    DLP_TESSERACT=/app/ocr/tesseract TESSDATA_PREFIX=/app/ocr/tessdata DLP_OCR_LANGUAGES=kaz+rus+eng
USER nonroot
EXPOSE 8000
ENTRYPOINT ["/app/dlp-server"]
