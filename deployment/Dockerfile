# The server image: one statically linked Go program and the built console, nothing else.
# No interpreter and no shell in the final image (TZ LC-03); every dependency has a permissive licence (LC-01).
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
RUN go mod download
COPY server/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/dlp-server ./cmd/dlp-server \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/dlp-collector ./cmd/dlp-collector \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/dlp-backup-report ./cmd/dlp-backup-report \
 && mkdir -p /out/data /out/recordings

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app
COPY --from=server /out/dlp-server /out/dlp-collector /out/dlp-backup-report /app/
COPY --from=server --chown=nonroot:nonroot /out/data /app/data
# Screen recordings of special control live on a volume of their own; the folder exists in the image so that
# a new volume takes its owner from it.
COPY --from=server --chown=nonroot:nonroot /out/recordings /var/lib/dlp/recordings
COPY --from=ui /build/dist/ /app/frontend/dist/
ENV DLP_LISTEN=0.0.0.0:8000 DLP_STATIC_DIR=/app/frontend/dist DLP_TRUST_PROXY=true DLP_RECORDINGS_DIR=/var/lib/dlp/recordings
USER nonroot
EXPOSE 8000
ENTRYPOINT ["/app/dlp-server"]
