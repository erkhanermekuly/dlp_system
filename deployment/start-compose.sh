#!/bin/sh
# Start the application before nginx so its database can supply the public agent CA certificate.
set -eu

cd "$(dirname "$0")/.."
tls=deployment/tls
agent_ca="$tls/agent-ca.pem"
if [ ! -s "$tls/fullchain.pem" ] || [ ! -s "$tls/privkey.pem" ]; then
    echo "Put the server certificate chain and private key in $tls/fullchain.pem and $tls/privkey.pem." >&2
    exit 2
fi

docker compose up -d --build --wait app
certificate=$(mktemp "$tls/.agent-ca.XXXXXX")
trap 'rm -f "$certificate"' EXIT
trap 'exit 1' HUP INT TERM
docker compose exec -T app /app/dlp-server agent-ca > "$certificate"
grep -qx -e '-----BEGIN CERTIFICATE-----' "$certificate"
grep -qx -e '-----END CERTIFICATE-----' "$certificate"

if ! cmp -s "$certificate" "$agent_ca"; then
    chmod 0644 "$certificate"
    mv -f "$certificate" "$agent_ca"
fi
docker compose run --rm --no-deps -T gateway nginx -t
docker compose up -d --no-deps --force-recreate gateway
