#!/bin/sh
# Generates a throwaway self-signed certificate for the testlab servers.
set -eu
cd "$(dirname "$0")"
OPENSSL=${OPENSSL:-openssl}
mkdir -p certs
[ -f certs/lab.crt ] && exit 0
"$OPENSSL" req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout certs/lab.key -out certs/lab.crt -subj "/CN=kemscope testlab" \
  -addext "subjectAltName=DNS:pq-ready.lab,DNS:not-preferred.lab,DNS:classic.lab,DNS:legacy.lab,DNS:intolerant.lab,DNS:localhost" 2>/dev/null
chmod 644 certs/lab.key
