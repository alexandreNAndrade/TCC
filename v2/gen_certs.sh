#!/usr/bin/env bash
# Gera uma PKI DE TESTE (CA + servidor + dois clientes) para o perfil TLS da IEC 62351-3.
# Em produção use a PKI da concessionária (IEC 62351-9) — nunca estes certificados.
set -euo pipefail
D="${1:-certs}"
mkdir -p "$D"
cd "$D"

# CA
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -x509 -new -key ca.key -sha256 -days 365 -subj "/CN=IEC62351-Test-CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out ca.crt

issue() { # nome  CN  extensões
  local name="$1" cn="$2" ext="$3"
  openssl ecparam -name prime256v1 -genkey -noout -out "$name.key"
  openssl req -new -key "$name.key" -subj "/CN=$cn" -out "$name.csr"
  printf "%b\n" "$ext" > "$name.ext"
  openssl x509 -req -in "$name.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 -sha256 \
    -extfile "$name.ext" -out "$name.crt" 2>/dev/null
  rm -f "$name.csr" "$name.ext"
}

issue server localhost "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1"
issue client sensor-gw-01 "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth"
issue viewer viewer-01 "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth"

chmod 600 ./*.key
echo "Certificados de teste gerados em $(pwd)"
