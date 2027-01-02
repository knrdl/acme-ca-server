#!/bin/bash
set -Eeuo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd -- "$SCRIPT_DIR/../.." && pwd)
cd "$SCRIPT_DIR"

# also works: alias docker='podman'

reset_generated_dir() {
     local name=$1
     case "$name" in
          certbot|caddydata|traefikdata|uacmedata|acmeshdata|uacme_prevalidated) ;;
          *) echo "Refusing to reset unexpected directory: $name" >&2; return 1 ;;
     esac

     docker run --rm --pull=missing --user 0 \
          -v "$SCRIPT_DIR:/work:rw" docker.io/alpine:3.20 \
          sh -c 'rm -rf -- "/work/$1"; mkdir -p "/work/$1"; chmod 0777 "/work/$1"' sh "$name"
}

# cleanup
cleanup() {
     docker rm -f -v test_db >/dev/null 2>&1 || true
     docker rm -f -v test_server >/dev/null 2>&1 || true
     docker rm -f -v test_mail >/dev/null 2>&1 || true
     docker rm -f -v test_ip_listener >/dev/null 2>&1 || true
     docker rm -f -v test_caddy >/dev/null 2>&1 || true
     docker rm -f -v test_traefik >/dev/null 2>&1 || true
     docker rm -f -v test_acme_proxy >/dev/null 2>&1 || true
     docker rm -f -v test_certbot1a >/dev/null 2>&1 || true
     docker rm -f -v test_certbot1b >/dev/null 2>&1 || true
     docker rm -f -v test_certbot2 >/dev/null 2>&1 || true
     docker rm -f -v test_certbot3a >/dev/null 2>&1 || true
     docker rm -f -v test_certbot3b >/dev/null 2>&1 || true
     docker rm -f -v test_certbot3c >/dev/null 2>&1 || true
     docker rm -f -v test_certbot3d >/dev/null 2>&1 || true
     docker rm -f -v test_certbot4a >/dev/null 2>&1 || true
     docker rm -f -v test_certbot4b >/dev/null 2>&1 || true
     docker rm -f -v test_certbot4c >/dev/null 2>&1 || true
     docker rm -f -v test_certbot5a >/dev/null 2>&1 || true
     docker rm -f -v test_uacme1 >/dev/null 2>&1 || true
     docker rm -f -v test_uacme2 >/dev/null 2>&1 || true
     docker rm -f -v test_acmesh1 >/dev/null 2>&1 || true
     docker rm -f -v test_acmesh2 >/dev/null 2>&1 || true
     docker rm -f -v test_cdp1a >/dev/null 2>&1 || true
     docker rm -f -v test_cdp1b >/dev/null 2>&1 || true
     docker rm -f -v test_prevalidated1 >/dev/null 2>&1 || true
     docker rm -f -v test_prevalidated2 >/dev/null 2>&1 || true
     docker rm -f -v test_prevalidated3 >/dev/null 2>&1 || true
     docker rm -f -v test_prevalidated4 >/dev/null 2>&1 || true
     docker volume rm -f test_ip_www >/dev/null 2>&1 || true
     docker network rm -f test_net >/dev/null 2>&1 || true
}

trap cleanup EXIT
cleanup
reset_generated_dir certbot
reset_generated_dir caddydata
reset_generated_dir traefikdata
reset_generated_dir uacmedata
reset_generated_dir acmeshdata
reset_generated_dir uacme_prevalidated

# run tests
docker build --pull -t acmeserver "$REPO_ROOT"

docker network create test_net
# read the subnet Docker assigned to the test network at runtime (used to allow IP certificates for the test container)
TEST_NET_SUBNET=$(docker network inspect test_net -f '{{ (index .IPAM.Config 0).Subnet }}')
test -n "$TEST_NET_SUBNET"

docker run -dit -e POSTGRES_PASSWORD=secret --name test_db --net test_net docker.io/postgres:16-alpine
for _ in $(seq 1 30); do
     if docker exec test_db pg_isready -U postgres -h 127.0.0.1 >/dev/null 2>&1; then
          break
     fi
     sleep 1
done
docker exec test_db pg_isready -U postgres -h 127.0.0.1 >/dev/null

docker run -dit --name test_mail --net test_net -p "3000:80" docker.io/rnwood/smtp4dev
echo See sent emails at http://localhost:3000
for _ in $(seq 1 30); do
     if curl --fail --silent http://localhost:3000/api/Messages >/dev/null 2>&1; then
          break
     fi
     sleep 1
done
curl --fail --silent http://localhost:3000/api/Messages >/dev/null

# generate ca key+cert
openssl genrsa -out ca.key 4096
openssl req -new -x509 -nodes -days 3650 -subj "/C=XX/O=Test" -key ca.key -out ca.pem -set_serial "0xDEADBEAF"
chmod a+r {ca.key,ca.pem}

function start_server() {
     docker run -dit --name test_server --net test_net -p8080:8080 --network-alias acme.example.org \
        -v "$PWD/ca.key:/import/ca.key:ro" -v "$PWD/ca.pem:/import/ca.pem:ro" \
        -e DB_DSN="postgresql://postgres:secret@test_db/postgres" \
        -e MAIL_ENABLED=true -e MAIL_HOST=test_mail -e MAIL_ENCRYPTION=plain -e MAIL_SENDER=acme@example.org \
        -e web_enable_public_log=true \
        -e EXTERNAL_URL="${ACME_EXTERNAL_URL:-http://acme.example.org:8080}" \
        -e ACME_TARGET_IP_SUBNETS="$TEST_NET_SUBNET" \
        -e CA_ENCRYPTION_KEY="DaxNj1bTiCsk6aQiY43hz2jDqBZAU5kta1uNBzp_yqo=" \
        "$@" \
        acmeserver

     for _ in $(seq 1 30); do
          if curl --fail --silent http://localhost:8080/acme/directory >/dev/null 2>&1; then
               return
          fi
          sleep 1
     done
     docker logs test_server
     echo "test_server did not become healthy" >&2
     return 1
}

function stop_server() {
     docker kill test_server >/dev/null 2>&1 || true
     docker logs test_server
     docker rm -f -v test_server >/dev/null 2>&1 || true
}

function run_expect_failure() {
     local name=$1
     shift
     local output
     if output=$("$@" 2>&1); then
          echo "$name unexpectedly succeeded" >&2
          return 1
     fi
     printf '%s\n' "$output"
}

start_server

echo healthchecks

curl --fail --silent localhost:8080 > /dev/null
curl --fail --silent localhost:8080/certificates > /dev/null
curl --fail --silent localhost:8080/endpoints > /dev/null
! curl --fail --silent localhost:8080/ca/123456/crl > /dev/null  # request to unknown CA should not result in a 200 OK response

# IP identifiers

# The IP address is not hardcoded: Docker assigns it to the challenge container and it is read at runtime.
docker rm -f test_ip_listener >/dev/null 2>&1 || true
docker volume rm -f test_ip_www >/dev/null 2>&1 || true
docker volume create test_ip_www >/dev/null
docker run -dit --name test_ip_listener --net test_net --user 0 -v test_ip_www:/www acmeserver \
     python -m http.server 80 --directory /www
sleep 2
IP_ADDR=$(docker inspect -f '{{ (index .NetworkSettings.Networks "test_net").IPAddress }}' test_ip_listener)
test -n "$IP_ADDR"

echo "IP 1 (issue certificate for $IP_ADDR)"
docker run --rm --user 0 --net test_net -v "$PWD:/e2e:ro" -v test_ip_www:/www acmeserver \
     python /e2e/ipclient.py "$IP_ADDR" /www

docker rm -f test_ip_listener
docker volume rm test_ip_www

# certbot

echo "Certbot 1a"
docker run --rm --pull always --name test_certbot1a --net test_net -v "$PWD/certbot:/etc/letsencrypt" \
     --network-alias host1.example.org --network-alias host2.example.org --network-alias host3.example.org docker.io/certbot/certbot certonly \
     --server http://acme.example.org:8080/acme/directory --standalone --no-eff-email \
     --email certbot@example.org -vvv \
     --domains host1.example.org --domains host2.example.org

echo "Certbot 1b"
docker run --rm --name test_certbot1b --net test_net -v "$PWD/certbot:/etc/letsencrypt" \
     --network-alias host1.example.org --network-alias host2.example.org --network-alias host3.example.org docker.io/certbot/certbot update_account --no-eff-email -m certbot2@example.org  \
     --server http://acme.example.org:8080/acme/directory

echo "Certbot 2"
docker run --rm --name test_certbot2 --net test_net -v "$PWD/certbot:/etc/letsencrypt" \
     --network-alias host1.example.org --network-alias host2.example.org --network-alias host3.example.org docker.io/certbot/certbot certonly \
     --server http://acme.example.org:8080/acme/directory --standalone --no-eff-email --force-renewal \
     --email certbot@example.org -vvv \
     --domains host1.example.org --domains host2.example.org --domains host3.example.org

echo "Certbot 3a"
docker run --rm --name test_certbot3a --net test_net -v "$PWD/certbot:/etc/letsencrypt" \
     --network-alias host1.example.org --network-alias host2.example.org --network-alias host3.example.org docker.io/certbot/certbot certificates \
     --server http://acme.example.org:8080/acme/directory

echo "Certbot 3b"
docker run --rm --name test_certbot3b --net test_net -v "$PWD/certbot:/etc/letsencrypt" \
     --network-alias host1.example.org --network-alias host2.example.org --network-alias host3.example.org docker.io/certbot/certbot reconfigure \
     --server http://acme.example.org:8080/acme/directory --cert-name host1.example.org  -vvv

echo "Certbot 3c"
docker run --rm --name test_certbot3c --net test_net -v "$PWD/certbot:/etc/letsencrypt" \
     --network-alias host1.example.org --network-alias host2.example.org --network-alias host3.example.org docker.io/certbot/certbot revoke \
     --server http://acme.example.org:8080/acme/directory --cert-name host1.example.org -vvv --non-interactive

echo "Certbot 3d"
docker run --rm --name test_certbot3d --net test_net -v "$PWD/certbot:/etc/letsencrypt" \
     --network-alias host1.example.org --network-alias host2.example.org --network-alias host3.example.org docker.io/certbot/certbot certificates \
     --server http://acme.example.org:8080/acme/directory

echo "Certbot 4a"
docker run --rm --name test_certbot4a --net test_net -v "$PWD/certbot:/etc/letsencrypt" \
     --network-alias host1.example.org --network-alias host2.example.org --network-alias host3.example.org docker.io/certbot/certbot show_account \
     --server http://acme.example.org:8080/acme/directory

echo "Certbot 4b"
docker run --rm --name test_certbot4b --net test_net -v "$PWD/certbot:/etc/letsencrypt" \
     --network-alias host1.example.org --network-alias host2.example.org --network-alias host3.example.org docker.io/certbot/certbot unregister \
     --server http://acme.example.org:8080/acme/directory --non-interactive

echo "Certbot 4c"
docker run --rm --name test_certbot4c --net test_net -v "$PWD/certbot:/etc/letsencrypt" \
     --network-alias host1.example.org --network-alias host2.example.org --network-alias host3.example.org docker.io/certbot/certbot show_account \
     --server http://acme.example.org:8080/acme/directory || true

echo "Certbot 5a (account without mail addr)"
run_expect_failure "Certbot 5a" docker run --rm --pull always --name test_certbot5a --net test_net \
     --network-alias host1.example.org --network-alias host2.example.org --network-alias host3.example.org docker.io/certbot/certbot certonly \
     --server http://acme.example.org:8080/acme/directory --standalone --no-eff-email \
     -vvv \
     --domains host1.example.org --domains host2.example.org 2>&1 | grep urn:ietf:params:acme:error:malformed


# Traefik
echo "Traefik 1"

stop_server

openssl req -new -newkey rsa:2048 -nodes \
     -keyout traefikdata/proxy.key -out traefikdata/proxy.csr \
     -subj "/C=XX/O=Test/CN=acme-https.example.org"
openssl x509 -req -in traefikdata/proxy.csr -CA ca.pem -CAkey ca.key \
     -CAserial traefikdata/ca.srl -CAcreateserial -out traefikdata/proxy.crt -days 365 \
     -extfile <(printf 'basicConstraints=CA:FALSE\nsubjectAltName=DNS:acme-https.example.org\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n')
chmod a+r traefikdata/proxy.crt
printf '{}' > traefikdata/acme.json
chmod 600 traefikdata/acme.json

ACME_EXTERNAL_URL=https://acme-https.example.org start_server

docker run -dit --name test_acme_proxy --net test_net \
     --network-alias acme-https.example.org \
     -v "$PWD/traefik-proxy.conf:/etc/nginx/nginx.conf:ro" \
     -v "$PWD/traefikdata/proxy.crt:/etc/nginx/certs/proxy.crt:ro" \
     -v "$PWD/traefikdata/proxy.key:/etc/nginx/certs/proxy.key:ro" \
     docker.io/nginx:alpine

docker run -dit --pull always --name test_traefik --net test_net \
     -v "$PWD/traefik.yaml:/file.yaml:ro" \
     -v "$PWD/traefikdata:/acme" \
     -v "$PWD/ca.pem:/test-ca.pem:ro" \
     -p8082:80 -p8083:8080 \
     --network-alias host20.example.org \
     -e SSL_CERT_FILE=/test-ca.pem \
     docker.io/traefik:latest \
     --log.level=DEBUG --providers.file.filename=/file.yaml --api.insecure=true --api.dashboard=true \
     --entrypoints.web.address=:80 --entrypoints.web-secure.address=:443 \
     --certificatesresolvers.myresolver.acme.email=traefik@example.org \
     --certificatesresolvers.myresolver.acme.storage=/acme/acme.json \
     --certificatesresolvers.myresolver.acme.httpChallenge.entryPoint=web \
     --certificatesresolvers.myresolver.acme.caServer=https://acme-https.example.org/acme/directory

for _ in $(seq 1 60); do
     if grep -Eq '"main"[[:space:]]*:[[:space:]]*"host20\.example\.org"' traefikdata/acme.json; then
          break
     fi
     sleep 1
done
grep -Eq '"main"[[:space:]]*:[[:space:]]*"host20\.example\.org"' traefikdata/acme.json || {
     docker logs test_traefik
     echo "Timed out waiting for Traefik certificate" >&2
     exit 1
}

docker rm -f test_traefik test_acme_proxy >/dev/null
stop_server
start_server

# Caddy

echo "Caddy 1"
docker run -dit --rm --pull always --name test_caddy --net test_net -v "$PWD/Caddyfile:/etc/caddy/Caddyfile:ro" -v "$PWD/caddydata:/data" \
     --network-alias host10.example.org docker.io/caddy:alpine

for _ in $(seq 1 60); do
     if [ -f ./caddydata/caddy/certificates/localhost-8080-acme-directory/host10.example.org/host10.example.org.crt ]; then
          break
     fi
     if ! docker inspect -f '{{.State.Running}}' test_caddy 2>/dev/null | grep -q true; then
          docker logs test_caddy
          echo "Caddy exited before obtaining a certificate" >&2
          exit 1
     fi
     sleep 1
done
test -f ./caddydata/caddy/certificates/localhost-8080-acme-directory/host10.example.org/host10.example.org.crt ||
     { docker logs test_caddy; echo "Timed out waiting for Caddy certificate" >&2; exit 1; }

docker kill test_caddy

# uacme

docker build --pull -t uacme -f Dockerfile.uacme .

echo "uacme 1"
docker run --rm --name test_uacme1 --net test_net -v "$PWD/uacmedata:/uacme" \
     uacme uacme -v -c /uacme \
     --acme-url http://acme.example.org:8080/acme/directory new uacme@example.org

echo "uacme 2"
docker run --rm --name test_uacme2 --net test_net -v "$PWD/uacmedata:/uacme" \
     --network-alias host30.example.org -e UACME_CHALLENGE_PATH=/var/www/html/.well-known/acme-challenge uacme \
     bash -c "nginx -g 'daemon on;' && uacme -vvv -c /uacme -h /usr/share/uacme/uacme.sh \
     --acme-url http://acme.example.org:8080/acme/directory issue host30.example.org"

echo "uacme 3 (missing email addr on account registration)"
run_expect_failure "uacme 3" docker run --rm --name test_uacme1 --net test_net \
     uacme uacme -v -y -c /tmp \
     --acme-url http://acme.example.org:8080/acme/directory new 2>&1 | grep urn:ietf:params:acme:error:malformed

# acme.sh

echo "acme.sh 1"
docker run --rm --name test_acmesh1 --net test_net -v "$PWD/acmeshdata:/acme.sh" --network-alias host40.example.org \
     docker.io/neilpang/acme.sh --issue -d host40.example.org --standalone \
     --accountemail acmesh@example.org --server http://acme.example.org:8080/acme/directory

echo "acme.sh 2"
docker run --rm --name test_acmesh2 --net test_net -v "$PWD/acmeshdata:/acme.sh" --network-alias host40.example.org \
     docker.io/neilpang/acme.sh --revoke -d host40.example.org --server http://acme.example.org:8080/acme/directory


# Check certificate HAS Certificate Revocation List Distribution Point
echo "cdp1a"
docker run --rm --name test_cdp1a --net test_net -v "$PWD/acmeshdata:/acme.sh" --network-alias hostcdp1a.example.org \
     docker.io/neilpang/acme.sh --issue -d hostcdp1a.example.org --standalone \
     --accountemail cdp1a@example.org --server http://acme.example.org:8080/acme/directory
CDP1A_OUTPUT=$(openssl asn1parse -in "$PWD/acmeshdata/hostcdp1a.example.org_ecc/hostcdp1a.example.org.cer")
grep -q 'X509v3 CRL Distribution Points' <<<"$CDP1A_OUTPUT"

stop_server

# Re-Run server with CA_CERT_CDP_ENABLED=false
start_server -e CA_CERT_CDP_ENABLED=false

# Check certificate DOES NOT HAVE Certificate Revocation List Distribution Point
echo "cdp1b"
docker run --rm --name test_cdp1b --net test_net -v "$PWD/acmeshdata:/acme.sh" --network-alias hostcdp1b.example.org \
     docker.io/neilpang/acme.sh --issue -d hostcdp1b.example.org --standalone \
     --accountemail cdp1b@example.org --server http://acme.example.org:8080/acme/directory
CDP1B_OUTPUT=$(openssl asn1parse -in "$PWD/acmeshdata/hostcdp1b.example.org_ecc/hostcdp1b.example.org.cer")
if grep -q 'X509v3 CRL Distribution Points' <<<"$CDP1B_OUTPUT"; then
     echo "Certificate unexpectedly contains a CRL Distribution Point" >&2
     exit 1
fi


# Prevalidated domains

echo "prevalidated 1 (create account)"
docker run --rm --name test_prevalidated1 --net test_net -v "$PWD/uacme_prevalidated:/uacme" \
     uacme uacme -v -c /uacme \
     --acme-url http://acme.example.org:8080/acme/directory new prevalidated@example.org

# the jwk thumbprint of the account is logged on account creation
PREVALIDATED_THUMBPRINT=$(docker logs test_server 2>&1 | grep 'new account created' | grep 'mail address: prevalidated@example.org' | sed -E 's/.*jwk thumbprint: ([^ )]+).*/\1/')
test -n "$PREVALIDATED_THUMBPRINT"

stop_server

# Re-Run server with prevalidated domains (one account per line)
start_server -e "ACME_PREVALIDATED_DOMAINS=$PREVALIDATED_THUMBPRINT:hostpre1.example.org,hostpre2.example.org"$'\n'"other-account-thumbprint:hostpre3.example.org"

echo "prevalidated 2 (whitelisted domains are issued without a challenge)"
PREVALIDATED_ISSUE_OUTPUT=$(docker run --rm --name test_prevalidated2 --net test_net -v "$PWD/uacme_prevalidated:/uacme" \
     uacme uacme -vvv -c /uacme \
     --acme-url http://acme.example.org:8080/acme/directory issue hostpre1.example.org hostpre2.example.org 2>&1)
printf '%s\n' "$PREVALIDATED_ISSUE_OUTPUT"
grep -Eq '"status"[[:space:]]*:[[:space:]]*"ready"' <<<"$PREVALIDATED_ISSUE_OUTPUT"
test -f "$PWD/uacme_prevalidated/hostpre1.example.org/cert.pem"
openssl x509 -in "$PWD/uacme_prevalidated/hostpre1.example.org/cert.pem" -noout -text | grep 'DNS:hostpre2.example.org'

echo "prevalidated 3 (not whitelisted domain of the same account still requires a challenge)"
run_expect_failure "prevalidated 3" docker run --rm --name test_prevalidated3 --net test_net -v "$PWD/uacme_prevalidated:/uacme" \
     uacme uacme -vvv -c /uacme -h /usr/share/uacme/uacme.sh \
     --acme-url http://acme.example.org:8080/acme/directory issue hostpre9.example.org

echo "prevalidated 4 (domain whitelisted for another account still requires a challenge)"
run_expect_failure "prevalidated 4" docker run --rm --name test_prevalidated4 --net test_net -v "$PWD/uacmedata:/uacme" \
     uacme uacme -vvv -c /uacme -h /usr/share/uacme/uacme.sh \
     --acme-url http://acme.example.org:8080/acme/directory issue hostpre1.example.org


echo "cert expiry mail test"

stop_server

docker exec test_db psql -U postgres -c "update certificates set not_valid_before=now() - interval '50 day', not_valid_after=now() - interval '10 days' where order_id = (select ord.id from orders ord join authorizations authz on authz.order_id = ord.id where ord.status = 'valid' and authz.identifier_value = 'hostcdp1a.example.org' limit 1);"
docker exec test_db psql -U postgres -c "update certificates set not_valid_before=now() - interval '50 day', not_valid_after=now() + interval '10 days' where order_id = (select ord.id from orders ord join authorizations authz on authz.order_id = ord.id where ord.status = 'valid' and authz.identifier_value = 'hostcdp1b.example.org' limit 1);"

MAIL_COUNT_BEFORE=$(curl --fail --silent http://localhost:3000/api/Messages |
     sed -n 's/.*"rowCount"[[:space:]]*:[[:space:]]*\([0-9]\+\).*/\1/p')
test -n "$MAIL_COUNT_BEFORE"

start_server

MAIL_NOTIFIED=false
for _ in $(seq 1 60); do
     MAIL_COUNT=$(curl --fail --silent http://localhost:3000/api/Messages |
          sed -n 's/.*"rowCount"[[:space:]]*:[[:space:]]*\([0-9]\+\).*/\1/p')
     if test -n "$MAIL_COUNT" && test "$MAIL_COUNT" -gt "$MAIL_COUNT_BEFORE"; then
          MAIL_NOTIFIED=true
          break
     fi
     sleep 1
done
if test "$MAIL_NOTIFIED" != true; then
     echo "No certificate expiry notification email was received" >&2
     docker logs test_server
     exit 1
fi

stop_server
