#!/usr/bin/env bash
#
# Read-only preflight for jsonlog on an NGINX host (Plus or OSS).
# Makes no configuration changes. It does run `nginx -t` and `logrotate -d`,
# which open log files but do not reload or rotate anything.
#
#   sudo ./dry-run.sh [--prefix /etc/nginx]
#
# Output: one line per check, PASS / WARN / FAIL, then a summary.
#
set -uo pipefail

PREFIX=/etc/nginx
while [ $# -gt 0 ]; do
    case "$1" in
        --prefix) PREFIX=${2:?}; shift 2 ;;
        -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

PASS=0; WARN=0; FAIL=0
ok()   { PASS=$((PASS+1)); printf 'PASS  %s\n' "$*"; }
warn() { WARN=$((WARN+1)); printf 'WARN  %s\n' "$*"; }
bad()  { FAIL=$((FAIL+1)); printf 'FAIL  %s\n' "$*"; }
info() { printf '      %s\n' "$*"; }

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

echo "== nginx =="
if command -v nginx >/dev/null 2>&1; then
    ver=$(nginx -v 2>&1)
    ok "nginx found: $ver"
    case "$ver" in *nginx-plus*) info "edition: Plus";; *) info "edition: OSS";; esac
else
    bad "nginx not in PATH"
fi

nginx -V >"$TMP/v" 2>&1 || true
if grep -q 'http_auth_jwt_module' "$TMP/v"; then
    info "auth_jwt: compiled in"
else
    info "auth_jwt: not present (only the demo needs it)"
fi
MODPATH=$(sed -n 's/.*--modules-path=\([^ ]*\).*/\1/p' "$TMP/v")
[ -n "$MODPATH" ] || MODPATH="/usr/lib64/nginx/modules"

echo
echo "== njs module =="
FOUND=0
for f in "$MODPATH/ngx_http_js_module.so" /usr/lib64/nginx/modules/ngx_http_js_module.so \
         /usr/lib/nginx/modules/ngx_http_js_module.so; do
    if [ -f "$f" ]; then ok "module file: $f"; FOUND=1; break; fi
done
[ "$FOUND" = 1 ] || bad "ngx_http_js_module.so not found under $MODPATH"

NV=""
if command -v rpm >/dev/null 2>&1; then
    NV=$(rpm -q --qf '%{VERSION}' nginx-plus-module-njs 2>/dev/null || \
         rpm -q --qf '%{VERSION}' nginx-module-njs 2>/dev/null || true)
elif command -v dpkg-query >/dev/null 2>&1; then
    NV=$(dpkg-query -W -f='${Version}' nginx-plus-module-njs 2>/dev/null || \
         dpkg-query -W -f='${Version}' nginx-module-njs 2>/dev/null || true)
fi
if [ -n "$NV" ]; then
    NJS=${NV##*+}
    info "njs package version: $NV (njs $NJS)"
    if [ "$(printf '%s\n0.9.9\n' "$NJS" | sort -V | head -1)" = "0.9.9" ]; then
        ok "njs >= 0.9.9 (js_access, readRequestArrayBuffer)"
    else
        bad "njs $NJS < 0.9.9: js_access/readRequestArrayBuffer unavailable"
    fi
else
    warn "njs package version unknown (module file present)"
fi

echo
echo "== licence =="
if [ -s "$PREFIX/license.jwt" ]; then
    ok "licence present: $PREFIX/license.jwt"
else
    # Plus looks beside a custom -c config
    CONF=$(sed -n 's/.*-c[ =]\([^ ]*\).*/\1/p' "$TMP/v" | head -1)
    if [ -n "$CONF" ] && [ -s "$(dirname "$CONF")/license.jwt" ]; then
        ok "licence present beside $CONF"
    elif grep -q 'nginx-plus' <<<"$(nginx -v 2>&1)"; then
        bad "Plus but no $PREFIX/license.jwt (or beside a custom -c)"
    else
        info "not applicable on OSS"
    fi
fi

echo
echo "== installed files =="
for f in "$PREFIX/njs/jsonlog.js" \
         "$PREFIX/conf.d/jsonlog/http.conf" \
         "$PREFIX/conf.d/jsonlog/location.conf" \
         "$PREFIX/conf.d/jsonlog/no-body.conf"; do
    if [ -f "$f" ]; then ok "file: $f"; else bad "missing: $f"; fi
done

echo
echo "== configuration =="
if nginx -T >"$TMP/t" 2>"$TMP/terr"; then
    ok "nginx -T parsed"
    grep -q 'load_module .*ngx_http_js_module\.so' "$TMP/t" \
        && ok "load_module ngx_http_js_module.so present" \
        || bad "load_module for njs not found"
    grep -q 'include .*jsonlog/http.conf' "$TMP/t" \
        && ok "http.conf included" \
        || bad "jsonlog http.conf not included in http{}"
    grep -q 'js_import jsonlog' "$TMP/t" \
        && ok "js_import jsonlog present" \
        || bad "js_import jsonlog missing"
    grep -q 'js_set .*jsonlog\.emit' "$TMP/t" \
        && ok "js_set \$jsonlog present" \
        || bad "js_set \$jsonlog missing"
    grep -Eq "log_format +jsonlog +escape=none" "$TMP/t" \
        && ok "log_format uses escape=none" \
        || bad "log_format jsonlog without escape=none"
    if grep -q 'access_log syslog:' "$TMP/t"; then
        if grep 'access_log syslog:' "$TMP/t" | grep -q 'buffer='; then
            bad "syslog access_log has buffer= (nginx rejects it)"
        else
            ok "syslog access_log has no buffer"
        fi
    fi
    if grep -q 'js_access' "$TMP/t"; then
        ok "js_access present in config (njs >= 0.9.9 proven by parse)"
    else
        warn "no js_access directive; request-body capture will not run"
    fi
    if grep -q 'auth_jwt_key_request' "$TMP/t"; then
        info "JWKS location:"
        awk '/location = .*\/_jwks/,/^[[:space:]]*}/' "$TMP/t" | sed 's/^/      /'
    fi
else
    bad "nginx -T failed"
    sed 's/^/      /' "$TMP/terr" | head -20
fi

echo
echo "== log destination =="
if [ -d /var/log/nginx ]; then
    ls -ldZ /var/log/nginx | sed 's/^/      /'
    [ -f /var/log/nginx/json.log ] && ls -lZ /var/log/nginx/json.log | sed 's/^/      /'
else
    warn "/var/log/nginx missing"
fi
ERRLOG=$(grep -E '^[[:space:]]*error_log ' "$TMP/t" 2>/dev/null | grep -v 'stderr\|syslog' | head -1 | awk '{print $2}' | tr -d ';')
ERRLOG=${ERRLOG:-/var/log/nginx/error.log}
if [ -f "$ERRLOG" ]; then
    if grep -q 'failed to fetch JWK set' "$ERRLOG"; then
        warn "recent JWKS fetch failures in $ERRLOG"
        grep 'failed to fetch JWK set' "$ERRLOG" | tail -2 | sed 's/^/      /'
    fi
    if grep -Eq 'connect\(\) to .* failed \(13: Permission denied\)' "$ERRLOG"; then
        bad "outbound connect denied (SELinux?) — see ausearch"
    fi
fi

echo
echo "== SELinux =="
if command -v getenforce >/dev/null 2>&1; then
    MODE=$(getenforce)
    info "mode: $MODE"
    if [ "$MODE" = "Enforcing" ]; then
        denials=$(ausearch -m avc -ts recent 2>/dev/null | grep -c 'nginx\|httpd' || true)
        [ "${denials:-0}" -gt 0 ] \
            && bad "$denials recent AVC denials for nginx/httpd (ausearch -m avc -ts recent)" \
            || ok "no recent AVC denials"
        if command -v getsebool >/dev/null 2>&1; then
            info "httpd_can_network_connect: $(getsebool httpd_can_network_connect 2>/dev/null)"
        fi
        for d in "$PREFIX/njs" /var/log/nginx; do
            [ -e "$d" ] && info "context $d: $(ls -Zd "$d" | awk '{print $1}')"
        done
    else
        info "SELinux not enforcing"
    fi
else
    info "SELinux tooling not installed"
fi

echo
echo "== systemd sandbox =="
if command -v systemctl >/dev/null 2>&1; then
    systemctl cat nginx 2>/dev/null | grep -E '^(User|ProtectSystem|ReadWritePaths|PrivateTmp|ProtectHome)=' | sed 's/^/      /' || info "no unit overrides found"
    if systemctl cat nginx 2>/dev/null | grep -q 'ProtectSystem=strict' \
       && ! systemctl cat nginx 2>/dev/null | grep -q 'ReadWritePaths=.*var/log/nginx'; then
        bad "ProtectSystem=strict without ReadWritePaths=/var/log/nginx"
    fi
fi

echo
echo "== logrotate =="
if [ -f /etc/logrotate.d/nginx-jsonlog ]; then
    if logrotate -d /etc/logrotate.d/nginx-jsonlog >/dev/null 2>"$TMP/lr"; then
        ok "logrotate config parses"
    else
        bad "logrotate config error"
        sed 's/^/      /' "$TMP/lr" | head -10
    fi
else
    warn "no /etc/logrotate.d/nginx-jsonlog"
fi

echo
echo "== nginx -t =="
if nginx -t >"$TMP/nt" 2>&1; then
    ok "nginx -t passed"
else
    bad "nginx -t failed"
    sed 's/^/      /' "$TMP/nt" | tail -10
fi

echo
printf 'SUMMARY  pass=%d warn=%d fail=%d\n' "$PASS" "$WARN" "$FAIL"
[ "$FAIL" -eq 0 ]
