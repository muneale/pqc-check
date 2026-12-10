#!/usr/bin/env bash
#
# test-tls-pqc.sh - Verify Post-Quantum Cryptography (PQC) key exchange for TLS/HTTPS.
#
# Follows the methodology described in crittografia-post-quantum.md:
#   1. Checks for OpenSSL >= 3.5 (or runs via Docker alpine:edge with --docker)
#   2. Test 1 (Support): forces X25519MLKEM768 to verify server PQC support
#   3. Test 2 (Default): performs a standard handshake to see what is negotiated by default
#   4. CDN Origin mode (--origin <IP>): bypasses CDN to test the origin server directly
#

set -u

DEFAULT_PORT="443"
DEFAULT_GROUP="X25519MLKEM768"
CONNECT_TIMEOUT="10"

HOST=""
PORT=""
ORIGIN_IP=""
GROUP="$DEFAULT_GROUP"
USE_DOCKER=0
VERBOSE=0
OPENSSL_BIN="${OPENSSL_BIN:-}"

# Colors (disabled if stdout is not a TTY)
if [ -t 1 ]; then
    RED='\033[0;31m'
    GREEN='\033[0;32m'
    YELLOW='\033[0;33m'
    BLUE='\033[0;34m'
    BOLD='\033[1m'
    NC='\033[0m'
else
    RED=''
    GREEN=''
    YELLOW=''
    BLUE=''
    BOLD=''
    NC=''
fi

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS] <domain[:port]>

Test whether a TLS/HTTPS server supports and negotiates Post-Quantum
hybrid key exchange (default: ${DEFAULT_GROUP}, RFC 10024).

Options:
  -p, --port <port>       Target port (default: ${DEFAULT_PORT})
  -o, --origin <ip>       Connect directly to origin IP, sending <domain> as SNI
                          (bypasses CDN to test the CDN-to-origin leg)
  -g, --group <group>     TLS 1.3 PQC group to force in Test 1 (default: ${DEFAULT_GROUP})
  -d, --docker            Run OpenSSL inside an alpine:edge Docker container
                          (useful when local OpenSSL is < 3.5 or LibreSSL)
  -v, --verbose           Show full 'openssl s_client -brief' output
  -h, --help              Show this help message

Environment:
  OPENSSL_BIN             Path to a specific OpenSSL >= 3.5 binary

Examples:
  $(basename "$0") google.com
  $(basename "$0") example.com:8443
  $(basename "$0") --origin 203.0.113.10 example.com
  $(basename "$0") --docker example.com
EOF
}

log_info()  { printf "${BLUE}[INFO]${NC} %s\n" "$1"; }
log_ok()    { printf "${GREEN}[OK]${NC}   %s\n" "$1"; }
log_warn()  { printf "${YELLOW}[WARN]${NC} %s\n" "$1"; }
log_fail()  { printf "${RED}[FAIL]${NC} %s\n" "$1"; }

# Parse CLI arguments
while [ $# -gt 0 ]; do
    case "$1" in
        -p|--port)
            [ $# -ge 2 ] || { log_fail "Missing argument for $1"; exit 2; }
            PORT="$2"
            shift 2
            ;;
        -o|--origin)
            [ $# -ge 2 ] || { log_fail "Missing argument for $1"; exit 2; }
            ORIGIN_IP="$2"
            shift 2
            ;;
        -g|--group)
            [ $# -ge 2 ] || { log_fail "Missing argument for $1"; exit 2; }
            GROUP="$2"
            shift 2
            ;;
        -d|--docker)
            USE_DOCKER=1
            shift
            ;;
        -v|--verbose)
            VERBOSE=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        -*)
            log_fail "Unknown option: $1"
            usage
            exit 2
            ;;
        *)
            if [ -n "$HOST" ]; then
                log_fail "Unexpected extra argument: $1"
                usage
                exit 2
            fi
            HOST="$1"
            shift
            ;;
    esac
done

if [ -z "$HOST" ]; then
    log_fail "Missing target domain."
    usage
    exit 2
fi

# Strip optional scheme (https://) and trailing path
HOST="${HOST#https://}"
HOST="${HOST#http://}"
HOST="${HOST%%/*}"

# Extract optional :port from host (if not IPv6 bracketed without port)
if printf '%s' "$HOST" | grep -q ':[0-9][0-9]*$'; then
    parsed_port="${HOST##*:}"
    HOST="${HOST%:*}"
    if [ -z "$PORT" ]; then
        PORT="$parsed_port"
    fi
fi
PORT="${PORT:-$DEFAULT_PORT}"

# Validate version string is OpenSSL >= 3.5
is_openssl_35_or_newer() {
    ver_str="$1"
    # Must be OpenSSL (not LibreSSL)
    case "$ver_str" in
        OpenSSL\ *) ;;
        *) return 1 ;;
    esac
    ver_num=$(printf '%s' "$ver_str" | awk '{print $2}')
    major=$(printf '%s' "$ver_num" | cut -d. -f1 | tr -cd '0-9')
    minor=$(printf '%s' "$ver_num" | cut -d. -f2 | tr -cd '0-9')
    [ -n "$major" ] && [ -n "$minor" ] || return 1
    if [ "$major" -gt 3 ]; then
        return 0
    elif [ "$major" -eq 3 ] && [ "$minor" -ge 5 ]; then
        return 0
    fi
    return 1
}

find_openssl() {
    candidates=""
    if [ -n "$OPENSSL_BIN" ]; then
        candidates="$OPENSSL_BIN"
    else
        candidates="$(command -v openssl 2>/dev/null || true) /opt/homebrew/opt/openssl@3/bin/openssl /usr/local/opt/openssl@3/bin/openssl"
    fi

    for bin in $candidates; do
        [ -n "$bin" ] && [ -x "$bin" ] || continue
        ver=$("$bin" version 2>/dev/null || true)
        if is_openssl_35_or_newer "$ver"; then
            OPENSSL_BIN="$bin"
            OPENSSL_VER="$ver"
            return 0
        fi
    done
    return 1
}

# Detect timeout utility if available
TIMEOUT_CMD=""
if command -v timeout >/dev/null 2>&1; then
    TIMEOUT_CMD="timeout ${CONNECT_TIMEOUT}"
elif command -v gtimeout >/dev/null 2>&1; then
    TIMEOUT_CMD="gtimeout ${CONNECT_TIMEOUT}"
fi

# Determine execution mode (local OpenSSL >= 3.5 vs Docker alpine:edge)
if [ "$USE_DOCKER" -eq 1 ]; then
    if ! command -v docker >/dev/null 2>&1; then
        log_fail "Docker is not installed or not in PATH."
        exit 2
    fi
else
    if ! find_openssl; then
        local_ver="$(openssl version 2>/dev/null || printf 'not installed')"
        log_fail "OpenSSL >= 3.5 is required (found: ${local_ver})."
        printf "\nOptions to proceed:\n"
        printf "  1. Re-run with --docker to use an alpine:edge container:\n"
        printf "       %s --docker %s\n" "$0" "$HOST"
        printf "  2. Install OpenSSL >= 3.5 (e.g. 'brew install openssl@3' on macOS)\n"
        printf "     or point OPENSSL_BIN=/path/to/openssl\n"
        exit 2
    fi
fi

# Connection target (direct host or CDN origin IP with SNI)
if [ -n "$ORIGIN_IP" ]; then
    CONNECT_TARGET="${ORIGIN_IP}:${PORT}"
    SNI_HOST="$HOST"
else
    CONNECT_TARGET="${HOST}:${PORT}"
    SNI_HOST="$HOST"
fi

printf "${BOLD}=== TLS Post-Quantum Cryptography Check ===${NC}\n"
if [ -n "$ORIGIN_IP" ]; then
    log_info "Target:  ${CONNECT_TARGET} (Origin IP, SNI: ${SNI_HOST} — bypassing CDN)"
else
    log_info "Target:  ${CONNECT_TARGET} (SNI: ${SNI_HOST})"
fi
log_info "Group:   ${GROUP}"

run_s_client_local() {
    extra_args="$1"
    # shellcheck disable=SC2086
    $TIMEOUT_CMD "$OPENSSL_BIN" s_client \
        -connect "$CONNECT_TARGET" \
        -servername "$SNI_HOST" \
        $extra_args \
        -brief </dev/null 2>&1
}

if [ "$USE_DOCKER" -eq 1 ]; then
    log_info "Runtime: Docker (alpine:edge with latest OpenSSL)"
    printf "\n"

    # Run both Test 1 and Test 2 in a single container invocation to avoid repeating apk add
    DELIM_T1="===PQC_TEST_1==="
    DELIM_T2="===PQC_TEST_2==="
    DELIM_END="===PQC_END==="

    docker_script="apk add -q --no-cache openssl >/dev/null 2>&1 || exit 99
echo \"OPENSSL_VERSION:\$(openssl version)\"
echo '${DELIM_T1}'
timeout ${CONNECT_TIMEOUT} openssl s_client -connect '${CONNECT_TARGET}' -servername '${SNI_HOST}' -groups '${GROUP}' -brief </dev/null 2>&1 || true
echo '${DELIM_T2}'
timeout ${CONNECT_TIMEOUT} openssl s_client -connect '${CONNECT_TARGET}' -servername '${SNI_HOST}' -brief </dev/null 2>&1 || true
echo '${DELIM_END}'"

    docker_out=$(docker run --rm alpine:edge sh -c "$docker_script" 2>&1)
    docker_rc=$?
    if [ "$docker_rc" -ne 0 ]; then
        log_fail "Docker execution failed (exit code ${docker_rc}):"
        printf "%s\n" "$docker_out"
        exit 2
    fi

    OPENSSL_VER=$(printf '%s\n' "$docker_out" | sed -n 's/^OPENSSL_VERSION://p' | head -n 1)
    log_info "Container OpenSSL: ${OPENSSL_VER}"

    OUT_TEST1=$(printf '%s\n' "$docker_out" | awk "/^${DELIM_T1}$/{flag=1;next}/^${DELIM_T2}$/{flag=0}flag")
    OUT_TEST2=$(printf '%s\n' "$docker_out" | awk "/^${DELIM_T2}$/{flag=1;next}/^${DELIM_END}$/{flag=0}flag")
else
    log_info "Runtime: ${OPENSSL_VER} (${OPENSSL_BIN})"
    printf "\n"
    OUT_TEST1=$(run_s_client_local "-groups ${GROUP}")
    OUT_TEST2=$(run_s_client_local "")
fi

extract_field() {
    text="$1"
    label="$2"
    printf '%s\n' "$text" | tr -d '\r' | sed -n "s/^[[:space:]]*${label}:[[:space:]]*//p" | head -n 1
}

is_pqc_group() {
    grp="$1"
    printf '%s' "$grp" | grep -qiE 'mlkem|kyber|sntrup'
}

# --- Test 1: Forced PQC support ---
printf -- "${BOLD}--- Test 1: Server PQC Support (forced -groups %s) ---${NC}\n" "$GROUP"
[ "$VERBOSE" -eq 1 ] && printf "%s\n\n" "$OUT_TEST1"

T1_ESTABLISHED=0
T1_GROUP=""
if printf '%s\n' "$OUT_TEST1" | grep -q "CONNECTION ESTABLISHED"; then
    T1_ESTABLISHED=1
    T1_GROUP=$(extract_field "$OUT_TEST1" "Negotiated TLS1.3 group")
    log_ok "Server supports PQC hybrid key exchange (Negotiated group: ${T1_GROUP:-unknown})"
else
    log_fail "Handshake failed when forcing ${GROUP} — server does not support PQC hybrid key exchange."
fi

printf "\n"

# --- Test 2: Default negotiation ---
printf -- "${BOLD}--- Test 2: Default Handshake Negotiation ---${NC}\n"
[ "$VERBOSE" -eq 1 ] && printf "%s\n\n" "$OUT_TEST2"

T2_ESTABLISHED=0
T2_PROTO=""
T2_CIPHER=""
T2_GROUP=""
T2_SIG=""
T2_VERIFY=""
T2_PQC=0

if printf '%s\n' "$OUT_TEST2" | grep -q "CONNECTION ESTABLISHED"; then
    T2_ESTABLISHED=1
    T2_PROTO=$(extract_field "$OUT_TEST2" "Protocol version")
    T2_CIPHER=$(extract_field "$OUT_TEST2" "Ciphersuite")
    T2_GROUP=$(extract_field "$OUT_TEST2" "Negotiated TLS1.3 group")
    if [ -z "$T2_GROUP" ]; then
        T2_GROUP=$(extract_field "$OUT_TEST2" "Server Temp Key")
    fi
    T2_SIG=$(extract_field "$OUT_TEST2" "Signature type")
    T2_VERIFY=$(extract_field "$OUT_TEST2" "Verification")

    log_info "Protocol:       ${T2_PROTO:-unknown}"
    log_info "Ciphersuite:    ${T2_CIPHER:-unknown}"
    log_info "Key exchange:   ${T2_GROUP:-unknown}"
    log_info "Signature type: ${T2_SIG:-unknown} (certificates/signatures are still classical)"
    log_info "Verification:   ${T2_VERIFY:-unknown}"

    if [ -n "$T2_GROUP" ] && is_pqc_group "$T2_GROUP"; then
        T2_PQC=1
        log_ok "Default handshake negotiated PQC hybrid group: ${T2_GROUP}"
    else
        log_warn "Default handshake did NOT negotiate PQC (used: ${T2_GROUP:-unknown})."
    fi
else
    log_fail "Default TLS handshake failed — could not connect to ${CONNECT_TARGET}."
fi

# --- Summary ---
printf "\n${BOLD}=== Summary ===${NC}\n"
if [ "$T1_ESTABLISHED" -eq 1 ] && [ "$T2_PQC" -eq 1 ]; then
    log_ok "PASS: ${HOST} supports and negotiates PQC key exchange (${T2_GROUP}) by default."
    if [ -z "$ORIGIN_IP" ]; then
        log_info "Note: If ${HOST} is behind a CDN, also test the origin directly with: --origin <ORIGIN_IP>"
    fi
    exit 0
elif [ "$T1_ESTABLISHED" -eq 1 ] && [ "$T2_PQC" -eq 0 ]; then
    log_warn "PARTIAL: ${HOST} supports ${GROUP}, but did not negotiate it by default."
    log_info "Check server preference order (e.g. nginx: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;)."
    exit 1
else
    log_fail "FAIL: ${HOST} does not support PQC hybrid key exchange (${GROUP})."
    if [ "$T2_ESTABLISHED" -eq 1 ]; then
        log_info "Update the TLS stack (e.g. OpenSSL >= 3.5) and enable ${GROUP} in your reverse proxy/server."
    fi
    exit 1
fi
