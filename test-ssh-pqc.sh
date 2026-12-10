#!/usr/bin/env bash
#
# test-ssh-pqc.sh - Verify Post-Quantum Cryptography (PQC) key exchange for SSH.
#
# Follows the methodology described in crittografia-post-quantum.md:
#   1. Checks local OpenSSH client version (>= 9.0 for sntrup, >= 9.9 for mlkem)
#      and supported PQC KEX algorithms ('ssh -Q kex')
#   2. Tests a remote SSH server's negotiated KEX algorithm using 'ssh -v -S none -T'
#   3. Audits local sshd configuration ('--server') via 'sshd -T' and checks for
#      hardcoded KexAlgorithms in /etc/ssh/sshd_config and /etc/ssh/sshd_config.d/
#

set -u

TARGET=""
PORT=""
IDENTITY=""
CHECK_SERVER=0
VERBOSE=0
CONNECT_TIMEOUT="10"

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
Usage: $(basename "$0") [OPTIONS] [user@host | host]

Verify Post-Quantum key exchange (mlkem768x25519-sha256 / sntrup761x25519-sha512)
for the local SSH client, a remote SSH server, and/or the local sshd daemon.

Options:
  -p, --port <port>       Remote SSH port (default: 22)
  -i, --identity <file>   SSH private key to use for remote connection
  -s, --server            Audit local sshd configuration (requires sudo/root)
  -v, --verbose           Show detailed SSH KEX debug output
  -h, --help              Show this help message

Examples:
  $(basename "$0")                          # Check local SSH client only
  $(basename "$0") git@github.com           # Check client + remote server negotiation
  $(basename "$0") -p 2222 admin@myhost     # Check remote server on custom port
  $(basename "$0") --server                 # Audit local sshd server configuration
EOF
}

log_info()  { printf "${BLUE}[INFO]${NC} %s\n" "$1"; }
log_ok()    { printf "${GREEN}[OK]${NC}   %s\n" "$1"; }
log_warn()  { printf "${YELLOW}[WARN]${NC} %s\n" "$1"; }
log_fail()  { printf "${RED}[FAIL]${NC} %s\n" "$1"; }

while [ $# -gt 0 ]; do
    case "$1" in
        -p|--port)
            [ $# -ge 2 ] || { log_fail "Missing argument for $1"; exit 2; }
            PORT="$2"
            shift 2
            ;;
        -i|--identity)
            [ $# -ge 2 ] || { log_fail "Missing argument for $1"; exit 2; }
            IDENTITY="$2"
            shift 2
            ;;
        -s|--server)
            CHECK_SERVER=1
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
            if [ -n "$TARGET" ]; then
                log_fail "Unexpected extra argument: $1"
                usage
                exit 2
            fi
            TARGET="$1"
            shift
            ;;
    esac
done

if ! command -v ssh >/dev/null 2>&1; then
    log_fail "'ssh' command not found in PATH."
    exit 2
fi

# Compare OpenSSH major.minor against threshold
version_ge() {
    cur_major="$1"
    cur_minor="$2"
    req_major="$3"
    req_minor="$4"
    if [ "$cur_major" -gt "$req_major" ]; then
        return 0
    elif [ "$cur_major" -eq "$req_major" ] && [ "$cur_minor" -ge "$req_minor" ]; then
        return 0
    fi
    return 1
}

is_pqc_kex() {
    printf '%s' "$1" | grep -qE 'mlkem|sntrup'
}

OVERALL_STATUS=0

printf "${BOLD}=== SSH Post-Quantum Cryptography Check ===${NC}\n\n"

# ==============================================================================
# 1. Local SSH Client Check
# ==============================================================================
printf -- "${BOLD}--- 1. Local SSH Client ---${NC}\n"

SSH_VER_RAW=$(ssh -V 2>&1)
log_info "Version: ${SSH_VER_RAW}"

SSH_MAJOR=""
SSH_MINOR=""
if printf '%s' "$SSH_VER_RAW" | grep -q 'OpenSSH_'; then
    ver_token=$(printf '%s' "$SSH_VER_RAW" | sed -n 's/.*OpenSSH_\([0-9][0-9]*\.[0-9][0-9]*\).*/\1/p')
    SSH_MAJOR=$(printf '%s' "$ver_token" | cut -d. -f1)
    SSH_MINOR=$(printf '%s' "$ver_token" | cut -d. -f2)
fi

CLIENT_PQC_KEX=$(ssh -Q kex 2>/dev/null | grep -E 'mlkem|sntrup' || true)

if [ -n "$SSH_MAJOR" ] && [ -n "$SSH_MINOR" ]; then
    if version_ge "$SSH_MAJOR" "$SSH_MINOR" 9 9; then
        log_ok "OpenSSH ${SSH_MAJOR}.${SSH_MINOR} >= 9.9 (supports mlkem768x25519-sha256 and sntrup761x25519-sha512)."
    elif version_ge "$SSH_MAJOR" "$SSH_MINOR" 9 0; then
        log_ok "OpenSSH ${SSH_MAJOR}.${SSH_MINOR} >= 9.0 (supports sntrup761x25519-sha512; upgrade to >= 9.9 for mlkem768x25519-sha256)."
    else
        log_fail "OpenSSH ${SSH_MAJOR}.${SSH_MINOR} < 9.0 — client does not support PQC key exchange."
        OVERALL_STATUS=1
    fi
else
    log_warn "Could not parse OpenSSH version number."
fi

if [ -n "$CLIENT_PQC_KEX" ]; then
    log_ok "Client PQC KEX algorithms available:"
    printf '%s\n' "$CLIENT_PQC_KEX" | while IFS= read -r alg; do
        printf "         - %s\n" "$alg"
    done
else
    log_fail "No PQC KEX algorithms (mlkem/sntrup) found in 'ssh -Q kex'."
    OVERALL_STATUS=1
fi

# ==============================================================================
# 2. Remote SSH Server Negotiation Check
# ==============================================================================
if [ -n "$TARGET" ]; then
    printf -- "\n${BOLD}--- 2. Remote SSH Server Negotiation (${TARGET}) ---${NC}\n"

    # Build ssh command safely
    set -- ssh -v -S none -T \
        -o "BatchMode=yes" \
        -o "ConnectTimeout=${CONNECT_TIMEOUT}"

    if [ -n "$PORT" ]; then
        set -- "$@" -p "$PORT"
    fi
    if [ -n "$IDENTITY" ]; then
        set -- "$@" -i "$IDENTITY"
    fi
    set -- "$@" "$TARGET" exit

    SSH_OUT=$("$@" 2>&1 || true)

    if [ "$VERBOSE" -eq 1 ]; then
        printf '%s\n' "$SSH_OUT" | grep -E 'Remote protocol version|kex:|host key' || true
        printf "\n"
    fi

    REMOTE_BANNER=$(printf '%s\n' "$SSH_OUT" | tr -d '\r' | sed -n 's/.*Remote protocol version [^,]*, remote software version //p' | head -n 1)
    NEGOTIATED_KEX=$(printf '%s\n' "$SSH_OUT" | tr -d '\r' | sed -n 's/.*kex: algorithm: //p' | head -n 1)
    HOST_KEY_ALG=$(printf '%s\n' "$SSH_OUT" | tr -d '\r' | sed -n 's/.*kex: host key algorithm: //p' | head -n 1)

    [ -n "$REMOTE_BANNER" ] && log_info "Remote software: ${REMOTE_BANNER}"
    [ -n "$HOST_KEY_ALG" ] && log_info "Host key algo:   ${HOST_KEY_ALG} (authentication/host keys are still classical)"

    if [ -z "$NEGOTIATED_KEX" ]; then
        log_fail "Could not determine negotiated KEX algorithm for ${TARGET}."
        log_info "Check connectivity, host key verification, or re-run with -v for details."
        OVERALL_STATUS=1
    elif is_pqc_kex "$NEGOTIATED_KEX"; then
        log_ok "Negotiated KEX:  ${NEGOTIATED_KEX} (Post-Quantum hybrid active!)"
    else
        log_fail "Negotiated KEX:  ${NEGOTIATED_KEX} (Classical — NOT Post-Quantum!)"
        log_info "Possible causes on the server:"
        log_info "  1. Server OpenSSH version is < 9.0 (upgrade openssh-server)"
        log_info "  2. Server has a hardcoded KexAlgorithms directive excluding PQC algorithms"
        OVERALL_STATUS=1
    fi
fi

# ==============================================================================
# 3. Local sshd Server Configuration Audit (--server)
# ==============================================================================
if [ "$CHECK_SERVER" -eq 1 ]; then
    printf -- "\n${BOLD}--- 3. Local sshd Server Configuration Audit ---${NC}\n"

    SSHD_BIN=$(command -v sshd 2>/dev/null || true)
    if [ -z "$SSHD_BIN" ]; then
        for p in /usr/sbin/sshd /sbin/sshd; do
            if [ -x "$p" ]; then
                SSHD_BIN="$p"
                break
            fi
        done
    fi

    if [ -z "$SSHD_BIN" ]; then
        log_fail "'sshd' binary not found on this machine."
        OVERALL_STATUS=1
    else
        # Run sshd -T (use sudo if not root)
        if [ "$(id -u)" -eq 0 ]; then
            SSHD_CONF=$("$SSHD_BIN" -T 2>&1)
            SSHD_RC=$?
        else
            SSHD_CONF=$(sudo "$SSHD_BIN" -T 2>&1)
            SSHD_RC=$?
        fi

        if [ "$SSHD_RC" -ne 0 ]; then
            log_fail "Failed to run 'sshd -T' (exit code ${SSHD_RC}):"
            printf "%s\n" "$SSHD_CONF"
            OVERALL_STATUS=1
        else
            KEX_LINE=$(printf '%s\n' "$SSHD_CONF" | grep -i '^kexalgorithms ' | head -n 1)
            KEX_LIST=$(printf '%s' "$KEX_LINE" | awk '{print $2}')

            log_info "Effective KexAlgorithms: ${KEX_LIST:-none}"

            if is_pqc_kex "$KEX_LIST"; then
                log_ok "Local sshd supports Post-Quantum KEX algorithms."
            else
                log_fail "Local sshd does NOT include mlkem768x25519-sha256 or sntrup761x25519-sha512."
                OVERALL_STATUS=1

                # Diagnose cause #2: hardcoded KexAlgorithms in sshd_config / sshd_config.d
                printf "\n"
                log_info "Checking for hardcoded KexAlgorithms in /etc/ssh/sshd_config* ..."
                if [ "$(id -u)" -eq 0 ]; then
                    GREP_OUT=$(grep -rni 'kexalgorithms' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null || true)
                else
                    GREP_OUT=$(sudo grep -rni 'kexalgorithms' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null || true)
                fi

                ACTIVE_OVERRIDE=$(printf '%s\n' "$GREP_OUT" | grep -vE ':[[:space:]]*#' || true)
                if [ -n "$ACTIVE_OVERRIDE" ]; then
                    log_warn "Found active KexAlgorithms override(s):"
                    printf "%s\n" "$ACTIVE_OVERRIDE"
                    printf "\nRemediation:\n"
                    printf "  Put PQC algorithms first (use mlkem768x25519-sha256 only on OpenSSH >= 9.9):\n"
                    printf "    KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256\n"
                    printf "  Validate before restarting: sudo sshd -t\n"
                else
                    log_warn "No hardcoded KexAlgorithms found — likely an outdated OpenSSH server (< 9.0)."
                    printf "\nRemediation:\n"
                    printf "  Debian/Ubuntu: sudo apt update && sudo apt install --only-upgrade openssh-server && sudo systemctl restart ssh\n"
                    printf "  RHEL/Rocky:    sudo dnf upgrade openssh-server && sudo systemctl restart sshd\n"
                fi
            fi
        fi
    fi
fi

# ==============================================================================
# Summary
# ==============================================================================
printf "\n${BOLD}=== Summary ===${NC}\n"
if [ "$OVERALL_STATUS" -eq 0 ]; then
    log_ok "PASS: All checked SSH components support/negotiate Post-Quantum key exchange."
else
    log_fail "FAIL: One or more SSH Post-Quantum checks failed (see details above)."
fi

exit "$OVERALL_STATUS"
