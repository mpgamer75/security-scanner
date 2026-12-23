# shellcheck shell=bash
# =============================================================================
# lib/scope.sh — authorization gate, engagement limits and audit trail.
#
# No scan starts until scope_authorize succeeds. The rules live in lib/scope.py
# (CIDR maths, DNS); this file wires them to the CLI. Everything fails closed:
# without python3 or a valid scope, nothing is scanned.
# =============================================================================

_SCOPE_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

SCOPE_FILE="${SCOPE_FILE:-}"        # --scope FILE
ENGAGEMENT_ID="${ENGAGEMENT_ID:-}"  # --engagement-id ID
SCOPE_TMP=""                        # self-declared scope, before OUTDIR exists
SCOPE_WINDOW=""                     # HH:MM-HH:MM, local time
SCOPE_MAX_RATE=""                   # requests or packets per second, per tool

_scope_py() { timeout 60 python3 -I "$_SCOPE_LIB_DIR/scope.py" "$@"; }

_scope_refuse() {
    printf '%b[REFUSED]%b %s\n' "${RED:-}" "${NC:-}" "$1" >&2
    return 1
}

# scope_self_declare <host...> : without a scope file, a person at a terminal may
# declare the authorization for exactly the hosts being scanned.
scope_self_declare() {
    local host answer first="$1"
    echo -e "${YELLOW:-}No --scope file given.${NC:-} You are about to scan: ${WHITE:-}$*${NC:-}"
    echo "Continue only if you own these systems or hold written authorization."
    read -rp "Type the target ($first) to confirm: " answer || return 1
    [ "$answer" = "$first" ] || { _scope_refuse "confirmation did not match"; return 1; }
    if [ -z "$ENGAGEMENT_ID" ]; then
        read -rp "Engagement / ticket reference (optional): " ENGAGEMENT_ID || true
        [ -n "$ENGAGEMENT_ID" ] || ENGAGEMENT_ID="self-declared"
    fi
    SCOPE_TMP="$(mktemp)" || return 1
    SCOPE_FILE="$SCOPE_TMP"
    {
        printf 'engagement: %s\n' "$ENGAGEMENT_ID"
        printf 'authorized-by: self-declared by %s\n' "$(id -un)"
        for host in "$@"; do printf '%s\n' "$host"; done
    } > "$SCOPE_FILE"
}

# _scope_check_host <host> <interactive 0|1>
_scope_check_host() {
    local host="$1" interactive="$2" reason rc=0 answer
    reason="$(_scope_py check "$SCOPE_FILE" "$host")" || rc=$?
    case "$rc" in
        0) return 0 ;;
        4)
            if [ "$interactive" = 1 ]; then
                echo -e "${YELLOW:-}[THIRD PARTY]${NC:-} $reason"
                echo "The owner's consent may not be enough: check the provider's testing policy."
                read -rp "Type yes if this host is covered by your authorization: " answer || return 1
                [ "$answer" = yes ] && return 0
            fi
            _scope_refuse "$reason. If it is authorized, add 'third-party-ok: $host' to the scope." ;;
        *)  _scope_refuse "${reason:-scope check failed for $host}" ;;
    esac
}

# scope_authorize <target> <url_host> <domain> <non_interactive 0|1>
scope_authorize() {
    local target="$1" url_host="$2" domain="$3" non_interactive="$4"
    local interactive=0 hosts=("$target") host reason file_id
    command -v python3 >/dev/null 2>&1 || { _scope_refuse "python3 is required to enforce the scope"; return 1; }
    [ -n "$url_host" ] && [ "$url_host" != "$target" ] && hosts+=("$url_host")
    [ "$non_interactive" != 1 ] && [ -t 0 ] && interactive=1
    case "$ENGAGEMENT_ID" in
        *[!A-Za-z0-9._/\ -]*) _scope_refuse "--engagement-id has unsupported characters"; return 1 ;;
    esac

    if [ -z "$SCOPE_FILE" ]; then
        if [ "$interactive" != 1 ]; then
            _scope_refuse "non-interactive runs need --scope FILE (see scope.txt.example)"; return 1
        fi
        local declared=("${hosts[@]}")
        [ -n "$domain" ] && [ "$domain" != "$target" ] && [ "$domain" != "$url_host" ] && declared+=("$domain")
        scope_self_declare "${declared[@]}" || return 1
    fi
    _scope_py validate "$SCOPE_FILE" >/dev/null || { _scope_refuse "scope file rejected: $SCOPE_FILE"; return 1; }

    file_id="$(_scope_py get "$SCOPE_FILE" engagement)"
    if [ -z "$ENGAGEMENT_ID" ]; then
        ENGAGEMENT_ID="$file_id"
    elif [ -n "$file_id" ] && [ "$file_id" != "$ENGAGEMENT_ID" ]; then
        _scope_refuse "--engagement-id '$ENGAGEMENT_ID' does not match the scope file ('$file_id')"; return 1
    fi
    [ -n "$ENGAGEMENT_ID" ] || { _scope_refuse "no engagement reference: add 'engagement: ID' to the scope or pass --engagement-id"; return 1; }

    for host in "${hosts[@]}"; do
        _scope_check_host "$host" "$interactive" || return 1
    done
    if [ -n "$domain" ]; then
        reason="$(_scope_py check "$SCOPE_FILE" "$domain" --passive)" \
            || { _scope_refuse "domain: ${reason:-scope check failed}"; return 1; }
    fi

    SCOPE_WINDOW="$(_scope_py get "$SCOPE_FILE" window)" || return 1
    SCOPE_MAX_RATE="$(_scope_py get "$SCOPE_FILE" max-rate)" || return 1
    # Several tools at once would each get the full budget.
    if [ -n "$SCOPE_MAX_RATE" ]; then export MAX_PARALLEL=1; fi
    if [ "$(scope_seconds_left)" -eq 0 ]; then
        _scope_refuse "outside the authorized window ($SCOPE_WINDOW, local time)"; return 1
    fi

    # nmap options every scan of this target must carry.
    local excludes
    excludes="$(_scope_py excludes "$SCOPE_FILE" "$target")" || return 1
    SCAN_EXCLUDE="${excludes:+--exclude $excludes}"
    SCAN_NMAP_OPTS="$SCAN_EXCLUDE"
    case "$target" in *:*) SCAN_NMAP_OPTS="-6 $SCAN_NMAP_OPTS" ;; esac
    export SCAN_EXCLUDE SCAN_NMAP_OPTS
}

# scope_seconds_left [HH:MM now] : seconds before the window closes (0 = closed,
# 999999 = no window). Windows may cross midnight.
scope_seconds_left() {
    [ -n "$SCOPE_WINDOW" ] || { echo 999999; return 0; }
    local now start end left
    now="${1:-$(date +%H:%M)}"
    start=$(( 10#${SCOPE_WINDOW:0:2} * 60 + 10#${SCOPE_WINDOW:3:2} ))
    end=$(( 10#${SCOPE_WINDOW:6:2} * 60 + 10#${SCOPE_WINDOW:9:2} ))
    now=$(( 10#${now:0:2} * 60 + 10#${now:3:2} ))
    left=$(( (end - now + 1440) % 1440 ))
    if [ $(( (now - start + 1440) % 1440 )) -ge $(( (end - start + 1440) % 1440 )) ]; then
        left=0
    fi
    echo $(( left * 60 ))
}

# rate_cap <default> : the lower of a tool's default rate and the engagement cap.
rate_cap() {
    if [ -n "$SCOPE_MAX_RATE" ] && [ "$SCOPE_MAX_RATE" -lt "$1" ]; then
        echo "$SCOPE_MAX_RATE"
    else
        echo "$1"
    fi
}

# scope_filter_subdomains : keep only in-scope names in all_subdomains.txt; the
# others move to out_of_scope_subdomains.txt.
scope_filter_subdomains() {
    local list="$OUTDIR/osint/all_subdomains.txt"
    [ -s "$list" ] && [ -n "$SCOPE_FILE" ] || return 0
    if sort -u "$list" | _scope_py filter "$SCOPE_FILE" \
            --dropped "$OUTDIR/osint/out_of_scope_subdomains.txt" > "$list.tmp"; then
        mv "$list.tmp" "$list"
    else
        rm -f "$list.tmp"
    fi
}

# --- Audit trail --------------------------------------------------------------
# Commands are logged with variable names, never values, so keys cannot leak.
audit_event() {
    [ -n "${OUTDIR:-}" ] && [ -n "$ENGAGEMENT_ID" ] || return 0
    python3 -I "$_SCOPE_LIB_DIR/audit.py" append "$OUTDIR" "$@" \
        || printf '[WARN] audit log write failed\n' >&2
}

audit_step_end() {  # audit_step_end <name> <rc> <output>
    local sum=''
    [ -f "$3" ] && sum="$(sha256sum "$3" | cut -d' ' -f1)"
    audit_event step_end "name=$1" "rc=$2" "output=${3#"$OUTDIR"/}" "sha256=$sum"
}

audit_finalize() {
    [ -n "${OUTDIR:-}" ] && [ -n "$ENGAGEMENT_ID" ] || return 0
    python3 -I "$_SCOPE_LIB_DIR/audit.py" finalize "$OUTDIR" || return 1
    if [ "${SIGN_AUDIT:-false}" = true ]; then
        gpg --yes --armor --detach-sign "$OUTDIR/reports/audit.jsonl" \
            || { printf '[WARN] gpg could not sign the audit log\n' >&2; return 1; }
    fi
}

audit_verify() {
    local dir="$1" rc=0
    python3 -I "$_SCOPE_LIB_DIR/audit.py" verify "$dir" || rc=1
    if [ -f "$dir/reports/audit.jsonl.asc" ]; then
        gpg --verify "$dir/reports/audit.jsonl.asc" "$dir/reports/audit.jsonl" || rc=1
    else
        echo "[INFO] audit log is not signed"
    fi
    return "$rc"
}
