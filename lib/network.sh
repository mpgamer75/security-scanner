# shellcheck shell=bash
# ===================================================================
# Security Scanner - Network Reconnaissance Module
# ===================================================================
# Sourced by the main security script. Do not run directly.
#
# Commands are single-quoted on purpose: they read the target from exported
# variables (SCAN_TARGET, OUTDIR, ...) so no user input is ever parsed as shell.
# Only flags built by this tool are interpolated.
# ===================================================================
# shellcheck disable=SC2016

run_network_scans() {
    export SCAN_TARGET="$1"

    local mode evasion nmap_timing root=0 priv
    mode="$(active_mode)"
    evasion="$(active_evasion)"
    nmap_timing="$(nmap_timing_flags "$mode")"
    is_root && root=1
    priv="$(priv_prefix)"

    # RustScan can honour neither exclusions nor a rate cap: skip it when set.
    local use_rustscan=0 use_masscan=0
    command -v rustscan >/dev/null 2>&1 && [ "$QUICK_MODE" = true ] \
        && [ -z "${SCAN_EXCLUDE:-}" ] && [ -z "${SCOPE_MAX_RATE:-}" ] && use_rustscan=1
    command -v masscan >/dev/null 2>&1 && [ "$AGGRESSIVE_MODE" = true ] && use_masscan=1

    # Step total (keep in sync with the execute_scan calls below).
    # Always: port, service, os, nse-vuln, critical-vuln, smb, snmp, banner = 8.
    local _t=8
    [ -n "$(host_discovery_flags "${TARGET_TYPE:-ip}")" ] && _t=$((_t + 1))
    [ "$QUICK_MODE" != true ] && _t=$((_t + 1))
    _t=$((_t + use_rustscan + use_masscan))
    ui_phase_begin "NETWORK RECONNAISSANCE" "$_t"

    local port_range="--top-ports 3000"
    local host_timeout="--host-timeout 10m"
    local max_retries="--max-retries 2"
    case "$mode" in
        quick)      port_range="--top-ports 1000"; host_timeout="--host-timeout 5m";  max_retries="--max-retries 1" ;;
        stealth)    port_range="--top-ports 1500"; host_timeout="--host-timeout 20m" ;;
        aggressive) port_range="-p-";              host_timeout="--host-timeout 15m" ;;
    esac

    [ "$root" -eq 0 ] && echo -e "${YELLOW}[INFO]${NC} Non-root: TCP connect scan (-sT). Use sudo for -sS / UDP / OS detection."
    echo -e "${CYAN}[INFO]${NC} Mode: ${WHITE}$mode${NC} ${GRAY}|${NC} Evasion: ${WHITE}$evasion${NC} ${GRAY}|${NC} Target type: ${WHITE}${TARGET_TYPE:-ip}${NC}"

    # The engagement's max-rate applies to every nmap run, not just the port scan.
    local cap=""
    [ -n "${SCOPE_MAX_RATE:-}" ] && cap="--max-rate $SCOPE_MAX_RATE"

    # Host discovery: a real sweep for a CIDR; a single host goes straight to -Pn.
    local disc_flags; disc_flags="$(host_discovery_flags "${TARGET_TYPE:-ip}")"
    if [ -n "$disc_flags" ]; then
        execute_scan "Host Discovery (sweep)" \
            'nmap $SCAN_NMAP_OPTS '"$disc_flags $cap"' "$SCAN_TARGET" 2>/dev/null || { echo "Discovery failed"; exit 1; }' \
            "$TIMEOUT_MEDIUM" "$OUTDIR/network/host_discovery.txt"
    else
        echo "Single host $SCAN_TARGET — port scan uses -Pn (assumed reachable)" > "$OUTDIR/network/host_discovery.txt"
    fi

    if [ "$use_rustscan" = 1 ]; then
        execute_scan "RustScan Ultra-Fast" \
            'rustscan -a "$SCAN_TARGET" --ulimit 5000 2>/dev/null || { echo "RustScan failed"; exit 1; }' \
            "$TIMEOUT_MEDIUM" "$OUTDIR/network/rustscan.txt"
    fi

    if [ "$use_masscan" = 1 ]; then
        execute_scan "Masscan High-Speed" \
            "$priv"' masscan "$SCAN_TARGET" $SCAN_EXCLUDE -p1-65535 --rate='"$(rate_cap 10000)"' 2>/dev/null || { echo "Masscan failed (requires root)"; exit 1; }' \
            "$TIMEOUT_LONG" "$OUTDIR/network/masscan.txt"
    fi

    # Main port scan: privilege-aware, with the evasion profile applied.
    local port_scan_args
    port_scan_args="$(build_port_scan_args "$root" "$mode" "$evasion" "$port_range" "$host_timeout")"
    execute_scan "Port Scanning (TCP)" \
        'nmap $SCAN_NMAP_OPTS '"$port_scan_args"' "$SCAN_TARGET"' \
        "$TIMEOUT_LONG" "$OUTDIR/network/nmap_ports.txt"

    local service_timeout="$TIMEOUT_LONG" service_host_timeout="15m"
    if [ "$QUICK_MODE" = true ]; then
        service_timeout="$TIMEOUT_MEDIUM"
        service_host_timeout="2m"   # matches TIMEOUT_MEDIUM (120s)
    fi
    execute_scan "Service Version Detection" \
        'nmap $SCAN_NMAP_OPTS -Pn -sV -sC '"$nmap_timing $cap --top-ports 1000 --version-all $max_retries --host-timeout $service_host_timeout"' "$SCAN_TARGET"' \
        "$service_timeout" "$OUTDIR/network/nmap_services.txt"

    # UDP is slow: critical ports only.
    if [ "$QUICK_MODE" != true ]; then
        execute_scan "UDP Critical Ports" \
            "$priv"' nmap $SCAN_NMAP_OPTS -Pn -sU '"$cap"' --top-ports 20 -T4 --max-retries 0 --host-timeout 3m "$SCAN_TARGET" 2>&1' \
            "$TIMEOUT_MEDIUM" "$OUTDIR/network/nmap_udp.txt"
    fi

    execute_scan "OS Fingerprinting" \
        "$priv"' nmap $SCAN_NMAP_OPTS -Pn -O '"$cap"' --osscan-guess --max-os-tries 1 --host-timeout 3m "$SCAN_TARGET" 2>&1' \
        "$TIMEOUT_MEDIUM" "$OUTDIR/network/nmap_os.txt"

    # NSE selections come from lib/scan.sh: never brute, dos or exploit scripts.
    execute_scan "Vulnerability Detection (NSE)" \
        'nmap $SCAN_NMAP_OPTS -Pn -sV '"$cap --script '$(nse_selection vuln)' --script-timeout 120s --top-ports 1000 $max_retries --host-timeout 15m"' "$SCAN_TARGET"' \
        "$TIMEOUT_VERY_LONG" "$OUTDIR/network/nmap_vulns.txt"

    execute_scan "Critical Vulnerability Scan" \
        'nmap $SCAN_NMAP_OPTS -Pn '"$cap --script '$(nse_selection critical)' --script-timeout 90s --host-timeout 12m"' "$SCAN_TARGET"' \
        "$TIMEOUT_LONG" "$OUTDIR/network/nmap_critical_vulns.txt"

    export SCAN_CAP="$cap" SCAN_INTRUSIVE="$ALLOW_INTRUSIVE"
    execute_scan "SMB Enumeration" \
        'command -v nmap >/dev/null || { echo "nmap is not installed"; exit 127; }
         rc=0
         smb_ports=$(timeout 20 nmap $SCAN_NMAP_OPTS $SCAN_CAP -Pn -p 139,445 --open -T4 "$SCAN_TARGET" 2>/dev/null \
            | grep -oE "^(139|445)/tcp +open" | cut -d/ -f1 | sort -u | paste -sd,)
         if [ -z "$smb_ports" ]; then
             echo "SMB ports (139/445): NOT OPEN or FILTERED"
             exit 0
         fi
         echo "Open SMB ports: $smb_ports"
         echo "=== SMB Version & Security ==="
         timeout 90 nmap $SCAN_NMAP_OPTS $SCAN_CAP -Pn -p "$smb_ports" \
             --script smb-protocols,smb-security-mode,smb-os-discovery \
             --script-timeout 30s -T4 "$SCAN_TARGET" 2>/dev/null || { echo "SMB version detection timeout"; rc=1; }
         echo "=== SMB Critical Vulnerabilities ==="
         timeout 120 nmap $SCAN_NMAP_OPTS $SCAN_CAP -Pn -p "$smb_ports" --script smb-vuln-ms17-010 \
             --script-timeout 25s -T4 "$SCAN_TARGET" 2>/dev/null || { echo "SMB vuln scan timeout"; rc=1; }
         if [ "$SCAN_INTRUSIVE" = true ]; then
             echo "=== SMB Shares & Users (intrusive) ==="
             timeout 90 nmap $SCAN_NMAP_OPTS $SCAN_CAP -Pn -p "$smb_ports" --script smb-enum-shares,smb-enum-users \
                 --script-timeout 30s -T4 "$SCAN_TARGET" 2>/dev/null || { echo "SMB enum timeout"; rc=1; }
             case "$SCAN_TARGET" in */*) exit "$rc" ;; esac
             if command -v smbclient >/dev/null 2>&1; then
                 echo "=== SMB Null Session Test ==="
                 timeout 25 smbclient -L "$SCAN_TARGET" -N 2>/dev/null | head -40
             fi
             if command -v enum4linux >/dev/null 2>&1; then
                 echo "=== Enum4linux ==="
                 timeout 60 enum4linux -U -S -G "$SCAN_TARGET" 2>/dev/null | head -80
             fi
         fi
         exit "$rc"' \
        "$TIMEOUT_LONG" "$OUTDIR/network/smb_enum.txt"

    execute_scan "SNMP Enumeration" \
        "$priv"' timeout 90 nmap $SCAN_NMAP_OPTS '"$cap"' -Pn -sU -p 161 --script snmp-info,snmp-sysdescr,snmp-processes,snmp-netstat \
         --script-timeout 30s "$SCAN_TARGET" 2>&1 || { echo "SNMP not accessible"; exit 1; }' \
        "$TIMEOUT_MEDIUM" "$OUTDIR/network/snmp_enum.txt"

    execute_scan "Banner Grabbing" \
        'command -v nc >/dev/null || { echo "nc is not installed"; exit 127; }
         case "$SCAN_TARGET" in */*) echo "Skipped for a range (see nmap_services.txt)"; exit 0 ;; esac
         for port in 21 22 23 25 80 110 143 443 3306 5432 8080; do
             echo "=== Port $port ==="
             timeout 5 nc -v -w 2 "$SCAN_TARGET" "$port" </dev/null 2>&1 || echo "Port $port: No banner"
         done' \
        "$TIMEOUT_MEDIUM" "$OUTDIR/network/banner_grabbing.txt"

    echo -e "${GREEN}[COMPLETE]${NC} Network reconnaissance completed"
}

# detect_web_services <target> : print the URL to test (nothing for a range).
# The URL is the only thing on stdout; progress messages go to stderr.
detect_web_services() {
    local target="$1" host="$1" web_check url="" cap=()
    case "$target" in
        */*) echo -e "${YELLOW}[INFO]${NC} Web phase needs a single host: pass -u URL for a range" >&2; return 0 ;;
        *:*) host="[$target]" ;;
    esac
    [ "$(scope_seconds_left)" -gt 0 ] || return 0
    [ -n "${SCOPE_MAX_RATE:-}" ] && cap=(--max-rate "$SCOPE_MAX_RATE")
    [ "$host" != "$target" ] && cap+=(-6)

    echo -e "${CYAN}[INFO]${NC} Detecting web services on $target..." >&2
    web_check="$(timeout 30 nmap -Pn -p 80,443,8080,8443 --open -T4 "${cap[@]}" "$target" 2>/dev/null || true)"
    case "$web_check" in
        *$'\n443/tcp'*open*)  url="https://$host" ;;
        *$'\n8443/tcp'*open*) url="https://$host:8443" ;;
        *$'\n80/tcp'*open*)   url="http://$host" ;;
        *$'\n8080/tcp'*open*) url="http://$host:8080" ;;
        *)  echo -e "${YELLOW}[WARN]${NC} No standard web port detected; web phase skipped" >&2; return 0 ;;
    esac
    echo -e "${GREEN}[DETECTED]${NC} $url" >&2
    echo "$url"
}
