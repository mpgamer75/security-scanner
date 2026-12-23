# shellcheck shell=bash
# ===================================================================
# Security Scanner - Web Application Testing Module
# ===================================================================
# Sourced by the main security script. Do not run directly.
#
# Commands are single-quoted on purpose: they read SCAN_URL / SCAN_WEBHOST from
# the environment so no user input is ever parsed as shell.
# ===================================================================
# shellcheck disable=SC2016

run_web_scans() {
    if ! validate_url "${1:-}"; then
        echo -e "${RED}[ERROR]${NC} Invalid URL: '${1:-}'"
        return 1
    fi
    export SCAN_URL="$1"
    SCAN_WEBHOST="$(target_host "$SCAN_URL")"
    export SCAN_WEBHOST

    export SCAN_WORDLISTS="/usr/share/wordlists/dirb"
    [ -d "$SCAN_WORDLISTS" ] || SCAN_WORDLISTS="$HOME/.local/share/wordlists/dirb"

    # Step total (keep in sync with the execute_scan calls below).
    local _t=2
    command -v whatweb >/dev/null 2>&1 && _t=$((_t + 1))
    command -v wafw00f >/dev/null 2>&1 && _t=$((_t + 1))
    command -v gobuster >/dev/null 2>&1 && [ -f "$SCAN_WORDLISTS/common.txt" ] && _t=$((_t + 1))
    command -v gobuster >/dev/null 2>&1 && [ "$AGGRESSIVE_MODE" = true ] && [ -f "$SCAN_WORDLISTS/big.txt" ] && _t=$((_t + 1))
    command -v nuclei >/dev/null 2>&1 && _t=$((_t + 1))
    command -v nikto >/dev/null 2>&1 && [ "$QUICK_MODE" != true ] && _t=$((_t + 1))
    ui_phase_begin "WEB APPLICATION TESTING" "$_t"
    echo -e "${CYAN}[TARGET]${NC} $SCAN_URL"

    SCAN_CAP="${SCOPE_MAX_RATE:+--max-rate $SCOPE_MAX_RATE}"
    case "$SCAN_WEBHOST" in *:*) SCAN_CAP="-6 $SCAN_CAP" ;; esac
    export SCAN_CAP

    execute_scan "Web Port Check" \
        'command -v nmap >/dev/null || { echo "nmap is not installed"; exit 127; }
         nmap $SCAN_CAP -Pn -p 80,443,8080,8443 --open "$SCAN_WEBHOST" 2>/dev/null | grep open \
            || echo "No standard web ports detected (continuing anyway)"' \
        "$TIMEOUT_SHORT" "$OUTDIR/web/port_check.txt"

    # Independent fingerprinting steps, then adapt web evasion to the WAF result.
    local web_evasion; web_evasion="$(active_evasion)"
    local _fp=( _web_ssl )
    command -v whatweb >/dev/null 2>&1 && _fp+=( _web_whatweb )
    command -v wafw00f >/dev/null 2>&1 && _fp+=( _web_wafw00f )
    run_scan_group "Web fingerprint" "${_fp[@]}"

    if [ -f "$OUTDIR/web/wafw00f.txt" ] && grep -qi "is behind" "$OUTDIR/web/wafw00f.txt"; then
        web_evasion="$(waf_evasion_profile "$(grep -i -m1 'is behind' "$OUTDIR/web/wafw00f.txt")")"
        echo -e "${YELLOW}[WAF]${NC} WAF detected — web scan slowed down (${WHITE}${web_evasion}${NC})"
    fi

    if command -v gobuster >/dev/null 2>&1 && [ -f "$SCAN_WORDLISTS/common.txt" ]; then
        local threads=50 extensions="php,html,txt,js,css"
        if [ "$QUICK_MODE" = true ]; then
            threads=80; extensions="php,html"
        elif [ "$AGGRESSIVE_MODE" = true ]; then
            threads=100; extensions="php,html,txt,js,css,json,xml,asp,aspx,jsp"
        fi
        local gob_flags; gob_flags="$(gobuster_evasion_flags "$web_evasion")"
        [ "$web_evasion" = "high" ] && threads=10
        if [ -n "${SCOPE_MAX_RATE:-}" ]; then
            # --delay is per thread: one thread makes it a true request rate.
            threads=1
            gob_flags="--delay $(( (1000 + SCOPE_MAX_RATE - 1) / SCOPE_MAX_RATE ))ms"
        fi

        execute_scan "Directory Enumeration (Common)" \
            'set -o pipefail; gobuster dir -u "$SCAN_URL" -w "$SCAN_WORDLISTS/common.txt" '"-t $threads $gob_flags -x $extensions"' \
             -q --timeout 10s --no-error 2>/dev/null | sed -n 1,300p || { echo "Gobuster failed"; exit 1; }' \
            "$TIMEOUT_LONG" "$OUTDIR/web/gobuster_common.txt"

        if [ "$AGGRESSIVE_MODE" = true ] && [ -f "$SCAN_WORDLISTS/big.txt" ]; then
            [ "$threads" -gt 50 ] && threads=50
            execute_scan "Directory Enumeration (Extended)" \
                'set -o pipefail; gobuster dir -u "$SCAN_URL" -w "$SCAN_WORDLISTS/big.txt" '"-t $threads $gob_flags"' -x php,html,txt \
                 -q --timeout 10s --no-error 2>/dev/null | sed -n 1,500p || { echo "Gobuster extended failed"; exit 1; }' \
                "$TIMEOUT_VERY_LONG" "$OUTDIR/web/gobuster_extended.txt"
        fi
    fi

    if command -v nuclei >/dev/null 2>&1; then
        local severity="critical,high,medium" nuclei_timeout="$TIMEOUT_LONG"
        local rate=150 template_timeout=30 concurrency=20
        if [ "$QUICK_MODE" = true ]; then
            severity="critical,high"; nuclei_timeout="$TIMEOUT_MEDIUM"; rate=200; template_timeout=20
        elif [ "$AGGRESSIVE_MODE" = true ]; then
            severity="critical,high,medium,low"; nuclei_timeout="$TIMEOUT_VERY_LONG"; rate=100; template_timeout=45
        fi
        case "$web_evasion" in
            high) rate=10; concurrency=10 ;;
            med)  rate=40; concurrency=15 ;;
        esac
        # Always excluded, whatever the mode: templates that can take a service
        # down or guess credentials.
        local excluded="dos,bruteforce,brute-force"
        [ "$ALLOW_INTRUSIVE" = true ] || excluded="$excluded,intrusive,fuzz,fuzzing"

        # Templates are not refreshed mid-scan, so two runs stay comparable.
        # Refresh them explicitly with --update-templates.
        execute_scan "Vulnerability Scanning (Nuclei)" \
            'nuclei -u "$SCAN_URL" '"-severity $severity -exclude-tags $excluded -timeout $template_timeout -rate-limit $(rate_cap "$rate") -concurrency $concurrency"' \
                -retries 2 -silent -follow-host-redirects -no-interactsh -no-color -disable-update-check 2>"$OUTDIR/web/nuclei.log"
             rc=$?
             [ "$rc" -eq 0 ] && echo "Nuclei scan completed" || echo "Nuclei exited with code $rc (see nuclei.log; if templates are missing, use --update-templates)"
             exit "$rc"' \
            "$nuclei_timeout" "$OUTDIR/web/nuclei.txt"
    else
        echo -e "${YELLOW}[SKIP]${NC} Nuclei not installed"
    fi

    if command -v nikto >/dev/null 2>&1 && [ "$QUICK_MODE" != true ]; then
        local nikto_timeout="$TIMEOUT_LONG" nikto_flags
        [ "$AGGRESSIVE_MODE" = true ] && nikto_timeout="$TIMEOUT_VERY_LONG"
        # "x" inverts the list: everything except 6 (denial of service) and, by
        # default, 0 (file upload).
        nikto_flags="-Tuning x60"
        [ "$ALLOW_INTRUSIVE" = true ] && nikto_flags="-Tuning x6"
        [ -n "${SCOPE_MAX_RATE:-}" ] && nikto_flags="$nikto_flags -Pause $(awk "BEGIN{printf \"%.3f\", 1/$SCOPE_MAX_RATE}")"

        execute_scan "Nikto Web Vulnerability Scan" \
            'set -o pipefail
             nikto -h "$SCAN_URL" -C all '"$nikto_flags -maxtime ${nikto_timeout}s"' -timeout 20 -nointeractive 2>&1 | tee "$OUTDIR/web/nikto.log"
             # Its exit code is not reliable: a finished run says so.
             grep -q "host(s) tested" "$OUTDIR/web/nikto.log"' \
            $((nikto_timeout + 60)) "$OUTDIR/web/nikto.txt"
    elif [ "$QUICK_MODE" = true ]; then
        echo -e "${YELLOW}[SKIP]${NC} Nikto skipped in quick mode"
    else
        echo -e "${YELLOW}[SKIP]${NC} Nikto not installed"
    fi

    echo -e "${GREEN}[COMPLETE]${NC} Web application testing completed"
}

# --- Independent web-fingerprint tasks (used by run_scan_group) --------------
# Redirects are only followed on the same site: they could leave the scope.
_web_whatweb() {
    local flags="--max-threads 20"
    [ -n "${SCOPE_MAX_RATE:-}" ] && flags="--max-threads 1 --wait 1"
    execute_scan "Technology Detection (WhatWeb)" \
        'whatweb -a 3 -v --follow-redirect=same-site '"$flags"' "$SCAN_URL" 2>/dev/null || { echo "WhatWeb failed"; exit 1; }' \
        "$TIMEOUT_MEDIUM" "$OUTDIR/web/whatweb.txt"
}

_web_wafw00f() {
    execute_scan "WAF Detection (wafw00f)" \
        'wafw00f --no-colors --noredirect "$SCAN_URL" 2>/dev/null || { echo "wafw00f failed"; exit 1; }' \
        "$TIMEOUT_SHORT" "$OUTDIR/web/wafw00f.txt"
}

_web_ssl() {
    execute_scan "SSL/TLS Analysis" \
        'echo "=== Certificate Information ==="
         host="$SCAN_WEBHOST"; case "$host" in *:*) host="[$host]" ;; esac
         echo | timeout 20 openssl s_client -connect "$host:443" -servername "$SCAN_WEBHOST" 2>/dev/null \
             | openssl x509 -text 2>/dev/null | head -50
         echo "=== Cipher Suites ==="
         timeout 90 nmap $SCAN_CAP -Pn --script ssl-enum-ciphers -p 443 "$SCAN_WEBHOST" 2>/dev/null | head -80
         echo "=== SSL Vulnerabilities ==="
         timeout 90 nmap $SCAN_CAP -Pn --script ssl-heartbleed,ssl-poodle,ssl-ccs-injection,ssl-dh-params \
             -p 443 "$SCAN_WEBHOST" 2>/dev/null
         if command -v sslscan >/dev/null 2>&1; then
             echo "=== SSLScan Results ==="
             timeout 60 sslscan "$SCAN_WEBHOST" 2>/dev/null | head -100
         fi' \
        "$TIMEOUT_LONG" "$OUTDIR/web/ssl_analysis.txt"
}
