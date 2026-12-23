# shellcheck shell=bash
# ===================================================================
# Security Scanner - OSINT & Information Gathering Module
# ===================================================================
# Sourced by the main security script. Do not run directly.
#
# Commands are single-quoted on purpose: they read SCAN_TARGET / SCAN_DOMAIN
# from the environment so no user input is ever parsed as shell. API keys reach
# curl on stdin (--config -), never on a command line visible in `ps`.
# ===================================================================
# shellcheck disable=SC2016

_is_ipv4() { [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; }

run_osint_scans() {
    export SCAN_TARGET="$1" SCAN_DOMAIN="$2"
    local is_ip=0 is_host=0
    _is_ipv4 "$SCAN_TARGET" && is_ip=1
    case "$SCAN_TARGET" in ''|*/*) ;; *) is_host=1 ;; esac

    local _subs=()
    if [ -n "$SCAN_DOMAIN" ]; then
        command -v subfinder >/dev/null 2>&1 && _subs+=( _osint_subfinder )
        command -v assetfinder >/dev/null 2>&1 && _subs+=( _osint_assetfinder )
        command -v findomain >/dev/null 2>&1 && _subs+=( _osint_findomain )
    fi

    # Step total (keep in sync with the execute_scan calls below). Enrichers are
    # only counted when their API key is configured, so the counter is exact.
    local _t=${#_subs[@]}
    [ -n "$SCAN_DOMAIN" ] && _t=$((_t + 6))     # whois, dns, consolidation, crt, dorks, wayback
    [ "$is_host" = 1 ] && _t=$((_t + 2))        # reverse-dns, geolocation
    [ "$is_ip" = 1 ] && _t=$((_t + 1))          # shodan internetdb (passive)
    [ "$is_ip" = 1 ] && [ -n "$(get_key SHODAN_API_KEY)" ] && _t=$((_t + 1))
    [ "$is_ip" = 1 ] && [ -n "$(get_key CENSYS_API_TOKEN)" ] && _t=$((_t + 1))
    [ -n "$SCAN_DOMAIN" ] && [ -n "$(get_key HUNTER_API_KEY)" ] && _t=$((_t + 1))
    [ -n "$SCAN_DOMAIN" ] && [ -n "$(get_key VIRUSTOTAL_API_KEY)" ] && _t=$((_t + 1))
    [ -n "$SCAN_DOMAIN" ] && [ -n "$(get_key SECURITYTRAILS_API_KEY)" ] && _t=$((_t + 1))
    ui_phase_begin "OSINT & RECONNAISSANCE" "$_t"

    if [ -n "$SCAN_DOMAIN" ]; then
        execute_scan "WHOIS Lookup" \
            'whois "$SCAN_DOMAIN" 2>/dev/null || { echo "WHOIS query failed"; exit 1; }' \
            "$TIMEOUT_SHORT" "$OUTDIR/osint/whois.txt"

        execute_scan "DNS Enumeration" \
            'for type in A AAAA MX NS TXT CNAME SOA; do
                 echo "=== $type Records ==="
                 dig +short "$SCAN_DOMAIN" "$type" 2>/dev/null
                 echo
             done' \
            "$TIMEOUT_SHORT" "$OUTDIR/osint/dns_enum.txt"

        [ "${#_subs[@]}" -gt 0 ] && run_scan_group "Subdomain enumeration" "${_subs[@]}"

        execute_scan "Subdomain Consolidation" \
            'cat "$OUTDIR"/osint/subdomains_*.txt 2>/dev/null | grep -E "^[A-Za-z0-9_.-]+$" | sort -u > "$OUTDIR/osint/all_subdomains.txt"
             echo "Total unique subdomains: $(wc -l < "$OUTDIR/osint/all_subdomains.txt")"
             echo "=== Top 20 Subdomains ==="
             head -20 "$OUTDIR/osint/all_subdomains.txt"' \
            "$TIMEOUT_SHORT" "$OUTDIR/osint/subdomain_summary.txt"

        execute_scan "Certificate Transparency" \
            'curl -m 30 -sf --retry 2 --retry-delay 3 "https://crt.sh/?q=%25.$SCAN_DOMAIN&output=json" 2>/dev/null \
                | grep -oP "\"name_value\":\"\\K[^\"]+" | sed "s/\\*\\.//g; s/\\\\n/\\n/g" | sort -u | head -300 | grep . \
                || { echo "Certificate transparency lookup failed"; exit 1; }' \
            "$TIMEOUT_MEDIUM" "$OUTDIR/osint/crt_sh.txt"

        execute_scan "Google Dork Generation" \
            'cat << DORKS_END
=== GOOGLE DORKS FOR $SCAN_DOMAIN ===

--- Document Discovery ---
site:$SCAN_DOMAIN filetype:pdf
site:$SCAN_DOMAIN filetype:doc OR filetype:docx
site:$SCAN_DOMAIN filetype:xls OR filetype:xlsx
site:$SCAN_DOMAIN filetype:ppt OR filetype:pptx
site:$SCAN_DOMAIN filetype:txt
site:$SCAN_DOMAIN filetype:csv
site:$SCAN_DOMAIN filetype:xml
site:$SCAN_DOMAIN filetype:json

--- Admin Panels & Login Pages ---
site:$SCAN_DOMAIN inurl:admin
site:$SCAN_DOMAIN inurl:administrator
site:$SCAN_DOMAIN inurl:login
site:$SCAN_DOMAIN inurl:signin
site:$SCAN_DOMAIN inurl:auth
site:$SCAN_DOMAIN inurl:dashboard
site:$SCAN_DOMAIN inurl:panel
site:$SCAN_DOMAIN inurl:cpanel
site:$SCAN_DOMAIN inurl:controlpanel
site:$SCAN_DOMAIN inurl:adminpanel

--- Configuration & Sensitive Files ---
site:$SCAN_DOMAIN inurl:config
site:$SCAN_DOMAIN inurl:backup
site:$SCAN_DOMAIN inurl:database
site:$SCAN_DOMAIN inurl:db
site:$SCAN_DOMAIN inurl:sql
site:$SCAN_DOMAIN filetype:sql
site:$SCAN_DOMAIN filetype:env
site:$SCAN_DOMAIN filetype:log
site:$SCAN_DOMAIN filetype:bak
site:$SCAN_DOMAIN inurl:conf
site:$SCAN_DOMAIN ext:cfg

--- Directory Listings ---
site:$SCAN_DOMAIN intitle:"index of"
site:$SCAN_DOMAIN intitle:"directory listing"
site:$SCAN_DOMAIN intitle:"parent directory"

--- Error Pages & Debug Info ---
site:$SCAN_DOMAIN intext:"error"
site:$SCAN_DOMAIN intext:"warning"
site:$SCAN_DOMAIN intext:"debug"
site:$SCAN_DOMAIN intext:"stack trace"
site:$SCAN_DOMAIN intext:"fatal error"

--- API & Development ---
site:$SCAN_DOMAIN inurl:api
site:$SCAN_DOMAIN inurl:v1
site:$SCAN_DOMAIN inurl:v2
site:$SCAN_DOMAIN inurl:rest
site:$SCAN_DOMAIN inurl:graphql
site:$SCAN_DOMAIN inurl:swagger

--- Credentials & Secrets ---
site:$SCAN_DOMAIN intext:password
site:$SCAN_DOMAIN intext:username
site:$SCAN_DOMAIN intext:api_key
site:$SCAN_DOMAIN intext:secret
site:$SCAN_DOMAIN intext:token

--- Source Code Leaks ---
site:$SCAN_DOMAIN inurl:.git
site:$SCAN_DOMAIN inurl:.svn
site:$SCAN_DOMAIN inurl:.env

--- Cloud Storage ---
site:*.s3.amazonaws.com "$SCAN_DOMAIN"
site:*.blob.core.windows.net "$SCAN_DOMAIN"
DORKS_END' \
            "$TIMEOUT_VERY_SHORT" "$OUTDIR/osint/google_dorks.txt"

        execute_scan "Wayback Machine URLs" \
            'echo "=== Wayback Machine Historical URLs ==="
             curl -m 45 -sf "https://web.archive.org/cdx/search/cdx?url=*.$SCAN_DOMAIN/*&output=text&fl=original&collapse=urlkey&limit=200" 2>/dev/null \
                || { echo "Wayback Machine lookup failed"; exit 1; }' \
            60 "$OUTDIR/osint/wayback_urls.txt"
    fi

    if [ "$is_host" = 1 ]; then
        run_scan_group "IP intelligence" _osint_reverse_dns _osint_geolocation
    fi

    # Optional key-gated enrichment. Missing keys skip cleanly.
    run_osint_enrichers "$SCAN_TARGET" "$SCAN_DOMAIN"

    # Discovered names often belong to third parties: keep them apart.
    scope_filter_subdomains

    echo -e "${GREEN}[COMPLETE]${NC} OSINT phase completed"
}

# --- Independent passive lookups (used by run_scan_group) --------------------
_osint_subfinder() {
    execute_scan "Subfinder" \
        'subfinder -d "$SCAN_DOMAIN" -all -silent -t 50 -timeout 5 2>/dev/null | head -500' \
        "$TIMEOUT_MEDIUM" "$OUTDIR/osint/subdomains_subfinder.txt"
}

_osint_assetfinder() {
    execute_scan "Assetfinder" \
        'assetfinder --subs-only "$SCAN_DOMAIN" 2>/dev/null | head -500' \
        "$TIMEOUT_MEDIUM" "$OUTDIR/osint/subdomains_assetfinder.txt"
}

_osint_findomain() {
    execute_scan "Findomain" \
        'findomain -t "$SCAN_DOMAIN" -q 2>/dev/null | head -500' \
        "$TIMEOUT_MEDIUM" "$OUTDIR/osint/subdomains_findomain.txt"
}

_osint_reverse_dns() {
    execute_scan "Reverse DNS Lookup" \
        'ip="$SCAN_TARGET"
         case "$ip" in *[!0-9.]*) case "$ip" in *:*) ;; *) ip=$(dig +short "$ip" A | grep -m1 -E "^[0-9.]+$") ;; esac ;; esac
         [ -n "$ip" ] && dig +short -x "$ip" 2>/dev/null | grep . || echo "No PTR record found"' \
        "$TIMEOUT_SHORT" "$OUTDIR/osint/reverse_dns.txt"
}

_osint_geolocation() {
    execute_scan "IP Geolocation" \
        'ip="$SCAN_TARGET"
         case "$ip" in *[!0-9.]*) case "$ip" in *:*) ;; *) ip=$(dig +short "$ip" A | grep -m1 -E "^[0-9.]+$") ;; esac ;; esac
         [ -n "$ip" ] && curl -m 10 -sf "https://ipinfo.io/$ip/json" 2>/dev/null || { echo "Geolocation lookup failed"; exit 1; }' \
        "$TIMEOUT_VERY_SHORT" "$OUTDIR/osint/geolocation.txt"
}

# scan_api_get [URL] : GET with a curl config on stdin; prints the body. "No data
# for this target" (404) is an answer; a refused key or an error is a failure.
# Exported: it runs inside the `bash -c` of execute_scan.
scan_api_get() {
    local reply code
    reply="$(curl -m 20 -s -w '\n%{http_code}' --config - "$@" 2>/dev/null)" || true
    code="${reply##*$'\n'}"
    case "$code" in
        200) printf '%s\n' "${reply%$'\n'*}" ;;
        404) echo "No information for this target" ;;
        401|403) echo "API key refused (HTTP $code)"; return 1 ;;
        429) echo "API quota or rate limit reached (HTTP 429)"; return 1 ;;
        *) echo "Request failed (HTTP ${code:-000})"; return 1 ;;
    esac
}
export -f scan_api_get

# --- Key-gated OSINT enrichers ----------------------------------------------
# Each is enabled only if its API key is present. SCAN_KEY is set for that one
# step only, and handed to curl through a config read from stdin.
run_osint_enrichers() {
    local target="$1" domain="$2" key is_ip=0
    _is_ipv4 "$target" && is_ip=1

    # Shodan InternetDB — keyless, passive (CVEs/ports/tags for an IP).
    if [ "$is_ip" = 1 ]; then
        execute_scan "Shodan InternetDB (passive)" \
            'scan_api_get "https://internetdb.shodan.io/$SCAN_TARGET" </dev/null' \
            "$TIMEOUT_SHORT" "$OUTDIR/osint/shodan_internetdb.txt"
    fi

    key="$(get_key SHODAN_API_KEY)"
    if [ "$is_ip" = 1 ] && [ -n "$key" ]; then
        SCAN_KEY="$key" execute_scan "Shodan Host (API)" \
            'printf "url = \"https://api.shodan.io/shodan/host/%s?key=%s\"\n" "$SCAN_TARGET" "$SCAN_KEY" \
                | scan_api_get' \
            "$TIMEOUT_SHORT" "$OUTDIR/osint/shodan_host.txt"
    elif [ "$is_ip" = 1 ]; then
        echo -e "${YELLOW}[SKIP]${NC} Shodan API (no key) — run: security config set SHODAN_API_KEY"
    fi

    # Censys Platform API. (The legacy search.censys.io API closed on 2026-09-30.)
    key="$(get_key CENSYS_API_TOKEN)"
    if [ "$is_ip" = 1 ] && [ -n "$key" ]; then
        SCAN_KEY="$key" SCAN_ORG="$(get_key CENSYS_ORG_ID)" execute_scan "Censys Host (API)" \
            '{ printf "header = \"Authorization: Bearer %s\"\n" "$SCAN_KEY"
               [ -z "$SCAN_ORG" ] || printf "header = \"X-Organization-ID: %s\"\n" "$SCAN_ORG"
             } | scan_api_get "https://api.platform.censys.io/v3/global/asset/host/$SCAN_TARGET"' \
            "$TIMEOUT_SHORT" "$OUTDIR/osint/censys_host.txt"
    elif [ "$is_ip" = 1 ]; then
        echo -e "${YELLOW}[SKIP]${NC} Censys (no token) — run: security config set CENSYS_API_TOKEN"
    fi

    # hunter.io — emails for a domain (appended to emails.txt for the parser).
    key="$(get_key HUNTER_API_KEY)"
    if [ -n "$domain" ] && [ -n "$key" ]; then
        SCAN_KEY="$key" execute_scan "hunter.io Emails (API)" \
            'body=$(printf "url = \"https://api.hunter.io/v2/domain-search?domain=%s&api_key=%s\"\n" "$SCAN_DOMAIN" "$SCAN_KEY" \
                | scan_api_get) || { echo "$body"; exit 1; }
             printf "%s\n" "$body" | grep -oE "[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}" | sort -u | tee -a "$OUTDIR/osint/emails.txt"
             exit 0' \
            "$TIMEOUT_SHORT" "$OUTDIR/osint/hunter_emails.txt"
    elif [ -n "$domain" ]; then
        echo -e "${YELLOW}[SKIP]${NC} hunter.io emails (no key) — run: security config set HUNTER_API_KEY"
    fi

    # VirusTotal — passive subdomains (appended to all_subdomains.txt).
    key="$(get_key VIRUSTOTAL_API_KEY)"
    if [ -n "$domain" ] && [ -n "$key" ]; then
        SCAN_KEY="$key" execute_scan "VirusTotal Subdomains (API)" \
            'body=$(printf "header = \"x-apikey: %s\"\n" "$SCAN_KEY" \
                | scan_api_get "https://www.virustotal.com/api/v3/domains/$SCAN_DOMAIN/subdomains?limit=40") || { echo "$body"; exit 1; }
             printf "%s\n" "$body" | grep -oE "\"id\"[[:space:]]*:[[:space:]]*\"[^\"]+\"" | cut -d"\"" -f4 | sort -u | tee -a "$OUTDIR/osint/all_subdomains.txt"
             exit 0' \
            "$TIMEOUT_SHORT" "$OUTDIR/osint/virustotal_subdomains.txt"
    fi

    # SecurityTrails — subdomains (appended to all_subdomains.txt).
    key="$(get_key SECURITYTRAILS_API_KEY)"
    if [ -n "$domain" ] && [ -n "$key" ]; then
        SCAN_KEY="$key" execute_scan "SecurityTrails Subdomains (API)" \
            'body=$(printf "header = \"APIKEY: %s\"\n" "$SCAN_KEY" \
                | scan_api_get "https://api.securitytrails.com/v1/domain/$SCAN_DOMAIN/subdomains?children_only=false") || { echo "$body"; exit 1; }
             printf "%s\n" "$body" | tr -d "\n" | grep -oE "\"subdomains\"[^]]*" | cut -d"[" -f2 | grep -oE "[a-zA-Z0-9_.-]+" \
                | sed "s/\$/.$SCAN_DOMAIN/" | sort -u | tee -a "$OUTDIR/osint/all_subdomains.txt"
             exit 0' \
            "$TIMEOUT_SHORT" "$OUTDIR/osint/securitytrails_subdomains.txt"
    fi
}
