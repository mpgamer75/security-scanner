#!/usr/bin/env bash
# End-to-end runs of the real script against fake tools placed first on PATH.
# Every fake logs its arguments, so we can assert on what would have been sent.
set -u
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$DIR/.." && pwd)"
# shellcheck source=tests/helpers.sh
source "$DIR/helpers.sh"

echo "e2e:"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/home/.local/share/wordlists/dirb" "$T/cfg"
echo admin > "$T/home/.local/share/wordlists/dirb/common.txt"
echo admin > "$T/home/.local/share/wordlists/dirb/big.txt"
export CALLS="$T/calls" STDINS="$T/stdins"

for tool in nmap masscan rustscan gobuster nuclei nikto whatweb wafw00f sslscan openssl whois dig nc \
            smbclient enum4linux curl subfinder assetfinder findomain sudo hydra sqlmap; do
    cat > "$T/bin/$tool" <<'FAKE'
#!/bin/bash
name="$(basename "$0")"
printf '%s %s\n' "$name" "$*" >> "$CALLS"
case "$name" in
    sudo) [ "$1" = -n ] && shift; [ "$1" = true ] && exit 0; exec "$@" ;;
    nikto) echo "+ 1 host(s) tested" ;;
    nmap) [ -n "${NMAP_FAIL:-}" ] && { echo "QUITTING!"; exit 1; }
          [ -n "${NMAP_SLEEP:-}" ] && exec -a nmap-e2e-sleep sleep "$NMAP_SLEEP"
          printf 'Nmap scan report for %s\nPORT STATE SERVICE\n80/tcp open http\n445/tcp open microsoft-ds\n' "${@: -1}" ;;
    curl) case "$*" in *--config*) cat >> "$STDINS" ;; esac
          printf '{}'; case "$*" in *http_code*) printf '\n%s' "${API_CODE:-200}" ;; esac ;;
    wafw00f) echo "The site https://x is behind Cloudflare (Cloudflare Inc.) WAF." ;;
    nuclei) echo "[CVE-2021-44228] [http] [critical] https://10.0.0.5/" ;;
    subfinder) printf 'www.example.com\nvendor.other.net\n' ;;
    *) echo "$name output" ;;
esac
FAKE
    chmod +x "$T/bin/$tool"
done

cat > "$T/scope.txt" <<'S'
engagement: TEST-1
authorized-by: Test Owner
10.0.0.0/24
example.com
*.example.com
!10.0.0.66
S

# run <args...> : run the scanner non-interactively; sets OUT and RC.
run() {
    : > "$CALLS"; : > "$STDINS"
    OUT="$(cd "$T" && HOME="$T/home" PATH="$T/bin:$PATH" SECURITY_SCANNER_CONFIG_DIR="$T/cfg" \
        SHODAN_API_KEY="${KEY:-}" API_CODE="${API_CODE:-200}" NO_COLOR=1 timeout 120 bash "$ROOT/security" "$@" </dev/null 2>&1)"
    RC=$?
}
calls() { cat "$CALLS"; }

# --- the authorization gate: nothing may be sent when it refuses --------------
refused() {
    assert_eq 1 "$RC" "$1: exit code"
    assert_eq "" "$(calls)" "$1: no tool was started"
}
run -y -t 10.0.0.5;                                              refused "no scope"
run -y --scope "$T/nope" -t 10.0.0.5;                            refused "missing scope file"
run -y --scope "$T/scope.txt" -t 10.9.9.9;                       refused "out-of-scope IP"
run -y --scope "$T/scope.txt" -t 10.0.0.66;                      refused "excluded IP"
run -y --scope "$T/scope.txt" -t 10.0.0.0/16;                    refused "range wider than scope"
run -y --scope "$T/scope.txt" -t 10.0.0.5 -u http://10.9.9.9/;   refused "out-of-scope URL"
run -y --scope "$T/scope.txt" -t 10.0.0.5 -d other.net;          refused "out-of-scope domain"
run -y --scope "$T/scope.txt" --engagement-id X-9 -t 10.0.0.5;   refused "engagement mismatch"
run -y --scope "$T/scope.txt" -t 10.0.0.5 -u "http://10.0.0.5/';touch $T/pwned;'"; refused "injection via URL"
run -y --scope "$T/scope.txt" -t 10.0.0.5 -d "example.com';id;'"; refused "injection via domain"
run -y --scope "$T/scope.txt" -t 10.0.0.5 --max-parallel x;      refused "bad --max-parallel"
run -y --scope "$T/scope.txt" -t 10.0.0.5 --decoys RND:5;        refused "random decoys"
run -y --scope "$T/scope.txt" -t 10.0.0.5 -o /etc;               refused "output over an existing dir"
run -y --scope;                                                  refused "option without value"
run -y --scope "$T/scope.txt" -t 10.0.0.5 -p netwrk;             refused "unknown phase"
run -q -a -y --scope "$T/scope.txt" -t 10.0.0.5;                 refused "conflicting modes"

closed="$(date -d '+2 hours' +%H:%M)-$(date -d '+3 hours' +%H:%M)"
{ echo "window: $closed"; cat "$T/scope.txt"; } > "$T/closed.txt"
run -y --scope "$T/closed.txt" -t 10.0.0.5;                      refused "outside the window"

# --- policy: no mode ever sends brute-force / DoS / exploit checks ------------
for mode in -y -q -s -a; do
    run "$mode" --scope "$T/scope.txt" -t 10.0.0.5 -u https://10.0.0.5/ -p network,web -o "$T/out$mode"
    C="$(calls)"
    assert_eq 0 "$RC" "mode $mode: completes"
    for bad in "unsafe=1" "ssh-*" "ssh-brute" "ms08-067" "cve2009-3103" "smb-enum" " -D " "hydra" "sqlmap" "-jitter"; do
        assert_not_contains "$C" "$bad" "mode $mode: no $bad"
    done
    assert_eq "" "$(grep -- '--script' "$CALLS" | grep -E '\*|vuln and' | grep -v 'not (brute or dos or exploit or intrusive)')" \
        "mode $mode: every NSE pattern is filtered"
    assert_contains "$C" "-exclude-tags dos,bruteforce,brute-force,intrusive" "mode $mode: nuclei tags excluded"
    assert_contains "$C" "-follow-host-redirects" "mode $mode: nuclei stays on the host"
    [ "$mode" = -q ] || assert_contains "$C" "-Tuning x60" "mode $mode: nikto DoS tests excluded"
done

run -y --scope "$T/scope.txt" -t 10.0.0.5 -p network --allow-intrusive -o "$T/intr"
assert_contains     "$(calls)" "smb-enum-shares"               "allow-intrusive adds SMB enumeration"
assert_contains     "$(calls)" "not (brute or dos or exploit)" "allow-intrusive still bans brute/dos/exploit"

# --- exclusions and rate cap reach the tools ----------------------------------
{ echo "max-rate: 50"; cat "$T/scope.txt"; } > "$T/slow.txt"
run -a --scope "$T/slow.txt" -t 10.0.0.0/24 -p network -o "$T/range"
NOEXCL="$(grep -E '^(nmap|masscan) ' "$CALLS" | grep -v -- '--exclude 10.0.0.66/32')"
assert_eq "" "$NOEXCL" "every nmap/masscan call carries the exclusion"
assert_eq "" "$(grep '^nmap ' "$CALLS" | grep -v -- '--max-rate 50')" "every nmap call carries the rate cap"
assert_not_contains "$(calls)" "--min-rate" "rate cap removes --min-rate"
assert_contains "$(calls)" "--rate=50" "masscan is capped"
run -a --scope "$T/slow.txt" -t 10.0.0.5 -u https://10.0.0.5/ -p web -o "$T/slowweb"
assert_eq "" "$(grep '^nmap ' "$CALLS" | grep -v -- '--max-rate 50')" "web-phase nmap calls carry the rate cap"
assert_contains "$(calls)" "-t 1 --delay 20ms" "gobuster is capped"

# --- API keys stay off command lines and out of the audit log -----------------
KEY=S3cretKey run -y --scope "$T/scope.txt" -t 10.0.0.5 -p osint -o "$T/keys"
assert_not_contains "$(calls)" "S3cretKey" "API key is not in any argument list"
assert_contains "$(cat "$STDINS")" "key=S3cretKey" "API key reaches curl on stdin"
assert_eq "" "$(grep -rl S3cretKey "$T/keys")" "API key is written nowhere in the results"
assert_not_contains "$(calls)" "http://" "OSINT lookups use HTTPS only"

KEY=S3cretKey API_CODE=401 run -y --scope "$T/scope.txt" -t 10.0.0.5 -p osint -o "$T/badkey"
assert_contains "$(cat "$T/badkey/reports/summary_report.txt")" "Shodan Host (API): failed" "a refused key is reported"
assert_contains "$(cat "$T/badkey/osint/shodan_host.txt")" "API key refused" "... and explained"
KEY=S3cretKey API_CODE=404 run -y --scope "$T/scope.txt" -t 10.0.0.5 -p osint -o "$T/nodata"
assert_not_contains "$(cat "$T/nodata/reports/summary_report.txt")" "Shodan Host" "no data (404) is not a failure"

# --- subdomains outside the scope are set apart -------------------------------
run -y --scope "$T/scope.txt" -t 10.0.0.5 -d example.com -p osint -o "$T/subs"
assert_eq "www.example.com" "$(cat "$T/subs/osint/all_subdomains.txt")" "in-scope subdomains kept"
assert_eq "vendor.other.net" "$(cat "$T/subs/osint/out_of_scope_subdomains.txt")" "others set apart"
assert_contains "$(cat "$T/subs/osint/google_dorks.txt")" "site:example.com filetype:pdf" "dorks are generated"
assert_not_contains "$(cat "$T/subs/osint/google_dorks.txt")" "cat:" "dorks have no cat error"

# --- full run: reports, exports, audit trail ----------------------------------
run -y --scope "$T/scope.txt" -t 10.0.0.5 -o "$T/full"
assert_eq 0 "$RC" "full run completes"
assert_contains "$(calls)" "nuclei -u http://10.0.0.5 " "auto-detected URL is clean"
for f in assessment.html findings.json findings.sarif defectdojo.json scope.txt audit.jsonl MANIFEST.sha256; do
    assert_eq yes "$([ -s "$T/full/reports/$f" ] && echo yes || echo no)" "report $f exists"
done
assert_contains "$(cat "$T/full/reports/assessment.html")" "TEST-1" "engagement is in the report"
assert_contains "$(cat "$T/full/guidance/vulnerability_assessment.txt")" "Target: 10.0.0.5" "guidance is generated"
assert_eq 700 "$(stat -c %a "$T/full")" "results are private to the user"
run verify "$T/full";                       assert_eq 0 "$RC" "verify accepts an intact run"
run -y --resume "$T/full" --scope "$T/scope.txt" -t 10.0.0.5
assert_eq 0 "$RC" "resume completes"
run verify "$T/full";                       assert_eq 0 "$RC" "verify accepts a resumed run"
run -y --resume "$T/full" --scope "$T/scope.txt" -t 10.0.0.6; refused "resume with another target"
run -q -y --resume "$T/full" --scope "$T/scope.txt" -t 10.0.0.5; refused "resume with another mode"
assert_not_contains "$(cat "$T/full/reports/summary_report.txt")" "INCOMPLETE" "no coverage warning when all went well"
run diff "$T/out-y" "$T/full";              assert_contains "$OUT" "still open" "diff compares two runs"
echo tampered >> "$T/full/network/nmap_ports.txt"
run verify "$T/full";                       assert_eq 1 "$RC" "verify detects a modified file"

# --- a broken tool is never reported as "nothing found" ------------------------
export NMAP_FAIL=1; run -y --scope "$T/scope.txt" -t 10.0.0.5 -p network -o "$T/broken"; unset NMAP_FAIL
assert_contains "$OUT" "FAILED (exit 1)" "terminal shows the failure"
for f in summary_report.txt assessment.md assessment.html; do
    assert_contains "$(tr '[:upper:]' '[:lower:]' < "$T/broken/reports/$f")" "incomplete coverage" "$f warns about gaps"
done
run -y --resume "$T/broken" --scope "$T/scope.txt" -t 10.0.0.5 -p network
assert_contains "$(calls)" "nmap " "resume re-runs failed steps"
assert_not_contains "$(cat "$T/broken/reports/summary_report.txt")" "INCOMPLETE" "the warning clears once they succeed"

# --- Ctrl+C stops the tools and still seals the run, even if our reader died ---
: > "$CALLS"
mkfifo "$T/pipe"; cat "$T/pipe" >/dev/null & reader=$!
( cd "$T" && HOME="$T/home" PATH="$T/bin:$PATH" SECURITY_SCANNER_CONFIG_DIR="$T/cfg" NMAP_SLEEP=300 \
    exec bash "$ROOT/security" -y --scope "$T/scope.txt" -t 10.0.0.5 -u http://10.0.0.5/ -p web -o "$T/int" ) >"$T/pipe" 2>/dev/null </dev/null &
pid=$!
for _ in $(seq 100); do pgrep -f nmap-e2e-sleep >/dev/null && break; sleep 0.1; done
assert_eq yes "$(pgrep -f nmap-e2e-sleep >/dev/null && echo yes || echo no)" "scan is running"
kill "$reader"
kill -TERM "$pid"
wait "$pid" 2>/dev/null
assert_eq 130 "$?" "interrupt exits with 130"
assert_eq no "$(pgrep -f nmap-e2e-sleep >/dev/null && echo yes || echo no)" "no tool survives an interrupt"
run verify "$T/int";                        assert_eq 0 "$RC" "an interrupted run is still sealed"
pkill -f nmap-e2e-sleep

finish
