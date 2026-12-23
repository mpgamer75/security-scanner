#!/usr/bin/env bash
# Unit tests for lib/evasion.sh (nmap + web evasion flag builders).
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tests/helpers.sh
source "$DIR/helpers.sh"
# shellcheck source=lib/evasion.sh
source "$DIR/../lib/evasion.sh"
# shellcheck source=lib/targeting.sh
source "$DIR/../lib/targeting.sh"

echo "evasion:"

# nmap evasion profiles
assert_eq ""             "$(nmap_evasion_flags none)"            "ev-none"
assert_contains "$(nmap_evasion_flags low)"  "--source-port 53" "ev-low-sp"
assert_contains "$(nmap_evasion_flags med)"  "-f"               "ev-med-frag"
assert_contains "$(nmap_evasion_flags med)"  "--data-length"    "ev-med-dl"

HIGH="$(nmap_evasion_flags high)"
assert_not_contains "$HIGH" "-D "                    "ev-high-no-decoys"
assert_contains     "$HIGH" "--source-port 53"       "ev-high-sourceport"
assert_contains     "$HIGH" "--scan-delay"           "ev-high-delay"
assert_contains     "$HIGH" "--max-rate"             "ev-high-maxrate"
assert_not_contains "$HIGH" "--defeat-rst-ratelimit" "ev-high-not-loud"
assert_not_contains "$HIGH" "-T4"                    "ev-high-not-fast"

# timing per mode
assert_contains "$(nmap_timing_flags stealth)" "-T" "tim-stealth"
assert_eq "-T4" "$(nmap_timing_flags standard)"     "tim-standard"
assert_eq "-T5" "$(nmap_timing_flags aggressive)"   "tim-aggressive"
assert_eq "-T5" "$(nmap_timing_flags quick)"        "tim-quick"

# mode -> evasion mapping (stealth means REAL evasion now)
assert_eq high "$(mode_to_evasion stealth)"    "mte-stealth"
assert_eq none "$(mode_to_evasion aggressive)" "mte-aggressive"
assert_eq low  "$(mode_to_evasion standard)"   "mte-standard"

# WAF-aware web evasion
assert_eq high "$(waf_evasion_profile 'Cloudflare (Cloudflare Inc.)')" "waf-detected"
assert_eq low  "$(waf_evasion_profile '')"                             "waf-empty"
assert_eq low  "$(waf_evasion_profile 'No WAF detected')"              "waf-none"

# web tool evasion flags
assert_eq ""   "$(gobuster_evasion_flags none)"                    "gob-none"
assert_contains "$(gobuster_evasion_flags high)" "--delay"         "gob-delay"
assert_contains "$(gobuster_evasion_flags high)" "--random-agent"  "gob-ua"
assert_contains "$(nuclei_evasion_flags high)"   "-rate-limit"     "nuc-rl"

# nuclei has no -jitter option: passing it made every WAF-aware scan fail
assert_not_contains "$(nuclei_evasion_flags high)" "-jitter"       "nuc-no-jitter"

# without raw sockets nmap aborts on packet-level tricks
UNPRIV="$(nmap_evasion_flags high 0)"
for flag in "--mtu" "--source-port" "--data-length"; do
    assert_not_contains "$UNPRIV" "$flag" "ev-unpriv-no$flag"
done
assert_contains "$UNPRIV" "--max-rate" "ev-unpriv-rate"

# decoys: explicit addresses only, never random third parties
DECOYS="192.0.2.5,ME"
assert_contains "$(nmap_evasion_flags low)" "-D 192.0.2.5,ME" "decoys-explicit"
DECOYS=""
validate_decoys "192.0.2.5,ME" && ok=yes || ok=no;  assert_eq yes "$ok" "decoys-valid"
for bad in "RND:8" "RND" "example.com" "" "1.2.3.4 --script=x"; do
    validate_decoys "$bad" && ok=yes || ok=no;      assert_eq no "$ok" "decoys-refused [$bad]"
done

finish
