#!/usr/bin/env bash
# Input validation in the main script: what must pass, what must be refused.
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tests/helpers.sh
source "$DIR/helpers.sh"
# shellcheck source=security
source "$DIR/../security" >/dev/null 2>&1
set +e

echo "validation:"
check() {  # check <yes|no> <function> <value>
    local got=no
    "$2" "$3" && got=yes
    assert_eq "$1" "$got" "$2 [$3]"
}

for ok in "http://a.com" "https://a.com:8443/x?y=1&z=%20" "http://10.0.0.1/" "http://localhost" \
          "http://[::1]:80/" "https://a.com/p;v=1/(x)" "http://a.com?x=1"; do
    check yes validate_url "$ok"
done
for bad in "http://a.com/';id;'" 'http://a.com/$(id)' 'http://a.com/`id`' 'http://a.com/"x' "http://a.com/a b" \
           "http://good.com@evil.com/" "ftp://a.com" "http://-a.com" $'http://a.com/\nid' ""; do
    check no validate_url "$bad"
done
check yes validate_ip "10.0.0.0/24"
check no  validate_ip "10.0.0.0/33"
check no  validate_ip "999.0.0.0/8"
check yes validate_domain "example.com"
check yes validate_domain "xn--e1afmkfd.xn--p1ai"
check no  validate_domain "example.com;id"
check no  validate_domain "10.0.0.1"

tmp="$(mktemp -d)"
mkdir "$tmp/empty" "$tmp/full"; touch "$tmp/full/f"; ln -s "$tmp/full" "$tmp/link"
check yes validate_output_dir "$tmp/new"
check yes validate_output_dir "$tmp/empty"
for bad in "$tmp/full" "$tmp/link" "/etc" "/" "" "-rf"; do check no validate_output_dir "$bad"; done
rm -rf "$tmp"

finish
