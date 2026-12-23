#!/usr/bin/env bash
# Installer: checksums are current, and a tampered download is refused.
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$DIR/.." && pwd)"
# shellcheck source=tests/helpers.sh
source "$DIR/helpers.sh"

echo "install:"
bash "$ROOT/scripts/update-checksums.sh" --check >/dev/null 2>&1; assert_eq 0 $? "checksums are up to date"

T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
mkdir -p "$T/standalone" "$T/release" "$T/dest" "$T/bin"
cp "$ROOT/install.sh" "$T/standalone/"
( cd "$ROOT" && cp -r security html_generator.py lib report SHA256SUMS "$T/release/" )

# Fake curl: serve the "main" ref from $T/release, 404 for the tag.
cat > "$T/bin/curl" <<'FAKE'
#!/bin/bash
for arg in "$@"; do case "$arg" in https://*) url="$arg" ;; esac; out="$arg"; done
case "$url" in */security-scanner/main/*) cp "$RELEASE/${url#*/security-scanner/main/}" "$out" ;; *) exit 22 ;; esac
FAKE
chmod +x "$T/bin/curl"

install_it() {
    rm -rf "$T/dest"; mkdir "$T/dest"
    ( export RELEASE="$T/release" INSTALL_DIR="$T/dest" PATH="$T/bin:$PATH"
      # shellcheck source=/dev/null
      source "$1"; install_scanner ) >/dev/null 2>&1
}
installed() { [ -x "$T/dest/security" ] && [ -f "$T/dest/lib/scope.py" ] && [ -f "$T/dest/report/diff.py" ] && echo yes || echo no; }

install_it "$ROOT/install.sh";            assert_eq yes "$(installed)" "installs from a clone"
assert_eq yes "$([ -f "$ROOT/security" ] && echo yes || echo no)" "the clone is left intact"
install_it "$T/standalone/install.sh";    assert_eq yes "$(installed)" "installs a verified download"
bash "$T/dest/security" --version >/dev/null 2>&1; assert_eq 0 $? "the installed copy runs"

echo '# evil' >> "$T/release/lib/web.sh"
install_it "$T/standalone/install.sh";    assert_eq no "$(installed)" "refuses a tampered file"
( cd "$T/release" && sha256sum security lib/web.sh > SHA256SUMS )
install_it "$T/standalone/install.sh";    assert_eq no "$(installed)" "refuses a tampered manifest"

finish
