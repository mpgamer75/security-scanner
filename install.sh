#!/bin/bash
# =============================================================================
# Security Scanner installer.
#
# From a clone, it installs that clone. Run on its own, it downloads the release
# below and checks every file against SHA256SUMS, whose own hash is pinned here:
# trusting this script is enough to trust what it installs.
# Maintainers: run scripts/update-checksums.sh after changing any shipped file.
# =============================================================================

SCANNER_REF="${SCANNER_REF:-v2.5.1}"
SUMS_SHA256="32f9f2e59460f3486b20a9f1092259c977066158bbc9d14e298f94ec650c53af"
REPO_RAW="https://raw.githubusercontent.com/mpgamer75/security-scanner"

# Pinned third-party versions. Go checks modules against its checksum database.
SUBFINDER_VERSION="v2.17.0"
NUCLEI_VERSION="v3.11.1"
ASSETFINDER_VERSION="v0.1.1"
RUSTSCAN_VERSION="2.4.1"
WAFW00F_VERSION="2.4.2"
WORDLISTS_BASE="https://raw.githubusercontent.com/danielmiessler/SecLists/2024.4/Discovery/Web-Content"
COMMON_SHA256="b1eea4996827701a1ba2e013e7fbda223c64f90a23f54c437a8db00ab1db62b8"
BIG_SHA256="bc0e8d7c752a4d5879cc7abe62a6875cf7283262ee21756d37e9cfe028f3ef60"

# fetch_verified <url> <sha256> <output> : download, keep only if the hash matches.
fetch_verified() {
    curl -fsSL --proto '=https' --connect-timeout 10 --max-time 120 "$1" -o "$3" || return 1
    if ! echo "$2  $3" | sha256sum --check --status; then
        echo -e "${RED}[ERROR]${NC} Checksum mismatch: $1" >&2
        rm -f "$3"
        return 1
    fi
}

# Terminal color codes
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
WHITE='\033[1;37m'
NC='\033[0m'

display_install_banner() {
    clear
    echo -e "${RED}"
    cat << "EOF"
    ███████╗███████╗ ██████╗██╗   ██╗██████╗ ██╗████████╗██╗   ██╗
    ██╔════╝██╔════╝██╔════╝██║   ██║██╔══██╗██║╚══██╔══╝╚██╗ ██╔╝
    ███████╗█████╗  ██║     ██║   ██║██████╔╝██║   ██║    ╚████╔╝ 
    ╚════██║██╔══╝  ██║     ██║   ██║██╔══██╗██║   ██║     ╚██╔╝  
    ███████║███████╗╚██████╗╚██████╔╝██║  ██║██║   ██║      ██║   
    ╚══════╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚═╝   ╚═╝      ╚═╝   
                                                                   
    ███████╗ ██████╗ █████╗ ███╗   ██╗███╗   ██╗███████╗██████╗ 
    ██╔════╝██╔════╝██╔══██╗████╗  ██║████╗  ██║██╔════╝██╔══██╗
    ███████╗██║     ███████║██╔██╗ ██║██╔██╗ ██║█████╗  ██████╔╝
    ╚════██║██║     ██╔══██║██║╚██╗██║██║╚██╗██║██╔══╝  ██╔══██╗
    ███████║╚██████╗██║  ██║██║ ╚████║██║ ╚████║███████╗██║  ██║
    ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝
EOF
    echo -e "${NC}"
    echo "================================================================"
    echo -e "${WHITE}                      INSTALLATION SCRIPT${NC}"
    echo -e "${CYAN}                         Version 2.5.1${NC}"
    echo "================================================================"
    echo
}

check_system() {
    echo -e "${CYAN}[INFO]${NC} Checking system compatibility..."
    
    if ! command -v curl &> /dev/null; then
        echo -e "${RED}[ERROR]${NC} curl is required but not installed."
        exit 1
    fi
    
    if ! command -v apt &> /dev/null && ! command -v yum &> /dev/null && ! command -v pacman &> /dev/null; then
        echo -e "${RED}[ERROR]${NC} Unsupported package manager. This script supports apt, yum, and pacman."
        exit 1
    fi
    
    if [[ $EUID -eq 0 ]]; then
        echo -e "${YELLOW}[WARNING]${NC} Running as root. Some tools may not work correctly."
    fi
    
    echo -e "${GREEN}[OK]${NC} System compatibility verified"
}

install_tools() {
    echo -e "${CYAN}[INFO]${NC} Checking required tools..."
    
    # Full list of tools used by the scanner
    local tools=(nmap masscan gobuster whois nikto whatweb dig openssl curl wget git python3-pip nc netcat enum4linux smbclient sslscan)
    local missing=()
    
    for tool in "${tools[@]}"; do
        if ! command -v "$tool" &> /dev/null; then
            missing+=("$tool")
        fi
    done
    
    if [ ${#missing[@]} -eq 0 ]; then
        echo -e "${GREEN}[OK]${NC} All required tools are already installed"
        return 0
    fi
    
    echo -e "${YELLOW}[INFO]${NC} Missing tools: ${missing[*]}"
    read -rp "Install missing tools? [Y/n]: " install_choice
    
    if [[ "$install_choice" =~ ^[Nn] ]]; then
        echo -e "${YELLOW}[WARNING]${NC} Some tools are missing. The scanner may not work correctly."
        return 0
    fi
    
    echo -e "${CYAN}[INFO]${NC} Installing missing tools..."
    
    if command -v apt &> /dev/null; then
        sudo apt update
        # Install system tools
        sudo apt install -y nmap masscan gobuster whois nikto whatweb dnsutils openssl curl wget git python3-pip netcat-traditional enum4linux smbclient sslscan 2>/dev/null || {
            echo -e "${YELLOW}[WARNING]${NC} Some packages may not be available, continuing..."
        }
        
    elif command -v yum &> /dev/null; then
        sudo yum install -y nmap masscan gobuster whois nikto whatweb bind-utils openssl curl wget git python3-pip nc enum4linux smbclient sslscan 2>/dev/null || {
            echo -e "${YELLOW}[WARNING]${NC} Some packages may not be available, continuing..."
        }
        
    elif command -v pacman &> /dev/null; then
        sudo pacman -S --noconfirm nmap masscan gobuster whois nikto whatweb bind-tools openssl curl wget git python-pip gnu-netcat smbclient 2>/dev/null || {
            echo -e "${YELLOW}[WARNING]${NC} Some packages may not be available, continuing..."
        }
    fi
    
    # Install Go tools if Go is available
    if command -v go &> /dev/null; then
        echo -e "${CYAN}[INFO]${NC} Installing Go-based tools (pinned versions)..."

        if ! command -v subfinder &> /dev/null; then
            echo -e "${CYAN}[INFO]${NC} Installing subfinder ${SUBFINDER_VERSION}..."
            go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@"${SUBFINDER_VERSION}" 2>/dev/null || {
                echo -e "${YELLOW}[WARNING]${NC} Subfinder installation failed"
            }
        fi

        if ! command -v nuclei &> /dev/null; then
            echo -e "${CYAN}[INFO]${NC} Installing nuclei ${NUCLEI_VERSION}..."
            go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@"${NUCLEI_VERSION}" 2>/dev/null || {
                echo -e "${YELLOW}[WARNING]${NC} Nuclei installation failed"
            }
        fi

        if ! command -v assetfinder &> /dev/null; then
            echo -e "${CYAN}[INFO]${NC} Installing assetfinder ${ASSETFINDER_VERSION}..."
            go install -v github.com/tomnomnom/assetfinder@"${ASSETFINDER_VERSION}" 2>/dev/null || {
                echo -e "${YELLOW}[WARNING]${NC} Assetfinder installation failed"
            }
        fi
        
        if ! command -v rustscan &> /dev/null; then
            echo -e "${CYAN}[INFO]${NC} Installing rustscan..."
            # RustScan installation via cargo or binary
            if command -v cargo &> /dev/null; then
                cargo install rustscan --version "$RUSTSCAN_VERSION" --locked 2>/dev/null || {
                    echo -e "${YELLOW}[WARNING]${NC} RustScan installation failed"
                }
            else
                echo -e "${YELLOW}[INFO]${NC} Cargo not found, skipping RustScan"
            fi
        fi
    else
        echo -e "${YELLOW}[WARNING]${NC} Go not found. Some tools (subfinder, nuclei, assetfinder) will not be installed."
        echo -e "${CYAN}[TIP]${NC} Install Go with: sudo apt install golang-go"
    fi
    
    # Install Python tools
    echo -e "${CYAN}[INFO]${NC} Installing Python-based tools..."
    
    if command -v pip3 &> /dev/null; then
        # Install wafw00f (Python version)
        if ! command -v wafw00f &> /dev/null; then
            echo -e "${CYAN}[INFO]${NC} Installing wafw00f..."
            pip3 install "wafw00f==$WAFW00F_VERSION" --break-system-packages 2>/dev/null || pip3 install "wafw00f==$WAFW00F_VERSION" || {
                echo -e "${YELLOW}[WARNING]${NC} wafw00f installation failed"
            }
        fi
    else
        echo -e "${YELLOW}[WARNING]${NC} pip3 not found. Some Python tools will not be installed."
    fi
    
    echo -e "${GREEN}[OK]${NC} Tools installation completed"
}

download_wordlist() {
    local url="$1" sum="$2" output="$3" use_sudo="$4" tmp rc=0
    tmp="$(mktemp)" || return 1
    if fetch_verified "$url" "$sum" "$tmp"; then
        if [ "$use_sudo" = true ]; then
            sudo install -m 644 "$tmp" "$output" || rc=1
        else
            install -m 644 "$tmp" "$output" || rc=1
        fi
    else
        rc=1
    fi
    rm -f "$tmp"
    return "$rc"
}

install_wordlists() {
    echo -e "${CYAN}[INFO]${NC} Setting up wordlists..."
    
    local wordlist_dir="/usr/share/wordlists/dirb"
    local use_sudo=true
    
    # Check if we can write to /usr/share/wordlists
    if [ ! -d "$wordlist_dir" ]; then
        if ! sudo mkdir -p "$wordlist_dir" 2>/dev/null; then
            wordlist_dir="$HOME/.local/share/wordlists/dirb"
            mkdir -p "$wordlist_dir"
            use_sudo=false
            echo -e "${YELLOW}[INFO]${NC} Using local wordlist directory: $wordlist_dir"
        fi
    fi
    
    # Check if wordlists already exist
    if [ -f "$wordlist_dir/common.txt" ] && [ -f "$wordlist_dir/big.txt" ]; then
        local common_size
        common_size=$(stat -c%s "$wordlist_dir/common.txt" 2>/dev/null || stat -f%z "$wordlist_dir/common.txt" 2>/dev/null || echo "0")
        local big_size
        big_size=$(stat -c%s "$wordlist_dir/big.txt" 2>/dev/null || stat -f%z "$wordlist_dir/big.txt" 2>/dev/null || echo "0")
        
        if [ "$common_size" -gt 1000 ] && [ "$big_size" -gt 5000 ]; then
            echo -e "${GREEN}[OK]${NC} Wordlists already available"
            return 0
        fi
    fi
    
    read -rp "Download and install wordlists for web scanning? [Y/n]: " install_choice
    
    if [[ "$install_choice" =~ ^[Nn] ]]; then
        echo -e "${YELLOW}[SKIP]${NC} Wordlists installation skipped"
        return 0
    fi
    
    echo -e "${CYAN}[INFO]${NC} Downloading wordlists..."
    
    if download_wordlist "$WORDLISTS_BASE/common.txt" "$COMMON_SHA256" "$wordlist_dir/common.txt" "$use_sudo"; then
        echo -e "${GREEN}[OK]${NC} Downloaded common.txt"
    else
        echo -e "${YELLOW}[FALLBACK]${NC} Creating minimal common.txt"
        create_minimal_common "$wordlist_dir/common.txt" "$use_sudo"
    fi

    if download_wordlist "$WORDLISTS_BASE/big.txt" "$BIG_SHA256" "$wordlist_dir/big.txt" "$use_sudo"; then
        echo -e "${GREEN}[OK]${NC} Downloaded big.txt"
    else
        echo -e "${YELLOW}[FALLBACK]${NC} Creating minimal big.txt"
        create_minimal_big "$wordlist_dir/big.txt" "$use_sudo"
    fi

    echo -e "${GREEN}[COMPLETED]${NC} Wordlists setup completed"
}

create_minimal_common() {
    local output="$1"
    local use_sudo="$2"
    
    local content="admin
administrator
index
login
home
about
contact
news
blog
search
images
img
css
js
api
upload
download
backup
config
tmp
temp
files
data
test
admin.php
login.php
index.php
config.php
backup.sql
database
db
phpinfo
info
server-info
server-status
robots.txt
sitemap.xml"
    
    if [ "$use_sudo" = true ]; then
        echo "$content" | sudo tee "$output" > /dev/null
    else
        echo "$content" > "$output"
    fi
}

create_minimal_big() {
    local output="$1"
    local use_sudo="$2"
    
    local content="admin
administration
administrator
api
app
application
apps
archive
archives
backup
backups
bin
blog
cache
cgi-bin
config
configuration
css
data
database
db
demo
dev
development
doc
docs
download
downloads
email
error
errors
example
examples
file
files
forum
ftp
home
html
http
https
image
images
img
include
includes
index
info
install
installation
js
lib
libs
log
logs
mail
media
member
members
news
old
page
pages
php
phpmyadmin
pics
private
public
root
script
scripts
search
secure
security
site
sites
src
stat
static
stats
support
sys
system
temp
template
templates
test
testing
tests
tmp
tools
upload
uploads
user
users
var
web
webmail
www
.htaccess
.git
.svn
administrator/
admin/
login/
wp-admin/
wp-content/
wp-includes/
wp-config.php
readme.txt
license.txt
changelog.txt
version.txt"
    
    if [ "$use_sudo" = true ]; then
        echo "$content" | sudo tee "$output" > /dev/null
    else
        echo "$content" > "$output"
    fi
}

install_nuclei_templates() {
    echo -e "${CYAN}[INFO]${NC} Setting up Nuclei templates..."
    
    if command -v nuclei &> /dev/null; then
        echo -e "${CYAN}[INFO]${NC} Updating Nuclei templates..."
        if nuclei -update-templates &> /dev/null; then
            echo -e "${GREEN}[OK]${NC} Nuclei templates updated"
        else
            echo -e "${YELLOW}[WARNING]${NC} Failed to update Nuclei templates automatically"
        fi
    else
        echo -e "${YELLOW}[WARNING]${NC} Nuclei not found, skipping template update"
    fi
}

# fetch_release <dir> : download and verify the release into <dir>. The tag is
# tried first, then main; the pinned hash decides whether either is acceptable.
fetch_release() {
    local dir="$1" ref sum file
    for ref in "$SCANNER_REF" main; do
        fetch_verified "$REPO_RAW/$ref/SHA256SUMS" "$SUMS_SHA256" "$dir/SHA256SUMS" 2>/dev/null && break
        ref=""
    done
    if [ -z "$ref" ]; then
        echo -e "${RED}[ERROR]${NC} No release matches this installer. Download a fresh install.sh." >&2
        return 1
    fi
    while read -r sum file; do
        mkdir -p "$dir/$(dirname "$file")"
        fetch_verified "$REPO_RAW/$ref/$file" "$sum" "$dir/$file" || return 1
    done < "$dir/SHA256SUMS"
}

install_scanner() {
    local here="" source_dir tmp="" dest="${INSTALL_DIR:-/usr/local/bin}" sudo_cmd="sudo"
    echo -e "${CYAN}[INFO]${NC} Installing Security Scanner..."

    [ -f "${BASH_SOURCE[0]:-}" ] && here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    if [ -n "$here" ] && [ -f "$here/security" ] && [ -f "$here/lib/scope.sh" ] && [ -d "$here/report" ]; then
        source_dir="$here"
        echo -e "${GREEN}[OK]${NC} Installing from $here"
    else
        tmp="$(mktemp -d)" || exit 1
        fetch_release "$tmp" || { rm -rf "$tmp"; exit 1; }
        source_dir="$tmp"
        echo -e "${GREEN}[OK]${NC} Release downloaded and verified"
    fi

    [ -w "$dest" ] && sudo_cmd=""
    # report/ and lib/ must sit next to the scripts.
    if $sudo_cmd install -m 755 "$source_dir/security" "$source_dir/html_generator.py" "$dest/" \
        && $sudo_cmd rm -rf "$dest/lib" "$dest/report" \
        && $sudo_cmd cp -r "$source_dir/lib" "$source_dir/report" "$dest/" \
        && $sudo_cmd chmod -R u=rwX,go=rX "$dest/lib" "$dest/report"; then
        $sudo_cmd rm -rf "$dest/report/tests"
        [ -n "$tmp" ] && rm -rf "$tmp"
        echo -e "${GREEN}[SUCCESS]${NC} Security Scanner installed successfully!"
        echo -e "${WHITE}You can now run:${NC} ${CYAN}security${NC}"
    else
        [ -n "$tmp" ] && rm -rf "$tmp"
        echo -e "${RED}[ERROR]${NC} Installation failed"
        exit 1
    fi
}

# Optional API-key setup — writes ~/.config/security-scanner/config.env (0600).
# Every key is individually skippable (blank input), and the whole step is
# skippable. Keys can be added later with: security config set NAME VALUE
configure_api_keys() {
    echo
    echo -e "${CYAN}[INFO]${NC} Optional API keys enable extra passive OSINT enrichment:"
    echo -e "       ${WHITE}Shodan, Censys, hunter.io, VirusTotal, SecurityTrails${NC}"
    echo -e "       Leave any blank to skip it. You can also configure them later with:"
    echo -e "       ${WHITE}security config set NAME VALUE${NC}  (${WHITE}security config list${NC} to review)"
    echo

    read -rp "Configure API keys now? [y/N]: " ans
    if [[ ! "$ans" =~ ^[Yy] ]]; then
        echo -e "${YELLOW}[SKIP]${NC} API keys — add them any time with 'security config set'"
        return 0
    fi

    # Resolve the invoking user's config dir (works whether or not sudo is used).
    local cfg_base="${XDG_CONFIG_HOME:-$HOME/.config}"
    if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then
        local uhome
        uhome="$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6)"
        [ -n "$uhome" ] && cfg_base="$uhome/.config"
    fi
    local cfg_dir="$cfg_base/security-scanner"
    local cfg_file="$cfg_dir/config.env"

    mkdir -p "$cfg_dir" && chmod 700 "$cfg_dir"
    [ -f "$cfg_file" ] || : > "$cfg_file"
    chmod 600 "$cfg_file"

    local keys=(SHODAN_API_KEY CENSYS_API_TOKEN CENSYS_ORG_ID HUNTER_API_KEY VIRUSTOTAL_API_KEY SECURITYTRAILS_API_KEY)
    local name val tmp saved=0
    for name in "${keys[@]}"; do
        read -rsp "  $name (input hidden, blank to skip): " val; echo
        if [ -n "$val" ]; then
            tmp="$(mktemp)"
            grep -v -E "^${name}=" "$cfg_file" 2>/dev/null > "$tmp" || true
            echo "${name}=${val}" >> "$tmp"
            mv "$tmp" "$cfg_file"
            chmod 600 "$cfg_file"
            saved=$((saved + 1))
            echo -e "  ${GREEN}[OK]${NC} $name saved"
        else
            echo -e "  ${YELLOW}[SKIP]${NC} $name"
        fi
    done

    # Hand ownership back to the invoking user if we ran under sudo.
    if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then
        chown -R "$SUDO_USER":"$SUDO_USER" "$cfg_dir" 2>/dev/null || true
    fi
    echo -e "${GREEN}[OK]${NC} $saved key(s) stored in ${WHITE}$cfg_file${NC} (permissions 600)"
}

create_desktop_entry() {
    read -rp "Create desktop entry? [y/N]: " desktop_choice
    
    if [[ "$desktop_choice" =~ ^[Yy] ]]; then
        mkdir -p ~/.local/share/applications
        cat > ~/.local/share/applications/security-scanner.desktop << 'EOF'
[Desktop Entry]
Version=1.0
Type=Application
Name=Security Scanner
Comment=Advanced Security Assessment Tool
Exec=gnome-terminal -- security
Icon=utilities-system-monitor
Terminal=true
Categories=System;Security;
EOF
        echo -e "${GREEN}[OK]${NC} Desktop entry created"
    fi
}

main() {
    display_install_banner
    check_system
    install_tools
    install_wordlists
    install_nuclei_templates
    install_scanner
    configure_api_keys
    create_desktop_entry
    
    echo
    echo "================================================================"
    echo -e "${GREEN}                     INSTALLATION COMPLETED${NC}"
    echo "================================================================"
    echo -e "${WHITE}Usage:${NC}"
    echo -e "  ${CYAN}sudo security${NC}              # Start interactive scanner (recommended)"
    echo -e "  ${CYAN}security${NC}                   # Start without sudo (limited features)"
    echo -e "  ${CYAN}security -y --scope scope.txt -t HOST${NC}  # Unattended run"
    echo -e "  ${CYAN}security config list${NC}       # Review / add optional API keys"
    echo -e "  ${CYAN}security --help${NC}            # Show help information"
    echo
    echo -e "${YELLOW}Important:${NC} Running with ${WHITE}sudo${NC} is ${GREEN}recommended${NC} for full functionality"
    echo -e "           (UDP scans, OS detection, raw packet manipulation)"
    echo
    echo -e "${WHITE}Features installed:${NC}"
    echo -e "  ${GREEN}✓${NC} Security Scanner executable"
    echo -e "  ${GREEN}✓${NC} HTML Report Generator (Python)"
    echo -e "  ${GREEN}✓${NC} Required security tools"
    echo -e "  ${GREEN}✓${NC} Wordlists for web scanning"
    if command -v nuclei &> /dev/null; then
        echo -e "  ${GREEN}✓${NC} Nuclei templates"
    fi
    if command -v subfinder &> /dev/null; then
        echo -e "  ${GREEN}✓${NC} Go-based tools (subfinder, nuclei, etc.)"
    fi
    echo
    echo -e "${YELLOW}Note: Use responsibly and only on systems you own or have permission to test${NC}"
    echo
}

# Run only when executed (allows sourcing for tests).
if [ "${BASH_SOURCE[0]:-$0}" = "$0" ]; then
    main "$@"
fi