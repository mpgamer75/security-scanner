# shellcheck shell=bash
# ===================================================================
# Security Scanner - Vulnerability Indicators & MITRE Guidance Module
# ===================================================================
# Sourced by the main security script. Do not run directly.
# Generates indicators of compromise and MITRE ATT&CK mappings
# for identified vulnerabilities. Does not generate or execute exploits.
# Requires: execute_scan(), OUTDIR, color variables from main script.
# ===================================================================

run_guidance() {
    export SCAN_TARGET="$1"

    ui_phase_begin "VULNERABILITY INDICATORS & MITRE GUIDANCE" 6

    # CVE & Service Vulnerability Assessment
    execute_scan "CVE & Vulnerability Assessment" \
        "cat << 'VULN_END'
=== VULNERABILITY ASSESSMENT REPORT ===
Generated: $(date '+%Y-%m-%d %H:%M:%S')
VULN_END
echo \"Target: \$SCAN_TARGET\"
cat << 'VULN_END'
Note: This report identifies potential vulnerabilities for defensive review and patching.

--- Detected Services with Known Vulnerabilities ---
VULN_END

if [ -f \"\$OUTDIR/network/nmap_vulns.txt\" ]; then
    echo '[Matching against known CVE database]'
    grep -i 'CVE-' \"\$OUTDIR/network/nmap_vulns.txt\" 2>/dev/null | sort -u | grep . || echo 'No CVEs detected'
else
    echo 'No vulnerability scan results found'
fi

cat << 'VULN2_END'

--- Recommended Remediation Actions ---
1. Review detected CVEs on https://cve.mitre.org
2. Check vendor security bulletins for patches
3. Prioritize patching by CVSS score (High/Critical first)
4. Test patches in staging environment before production deployment

--- Assessment Notes ---
This tool identifies potential exposure points. All patching and remediation
decisions should be made by authorized personnel following organizational policy.
VULN2_END" \
            "$TIMEOUT_SHORT" "$OUTDIR/guidance/vulnerability_assessment.txt"

    # MITRE ATT&CK Mapping for Detected Services
    execute_scan "MITRE ATT&CK Initial Access Assessment" \
        "cat << 'MITRE_END'
=== MITRE ATT&CK: INITIAL ACCESS INDICATORS ===
Technique Framework: MITRE ATT&CK v14+

This report maps detected services to potential initial access techniques.
These are INDICATORS ONLY - no actual exploitation is performed.

--- Exposed Services Mapped to MITRE Techniques ---

PORT 22 (SSH):
  MITRE Technique: T1021.004 (Remote Services: SSH) / T1110 (Brute Force)
  Indicator: Exposed SSH port allows reconnaissance and credential attacks
  Defensive Measures:
    - Restrict SSH access to authorized IPs only
    - Enforce strong authentication (SSH keys, MFA)
    - Use fail2ban or similar rate-limiting
    - Monitor failed login attempts
  Reference: https://attack.mitre.org/techniques/T1021/004/

PORT 21 (FTP):
  MITRE Technique: T1021 (Remote Services) / T1110 (Brute Force)
  Indicator: FTP is a legacy protocol with cleartext credential transmission
  Defensive Measures:
    - Disable FTP if possible; use SFTP instead
    - Require strong credentials if FTP is necessary
    - Restrict FTP to internal networks only
    - Monitor FTP access logs
  Reference: https://attack.mitre.org/techniques/T1021/

PORT 445 (SMB):
  MITRE Technique: T1021.002 (Remote Services: SMB/Windows Admin Shares)
  Indicator: SMB exposure allows lateral movement and reconnaissance
  Defensive Measures:
    - Restrict SMB to internal networks only
    - Patch all SMB-related CVEs immediately
    - Use SMB signing and encryption
    - Monitor suspicious SMB activity
  Reference: https://attack.mitre.org/techniques/T1021/002/

PORT 3389 (RDP):
  MITRE Technique: T1021.001 (Remote Services: Remote Desktop Protocol)
  Indicator: RDP exposure increases risk of brute-force attacks
  Defensive Measures:
    - Restrict RDP access via network segmentation
    - Require VPN for remote access
    - Enforce MFA for all remote sessions
    - Monitor for suspicious RDP connections
  Reference: https://attack.mitre.org/techniques/T1021/001/

PORT 80/443 (HTTP/HTTPS):
  MITRE Technique: T1190 (Exploit Public-Facing Application)
  Indicator: Web applications are common attack surface
  Defensive Measures:
    - Keep web server software up-to-date
    - Implement Web Application Firewall (WAF)
    - Regular security testing and code review
    - Monitor web server logs for suspicious patterns
  Reference: https://attack.mitre.org/techniques/T1190/

--- Verification Steps (Defensive) ---
To verify these indicators within your environment:
1. Review network architecture and access controls
2. Audit user accounts and permissions
3. Check security patch status
4. Review authentication logs for anomalies
5. Use vulnerability scanners (Nessus, OpenVAS) for detailed assessment

MITRE_END" \
            "$TIMEOUT_SHORT" "$OUTDIR/guidance/mitre_initial_access.txt"

    # Weak Authentication Indicators
    execute_scan "Weak Authentication Indicators" \
        "cat << 'AUTH_END'
=== WEAK AUTHENTICATION INDICATORS ===

This section identifies authentication weaknesses that should be remediated.

--- Common Indicators of Weak Authentication ---

1. Default Credentials Risk
   MITRE: T1078 (Valid Accounts)
   Indicator: Services running with unchanged default accounts
   Remediation:
     - Change all default passwords immediately
     - Document all service accounts and access
     - Use centralized identity management
     - Disable unnecessary accounts
   Tool References:
     - Check docs for service-specific credential requirements
     - Use secrets management tools (Vault, AWS Secrets Manager)

2. Lack of Multi-Factor Authentication
   MITRE: T1110 (Brute Force)
   Indicator: Services accepting passwords without MFA
   Remediation:
     - Implement MFA for all user-facing services
     - Use time-based OTP or push notifications
     - Require MFA for administrative access
   Tool References:
     - FreeOTP, Google Authenticator for OTP
     - Okta, Duo Security for centralized MFA

3. Password Policy Weaknesses
   MITRE: T1078.003 (Valid Accounts: Cloud Accounts)
   Indicator: No enforcement of password complexity/rotation
   Remediation:
     - Enforce minimum password length (14+ characters)
     - Require complexity (upper, lower, number, special)
     - Implement password history (prevent reuse)
     - Set expiration policies (90 days)
   Tool References:
     - NIST SP 800-63B for password guidelines
     - Hashicorp Vault for credential management

4. Plaintext Protocol Use
   MITRE: T1556 (Modify Authentication Process)
   Indicator: Unencrypted protocols (HTTP, FTP, Telnet) in use
   Remediation:
     - Replace HTTP with HTTPS
     - Replace FTP with SFTP
     - Replace Telnet with SSH
     - Use encryption in transit for all protocols
   Tool References:
     - certbot for automated SSL/TLS certificates
     - OpenSSH for encrypted shell access

AUTH_END" \
            "$TIMEOUT_SHORT" "$OUTDIR/guidance/auth_weaknesses.txt"

    # Persistence Vectors Assessment (Defensive)
    execute_scan "Persistence Detection Indicators" \
        "cat << 'PERSIST_END'
=== PERSISTENCE DETECTION INDICATORS ===
MITRE Framework: T1098, T1547, T1037, T1136, T1547.004, T1547.014

What to monitor for unauthorized persistence:

--- Account Modifications Indicators ---
MITRE: T1098 (Account Manipulation)
Detection Opportunities:
  - Audit logs for user/group creation
  - Monitor sudoers and wheel group changes
  - Alert on privilege escalation attempts
  - Review SSH authorized_keys for unauthorized entries
Defensive Tools:
  - auditd (Linux audit logging)
  - Windows Event Viewer for account changes
  - Splunk/ELK for log aggregation

--- Scheduled Task/Cron Job Indicators ---
MITRE: T1053 (Scheduled Task/Job)
Detection Opportunities:
  - Monitor /var/spool/cron for changes
  - Review systemd timers
  - Alert on Windows Task Scheduler modifications
  - Check crontab -l output for unauthorized entries
Defensive Tools:
  - auditd for file monitoring
  - osquery for system queries
  - Wazuh for threat detection

--- Web Shell Indicators ---
MITRE: T1505.003 (Server Software Component: Web Shell)
Detection Opportunities:
  - Monitor web directories for .php/.aspx/.jsp uploads
  - Review web server access/error logs for suspicious activity
  - Check file timestamps for recent modifications
  - Use file integrity monitoring (AIDE, Tripwire)
Defensive Tools:
  - ModSecurity (WAF for Apache)
  - YARA rules for malware signatures
  - File Integrity Monitoring systems

--- Service Installation Indicators ---
MITRE: T1543 (Create or Modify System Process)
Detection Opportunities:
  - Monitor /etc/systemd/system for new services
  - Review Windows Services (wmic logicaldisk get)
  - Alert on suspicious service startup times
  - Check service binary paths for unusual locations
Defensive Tools:
  - osquery for service enumeration
  - Sysmon (Windows) for process monitoring
  - Auditd (Linux) for system call monitoring

--- SSH Key Indicators ---
MITRE: T1098.004 (Account Manipulation: SSH Authorized Keys)
Detection Opportunities:
  - Monitor ~/.ssh/authorized_keys for additions
  - Review SSH login attempts for new key usage
  - Alert on modifications to ssh config files
Defensive Tools:
  - auditd with file monitoring
  - OSSEC for file integrity checking
  - SSH key management solutions

PERSIST_END" \
            "$TIMEOUT_SHORT" "$OUTDIR/guidance/persistence_indicators.txt"

    # Privilege Escalation Indicators
    execute_scan "Privilege Escalation Indicators" \
        "cat << 'PRIVESC_END'
=== PRIVILEGE ESCALATION DETECTION INDICATORS ===
MITRE Framework: T1548, T1134, T1176, T1136, T1547

Systems should monitor for these indicators:

--- SUID/SGID Anomalies ---
MITRE: T1548.001 (Abuse Elevation Control Mechanism: Setuid and Setgid)
What to Monitor:
  - Unusual SUID binaries in /usr/bin or /usr/local/bin
  - Modified timestamps on SUID files
  - Non-standard SUID executables
  - Binaries with unnecessary SUID bits
Detection:
  find / -perm -4000 -type f 2>/dev/null | audit for unexpected entries

--- Kernel & Service Vulnerabilities ---
MITRE: T1548.004 (Abuse Elevation Control Mechanism: Elevated Execution with Prompt)
What to Monitor:
  - Unpatched kernel versions (check: uname -r)
  - Vulnerable service versions
  - CVE status of installed software
Detection:
  - Use vulnerability scanners (Trivy, Grype)
  - Compare against NVD database
  - Subscribe to vendor security advisories

--- Sudo Misconfigurations ---
MITRE: T1548.003 (Abuse Elevation Control Mechanism: Sudo and Sudo Caching)
What to Monitor:
  - Overly permissive sudoers entries
  - Users allowed to run commands without password
  - Service accounts with shell access
  - Sudoers rules allowing environment variable passing
Detection:
  - Regular sudoers file audits
  - Monitor sudo logs for abuse attempts
  - Use sudo logging (Splunk plugin available)

--- Weak File Permissions ---
MITRE: T1548.002 (Abuse Elevation Control Mechanism: Bypass User Account Control)
What to Monitor:
  - World-writable system directories
  - Overly permissive file ownership
  - Temporary directories with unexpected contents
Detection:
  - Regular permission audits
  - File integrity monitoring
  - Configuration management tools (Puppet, Ansible)

Remediation Priorities:
1. Patch all kernel and service vulnerabilities
2. Review and restrict SUID binaries
3. Audit and fix sudo configurations
4. Implement proper file permissions
5. Deploy Host-Based Intrusion Detection (AIDE, Ossec)

PRIVESC_END" \
            "$TIMEOUT_SHORT" "$OUTDIR/guidance/privesc_indicators.txt"

    # Lateral Movement & Data Exfiltration Indicators
    execute_scan "Lateral Movement & Exfiltration Indicators" \
        "cat << 'LATERAL_END'
=== LATERAL MOVEMENT & DATA EXFILTRATION INDICATORS ===
MITRE Framework: T1570, T1570, T1020, T1048

Indicators to monitor for unauthorized lateral movement:

--- Network Reconnaissance Indicators ---
MITRE: T1590 (Gather Victim Network Information)
Warning Signs:
  - Unusual DNS queries from internal hosts
  - Port scanning activity on internal networks
  - ARP requests to many hosts
  - ICMP sweeps (ping storms)
Detection:
  - Network IDS (Suricata, Zeek)
  - Firewall rules and logging
  - Flow analysis tools (Silk, SiLK)

--- SMB/NetBIOS Activity ---
MITRE: T1021.002 (Remote Services: SMB/Windows Admin Shares)
Warning Signs:
  - Unusual SMB traffic between workstations
  - Failed SMB authentication attempts
  - Admin share access from unexpected sources
  - Unusual services connecting to SMB
Detection:
  - Sysmon for SMB monitoring
  - Network traffic analysis
  - Endpoint Detection & Response (EDR) tools

--- SSH Lateral Movement ---
MITRE: T1021.004 (Remote Services: SSH)
Warning Signs:
  - Unauthorized SSH keys in authorized_keys
  - SSH connections from unusual source IPs
  - SSH connections to/from service accounts
  - Unusual SSH command execution patterns
Detection:
  - SSH audit logging
  - SSH key management solutions
  - Behavioral analysis of SSH patterns

--- Data Exfiltration Patterns ---
MITRE: T1048 (Exfiltration Over Alternative Protocol)
Warning Signs:
  - Large outbound data transfers
  - Data transfers at unusual times
  - Connections to unknown external IPs
  - Encrypted tunnels to suspicious destinations
Detection:
  - Egress filtering and monitoring
  - Data loss prevention (DLP) tools
  - Network flow analysis
  - Threat intelligence feeds

Response Actions:
1. Isolate affected systems immediately
2. Preserve logs for forensic analysis
3. Block malicious IP addresses
4. Force password resets for affected accounts
5. Review backup/disaster recovery status

LATERAL_END" \
            "$TIMEOUT_SHORT" "$OUTDIR/guidance/lateral_movement_indicators.txt"

    echo -e "${GREEN}[COMPLETE]${NC} Vulnerability assessment and MITRE guidance generated"
}
