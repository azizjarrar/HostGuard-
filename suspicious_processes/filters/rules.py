"""Deterministic security rules for detecting suspicious running processes (zero AI, $0 cost)."""

from __future__ import annotations

import re

# (rule_id, severity, description, compiled_regex)
COMMAND_LINE_RULES: list[tuple[str, str, str, re.Pattern[str]]] = [
    (
        "reverse_shell",
        "CRITICAL",
        "Reverse shell or interactive socket redirection in command line",
        re.compile(
            r"(/dev/tcp/\d|bash\s+-i\s+>&|nc\s+.*(-e\s+/bin/|/bin/(ba)?sh)|ncat\s+.*-e\s+|"
            r"socat\s+.*exec:|mkfifo\s+/tmp/|python[23]?\s+-c\s+.*socket\.socket.*connect|"
            r"perl\s+-e\s+.*socket\(|php\s+-r\s+.*fsockopen\(|"
            r"New-Object\s+System\.Net\.Sockets\.TCPClient)",
            re.IGNORECASE,
        ),
    ),
    (
        "encoded_or_obfuscated_shell",
        "HIGH",
        "Encoded or hidden PowerShell/shell execution",
        re.compile(
            r"(powershell(\.exe)?\s+.*(-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{20,}|"
            r"-w(indowstyle)?\s+hidden.*(iex|invoke-expression|downloadstring))|"
            r"base64\s+(-d|--decode)\s*\|\s*(ba)?sh|"
            r"echo\s+[A-Za-z0-9+/=]{24,}\s*\|\s*base64\s+-d)",
            re.IGNORECASE,
        ),
    ),
    (
        "download_and_execute",
        "HIGH",
        "Remote script downloaded and piped directly to an interpreter",
        re.compile(
            r"((curl|wget)\s+[^\n|]+\|\s*(sudo\s+)?(ba)?sh\b|"
            r"(iex|invoke-expression)\s*\(\s*\(?\s*new-object\s+net\.webclient|"
            r"certutil(\.exe)?\s+.*-urlcache\s+.*-f\s+http|"
            r"bitsadmin(\.exe)?\s+.*(/transfer|/addfile)\s+.*http|"
            r"mshta(\.exe)?\s+https?://)",
            re.IGNORECASE,
        ),
    ),
    (
        "credential_dump_or_attack_tool",
        "CRITICAL",
        "Known credential dumping or offensive security tool detected",
        re.compile(
            r"\b(mimikatz|sekurlsa|lazagne|rubeus|bloodhound|sharphound|procdump.*lsass|"
            r"comsvcs\.dll.*minidump|linpeas|winpeas|chisel\s+client|frpc\s+-c|"
            r"sqlmap|hydra\s+-|masscan\s+|nuclei\s+-|gobuster\s+|ffuf\s+)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "crypto_miner",
        "HIGH",
        "Cryptocurrency miner binary or stratum mining pool arguments detected",
        re.compile(
            r"(\bxmrig\b|\bminerd\b|\bcpuminer\b|\bnbminer\b|\bphoenixminer\b|"
            r"stratum\+tcp://|stratum\+ssl://|--donate-level=|--coin\s+monero)",
            re.IGNORECASE,
        ),
    ),
]

# Server/database daemons that should NEVER normally spawn an interactive shell
SENSITIVE_SERVER_PARENTS = {
    "nginx", "apache2", "httpd", "caddy", "haproxy", "w3wp", "tomcat", "tomcat9", "tomcat10",
    "java", "mysqld", "mariadbd", "postgres", "mongod", "redis-server", "sqlservr", "php-fpm",
}

SHELL_CHILDREN = {
    "sh", "bash", "dash", "zsh", "ash", "cmd", "powershell", "pwsh", "wscript", "cscript", "mshta",
}

# Temp/world-writable directories where legitimate server daemons should not run from
TEMP_EXEC_RE = re.compile(
    r"(^(/tmp|/var/tmp|/dev/shm)/|\\appdata\\local\\temp\\|\\windows\\temp\\|\\users\\public\\)",
    re.IGNORECASE,
)

# Legitimate benign temp installers/updaters to ignore so normal desktop updates don't spam
BENIGN_TEMP_ALLOWLIST_RE = re.compile(
    r"(chrome_installer|edgeupdate|vscode|codesetup-|antigravity|discord|setup\.exe|unins\d+\.exe|"
    r"windowsupdate|nvidia|amd|intel|microsoft\\edge|node_modules)",
    re.IGNORECASE,
)

# Exclude HostGuard's own short-lived PowerShell collector subprocesses from flagging themselves
HOSTGUARD_SELF_MARKERS = (
    "Get-CimInstance Win32_Process",
    "Get-NetTCPConnection -State Listen",
    "Get-CimInstance Win32_Service",
    "Get-ScheduledTask -ErrorAction SilentlyContinue",
    "Get-CimInstance Win32_OperatingSystem",
)
