"""Categorized security threat signatures and strict benign allowlist patterns."""

from __future__ import annotations

import re

# -----------------------------------------------------------------------------
# 1. Categorized Threat / Attack Patterns (ALWAYS KEEP — never drop)
# -----------------------------------------------------------------------------
THREAT_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "sqli",
        re.compile(
            r"(union\s+(all\s+)?select|select\s+.+\s+from\s+|insert\s+into\s+|"
            r"drop\s+table|update\s+\w+\s+set\s+|delete\s+from\s+|"
            r"(\bor\b|\band\b)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|"
            r"sleep\(\d+\)|pg_sleep\(|waitfor\s+delay|benchmark\(|"
            r"information_schema|xp_cmdshell|load_file\(|into\s+outfile|"
            r"'\s*--|/\*!\d+|char\(\d+\))",
            re.IGNORECASE,
        ),
    ),
    (
        "path_traversal_lfi",
        re.compile(
            r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|/etc/hosts|/proc/self|"
            r"win\.ini|boot\.ini|web\.config|php://|file://|expect://|data://|"
            r"zip://|phar://)",
            re.IGNORECASE,
        ),
    ),
    (
        "rce_cmd_injection",
        re.compile(
            r"(\$\{jndi:|;\s*(cat|ls|id|whoami|uname|curl|wget|bash|sh|nc|python|perl|php)\b|"
            r"\|\s*(cat|id|whoami|bash|sh|nc|curl|wget)\b|"
            r"\$\((curl|wget|id|whoami|cat|bash|sh)|`[^`]*(id|whoami|cat|curl|wget)[^`]*`|"
            r"powershell\s+-e(nc)?|cmd\.exe|/bin/(ba)?sh|base64\s+-d|eval\(|ognl\.|"
            r"allow_url_include|auto_prepend_file)",
            re.IGNORECASE,
        ),
    ),
    (
        "xss_ssti",
        re.compile(
            r"(<script\b|</script>|onerror\s*=|onload\s*=|onfocus\s*=|"
            r"javascript:|<svg\b|<iframe\b|document\.cookie|alert\(|"
            r"\{\{.*\}\}|\$\{7\*7\}|<%.*%>)",
            re.IGNORECASE,
        ),
    ),
    (
        "ssrf_cloud_metadata",
        re.compile(
            r"(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|"
            r"fd00:ec2::254|http://(127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]))",
            re.IGNORECASE,
        ),
    ),
    (
        "sensitive_or_cve_probe",
        re.compile(
            r"(/\.env\b|/\.git/|/\.svn/|/\.aws/|/\.ssh/|/\.htaccess|/\.htpasswd|"
            r"/wp-login\.php|/wp-admin|/xmlrpc\.php|/phpmyadmin|/pma\b|/adminer|"
            r"/cgi-bin/|/actuator\b|/swagger|/api-docs|/graphql|/console\b|"
            r"/server-status|/server-info|/vendor/phpunit|/owa/|/ecp/|"
            r"/remote/fgt_lang|/dana-na/|/solr/admin|/manager/html|"
            r"x-middleware-subrequest|\.(bak|old|orig|sql|dump|tar\.gz|zip|swp)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "encoding_or_null_evasion",
        re.compile(r"(%00|\\x00|%252e|%252f|%c0%af|%e0%80%af)", re.IGNORECASE),
    ),
]

# Known vulnerability scanners / exploit tools in User-Agent (ALWAYS KEEP)
SCANNER_UA_RE = re.compile(
    r"(sqlmap|nikto|nmap|masscan|nuclei|gobuster|ffuf|dirbuster|dirb|wpscan|"
    r"burpsuite|hydra|zgrab|acunetix|nessus|qualys|openvas|metasploit|"
    r"wfuzz|feroxbuster|httpx|subfinder|censys|shodan|expanse|zmeu)",
    re.IGNORECASE,
)

# Paths that are NEVER dropped as "benign" even on GET 200 (auth, admin, API, debug)
SENSITIVE_ROUTE_RE = re.compile(
    r"(^|/)(admin|login|signin|auth|oauth|token|session|api|graphql|debug|"
    r"metrics|config|backup|upload|export|import|shell|exec|eval|internal)(/|$)",
    re.IGNORECASE,
)

# -----------------------------------------------------------------------------
# 2. Strict Benign Allowlist Patterns (ONLY drop when positively proven benign)
# -----------------------------------------------------------------------------
# Standard Nginx / Apache Combined Access Log parser
ACCESS_LOG_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<target>\S+)\s+HTTP/[0-9.]+"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\d+|-)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)

# Safe read-only HTTP methods eligible for benign drop
BENIGN_METHODS = {"GET", "HEAD", "OPTIONS"}

# Safe non-error HTTP status codes eligible for benign drop
BENIGN_HTTP_STATUSES = {200, 204, 206, 301, 302, 304}

# Clean URL path characters only (no weird symbols, quotes, semicolons, braces)
CLEAN_PATH_RE = re.compile(r"^/[a-zA-Z0-9/_\-.]*$")

# Pure static asset extensions (highest benign confidence when GET 200/304)
STATIC_ASSET_EXT_RE = re.compile(
    r"\.(css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|otf|txt|xml|webmanifest)$",
    re.IGNORECASE,
)

# Safe cache-busting query string ONLY (e.g. ?v=12345 or ?ver=1.2.3)
BENIGN_CACHE_QUERY_RE = re.compile(r"^(v|ver|version|t|cb)=[a-zA-Z0-9._-]{1,32}$")

# Strictly proven routine SSH / auth.log noise (everything else in auth.log is KEPT!)
SSH_BENIGN_ALLOWLIST_RE = re.compile(
    r"(CRON\[\d+\]:\s+pam_unix\(cron:session\):\s+session\s+(opened|closed)\s+for\s+user\s+\w+|"
    r"systemd-logind\[\d+\]:\s+New\s+session\s+\d+\s+of\s+user|"
    r"systemd:\s+pam_unix\(systemd-user:session\):\s+session\s+(opened|closed))",
    re.IGNORECASE,
)

# Strictly proven routine syslog / nginx_error housekeeping (everything else is KEPT!)
SYSTEM_BENIGN_ALLOWLIST_RE = re.compile(
    r"(systemd\[\d+\]:\s+(Starting|Started|Finished|Deactivated successfully)|"
    r"CRON\[\d+\]:\s+\(\w+\)\s+CMD\(|"
    r"systemd-timesyncd\[\d+\]:\s+Contacted time server|"
    r"logrotate\[\d+\]:|"
    r"\[notice\]\s+\d+#\d+:\s+signal process started)",
    re.IGNORECASE,
)

# Always-keep high-value keywords for SSH / Syslog / Nginx Error
SYSTEM_SECURITY_OVERRIDE_RE = re.compile(
    r"(fail|error|crit|alert|emerg|warn|denied|forbidden|unauth|invalid|root|"
    r"sudo|su:|useradd|usermod|passwd|ssh|accepted|break-in|segfault|killed|"
    r"oom|firewall|ufw|iptables|blocked|attack|exploit|timeout|refused)",
    re.IGNORECASE,
)
