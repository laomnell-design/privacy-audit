#!/usr/bin/env python3
"""
Local Privacy Audit Tool
========================
Scans directories for accidentally exposed secrets, API keys, passwords,
tokens, and other sensitive data patterns.

SECURITY NOTES:
- 100% offline: no network calls, no external services
- All scans happen locally on your machine
- No data is stored or transmitted anywhere
- Works entirely in memory
"""

import os
import re
import sys
import json
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Tuple

# Sensitive patterns to scan for
PATTERNS: Dict[str, Tuple[re.Pattern, str]] = {
    "AWS Access Key": (
        re.compile(r'(?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}'),
        "AWS Access Key ID"
    ),
    "AWS Secret Key": (
        re.compile(r'(?i)aws[_\s-]?secret[_\s-]?access[_\s-]?key\s*[:=]\s*[A-Za-z0-9/+=]{40}'),
        "AWS Secret Access Key"
    ),
    "GitHub Token": (
        re.compile(r'gh[pousr]_[0-9a-zA-Z]{36,}'),
        "GitHub Personal/Service Account Token"
    ),
    "GitHub Fine-Grained PAT": (
        re.compile(r'github_pat_[0-9a-zA-Z_]{82}'),
        "GitHub Fine-Grained Personal Access Token"
    ),
    "Generic API Key": (
        re.compile(r'(?i)(api[_\s-]?key|apikey)\s*[:=]\s*[\'\"]?([a-zA-Z0-9_\-]{20,})[\'\"]?'),
        "API Key"
    ),
    "Private Key": (
        re.compile(r'-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----', re.IGNORECASE),
        "Private Key Block"
    ),
    "Slack Token": (
        re.compile(r'xox[baprs]-[0-9a-zA-Z-]+'),
        "Slack Token"
    ),
    "Twilio SID": (
        re.compile(r'AC[0-9a-fA-F]{32}'),
        "Twilio Account SID"
    ),
    "Heroku API Key": (
        re.compile(r'(?i)heroku[_\s-]?api[_\s-]?key\s*[:=]\s*[0-9a-fA-F-]{36}'),
        "Heroku API Key"
    ),
    "Google API Key": (
        re.compile(r'AIza[0-9A-Za-z\-_]{35}'),
        "Google API Key"
    ),
    "Generic Password": (
        re.compile(r'(?i)(password|passwd|pwd)\s*[:=]\s*[\'\"]?[^\'\"\s]{6,}[\'\"]?'),
        "Password"
    ),
    "Database Connection String": (
        re.compile(r'(?:mysql|postgres(?:ql)?|mongodb|redis):\/\/[^\\s\'\"]+:[^\\s\'\"]+@[^\\s\'\"]+'),
        "Database Connection String"
    ),
    "JWT Token": (
        re.compile(r'eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}'),
        "JWT Token"
    ),
    "Bearer Token": (
        re.compile(r'(?i)authorization\s*[:=]\s*bearer\s+[a-zA-Z0-9_\-\.]+'),
        "Bearer Token"
    ),
    "Basic Auth": (
        re.compile(r'(?i)authorization\s*[:=]\s*basic\s+[a-zA-Z0-9/+=]+'),
        "Basic Auth Header"
    ),
    "SSH Private Key": (
        re.compile(r'-----BEGIN OPENSSH PRIVATE KEY-----'),
        "SSH Private Key"
    ),
    "Docker Registry Password": (
        re.compile(r'(?i)dockerauth|registry[_\s-]?password\s*[:=]\s*\S+'),
        "Docker Registry Password"
    ),
    "SendGrid Token": (
        re.compile(r'SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}'),
        "SendGrid API Token"
    ),
    "Stripe Secret Key": (
        re.compile(r'sk_live_[0-9a-zA-Z]{24,}'),
        "Stripe Secret Key"
    ),
    "NPM Token": (
        re.compile(r'npm_[a-zA-Z0-9]{36}'),
        "NPM Access Token"
    ),
}

# File extensions that are likely to contain secrets
SECRET_EXTENSIONS = {
    '.env', '.pem', '.key', '.p12', '.pfx', '.jks',
    '.keystore', '.pgp', '.gpg', '.secret', '.credentials',
    '.htpasswd', '.htaccess'
}

# Directories to always skip (false positives)
SKIP_DIRS = {
    '.git', '__pycache__', 'node_modules', 'vendor',
    '.tox', '.mypy_cache', '.pytest_cache', '.idea',
    '.vscode', '.vsftpd.passwd'
}

# Common filenames that are expected to contain secrets
KNOWN_SECRET_FILES = {
    '.env', '.env.local', '.env.production',
    'secrets.json', 'service-account.json', '.netrc',
    'id_rsa', 'id_ed25519', '.pgpass'
}


class ScanResult:
    def __init__(self):
        self.findings: List[Dict] = []
        self.files_scanned: int = 0
        self.lines_scanned: int = 0
        self.start_time: datetime = datetime.now()

    def add_finding(self, filepath: str, line_num: int, pattern_name: str,
                    matched_text: str, severity: str = "high"):
        self.findings.append({
            "file": filepath,
            "line": line_num,
            "pattern": pattern_name,
            "matched": matched_text[:50] + ("..." if len(matched_text) > 50 else ""),
            "severity": severity
        })


class PrivacyAuditor:
    def __init__(self, target_path: str):
        self.target = Path(target_path).resolve()
        self.result = ScanResult()

    def should_skip_dir(self, dirpath: str) -> bool:
        """Check if directory should be skipped."""
        return any(skip in dirpath.split(os.sep) for skip in SKIP_DIRS)

    def should_skip_file(self, filepath: str) -> bool:
        """Check if file should be skipped."""
        if filepath.endswith(('.pyc', '.pyo', '.pyd', '.so', '.dll', '.exe',
                               '.bin', '.o', '.class', '.jar', '.war')):
            return True
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                f.read(512)
            return False
        except (IOError, OSError):
            return True

    def scan_line(self, line: str, filepath: str, line_num: int):
        """Scan a single line for sensitive patterns."""
        for pattern_name, (regex, description) in PATTERNS.items():
            match = regex.search(line)
            if match:
                severity = "critical" if any(
                    k in pattern_name.lower() for k in
                    ['private key', 'secret', 'password']
                ) else "high"
                self.result.add_finding(
                    filepath, line_num, description,
                    match.group(0), severity
                )

    def scan_file(self, filepath: str):
        """Scan a single file for secrets."""
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                lines = f.readlines()
            self.result.files_scanned += 1
            self.result.lines_scanned += len(lines)

            # Known secret files get flagged immediately
            basename = os.path.basename(filepath)
            if basename in KNOWN_SECRET_FILES:
                self.result.add_finding(
                    filepath, 1, "Known Secret File",
                    basename, "info"
                )

            # Check file extension
            _, ext = os.path.splitext(filepath)
            if ext.lower() in SECRET_EXTENSIONS:
                self.result.add_finding(
                    filepath, 1, "Secret File Extension",
                    f"{basename} ({ext})", "info"
                )

            # Scan line by line
            for i, line in enumerate(lines, 1):
                self.scan_line(line, filepath, i)
        except (IOError, OSError, UnicodeDecodeError):
            pass

    def scan_directory(self, path: str = None):
        """Recursively scan a directory for secrets."""
        scan_path = path or str(self.target)

        if os.path.isfile(scan_path):
            if not self.should_skip_file(scan_path):
                self.scan_file(scan_path)
            return

        for root, dirs, files in os.walk(scan_path):
            # Skip hidden directories
            dirs[:] = [d for d in dirs if not d.startswith('.')]

            if self.should_skip_dir(root):
                dirs.clear()
                continue

            for filename in files:
                filepath = os.path.join(root, filename)
                if not self.should_skip_file(filepath):
                    self.scan_file(filepath)

    def generate_report(self, format: str = "text") -> str:
        """Generate a scan report."""
        elapsed = (datetime.now() - self.result.start_time).total_seconds()

        if format == "json":
            report = {
                "scan_date": self.result.start_time.isoformat(),
                "scan_duration_seconds": round(elapsed, 3),
                "files_scanned": self.result.files_scanned,
                "lines_scanned": self.result.lines_scanned,
                "total_findings": len(self.result.findings),
                "findings": self.result.findings,
                "summary": {
                    "critical": sum(1 for f in self.result.findings if f["severity"] == "critical"),
                    "high": sum(1 for f in self.result.findings if f["severity"] == "high"),
                    "info": sum(1 for f in self.result.findings if f["severity"] == "info"),
                }
            }
            return json.dumps(report, indent=2, ensure_ascii=False)

        # Text format (default)
        lines = [
            "=" * 60,
            "🔍 PRIVACY AUDIT REPORT",
            "=" * 60,
            f"📅 Scan Date:   {self.result.start_time.strftime('%Y-%m-%d %H:%M:%S')}",
            f"⏱️  Duration:    {elapsed:.2f}s",
            f"📁 Target:       {self.target}",
            f"📄 Files Scanned: {self.result.files_scanned}",
            f"📝 Lines Scanned: {self.result.lines_scanned}",
            "-" * 60,
        ]

        if not self.result.findings:
            lines.append("✅ No sensitive data patterns found!")
            lines.append("Your code looks clean.")
        else:
            lines.append(f"⚠️  Found {len(self.result.findings)} potential issue(s):")
            lines.append("")

            for i, finding in enumerate(self.result.findings, 1):
                severity_icon = {
                    "critical": "🔴",
                    "high": "🟠",
                    "info": "🟡"
                }.get(finding["severity"], "⚪")

                lines.append(
                    f"  {i}. {severity_icon} [{finding['severity'].upper():8s}] "
                    f"{finding['pattern']}"
                )
                lines.append(f"     📍 {finding['file']}:{finding['line']}")
                lines.append(f"     🔎 {finding['matched']}")
                lines.append("")

            lines.append("-" * 60)
            lines.append("💡 RECOMMENDATIONS:")
            lines.append("   • Use environment variables (.env files) instead of hardcoded values")
            lines.append("   • Add .env to your .gitignore file")
            lines.append("   • Use a secrets manager (e.g., AWS Secrets Manager, HashiCorp Vault)")
            lines.append("   • Rotate any exposed credentials immediately")

        lines.append("=" * 60)
        return "\n".join(lines)

    def run(self, format: str = "text") -> str:
        """Run the audit and return the report."""
        self.scan_directory()
        return self.generate_report(format)


def main():
    """Main entry point."""
    import argparse

    parser = argparse.ArgumentParser(
        description="🔍 Local Privacy Audit Tool - Scan for exposed secrets",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python audit.py                          # Scan current directory
  python audit.py /path/to/project         # Scan specific directory
  python audit.py /path/to/file.py         # Scan a specific file
  python audit.py --format json            # Output as JSON

Security:
  • 100% offline - no network calls
  • No data stored or transmitted
  • All scans are local and in-memory
        """
    )

    parser.add_argument(
        "target", nargs="?", default=".",
        help="Target file or directory to scan (default: current directory)"
    )
    parser.add_argument(
        "--format", "-f", choices=["text", "json"], default="text",
        help="Output format (default: text)"
    )

    args = parser.parse_args()

    target_path = args.target
    if not os.path.exists(target_path):
        print(f"❌ Error: '{target_path}' does not exist.")
        sys.exit(1)

    auditor = PrivacyAuditor(target_path)
    report = auditor.run(format=args.format)
    print(report)

    # Exit with error code if findings
    if auditor.result.findings:
        sys.exit(2)


if __name__ == "__main__":
    main()
