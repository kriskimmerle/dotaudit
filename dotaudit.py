#!/usr/bin/env python3
"""
dotaudit - Dotfiles Security & Quality Auditor

Audit shell configs, git config, SSH config, and other dotfiles for
security issues and best practices. Zero dependencies.

Supported files:
  - Shell: .bashrc, .zshrc, .bash_profile, .profile, .bash_aliases
  - Git: .gitconfig, .gitignore_global
  - SSH: .ssh/config, .ssh/authorized_keys
  - Credentials: .netrc, .npmrc, .pypirc, .docker/config.json
  - History: .bash_history, .zsh_history

Rules:
  DA01 - Hardcoded secrets/tokens in shell config
  DA02 - Unsafe PATH (writable directories first)
  DA03 - eval of variables (code injection risk)
  DA04 - Exposed credentials in aliases
  DA05 - History not configured securely
  DA06 - Git email exposed in config
  DA07 - Git aliases with shell commands
  DA08 - SSH ForwardAgent enabled globally
  DA09 - SSH weak key settings
  DA10 - Plain text passwords in .netrc
  DA11 - Auth tokens in npm/pypi config
  DA12 - Overly permissive file permissions
  DA13 - Docker credentials exposed
  DA14 - Sensitive commands in history
  DA15 - Missing recommended security settings

Usage:
  dotaudit                     Audit common dotfiles in $HOME
  dotaudit ~/.bashrc           Audit specific file
  dotaudit --check             Exit non-zero if issues found
  dotaudit --json              Output JSON format
"""

import sys
import os
import re
import json
import stat
import argparse
from typing import Dict, List, Tuple, Set, Any, Optional
from dataclasses import dataclass, field
from pathlib import Path

__version__ = "1.0.0"

# Severity levels
CRITICAL = "critical"
HIGH = "high"
MEDIUM = "medium"
LOW = "low"
INFO = "info"

SEVERITY_ORDER = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4}

@dataclass
class Finding:
    rule: str
    message: str
    severity: str
    file: str
    line: int = 0
    context: str = ""
    suggestion: str = ""

@dataclass
class AuditResult:
    files_checked: int = 0
    findings: List[Finding] = field(default_factory=list)
    stats: Dict[str, Any] = field(default_factory=dict)

# Secret patterns
SECRET_PATTERNS = [
    (re.compile(r'AKIA[0-9A-Z]{16}'), "AWS Access Key"),
    (re.compile(r'ghp_[a-zA-Z0-9]{36}'), "GitHub PAT"),
    (re.compile(r'gho_[a-zA-Z0-9]{36}'), "GitHub OAuth"),
    (re.compile(r'github_pat_[a-zA-Z0-9_]{22,}'), "GitHub PAT (new)"),
    (re.compile(r'sk-[a-zA-Z0-9]{48}'), "OpenAI Key"),
    (re.compile(r'sk-ant-[a-zA-Z0-9_-]+'), "Anthropic Key"),
    (re.compile(r'xox[baprs]-[a-zA-Z0-9-]+'), "Slack Token"),
    (re.compile(r'-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----'), "Private Key"),
    (re.compile(r'export\s+\w*(PASSWORD|SECRET|TOKEN|KEY|CREDENTIAL)\w*\s*=\s*["\'][^"\']{8,}["\']', re.IGNORECASE), "Exported Secret"),
    (re.compile(r'(PASSWORD|SECRET|API_KEY|AUTH_TOKEN)\s*=\s*["\'][^"\']{8,}["\']', re.IGNORECASE), "Hardcoded Secret"),
]

# Dangerous shell patterns
DANGEROUS_PATTERNS = [
    (re.compile(r'\beval\s+"\$'), "eval with variable expansion"),
    (re.compile(r'\beval\s+\$'), "eval with variable"),
    (re.compile(r'`\$\{?\w+'), "command substitution with variable"),
    (re.compile(r'\$\(\s*\$\{?\w+'), "nested command with variable"),
]

# Sensitive history patterns
HISTORY_SENSITIVE = [
    re.compile(r'password\s*=', re.IGNORECASE),
    re.compile(r'--password[=\s]', re.IGNORECASE),
    re.compile(r'-p\s+\S+.*mysql', re.IGNORECASE),
    re.compile(r'curl.*-u\s+\S+:\S+', re.IGNORECASE),
    re.compile(r'curl.*--user\s+\S+:\S+', re.IGNORECASE),
    re.compile(r'AWS_SECRET', re.IGNORECASE),
    re.compile(r'GITHUB_TOKEN', re.IGNORECASE),
    re.compile(r'Bearer\s+[a-zA-Z0-9_-]{20,}', re.IGNORECASE),
]


class DotfilesAuditor:
    """Audits dotfiles for security and quality issues."""
    
    def __init__(self, home_dir: str = None):
        self.home = Path(home_dir or os.environ.get("HOME", "~")).expanduser()
        self.findings: List[Finding] = []
        self.files_checked = 0
        self.stats = {
            "shell_configs": 0,
            "git_configs": 0,
            "ssh_configs": 0,
            "credential_files": 0,
            "history_files": 0,
        }
    
    def add_finding(self, rule: str, message: str, severity: str, 
                    file: str, line: int = 0, context: str = "", 
                    suggestion: str = ""):
        """Add a finding."""
        self.findings.append(Finding(
            rule=rule,
            message=message,
            severity=severity,
            file=file,
            line=line,
            context=context[:80] if context else "",
            suggestion=suggestion
        ))
    
    def audit_all(self) -> AuditResult:
        """Audit all common dotfiles."""
        # Shell configs
        shell_files = [
            ".bashrc", ".bash_profile", ".profile", 
            ".zshrc", ".zprofile", ".zshenv",
            ".bash_aliases", ".aliases"
        ]
        for f in shell_files:
            path = self.home / f
            if path.exists():
                self.audit_shell_config(path)
        
        # Git config
        git_files = [".gitconfig", ".gitignore_global"]
        for f in git_files:
            path = self.home / f
            if path.exists():
                self.audit_git_config(path)
        
        # SSH config
        ssh_dir = self.home / ".ssh"
        if ssh_dir.exists():
            if (ssh_dir / "config").exists():
                self.audit_ssh_config(ssh_dir / "config")
            self.audit_ssh_permissions(ssh_dir)
        
        # Credential files
        cred_files = [
            (".netrc", self.audit_netrc),
            (".npmrc", self.audit_npmrc),
            (".pypirc", self.audit_pypirc),
            (".docker/config.json", self.audit_docker_config),
        ]
        for f, auditor in cred_files:
            path = self.home / f
            if path.exists():
                auditor(path)
        
        # History files (limited check)
        history_files = [".bash_history", ".zsh_history"]
        for f in history_files:
            path = self.home / f
            if path.exists():
                self.audit_history(path)
        
        return AuditResult(
            files_checked=self.files_checked,
            findings=self.findings,
            stats=self.stats
        )
    
    def audit_file(self, path: Path) -> AuditResult:
        """Audit a specific file."""
        if not path.exists():
            self.add_finding("ERR", f"File not found: {path}", HIGH, str(path))
            return AuditResult(findings=self.findings)
        
        name = path.name
        
        # Dispatch based on filename
        if name in (".bashrc", ".bash_profile", ".profile", ".zshrc", 
                    ".zprofile", ".zshenv", ".bash_aliases", ".aliases"):
            self.audit_shell_config(path)
        elif name == ".gitconfig":
            self.audit_git_config(path)
        elif name == "config" and ".ssh" in str(path):
            self.audit_ssh_config(path)
        elif name == ".netrc":
            self.audit_netrc(path)
        elif name == ".npmrc":
            self.audit_npmrc(path)
        elif name == ".pypirc":
            self.audit_pypirc(path)
        elif name == "config.json" and ".docker" in str(path):
            self.audit_docker_config(path)
        elif "history" in name.lower():
            self.audit_history(path)
        else:
            # Generic scan
            self.audit_generic(path)
        
        return AuditResult(
            files_checked=self.files_checked,
            findings=self.findings,
            stats=self.stats
        )
    
    def audit_shell_config(self, path: Path):
        """Audit shell configuration files."""
        self.files_checked += 1
        self.stats["shell_configs"] += 1
        
        try:
            content = path.read_text(encoding='utf-8', errors='replace')
            lines = content.splitlines()
        except Exception as e:
            self.add_finding("ERR", f"Could not read: {e}", HIGH, str(path))
            return
        
        filename = str(path)
        
        for i, line in enumerate(lines, 1):
            # Skip comments
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            
            # DA01 - Hardcoded secrets
            for pattern, name in SECRET_PATTERNS:
                if pattern.search(line):
                    self.add_finding(
                        "DA01", f"Hardcoded {name} detected",
                        CRITICAL, filename, i, stripped,
                        "Remove secrets, use a secrets manager or env vars"
                    )
            
            # DA02 - Unsafe PATH (. at start or early in PATH)
            if re.search(r'PATH\s*=\s*["\']?\.:', line) or re.search(r'PATH\s*=.*:\.:', line):
                self.add_finding(
                    "DA02", "Current directory (.) in PATH before system dirs",
                    HIGH, filename, i, stripped,
                    "Put . at end of PATH or remove it entirely"
                )
            
            # Check for writable world PATH entries
            path_match = re.search(r'PATH\s*=\s*["\']?([^"\']+)', line)
            if path_match:
                for p in path_match.group(1).split(":"):
                    p = p.strip().replace("$HOME", str(self.home))
                    if p and os.path.isdir(p):
                        try:
                            mode = os.stat(p).st_mode
                            if mode & stat.S_IWOTH:
                                self.add_finding(
                                    "DA02", f"World-writable directory in PATH: {p}",
                                    HIGH, filename, i, stripped,
                                    "Fix permissions: chmod o-w " + p
                                )
                        except:
                            pass
            
            # DA03 - Dangerous eval
            for pattern, name in DANGEROUS_PATTERNS:
                if pattern.search(line):
                    self.add_finding(
                        "DA03", f"{name} - potential code injection",
                        MEDIUM, filename, i, stripped,
                        "Avoid eval with user-controlled variables"
                    )
            
            # DA04 - Credentials in aliases
            if re.match(r'\s*alias\s+\w+\s*=', line):
                # Check for various credential patterns
                cred_patterns = [
                    r'(password|token|secret|key)\s*[=:]\s*\S+',  # key=value
                    r'-u\s+\S+:\S+',  # curl -u user:pass
                    r'--user\s+\S+:\S+',  # curl --user user:pass
                    r':[a-zA-Z0-9_-]{8,}@',  # user:token@host
                ]
                for pattern in cred_patterns:
                    if re.search(pattern, line, re.IGNORECASE):
                        self.add_finding(
                            "DA04", "Credential appears in alias definition",
                            HIGH, filename, i, stripped,
                            "Don't embed credentials in aliases"
                        )
                        break
        
        # DA05 - History settings
        if ".bashrc" in filename or ".zshrc" in filename:
            has_histsize = "HISTSIZE" in content
            has_histfilesize = "HISTFILESIZE" in content or "SAVEHIST" in content
            has_histcontrol = "HISTCONTROL" in content or "HIST_IGNORE" in content
            
            if not has_histcontrol:
                self.add_finding(
                    "DA05", "No history filtering configured",
                    LOW, filename, 0, "",
                    "Add HISTCONTROL=ignoreboth or setopt HIST_IGNORE_SPACE"
                )
        
        # DA15 - Security recommendations
        if ".bashrc" in filename:
            if "set -o noclobber" not in content:
                self.add_finding(
                    "DA15", "noclobber not set (can overwrite files with >)",
                    INFO, filename, 0, "",
                    "Add 'set -o noclobber' to prevent accidental overwrites"
                )
    
    def audit_git_config(self, path: Path):
        """Audit git configuration."""
        self.files_checked += 1
        self.stats["git_configs"] += 1
        
        try:
            content = path.read_text(encoding='utf-8', errors='replace')
            lines = content.splitlines()
        except Exception as e:
            self.add_finding("ERR", f"Could not read: {e}", HIGH, str(path))
            return
        
        filename = str(path)
        in_alias_section = False
        
        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            
            # Track sections
            if stripped.startswith("[alias]"):
                in_alias_section = True
            elif stripped.startswith("[") and not stripped.startswith("[alias"):
                in_alias_section = False
            
            # DA06 - Email exposure
            if "email" in line.lower() and "@" in line:
                # Just info - not necessarily a problem
                self.add_finding(
                    "DA06", "Email address in git config",
                    INFO, filename, i, stripped,
                    "Consider using a private email for public commits"
                )
            
            # DA07 - Shell commands in aliases
            if in_alias_section and "!" in line:
                if re.search(r'=\s*["\']?!', line):
                    self.add_finding(
                        "DA07", "Git alias executes shell command",
                        LOW, filename, i, stripped,
                        "Review shell aliases for security"
                    )
            
            # Check for secrets
            for pattern, name in SECRET_PATTERNS[:6]:  # Common token patterns
                if pattern.search(line):
                    self.add_finding(
                        "DA01", f"Hardcoded {name} in git config",
                        CRITICAL, filename, i, stripped,
                        "Use credential helpers instead of hardcoded tokens"
                    )
    
    def audit_ssh_config(self, path: Path):
        """Audit SSH configuration."""
        self.files_checked += 1
        self.stats["ssh_configs"] += 1
        
        try:
            content = path.read_text(encoding='utf-8', errors='replace')
            lines = content.splitlines()
        except Exception as e:
            self.add_finding("ERR", f"Could not read: {e}", HIGH, str(path))
            return
        
        filename = str(path)
        current_host = "*"
        
        for i, line in enumerate(lines, 1):
            stripped = line.strip().lower()
            
            # Track Host blocks
            if stripped.startswith("host "):
                current_host = stripped.split()[1] if len(stripped.split()) > 1 else "*"
            
            # DA08 - ForwardAgent
            if "forwardagent yes" in stripped:
                severity = HIGH if current_host == "*" else MEDIUM
                self.add_finding(
                    "DA08", f"ForwardAgent enabled for {current_host}",
                    severity, filename, i, line.strip(),
                    "Only enable ForwardAgent for trusted hosts"
                )
            
            # DA09 - Weak settings
            if "stricthostkeychecking no" in stripped:
                self.add_finding(
                    "DA09", "StrictHostKeyChecking disabled",
                    HIGH, filename, i, line.strip(),
                    "Don't disable host key checking"
                )
            
            if "userknownhostsfile /dev/null" in stripped:
                self.add_finding(
                    "DA09", "Known hosts file disabled",
                    HIGH, filename, i, line.strip(),
                    "Don't disable known hosts tracking"
                )
    
    def audit_ssh_permissions(self, ssh_dir: Path):
        """Check SSH directory permissions."""
        try:
            dir_mode = ssh_dir.stat().st_mode
            if dir_mode & (stat.S_IRWXG | stat.S_IRWXO):
                self.add_finding(
                    "DA12", "SSH directory has group/world permissions",
                    HIGH, str(ssh_dir), 0, f"Mode: {oct(dir_mode)}",
                    "Run: chmod 700 ~/.ssh"
                )
            
            # Check key files
            for key_file in ssh_dir.glob("id_*"):
                if key_file.suffix == ".pub":
                    continue
                mode = key_file.stat().st_mode
                if mode & (stat.S_IRWXG | stat.S_IRWXO):
                    self.add_finding(
                        "DA12", f"Private key has loose permissions: {key_file.name}",
                        CRITICAL, str(key_file), 0, f"Mode: {oct(mode)}",
                        f"Run: chmod 600 {key_file}"
                    )
        except Exception:
            pass
    
    def audit_netrc(self, path: Path):
        """Audit .netrc file."""
        self.files_checked += 1
        self.stats["credential_files"] += 1
        
        # Check permissions first
        try:
            mode = path.stat().st_mode
            if mode & (stat.S_IRWXG | stat.S_IRWXO):
                self.add_finding(
                    "DA12", ".netrc has group/world permissions",
                    CRITICAL, str(path), 0, f"Mode: {oct(mode)}",
                    "Run: chmod 600 ~/.netrc"
                )
        except:
            pass
        
        try:
            content = path.read_text(encoding='utf-8', errors='replace')
        except:
            return
        
        # DA10 - Plain text passwords
        if "password" in content.lower():
            self.add_finding(
                "DA10", "Plain text password in .netrc",
                HIGH, str(path), 0, "",
                "Consider using credential helpers or tokens"
            )
    
    def audit_npmrc(self, path: Path):
        """Audit .npmrc file."""
        self.files_checked += 1
        self.stats["credential_files"] += 1
        
        try:
            content = path.read_text(encoding='utf-8', errors='replace')
            lines = content.splitlines()
        except:
            return
        
        for i, line in enumerate(lines, 1):
            # DA11 - Auth tokens
            if "_authToken=" in line or "_auth=" in line:
                self.add_finding(
                    "DA11", "NPM auth token in config file",
                    HIGH, str(path), i, line[:40] + "...",
                    "Use npm login or environment variables"
                )
    
    def audit_pypirc(self, path: Path):
        """Audit .pypirc file."""
        self.files_checked += 1
        self.stats["credential_files"] += 1
        
        # Check permissions
        try:
            mode = path.stat().st_mode
            if mode & (stat.S_IRWXG | stat.S_IRWXO):
                self.add_finding(
                    "DA12", ".pypirc has group/world permissions",
                    HIGH, str(path), 0, f"Mode: {oct(mode)}",
                    "Run: chmod 600 ~/.pypirc"
                )
        except:
            pass
        
        try:
            content = path.read_text(encoding='utf-8', errors='replace')
        except:
            return
        
        if "password" in content.lower():
            self.add_finding(
                "DA11", "Password in .pypirc",
                HIGH, str(path), 0, "",
                "Use API tokens instead of passwords"
            )
    
    def audit_docker_config(self, path: Path):
        """Audit Docker config."""
        self.files_checked += 1
        self.stats["credential_files"] += 1
        
        try:
            content = path.read_text(encoding='utf-8', errors='replace')
            data = json.loads(content)
        except:
            return
        
        # DA13 - Docker credentials
        if "auths" in data and data["auths"]:
            for registry, auth_data in data["auths"].items():
                if "auth" in auth_data:
                    self.add_finding(
                        "DA13", f"Docker credentials for {registry}",
                        MEDIUM, str(path), 0, "",
                        "Consider using credential helpers (credsStore)"
                    )
        
        if "credsStore" not in data:
            self.add_finding(
                "DA13", "Docker not using credential store",
                LOW, str(path), 0, "",
                "Configure credsStore for secure credential storage"
            )
    
    def audit_history(self, path: Path):
        """Audit shell history files."""
        self.files_checked += 1
        self.stats["history_files"] += 1
        
        try:
            content = path.read_text(encoding='utf-8', errors='replace')
            lines = content.splitlines()[-1000:]  # Only check recent history
        except:
            return
        
        sensitive_count = 0
        examples = []
        
        for line in lines:
            for pattern in HISTORY_SENSITIVE:
                if pattern.search(line):
                    sensitive_count += 1
                    if len(examples) < 3:
                        # Redact the actual values
                        redacted = re.sub(r'(password|token|secret|key)\s*[=:]\s*\S+', 
                                         r'\1=***REDACTED***', line, flags=re.IGNORECASE)
                        examples.append(redacted[:50])
                    break
        
        if sensitive_count > 0:
            self.add_finding(
                "DA14", f"Found {sensitive_count} potentially sensitive commands in history",
                MEDIUM, str(path), 0, "; ".join(examples),
                "Clear history: history -c or use HISTCONTROL=ignorespace"
            )
    
    def audit_generic(self, path: Path):
        """Generic audit for any file."""
        self.files_checked += 1
        
        try:
            content = path.read_text(encoding='utf-8', errors='replace')
            lines = content.splitlines()
        except:
            return
        
        filename = str(path)
        
        for i, line in enumerate(lines, 1):
            for pattern, name in SECRET_PATTERNS:
                if pattern.search(line):
                    self.add_finding(
                        "DA01", f"Hardcoded {name} detected",
                        CRITICAL, filename, i, line[:60],
                        "Remove secrets from config files"
                    )


def calculate_score(findings: List[Finding]) -> Tuple[int, str]:
    """Calculate a score and grade from findings."""
    if not findings:
        return 100, "A+"
    
    deductions = {
        CRITICAL: 25,
        HIGH: 15,
        MEDIUM: 8,
        LOW: 3,
        INFO: 1
    }
    
    total_deduction = sum(deductions.get(f.severity, 0) for f in findings)
    score = max(0, 100 - total_deduction)
    
    if score >= 95:
        grade = "A+"
    elif score >= 90:
        grade = "A"
    elif score >= 85:
        grade = "A-"
    elif score >= 80:
        grade = "B+"
    elif score >= 75:
        grade = "B"
    elif score >= 70:
        grade = "B-"
    elif score >= 65:
        grade = "C+"
    elif score >= 60:
        grade = "C"
    elif score >= 55:
        grade = "C-"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"
    
    return score, grade


def filter_findings(findings: List[Finding], min_severity: str) -> List[Finding]:
    """Filter findings by minimum severity."""
    min_level = SEVERITY_ORDER.get(min_severity, 4)
    return [f for f in findings if SEVERITY_ORDER.get(f.severity, 4) <= min_level]


def print_results(result: AuditResult, verbose: bool = False):
    """Print results to stdout."""
    print(f"\n🔍 Dotfiles Audit")
    print(f"   Files checked: {result.files_checked}")
    print("=" * 50)
    
    if result.findings:
        for finding in sorted(result.findings, 
                            key=lambda f: (SEVERITY_ORDER.get(f.severity, 4), f.file)):
            icon = {
                CRITICAL: "🔴",
                HIGH: "🟠",
                MEDIUM: "🟡",
                LOW: "🔵",
                INFO: "⚪"
            }.get(finding.severity, "⚪")
            
            loc = f"L{finding.line}" if finding.line else ""
            print(f"{icon} [{finding.rule}] {finding.message}")
            print(f"   📁 {finding.file} {loc}")
            if verbose and finding.context:
                print(f"   📝 {finding.context}")
            if verbose and finding.suggestion:
                print(f"   💡 {finding.suggestion}")
    else:
        print("✅ No issues found!")
    
    score, grade = calculate_score(result.findings)
    
    print("=" * 50)
    print(f"📊 {len(result.findings)} findings")
    
    grade_icon = {
        "A+": "🏆", "A": "🥇", "A-": "🥇",
        "B+": "🥈", "B": "🥈", "B-": "🥈",
        "C+": "🥉", "C": "🥉", "C-": "🥉",
        "D": "⚠️", "F": "❌"
    }.get(grade, "")
    
    print(f"\n{grade_icon} Grade: {grade} ({score}/100)")


def output_json(result: AuditResult):
    """Output results as JSON."""
    score, grade = calculate_score(result.findings)
    
    output = {
        "version": __version__,
        "files_checked": result.files_checked,
        "score": score,
        "grade": grade,
        "stats": result.stats,
        "findings": [
            {
                "rule": f.rule,
                "message": f.message,
                "severity": f.severity,
                "file": f.file,
                "line": f.line,
                "context": f.context,
                "suggestion": f.suggestion
            }
            for f in result.findings
        ]
    }
    
    print(json.dumps(output, indent=2))


def main():
    parser = argparse.ArgumentParser(
        description="Dotfiles Security & Quality Auditor",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Rules:
  DA01  Hardcoded secrets/tokens (CRITICAL)
  DA02  Unsafe PATH configuration (HIGH)
  DA03  Dangerous eval usage (MEDIUM)
  DA04  Credentials in aliases (HIGH)
  DA05  History not secure (LOW)
  DA06  Email in git config (INFO)
  DA07  Shell commands in git aliases (LOW)
  DA08  SSH ForwardAgent enabled (HIGH/MEDIUM)
  DA09  Weak SSH settings (HIGH)
  DA10  Passwords in .netrc (HIGH)
  DA11  Auth tokens in npm/pypirc (HIGH)
  DA12  Loose file permissions (CRITICAL/HIGH)
  DA13  Docker credentials exposed (MEDIUM)
  DA14  Sensitive commands in history (MEDIUM)
  DA15  Missing security settings (INFO)

Examples:
  dotaudit                    Audit all dotfiles in $HOME
  dotaudit ~/.bashrc          Audit specific file
  dotaudit --check            Exit 1 if critical/high issues
  dotaudit --json             JSON output
        """
    )
    
    parser.add_argument("files", nargs="*", default=[],
                        help="Specific files to audit (default: all dotfiles in $HOME)")
    parser.add_argument("--home", default=None,
                        help="Home directory to scan (default: $HOME)")
    parser.add_argument("--check", action="store_true",
                        help="Exit with code 1 if critical/high issues found")
    parser.add_argument("--min-severity", choices=[CRITICAL, HIGH, MEDIUM, LOW, INFO],
                        default=INFO, help="Minimum severity to report")
    parser.add_argument("--json", action="store_true",
                        help="Output JSON format")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Show context and suggestions")
    parser.add_argument("--ignore", action="append", default=[],
                        help="Rules to ignore (can be repeated)")
    parser.add_argument("--version", action="version", version=f"dotaudit {__version__}")
    
    args = parser.parse_args()
    
    auditor = DotfilesAuditor(args.home)
    
    if args.files:
        # Audit specific files
        for f in args.files:
            auditor.audit_file(Path(f).expanduser())
        result = AuditResult(
            files_checked=auditor.files_checked,
            findings=auditor.findings,
            stats=auditor.stats
        )
    else:
        # Audit all dotfiles
        result = auditor.audit_all()
    
    # Filter findings
    result.findings = filter_findings(result.findings, args.min_severity)
    if args.ignore:
        result.findings = [f for f in result.findings if f.rule not in args.ignore]
    
    # Output
    if args.json:
        output_json(result)
    else:
        print_results(result, verbose=args.verbose)
    
    # Check mode
    if args.check:
        critical_high = [f for f in result.findings 
                        if f.severity in (CRITICAL, HIGH)]
        if critical_high:
            sys.exit(1)


if __name__ == "__main__":
    main()
