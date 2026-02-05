#!/usr/bin/env python3
"""Tests for dotaudit."""

import tempfile
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from dotaudit import (
    DotfilesAuditor, calculate_score, filter_findings,
    Finding, CRITICAL, HIGH, MEDIUM, LOW, INFO
)


class TestDotfilesAuditor:
    """Test the DotfilesAuditor class."""
    
    def create_home(self, files: dict) -> Path:
        """Create a fake home directory with files."""
        tmpdir = tempfile.mkdtemp()
        for path, content in files.items():
            full_path = Path(tmpdir) / path
            full_path.parent.mkdir(parents=True, exist_ok=True)
            full_path.write_text(content)
        return Path(tmpdir)
    
    def cleanup(self, path: Path):
        import shutil
        shutil.rmtree(path, ignore_errors=True)
    
    # DA01 - Secrets
    def test_da01_aws_key(self):
        home = self.create_home({
            ".bashrc": 'export AWS_ACCESS_KEY_ID="AKIAIOSFODNN7EXAMPLE"'
        })
        try:
            auditor = DotfilesAuditor(home)
            auditor.audit_shell_config(home / ".bashrc")
            da01 = [f for f in auditor.findings if f.rule == "DA01"]
            assert len(da01) >= 1
            assert da01[0].severity == CRITICAL
        finally:
            self.cleanup(home)
    
    def test_da01_github_token(self):
        home = self.create_home({
            ".bashrc": 'export GITHUB_TOKEN="ghp_abcdefghijklmnopqrstuvwxyz0123456789"'
        })
        try:
            auditor = DotfilesAuditor(home)
            auditor.audit_shell_config(home / ".bashrc")
            da01 = [f for f in auditor.findings if f.rule == "DA01"]
            assert len(da01) >= 1
        finally:
            self.cleanup(home)
    
    def test_da01_clean(self):
        home = self.create_home({
            ".bashrc": '# Clean config\nexport PATH="$HOME/bin:$PATH"'
        })
        try:
            auditor = DotfilesAuditor(home)
            auditor.audit_shell_config(home / ".bashrc")
            da01 = [f for f in auditor.findings if f.rule == "DA01"]
            assert len(da01) == 0
        finally:
            self.cleanup(home)
    
    # DA02 - Unsafe PATH
    def test_da02_dot_in_path(self):
        home = self.create_home({
            ".bashrc": 'export PATH=".:$HOME/bin:$PATH"'
        })
        try:
            auditor = DotfilesAuditor(home)
            auditor.audit_shell_config(home / ".bashrc")
            da02 = [f for f in auditor.findings if f.rule == "DA02"]
            assert len(da02) >= 1
        finally:
            self.cleanup(home)
    
    def test_da02_safe_path(self):
        home = self.create_home({
            ".bashrc": 'export PATH="$HOME/bin:$PATH"'
        })
        try:
            auditor = DotfilesAuditor(home)
            auditor.audit_shell_config(home / ".bashrc")
            da02 = [f for f in auditor.findings if f.rule == "DA02"]
            assert len(da02) == 0
        finally:
            self.cleanup(home)
    
    # DA03 - Dangerous eval
    def test_da03_eval_variable(self):
        home = self.create_home({
            ".bashrc": 'eval "$USER_INPUT"'
        })
        try:
            auditor = DotfilesAuditor(home)
            auditor.audit_shell_config(home / ".bashrc")
            da03 = [f for f in auditor.findings if f.rule == "DA03"]
            assert len(da03) >= 1
        finally:
            self.cleanup(home)
    
    # DA04 - Credentials in aliases
    def test_da04_password_in_alias(self):
        home = self.create_home({
            ".bashrc": 'alias deploy="curl -u admin:password123 http://deploy"'
        })
        try:
            auditor = DotfilesAuditor(home)
            auditor.audit_shell_config(home / ".bashrc")
            da04 = [f for f in auditor.findings if f.rule == "DA04"]
            assert len(da04) >= 1
        finally:
            self.cleanup(home)
    
    # DA07 - Git shell aliases
    def test_da07_git_shell_alias(self):
        home = self.create_home({
            ".gitconfig": '[alias]\n    cleanup = !git branch -d $(git branch --merged)'
        })
        try:
            auditor = DotfilesAuditor(home)
            auditor.audit_git_config(home / ".gitconfig")
            da07 = [f for f in auditor.findings if f.rule == "DA07"]
            assert len(da07) >= 1
        finally:
            self.cleanup(home)
    
    # DA08 - SSH ForwardAgent
    def test_da08_forward_agent_global(self):
        home = self.create_home({
            ".ssh/config": 'Host *\n    ForwardAgent yes'
        })
        try:
            auditor = DotfilesAuditor(home)
            auditor.audit_ssh_config(home / ".ssh/config")
            da08 = [f for f in auditor.findings if f.rule == "DA08"]
            assert len(da08) >= 1
            assert da08[0].severity == HIGH
        finally:
            self.cleanup(home)
    
    def test_da08_forward_agent_specific(self):
        home = self.create_home({
            ".ssh/config": 'Host github.com\n    ForwardAgent yes'
        })
        try:
            auditor = DotfilesAuditor(home)
            auditor.audit_ssh_config(home / ".ssh/config")
            da08 = [f for f in auditor.findings if f.rule == "DA08"]
            assert len(da08) >= 1
            assert da08[0].severity == MEDIUM
        finally:
            self.cleanup(home)
    
    # DA09 - Weak SSH settings
    def test_da09_no_host_key_check(self):
        home = self.create_home({
            ".ssh/config": 'Host *\n    StrictHostKeyChecking no'
        })
        try:
            auditor = DotfilesAuditor(home)
            auditor.audit_ssh_config(home / ".ssh/config")
            da09 = [f for f in auditor.findings if f.rule == "DA09"]
            assert len(da09) >= 1
        finally:
            self.cleanup(home)
    
    # DA10 - Netrc passwords
    def test_da10_netrc_password(self):
        home = self.create_home({
            ".netrc": 'machine github.com login user password secret123'
        })
        try:
            auditor = DotfilesAuditor(home)
            auditor.audit_netrc(home / ".netrc")
            da10 = [f for f in auditor.findings if f.rule == "DA10"]
            assert len(da10) >= 1
        finally:
            self.cleanup(home)
    
    # DA11 - NPM tokens
    def test_da11_npm_token(self):
        home = self.create_home({
            ".npmrc": '//registry.npmjs.org/:_authToken=npm_abcdef123456'
        })
        try:
            auditor = DotfilesAuditor(home)
            auditor.audit_npmrc(home / ".npmrc")
            da11 = [f for f in auditor.findings if f.rule == "DA11"]
            assert len(da11) >= 1
        finally:
            self.cleanup(home)
    
    # DA13 - Docker credentials
    def test_da13_docker_auth(self):
        home = self.create_home({
            ".docker/config.json": '{"auths":{"registry.io":{"auth":"dXNlcjpwYXNz"}}}'
        })
        try:
            auditor = DotfilesAuditor(home)
            auditor.audit_docker_config(home / ".docker/config.json")
            da13 = [f for f in auditor.findings if f.rule == "DA13"]
            assert len(da13) >= 1
        finally:
            self.cleanup(home)
    
    # Full audit
    def test_audit_all_clean(self):
        home = self.create_home({
            ".bashrc": '# Clean bashrc\nexport EDITOR=vim',
            ".gitconfig": '[user]\n    name = Test',
        })
        try:
            auditor = DotfilesAuditor(home)
            result = auditor.audit_all()
            critical_high = [f for f in result.findings if f.severity in (CRITICAL, HIGH)]
            assert len(critical_high) == 0
        finally:
            self.cleanup(home)


class TestCalculateScore:
    """Test score calculation."""
    
    def test_perfect(self):
        score, grade = calculate_score([])
        assert score == 100
        assert grade == "A+"
    
    def test_critical(self):
        findings = [Finding("DA01", "test", CRITICAL, "/")]
        score, grade = calculate_score(findings)
        assert score == 75
    
    def test_high(self):
        findings = [Finding("DA02", "test", HIGH, "/")]
        score, grade = calculate_score(findings)
        assert score == 85


class TestFilterFindings:
    """Test finding filtering."""
    
    def test_filter_high(self):
        findings = [
            Finding("R1", "", CRITICAL, "/"),
            Finding("R2", "", HIGH, "/"),
            Finding("R3", "", LOW, "/"),
        ]
        filtered = filter_findings(findings, HIGH)
        assert len(filtered) == 2


def run_tests():
    """Run all tests."""
    import traceback
    
    test_classes = [
        TestDotfilesAuditor,
        TestCalculateScore,
        TestFilterFindings,
    ]
    
    total = 0
    passed = 0
    failed = []
    
    for test_class in test_classes:
        instance = test_class()
        methods = [m for m in dir(instance) if m.startswith('test_')]
        
        for method in methods:
            total += 1
            try:
                getattr(instance, method)()
                passed += 1
                print(f"  ✓ {test_class.__name__}.{method}")
            except Exception as e:
                failed.append((f"{test_class.__name__}.{method}", str(e)))
                print(f"  ✗ {test_class.__name__}.{method}: {e}")
    
    print(f"\n{'='*60}")
    print(f"Results: {passed}/{total} tests passed")
    
    return len(failed) == 0


if __name__ == "__main__":
    success = run_tests()
    sys.exit(0 if success else 1)
