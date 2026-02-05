# dotaudit

**Dotfiles Security & Quality Auditor** — find secrets, misconfigurations, and security issues in your shell configs, SSH settings, and credential files. Zero dependencies.

[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-green.svg)]()

## Why?

Your dotfiles are a security goldmine for attackers:

- **Hardcoded tokens** → AWS keys, GitHub PATs exposed
- **Unsafe PATH** → Current directory (`.`) in PATH = hijacking risk
- **SSH ForwardAgent** → Enabled globally = credential theft
- **Loose permissions** → Private keys readable by everyone
- **History leaks** → Passwords in command history

Run `dotaudit` to find these issues before attackers do.

## Installation

```bash
# Copy the single file
curl -O https://raw.githubusercontent.com/kriskimmerle/dotaudit/main/dotaudit.py
chmod +x dotaudit.py

# Or clone
git clone https://github.com/kriskimmerle/dotaudit.git
```

## Usage

```bash
# Audit all dotfiles in $HOME
python dotaudit.py

# Audit specific file
python dotaudit.py ~/.bashrc

# Check mode (exit 1 if critical/high issues)
python dotaudit.py --check

# JSON output
python dotaudit.py --json

# Verbose with suggestions
python dotaudit.py -v
```

## Supported Files

| Category | Files |
|----------|-------|
| Shell | `.bashrc`, `.zshrc`, `.bash_profile`, `.profile`, `.bash_aliases` |
| Git | `.gitconfig`, `.gitignore_global` |
| SSH | `.ssh/config`, `.ssh/authorized_keys`, private keys |
| Credentials | `.netrc`, `.npmrc`, `.pypirc`, `.docker/config.json` |
| History | `.bash_history`, `.zsh_history` |

## Rules

| Rule | Severity | Description |
|------|----------|-------------|
| DA01 | CRITICAL | Hardcoded secrets/tokens |
| DA02 | HIGH | Unsafe PATH (`.` before system dirs, world-writable) |
| DA03 | MEDIUM | Dangerous `eval` with variables |
| DA04 | HIGH | Credentials in aliases |
| DA05 | LOW | History not configured securely |
| DA06 | INFO | Email in git config |
| DA07 | LOW | Shell commands in git aliases |
| DA08 | HIGH/MEDIUM | SSH ForwardAgent enabled |
| DA09 | HIGH | Weak SSH settings |
| DA10 | HIGH | Plain text passwords in .netrc |
| DA11 | HIGH | Auth tokens in npm/pypirc config |
| DA12 | CRITICAL/HIGH | Loose file permissions |
| DA13 | MEDIUM | Docker credentials exposed |
| DA14 | MEDIUM | Sensitive commands in history |
| DA15 | INFO | Missing security settings |

## Output

```
🔍 Dotfiles Audit
   Files checked: 8
==================================================
🔴 [DA01] Hardcoded AWS Access Key detected
   📁 /home/user/.bashrc L15
   📝 export AWS_ACCESS_KEY_ID="AKIA...
   💡 Remove secrets, use a secrets manager or env vars
🟠 [DA08] ForwardAgent enabled for *
   📁 /home/user/.ssh/config L3
   💡 Only enable ForwardAgent for trusted hosts
🟠 [DA12] Private key has loose permissions: id_rsa
   📁 /home/user/.ssh/id_rsa
   💡 Run: chmod 600 /home/user/.ssh/id_rsa
==================================================
📊 3 findings

❌ Grade: F (35/100)
```

## Common Issues

### Hardcoded Secrets (DA01)
```bash
# Bad
export GITHUB_TOKEN="ghp_xxxxxxxxxxxxx"

# Good
export GITHUB_TOKEN="$(cat ~/.secrets/github_token)"
# Or use a secrets manager
```

### Unsafe PATH (DA02)
```bash
# Bad - current directory first (hijacking risk)
export PATH=".:$HOME/bin:$PATH"

# Good - system paths first
export PATH="$HOME/bin:$PATH:."
```

### SSH ForwardAgent (DA08)
```ssh-config
# Bad - global
Host *
    ForwardAgent yes

# Good - specific hosts only
Host trusted-server
    ForwardAgent yes
```

## CI Integration

```yaml
- name: Audit Dotfiles
  run: |
    python dotaudit.py --check
```

## License

MIT
