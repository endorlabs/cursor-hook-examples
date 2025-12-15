# Malware Audit Hooks - Test Suite

This directory contains test files and test inputs for all supported package ecosystems.

## Supported Ecosystems

The malware audit hooks support the following package managers and ecosystems:

| Ecosystem | Package Manager(s) | Manifest Files | Ecosystem Prefix |
|-----------|-------------------|----------------|------------------|
| **JavaScript/Node.js** | npm, yarn, pnpm, bun | `package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` | `npm://` |
| **Python** | pip, poetry, pipenv, uv | `requirements.txt`, `pyproject.toml`, `Pipfile`, `poetry.lock` | `pypi://` |
| **Go** | go | `go.mod`, `go.sum` | `go://` |
| **Rust** | cargo | `Cargo.toml`, `Cargo.lock` | `cargo://` |
| **Java** | maven, gradle | `pom.xml`, `build.gradle`, `build.gradle.kts` | `maven://` |
| **PHP** | composer | `composer.json`, `composer.lock` | `packagist://` |

## Directory Structure

```
tests/
├── README.md                 # This file
├── run_tests.sh              # Main test runner script
├── inputs/                   # JSON test inputs for hooks
│   ├── file-edit-inputs.json     # Test cases for afterFileEdit hook
│   └── shell-command-inputs.json # Test cases for preToolExecution hook
├── nodejs/                   # Node.js test manifest files
│   ├── package.json              # Clean dependencies
│   ├── package-malicious.json    # Contains known malicious package
│   ├── yarn.lock
│   └── pnpm-lock.yaml
├── python/                   # Python test manifest files
│   ├── requirements.txt          # Clean dependencies
│   ├── requirements-malicious.txt # Contains known malicious package
│   ├── pyproject.toml
│   ├── Pipfile
│   └── poetry.lock
├── go/                       # Go test manifest files
│   ├── go.mod
│   └── go.sum
├── rust/                     # Rust test manifest files
│   ├── Cargo.toml
│   └── Cargo.lock
├── java/                     # Java test manifest files
│   ├── pom.xml
│   ├── build.gradle
│   └── build.gradle.kts
└── php/                      # PHP test manifest files
    ├── composer.json
    └── composer.lock
```

## Running Tests

### Prerequisites

1. **jq** - JSON processor (required)
   ```bash
   # macOS
   brew install jq
   
   # Ubuntu/Debian
   sudo apt-get install jq
   ```

2. **endorctl** - Endor Labs CLI (required for API tests)
   - Follow [Endor Labs installation guide](https://docs.endorlabs.com/)

3. **Credentials** - Configure `/tmp/.env`:
   ```bash
   ENDOR_API=https://api.endorlabs.com
   ENDOR_TOKEN=your_token_here
   ```

### Run All Tests

```bash
chmod +x tests/run_tests.sh
./tests/run_tests.sh
```

### Run Individual Hook Tests

#### Test afterFileEdit Hook

```bash
# Clean package.json
cat tests/nodejs/package.json | jq -Rs '{file_path: "package.json", edits: [{new_string: .}]}' | \
  .cursor/hooks/malware-audit-hook.sh

# Malicious package.json
cat tests/nodejs/package-malicious.json | jq -Rs '{file_path: "package.json", edits: [{new_string: .}]}' | \
  .cursor/hooks/malware-audit-hook.sh

# Python requirements.txt
cat tests/python/requirements.txt | jq -Rs '{file_path: "requirements.txt", edits: [{new_string: .}]}' | \
  .cursor/hooks/malware-audit-hook.sh

# Go go.mod
cat tests/go/go.mod | jq -Rs '{file_path: "go.mod", edits: [{new_string: .}]}' | \
  .cursor/hooks/malware-audit-hook.sh
```

#### Test preToolExecution Hook

```bash
# npm install
echo '{"command": "npm install express@4.18.2"}' | .cursor/hooks/shell-malware-audit-hook.sh

# yarn add
echo '{"command": "yarn add react@18.2.0"}' | .cursor/hooks/shell-malware-audit-hook.sh

# pip install
echo '{"command": "pip install requests==2.31.0"}' | .cursor/hooks/shell-malware-audit-hook.sh

# go get
echo '{"command": "go get github.com/gin-gonic/gin@v1.9.1"}' | .cursor/hooks/shell-malware-audit-hook.sh

# cargo add
echo '{"command": "cargo add serde@1.0.193"}' | .cursor/hooks/shell-malware-audit-hook.sh

# composer require
echo '{"command": "composer require laravel/framework:10.0"}' | .cursor/hooks/shell-malware-audit-hook.sh

# mvn dependency:get
echo '{"command": "mvn dependency:get -Dartifact=org.springframework:spring-core:6.1.0"}' | .cursor/hooks/shell-malware-audit-hook.sh

# Known malicious package (should be denied)
echo '{"command": "npm install nyc-config@0.9.0"}' | .cursor/hooks/shell-malware-audit-hook.sh
```

## Test Cases

### Shell Command Patterns

The preToolExecution hook detects these command patterns:

| Package Manager | Command Pattern | Example |
|-----------------|-----------------|---------|
| npm | `npm install\|i\|add <pkg>@<ver>` | `npm install express@4.18.2` |
| yarn | `yarn add <pkg>@<ver>` | `yarn add react@18.2.0` |
| pnpm | `pnpm add\|install\|i <pkg>@<ver>` | `pnpm add vue@3.3.0` |
| bun | `bun add\|install\|i <pkg>@<ver>` | `bun add elysia@0.8.0` |
| pip | `pip\|pip3 install <pkg>==<ver>` | `pip install requests==2.31.0` |
| pip (module) | `python\|python3 -m pip install <pkg>==<ver>` | `python -m pip install django==5.0` |
| poetry | `poetry add <pkg>@\|==<ver>` | `poetry add flask@3.0.0` |
| pipenv | `pipenv install <pkg>==<ver>` | `pipenv install requests==2.31.0` |
| uv | `uv pip install\|add <pkg>==<ver>` | `uv pip install flask==3.0.0` |
| go | `go get\|install <pkg>@<ver>` | `go get github.com/gin-gonic/gin@v1.9.1` |
| cargo | `cargo add\|install <pkg>@<ver>` | `cargo add serde@1.0.193` |
| cargo | `cargo add\|install <pkg> --version <ver>` | `cargo add clap --version 4.4.11` |
| composer | `composer require <pkg>:<ver>` | `composer require laravel/framework:10.0` |
| maven | `mvn ... -Dartifact=<group>:<artifact>:<ver>` | `mvn dependency:get -Dartifact=org.springframework:spring-core:6.1.0` |

### Known Malicious Packages (for testing)

These packages are known to contain malware and can be used to test the detection:

| Ecosystem | Package | Version | Notes |
|-----------|---------|---------|-------|
| npm | `nyc-config` | `0.9.0` | Exfiltrates environment variables |
| npm | `ua-parser-js` | `0.7.29` | Compromised version |
| pypi | `ctx` | `2.1` | Steals AWS credentials |

⚠️ **Warning**: Never actually install these packages! They are for testing detection only.

## Expected Results

| Scenario | afterFileEdit | preToolExecution |
|----------|---------------|------------------|
| Clean dependency | Exit code 0 | `{"permission": "allow", ...}` |
| Malicious dependency | Exit code 1 | `{"permission": "deny", ...}` |
| Non-dependency file | Exit code 0 (skipped) | N/A |
| Non-package command | N/A | Exit code 0 (skipped) |
| Command without version | N/A | Exit code 0 (skipped) |

## Adding New Test Cases

### Adding a New Manifest File Test

1. Create a new directory under `tests/` for the ecosystem (if needed)
2. Add the manifest file with clean dependencies
3. Optionally add a `-malicious` variant with known malicious packages
4. Update the test runner if needed

### Adding a New Shell Command Test

1. Add test cases to `tests/inputs/shell-command-inputs.json`
2. Follow the existing format:
   ```json
   {
     "name": "new_test_case",
     "command": "package-manager install pkg@version",
     "expected_permission": "allow"
   }
   ```

## Troubleshooting

### Tests fail with "jq not found"

Install jq using your package manager.

### Tests fail with "endorctl not found"

Install the Endor Labs CLI. If you want to run tests without API calls, they will be skipped automatically.

### API tests return errors

Check that `/tmp/.env` contains valid `ENDOR_API` and `ENDOR_TOKEN` values.

### Hook scripts not found

Ensure the hooks are located at `.cursor/hooks/` relative to the project root.
