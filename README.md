# Protecting Cursor users from Malware Packages using Hooks

This repository contains a comprehensive set of Cursor hooks that audit dependencies for malware using Endor Labs' security scanning capabilities.

## OSS malware is a major software supply chain risk, and AI is now the custodian of the problem

Open source software malware is no longer rare. We hear about it in the news regularly. 
Empirical research analyzing malicious packages in the wild shows that attackers overwhelmingly target popular ecosystems with high install velocity and low human scrutiny. 
Studies have found that the number of reported malware advisories in the open source ecosystem is growing with attackers heavily targeting npm and the PyPI ecosystems.

Humans had to be conscious of the software they reused. With the growing trust of AI the same level of conscious decision making no longer applies.

Large portions of OSS malware execute at install time via setup scripts, lifecycle hooks, or initialization logic. One mistaken dependency can compromise a developers machine in an instant.  In AI-assisted workflows, that mistake can be made automatically.

If an AI assistant adds a dependency to package.json or requirements.txt, the risk may be introduced immediately. When npm install or pip install runs, the malware may already be executing. Malicious packages initially deceive developers and users to download and install them and then execute subsequent behaviors, such as implanting backdoors, stealing sensitive information, and downloading and executing payloads without user permission.

This is why pre-install interception matters.



## Overview

The hooks provide multi-layered malware detection by monitoring:
1. **File edits** to dependency manifests
2. **Shell commands** that install packages
3. **Session summaries** that report detected malware to Cursor's agent

This defense-in-depth approach ensures malicious packages are caught whether they're added through manifest edits or direct CLI installation.

**Note**: This implementation follows the [Cursor hooks specification](https://cursor.com/docs/agent/hooks) and integrates with Endor Labs for malware detection.

## Hooks

### 1. afterFileEdit Hook (`malware-audit-hook.sh`)

**Purpose**: Scans dependency manifest files after any edit operation.

**Trigger**: The hook executes after each file edit operation. The logic in the hook kicks in only after edits to dependency manifests (package.json, requirements.txt, go.mod, etc.)

**Behavior**:
- Extracts dependencies from the edited file content
- Queries Endor Labs' malware database for each dependency
- Since this is an afterFileEdit hook, the edit has already occurred and can not be blocked.
- Records detected malware packages to `./malware_detected_packages_<generation_id>.txt` this file will be picked up by the `stop` hook and its 
contents will be reported to Cursor's agent. 

**Input** (JSON via stdin):
```json
{
  "file_path": "package.json",
  "generation_id": "unique-session-id",
  "edits": [
    { "new_string": "{\"dependencies\": {\"express\": \"^4.18.0\"}}" }
  ]
}
```

**Output**:
- Exit code 0: Edit allowed (but this does not have any impact)
- Exit code 1: Edit blocked (malware detected) (has no impact)
- Status messages to stderr

---

### 2. beforeShellExecution Hook (`shell-malware-audit-hook.sh`)

**Purpose**: Intercepts package installation commands before execution to ensure that the packages are not known malware.

**Trigger**: Fires before any shell command execution. The logic in the hook activates only if it is a package installation command for the supported package managers. 

**Supported Package Managers**:
- **JavaScript/Node.js**: npm, yarn, pnpm, bun
- **Python**: pip, pip3, poetry, pipenv, uv
- **Go**: go get, go install
- **Rust**: cargo add, cargo install
- **PHP**: composer require
- **Java/Maven**: mvn dependency:get

**Behavior**:
- Parses commands to detect package installation patterns across all supported package managers
- Skips non-installation commands
- Queries Endor Labs' malware database for the package(s) being installed
- Denies command execution if malware is detected
- Allows clean packages to be installed

**Input** (JSON via stdin):
```json
{
  "command": "npm install lodash@4.17.21"
}
```

**Output** (JSON to stdout):
```json
{
  "permission": "allow|deny",
  "user_message": "Status message shown to user",
  "agent_message": "Status message for the agent"
}
```

**Supported Command Patterns**:
| Package Manager | Command Pattern | Ecosystem |
|----------------|-----------------|-----------|
| npm | `npm install\|i\|add <package>@<version>` | npm |
| yarn | `yarn add <package>@<version>` | npm |
| pnpm | `pnpm add\|install\|i <package>@<version>` | npm |
| bun | `bun add\|install\|i <package>@<version>` | npm |
| pip | `pip\|pip3 install <package>==<version>` | pypi |
| pip (via python) | `python -m pip install <package>==<version>` | pypi |
| poetry | `poetry add <package>@<version>` or `<package>==<version>` | pypi |
| pipenv | `pipenv install <package>==<version>` | pypi |
| uv | `uv pip install <package>==<version>` or `uv add <package>==<version>` | pypi |
| go | `go get\|install <package>@<version>` | go |
| cargo | `cargo add\|install <package>@<version>` or `--version <version>` | cargo |
| composer | `composer require <package>:<version>` | packagist |
| maven | `mvn ... -Dartifact=<groupId>:<artifactId>:<version>` | maven |

---

### 3. stop Hook (`session-end.sh`)

**Purpose**: Reports any malware detected during the session via a followup message.

**Trigger**: Fires at the end of a Cursor agent session

**Behavior**:
- Checks if `./malware_detected_packages_<generation_id>.txt` exists
- Reads the list of detected malware packages
- Sends a followup message to inform the agent about detected malware
- Advises the agent not to use the flagged packages
- Cleans up the detection file after reporting

**Output** (JSON to stdout):
```json
{
  "followup_message": "detected malware in the following packages: package@version you should not use these packages"
}
```

---

## Supported Manifest Files (afterFileEdit)

The afterFileEdit hook scans these dependency manifest files for malware:

| Manifest File | Ecosystem | Dependencies Extracted |
|--------------|-----------|----------------------|
| `package.json` | npm | `dependencies`, `devDependencies` |
| `package-lock.json` | npm | (detected but limited parsing) |
| `requirements.txt` | pypi | Package names with versions |
| `go.mod` | go | Module dependencies |
| `Cargo.toml` | cargo | Crate dependencies |
| `pom.xml` | maven | `<dependency>` blocks |
| `composer.json` | packagist | `require` dependencies |

**Note:** The following manifest files are commonly used but **not yet supported**:
- Lock files: `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `Cargo.lock`, `go.sum`, `composer.lock`, `gradle.lockfile`
- Python: `Pipfile`, `Pipfile.lock`, `pyproject.toml`
- Java/Gradle: `build.gradle`, `build.gradle.kts`

## How It Works

### Endor Labs Integration

All hooks use Endor Labs' `QueryMalware` API to check dependencies:

```bash
endorctl api create -r QueryMalware -n oss -d '{"spec":{"package_version_names":{"names":["npm://package@version"]}}}'
```

The API returns detailed malware information including:
- **Status**: `MALWARE`, `NOT_MALWARE`, or `NOT_FOUND`
- **Summary**: Brief description of the malware
- **Reasons**: Detailed explanations of why the package is flagged
- **References**: Links to security advisories and package information

### Ecosystem Prefixes

Dependencies are identified using ecosystem prefixes when querying the Endor Labs API:

| Prefix | Ecosystem | Example | Used By |
|--------|-----------|---------|---------|
| `npm://` | npm/yarn/pnpm/bun | `npm://express@4.18.0` | Both hooks |
| `pypi://` | pip/poetry/pipenv/uv | `pypi://requests@2.31.0` | Both hooks |
| `go://` | Go modules | `go://github.com/gin-gonic/gin@v1.9.0` | Both hooks |
| `cargo://` | Rust crates | `cargo://serde@1.0.0` | Both hooks |
| `maven://` | Maven (shell commands) | `maven://groupId:artifactId@version` | Shell hook |
| `mvn://` | Maven (pom.xml edits) | `mvn://groupId:artifactId:version` | File edit hook |
| `packagist://` | Composer/PHP | `packagist://laravel/framework@10.0.0` | Both hooks |

**Note:** The following ecosystems are supported by Endor Labs but not yet implemented in these hooks:
- `gem://` - RubyGems
- `nuget://` - NuGet (.NET)

## Security Policy

### Blocking Conditions
Hooks block operations when:
- **Condition A**: `verdict` field equals `"malware"`
- **Condition B**: Any hit has `status` field equals `"MALWARE"`

### Fail-Open Behavior
Hooks allow operations to continue when:
- Service errors occur (`endorctl_error`)
- Parse errors occur (`parse_error`)
- Unknown JSON objects are encountered
- `endorctl` is not installed

## Installation

1. **Copy the hook scripts** to your Cursor hooks directory:
   ```bash
   mkdir -p ~/.cursor/hooks
   cp malware-audit-hook.sh ~/.cursor/hooks/
   cp shell-malware-audit-hook.sh ~/.cursor/hooks/
   cp session-end.sh ~/.cursor/hooks/
   chmod +x ~/.cursor/hooks/*.sh
   ```

2. **Install dependencies** (BOTH REQUIRED):
   ```bash
   # Install jq for JSON parsing
   # macOS
   brew install jq
   
   # Ubuntu/Debian
   sudo apt-get install jq
   
   # CentOS/RHEL
   sudo yum install jq
   
   # Install endorctl from Endor Labs (ESSENTIAL - hooks won't work without it)
   # Follow Endor Labs installation instructions
   # https://docs.api.endorlabs.com/endorctl/install-and-configure/
   ```

3. **Configure endorctl authentication**:
   
   The hooks use `endorctl` directly for API calls. Instal `endorctl`  and setup authentication according to the [endorctl documentation](https://docs.api.endorlabs.com/endorctl/install-and-configure/). In particular follow the `endorctl init` method

4. **Configure Cursor hooks** by creating `~/.cursor/hooks/hooks.json`:
   ```json
   {
     "version": 1,
     "hooks": {
       "afterFileEdit": [
         {
           "command": "~/.cursor/hooks/malware-audit-hook.sh"
         }
       ],
       "beforeShellExecution": [
         {
           "command": "~/.cursor/hooks/shell-malware-audit-hook.sh",
           "tools": ["terminal"]
         }
       ],
       "sessionEnd": [
         {
           "command": "~/.cursor/hooks/session-end.sh"
         }
       ]
     }
   }
   ```

5. **Restart Cursor** to activate the hooks

## Testing

### Test afterFileEdit Hook

```bash
# Test with a clean package.json
echo '{"file_path": "package.json", "generation_id": "test-123", "edits": [{"new_string": "{\"dependencies\": {\"express\": \"^4.18.0\"}}"}]}' | ./malware-audit-hook.sh

# Test with a known malicious package (nyc-config@0.9.0)
echo '{"file_path": "package.json", "generation_id": "test-123", "edits": [{"new_string": "{\"dependencies\": {\"nyc-config\": \"0.9.0\"}}"}]}' | ./malware-audit-hook.sh
```

### Test beforeShellExecution Hook

```bash
# Test with clean packages across different package managers
echo '{"command": "npm install express@4.18.0"}' | ./shell-malware-audit-hook.sh
echo '{"command": "pip install requests==2.31.0"}' | ./shell-malware-audit-hook.sh
echo '{"command": "cargo add serde@1.0.0"}' | ./shell-malware-audit-hook.sh

# Test with a known malicious package
echo '{"command": "npm install nyc-config@0.9.0"}' | ./shell-malware-audit-hook.sh

# Test with a non-installation command (should skip)
echo '{"command": "ls -la"}' | ./shell-malware-audit-hook.sh
```

### Test sessionEnd Hook

```bash
# Test with no malware detected
rm -f ./malware_detected_packages_test-123.txt
echo '{"generation_id": "test-123"}' | ./session-end.sh

# Test with malware detected
echo "malicious-pkg@1.0.0" > ./malware_detected_packages_test-123.txt
echo '{"generation_id": "test-123"}' | ./session-end.sh
```

### Expected Results

- ✅ Clean dependencies: Edit/command allowed (exit code 0)
- ❌ Malicious dependencies: Edit/command blocked (exit code 1)
- ⏭️ Non-dependency files/Non-installation commands: Skipped (exit code 0)

## Output Examples

### afterFileEdit - Clean Dependencies
```
Scanning 2 dependencies for malware using Endor Labs...
Malware audit: 0 findings (2 deps scanned)
Scanned dependencies:
  • npm://express@^4.18.0
  • npm://lodash@^4.17.21
```

### afterFileEdit - Malware Detected
```
Scanning 1 dependencies for malware using Endor Labs...
🚨 MALWARE DETECTED: npm://nyc-config@0.9.0
  • Package: nyc-config@0.9.0
  • Status: MALWARE
  • Summary: Malicious code in nyc-config (npm)
  • Reasons:
    - The package has an install script, which may indicate an attempt to execute arbitrary code.
    - The package contains code that exfiltrates sensitive data.
❌ BLOCKING: Malware detected in dependencies. Edit operation cancelled.
```

### beforeShellExecution - Command Blocked
```json
{
  "permission": "deny",
  "user_message": "Malware detected in command. Command blocked. npm://nyc-config@0.9.0",
  "agent_message": "Malware detected in command. Command blocked. npm://nyc-config@0.9.0"
}
```

### sessionEnd - Malware Summary
```json
{
  "followup_message": "detected malware in the following packages: nyc-config@0.9.0 you should not use these packages"
}
```

## Files

| File | Hook Type | Description |
|------|-----------|-------------|
| `malware-audit-hook.sh` | afterFileEdit | Scans edited dependency files |
| `shell-malware-audit-hook.sh` | beforeShellExecution | Intercepts package installation commands |
| `session-end.sh` | sessionEnd | Reports session malware summary |
| `hooks.json` | Configuration | Cursor hooks configuration |
| `README.md` | Documentation | This file |

## Requirements

- Bash 4.0 or later
- `jq` for JSON parsing
- `endorctl` CLI tool from Endor Labs for malware detection (**ESSENTIAL**)
- Valid Endor Labs authentication

## Security Considerations

- Hooks fail open on errors to avoid blocking legitimate development work
- All malware detection is performed by the Endor Labs external service
- Hooks only enforce policy based on service responses
- No sensitive data is logged or stored by the hooks themselves
- Authentication is handled by `endorctl` using its standard authentication mechanisms

## Troubleshooting

### Common Issues

1. **jq not found**: Install jq using your package manager
2. **Permission denied**: Make sure scripts are executable (`chmod +x`)
3. **endorctl not found**: Install endorctl and ensure it's in PATH
4. **API errors**: Verify Endor Labs authentication with `endorctl login` or check environment variables
5. **Hooks not triggering**: Check `~/.cursor/hooks/hooks.json` configuration

### Debug Mode

To debug any hook, add `set -x` at the beginning of the script to enable verbose output:

```bash
#!/bin/bash
set -x  # Add this line for debug output
# ... rest of script
```

### Log Files

- `shell-malware-audit-hook.sh` logs API errors to `/tmp/endorctl.log`
- Detected malware packages are recorded in `./malware_detected_packages_<generation_id>.txt` (cleaned up at session end)

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                     Cursor Agent Session                        │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│   ┌─────────────┐    ┌──────────────────┐    ┌──────────────┐   │
│   │ File Edit   │───▶│ afterFileEdit    │───▶│ Endor Labs   │   │
│   │ (manifest)  │    │ Hook             │    │ API          │   │
│   └─────────────┘    └──────────────────┘    └──────────────┘   │
│                              │                       │          │
│                              ▼                       │          │
│                       ┌──────────────┐               │          │
│                       │ Block/Allow  │◀──────────────┘          │
│                       └──────────────┘                          │
│                                                                 │
│   ┌─────────────┐    ┌──────────────────┐    ┌──────────────┐   │
│   │ pkg install │───▶│ beforeShellExec  │───▶│ Endor Labs   │   │
│   │ command     │    │ Hook             │    │ API          │   │
│   └─────────────┘    └──────────────────┘    └──────────────┘   │
│                              │                       │          │
│                              ▼                       │          │
│                       ┌──────────────┐               │          │
│                       │ Deny/Allow   │◀──────────────┘          │
│                       └──────────────┘                          │
│                                                                 │
│   ┌─────────────┐    ┌──────────────────┐                       │
│   │ Session End │───▶│ sessionEnd       │───▶ Followup Message  │
│   │             │    │ Hook             │                       │
│   └─────────────┘    └──────────────────┘                       │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

## License

This hook suite is provided as-is for security auditing purposes. Please ensure compliance with your organization's security policies and Endor Labs' terms of service.
