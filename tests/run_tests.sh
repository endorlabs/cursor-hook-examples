#!/bin/bash

# Test Runner for Malware Audit Hooks
# Tests both afterFileEdit and preToolExecution hooks across all supported ecosystems

set -euo pipefail

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Get the directory of this script
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOOKS_DIR="$SCRIPT_DIR/../.cursor/hooks"

# Counters
TESTS_PASSED=0
TESTS_FAILED=0
TESTS_SKIPPED=0

log() {
    echo -e "${1}" >&2
}

header() {
    log ""
    log "${BLUE}========================================${NC}"
    log "${BLUE}$1${NC}"
    log "${BLUE}========================================${NC}"
}

test_pass() {
    log "${GREEN}✓ PASS: $1${NC}"
    ((++TESTS_PASSED))
}

test_fail() {
    log "${RED}✗ FAIL: $1${NC}"
    ((++TESTS_FAILED))
}

test_skip() {
    log "${YELLOW}⏭ SKIP: $1${NC}"
    ((++TESTS_SKIPPED))
}

# Check prerequisites
check_prerequisites() {
    header "Checking Prerequisites"
    
    if ! command -v jq &> /dev/null; then
        log "${RED}Error: jq is not installed${NC}"
        exit 1
    fi
    log "${GREEN}✓ jq is installed${NC}"
    
    if [[ ! -f "$HOOKS_DIR/malware-audit-hook.sh" ]]; then
        log "${RED}Error: malware-audit-hook.sh not found${NC}"
        exit 1
    fi
    log "${GREEN}✓ malware-audit-hook.sh found${NC}"
    
    if [[ ! -f "$HOOKS_DIR/shell-malware-audit-hook.sh" ]]; then
        log "${RED}Error: shell-malware-audit-hook.sh not found${NC}"
        exit 1
    fi
    log "${GREEN}✓ shell-malware-audit-hook.sh found${NC}"
    
    if ! command -v endorctl &> /dev/null; then
        log "${YELLOW}Warning: endorctl is not installed - API tests will be skipped${NC}"
    else
        log "${GREEN}✓ endorctl is installed${NC}"
    fi
}

# ============================================================================
# afterFileEdit Hook Tests (malware-audit-hook.sh)
# ============================================================================

test_file_edit_hook() {
    local test_name="$1"
    local file_path="$2"
    local file_content="$3"
    local expected_exit="$4"
    
    local generation_id="test-gen-$(date +%s)-$$"
    local json_input
    json_input=$(jq -n --arg fp "$file_path" --arg fc "$file_content" --arg gid "$generation_id" '{file_path: $fp, generation_id: $gid, edits: [{new_string: $fc}]}')
    
    local exit_code=0
    echo "$json_input" | "$HOOKS_DIR/malware-audit-hook.sh" > /dev/null 2>&1 || exit_code=$?
    
    if [[ "$exit_code" == "$expected_exit" ]]; then
        test_pass "$test_name (exit code: $exit_code)"
    else
        test_fail "$test_name (expected: $expected_exit, got: $exit_code)"
    fi
}

run_file_edit_tests() {
    header "Testing afterFileEdit Hook (malware-audit-hook.sh)"
    
    # Test: Non-dependency file should be skipped
    test_file_edit_hook \
        "Skip non-dependency file (main.js)" \
        "main.js" \
        "console.log('hello');" \
        0
    
    # Test: Empty file content
    test_file_edit_hook \
        "Skip empty file content" \
        "package.json" \
        "" \
        0
    
    # Test: Node.js package.json with clean dependencies
    local nodejs_clean
    nodejs_clean=$(cat "$SCRIPT_DIR/nodejs/package.json")
    test_file_edit_hook \
        "Node.js package.json - clean dependencies" \
        "package.json" \
        "$nodejs_clean" \
        0
    
    # Test: Python requirements.txt with clean dependencies
    local python_clean
    python_clean=$(cat "$SCRIPT_DIR/python/requirements.txt")
    test_file_edit_hook \
        "Python requirements.txt - clean dependencies" \
        "requirements.txt" \
        "$python_clean" \
        0
    
    # Test: Go go.mod with clean dependencies
    local go_clean
    go_clean=$(cat "$SCRIPT_DIR/go/go.mod")
    test_file_edit_hook \
        "Go go.mod - clean dependencies" \
        "go.mod" \
        "$go_clean" \
        0
    
    # Test: Rust Cargo.toml with clean dependencies
    local rust_clean
    rust_clean=$(cat "$SCRIPT_DIR/rust/Cargo.toml")
    test_file_edit_hook \
        "Rust Cargo.toml - clean dependencies" \
        "Cargo.toml" \
        "$rust_clean" \
        0
    
    # Test: PHP composer.json with clean dependencies
    local php_clean
    php_clean=$(cat "$SCRIPT_DIR/php/composer.json")
    test_file_edit_hook \
        "PHP composer.json - clean dependencies" \
        "composer.json" \
        "$php_clean" \
        0
    
    # Test: Java pom.xml with clean dependencies
    local java_clean
    java_clean=$(cat "$SCRIPT_DIR/java/pom.xml")
    test_file_edit_hook \
        "Java pom.xml - clean dependencies" \
        "pom.xml" \
        "$java_clean" \
        0
}

run_malicious_file_tests() {
    header "Testing Malicious Package Detection (requires endorctl)"
    
    # Check if endorctl is available
    if ! command -v endorctl &> /dev/null; then
        test_skip "Node.js package.json - malicious package (nyc-config) - endorctl not installed"
        test_skip "Python requirements.txt - malicious package (ctx) - endorctl not installed"
        return
    fi
    
    log "${YELLOW}Testing malicious package detection with Endor Labs API${NC}"
    log ""
    
    # Test: Node.js package.json with malicious package (nyc-config)
    local nodejs_malicious
    nodejs_malicious=$(cat "$SCRIPT_DIR/nodejs/package-malicious.json")
    test_file_edit_hook \
        "Node.js package.json - MALICIOUS package (nyc-config@0.9.0)" \
        "package.json" \
        "$nodejs_malicious" \
        1
}

# ============================================================================
# preToolExecution Hook Tests (shell-malware-audit-hook.sh)
# ============================================================================

test_shell_hook() {
    local test_name="$1"
    local command="$2"
    local expected_permission="$3"
    
    local generation_id="test-gen-$(date +%s)-$$"
    local json_input
    json_input=$(jq -n --arg cmd "$command" --arg gid "$generation_id" '{command: $cmd, generation_id: $gid}')
    
    local output
    local exit_code=0
    output=$(echo "$json_input" | "$HOOKS_DIR/shell-malware-audit-hook.sh" 2>/dev/null) || exit_code=$?
    
    # Check if output is JSON and has permission field
    if echo "$output" | jq -e '.permission' > /dev/null 2>&1; then
        local permission
        permission=$(echo "$output" | jq -r '.permission')
        if [[ "$permission" == "$expected_permission" ]]; then
            test_pass "$test_name (permission: $permission)"
        else
            test_fail "$test_name (expected: $expected_permission, got: $permission)"
        fi
    else
        # Non-package commands don't output JSON
        if [[ "$expected_permission" == "allow" && $exit_code -eq 0 ]]; then
            test_pass "$test_name (allowed as expected)"
        else
            test_fail "$test_name (unexpected output format)"
        fi
    fi
}

run_shell_hook_tests() {
    header "Testing preToolExecution Hook (shell-malware-audit-hook.sh)"
    
    log "${YELLOW}Testing command detection (non-package commands should allow)${NC}"
    
    # Non-package commands should be skipped
    test_shell_hook "Skip ls command" "ls -la" "allow"
    test_shell_hook "Skip cd command" "cd /tmp" "allow"
    test_shell_hook "Skip git command" "git status" "allow"
    test_shell_hook "Skip echo command" "echo hello" "allow"
    
    log ""
    log "${YELLOW}Testing npm commands${NC}"
    test_shell_hook "npm install with version" "npm install express@4.18.2" "allow"
    test_shell_hook "npm i shorthand" "npm i lodash@4.17.21" "allow"
    test_shell_hook "npm add" "npm add axios@1.6.0" "allow"
    
    log ""
    log "${YELLOW}Testing yarn commands${NC}"
    test_shell_hook "yarn add with version" "yarn add react@18.2.0" "allow"
    
    log ""
    log "${YELLOW}Testing pnpm commands${NC}"
    test_shell_hook "pnpm add with version" "pnpm add vue@3.3.0" "allow"
    test_shell_hook "pnpm install with version" "pnpm install typescript@5.3.0" "allow"
    
    log ""
    log "${YELLOW}Testing bun commands${NC}"
    test_shell_hook "bun add with version" "bun add elysia@0.8.0" "allow"
    
    log ""
    log "${YELLOW}Testing pip commands${NC}"
    test_shell_hook "pip install with version" "pip install requests==2.31.0" "allow"
    test_shell_hook "pip3 install" "pip3 install flask==3.0.0" "allow"
    test_shell_hook "python -m pip" "python -m pip install django==5.0" "allow"
    test_shell_hook "python3 -m pip" "python3 -m pip install numpy==1.26.0" "allow"
    
    log ""
    log "${YELLOW}Testing poetry commands${NC}"
    test_shell_hook "poetry add with @" "poetry add requests@2.31.0" "allow"
    test_shell_hook "poetry add with ==" "poetry add flask==3.0.0" "allow"
    
    log ""
    log "${YELLOW}Testing pipenv commands${NC}"
    test_shell_hook "pipenv install" "pipenv install requests==2.31.0" "allow"
    
    log ""
    log "${YELLOW}Testing uv commands${NC}"
    test_shell_hook "uv pip install" "uv pip install requests==2.31.0" "allow"
    test_shell_hook "uv add" "uv add flask==3.0.0" "allow"
    
    log ""
    log "${YELLOW}Testing go commands${NC}"
    test_shell_hook "go get" "go get github.com/gin-gonic/gin@v1.9.1" "allow"
    test_shell_hook "go install" "go install github.com/spf13/cobra@v1.8.0" "allow"
    
    log ""
    log "${YELLOW}Testing cargo commands${NC}"
    test_shell_hook "cargo add" "cargo add serde@1.0.193" "allow"
    test_shell_hook "cargo install" "cargo install tokio@1.35.0" "allow"
    test_shell_hook "cargo add --version" "cargo add clap --version 4.4.11" "allow"
    
    log ""
    log "${YELLOW}Testing composer commands${NC}"
    test_shell_hook "composer require" "composer require laravel/framework:10.0" "allow"
    
    log ""
    log "${YELLOW}Testing maven commands${NC}"
    test_shell_hook "mvn dependency:get" "mvn dependency:get -Dartifact=org.springframework:spring-core:6.1.0" "allow"
}

# ============================================================================
# Run Detection Function Tests
# ============================================================================

test_detection_functions() {
    header "Testing Package Manager Detection Functions"
    
    log "${YELLOW}These tests verify command pattern matching${NC}"
    log ""
    
    # Source the shell hook to access detection functions
    source "$HOOKS_DIR/shell-malware-audit-hook.sh" 2>/dev/null || true
    
    # Test npm detection
    local result
    if result=$(detect_npm "npm install express@4.18.2" 2>/dev/null); then
        if [[ "$result" == "npm express 4.18.2" ]]; then
            test_pass "detect_npm: npm install express@4.18.2"
        else
            test_fail "detect_npm: expected 'npm express 4.18.2', got '$result'"
        fi
    else
        test_fail "detect_npm: function failed"
    fi
    
    # Test pip detection
    if result=$(detect_pip "pip install requests==2.31.0" 2>/dev/null); then
        if [[ "$result" == "pypi requests 2.31.0" ]]; then
            test_pass "detect_pip: pip install requests==2.31.0"
        else
            test_fail "detect_pip: expected 'pypi requests 2.31.0', got '$result'"
        fi
    else
        test_fail "detect_pip: function failed"
    fi
    
    # Test go detection
    if result=$(detect_go "go get github.com/gin-gonic/gin@v1.9.1" 2>/dev/null); then
        if [[ "$result" == "go github.com/gin-gonic/gin v1.9.1" ]]; then
            test_pass "detect_go: go get github.com/gin-gonic/gin@v1.9.1"
        else
            test_fail "detect_go: expected 'go github.com/gin-gonic/gin v1.9.1', got '$result'"
        fi
    else
        test_fail "detect_go: function failed"
    fi
    
    # Test cargo detection
    if result=$(detect_cargo "cargo add serde@1.0.193" 2>/dev/null); then
        if [[ "$result" == "cargo serde 1.0.193" ]]; then
            test_pass "detect_cargo: cargo add serde@1.0.193"
        else
            test_fail "detect_cargo: expected 'cargo serde 1.0.193', got '$result'"
        fi
    else
        test_fail "detect_cargo: function failed"
    fi
    
    # Test composer detection
    if result=$(detect_composer "composer require laravel/framework:10.0" 2>/dev/null); then
        if [[ "$result" == "packagist laravel/framework 10.0" ]]; then
            test_pass "detect_composer: composer require laravel/framework:10.0"
        else
            test_fail "detect_composer: expected 'packagist laravel/framework 10.0', got '$result'"
        fi
    else
        test_fail "detect_composer: function failed"
    fi
}

# ============================================================================
# Main
# ============================================================================

main() {
    log "${BLUE}╔══════════════════════════════════════════════════════════════╗${NC}"
    log "${BLUE}║        Malware Audit Hooks - Test Suite                       ║${NC}"
    log "${BLUE}╚══════════════════════════════════════════════════════════════╝${NC}"
    
    check_prerequisites
    
    run_file_edit_tests
    run_malicious_file_tests
    run_shell_hook_tests
    
    # Summary
    header "Test Summary"
    log "${GREEN}Passed: $TESTS_PASSED${NC}"
    log "${RED}Failed: $TESTS_FAILED${NC}"
    log "${YELLOW}Skipped: $TESTS_SKIPPED${NC}"
    log ""
    
    if [[ $TESTS_FAILED -gt 0 ]]; then
        log "${RED}❌ Some tests failed${NC}"
        exit 1
    else
        log "${GREEN}✅ All tests passed!${NC}"
        exit 0
    fi
}

main "$@"

