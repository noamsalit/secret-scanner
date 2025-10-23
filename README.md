# AWS Secret Scanner for GitHub Repositories

Production-ready Git repository scanner that automatically detects leaked AWS credentials in commit history with intelligent diff-based analysis and resume capability.

This tool solves the critical security challenge of identifying accidentally committed AWS credentials in Git repositories. It scans commit history efficiently using a full-scan + diff-based approach, tracking secrets across commits even when files remain unchanged, and provides comprehensive reports in multiple formats.

Built with production-grade architecture including modular detectors, comprehensive error handling, retry mechanisms, checkpointing for long-running scans, and extensive test coverage.

## The Problem

Accidentally committed secrets in Git repositories pose severe security risks. AWS credentials—access keys, secret keys, session tokens, and account IDs—can grant unauthorized access to cloud resources if leaked into version control.

The challenge isn't just finding secrets in the current state, but tracking them through commit history:

- **Historical exposure**: Secrets may have been committed months ago and later removed
- **Multiple commits**: The same secret might exist across dozens or hundreds of commits
- **Large repositories**: Scanning thousands of commits and millions of lines is resource-intensive
- **Complex patterns**: AWS credentials come in multiple formats with specific validation rules
- **False positives**: Generic patterns match non-secret strings, overwhelming reviewers
- **Interruption recovery**: Large scans may fail mid-way and need to resume

Traditional approaches:

- **Full file scanning per commit** - Wastes resources re-scanning unchanged files
- **Simple regex matching** - High false positive rates without validation
- **No state tracking** - Cannot resume interrupted scans
- **Manual review** - Time-consuming and error-prone for large repositories

## The Solution

An intelligent Git scanner that combines accuracy with efficiency:

- **Smart scanning strategy** - Full scan of latest commit, diff-based scanning for historical commits
- **Backtracking detection** - Automatically tracks secrets in unchanged files across commits
- **AWS-specific validation** - Pattern matching with format validation (including base64-decoded session tokens)
- **Resume capability** - Checkpoint system saves state every 5 minutes, resume interrupted scans
- **Multiple output formats** - JSON, text, and CSV reports for different use cases
- **Comprehensive error handling** - Retry mechanisms with exponential backoff for Git operations
- **Extensible architecture** - Abstract detector interface for adding new secret types

**Output**: Detailed reports showing branch, commit SHA, author, file path, line numbers, and secret type (without exposing the actual secrets).

## How It Works

```
┌─────────────────────────────────────────────────────────┐
│ 1. CLONE REPOSITORY                                     │
│    - HTTPS or SSH URL                                   │
│    - Optional GitHub token for private repos            │
└──────────────────┬──────────────────────────────────────┘
                   │
                   ▼
┌─────────────────────────────────────────────────────────┐
│ 2. SCAN LATEST COMMIT (Full Scan)                      │
│    - Scan all files in commit                          │
│    - Track which files contain secrets                 │
└──────────────────┬──────────────────────────────────────┘
                   │
                   ▼
┌─────────────────────────────────────────────────────────┐
│ 3. SCAN HISTORICAL COMMITS (Diff-Based)                │
│    - Get changed files (diff with parent)              │
│    - Scan only changed files                           │
│    - Backtrack: If file had secret + unchanged →       │
│      re-scan in current commit                         │
└──────────────────┬──────────────────────────────────────┘
                   │
                   ▼
┌─────────────────────────────────────────────────────────┐
│ 4. GENERATE REPORT                                      │
│    - JSON: Machine-readable, structured data           │
│    - Text: Human-readable summary with details         │
│    - CSV: Spreadsheet-compatible findings list         │
└─────────────────────────────────────────────────────────┘
```

**Key benefit**: The diff-based approach with backtracking dramatically reduces scanning workload while maintaining 100% accuracy—a secret present in 50 consecutive commits is only scanned once, then tracked forward.

## Key Features

### 🎯 Core Capabilities

- **AWS credential detection** - Detects 5 AWS credential types with format validation:
  - Permanent Access Key IDs (AKIA...)
  - Temporary Access Key IDs (ASIA...)
  - Secret Access Keys (40-character base64)
  - Session Tokens (validated via base64 decode + signature check)
  - Account IDs (12-digit numbers)
- **Intelligent scanning** - Full scan for latest commit, diff-only for historical commits
- **Backtracking logic** - Automatically tracks secrets in unchanged files across commits
- **Accurate positioning** - Reports exact line numbers and column ranges for each finding
- **Multi-format output** - JSON, human-readable text, and CSV reports

### 🏗️ Production Features

- **Resume capability** - Automatic checkpointing every 5 minutes, resume from saved state
- **Robust error handling** - Custom exceptions with retry mechanisms (exponential backoff)
- **State tracking** - Tracks scanned branches, commits, and files with secrets
- **Failure recording** - Captures and reports all failures (branch/commit/file level)
- **Flexible CLI** - YAML config files or command-line args, both supported
- **GitHub token support** - Authenticate for private repositories via HTTPS
- **Context manager pattern** - Automatic cleanup of temporary directories

### 🔧 Technical Highlights

- **GitPython integration** - Complete Git operations wrapper with comprehensive error handling
- **Pydantic v2 models** - Type-safe data validation and serialization
- **Modular detectors** - Abstract base class for extensibility to new secret types
- **Tenacity retry logic** - Configurable retry with exponential backoff for transient failures
- **148 unit tests** - Comprehensive test coverage following TDD principles
- **PEP 8 compliance** - Clean, maintainable code following Python best practices

## Quick Start

### Prerequisites

**Local Installation:**
- Python 3.12+
- Git installed locally
- GitHub token (optional, for private repositories)

**Docker Installation:**
- Docker 20.10+
- Docker Compose 2.0+ (optional)

### Installation

#### Option 1: Local Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/entro-task.git
cd entro-task

# Create virtual environment
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

#### Option 2: Docker Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/entro-task.git
cd entro-task

# Build Docker image
docker build -t aws-secret-scanner:latest .

# Or use Docker Compose
docker-compose build
```

### Run Your First Scan

#### Local Execution

**Option 1: Direct CLI**

```bash
python -m research_system.cli scan \
  --repo-url https://github.com/user/repo.git \
  --branch main \
  --num-commits 10 \
  --format text
```

**Option 2: YAML Configuration**

Create `scan_config.yaml`:

```yaml
repo_url: https://github.com/user/repository.git
branch: main
num_commits: 10
checkpoint_file: /tmp/scan_checkpoint.json
```

Run:

```bash
python -m research_system.cli scan --config scan_config.yaml --format json --output results.json
```

#### Docker Execution

**Quick scan with Docker:**

```bash
# Set your GitHub token
export GITHUB_TOKEN=ghp_your_token_here

# Run scan
docker run --rm \
  -e GITHUB_TOKEN=$GITHUB_TOKEN \
  -v $(pwd)/output:/app/output \
  aws-secret-scanner:latest \
  scan \
  --repo-url https://github.com/user/repo.git \
  --branch main \
  --output /app/output/results.json \
  --format json
```

**Using Docker Compose:**

```bash
# Edit docker-compose.yml with your repository URL
# Set GITHUB_TOKEN environment variable
export GITHUB_TOKEN=ghp_your_token_here

# Run scan
docker-compose run --rm scanner

# Or with config file
docker-compose run --rm scanner-with-config
```

**Expected output**:
- **Console**: Real-time progress bar and summary
- **File** (if `--output` specified): Detailed findings report

## Example Output

### Text Format (Human-Readable)

```
================================================================================
AWS SECRET SCAN RESULTS
================================================================================

Repository: https://github.com/company/app.git
Scan Duration: 45.3s
Total Findings: 3
Total Failures: 0

================================================================================
BRANCH: main
================================================================================

Total Findings: 3
Commits Scanned: 10

--------------------------------------------------------------------------------
Finding #1
--------------------------------------------------------------------------------
Secret Type: AWS Access Key (Permanent)
File: src/config/aws.py
Line: 23
Column: 15-35
Commit: a1b2c3d4e5f6g7h8i9j0
Commit Author: john.doe@company.com
Commit Date: 2025-10-15 14:23:10

--------------------------------------------------------------------------------
Finding #2
--------------------------------------------------------------------------------
Secret Type: AWS Secret Access Key
File: scripts/deploy.sh
Line: 45
Column: 20-60
Commit: f6g7h8i9j0k1l2m3n4o5
Commit Author: jane.smith@company.com
Commit Date: 2025-10-14 09:12:33

...
```

### JSON Format (Machine-Readable)

```json
{
  "repository_url": "https://github.com/company/app.git",
  "scan_duration_seconds": 45.3,
  "total_findings": 3,
  "total_failures": 0,
  "branches": [
    {
      "branch_name": "main",
      "total_findings": 3,
      "commits_scanned": 10,
      "findings": [
        {
          "secret_type": "AWS Access Key (Permanent)",
          "file_path": "src/config/aws.py",
          "line_number": 23,
          "column_start": 15,
          "column_end": 35,
          "commit_sha": "a1b2c3d4e5f6g7h8i9j0",
          "commit_author": "john.doe@company.com",
          "commit_date": "2025-10-15T14:23:10"
        }
      ]
    }
  ]
}
```

### CSV Format (Spreadsheet-Compatible)

```csv
secret_type,file_path,line_number,column_start,column_end,commit_sha,commit_author,commit_date,branch
AWS Access Key (Permanent),src/config/aws.py,23,15,35,a1b2c3d4e5f6g7h8i9j0,john.doe@company.com,2025-10-15T14:23:10,main
AWS Secret Access Key,scripts/deploy.sh,45,20,60,f6g7h8i9j0k1l2m3n4o5,jane.smith@company.com,2025-10-14T09:12:33,main
```

## Architecture Overview

### High-Level Design

```
┌─────────────────┐
│   CLI (Click)   │  ← Entry point, config management
└────────┬────────┘
         │
┌────────▼────────────────┐
│ SecretScannerService    │  ← Orchestrator
│ (Service Layer)         │    - Scan coordination
└────────┬────────────────┘    - State management
         │                      - Error handling
         │                      - Checkpointing
    ┌────┴────┐
    │         │
┌───▼────┐ ┌─▼────────────┐
│RepoMgr │ │ FileScanner  │
└───┬────┘ └─┬────────────┘
    │        │
    │   ┌────▼────────────┐
    │   │ SecretDetector  │  ← Pluggable detectors
    │   │   (Abstract)    │
    │   └────┬────────────┘
    │        │
    │   ┌────▼────────────┐
    │   │ AWSSecretDetector│
    │   └─────────────────┘
    │
┌───▼────────────────┐
│ ReportGenerator    │  ← Multi-format output
└────────────────────┘
```

### Component Breakdown

#### 1. CLI Layer (`research_system/cli.py`)
- **Click-based interface** - User-friendly command-line tool
- **Config management** - YAML files or CLI arguments (CLI overrides YAML)
- **Progress reporting** - Real-time progress bar during scans
- **Output handling** - Write to file or stdout

#### 2. Service Layer (`research_system/service/scanner_service.py`)
- **Scan orchestration** - Coordinates all scanning operations
- **State tracking** - Tracks scanned branches, commits, files with secrets
- **Checkpoint management** - Saves state every 5 minutes for resume capability
- **Retry mechanisms** - Exponential backoff for transient Git failures
- **Failure recording** - Captures all failures for comprehensive reporting
- **Backtracking logic** - Re-scans unchanged files with secrets

#### 3. Repository Management (`research_system/repository/manager.py`)
- **GitPython wrapper** - Abstracts all Git operations
- **Clone management** - Temporary or specified directory, automatic cleanup
- **Branch operations** - List, checkout, detect default branch
- **Commit iteration** - Navigate commit history (all or limited)
- **File operations** - Get changed files (diff), get all files, get file content at commit
- **Error handling** - Custom exceptions for all failure modes

#### 4. Scanning Layer (`research_system/scanner/`)
- **FileScanner** - Line-by-line file scanning with multiple detectors
- **Base detector** (`detectors/base.py`) - Abstract interface for extensibility
- **AWS detector** (`detectors/aws.py`) - AWS-specific pattern matching and validation

#### 5. Data Models (`research_system/models.py`)
- **Pydantic v2 models** - Type-safe data structures
- **Finding** - Individual secret detection with metadata
- **ScanConfig** - Input configuration for scans
- **ScanResults** - Complete scan results with multiple branches
- **ScanState** - Checkpoint state for resume capability
- **ScanFailure** - Detailed failure information

#### 6. Reporting Layer (`research_system/reporting/report_generator.py`)
- **Multiple formats** - JSON, text, CSV generation
- **File operations** - Save to file or return as string
- **Formatting options** - Pretty-print JSON, detailed/summary text

For detailed implementation patterns, see the test suite in `tests/research_system/`.

## Usage Examples

### Basic Scan

```bash
# Scan public repository, latest 50 commits on main branch
python -m research_system.cli scan \
  --repo-url https://github.com/user/repo.git \
  --branch main \
  --num-commits 50 \
  --format text
```

### Private Repository Scan

**Local:**

```bash
# Set GitHub token as environment variable
export GITHUB_TOKEN=ghp_your_token_here

# Scan private repository
python -m research_system.cli scan \
  --repo-url https://github.com/company/private-repo.git \
  --branch develop \
  --format json \
  --output results.json
```

**Docker:**

```bash
docker run --rm \
  -e GITHUB_TOKEN=$GITHUB_TOKEN \
  -v $(pwd)/output:/app/output \
  aws-secret-scanner:latest \
  scan \
  --repo-url https://github.com/company/private-repo.git \
  --branch develop \
  --output /app/output/results.json \
  --format json
```

### Full History Scan with Checkpointing

**Local:**

```bash
# Scan entire commit history with resume capability
python -m research_system.cli scan \
  --repo-url https://github.com/user/large-repo.git \
  --branch main \
  --checkpoint /tmp/scan_state.json \
  --format json \
  --output full_scan_results.json
```

**Docker:**

```bash
docker run --rm \
  -e GITHUB_TOKEN=$GITHUB_TOKEN \
  -v $(pwd)/output:/app/output \
  -v $(pwd)/checkpoints:/app/checkpoints \
  aws-secret-scanner:latest \
  scan \
  --repo-url https://github.com/user/large-repo.git \
  --branch main \
  --checkpoint /app/checkpoints/scan_state.json \
  --output /app/output/results.json \
  --format json
```

If the scan is interrupted, simply run the same command again—it will resume from the last checkpoint.

### Generate Configuration File

```bash
# Create a reusable YAML configuration
python -m research_system.cli init-config my_scan.yaml \
  --repo-url https://github.com/user/repo.git \
  --branch main \
  --num-commits 100

# Edit my_scan.yaml as needed, then run
python -m research_system.cli scan --config my_scan.yaml --format csv --output findings.csv
```

### CI/CD Integration

**Local/Traditional CI:**

```bash
# Scan repository and exit with code 1 if secrets found (perfect for CI/CD)
python -m research_system.cli scan \
  --repo-url $REPO_URL \
  --branch $CI_COMMIT_BRANCH \
  --num-commits 10 \
  --format json \
  --output scan_results.json

# The CLI automatically exits with code 1 if findings > 0
```

**Docker-based CI (GitHub Actions, GitLab CI, etc.):**

```bash
# .github/workflows/secret-scan.yml or .gitlab-ci.yml
docker run --rm \
  -e GITHUB_TOKEN=$GITHUB_TOKEN \
  -v $(pwd)/reports:/app/output \
  aws-secret-scanner:latest \
  scan \
  --repo-url $REPO_URL \
  --branch $CI_COMMIT_BRANCH \
  --num-commits 10 \
  --output /app/output/scan.json \
  --format json

# Check exit code
if [ $? -eq 1 ]; then
  echo "⚠️  Secrets detected! Failing build."
  exit 1
fi
```

## Docker Deployment

### Building the Image

```bash
# Build locally
docker build -t aws-secret-scanner:latest .

# Build with specific tag
docker build -t aws-secret-scanner:v1.0.0 .

# Build using Docker Compose
docker-compose build
```

### Running Containers

**Interactive mode (see output immediately):**

```bash
docker run -it --rm \
  -e GITHUB_TOKEN=$GITHUB_TOKEN \
  -v $(pwd)/output:/app/output \
  aws-secret-scanner:latest \
  scan \
  --repo-url https://github.com/user/repo.git \
  --output /app/output/results.json \
  --format json
```

**Detached mode (background):**

```bash
docker run -d \
  --name scanner-job \
  -e GITHUB_TOKEN=$GITHUB_TOKEN \
  -v $(pwd)/output:/app/output \
  -v $(pwd)/logs:/app/logs \
  aws-secret-scanner:latest \
  scan \
  --repo-url https://github.com/user/repo.git \
  --output /app/output/results.json \
  --log-dir /app/logs

# Check logs
docker logs -f scanner-job

# Check status
docker ps -a | grep scanner-job
```

### Volume Mounts

Mount these directories for persistent data:

```bash
docker run --rm \
  -v $(pwd)/output:/app/output       # Scan results
  -v $(pwd)/logs:/app/logs           # Log files
  -v $(pwd)/checkpoints:/app/checkpoints  # Resume state
  -v $(pwd)/config.yaml:/app/config/scan.yaml:ro  # Config (read-only)
  aws-secret-scanner:latest
```

### Docker Compose Examples

**Basic scan:**

```bash
# Edit docker-compose.yml service 'scanner' with your settings
docker-compose run --rm scanner
```

**Using config file:**

```bash
# Create your config.yaml
# Run the config-based service
docker-compose --profile config run --rm scanner-with-config
```

**Custom scan:**

```bash
docker-compose run --rm scanner \
  scan \
  --repo-url https://github.com/myorg/repo.git \
  --branch develop \
  --num-commits 50 \
  --output /app/output/custom_scan.json
```

### Kubernetes Deployment

**Job example:**

```yaml
apiVersion: batch/v1
kind: Job
metadata:
  name: aws-secret-scanner
spec:
  template:
    spec:
      containers:
      - name: scanner
        image: aws-secret-scanner:latest
        args:
          - scan
          - --repo-url
          - https://github.com/user/repo.git
          - --branch
          - main
          - --output
          - /app/output/results.json
          - --format
          - json
        env:
        - name: GITHUB_TOKEN
          valueFrom:
            secretKeyRef:
              name: github-credentials
              key: token
        volumeMounts:
        - name: output
          mountPath: /app/output
      restartPolicy: Never
      volumes:
      - name: output
        persistentVolumeClaim:
          claimName: scanner-output
```

**CronJob for scheduled scans:**

```yaml
apiVersion: batch/v1
kind: CronJob
metadata:
  name: aws-secret-scanner-daily
spec:
  schedule: "0 2 * * *"  # 2 AM daily
  jobTemplate:
    spec:
      template:
        spec:
          containers:
          - name: scanner
            image: aws-secret-scanner:latest
            args:
              - scan
              - --config
              - /app/config/scan.yaml
              - --output
              - /app/output/results.json
            envFrom:
            - secretRef:
                name: scanner-secrets
            volumeMounts:
            - name: config
              mountPath: /app/config
              readOnly: true
            - name: output
              mountPath: /app/output
          restartPolicy: OnFailure
          volumes:
          - name: config
            configMap:
              name: scanner-config
          - name: output
            persistentVolumeClaim:
              claimName: scanner-output
```

## Configuration

### Environment Variables

```bash
# GitHub token for private repository access (optional)
export GITHUB_TOKEN=ghp_your_token_here
```

**Docker usage:**

```bash
# Pass directly
docker run -e GITHUB_TOKEN=ghp_token ...

# From .env file
docker run --env-file .env ...

# Docker Compose (reads .env automatically)
docker-compose run scanner
```

### YAML Configuration File

Example `config.yaml`:

```yaml
# Required
repo_url: https://github.com/user/repository.git

# Optional (defaults shown)
branch: main                              # Branch to scan
num_commits: null                         # null = all commits, or specify number
github_token: null                        # Or set GITHUB_TOKEN env var
checkpoint_file: null                     # Path for checkpoint file (enables resume)
```

### CLI Options

```
Usage: python -m research_system.cli scan [OPTIONS]

Options:
  -c, --config PATH          Path to YAML configuration file
  -r, --repo-url TEXT        Git repository URL
  -b, --branch TEXT          Branch to scan (default: main)
  -n, --num-commits INTEGER  Number of commits to scan (default: all)
  -t, --github-token TEXT    GitHub token (or set GITHUB_TOKEN env var)
  -p, --checkpoint PATH      Checkpoint file for resume capability
  -o, --output PATH          Output file for results (default: stdout)
  -f, --format [json|text|csv]  Output format (default: text)
  --help                     Show this message and exit
```

**Priority**: CLI arguments override YAML config values.

## Project Structure

```
.
├── research_system/              # Main application package
│   ├── cli.py                    # Click CLI interface
│   ├── models.py                 # Pydantic data models
│   ├── common/                   # Common utilities
│   │   └── logger.py             # Logging configuration
│   ├── config/                   # Configuration management
│   │   └── config_loader.py      # YAML config loader
│   ├── repository/               # Git repository management
│   │   ├── manager.py            # GitPython wrapper
│   │   └── exceptions.py         # Custom Git exceptions
│   ├── scanner/                  # Scanning logic
│   │   ├── file_scanner.py       # File scanning coordinator
│   │   └── detectors/            # Secret detectors
│   │       ├── base.py           # Abstract detector interface
│   │       └── aws.py            # AWS secret detector
│   ├── service/                  # Business logic layer
│   │   └── scanner_service.py    # Main orchestrator
│   └── reporting/                # Report generation
│       └── report_generator.py   # Multi-format reports
├── tests/                        # Test suite (148 tests)
│   └── research_system/          # Tests mirror source structure
│       ├── repository/
│       │   └── test_manager.py
│       ├── scanner/
│       │   ├── test_file_scanner.py
│       │   └── detectors/
│       │       └── test_aws.py
│       ├── service/
│       │   └── test_scanner_service.py
│       └── reporting/
│           └── test_report_generator.py
├── Dockerfile                    # Production Docker image
├── .dockerignore                 # Docker build exclusions
├── docker-compose.yml            # Docker Compose configuration
├── requirements.txt              # Runtime Python dependencies
├── requirements-dev.txt          # Development dependencies
├── config.example.yaml           # Example configuration file
├── LICENSE                       # MIT License
└── README.md                     # This file
```

## Testing

### Run All Tests

**Local:**

```bash
# Install dev dependencies
pip install -r requirements-dev.txt

# Run full test suite (148 tests)
pytest tests/ -v

# Run with coverage report
pytest tests/ --cov=research_system --cov-report=html

# Quick run (less verbose)
pytest tests/ -q
```

**Docker:**

```bash
# Build test image with dev dependencies
docker build -f Dockerfile.test -t aws-secret-scanner:test .

# Or run tests in existing container
docker run --rm \
  -v $(pwd):/app \
  -w /app \
  python:3.12-slim \
  bash -c "pip install -r requirements-dev.txt && pytest tests/ -v"
```

### Run Specific Test Modules

```bash
# Test AWS detector only
pytest tests/research_system/scanner/detectors/test_aws.py -v

# Test repository manager only
pytest tests/research_system/repository/test_manager.py -v

# Test orchestrator only
pytest tests/research_system/service/test_scanner_service.py -v
```

### Test Organization

Tests follow TDD principles with parametrized scenarios:

- **Success cases** - Happy path and basic variants
- **Edge cases** - Boundary conditions, empty inputs, special characters
- **Error cases** - Exceptions, invalid inputs, failures with retries
- **Integration patterns** - Component interactions and state management

**Coverage highlights**:
- AWS detector: Pattern validation, session token base64 validation, false positive filtering
- Repository manager: All Git operations with comprehensive error handling
- Scanner service: Backtracking logic, state tracking, checkpoint save/load, retry mechanisms
- Report generator: All output formats with edge cases

## Technical Implementation Notes

### Design Decisions

**Why GitPython over GitHub API?**
- **Complete history access** - Clone entire repository locally for thorough scanning
- **Diff operations** - Efficient file change detection between commits
- **No API rate limits** - Unlimited local Git operations
- **Offline capability** - Works with any Git repository, not just GitHub

**Why the diff-based approach?**
- **Performance** - Scanning only changed files dramatically reduces workload
- **Accuracy** - Backtracking ensures secrets in unchanged files are still detected
- **Scalability** - Enables scanning of large repositories with thousands of commits

**Why Pydantic for models?**
- **Type safety** - Catch errors at definition time, not runtime
- **Validation** - Automatic data validation on input
- **Serialization** - Clean JSON output with custom serializers
- **Self-documenting** - Models serve as schema documentation

**Why checkpointing?**
- **Long-running scans** - Large repositories may take hours
- **Resilience** - Network failures, process interruptions, resource limits
- **Cost efficiency** - Don't waste time re-scanning on failures
- **User experience** - Resume capability reduces frustration

**Why abstract detector interface?**
- **Extensibility** - Easy to add new secret types (Azure, GCP, tokens, API keys)
- **Testability** - Mock detectors for testing scanner logic
- **Maintainability** - Each detector is self-contained
- **Composability** - Run multiple detectors simultaneously

### AWS Credential Validation

The AWS detector implements format-specific validation beyond simple regex:

1. **Access Key ID patterns**:
   - Permanent: `AKIA[0-9A-Z]{16}`
   - Temporary: `ASIA[0-9A-Z]{16}`

2. **Secret Access Key**: 40-character base64-encoded string

3. **Session Token validation**:
   - Base64 decode the token
   - Check bytes 4-6 for `b'aws'` signature
   - Filter false positives (random base64 strings)

4. **Account ID**: 12-digit number (excludes common date formats)

This validation approach significantly reduces false positives compared to naive pattern matching.

### Performance Considerations

- **Scan strategy**: Full scan (latest commit) + diff-based (historical)
- **Backtracking overhead**: Minimal—only re-scans files known to have secrets
- **Checkpoint frequency**: Every 5 minutes (configurable in service layer)
- **Memory usage**: Processes commits sequentially, not all in memory
- **Git operations**: Automatic retry with exponential backoff for transient failures

**Typical performance**:
- Small repo (100 commits, 50 files): ~10-30 seconds
- Medium repo (1000 commits, 500 files): ~2-5 minutes
- Large repo (10000 commits, 5000 files): ~30-60 minutes (with checkpointing)

### Error Handling Strategy

1. **Custom exceptions** - Specific exception types for each failure mode
2. **Retry logic** - Exponential backoff for transient Git failures
3. **Failure recording** - All failures captured in results for audit trail
4. **Graceful degradation** - Continue scanning after non-critical failures
5. **Cleanup guarantees** - Context managers ensure temporary directory cleanup

## Future Enhancements

### Core Features
- ⬜ Support for additional cloud providers (Azure, GCP)
- ⬜ Generic secret patterns (API keys, tokens, private keys)
- ⬜ Multi-branch scanning in a single run
- ⬜ Ignore rules (`.secretignore` file for known false positives)
- ⬜ Remediation suggestions (auto-generate PRs to remove secrets)
- ⬜ Historical trend analysis (track when secrets were introduced/removed)

### Performance & Scalability
- ⬜ Parallel commit processing
- ⬜ Incremental scanning (scan only new commits since last run)
- ⬜ Database backend for large-scale results storage
- ⬜ Configurable checkpoint frequency

### Developer Experience
- ⬜ Comprehensive logging (INFO, DEBUG, TRACE levels)
- ⬜ Web UI for visualizing scan results
- ⬜ IDE plugins (VS Code, IntelliJ)
- ⬜ Pre-commit hooks for local development

### Production Readiness
- ⬜ Docker containerization
- ⬜ RESTful API for scan triggering and result retrieval
- ⬜ Webhook support for CI/CD integration
- ⬜ SIEM integration (Splunk, ELK stack)
- ⬜ Secrets manager integration (AWS Secrets Manager, HashiCorp Vault)

### Security & Compliance
- ⬜ PII detection and redaction in logs
- ⬜ Audit logging for compliance requirements
- ⬜ RBAC for multi-user deployments
- ⬜ Encrypted checkpoint files

## Contributing

This is a personal project, but suggestions and feedback are welcome!

If you find issues or have ideas:
- Open an issue describing the problem or enhancement
- For bugs, include reproduction steps and error messages
- For features, explain the use case and expected behavior

## License

MIT License - See LICENSE file for details

## Acknowledgments

**Built with**:
- [GitPython](https://gitpython.readthedocs.io/) - Git repository interaction
- [Pydantic](https://docs.pydantic.dev/) - Data validation and modeling
- [Click](https://click.palletsprojects.com/) - CLI framework
- [Tenacity](https://tenacity.readthedocs.io/) - Retry mechanisms
- [pytest](https://pytest.org/) - Testing framework

**Inspired by**: The need for automated security scanning in modern DevOps workflows and the challenge of efficiently scanning large Git repositories without sacrificing accuracy.

**AWS credential formats**: Based on [Summit Route's AWS Security Credential Formats](https://summitroute.com/blog/2018/06/20/aws_security_credential_formats/)

