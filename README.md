# aap-insight

Fast troubleshooting for Ansible Automation Platform on Red Hat OpenShift. Analyze must-gather bundles to quickly identify issues, extract errors, track jobs, and understand HTTP traffic patterns.

## What It Does

Point `aap-insight` at your must-gather bundle and get instant insights:

- **🔍 analyze-logs** - Find known issues using rule-based pattern matching
- **🔧 inspect-cluster** - Get comprehensive cluster health overview
- **📄 extract-logs** - Deduplicate and summarize Python tracebacks
- **📝 group-logs** - Track automation jobs through log timelines
- **🌐 analyze-web** - Understand HTTP traffic, users, and API usage
- **📋 export-rules** - View and customize troubleshooting rules

## Quick Start

```bash
# Build
git clone https://github.com/castawayegr/aap-insight
cd aap-insight
go build -o aap-insight

# Run analysis (auto-detects must-gather directories)
./aap-insight inspect-cluster -d /path/to/must-gather
./aap-insight analyze-logs -d /path/to/must-gather
./aap-insight extract-logs -d /path/to/must-gather
./aap-insight group-logs -d /path/to/must-gather
./aap-insight analyze-web -d /path/to/must-gather --all
```

## Common Commands

```bash
# Start with cluster inspection
./aap-insight inspect-cluster -d /path/to/must-gather

# Find known issues by severity
./aap-insight analyze-logs -d /path/to/must-gather -s critical,high

# Find issues by category tags
./aap-insight analyze-logs -d /path/to/must-gather --tags database,connectivity

# Extract Python errors (show only frequent ones)
./aap-insight extract-logs -d /path/to/must-gather -m 5

# Track specific automation job
./aap-insight group-logs -d /path/to/must-gather -j 12345

# Analyze web traffic for specific date
./aap-insight analyze-web -d /path/to/must-gather --time-range "2025-08-18"

# Export and customize troubleshooting rules
./aap-insight export-rules -o custom-rules.yaml
./aap-insight analyze-logs -d /path/to/must-gather -c custom-rules.yaml
```

## Key Features

- ✅ **Auto-detection** - Automatically finds and processes must-gather directories
- ⚡ **Fast** - Concurrent processing with configurable worker threads
- 🎯 **Focused** - Filter by severity, date, job ID, or custom patterns
- 📊 **Smart summaries** - Timeline analysis, error rates, frequency counts
- 🔧 **Customizable** - Use custom rules or export/modify built-in ones

## Documentation

Full documentation available in [`docs/`](./docs/):
- [Installation Guide](./docs/installation.md)
- [Command Reference](./docs/commands.md) - All flags and options
- [Configuration Guide](./docs/configuration.md)
- [Troubleshooting](./docs/troubleshooting.md)

## Requirements

- Go 1.22 or later
- Access to OpenShift must-gather bundles

## Contributing

See [CONTRIBUTING.md](./CONTRIBUTING.md) for contribution guidelines.

## License

This project is licensed under the MIT License - see the [LICENSE](./LICENSE) file for details.

## Additional Analysis Scripts

### Pod Error Analysis (AAP 2.6+)

For detailed HTTP error (500/502/503/504) and latency analysis across all namespaces:

```bash
# Analyze all namespaces for errors and latency
python3 scripts/analyze_pod_errors.py /path/to/must-gather/

# Show only HTTP errors
python3 scripts/analyze_pod_errors.py /path/to/must-gather/ --errors-only

# Filter by namespace and time
python3 scripts/analyze_pod_errors.py /path/to/must-gather/ \
  --namespace my-aap-namespace \
  --start "2026-02-20 11:00:00"
```

See [Pod Error Analysis Documentation](./docs/pod-error-analysis.md) for detailed usage.
