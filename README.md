# DarkPulse

**Breach & Stealer-Log Intelligence Aggregator**

DarkPulse is a command-line tool for red team operators and security professionals that queries multiple breach and credential data sources from a single interface. It correlates identities across sources, scores credential freshness, and outputs actionable intelligence for authorized credential operations.

---

## Features

### Multi-Source Querying

Query six major breach and stealer-log intelligence APIs through a unified interface:

- **Dehashed** -- Email, domain, username, password, hash, IP, name, phone
- **Hudson Rock Cavalier** -- Infostealer and stealer-log exposure data
- **LeakCheck** -- Email, domain, username, hash lookups
- **Have I Been Pwned (HIBP) v3** -- Breach index, paste index
- **Intelligence X (IntelX)** -- Domain, email, URL, IP, CIDR search
- **Snusbase** -- Email, username, hash, name, IP queries

### Identity Correlation Engine

- Cross-reference results across all configured sources
- Build identity graphs: email -> usernames -> associated accounts -> breaches
- Timeline view of credential exposure history
- Freshness scoring (stealer logs > recent breaches > old breaches)
- Risk scoring based on credential type and exposure recency

### Output Modes

| Command | Description |
|---------|-------------|
| `darkpulse domain <domain>` | All exposed credentials for a domain |
| `darkpulse email <email>` | Full identity exposure report |
| `darkpulse username <username>` | Username across all breach sources |
| `darkpulse bulk <file>` | Batch query from file (one target per line) |
| `darkpulse spray-list <domain>` | Generate username:password spray list |
| `darkpulse identity <email>` | Full identity correlation graph |
| `darkpulse stats` | Show API usage and remaining credits |

### Output Formats

- Rich terminal tables with color-coded severity
- JSON / JSONL
- CSV (for import into other tools)
- Markdown reports
- Hashcat format (for hash cracking)
- John the Ripper format

### OPSEC and Security Features

- Encrypted local API key storage (Fernet symmetric encryption)
- Per-source rate limiting that respects API limits
- Full audit log of all queries performed
- Credential masking in output by default (`--unmask` to reveal)
- Scope validation with warnings for out-of-scope targets
- Rules of Engagement (ROE) reference support in reports

---

## Installation

### From Source (Recommended)

```bash
git clone <repository-url>
cd DarkPulse
pip install -e .
```

### Using Requirements File

```bash
pip install -r requirements.txt
python -m darkpulse --help
```

### Requirements

- Python 3.10 or later
- An active API key for at least one supported data source

---

## API Key Setup

DarkPulse stores API keys in encrypted local storage at `~/.darkpulse/keys.enc`. Configure keys for each source you have access to:

```bash
darkpulse config set-key dehashed <your-api-key>
darkpulse config set-key hudsonrock <your-api-key>
darkpulse config set-key leakcheck <your-api-key>
darkpulse config set-key hibp <your-api-key>
darkpulse config set-key intelx <your-api-key>
darkpulse config set-key snusbase <your-api-key>
```

### Where to Obtain API Keys

| Source | Registration |
|--------|-------------|
| Dehashed | https://dehashed.com -- Paid subscription required |
| Hudson Rock Cavalier | https://cavalier.hudsonrock.com -- Contact for API access |
| LeakCheck | https://leakcheck.io -- Paid plans available |
| Have I Been Pwned | https://haveibeenpwned.com/API/Key -- Paid API key required |
| Intelligence X | https://intelx.io -- Free tier and paid plans available |
| Snusbase | https://snusbase.com -- Paid subscription required |

You do not need keys for all sources. DarkPulse will query whichever sources have configured keys, and skip the rest.

### View Current Configuration

```bash
darkpulse config show
```

---

## Usage

### Domain Query

Retrieve all exposed credentials associated with a domain:

```bash
darkpulse domain example.com
```

### Email Query

Generate a full identity exposure report for an email address:

```bash
darkpulse email user@example.com
```

### Username Query

Search for a username across all breach sources:

```bash
darkpulse username johndoe
```

### Bulk Query

Process multiple targets from a file (one target per line):

```bash
darkpulse bulk targets.txt
```

The file should contain one email, domain, or username per line. DarkPulse auto-detects the query type for each entry.

### Spray List Generation

Generate a username:password list suitable for password spraying from domain breach data:

```bash
darkpulse spray-list example.com
```

Output defaults to CSV format. Only entries with plaintext passwords are included. Results are deduplicated and sorted by freshness score.

### Identity Correlation

Build a full identity correlation graph starting from an email address:

```bash
darkpulse identity user@example.com
```

This cross-references all sources to map: email addresses -> usernames -> associated accounts -> breaches -> exposed credentials, displayed as an interactive tree in the terminal.

### API Stats

Display API usage and remaining credits for all configured sources:

```bash
darkpulse stats
```

### Global Options

These options can be combined with any query command:

```bash
# Output as JSON
darkpulse domain example.com --format json

# Output as JSON Lines
darkpulse email user@example.com --format jsonl

# Save results to a file
darkpulse domain example.com --format markdown --output report.md

# Show full credentials (unmasked)
darkpulse email user@example.com --unmask

# Query only specific sources
darkpulse domain example.com --sources dehashed,hibp

# Export hashes in hashcat format
darkpulse domain example.com --format hashcat --output hashes.txt

# Export hashes in John the Ripper format
darkpulse domain example.com --format john --output hashes.john

# Skip the result cache
darkpulse email user@example.com --no-cache

# Disable scope validation
darkpulse domain example.com --no-scope-check

# Verbose output (shows per-source query details)
darkpulse domain example.com --verbose

# Include ROE reference in reports
darkpulse domain example.com --format markdown --roe /path/to/roe.pdf
```

---

## Scope Configuration

DarkPulse supports scope validation to prevent accidental queries against unauthorized targets. Create a scope file at `~/.darkpulse/scope.yaml` or specify one with the `config set-scope` command:

```bash
darkpulse config set-scope /path/to/scope.yaml
```

### Scope File Format

```yaml
# scope.yaml
allowed_domains:
  - example.com
  - "*.example.com"
  - subsidiary.net

allowed_emails:
  - "*@example.com"
  - specific.user@external.com

allowed_ips:
  - 10.0.0.0/8
  - 192.168.1.0/24

notes: "Authorized per SOW dated 2024-01-15. ROE signed by CISO."
```

When scope validation is enabled (the default), DarkPulse will display a warning and prompt for confirmation before querying any target that falls outside the defined scope. Use `--no-scope-check` to disable this behavior when appropriate.

---

## Architecture

```
DarkPulse/
|-- darkpulse/
|   |-- cli.py                 # Click-based CLI interface
|   |-- config.py              # Configuration and encrypted API key management
|   |-- core/
|   |   |-- aggregator.py      # Multi-source async query orchestrator
|   |   |-- correlator.py      # Identity correlation engine
|   |   |-- scorer.py          # Freshness and risk scoring
|   |   |-- scope.py           # Scope validation
|   |-- sources/
|   |   |-- base.py            # Abstract base source with BreachRecord model
|   |   |-- dehashed.py        # Dehashed API client
|   |   |-- hudsonrock.py      # Hudson Rock Cavalier API client
|   |   |-- leakcheck.py       # LeakCheck API client
|   |   |-- hibp.py            # Have I Been Pwned v3 API client
|   |   |-- intelx.py          # Intelligence X API client
|   |   |-- snusbase.py        # Snusbase API client
|   |-- output/
|   |   |-- terminal.py        # Rich terminal tables and displays
|   |   |-- report.py          # Markdown report generation
|   |   |-- export.py          # JSON, CSV, hashcat, John export
|   |   |-- spray.py           # Spray list generator
|   |-- db/
|       |-- cache.py           # SQLite result cache and audit log
|-- tests/
|   |-- test_correlator.py     # Unit tests for the correlation engine
|-- pyproject.toml
|-- requirements.txt
```

### Data Flow

1. The CLI parses the command and options, then passes the query to the **aggregator**.
2. The aggregator dispatches async requests to all configured **sources** concurrently.
3. Each source normalizes its API response into a common `BreachRecord` format.
4. The **correlator** cross-references records to build an identity graph.
5. The **scorer** assigns freshness and risk scores to each credential.
6. Results are passed to the selected **output** formatter for display or export.
7. All queries and results are logged in the **audit log** and optionally cached.

---

## Audit Log

All queries are logged to `~/.darkpulse/audit.log` with timestamps, query types, targets, sources queried, and result counts. This provides a verifiable record of tool usage for engagement reporting.

### Clear Cache

```bash
darkpulse config clear-cache
```

---

## Legal and Ethical Notice

**THIS TOOL IS PROVIDED FOR AUTHORIZED SECURITY TESTING AND RESEARCH PURPOSES ONLY.**

By using DarkPulse, you acknowledge and agree to the following:

1. **Authorization Required.** You must have explicit, written authorization (such as a signed Rules of Engagement document, Statement of Work, or equivalent legal agreement) before querying any target. Unauthorized access to or use of credential data may violate federal and state laws including the Computer Fraud and Abuse Act (CFAA), GDPR, and other applicable regulations.

2. **Compliance.** You are solely responsible for ensuring that your use of this tool complies with all applicable local, state, national, and international laws and regulations. This includes but is not limited to data protection laws, privacy regulations, and computer crime statutes.

3. **API Terms of Service.** You must comply with the terms of service of each data source API you configure and use through DarkPulse. API key misuse or violation of provider terms may result in account termination and legal action by the provider.

4. **Data Handling.** Credential data obtained through this tool must be handled in accordance with your engagement's Rules of Engagement, your organization's data handling policies, and all applicable laws. Exposed credentials should be treated as sensitive data, stored securely, and destroyed when no longer needed for the authorized engagement.

5. **No Warranty.** This tool is provided "as is" without warranty of any kind. The authors and contributors assume no liability for damages resulting from the use or misuse of this tool.

6. **Scope Discipline.** Always configure and respect scope boundaries. Use the scope validation feature to prevent accidental queries against unauthorized targets.

The developers of DarkPulse do not condone or support the use of this tool for any illegal or unauthorized purpose.

---

## License

MIT License. See [LICENSE](LICENSE) for details.
