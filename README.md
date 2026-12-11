# SynthVuln 

Commit 953eb0b was available at original publication

A comprehensive synthetic vulnerability data generator that creates realistic asset inventories and vulnerability findings for testing and simulation purposes.

## Overview

The SynthVuln tool provides a unified interface for running asset and findings generators with three different modes:


1. **Interactive Mode** - User-friendly question-based interface
2. **Default Mode** - Run both generators with default settings
3. **Run Mode** - Command-line interface for programmatic usage

## Usage

### Interactive Mode (Default)
```bash
python synthvuln.py
```
Provides a user-friendly question-based interface where you can:
- Choose which generators to run (assets only, findings only, or both)
- Configure generation parameters interactively
- Set output files and formats
- Configure findings generator options

### Default Mode
```bash
python synthvuln.py --default
```
Runs both generators with default settings:
- Generates 10 assets in JSON format
- Generates 10 findings in JSON format
- Uses default output paths from configuration

### Run Mode
```bash
python synthvuln.py --run [options]
```
Command-line interface for programmatic usage with full control over all parameters.

#### Run Mode Options
- `--count-assets N` - Number of assets to generate
- `--count-findings N` - Number of findings to generate
- `--output-assets FILE` - Asset output file path
- `--output-findings FILE` - Findings output file path
- `--input-assets FILE` - Input asset file for findings generator
- `--output-format {json,csv,sql}` - Output format (default: json)
- `--no-bias-recent` - Disable bias towards recent CVEs

## Examples

### Basic Examples
```bash
# Interactive mode
python synthvuln.py

# Default mode
python synthvuln.py --default

# Generate 1000 assets and 10000 findings in JSON format
python synthvuln.py --run --count-assets 1000 --count-findings 10000 --output-format json
```

### Advanced Examples
```bash
# Generate assets in CSV format
python synthvuln.py --run --count-assets 500 --output-assets data/assets.csv --output-format csv

# Generate findings using existing assets
python synthvuln.py --run --count-findings 5000 --input-assets data/assets.json --output-findings data/findings.sql --output-format sql

# Generate both with custom paths and SQL format
python synthvuln.py --run --count-assets 1000 --count-findings 10000 --output-assets /data/outputs/assets.json --output-findings /data/outputs/findings.sql --output-format sql
```

### Evaluation Analysis Examples
```bash
# Run all evaluation analyses on default scenario data
python synthvuln.py --eval-all

# Run specific evaluation analysis
python synthvuln.py --eval-script prioritization
python synthvuln.py --eval-script statistics
python synthvuln.py --eval-script entropy

# Run evaluation analysis with custom files
python synthvuln.py --eval-all --eval-assets data/outputs/scenario_enterprise_assets.json --eval-findings data/outputs/scenario_enterprise_findings.json
python synthvuln.py --eval-script prioritization --eval-assets custom_assets.json --eval-findings custom_findings.json
```

### NVD Integration Examples
```bash
# Run NVD integration with data generation
python synthvuln.py --run --nvd-integration --count-assets 100 --count-findings 500

# NVD integration only (CVEs and CPEs)
python synthvuln.py --run --nvd-integration

# CVEs from the NVD yearly JSON data feeds (no API key needed)
python synthvuln.py --run --nvd-integration --nvd-source feeds --nvd-collection-type cves
```

## Output Formats

### JSON Format
- Human-readable structured data
- Easy to parse and integrate with other tools
- Default format for most use cases

### CSV Format
- Tabular data suitable for spreadsheet applications
- Easy to import into databases
- Good for data analysis and reporting

### SQL Format
- Ready-to-execute SQL INSERT statements
- Direct database import capability
- Includes table creation statements

## Features

### Asset Generator
- Generates realistic asset inventory data
- Supports 24+ asset types (Desktop, Laptop, Server, etc.)
- 4 location types (Remote, Internal, Data center, Cloud)
- Realistic network configurations and security settings
- Configurable asset type distributions

### Findings Generator
- Creates synthetic vulnerability findings
- Supports bias towards recent CVEs
- Configurable detection and false positive rates
- Links findings to generated or existing assets
- Realistic vulnerability data based on NVD database
- CPE-based matching (`cpe_config.cpe_based_vulnerability_matching`): a finding's
  CVE is drawn from the CVEs whose NVD CPE criteria name one of the asset's
  installed products and whose version or version range covers the installed
  version. With `fallback_to_random: false`, an asset with no affected software
  gets no true findings; false positives always draw a random CVE

### Evaluation Analysis
- **Prioritization Analysis**: Risk-based vulnerability prioritization using CVSS scores and asset criticality
- **Statistical Analysis**: Comprehensive statistics on vulnerability distributions and trends
- **Entropy Analysis**: Information entropy calculations for vulnerability data assessment
- **Custom Scenario File Support**: Run evaluations on custom asset and findings files
- **Interactive Mode**: User-friendly interface for selecting evaluation types
- **Batch Processing**: Run all evaluations or specific analyses programmatically

### NVD Integration
- Direct integration with National Vulnerability Database
- CVE data collection and processing
- CPE data collection and processing

### Smart Integration
- Format conversion when needed
- Chaining of asset and findings generation
- Default path handling
- Error handling and validation

## Configuration

The generators use configuration from `configs/generator_config.yaml` which includes:
- Default file paths
- Asset type definitions and distributions
- Location and network configurations
- Vulnerability detection settings
- Performance tuning parameters

## Realistic Inventories

A scenario config with a `realistic_inventory` block (the three scenario
configs have one) builds inventories whose software and findings follow
measured data rather than random draws:

- **Operating systems and software by role.** `configs/software_catalog.yaml`
  names every operating system and application by its NVD CPE vendor and
  product. Servers run server operating systems and desktops client ones; a
  VPN gateway runs an appliance OS; a Linux web server runs nginx or Apache;
  a Windows mail server runs Exchange. Weights come from StatCounter,
  Lansweeper and W3Techs where those publish them, and are marked as
  assumptions where they do not.
- **Patch level.** Each asset is patched through one date: the snapshot date
  minus a lag drawn from the remediation curve Cyentia and Kenna measured for
  its platform (Prioritization to Prediction, Vol. 5: half-lives of 36 days on
  Windows, 70 on macOS, 254 on Linux/Unix and 369 on appliances), never before
  its operating system's release (dates from endoflife.date): an asset whose
  lag exceeds its release's age is unpatched since release. Where NVD gives
  version ranges, the installed version is the newest fix released by that
  date; where NVD names only an edition, the asset carries every CVE for the
  edition published after that date. Patches stop at end of support.
- **Findings.** Every CVE whose NVD configuration the asset satisfies,
  including platform conditions such as "running on Windows", published before
  the snapshot date. The scanner misses each with the scenario's detection
  probability and reports false positives at its false-positive rate.
- **Network zones.** Classified assets form an isolated enclave; an
  internet-facing web, application or DNS server sits in a DMZ; everything
  else, including internet-facing VPN, mail and identity servers, is in the
  corporate zone. Windows hosts join `corporate.<organization>.local` or
  `enclave.<organization>.local`.

The NVD data is a slice of the yearly CVE feeds, cut to the CVEs that name a
catalog product, committed as `data/inputs/nvd_slice.jsonl.gz` with the
feeds' SHA-256 values in its first line. Since April 2026 NVD no longer adds
product configurations to every CVE, so a CVE it gives none takes them from
the CVE List (github.com/CVEProject/cvelistV5): the products and versions its
assigner marked affected, mapped to catalog products by the names in the
catalog's `cna_products` table (`src/cna_fill.py`). The CVE List release and
its SHA-256 are recorded in the slice's first line too. To rebuild it from
fresh feeds and a CVE List release:

```bash
python utils/build_nvd_slice.py --feeds data/inputs/nvd_feeds \
    --cvelist data/inputs/cvelist/2026-12-11_all_CVEs_at_midnight.zip.zip --out data/inputs/nvd_slice.jsonl.gz
```

An inventory is a function of the config, the seed and the committed inputs;
the same command writes byte-identical files:

```bash
python utils/build_scenarios.py --config configs/scenario_government.yaml --seed 98765 --count 500 \
    --assets out/scenario_government_assets.json --findings out/scenario_government_findings.jsonl.gz
python utils/validate_inventory.py --config configs/scenario_government.yaml \
    --assets out/scenario_government_assets.json --findings out/scenario_government_findings.jsonl.gz
```

Findings are complete, so they are numerous: a Windows host carries every
CVE published since its last patch, and NVD lists about 1,000 Windows CVEs a
month in late 2026. A 500-asset inventory has 650,000 to 740,000 findings,
written as gzipped JSON lines. The committed `data/outputs` archive holds the
datasets made before this mode existed.

## Requirements

- Python 3.7+
- Required packages are imported from the src modules
- Configuration file: `configs/generator_config.yaml`

## File Structure

```
SynthVuln/
├── synthvuln.py            # Main entry point
├── src/
│   ├── asset_generator.py   # Asset generation logic
│   ├── findings_generator.py # Findings generation logic
│   ├── cna_fill.py          # CVE List affected products as NVD-style configurations
│   ├── inventory_model.py   # Realistic OS, software, patch level and CVE matching
│   └── scenario_builder.py  # Complete findings for realistic inventories
├── configs/
│   ├── generator_config.yaml # Configuration file
│   └── software_catalog.yaml # Products, measured weights and patch curves
├── evaluations/
│   ├── prioritization.py   # Vulnerability prioritization analysis
│   ├── scenario_statistics.py # Statistical analysis
│   ├── entropy.py          # Entropy analysis
│   ├── ml_risk_prediction.ipynb # Machine learning risk prediction notebook
│   └── dashboard.py        # Interactive Streamlit dashboard
├── integrations/
│   └── nvd.py              # NVD database integration
├── utils/
│   ├── util.py             # Utility functions
│   ├── build_nvd_slice.py  # Cut the NVD feeds (and the CVE List) to the catalog's CVEs
│   ├── build_scenarios.py  # Build one realistic inventory
│   └── validate_inventory.py # Check an inventory against measured data
└── data/
    ├── inputs/             # Input data directory (NVD data, etc.)
    └── outputs/            # Output data directory (generated assets, findings, reports)
```

## Error Handling

The generator includes comprehensive error handling:
- Validates command-line arguments
- Creates output directories automatically
- Handles format conversion between generators
- Provides clear error messages and logging
- Supports graceful cancellation (Ctrl+C)

## Logging

Detailed logging is provided for:
- Generation progress and statistics
- Configuration loading
- File operations
- Error conditions and warnings
