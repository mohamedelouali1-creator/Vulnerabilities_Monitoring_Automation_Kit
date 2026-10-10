# Vulnerabilities Monitoring Automation Kit (VMAK)

A comprehensive security vulnerability monitoring and analysis platform that collects, stores, and visualizes CVE data from multiple authoritative sources.

## Overview

This project provides a complete ecosystem for vulnerability management:
- **Automated Data Collection** - Scrapers for 6+ security advisory sources
- **Centralized Database** - MySQL storage with normalized schemas
- **Interactive Dashboard** - PySide6 GUI for visualization and analysis
- **Packaged Executables** - PyInstaller specs for standalone distribution

## Architecture

```
VMAK/
├── app_gui/              # CVE-Radar Dashboard (PySide6)
│   ├── dashboard.py      # Main application entry point
│   ├── *_tab.py          # Data source tabs (NIST, Cisco, e-Santé, GitHub, CERT-FR, NCA)
│   └── dashboard_sections/  # Analytics sections (Home, Recent, Critical, Products, Vendors, Reports)
├── Data_base/            # Database extraction & management
│   ├── extract.py        # CLI extraction orchestrator
│   ├── extract_gui.py    # GUI for extraction monitoring
│   └── models.py         # Database models & connections
├── Scrapers/             # Web scrapers for vulnerability sources
│   ├── nist.py           # NIST NVD JSON feeds
│   ├── cert_fr.py        # CERT-FR advisories
│   ├── cisco.py          # Cisco Security Advisories
│   ├── esante.py         # e-Santé cybersecurity alerts
│   ├── nca.py            # National Cybersecurity Authority
│   ├── github.py         # GitHub NVD data feeds
│   ├── github2.py        # GitHub CVE updates (lightweight)
│   ├── get_cve_org.py    # MITRE CVE API enrichment
│   └── cve_finder.py     # CVE ID extractor from URLs
├── Icons/                # Application icons & assets
├── CVE-Radar.spec        # PyInstaller spec for dashboard
└── DXC-Extract.spec      # PyInstaller spec for extractor
```

## Data Sources

| Source | Description | Method |
|--------|-------------|--------|
| **NIST NVD** | Official US vulnerability database | JSON feeds via GitHub |
| **CERT-FR** | French CERT security advisories | HTML scraping |
| **Cisco** | Cisco product vulnerabilities | Selenium + HTML |
| **e-Santé** | French e-health cyber alerts | HTML scraping |
| **NCA** | Saudi National Cybersecurity Authority | Selenium + HTML |
| **GitHub** | NVD data feeds mirror | GitHub Releases API |

## Features

### Dashboard (CVE-Radar)
- Modern PySide6/Qt interface with custom styling
- Multi-source tabbed navigation
- Interactive charts (matplotlib): severity trends, vendor/product analysis
- Cross-source CVE search & filtering
- Detailed vulnerability drill-down with MITRE enrichment
- Report generation & export

### Data Extraction
- Parallel processing with configurable retries
- Automatic database schema creation/migration
- MITRE CVE API enrichment for vendor/product/CVSS data
- CLI with granular source selection
- GUI progress monitor for long-running extractions

### Scrapers
- Respectful scraping with delays & user-agent headers
- Robust error handling & retry logic
- CVE ID pattern extraction from arbitrary URLs
- CSV export for all scrapers

## Requirements

- **Python 3.8+**
- **MySQL Server** (5.7+ or 8.0+)
- **Chrome/Chromium** (for Selenium-based scrapers)

### Python Dependencies
```bash
# Core
pip install requests beautifulsoup4 pandas selenium lxml python-dateutil mysql-connector-python

# GUI
pip install PySide6 matplotlib

# Selenium driver management
pip install webdriver-manager
```

Or install all at once:
```bash
pip install requests beautifulsoup4 pandas selenium lxml python-dateutil mysql-connector-python PySide6 matplotlib webdriver-manager
```

## Quick Start

### 1. Database Setup
```bash
cd Data_base
# Create database and tables
python extract.py --create

# Or create specific tables
python extract.py --create-nist-table
```

### 2. Extract Vulnerability Data
```bash
# Extract from all sources
python extract.py --all

# Extract from specific sources
python extract.py --nist --certfr --cisco

# With custom retry settings
python extract.py --all --max-retries 5 --retry-delay 30
```

### 3. Run the Dashboard
```bash
cd ../app_gui
python dashboard.py
```

### 4. Use the Extraction GUI
```bash
cd ../Data_base
python extract_gui.py
```

## Building Executables

### CVE-Radar Dashboard
```bash
pip install pyinstaller
pyinstaller CVE-Radar.spec
# Output: dist/CVE-Radar/
```

### DXC-Extractor
```bash
pyinstaller DXC-Extract.spec
# Output: dist/DXC-Extract/
```

## Database Schema

Each source has a dedicated table with normalized fields:

| Table | Key Fields |
|-------|------------|
| `nist_cve` | cve_id, description, published_date, base_score, vector_string, vendors, products, severity |
| `certfr_cve` | cve_id, title, reference, pub_date, description, affected_systems |
| `cisco_cve` | cve_id, title, severity, last_updated, version, summary |
| `esante_cve` | cve_id, title, pub_date, cvss_score, exploitation_status, patch_available |
| `nca_cve` | title, warning_number, severity, pub_date, description, best_practices_urls |
| `github_cve` | cve_id, description, published, modified, cvss_data, references |

## Configuration

Database credentials are in `Data_base/models.py`:
```python
DB_CONFIG = {
    'host': 'localhost',
    'user': 'root',
    'password': 'your_password',
    'database': 'cve_database'
}
```

## Extending the System

### Add a New Data Source
1. Create scraper in `Scrapers/new_source.py`
2. Add transformation in `Data_base/extract.py`
3. Create table schema in `Data_base/models.py`
4. Add insert function in `DatabaseSetup` class
5. Register in `extract.py` main function
6. (Optional) Add dashboard tab in `app_gui/`

### Add a Dashboard Section
1. Create module in `app_gui/dashboard_sections/`
2. Implement required interface & signals
3. Register in `dashboard.py` section_mapping

## License

Copyright (c) 2023-2025 EL OUALI Mohamed

## Author

**EL OUALI Mohamed** - Developed during DXC Technology internship

## Acknowledgments

- NIST NVD for vulnerability data
- MITRE CVE API for enrichment
- CERT-FR, Cisco, e-Santé, NCA for security advisories
- GitHub for NVD JSON feed hosting