# DXC Stage - Security CVE Database Extraction

This repository contains a set of Python scripts for collecting security vulnerability data (CVEs) from various sources and storing them in a MySQL database.

## Contents

- [Overview](#overview)
- [Data Sources](#data-sources)
- [Files](#files)
- [Database Schema](#database-schema)
- [Installation](#installation)
- [Usage](#usage)
- [GUI Interface](#gui-interface)
- [Database Tables](#database-tables)
- [Extending the System](#extending-the-system)

## Overview

This system collects security vulnerability information from multiple sources, normalizes the data, and stores it in a centralized MySQL database. It features automatic data enrichment using the MITRE CVE API, parallel processing for performance, and a simple GUI interface for monitoring extraction operations.

## Data Sources

The system extracts data from the following sources:

- **NIST NVD**: Official National Vulnerability Database from NIST
- **CERT-FR**: French Computer Emergency Response Team security advisories
- **Cisco Security Advisories**: Vulnerability data from Cisco products
- **e-Santé Cybersecurity Alerts**: French e-health cybersecurity portal
- **NCA**: National Cybersecurity Authority alerts
- **GitHub NVD Data Feeds**: CVE data from GitHub repositories

## Files

The main components of the system are:

- `extract.py` - Core extraction script that handles all data sources
- `extract_gui.py` - Simple GUI interface for the extraction process
- `models.py` - Database models and connection management

## Database Schema

The system uses a MySQL database with the following main tables:

- `nist_cve` - Data from NIST NVD
- `certfr_cve` - Data from CERT-FR
- `cisco_cve` - Data from Cisco Security Advisories
- `esante_cve` - Data from e-Santé cybersecurity alerts
- `nca_cve` - Data from National Cybersecurity Authority
- `github_cve` - Data from GitHub NVD feeds

## Installation

### Prerequisites

- Python 3.8+
- MySQL server
- Required Python packages:
  - requests
  - beautifulsoup4
  - pandas
  - selenium
  - lxml
  - python-dateutil
  - mysql-connector-python
  - PySide6 (for GUI only)

### Setup

1. Clone the repository
2. Install the required packages:
   ```bash
   pip install requests beautifulsoup4 pandas selenium lxml python-dateutil mysql-connector-python PySide6
   ```
3. Create a MySQL database (or use the `--create` option to auto-create it)
4. Update the database credentials in `models.py` if needed

## Usage

### Command Line Interface

The main script `extract.py` supports the following command-line arguments:

```bash
# Extract from all sources (default)
python extract.py --all

# Extract from specific sources
python extract.py --nist --certfr

# Create database and tables
python extract.py --create

# Create specific tables
python extract.py --create-nist-table

# Configure retries
python extract.py --max-retries 5 --retry-delay 30
```

### GUI Interface

Run the GUI version with:

```bash
python extract_gui.py
```

This will display a simple floating window that shows the progress of each data source extraction.

## Database Tables

Each table in the database is tailored to its specific data source:

### nist_cve
- `id` - Auto-incremented primary key
- `cve_id` - CVE identifier
- `description` - Vulnerability description
- `published_date` - Original publication date
- `last_modified` - Last modification date
- `base_score` - CVSS base score
- `vector_string` - CVSS vector string
- `vendors` - Affected vendors
- `products` - Affected products
- `references` - Reference URLs
- `severity` - Severity level
- `last_fetch` - When the data was fetched

Similar fields exist for other tables with source-specific variations.

## Extending the System

To add a new data source:

1. Create a scraper in the Scrapers directory
2. Add a transformation function in `extract.py`
3. Create a database table creation query in `models.py`
4. Add an insertion function in the `DatabaseSetup` class
5. Update the main function in `extract.py` to include the new source

## Error Handling

The system includes robust error handling with:
- Detailed logging to both console and file
- Automatic retries for failed sources
- Data validation and schema verification
- Type conversion for database compatibility