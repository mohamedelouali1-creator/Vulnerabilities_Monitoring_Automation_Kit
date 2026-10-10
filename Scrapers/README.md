# Security Advisories Scrapers

This repository contains web scrapers for collecting security advisories and CVE information from various sources.

## Contents

- [CERT-FR Scraper](#cert-fr-scraper)
- [Cisco Security Advisories Scraper](#cisco-security-advisories-scraper)
- [e-Santé Cybersecurity Alerts Scraper](#e-santé-cybersecurity-alerts-scraper)
- [NCA (National Cybersecurity Authority) Scraper](#nca-scraper)
- [NIST NVD Scraper](#nist-nvd-scraper)
- [GitHub NVD Data Feeds Scraper](#github-nvd-data-feeds-scraper)
- [GitHub CVE Updates Scraper](#github-cve-updates-scraper)
- [CVE Finder Tool](#cve-finder-tool)
- [CVE Details Fetcher](#cve-details-fetcher)
- [Requirements](#requirements)
- [Usage](#usage)

## CERT-FR Scraper

The `cert_fr.py` script scrapes security advisories from the French Computer Emergency Response Team (CERT-FR) website. It collects information such as:

- Advisory title
- Reference number
- Publication date
- Description
- Affected systems
- Related CVE IDs
- URL to the original advisory

## Cisco Security Advisories Scraper

The `cisco.py` script uses Selenium to scrape security advisories from Cisco's Security Center. It extracts:

- Advisory title
- CVE ID
- Impact/severity rating
- Last updated date
- Version information
- Publication ID
- Summary
- Additional CVE details through the MITRE API

## e-Santé Cybersecurity Alerts Scraper

The `esante.py` script scrapes cybersecurity alerts from the French e-health portal (cyberveille.esante.gouv.fr). It collects:

- CVE ID
- Alert title
- Publication date
- CVSS score
- Exploitation status
- Patch availability
- Workaround availability
- Additional CVE details from MITRE API

## NCA Scraper

The `nca.py` script scrapes security alerts from the National Cybersecurity Authority website. It collects:

- Alert title
- Warning number
- Severity level
- Publication date
- Detailed description
- Best practice URLs
- Related CVE IDs found in linked resources

## GitHub NVD Data Feeds Scraper

The `github.py` script fetches the latest release from the NVD JSON data feeds repository on GitHub, downloads and processes JSON files that were updated in the last 24 hours. It:

- Downloads compressed JSON files from GitHub releases
- Extracts them to get the raw JSON data
- Processes the data to find CVEs modified within a specified time period
- Optionally enriches the data using the MITRE API
- Exports the results to CSV format

## GitHub CVE Updates Scraper

The `github2.py` script provides a lightweight alternative to fetch CVE updates for the current date using the GitHub NVD JSON data feeds repository. It:

- Fetches the current day's CVE updates from the repository's state file
- Retrieves detailed information for each CVE from the JSON files
- Enriches the data using both GitHub and MITRE sources
- Saves the results to a CSV file

## CVE Finder Tool

The `cve_finder.py` script is a utility tool that:

- Takes a URL as input
- Uses Selenium to render the page including JavaScript content
- Scans the page for CVE IDs matching the standard format (CVE-YYYY-XXXXXXX)
- Returns a list of all unique CVE IDs found

## CVE Details Fetcher

The `get_cve_org.py` module provides functions to:

- Fetch detailed CVE information from the MITRE API
- Extract vendor and product information from CVE descriptions
- Parse CVSS data including base scores, vector strings, and severity ratings
- Extract related references and CWE IDs
- Export the data to CSV format

## Requirements

The scrapers require the following Python packages:

```
requests
beautifulsoup4
pandas
selenium
lxml
python-dateutil
```

For Selenium-based scrapers (Cisco, NCA, CVE Finder), you'll also need:

```
webdriver-manager
```

To install all dependencies:

```bash
pip install requests beautifulsoup4 pandas selenium lxml python-dateutil webdriver-manager
```

## Usage

### CERT-FR Scraper

```bash
python cert_fr.py
```

### Cisco Security Advisories Scraper

```bash
python cisco.py
```

### e-Santé Cybersecurity Alerts Scraper

```bash
python esante.py
```

### NCA Scraper

```bash
python nca.py
```

### NIST NVD Scraper

```bash
python nist.py --days 1 --output-dir ./output
```

### GitHub NVD Data Feeds Scraper

```bash
python github.py
```

### GitHub CVE Updates Scraper

```bash
python github2.py
```

### CVE Finder Tool

```bash
python cve_finder.py "https://example.com/security-advisory"
```

### CVE Details Fetcher

```bash
python get_cve_org.py
```

## Note

These scrapers are designed to be respectful of the source websites by implementing:
- Appropriate delays between requests
- User-agent headers to identify the scraper
- Error handling to prevent excessive requests on failure
- Rate limiting for API-based sources

Always ensure you comply with the terms of service of the websites you are scraping.