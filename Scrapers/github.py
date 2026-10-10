#!/usr/bin/env python3
"""
GitHub NVD JSON Data Feeds Scraper

This script fetches the latest release from the NVD JSON data feeds repository,
downloads JSON files updated in the last 24 hours, extracts them, and converts
the data to CSV format.

Author: GitHub Copilot
Date: August 7, 2025
"""

import requests
import json
import csv
import gzip
import zipfile
import lzma  
import os
import tempfile
import shutil 
from datetime import datetime, timedelta
from pathlib import Path
from typing import List, Dict, Any
import logging
import time

# Import the CVE details fetcher
from Scrapers.get_cve_org import fetch_cve_details

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

class GitHubNVDScraper:
    """Scraper for NVD JSON data feeds from GitHub releases."""
    
    def __init__(self, output_dir: str = "nvd_data", hours_threshold: int = 24, enable_enrichment: bool = False):
        """
        Initialize the scraper.
        
        Args:
            output_dir: Directory to store downloaded and processed files
            hours_threshold: Number of hours to look back for recent CVEs (default: 24)
            enable_enrichment: Whether to enrich data with MITRE API (default: False)
        """
        self.api_url = "https://api.github.com/repos/fkie-cad/nvd-json-data-feeds/releases/latest"
        self.output_dir = Path(output_dir)
        self.enable_enrichment = enable_enrichment
        
        # Remove existing output directory if it exists
        if self.output_dir.exists():
            logger.info(f"Removing existing directory: {self.output_dir}")
            shutil.rmtree(self.output_dir)
        
        self.downloads_dir = self.output_dir / "downloads"
        self.extracted_dir = self.output_dir / "extracted"
        self.csv_dir = self.output_dir / "csv"
        
        # Create directories
        for directory in [self.output_dir, self.downloads_dir, self.extracted_dir, self.csv_dir]:
            directory.mkdir(exist_ok=True)
        
        # Time thresholds for filtering
        self.file_time_threshold = datetime.now() - timedelta(hours=24)  # Filter files updated in last 24h
        self.cve_time_threshold = datetime.now() - timedelta(hours=hours_threshold)   # Filter CVEs modified in last Xh
        
        # Storage for all recent CVEs
        self.all_recent_cves = []
        
        logger.info(f"Initialized scraper with output directory: {self.output_dir}")
        logger.info(f"Files will be filtered for updates after: {self.file_time_threshold}")
        logger.info(f"CVEs will be filtered for lastModified after: {self.cve_time_threshold} ({hours_threshold} hours ago)")
        logger.info(f"Data enrichment: {'Enabled' if enable_enrichment else 'Disabled'}")

    def fetch_latest_release(self) -> Dict[str, Any]:
        """
        Fetch the latest release information from GitHub API.
        
        Returns:
            Dictionary containing release information
        """
        try:
            logger.info("Fetching latest release information...")
            response = requests.get(self.api_url, timeout=30)
            response.raise_for_status()
            
            release_data = response.json()
            logger.info(f"Found release: {release_data.get('tag_name', 'Unknown')} "
                       f"published at {release_data.get('published_at', 'Unknown')}")
            
            return release_data
            
        except requests.RequestException as e:
            logger.error(f"Failed to fetch release data: {e}")
            raise
        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse release data: {e}")
            raise

    def filter_recent_json_assets(self, release_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Step 1: Filter assets to get ALL compressed JSON files updated in the last 24 hours.
        
        Args:
            release_data: Release information from GitHub API
            
        Returns:
            List of asset dictionaries for recent compressed JSON files
        """
        assets = release_data.get('assets', [])
        recent_json_assets = []
        
        for asset in assets:
            asset_name = asset.get('name', '')
            updated_at_str = asset.get('updated_at', '')
            
            # Check if it's a compressed JSON file
            if not (asset_name.endswith('.json.gz') or 
                   asset_name.endswith('.json.zip') or
                   asset_name.endswith('.json.xz')):
                continue
            
            try:
                # Parse the update timestamp
                updated_at = datetime.fromisoformat(updated_at_str.replace('Z', '+00:00'))
                # Convert to local time for comparison
                updated_at = updated_at.replace(tzinfo=None)
                
                if updated_at >= self.file_time_threshold:
                    recent_json_assets.append(asset)
                    logger.info(f"Found recent compressed JSON asset: {asset_name} "
                              f"(updated: {updated_at})")
                else:
                    logger.debug(f"Skipping older asset: {asset_name} "
                               f"(updated: {updated_at})")
                    
            except (ValueError, TypeError) as e:
                logger.warning(f"Failed to parse update time for {asset_name}: {e}")
                continue
        
        logger.info(f"Step 1 Complete: Found {len(recent_json_assets)} compressed JSON files updated in the last 24 hours")
        return recent_json_assets

    def download_asset(self, asset: Dict[str, Any]) -> Path:
        """
        Download a single asset.
        
        Args:
            asset: Asset information dictionary
            
        Returns:
            Path to the downloaded file
        """
        asset_name = asset['name']
        download_url = asset['browser_download_url']
        file_path = self.downloads_dir / asset_name
        
        try:
            logger.info(f"Downloading {asset_name}...")
            
            response = requests.get(download_url, stream=True, timeout=30)
            response.raise_for_status()
            
            total_size = int(response.headers.get('content-length', 0))
            downloaded_size = 0
            
            with open(file_path, 'wb') as f:
                for chunk in response.iter_content(chunk_size=8192):
                    if chunk:
                        f.write(chunk)
                        downloaded_size += len(chunk)
                        
                        # Progress indication for large files
                        if total_size > 0 and downloaded_size % (1024 * 1024) == 0:
                            progress = (downloaded_size / total_size) * 100
                            logger.info(f"Download progress for {asset_name}: {progress:.1f}%")
            
            logger.info(f"Successfully downloaded {asset_name} ({downloaded_size} bytes)")
            return file_path
            
        except requests.RequestException as e:
            logger.error(f"Failed to download {asset_name}: {e}")
            raise
        except IOError as e:
            logger.error(f"Failed to save {asset_name}: {e}")
            raise

    def extract_file(self, file_path: Path) -> Path:
        """
        Step 2: Extract compressed files (decompress all files).
        
        Args:
            file_path: Path to the file to extract
            
        Returns:
            Path to the extracted JSON file
        """
        file_name = file_path.name
        
        if file_name.endswith('.gz'):
            # Extract gzip file
            extracted_name = file_name[:-3]  # Remove .gz extension
            extracted_path = self.extracted_dir / extracted_name
            
            try:
                logger.info(f"Step 2: Extracting gzip file: {file_name}")
                with gzip.open(file_path, 'rb') as f_in:
                    with open(extracted_path, 'wb') as f_out:
                        f_out.write(f_in.read())
                
                logger.info(f"Successfully extracted to: {extracted_name}")
                return extracted_path
                
            except Exception as e:
                logger.error(f"Failed to extract gzip file {file_name}: {e}")
                raise
                
        elif file_name.endswith('.xz'):
            # Extract xz file
            extracted_name = file_name[:-3]  # Remove .xz extension
            extracted_path = self.extracted_dir / extracted_name
            
            try:
                logger.info(f"Step 2: Extracting xz file: {file_name}")
                with lzma.open(file_path, 'rb') as f_in:
                    with open(extracted_path, 'wb') as f_out:
                        f_out.write(f_in.read())
                
                logger.info(f"Successfully extracted to: {extracted_name}")
                return extracted_path
                
            except Exception as e:
                logger.error(f"Failed to extract xz file {file_name}: {e}")
                raise
                
        elif file_name.endswith('.zip'):
            # Extract zip file
            try:
                logger.info(f"Step 2: Extracting zip file: {file_name}")
                with zipfile.ZipFile(file_path, 'r') as zip_ref:
                    # Extract all JSON files from the zip
                    json_files = [f for f in zip_ref.namelist() if f.endswith('.json')]
                    
                    if not json_files:
                        logger.warning(f"No JSON files found in zip: {file_name}")
                        return file_path
                    
                    # Extract the first JSON file (or you could extract all)
                    json_file = json_files[0]
                    zip_ref.extract(json_file, self.extracted_dir)
                    extracted_path = self.extracted_dir / json_file
                    
                    logger.info(f"Successfully extracted: {json_file}")
                    return extracted_path
                    
            except Exception as e:
                logger.error(f"Failed to extract zip file {file_name}: {e}")
                raise
        
        else:
            logger.warning(f"Unknown compressed file format: {file_name}")
            return file_path

    def json_to_csv(self, json_file: Path) -> bool:
        """
        Step 3: Extract CVEs from JSON file where lastModified is within the last 24h.
        
        Args:
            json_file: Path to the JSON file
            
        Returns:
            True if CVEs were found and added, False otherwise
        """
        try:
            logger.info(f"Step 3: Processing {json_file.name} for CVEs with lastModified within 24h...")
            
            with open(json_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            # Handle different JSON structures
            cves_found = 0
            if isinstance(data, dict):
                if 'CVE_Items' in data:
                    # Old NVD CVE format
                    cves_found = self._extract_nvd_cve_data(data)
                elif 'vulnerabilities' in data:
                    # Old NVD 2.0 format
                    cves_found = self._extract_nvd_2_data(data)
                elif 'cve_items' in data:
                    # New NVD format (your example)
                    cves_found = self._extract_new_nvd_format(data)
                else:
                    logger.warning(f"Unsupported JSON structure in {json_file.name}")
                    return False
            elif isinstance(data, list):
                logger.warning(f"List format not supported for CVE extraction in {json_file.name}")
                return False
            else:
                logger.warning(f"Unsupported JSON structure in {json_file.name}")
                return False
            
            logger.info(f"Step 3: Extracted {cves_found} CVEs with lastModified within 24h from {json_file.name}")
            return cves_found > 0
            
        except Exception as e:
            logger.error(f"Failed to process {json_file.name}: {e}")
            return False

    def _extract_nvd_cve_data(self, data: Dict) -> int:
        """Step 3: Extract CVEs from NVD CVE format where lastModified is within 24h."""
        cve_items = data.get('CVE_Items', [])
        
        if not cve_items:
            logger.warning("No CVE items found in the data")
            return 0
        
        # Filter CVEs by lastModified date (24h threshold)
        recent_count = 0
        total_cves = len(cve_items)
        
        for item in cve_items:
            last_modified_str = item.get('lastModifiedDate', '')
            if last_modified_str:
                try:
                    # Parse lastModified date
                    last_modified = datetime.fromisoformat(last_modified_str.replace('Z', '+00:00'))
                    last_modified = last_modified.replace(tzinfo=None)
                    
                    if last_modified >= self.cve_time_threshold:
                        cve_data = self._parse_nvd_cve_item(item)
                        if cve_data:
                            self.all_recent_cves.append(cve_data)
                            recent_count += 1
                except (ValueError, TypeError) as e:
                    logger.warning(f"Failed to parse lastModified date for CVE: {e}")
                    continue
        
        logger.info(f"Found {recent_count} CVEs modified in the last 24h out of {total_cves} total CVEs")
        return recent_count

    def _extract_nvd_2_data(self, data: Dict) -> int:
        """Step 3: Extract vulnerabilities from NVD 2.0 format where lastModified is within 24h."""
        vulnerabilities = data.get('vulnerabilities', [])
        
        if not vulnerabilities:
            logger.warning("No vulnerabilities found in the data")
            return 0
        
        # Filter vulnerabilities by lastModified date (24h threshold)
        recent_count = 0
        total_vulns = len(vulnerabilities)
        
        for vuln in vulnerabilities:
            cve = vuln.get('cve', {})
            last_modified_str = cve.get('lastModified', '')
            
            if last_modified_str:
                try:
                    # Parse lastModified date
                    last_modified = datetime.fromisoformat(last_modified_str.replace('Z', '+00:00'))
                    last_modified = last_modified.replace(tzinfo=None)
                    
                    if last_modified >= self.cve_time_threshold:
                        cve_data = self._parse_nvd_2_vulnerability(vuln)
                        if cve_data:
                            self.all_recent_cves.append(cve_data)
                            recent_count += 1
                except (ValueError, TypeError) as e:
                    logger.warning(f"Failed to parse lastModified date for vulnerability: {e}")
                    continue
        
        logger.info(f"Found {recent_count} vulnerabilities modified in the last 24h out of {total_vulns} total vulnerabilities")
        return recent_count

    def _extract_new_nvd_format(self, data: Dict) -> int:
        """Step 3: Extract CVEs from new NVD format where lastModified is within 24h."""
        cve_items = data.get('cve_items', [])
        
        if not cve_items:
            logger.warning("No CVE items found in the data")
            return 0
        
        # Filter CVEs by lastModified date (24h threshold)
        recent_count = 0
        total_cves = len(cve_items)
        
        for item in cve_items:
            last_modified_str = item.get('lastModified', '')
            if last_modified_str:
                try:
                    # Parse lastModified date (remove milliseconds if present)
                    if '.' in last_modified_str:
                        # Handle format: "2025-04-09T00:30:58.490"
                        last_modified_str = last_modified_str.split('.')[0]
                    
                    last_modified = datetime.fromisoformat(last_modified_str.replace('Z', '+00:00'))
                    last_modified = last_modified.replace(tzinfo=None)
                    
                    if last_modified >= self.cve_time_threshold:
                        cve_data = self._parse_new_nvd_cve_item(item)
                        if cve_data:
                            self.all_recent_cves.append(cve_data)
                            recent_count += 1
                except (ValueError, TypeError) as e:
                    logger.warning(f"Failed to parse lastModified date for CVE {item.get('id', 'Unknown')}: {e}")
                    continue
        
        logger.info(f"Found {recent_count} CVEs modified in the last 24h out of {total_cves} total CVEs")
        return recent_count

    def _parse_cpe_criteria(self, configurations: list) -> tuple:
        """
        Extract vendors and products from CPE criteria in configurations.
        
        Args:
            configurations: List of configuration objects
            
        Returns:
            Tuple of (vendors_set, products_set)
        """
        vendors = set()
        products = set()
        
        for config in configurations:
            nodes = config.get('nodes', [])
            for node in nodes:
                cpe_matches = node.get('cpeMatch', [])
                for match in cpe_matches:
                    criteria = match.get('criteria', '')
                    if criteria.startswith('cpe:2.3:'):
                        # Parse CPE format: cpe:2.3:part:vendor:product:version:...
                        parts = criteria.split(':')
                        if len(parts) >= 5:
                            vendor = parts[3]
                            product = parts[4]
                            
                            # Only add non-empty and non-wildcard values
                            if vendor and vendor != '*':
                                vendors.add(vendor)
                            if product and product != '*':
                                products.add(product)
        
        return vendors, products

    def _parse_new_nvd_cve_item(self, item: Dict) -> Dict:
        """Parse a single CVE item from new NVD format."""
        # Extract basic info
        cve_id = item.get('id', '')
        published = item.get('published', '')
        last_modified = item.get('lastModified', '')
        source = item.get('sourceIdentifier', '')
        
        # Extract description (prefer English)
        descriptions = item.get('descriptions', [])
        description = ''
        for desc in descriptions:
            if desc.get('lang') == 'en':
                description = desc.get('value', '')
                break
        
        # Extract CVSS metrics
        metrics = item.get('metrics', {})
        cvss_version = base_score = base_severity = vector_string = ''
        
        # Try CVSS v3.1 first, then v3.0, then v2.0
        for cvss_key in ['cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2']:
            if cvss_key in metrics and metrics[cvss_key]:
                cvss_metric = metrics[cvss_key][0]  # Take first metric
                cvss_data = cvss_metric.get('cvssData', {})
                
                if cvss_key.startswith('cvssMetricV3'):
                    cvss_version = '3.x'
                    base_score = cvss_data.get('baseScore', '')
                    base_severity = cvss_data.get('baseSeverity', '')
                elif cvss_key == 'cvssMetricV2':
                    cvss_version = '2.0'
                    base_score = cvss_data.get('baseScore', '')
                    base_severity = cvss_metric.get('baseSeverity', '')  # baseSeverity is outside cvssData in v2
                
                vector_string = cvss_data.get('vectorString', '')
                break
        
        # Extract CWE info
        weaknesses = item.get('weaknesses', [])
        cwe_id = ''
        if weaknesses:
            # Take first weakness with English description
            for weakness in weaknesses:
                descriptions = weakness.get('description', [])
                for desc in descriptions:
                    if desc.get('lang') == 'en':
                        cwe_id = desc.get('value', '')
                        break
                if cwe_id:
                    break
        
        # Extract references
        references = item.get('references', [])
        reference_urls = '; '.join([ref.get('url', '') for ref in references])
        
        # Extract vendors and products from configurations
        configurations = item.get('configurations', [])
        vendors_set, products_set = self._parse_cpe_criteria(configurations)
        
        return {
            'CVE_ID': cve_id,
            'Published_Date': published,
            'Last_Modified': last_modified,
            'Description': description,
            'CVSS_Version': cvss_version,
            'Base_Score': base_score,
            'Base_Severity': base_severity,
            'Vector_String': vector_string,
            'CWE_ID': cwe_id,
            'CWE_Name': '',  # Not separately available in this format
            'Vendors': list(vendors_set),
            'Products': list(products_set),
            'References': reference_urls,
            'Source': source
        }

    def _parse_nvd_cve_item(self, item: Dict) -> Dict:
        """Parse a single CVE item from NVD format."""
        cve = item.get('cve', {})
        impact = item.get('impact', {})
        
        # Extract basic info
        cve_id = cve.get('CVE_data_meta', {}).get('ID', '')
        published_date = item.get('publishedDate', '')
        last_modified = item.get('lastModifiedDate', '')
        
        # Extract description
        descriptions = cve.get('description', {}).get('description_data', [])
        description = descriptions[0].get('value', '') if descriptions else ''
        
        # Extract CVSS info
        cvss_v3 = impact.get('baseMetricV3', {}).get('cvssV3', {})
        cvss_v2 = impact.get('baseMetricV2', {}).get('cvssV2', {})
        
        if cvss_v3:
            cvss_version = '3.x'
            base_score = cvss_v3.get('baseScore', '')
            base_severity = cvss_v3.get('baseSeverity', '')
            vector_string = cvss_v3.get('vectorString', '')
        elif cvss_v2:
            cvss_version = '2.0'
            base_score = cvss_v2.get('baseScore', '')
            base_severity = cvss_v2.get('severity', '')
            vector_string = cvss_v2.get('vectorString', '')
        else:
            cvss_version = base_score = base_severity = vector_string = ''
        
        # Extract CWE info
        problemtype_data = cve.get('problemtype', {}).get('problemtype_data', [])
        cwe_id = cwe_name = ''
        if problemtype_data:
            cwe_descriptions = problemtype_data[0].get('description', [])
            if cwe_descriptions:
                cwe_id = cwe_descriptions[0].get('value', '')
                cwe_name = cwe_descriptions[0].get('value', '')
        
        # Extract references
        references_data = cve.get('references', {}).get('reference_data', [])
        references = '; '.join([ref.get('url', '') for ref in references_data])
        
        # Extract vendors and products from configurations
        configurations = item.get('configurations', {}).get('nodes', [])
        vendors_set, products_set = self._parse_cpe_criteria([{'nodes': configurations}])
        
        return {
            'CVE_ID': cve_id,
            'Published_Date': published_date,
            'Last_Modified': last_modified,
            'Description': description,
            'CVSS_Version': cvss_version,
            'Base_Score': base_score,
            'Base_Severity': base_severity,
            'Vector_String': vector_string,
            'CWE_ID': cwe_id,
            'CWE_Name': cwe_name,
            'Vendors': list(vendors_set),
            'Products': list(products_set),
            'References': references,
            'Source': ''  # Empty for NVD format compatibility
        }

    def _parse_nvd_2_vulnerability(self, vuln: Dict) -> Dict:
        """Parse a single vulnerability from NVD 2.0 format."""
        cve = vuln.get('cve', {})
        
        # Extract basic info
        cve_id = cve.get('id', '')
        published = cve.get('published', '')
        last_modified = cve.get('lastModified', '')
        source = cve.get('sourceIdentifier', '')
        
        # Extract description
        descriptions = cve.get('descriptions', [])
        description = ''
        for desc in descriptions:
            if desc.get('lang') == 'en':
                description = desc.get('value', '')
                break
        
        # Extract CVSS metrics
        metrics = cve.get('metrics', {})
        cvss_version = base_score = base_severity = vector_string = ''
        
        # Try CVSS v3.1 first, then v3.0, then v2.0
        for cvss_key in ['cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2']:
            if cvss_key in metrics and metrics[cvss_key]:
                cvss_data = metrics[cvss_key][0].get('cvssData', {})
                if cvss_key.startswith('cvssMetricV3'):
                    cvss_version = '3.x'
                    base_score = cvss_data.get('baseScore', '')
                    base_severity = cvss_data.get('baseSeverity', '')
                else:
                    cvss_version = '2.0'
                    base_score = cvss_data.get('baseScore', '')
                    base_severity = cvss_data.get('severity', '')
                vector_string = cvss_data.get('vectorString', '')
                break
        
        # Extract CWE info
        weaknesses = cve.get('weaknesses', [])
        cwe_id = ''
        if weaknesses:
            descriptions = weaknesses[0].get('description', [])
            for desc in descriptions:
                if desc.get('lang') == 'en':
                    cwe_id = desc.get('value', '')
                    break
        
        # Extract references
        references = cve.get('references', [])
        reference_urls = '; '.join([ref.get('url', '') for ref in references])
        
        # Extract vendors and products from configurations
        configurations = cve.get('configurations', [])
        vendors_set, products_set = self._parse_cpe_criteria(configurations)
        
        return {
            'CVE_ID': cve_id,
            'Published_Date': published,
            'Last_Modified': last_modified,
            'Description': description,
            'CVSS_Version': cvss_version,
            'Base_Score': base_score,
            'Base_Severity': base_severity,
            'Vector_String': vector_string,
            'CWE_ID': cwe_id,
            'CWE_Name': '',  # Not available in NVD 2.0 format
            'Vendors': list(vendors_set),
            'Products': list(products_set),
            'References': reference_urls,
            'Source': source
        }

    def enrich_cve_data_with_missing_info(self):
        """
        Enrich CVE data by fetching missing information using the MITRE API.
        This is called after all CVEs have been collected but before creating the final CSV.
        """
        if not self.all_recent_cves:
            logger.info("No CVEs to enrich")
            return
        
        logger.info(f"Enriching {len(self.all_recent_cves)} CVEs with missing data from MITRE API...")
        enriched_count = 0
        
        for i, cve in enumerate(self.all_recent_cves):
            cve_id = cve.get('CVE_ID', '')
            if not cve_id:
                continue
            
            logger.info(f"Enriching CVE {i+1}/{len(self.all_recent_cves)}: {cve_id}")
            
            try:
                # Fetch additional details from MITRE API
                mitre_details = fetch_cve_details(cve_id)
                
                if mitre_details:
                    # Only update fields that are missing or empty in the current CVE data
                    if not cve.get('Description') and mitre_details.get('Description'):
                        cve['Description'] = mitre_details['Description']
                        logger.debug(f"Added description for {cve_id}")
                    
                    if not cve.get('Base_Score') and mitre_details.get('Base_Score'):
                        cve['Base_Score'] = mitre_details['Base_Score']
                        logger.debug(f"Added base score for {cve_id}")
                    
                    if not cve.get('Vector_String') and mitre_details.get('Vector_String'):
                        cve['Vector_String'] = mitre_details['Vector_String']
                        logger.debug(f"Added vector string for {cve_id}")
                    
                    if not cve.get('Base_Severity') and mitre_details.get('Severity'):
                        cve['Base_Severity'] = mitre_details['Severity']
                        logger.debug(f"Added severity for {cve_id}")
                    
                    # Merge vendors and products (combine existing with MITRE data)
                    existing_vendors = set(cve.get('Vendors', []))
                    mitre_vendors = set(mitre_details.get('Vendors', []))
                    if mitre_vendors:
                        cve['Vendors'] = list(existing_vendors.union(mitre_vendors))
                        logger.debug(f"Enhanced vendors for {cve_id}")
                    
                    existing_products = set(cve.get('Products', []))
                    mitre_products = set(mitre_details.get('Products', []))
                    if mitre_products:
                        cve['Products'] = list(existing_products.union(mitre_products))
                        logger.debug(f"Enhanced products for {cve_id}")
                    
                    # Merge references (combine existing with MITRE data)
                    existing_refs = cve.get('References', '').split('; ') if cve.get('References') else []
                    mitre_refs = mitre_details.get('References', [])
                    if mitre_refs:
                        all_refs = list(set(existing_refs + mitre_refs))
                        cve['References'] = '; '.join([ref for ref in all_refs if ref])
                        logger.debug(f"Enhanced references for {cve_id}")
                    
                    enriched_count += 1
                    
                else:
                    logger.debug(f"No additional data found for {cve_id}")
                
                # Add a small delay to be respectful to the API
                time.sleep(0.5)
                
            except Exception as e:
                logger.warning(f"Failed to enrich {cve_id}: {e}")
                continue
        
        logger.info(f"Successfully enriched {enriched_count} out of {len(self.all_recent_cves)} CVEs with additional data")

    def create_consolidated_csv(self, enable_enrichment=False) -> Path:
        """
        Create a single CSV file with all recent CVEs.
        
        Args:
            enable_enrichment (bool): Whether to enrich data with MITRE API (default: False)
        
        Returns:
            Path to the consolidated CSV file
        """
        if not self.all_recent_cves:
            logger.warning("No recent CVEs found to export")
            return None
        
        # Optionally enrich CVE data with missing information before creating CSV
        if enable_enrichment:
            logger.info("Enriching CVE data with missing information from MITRE API...")
            try:
                self.enrich_cve_data_with_missing_info()
            except Exception as e:
                logger.error(f"Error during enrichment: {e}")
                logger.info("Continuing without enrichment...")
        else:
            logger.info("Skipping data enrichment (disabled)")
        
        # Remove duplicates based on CVE_ID
        unique_cves = {}
        for cve in self.all_recent_cves:
            cve_id = cve.get('CVE_ID', '')
            if cve_id and cve_id not in unique_cves:
                # Map to simplified format with only requested columns
                simplified_cve = {
                    'CVE': cve_id,
                    'lastModified': cve.get('Last_Modified', ''),
                    'baseScore': cve.get('Base_Score', ''),
                    'description': cve.get('Description', ''),
                    'vectorString': cve.get('Vector_String', ''),
                    'clients': '; '.join(cve.get('Vendors', [])),  # Map vendors to clients
                    'products': '; '.join(cve.get('Products', [])),  # Map products
                    'version': '',  # Version info not separately available
                    'metricVersion': cve.get('CVSS_Version', ''),
                    'url_references': cve.get('References', '')
                }
                unique_cves[cve_id] = simplified_cve
        
        logger.info(f"Found {len(unique_cves)} unique recent CVEs after deduplication")
        
        # Create consolidated CSV file
        csv_file = self.csv_dir / "recent_cves_24h.csv"
        
        # Define CSV headers (only the requested columns)
        fieldnames = [
            'CVE', 'lastModified', 'baseScore', 'description', 'vectorString',
            'clients', 'products', 'version', 'metricVersion', 'url_references'
        ]
        
        try:
            with open(csv_file, 'w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=fieldnames)
                writer.writeheader()
                
                # Sort CVEs by lastModified date (newest first)
                sorted_cves = sorted(unique_cves.values(), 
                                   key=lambda x: x.get('lastModified', ''), 
                                   reverse=True)
                
                for cve in sorted_cves:
                    writer.writerow(cve)
            
            logger.info(f"Successfully created consolidated CSV: {csv_file.name}")
            return csv_file
            
        except Exception as e:
            logger.error(f"Failed to create consolidated CSV: {e}")
            return None

    def process_files(self):
        """
        Main method to process all files following the 3 steps.
        """
        try:
            logger.info("=== Starting NVD JSON Data Processing ===")
            
            # Fetch latest release
            release_data = self.fetch_latest_release()
            
            # Step 1: Download all compressed JSON files updated in the last 24h
            logger.info("\n=== STEP 1: Downloading compressed JSON files updated in last 24h ===")
            recent_assets = self.filter_recent_json_assets(release_data)
            
            if not recent_assets:
                logger.info("No compressed JSON files updated in the last 24 hours found. Nothing to download.")
                return
            
            downloaded_files = []
            for asset in recent_assets:
                try:
                    downloaded_file = self.download_asset(asset)
                    downloaded_files.append(downloaded_file)
                    time.sleep(1)  # Be respectful to the server
                except Exception as e:
                    logger.error(f"Failed to download asset {asset['name']}: {e}")
                    continue
            
            logger.info(f"Step 1 Complete: Downloaded {len(downloaded_files)} compressed JSON files")
            
            # Step 2: Decompress all the files
            logger.info(f"\n=== STEP 2: Decompressing all {len(downloaded_files)} files ===")
            extracted_files = []
            for downloaded_file in downloaded_files:
                try:
                    extracted_file = self.extract_file(downloaded_file)
                    extracted_files.append(extracted_file)
                except Exception as e:
                    logger.error(f"Failed to extract {downloaded_file.name}: {e}")
                    continue
            
            logger.info(f"Step 2 Complete: Decompressed {len(extracted_files)} JSON files")
            
            # Step 3: Extract CVEs where lastModified is within the threshold
            logger.info(f"\n=== STEP 3: Extracting CVEs with lastModified within threshold ===")
            processed_files = 0
            total_cves_before = len(self.all_recent_cves)
            
            for extracted_file in extracted_files:
                try:
                    self.json_to_csv(extracted_file)
                    processed_files += 1
                except Exception as e:
                    logger.error(f"Failed to process {extracted_file.name}: {e}")
                    continue
            
            total_cves_found = len(self.all_recent_cves) - total_cves_before
            logger.info(f"Step 3 Complete: Processed {processed_files} JSON files and found {total_cves_found} CVEs")
            
            # Create final consolidated CSV file
            logger.info(f"\n=== Creating final consolidated CSV file ===")
            consolidated_csv = self.create_consolidated_csv(enable_enrichment=self.enable_enrichment)
            
            # Final Summary
            logger.info(f"\n=== PROCESSING COMPLETE ===")
            logger.info(f"Step 1: Downloaded {len(downloaded_files)} compressed files")
            logger.info(f"Step 2: Decompressed {len(extracted_files)} JSON files")
            logger.info(f"Step 3: Found {len(self.all_recent_cves)} unique CVEs")
            
            if consolidated_csv:
                logger.info(f"Final CSV created: {consolidated_csv}")
            else:
                logger.info("No recent CVEs found - no CSV file created")
            
            logger.info(f"\nFiles saved to:")
            logger.info(f"  Downloads: {self.downloads_dir}")
            logger.info(f"  Extracted: {self.extracted_dir}")
            logger.info(f"  Final CSV: {consolidated_csv if consolidated_csv else 'None created'}")
            
        except Exception as e:
            logger.error(f"Processing failed: {e}")
            raise

def main():
    """Main function to run the scraper."""
    try:
        # Create scraper instance with configurable options
        # Set hours_threshold to 720 (30 days) to get more CVEs for testing
        # Set enable_enrichment=True if you want to enrich data with MITRE API
        scraper = GitHubNVDScraper(
            hours_threshold=720,      # 30 days to get more CVEs
            enable_enrichment=False   # Disable enrichment for now to avoid issues
        )
        
        # Process files
        scraper.process_files()
        
    except KeyboardInterrupt:
        logger.info("Process interrupted by user")
    except Exception as e:
        logger.error(f"Script failed: {e}")
        raise
