import sys
import os
import argparse
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
import threading
from functools import partial
import logging
import json
import traceback
import tempfile

# Configure logging with timestamp and level
# Add encoding='utf-8' for the FileHandler to handle Unicode characters
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(os.path.join(tempfile.gettempdir(), "dxc_extract_debug.log"), encoding='utf-8'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# Add the parent directory to sys.path to import from Scrapers
sys.path.append(os.path.join(os.path.dirname(__file__), '..'))

from Scrapers.nist import fetch_recent_cves, fill_missing_data_from_mitre
from Scrapers.esante import fetch_alerts_data
from Scrapers.get_cve_org import fetch_cve_details
from Scrapers.cisco import scrape_cisco_advisories
from Scrapers.nca import scrape_nca_alerts
from Scrapers.github2 import fetch_and_enrich_cves
from Scrapers.cert_fr import scrape_cert_fr_alerts
from models import DatabaseSetup

def debug_data_sample(data, name="data", max_items=2, max_str_len=200):
    """Helper function to log a sample of data for debugging"""
    try:
        if isinstance(data, list) and data:
            sample = data[:min(max_items, len(data))]
            sample_str = json.dumps(sample, default=str, indent=2)
            if len(sample_str) > max_str_len:
                sample_str = sample_str[:max_str_len] + "... (truncated)"
            logger.debug(f"{name} sample ({len(data)} items): {sample_str}")
            
            # Log data types of first item's fields
            if data:
                first_item = data[0]
                if isinstance(first_item, dict):
                    type_info = {k: type(v).__name__ for k, v in first_item.items()}
                    logger.debug(f"{name} first item field types: {type_info}")
        elif isinstance(data, dict):
            sample_str = json.dumps(data, default=str, indent=2)
            if len(sample_str) > max_str_len:
                sample_str = sample_str[:max_str_len] + "... (truncated)"
            logger.debug(f"{name}: {sample_str}")
        else:
            logger.debug(f"{name} (type: {type(data).__name__}): {str(data)[:max_str_len]}")
    except Exception as e:
        logger.error(f"Error in debug_data_sample for {name}: {e}")

def transform_cve_data(nist_data):
    """Transform NIST data format to match database schema"""
    logger.info(f"Starting NIST data transformation - {len(nist_data)} records")
    debug_data_sample(nist_data, "Input NIST data")
    
    transformed_data = []
    
    # Check if input data is valid
    if not nist_data:
        logger.warning("Empty NIST data received for transformation")
        return []
    
    # Verify expected structure of incoming data
    if not isinstance(nist_data, list):
        logger.error(f"Expected list for NIST data, got {type(nist_data).__name__}")
        return []
    
    for i, cve in enumerate(nist_data):
        try:
            if not isinstance(cve, dict):
                logger.warning(f"Skipping NIST item {i}: expected dict, got {type(cve).__name__}")
                continue
                
            # Log individual record for debugging
            if i < 2:  # Log only first few records to avoid log bloat
                logger.debug(f"Transforming NIST record {i}: {json.dumps(cve, default=str)[:500]}...")
            
            # Convert lists to semicolon-separated strings for database storage
            vendors_str = '; '.join(cve.get('Vendors', [])) if cve.get('Vendors') else None
            products_str = '; '.join(cve.get('Products', [])) if cve.get('Products') else None
            references_str = '; '.join(cve.get('References', [])) if cve.get('References') else None
            
            # Log transformation steps
            logger.debug(f"NIST item {i}: Vendors '{cve.get('Vendors', [])}' -> '{vendors_str}'")
            logger.debug(f"NIST item {i}: Products '{cve.get('Products', [])}' -> '{products_str}'")
            
            # Parse published date with error handling
            published_date = None
            if cve.get('Published_Date'):
                try:
                    published_date = datetime.fromisoformat(cve['Published_Date'].replace('Z', '+00:00')).date()
                    logger.debug(f"NIST item {i}: Parsed published date '{cve['Published_Date']}' -> {published_date}")
                except Exception as e:
                    logger.warning(f"NIST item {i}: Failed to parse published date '{cve.get('Published_Date')}': {e}")
                    published_date = None
            
            transformed_cve = {
                'cve_id': cve.get('CVE_ID'),
                'description': cve.get('Description'),
                'published_date': published_date,
                'last_modified': cve.get('Last_Modified'),
                'base_score': cve.get('Base_Score'),
                'vector_string': cve.get('Vector_String'),
                'vendors': vendors_str,
                'products': products_str,
                'references': references_str,
                'severity': cve.get('Severity'),
                'last_fetch': datetime.now()
            }
            
            # Verify data types match expected schema
            schema_issues = []
            if transformed_cve['cve_id'] and not isinstance(transformed_cve['cve_id'], str):
                schema_issues.append(f"cve_id should be string, got {type(transformed_cve['cve_id']).__name__}")
            if transformed_cve['base_score'] and not (isinstance(transformed_cve['base_score'], (float, int)) or transformed_cve['base_score'] is None):
                schema_issues.append(f"base_score should be float, got {type(transformed_cve['base_score']).__name__}")
            
            if schema_issues:
                logger.warning(f"NIST item {i} ({cve.get('CVE_ID')}): Schema issues: {', '.join(schema_issues)}")
                # Fix schema issues
                if transformed_cve['base_score'] and not isinstance(transformed_cve['base_score'], (float, int)):
                    try:
                        transformed_cve['base_score'] = float(transformed_cve['base_score'])
                    except:
                        transformed_cve['base_score'] = None
            
            transformed_data.append(transformed_cve)
            
        except Exception as e:
            logger.error(f"Error transforming NIST item {i}: {e}")
            logger.error(traceback.format_exc())
    
    logger.info(f"NIST transformation completed - {len(transformed_data)} records processed")
    debug_data_sample(transformed_data, "Transformed NIST data")
    return transformed_data

def transform_esante_data(esante_data):
    """Transform eSante data format to match database schema"""
    logger.info(f"Starting eSante data transformation - {len(esante_data) if esante_data else 0} records")
    debug_data_sample(esante_data, "Input eSante data")
    
    transformed_data = []
    
    # Check if input data is valid
    if not esante_data:
        logger.warning("Empty eSante data received for transformation")
        return []
    
    # Verify expected structure of incoming data
    if not isinstance(esante_data, list):
        logger.error(f"Expected list for eSante data, got {type(esante_data).__name__}")
        return []
    
    for i, alert in enumerate(esante_data):
        try:
            if not isinstance(alert, dict):
                logger.warning(f"Skipping eSante item {i}: expected dict, got {type(alert).__name__}")
                continue
                
            # Log individual record for debugging
            if i < 2:  # Log only first few records to avoid log bloat
                logger.debug(f"Transforming eSante record {i}: {json.dumps(alert, default=str)[:500]}...")
            
            # Parse date string to datetime with validation
            date_obj = None
            if alert.get('Date'):
                try:
                    date_obj = datetime.strptime(alert['Date'], '%d/%m/%Y')
                    logger.debug(f"eSante item {i}: Parsed date '{alert['Date']}' -> {date_obj}")
                except Exception as e:
                    logger.warning(f"eSante item {i}: Failed to parse date '{alert.get('Date')}': {e}")
                    date_obj = None
            
            # Parse CVSS score with validation
            cvss_score = None
            if alert.get('CVSS') and alert['CVSS'] != 'N/A':
                try:
                    cvss_score = float(alert['CVSS'])
                    logger.debug(f"eSante item {i}: Parsed CVSS '{alert['CVSS']}' -> {cvss_score}")
                except Exception as e:
                    logger.warning(f"eSante item {i}: Failed to parse CVSS '{alert.get('CVSS')}': {e}")
                    cvss_score = None
            
            transformed_alert = {
                'cve_id': alert.get('CVE_ID'),
                'title': alert.get('Title'),
                'date': date_obj,
                'cvss': cvss_score,
                'cve_details_description': alert.get('CVE_Details_Description'),
                'cve_details_vector_string': alert.get('CVE_Details_Vector_String'),
                'cve_details_vendors': alert.get('CVE_Details_Vendors'),
                'cve_details_products': alert.get('CVE_Details_Products'),
                'exploited': alert.get('Exploited'),
                'patched': alert.get('Patched'),
                'bypassed': alert.get('Bypassed'),
                'cve_details_references': alert.get('CVE_Details_References'),
                'cve_details_base_score': alert.get('CVE_Details_Base_Score'),
                'cve_details_severity': alert.get('CVE_Details_Severity'),
                'last_fetch': datetime.now()
            }
            
            # Verify data types match expected schema
            schema_issues = []
            if transformed_alert['cve_id'] and not isinstance(transformed_alert['cve_id'], str):
                schema_issues.append(f"cve_id should be string, got {type(transformed_alert['cve_id']).__name__}")
            if transformed_alert['cvss'] and not (isinstance(transformed_alert['cvss'], (float, int)) or transformed_alert['cvss'] is None):
                schema_issues.append(f"cvss should be float, got {type(transformed_alert['cvss']).__name__}")
            
            if schema_issues:
                logger.warning(f"eSante item {i} ({alert.get('CVE_ID')}): Schema issues: {', '.join(schema_issues)}")
                # Fix schema issues
                if transformed_alert['cvss'] and not isinstance(transformed_alert['cvss'], (float, int)):
                    try:
                        transformed_alert['cvss'] = float(transformed_alert['cvss'])
                    except:
                        transformed_alert['cvss'] = None
            
            transformed_data.append(transformed_alert)
            
        except Exception as e:
            logger.error(f"Error transforming eSante item {i}: {e}")
            logger.error(traceback.format_exc())
    
    logger.info(f"eSante transformation completed - {len(transformed_data)} records processed")
    debug_data_sample(transformed_data, "Transformed eSante data")
    return transformed_data

def transform_cisco_data(cisco_data):
    """Transform Cisco data format to match database schema"""
    logger.info(f"Starting Cisco data transformation - {len(cisco_data) if cisco_data else 0} records")
    debug_data_sample(cisco_data, "Input Cisco data")
    
    transformed_data = []
    
    # Check if input data is valid
    if not cisco_data:
        logger.warning("Empty Cisco data received for transformation")
        return []
    
    # Verify expected structure of incoming data
    if not isinstance(cisco_data, list):
        logger.error(f"Expected list for Cisco data, got {type(cisco_data).__name__}")
        return []
    
    for i, advisory in enumerate(cisco_data):
        try:
            if not isinstance(advisory, dict):
                logger.warning(f"Skipping Cisco item {i}: expected dict, got {type(advisory).__name__}")
                continue
                
            # Log individual record for debugging
            if i < 2:  # Log only first few records to avoid log bloat
                logger.debug(f"Transforming Cisco record {i}: {json.dumps(advisory, default=str)[:500]}...")
            
            # Parse last_updated date with validation
            last_updated = None
            if advisory.get('last_updated'):
                date_formats = [
                    '%Y %b %d',    # "2025 Aug 06"
                    '%d-%b-%Y',    # "06-Aug-2025"
                    '%b %d, %Y'    # "Aug 06, 2025"
                ]
                
                for fmt in date_formats:
                    try:
                        last_updated = datetime.strptime(advisory['last_updated'], fmt)
                        logger.debug(f"Cisco item {i}: Parsed date '{advisory['last_updated']}' -> {last_updated} using format {fmt}")
                        break
                    except:
                        continue
                
                if last_updated is None:
                    logger.warning(f"Cisco item {i}: Failed to parse date '{advisory.get('last_updated')}'")
            
            # Convert lists to semicolon-separated strings for database storage
            vendors_str = '; '.join(advisory.get('cve_details_vendors', [])) if isinstance(advisory.get('cve_details_vendors'), list) else advisory.get('cve_details_vendors')
            products_str = '; '.join(advisory.get('cve_details_products', [])) if isinstance(advisory.get('cve_details_products'), list) else advisory.get('cve_details_products')
            references_str = '; '.join(advisory.get('cve_details_references', [])) if isinstance(advisory.get('cve_details_references'), list) else advisory.get('cve_details_references')
            
            # Extract and validate base score
            cve_details_base_score = advisory.get('cve_details_base_score')
            if cve_details_base_score and not isinstance(cve_details_base_score, (float, int)):
                try:
                    cve_details_base_score = float(cve_details_base_score)
                    logger.debug(f"Cisco item {i}: Converted base score '{advisory.get('cve_details_base_score')}' to float: {cve_details_base_score}")
                except:
                    logger.warning(f"Cisco item {i}: Invalid base score '{advisory.get('cve_details_base_score')}' - setting to None")
                    cve_details_base_score = None
            
            # Map the fields correctly based on the Cisco scraper output
            transformed_advisory = {
                'cve': advisory.get('cve'),
                'advisory': advisory.get('advisory', advisory.get('title')),  # Use 'title' if 'advisory' is not present
                'last_updated': last_updated,
                'cve_details_base_score': cve_details_base_score,
                'cve_details_description': advisory.get('cve_details_description'),
                'cve_details_vector_string': advisory.get('cve_details_vector_string'),
                'cve_details_vendors': vendors_str,
                'cve_details_products': products_str,
                'level': advisory.get('level', advisory.get('severity')),  # Use 'severity' if 'level' is not present
                'version': advisory.get('version'),
                'cve_details_references': references_str,
                'cve_details_severity': advisory.get('cve_details_severity'),
                'last_fetch': datetime.now()
            }
            
            # Verify required fields exist and log warnings for missing data
            if not transformed_advisory.get('cve'):
                logger.warning(f"Cisco item {i}: Missing required field 'cve'")
            
            transformed_data.append(transformed_advisory)
            
        except Exception as e:
            logger.error(f"Error transforming Cisco item {i}: {e}")
            logger.error(traceback.format_exc())
    
    logger.info(f"Cisco transformation completed - {len(transformed_data)} records processed")
    debug_data_sample(transformed_data, "Transformed Cisco data")
    return transformed_data

def transform_nca_data(nca_data):
    """Transform NCA data format to match database schema"""
    logger.info(f"Starting NCA data transformation - {len(nca_data) if nca_data else 0} records")
    debug_data_sample(nca_data, "Input NCA data")
    
    transformed_data = []
    
    # Check if input data is valid
    if not nca_data:
        logger.warning("Empty NCA data received for transformation")
        return []
    
    # Verify expected structure of incoming data
    if not isinstance(nca_data, list):
        logger.error(f"Expected list for NCA data, got {type(nca_data).__name__}")
        return []
    
    for i, alert in enumerate(nca_data):
        try:
            if not isinstance(alert, dict):
                logger.warning(f"Skipping NCA item {i}: expected dict, got {type(alert).__name__}")
                continue
                
            # Log individual record for debugging
            if i < 2:  # Log only first few records to avoid log bloat
                logger.debug(f"Transforming NCA record {i}: {json.dumps(alert, default=str)[:500]}...")
            
            # Create a new dict with keys matching database schema
            transformed_alert = {
                'CVE': alert.get('CVE'),
                'title': alert.get('title'),
                'date': alert.get('date'),  # Keep as string since schema uses varchar(64)
                'severity': alert.get('severity'),
                'url': alert.get('url'),
                'description': alert.get('description'),
                'best_practice_urls': alert.get('best_practice_urls'),
                'related_cves': alert.get('related_cves'),
                'last_fetch': datetime.now()
            }
            
            # Verify data types match expected schema
            schema_issues = []
            if transformed_alert['CVE'] and not isinstance(transformed_alert['CVE'], str):
                schema_issues.append(f"CVE should be string, got {type(transformed_alert['CVE']).__name__}")
            if transformed_alert['url'] and not isinstance(transformed_alert['url'], str):
                schema_issues.append(f"url should be string, got {type(transformed_alert['url']).__name__}")
            
            if schema_issues:
                logger.warning(f"NCA item {i}: Schema issues: {', '.join(schema_issues)}")
                # Fix schema issues
                for field in ['CVE', 'title', 'date', 'severity', 'url', 'description', 'best_practice_urls', 'related_cves']:
                    if transformed_alert[field] is not None and not isinstance(transformed_alert[field], str):
                        transformed_alert[field] = str(transformed_alert[field])
            
            transformed_data.append(transformed_alert)
            
        except Exception as e:
            logger.error(f"Error transforming NCA item {i}: {e}")
            logger.error(traceback.format_exc())
    
    logger.info(f"NCA transformation completed - {len(transformed_data)} records processed")
    debug_data_sample(transformed_data, "Transformed NCA data")
    return transformed_data

def transform_github_data(github_data):
    """Transform GitHub data format to match database schema"""
    logger.info(f"Starting GitHub data transformation - {len(github_data) if github_data else 0} records")
    debug_data_sample(github_data, "Input GitHub data")
    
    transformed_data = []
    
    # Check if input data is valid
    if not github_data:
        logger.warning("Empty GitHub data received for transformation")
        return []
    
    # Verify expected structure of incoming data
    if not isinstance(github_data, list):
        logger.error(f"Expected list for GitHub data, got {type(github_data).__name__}")
        return []
    
    for i, cve in enumerate(github_data):
        try:
            if not isinstance(cve, dict):
                logger.warning(f"Skipping GitHub item {i}: expected dict, got {type(cve).__name__}")
                continue
                
            # Log individual record for debugging
            if i < 2:  # Log only first few records to avoid log bloat
                logger.debug(f"Transforming GitHub record {i}: {json.dumps(cve, default=str)[:500]}...")
            
            # Get the CVE ID - check both ID and CVE_ID fields
            cve_id = cve.get('CVE_ID') or cve.get('ID') or ''
            
            # Skip if no valid CVE ID (empty string)
            if not cve_id:
                logger.warning(f"GitHub item {i}: Missing CVE ID")
                continue
            
            # Parse lastModified date - GitHub scraper uses 'Last_Modified' or 'lastModified' key
            last_modified = None
            for key in ['Last_Modified', 'lastModified']:
                if cve.get(key):
                    try:
                        last_modified = datetime.fromisoformat(cve[key].replace('Z', '+00:00'))
                        logger.debug(f"GitHub item {i}: Parsed lastModified date '{cve[key]}' -> {last_modified}")
                        break
                    except:
                        pass
            
            # Parse base score - GitHub scraper uses 'Base_Score' or 'baseScore' key
            base_score = None
            for key in ['Base_Score', 'baseScore']:
                if cve.get(key):
                    try:
                        base_score = float(cve[key])
                        logger.debug(f"GitHub item {i}: Parsed baseScore '{cve[key]}' -> {base_score}")
                        break
                    except:
                        pass
            
            # Handle enriched data - convert lists to strings for database storage
            vendors_str = ''
            if cve.get('Vendors'):
                if isinstance(cve['Vendors'], list):
                    vendors_str = '; '.join(cve['Vendors'])
                else:
                    vendors_str = str(cve['Vendors'])
            elif cve.get('clients'):
                vendors_str = cve['clients']
            
            products_str = ''
            if cve.get('Products'):
                if isinstance(cve['Products'], list):
                    products_str = '; '.join(cve['Products'])
                else:
                    products_str = str(cve['Products'])
            elif cve.get('products'):
                products_str = cve['products']
            
            references_str = ''
            if cve.get('References'):
                if isinstance(cve['References'], list):
                    references_str = '; '.join(cve['References'])
                else:
                    references_str = str(cve['References'])
            elif cve.get('url_references'):
                references_str = cve['url_references']
            
            # Get description from either Description or description field
            description = cve.get('Description') or cve.get('description') or ''
            
            # Get vector string from either Vector_String or vectorString field
            vector_string = cve.get('Vector_String') or cve.get('vectorString') or ''
            
            # Get CVSS version from either CVSS_Version or metricVersion field
            cvss_version = cve.get('CVSS_Version') or cve.get('metricVersion') or ''
            
            transformed_cve = {
                'ID': cve_id,  # Ensure we use the CVE ID we found
                'lastModified': last_modified,
                'baseScore': base_score,
                'description': description,
                'vectorString': vector_string,
                'clients': vendors_str,
                'products': products_str,
                'version': cve.get('version') or '',
                'metricVersion': cvss_version,
                'url_references': references_str,
                'last_fetch': datetime.now()
            }
            
            # Verify required fields exist and log warnings for missing data
            if not transformed_cve.get('ID'):
                logger.warning(f"GitHub item {i}: Missing required field 'ID'")
            
            transformed_data.append(transformed_cve)
            
        except Exception as e:
            logger.error(f"Error transforming GitHub item {i}: {e}")
            logger.error(traceback.format_exc())
    
    logger.info(f"GitHub transformation completed - {len(transformed_data)} records processed")
    debug_data_sample(transformed_data, "Transformed GitHub data")
    return transformed_data

def transform_certfr_data(certfr_data):
    """Transform CERT-FR data format to match database schema"""
    logger.info(f"Starting CERT-FR data transformation - {len(certfr_data) if certfr_data else 0} records")
    debug_data_sample(certfr_data, "Input CERT-FR data")
    
    transformed_data = []
    
    # Check if input data is valid
    if not certfr_data:
        logger.warning("Empty CERT-FR data received for transformation")
        return []
    
    # Verify expected structure of incoming data
    if not isinstance(certfr_data, list):
        logger.error(f"Expected list for CERT-FR data, got {type(certfr_data).__name__}")
        return []
    
    for i, alert in enumerate(certfr_data):
        try:
            if not isinstance(alert, dict):
                logger.warning(f"Skipping CERT-FR item {i}: expected dict, got {type(alert).__name__}")
                continue
                
            # Log individual record for debugging
            if i < 2:  # Log only first few records to avoid log bloat
                logger.debug(f"Transforming CERT-FR record {i}: {json.dumps(alert, default=str)[:500]}...")
            
            # Parse publication date
            publish_date = None
            if alert.get('publication_date'):
                try:
                    # Handle French date format like "14 janvier 2025"
                    date_str = alert['publication_date']
                    # Replace French month names with English equivalents
                    french_months = {
                        'janvier': 'January', 'février': 'February', 'mars': 'March',
                        'avril': 'April', 'mai': 'May', 'juin': 'June',
                        'juillet': 'July', 'août': 'August', 'septembre': 'September',
                        'octobre': 'October', 'novembre': 'November', 'décembre': 'December'
                    }
                    for fr_month, en_month in french_months.items():
                        date_str = date_str.replace(fr_month, en_month)
                    
                    publish_date = datetime.strptime(date_str, '%d %B %Y')
                    logger.debug(f"CERT-FR item {i}: Parsed publication date '{alert['publication_date']}' -> {publish_date}")
                except Exception as e:
                    logger.warning(f"CERT-FR item {i}: Failed to parse publication date '{alert.get('publication_date')}': {e}")
                    publish_date = None
            
            # Convert CVE IDs list to semicolon-separated string
            cve_ids_str = ''
            if alert.get('cve_ids') and isinstance(alert['cve_ids'], list):
                cve_ids_str = '; '.join(alert['cve_ids'])
                logger.debug(f"CERT-FR item {i}: Converted CVE IDs '{alert.get('cve_ids')}' to string: '{cve_ids_str}'")
            
            # Extract vendors and products from affected systems if available
            vendors = ''
            products = ''
            if alert.get('affected_systems'):
                # Simple extraction - this could be enhanced based on actual data patterns
                affected_text = alert['affected_systems'].lower()
                # Common vendor names to look for
                vendor_keywords = ['microsoft', 'adobe', 'oracle', 'cisco', 'apache', 'google', 'mozilla']
                found_vendors = [vendor for vendor in vendor_keywords if vendor in affected_text]
                if found_vendors:
                    vendors = '; '.join(found_vendors)
                    logger.debug(f"CERT-FR item {i}: Extracted vendors from affected systems: {vendors}")
        
            transformed_alert = {
                'title': alert.get('title'),
                'publish_date': publish_date,
                'resume': alert.get('description'),  # Map description to resume
                'cve_ids': cve_ids_str,
                'affected_systems': alert.get('affected_systems'),
                'vendors': vendors,
                'products': products,
                'base_score': None,  # Not available in CERT-FR data
                'last_fetch': datetime.now()
            }
            
            # Verify data types match expected schema
            schema_issues = []
            if transformed_alert['title'] and not isinstance(transformed_alert['title'], str):
                schema_issues.append(f"title should be string, got {type(transformed_alert['title']).__name__}")
            if transformed_alert['resume'] and not isinstance(transformed_alert['resume'], str):
                schema_issues.append(f"resume should be string, got {type(transformed_alert['resume']).__name__}")
            
            if schema_issues:
                logger.warning(f"CERT-FR item {i}: Schema issues: {', '.join(schema_issues)}")
                # Fix schema issues
                for field in ['title', 'resume', 'cve_ids', 'affected_systems', 'vendors', 'products']:
                    if transformed_alert[field] is not None and not isinstance(transformed_alert[field], str):
                        transformed_alert[field] = str(transformed_alert[field])
            
            transformed_data.append(transformed_alert)
            
        except Exception as e:
            logger.error(f"Error transforming CERT-FR item {i}: {e}")
            logger.error(traceback.format_exc())
    
    logger.info(f"CERT-FR transformation completed - {len(transformed_data)} records processed")
    debug_data_sample(transformed_data, "Transformed CERT-FR data")
    return transformed_data

def enrich_cve_batch(cve_batch, batch_id):
    """Enrich a batch of CVEs in parallel"""
    logger.info(f"  Processing batch {batch_id} with {len(cve_batch)} CVEs...")
    try:
        enriched_batch = fill_missing_data_from_mitre(cve_batch)
        logger.info(f"  Completed batch {batch_id}")
        return enriched_batch
    except Exception as e:
        logger.error(f"  Error in batch {batch_id}: {e}")
        return cve_batch  # Return original batch if enrichment fails

def enrich_cve_batch_with_cve_org(cve_batch, batch_id):
    """Enrich a batch of CVEs using CVE.org API in parallel"""
    logger.info(f"  Processing batch {batch_id} with {len(cve_batch)} CVEs...")
    enriched_batch = []
    
    try:
        for cve in cve_batch:
            cve_id = cve.get('CVE_ID')
            if not cve_id:
                enriched_batch.append(cve)
                continue
            
            # Fetch details from CVE.org
            cve_details = fetch_cve_details(cve_id)
            
            if cve_details:
                # Merge the enriched data with existing CVE data
                enriched_cve = cve.copy()
                
                # Update vendors if missing or empty
                if not cve.get('Vendors') or len(cve.get('Vendors', [])) == 0:
                    if cve_details.get('vendors'):
                        enriched_cve['Vendors'] = cve_details['vendors']
                
                # Update products if missing or empty
                if not cve.get('Products') or len(cve.get('Products', [])) == 0:
                    if cve_details.get('products'):
                        enriched_cve['Products'] = cve_details['products']
                
                # Update references if missing or empty
                if not cve.get('References') or len(cve.get('References', [])) == 0:
                    if cve_details.get('references'):
                        enriched_cve['References'] = cve_details['references']
                
                # Update description if missing
                if not cve.get('Description') and cve_details.get('description'):
                    enriched_cve['Description'] = cve_details['description']
                
                # Update CVSS data if missing
                if not cve.get('Base_Score') and cve_details.get('base_score'):
                    enriched_cve['Base_Score'] = cve_details['base_score']
                
                if not cve.get('Vector_String') and cve_details.get('vector_string'):
                    enriched_cve['Vector_String'] = cve_details['vector_string']
                
                if not cve.get('Severity') and cve_details.get('severity'):
                    enriched_cve['Severity'] = cve_details['severity']
                
                enriched_batch.append(enriched_cve)
            else:
                # If enrichment fails, keep original CVE
                enriched_batch.append(cve)
        
        logger.info(f"  Completed batch {batch_id} - enriched {len(enriched_batch)} CVEs")
        return enriched_batch
        
    except Exception as e:
        logger.error(f"  Error in batch {batch_id}: {e}")
        return cve_batch  # Return original batch if enrichment fails

def smart_filter_cves_for_enrichment(cve_data):
    """Intelligently filter CVEs that need enrichment"""
    cves_needing_enrichment = []
    cves_complete = []
    
    for cve in cve_data:
        needs_enrichment = False
        enrichment_score = 0
        
        # Check missing critical fields
        vendors = cve.get('Vendors', [])
        products = cve.get('Products', [])
        references = cve.get('References', [])
        description = cve.get('Description', '')
        base_score = cve.get('Base_Score')
        
        # Score based on missing data (higher score = more enrichment needed)
        if not vendors or (isinstance(vendors, list) and len(vendors) == 0):
            enrichment_score += 3  # Vendors are critical
        if not products or (isinstance(products, list) and len(products) == 0):
            enrichment_score += 3  # Products are critical
        if not references or (isinstance(references, list) and len(references) == 0):
            enrichment_score += 1  # References less critical
        if not description or len(description.strip()) < 50:
            enrichment_score += 2  # Description important
        if not base_score:
            enrichment_score += 2  # CVSS score important
        
        # Only enrich if enrichment score is high enough (missing critical data)
        if enrichment_score >= 4:  # At least missing vendors+products or equivalent
            needs_enrichment = True
        
        # Also prioritize high-severity CVEs even with lower enrichment scores
        try:
            score_float = float(base_score) if base_score else 0
            if score_float >= 7.0 and enrichment_score >= 2:  # High severity with some missing data
                needs_enrichment = True
        except:
            pass
        
        if needs_enrichment:
            cves_needing_enrichment.append(cve)
        else:
            cves_complete.append(cve)
    
    return cves_complete, cves_needing_enrichment

def fetch_and_store_esante():
    """Fetch eSante data and store in database"""
    logger.info("\n--- Starting eSante CVE extraction ---")
    
    # Initialize database connection
    db_setup = DatabaseSetup()
    
    # Connect to database
    if not db_setup.create_connection(database='dxc_db'):
        logger.error("Failed to connect to database for eSante")
        return False
    
    logger.info("Connected to database successfully")
    
    # Fetch CVE data from eSante
    logger.info("Fetching CVE data from eSante...")
    esante_data = fetch_alerts_data()
    
    if not esante_data:
        logger.warning("No CVE data retrieved from eSante")
        return False
    
    logger.info(f"Retrieved {len(esante_data)} alert records from eSante")
    debug_data_sample(esante_data, "Raw eSante data")
    
    # Transform data for database
    try:
        transformed_data = transform_esante_data(esante_data)
        
        if not transformed_data:
            logger.error("Transformation resulted in empty data for eSante")
            return False
            
        logger.info(f"Transformed {len(transformed_data)} eSante records for database insertion")
        debug_data_sample(transformed_data, "Transformed eSante data for DB")
        
    except Exception as e:
        logger.error(f"Exception during eSante data transformation: {e}")
        logger.error(traceback.format_exc())
        return False
    
    # Insert data into database with enhanced error handling
    logger.info("Inserting eSante data into database...")
    try:
        # Verify database schema matches our transformed data structure
        logger.debug("Verifying schema compatibility...")
        cursor = db_setup.connection.cursor()
        cursor.execute("DESCRIBE esante_cve")
        columns = {row[0]: row[1] for row in cursor.fetchall()}
        logger.debug(f"Database schema for esante_cve: {columns}")
        
        # Check if any required columns are missing
        required_columns = ['cve_id', 'title', 'date', 'last_fetch']
        missing_columns = [col for col in required_columns if col not in columns]
        if missing_columns:
            logger.error(f"Missing required columns in esante_cve table: {missing_columns}")
            return False
        
        # Verify data types - log warnings but proceed
        for record in transformed_data[:2]:  # Check first two records
            for field, value in record.items():
                if field in columns and value is not None:
                    field_type = columns[field].lower()
                    if 'int' in field_type or 'float' in field_type or 'double' in field_type:
                        if not isinstance(value, (int, float)) and value is not None:
                            logger.warning(f"Field '{field}' expected numeric type but got {type(value).__name__}: '{value}'")
                    elif 'datetime' in field_type or 'date' in field_type:
                        if not isinstance(value, (datetime, datetime.date)) and value is not None:
                            logger.warning(f"Field '{field}' expected date/time but got {type(value).__name__}: '{value}'")
        
        # Proceed with insertion
        inserted_ids = db_setup.insert_esante_cve(transformed_data)
        
        if inserted_ids:
            logger.info(f"Successfully inserted {len(inserted_ids)} eSante CVE records into database")
            
            # Verify insertion success
            cursor.execute("SELECT COUNT(*) FROM esante_cve")
            count = cursor.fetchone()[0]
            logger.info(f"Database now contains {count} eSante CVE records")
            
            cursor.close()
            return True
        else:
            logger.error("Failed to insert eSante data into database - insert_esante_cve returned None/False")
            cursor.close()
            return False
            
    except Exception as e:
        logger.error(f"Exception during database insertion for eSante: {e}")
        logger.error(traceback.format_exc())
        return False

def fetch_and_store_cisco():
    """Fetch Cisco data and store in database"""
    logger.info("\n--- Starting Cisco CVE extraction ---")
    
    # Initialize database connection
    db_setup = DatabaseSetup()
    
    # Connect to database
    if not db_setup.create_connection(database='dxc_db'):
        logger.error("Failed to connect to database for Cisco")
        return False
    
    logger.info("Connected to database successfully")
    
    # Fetch CVE data from Cisco
    logger.info("Fetching CVE data from Cisco...")
    try:
        cisco_data = scrape_cisco_advisories()
        
        if cisco_data is None:
            logger.error("Cisco scraper returned None")
            return False
            
        if not cisco_data:
            logger.warning("Empty data retrieved from Cisco")
            return False
        
        logger.info(f"Retrieved {len(cisco_data)} advisory records from Cisco")
        debug_data_sample(cisco_data, "Raw Cisco data")
        
    except Exception as e:
        logger.error(f"Exception while fetching Cisco data: {e}")
        logger.error(traceback.format_exc())
        return False
    
    # Transform data for database
    try:
        transformed_data = transform_cisco_data(cisco_data)
        
        if not transformed_data:
            logger.error("Transformation resulted in empty data for Cisco")
            return False
            
        logger.info(f"Transformed {len(transformed_data)} Cisco records for database insertion")
        debug_data_sample(transformed_data, "Transformed Cisco data for DB")
        
    except Exception as e:
        logger.error(f"Exception during Cisco data transformation: {e}")
        logger.error(traceback.format_exc())
        return False
    
    # Insert data into database with enhanced error handling
    logger.info("Inserting Cisco data into database...")
    try:
        # Verify database schema matches our transformed data structure
        logger.debug("Verifying schema compatibility...")
        cursor = db_setup.connection.cursor()
        cursor.execute("DESCRIBE cisco_cve")
        columns = {row[0]: row[1] for row in cursor.fetchall()}
        logger.debug(f"Database schema for cisco_cve: {columns}")
        
        # Check if any required columns are missing
        required_columns = ['cve', 'advisory', 'cve_details_description', 'last_fetch']
        missing_columns = [col for col in required_columns if col not in columns]
        if missing_columns:
            logger.error(f"Missing required columns in cisco_cve table: {missing_columns}")
            return False
        
        # Verify data types - log warnings but proceed
        for record in transformed_data[:2]:  # Check first two records
            for field, value in record.items():
                if field in columns and value is not None:
                    field_type = columns[field].lower()
                    if 'int' in field_type or 'float' in field_type or 'double' in field_type:
                        if not isinstance(value, (int, float)) and value is not None:
                            logger.warning(f"Field '{field}' expected numeric type but got {type(value).__name__}: '{value}'")
                    elif 'datetime' in field_type or 'date' in field_type:
                        if not isinstance(value, (datetime, datetime.date)) and value is not None:
                            logger.warning(f"Field '{field}' expected date/time but got {type(value).__name__}: '{value}'")
        
        # Proceed with insertion
        inserted_ids = db_setup.insert_cisco_cve(transformed_data)
        
        if inserted_ids:
            logger.info(f"Successfully inserted {len(inserted_ids)} Cisco CVE records into database")
            
            # Verify insertion success
            cursor.execute("SELECT COUNT(*) FROM cisco_cve")
            count = cursor.fetchone()[0]
            logger.info(f"Database now contains {count} Cisco CVE records")
            
            cursor.close()
            return True
        else:
            logger.error("Failed to insert Cisco data into database - insert_cisco_cve returned None/False")
            cursor.close()
            return False
            
    except Exception as e:
        logger.error(f"Exception during database insertion for Cisco: {e}")
        logger.error(traceback.format_exc())
        return False

def fetch_and_store_nca():
    """Fetch NCA data and store in database"""
    logger.info("\n--- Starting NCA CVE extraction ---")
    
    # Initialize database connection
    db_setup = DatabaseSetup()
    
    # Connect to database
    if not db_setup.create_connection(database='dxc_db'):
        logger.error("Failed to connect to database for NCA")
        return False
    
    logger.info("Connected to database successfully")
    
    # Fetch CVE data from NCA
    logger.info("Fetching CVE data from NCA...")
    try:
        nca_data = scrape_nca_alerts()
        
        if nca_data is None:
            logger.error("NCA scraper returned None")
            return False
            
        logger.info(f"Retrieved {len(nca_data)} alert records from NCA")
        debug_data_sample(nca_data, "Raw NCA data")
        
    except Exception as e:
        logger.error(f"Exception while fetching NCA data: {e}")
        logger.error(traceback.format_exc())
        return False
    
    # Transform data for database
    try:
        transformed_data = transform_nca_data(nca_data)
        
        if not transformed_data:
            logger.error("Transformation resulted in empty data for NCA")
            return False
            
        logger.info(f"Transformed {len(transformed_data)} NCA records for database insertion")
        debug_data_sample(transformed_data, "Transformed NCA data for DB")
        
    except Exception as e:
        logger.error(f"Exception during NCA data transformation: {e}")
        logger.error(traceback.format_exc())
        return False
    
    # Insert data into database with enhanced error handling
    logger.info("Inserting NCA data into database...")
    try:
        # Verify database schema matches our transformed data structure
        logger.debug("Verifying schema compatibility...")
        cursor = db_setup.connection.cursor()
        cursor.execute("DESCRIBE nca_cve")
        columns = {row[0]: row[1] for row in cursor.fetchall()}
        logger.debug(f"Database schema for nca_cve: {columns}")
        
        # Check if any required columns are missing
        required_columns = ['CVE', 'title', 'date', 'last_fetch']
        missing_columns = [col for col in required_columns if col not in columns]
        if missing_columns:
            logger.error(f"Missing required columns in nca_cve table: {missing_columns}")
            return False
        
        # Verify data types - log warnings but proceed
        for record in transformed_data[:2]:  # Check first two records
            for field, value in record.items():
                if field in columns and value is not None:
                    field_type = columns[field].lower()
                    if 'varchar' in field_type or 'text' in field_type:
                        if not isinstance(value, str) and value is not None:
                            logger.warning(f"Field '{field}' expected string but got {type(value).__name__}: '{value}'")
                            # Auto-convert to string
                            record[field] = str(value)
        
        # Proceed with insertion
        inserted_ids = db_setup.insert_nca_cve(transformed_data)
        
        if inserted_ids is not None:
            logger.info(f"Successfully inserted {len(inserted_ids)} NCA CVE records into database")
            
            # Verify insertion success
            cursor.execute("SELECT COUNT(*) FROM nca_cve")
            count = cursor.fetchone()[0]
            logger.info(f"Database now contains {count} NCA CVE records")
            
            cursor.close()
            return True
        else:
            logger.error("Failed to insert NCA data into database - insert_nca_cve returned None")
            cursor.close()
            return False
            
    except Exception as e:
        logger.error(f"Exception during database insertion for NCA: {e}")
        logger.error(traceback.format_exc())
        return False

def fetch_and_store_github():
    """Fetch GitHub data and store in database"""
    logger.info("\n--- Starting GitHub CVE extraction ---")
    
    # Initialize database connection
    db_setup = DatabaseSetup()
    
    # Connect to database
    if not db_setup.create_connection(database='dxc_db'):
        logger.error("Failed to connect to database for GitHub")
        return False
    
    logger.info("Connected to database successfully")
    
    # Clear existing GitHub data first (similar to other sources)
    logger.info("Clearing existing GitHub CVE data from database...")
    try:
        cursor = db_setup.connection.cursor()
        cursor.execute("DELETE FROM github_cve")
        db_setup.connection.commit()
        logger.info("Successfully cleared existing GitHub CVE data")
    except Exception as e:
        logger.warning(f"Could not clear existing GitHub data: {e}")
    
    # Fetch CVE data using the new github2.py scraper
    logger.info("Fetching CVE data from GitHub using new scraper...")
    # Use a temporary file in the system temp directory
    output_file = os.path.join(tempfile.gettempdir(), "github_cves_temp.csv")
    
    # Call the new function from github2.py
    github_data = fetch_and_enrich_cves(output_file=output_file)
    
    if not github_data:
        logger.warning("No CVE data retrieved from GitHub")
        return False
    
    logger.info(f"Retrieved {len(github_data)} CVE records from GitHub")
    debug_data_sample(github_data, "Raw GitHub data")
    
    # Transform data for database - use the existing transformation function
    logger.info("Transforming GitHub data for database insertion...")
    transformed_data = transform_github_data(github_data)
    logger.info(f"Transformed {len(transformed_data)} CVE records")
    debug_data_sample(transformed_data, "Transformed GitHub data for DB")
    
    # Insert data into database (table already cleared above)
    logger.info("Inserting fresh GitHub data into database...")
    try:
        inserted_ids = db_setup.insert_github_cve(transformed_data)
        
        if inserted_ids:
            logger.info(f"Successfully inserted {len(inserted_ids)} GitHub CVE records into database")
            
            # Verify the data was inserted correctly
            cursor = db_setup.connection.cursor()
            cursor.execute("SELECT COUNT(*) FROM github_cve")
            count = cursor.fetchone()[0]
            logger.info(f"Verification: Database now contains {count} GitHub CVE records")
            
            return True
        else:
            logger.error("No records were inserted - check insert_github_cve method")
            return False
    except Exception as e:
        logger.error(f"Error during database insertion: {e}")
        logger.error(traceback.format_exc())
        return False
    finally:
        # Ensure database connection is closed
        if hasattr(db_setup, 'connection') and db_setup.connection:
            db_setup.connection.close()

def fetch_and_store_certfr():
    """Fetch CERT-FR data and store in database"""
    logger.info("\n--- Starting CERT-FR CVE extraction ---")
    
    # Initialize database connection
    db_setup = DatabaseSetup()
    
    # Connect to database
    if not db_setup.create_connection(database='dxc_db'):
        logger.error("Failed to connect to database for CERT-FR")
        return False
    
    logger.info("Connected to database successfully")
    
    # Fetch CVE data from CERT-FR
    logger.info("Fetching CVE data from CERT-FR...")
    certfr_data = scrape_cert_fr_alerts()
    
    if not certfr_data:
        logger.warning("No CVE data retrieved from CERT-FR")
        return False
    
    logger.info(f"Retrieved {len(certfr_data)} alert records from CERT-FR")
    debug_data_sample(certfr_data, "Raw CERT-FR data")
    
    # Transform data for database
    try:
        transformed_data = transform_certfr_data(certfr_data)
        
        if not transformed_data:
            logger.error("Transformation resulted in empty data for CERT-FR")
            return False
            
        logger.info(f"Transformed {len(transformed_data)} CERT-FR records for database insertion")
        debug_data_sample(transformed_data, "Transformed CERT-FR data for DB")
        
    except Exception as e:
        logger.error(f"Exception during CERT-FR data transformation: {e}")
        logger.error(traceback.format_exc())
        return False
    
    # Insert data into database (this will empty table first then insert)
    logger.info("Inserting CERT-FR data into database...")
    try:
        inserted_ids = db_setup.insert_certfr_cve(transformed_data)
        
        if inserted_ids:
            logger.info(f"Successfully inserted {len(inserted_ids)} CERT-FR CVE records into database")
            return True
        else:
            logger.error("Failed to insert CERT-FR data into database")
            return False
    except Exception as e:
        logger.error(f"Error during CERT-FR database insertion: {e}")
        logger.error(traceback.format_exc())
        return False

def fetch_and_store_nist():
    """Fetch NIST data with optimized CVE.org enrichment and store in database"""
    logger.info("\n--- Starting NIST CVE extraction with optimized CVE.org enrichment ---")
    
    # Initialize database connection
    db_setup = DatabaseSetup()
    
    # Connect to database
    if not db_setup.create_connection(database='dxc_db'):
        logger.error("Failed to connect to database for NIST")
        return False
    
    logger.info("Connected to database successfully")
    
    # Use the exact same logic as nist.py main function
    logger.info("Fetching CVEs modified today...")
    start_time = datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
    end_time = datetime.utcnow()
    logger.info(f"Time range: {start_time.strftime('%Y-%m-%d %H:%M:%S')} UTC to {end_time.strftime('%Y-%m-%d %H:%M:%S')} UTC")
    
    # Fetch the CVE data (without MITRE enrichment for now)
    cve_data = fetch_recent_cves()
    
    if not cve_data:
        logger.warning("No CVE data retrieved from NIST")
        return False
    
    logger.info(f"Initial CVEs retrieved from NIST: {len(cve_data)}")
    
    # Smart filtering for enrichment
    cves_complete, cves_needing_enrichment = smart_filter_cves_for_enrichment(cve_data)
    
    logger.info(f"CVEs with sufficient data: {len(cves_complete)}")
    logger.info(f"CVEs needing CVE.org enrichment: {len(cves_needing_enrichment)}")
    
    # Only enrich CVEs that need it, using optimized parallel processing
    if cves_needing_enrichment:
        logger.info("Enriching NIST CVE data with CVE.org information using parallel processing...")
        
        # Optimize batch size based on total CVEs (smaller batches for better parallelization)
        total_cves = len(cves_needing_enrichment)
        if total_cves <= 50:
            batch_size = 10  # Small batches for small datasets
        elif total_cves <= 200:
            batch_size = 20  # Medium batches
        else:
            batch_size = 30  # Larger batches for big datasets
        
        batches = [cves_needing_enrichment[i:i + batch_size] 
                  for i in range(0, len(cves_needing_enrichment), batch_size)]
        
        logger.info(f"Processing {len(batches)} batches in parallel (batch size: {batch_size})...")
        
        enriched_cves = []
        
        # Use ThreadPoolExecutor for parallel processing
        # Optimize worker count based on dataset size
        max_workers = min(6, len(batches), 6)  # Max 6 threads to avoid overwhelming CVE.org API
        
        logger.info(f"Using {max_workers} parallel workers...")
        
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            # Submit all batches
            future_to_batch = {
                executor.submit(enrich_cve_batch_with_cve_org, batch, i): i 
                for i, batch in enumerate(batches)
            }
            
            # Collect results as they complete with progress tracking
            completed_batches = 0
            for future in as_completed(future_to_batch):
                batch_id = future_to_batch[future]
                try:
                    batch_result = future.result()
                    enriched_cves.extend(batch_result)
                    completed_batches += 1
                    logger.info(f"Progress: {completed_batches}/{len(batches)} batches completed ({(completed_batches/len(batches)*100):.1f}%)")
                except Exception as e:
                    logger.error(f"Batch {batch_id} failed: {e}")
                    # Add original batch if enrichment failed
                    enriched_cves.extend(batches[batch_id])
                    completed_batches += 1
        
        # Combine complete CVEs with enriched CVEs
        cve_data = cves_complete + enriched_cves
        logger.info(f"Parallel CVE.org enrichment completed. Total CVEs: {len(cve_data)}")
        
        # Calculate enrichment statistics
        enriched_count = len([cve for cve in enriched_cves if cve.get('Vendors') or cve.get('Products')])
        enrichment_rate = (enriched_count / len(cves_needing_enrichment) * 100) if cves_needing_enrichment else 0
        logger.info(f"Enrichment success rate: {enrichment_rate:.1f}% ({enriched_count}/{len(cves_needing_enrichment)} CVEs)")
    
    logger.info(f"Retrieved {len(cve_data)} CVE records from NIST (with optimized CVE.org enrichment)")
    
    # Transform data for database
    transformed_data = transform_cve_data(cve_data)
    
    # Insert data into database (this will empty table first then insert)
    logger.info("Inserting NIST data into database...")
    inserted_ids = db_setup.insert_nist_cve(transformed_data)
    
    if inserted_ids:
        logger.info(f"Successfully inserted {len(inserted_ids)} NIST CVE records into database")
        return True
    else:
        logger.error("Failed to insert NIST data into database")
        return False

def create_database_and_tables():
    """Create database and tables if they don't exist"""
    logger.info("\n=== CHECKING/CREATING DATABASE AND TABLES ===")
    
    # Initialize database setup
    db_setup = DatabaseSetup()
    
    # Setup the complete database (creates database and all tables if they don't exist)
    if db_setup.setup_database():
        logger.info("Database and tables are ready")
        return True
    else:
        logger.error("Failed to setup database and tables")
        return False

def create_individual_table(table_name):
    """Create a specific table if it doesn't exist"""
    logger.info(f"\n=== CREATING {table_name.upper()} TABLE ===")
    
    # Initialize database setup
    db_setup = DatabaseSetup()
    
    # Connect to database (create database first if needed)
    if not db_setup.create_connection():
        logger.error("Failed to connect to MySQL server")
        return False
    
    # Create database if it doesn't exist
    if not db_setup.create_database():
        logger.error("Failed to create database")
        return False
    
    # Reconnect to the specific database
    if not db_setup.create_connection(database='dxc_db'):
        logger.error("Failed to connect to dxc_db database")
        return False
    
    # Table creation queries
    table_queries = {
        'nist_cve': """
            CREATE TABLE IF NOT EXISTS `nist_cve` (
              `id` int NOT NULL AUTO_INCREMENT,
              `cve_id` varchar(32) NOT NULL,
              `description` text,
              `published_date` date DEFAULT NULL,
              `last_modified` datetime DEFAULT NULL,
              `base_score` float DEFAULT NULL,
              `vector_string` varchar(255) DEFAULT NULL,
              `vendors` text,
              `products` text,
              `references` text,
              `severity` varchar(32) DEFAULT NULL,
              `last_fetch` datetime DEFAULT NULL,
              PRIMARY KEY (`id`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
        """,
        'esante_cve': """
            CREATE TABLE IF NOT EXISTS `esante_cve` (
              `id` int NOT NULL AUTO_INCREMENT,
              `cve_id` varchar(32) DEFAULT NULL,
              `title` varchar(255) DEFAULT NULL,
              `date` datetime DEFAULT NULL,
              `cvss` float DEFAULT NULL,
              `cve_details_description` text,
              `cve_details_vector_string` varchar(255) DEFAULT NULL,
              `cve_details_vendors` text,
              `cve_details_products` text,
              `exploited` varchar(32) DEFAULT NULL,
              `patched` varchar(32) DEFAULT NULL,
              `bypassed` varchar(32) DEFAULT NULL,
              `cve_details_references` text,
              `cve_details_base_score` float DEFAULT NULL,
              `cve_details_severity` varchar(32) DEFAULT NULL,
              `last_fetch` datetime DEFAULT NULL,
              PRIMARY KEY (`id`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
        """,
        'cisco_cve': """
            CREATE TABLE IF NOT EXISTS `cisco_cve` (
              `id` int NOT NULL AUTO_INCREMENT,
              `cve` varchar(32) DEFAULT NULL,
              `advisory` varchar(255) DEFAULT NULL,
              `last_updated` datetime DEFAULT NULL,
              `cve_details_base_score` float DEFAULT NULL,
              `cve_details_description` text,
              `cve_details_vector_string` varchar(255) DEFAULT NULL,
              `cve_details_vendors` text,
              `cve_details_products` text,
              `level` varchar(64) DEFAULT NULL,
              `version` varchar(64) DEFAULT NULL,
              `cve_details_references` text,
              `cve_details_severity` varchar(32) DEFAULT NULL,
              `last_fetch` datetime DEFAULT NULL,
              PRIMARY KEY (`id`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
        """,
        'nca_cve': """
            CREATE TABLE IF NOT EXISTS `nca_cve` (
              `id` int NOT NULL AUTO_INCREMENT,
              `CVE` varchar(32) DEFAULT NULL,
              `title` varchar(255) DEFAULT NULL,
              `date` varchar(64) DEFAULT NULL,
              `severity` varchar(64) DEFAULT NULL,
              `url` varchar(512) DEFAULT NULL,
              `description` text,
              `best_practice_urls` text,
              `related_cves` text,
              `last_fetch` datetime DEFAULT NULL,
              PRIMARY KEY (`id`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
        """,
        'github_cve': """
            CREATE TABLE IF NOT EXISTS `github_cve` (
              `g_id` int NOT NULL AUTO_INCREMENT,
              `ID` varchar(32) DEFAULT NULL,
              `lastModified` datetime DEFAULT NULL,
              `baseScore` float DEFAULT NULL,
              `description` text,
              `vectorString` varchar(255) DEFAULT NULL,
              `clients` text,
              `products` text,
              `version` varchar(64) DEFAULT NULL,
              `metricVersion` varchar(64) DEFAULT NULL,
              `url_references` text,
              `last_fetch` datetime DEFAULT NULL,
              PRIMARY KEY (`g_id`),
              UNIQUE KEY `ID` (`ID`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
        """,
        'certfr_cve': """
            CREATE TABLE IF NOT EXISTS `certfr_cve` (
              `id` int NOT NULL AUTO_INCREMENT,
              `title` varchar(255) DEFAULT NULL,
              `publish_date` datetime DEFAULT NULL,
              `resume` text,
              `cve_ids` text,
              `affected_systems` text,
              `vendors` text,
              `products` text,
              `base_score` float DEFAULT NULL,
              `last_fetch` datetime DEFAULT NULL,
              PRIMARY KEY (`id`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
        """
    }
    
    if table_name not in table_queries:
        logger.error(f"Unknown table: {table_name}")
        logger.info(f"Available tables: {', '.join(table_queries.keys())}")
        return False
    
    try:
        cursor = db_setup.connection.cursor()
        logger.info(f"Creating table: {table_name}")
        cursor.execute(table_queries[table_name])
        cursor.close()
        logger.info(f"Table '{table_name}' created successfully")
        return True
    except Exception as e:
        logger.error(f"Error creating table {table_name}: {e}")
        return False


def main():
    # Set up argument parser
    parser = argparse.ArgumentParser(description='CVE extraction and database storage script')
    parser.add_argument('--nist', action='store_true', help='Fetch and store NIST CVE data only')
    parser.add_argument('--esante', action='store_true', help='Fetch and store eSante CVE data only')
    parser.add_argument('--cisco', action='store_true', help='Fetch and store Cisco CVE data only')
    parser.add_argument('--nca', action='store_true', help='Fetch and store NCA CVE data only')
    parser.add_argument('--github', action='store_true', help='Fetch and store GitHub CVE data only')
    parser.add_argument('--certfr', action='store_true', help='Fetch and store CERT-FR CVE data only')
    parser.add_argument('--create', action='store_true', help='Create database and tables if they don\'t exist')
    parser.add_argument('--create-nist-table', action='store_true', help='Create only nist_cve table')
    parser.add_argument('--create-esante-table', action='store_true', help='Create only esante_cve table')
    parser.add_argument('--create-cisco-table', action='store_true', help='Create only cisco_cve table')
    parser.add_argument('--create-nca-table', action='store_true', help='Create only nca_cve table')
    parser.add_argument('--create-github-table', action='store_true', help='Create only github_cve table')
    parser.add_argument('--create-certfr-table', action='store_true', help='Create only certfr_cve table')
    parser.add_argument('--all', action='store_true', help='Fetch and store data from all sources (default behavior)')
    parser.add_argument('--max-retries', type=int, default=3, help='Maximum number of retry attempts for failed sources (default: 3)')
    parser.add_argument('--retry-delay', type=int, default=15, help='Delay in seconds between retry attempts (default: 15)')
    
    args = parser.parse_args()
    
    # Handle individual table creation
    table_creation_args = [
        ('create_nist_table', 'nist_cve'),
        ('create_esante_table', 'esante_cve'),
        ('create_cisco_table', 'cisco_cve'),
        ('create_nca_table', 'nca_cve'),
        ('create_github_table', 'github_cve'),
        ('create_certfr_table', 'certfr_cve')
    ]
    
    for arg_name, table_name in table_creation_args:
        if getattr(args, arg_name):
            if create_individual_table(table_name):
                logger.info(f"{table_name} table created successfully!")
            else:
                logger.error(f"Failed to create {table_name} table!")
            # If only table creation was requested, exit after creating the table
            if not any([args.nist, args.esante, args.cisco, args.nca, args.github, args.certfr, args.all, args.create]):
                return
    
    # If only --create is specified, just create database and exit
    if args.create and not any([args.nist, args.esante, args.cisco, args.nca, args.github, args.certfr, args.all]):
        logger.info("Creating database and tables...")
        if create_database_and_tables():
            logger.info("Database and tables created successfully!")
        else:
            logger.error("Failed to create database and tables!")
        return
    
    # If no specific arguments are provided, run all sources
    if not any([args.nist, args.esante, args.cisco, args.nca, args.github, args.certfr, args.all]):
        args.all = True
    
    logger.info("Starting CVE extraction and database storage process...")
    logger.info(f"Retry configuration: {args.max_retries} max retries with {args.retry_delay} seconds delay")
    
    # Always check/create database and tables first (unless only specific sources are requested)
    if args.all or args.create:
        if not create_database_and_tables():
            logger.error("Cannot proceed without database setup")
            return
    
    # Define sources and their corresponding functions
    sources = []
    if args.nist or args.all:
        sources.append(('NIST', fetch_and_store_nist_with_table_recreation))
    if args.esante or args.all:
        sources.append(('ESANTE', fetch_and_store_esante))
    if args.cisco or args.all:
        sources.append(('CISCO', fetch_and_store_cisco))
    if args.nca or args.all:
        sources.append(('NCA', fetch_and_store_nca))
    if args.github or args.all:
        sources.append(('GITHUB', fetch_and_store_github))
    if args.certfr or args.all:
        sources.append(('CERT-FR', fetch_and_store_certfr))
    
    # Track successful and failed sources
    successful_sources = []
    failed_sources = []
    
    # Main retry loop
    for attempt in range(args.max_retries + 1):  # +1 because first attempt is not a retry
        if attempt == 0:
            logger.info(f"\n=== INITIAL ATTEMPT ===")
            sources_to_process = sources.copy()
        else:
            logger.info(f"\n=== RETRY ATTEMPT {attempt}/{args.max_retries} ===")
            if not failed_sources:
                break  # All sources successful, no need to retry
            
            logger.info(f"Retrying failed sources: {[name for name, _ in failed_sources]}")
            sources_to_process = failed_sources.copy()
            failed_sources = []  # Reset for this attempt
            
            # Wait before retrying
            if args.retry_delay > 0:
                logger.info(f"Waiting {args.retry_delay} seconds before retry...")
                import time
                time.sleep(args.retry_delay)
        
        # Process each source
        for source_name, source_function in sources_to_process:
            logger.info(f"\n=== PROCESSING {source_name} DATA ===")
            
            try:
                # Execute the source function
                success = source_function()
                
                if success:
                    logger.info(f"[SUCCESS] {source_name} processed successfully")
                    # Remove from failed sources if it was there and add to successful
                    failed_sources = [(name, func) for name, func in failed_sources if name != source_name]
                    if not any(name == source_name for name, _ in successful_sources):
                        successful_sources.append((source_name, source_function))
                else:
                    logger.warning(f"[FAILED] {source_name} processing failed")
                    if not any(name == source_name for name, _ in failed_sources):
                        failed_sources.append((source_name, source_function))
                    
            except Exception as e:
                logger.error(f"[FAILED] {source_name} processing failed with exception: {e}")
                logger.error(traceback.format_exc())
                if not any(name == source_name for name, _ in failed_sources):
                    failed_sources.append((source_name, source_function))
    
    # Final summary
    logger.info(f"\n=== FINAL RESULTS ===")
    
    if successful_sources:
        logger.info(f"[SUCCESS] Successfully processed sources: {[name for name, _ in successful_sources]}")
    
    if failed_sources:
        logger.warning(f"[FAILED] Failed sources after {args.max_retries} retries: {[name for name, _ in failed_sources]}")
        logger.info(f"\nRecommendations for failed sources:")
        for source_name, _ in failed_sources:
            logger.info(f"  - Check {source_name} API/website availability")
            logger.info(f"  - Verify network connectivity")
            logger.info(f"  - Check database connection and permissions")
    else:
        logger.info("All sources processed successfully!")
    
    # Exit with appropriate code
    if failed_sources:
        logger.info(f"\nExiting with error code due to {len(failed_sources)} failed source(s)")
        exit(1)
    else:
        logger.info(f"\nAll {len(successful_sources)} sources completed successfully!")
        exit(0)


def fetch_and_store_nist_with_table_recreation():
    """Wrapper function for NIST that includes table recreation"""
    # Initialize database connection
    db_setup = DatabaseSetup()
    
    # Connect to database
    if not db_setup.create_connection(database='dxc_db'):
        logger.error("Failed to connect to database for NIST")
        return False
    
    # Drop and recreate nist_cve table
    logger.info("Dropping and recreating nist_cve table...")
    if not db_setup.drop_and_recreate_nist_table():
        logger.error("Failed to drop and recreate nist_cve table")
        return False
    else:
        logger.info("Table recreated successfully")
        
        # Use the existing NIST function
        return fetch_and_store_nist()


if __name__ == "__main__":
    main()
