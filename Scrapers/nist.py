import requests
import pandas as pd
from datetime import datetime, timedelta
import json
import time
import os
import random
from Scrapers.get_cve_org import fetch_cve_details

# API Configuration
# Consider using environment variables for API keys
API_KEYS = [
    "b067a175-8d57-4c2a-a84e-7fca0931168d",
    # Add additional API keys here if available
]
BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# API request settings
REQUEST_TIMEOUT = 30  # seconds
MAX_RETRIES = 5
INITIAL_BACKOFF = 1  # seconds
MAX_BACKOFF = 60  # seconds
RATE_LIMIT_DELAY = 0.6  # seconds between requests (NVD recommends waiting at least 0.6s)

def get_api_headers():
    """Get API headers with a randomly selected API key from the pool"""
    api_key = random.choice(API_KEYS)
    return {
        "apiKey": api_key
    }

def make_api_request(url, params, retry_count=0):
    """Make an API request with exponential backoff retry logic"""
    if retry_count >= MAX_RETRIES:
        print(f"ERROR: Maximum retries ({MAX_RETRIES}) exceeded for {url}")
        return None
    
    try:
        # Apply rate limiting
        time.sleep(RATE_LIMIT_DELAY)
        
        # Get fresh headers with potentially different API key each retry
        headers = get_api_headers()
        
        print(f"Making API request to {url} (Attempt {retry_count + 1}/{MAX_RETRIES})")
        response = requests.get(url, headers=headers, params=params, timeout=REQUEST_TIMEOUT)
        
        # Check for rate limiting response
        if response.status_code == 429:
            backoff_time = min(INITIAL_BACKOFF * (2 ** retry_count) + random.uniform(0, 1), MAX_BACKOFF)
            print(f"WARNING: Rate limit hit. Backing off for {backoff_time:.2f} seconds.")
            time.sleep(backoff_time)
            return make_api_request(url, params, retry_count + 1)
            
        # Check for other error status codes
        if response.status_code >= 400:
            backoff_time = min(INITIAL_BACKOFF * (2 ** retry_count) + random.uniform(0, 1), MAX_BACKOFF)
            print(f"WARNING: HTTP error {response.status_code}. Backing off for {backoff_time:.2f} seconds.")
            time.sleep(backoff_time)
            return make_api_request(url, params, retry_count + 1)
            
        # Return successful response
        return response
        
    except (requests.exceptions.RequestException, requests.exceptions.Timeout) as e:
        backoff_time = min(INITIAL_BACKOFF * (2 ** retry_count) + random.uniform(0, 1), MAX_BACKOFF)
        print(f"WARNING: Request error: {e}. Backing off for {backoff_time:.2f} seconds.")
        time.sleep(backoff_time)
        return make_api_request(url, params, retry_count + 1)

def fetch_recent_cves(days_back=1):
    try:
        # Get the current date and time
        current_time = datetime.utcnow()
        # Set start date based on days_back parameter
        last_modified_date = current_time.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=days_back)
        
        print(f"Fetching CVEs modified since {last_modified_date.strftime('%Y-%m-%d %H:%M:%S')} UTC")
        
        # Initialize variables for pagination
        start_index = 0
        results_per_page = 2000  # API maximum limit per request
        all_cve_data = []
        
        while True:
            # Parameters for the API request
            params = {
                "lastModStartDate": last_modified_date.strftime("%Y-%m-%dT%H:%M:%S.000"),
                "lastModEndDate": current_time.strftime("%Y-%m-%dT%H:%M:%S.000"),
                "startIndex": start_index,
                "resultsPerPage": results_per_page
            }
            
            # Make the API request with improved error handling
            response = make_api_request(BASE_URL, params)
            
            # If request failed even after retries, return what we have so far
            if response is None:
                print("ERROR: Failed to complete API request after multiple retries")
                break
            
            # Parse the JSON response
            data = response.json()
            
            # Extract the vulnerabilities
            vulnerabilities = data.get('vulnerabilities', [])
            
            # Log progress
            print(f"Retrieved {len(vulnerabilities)} vulnerabilities (offset: {start_index})")
            
            # If no vulnerabilities are found, break the loop
            if not vulnerabilities:
                break
            
            # Prepare the data for DataFrame
            for vuln in vulnerabilities:
                cve_item = vuln.get('cve', {})
                
                # Extract basic information
                cve_record = {
                    'CVE_ID': cve_item.get('id'),
                    'Description': '',
                    'Published_Date': cve_item.get('published'),
                    'Last_Modified': cve_item.get('lastModified'),
                    'Base_Score': None,
                    'Vector_String': None,
                    'Severity': None,
                    'Vendors': [],
                    'Products': [],
                    'References': []
                }
                
                # Get English description
                for desc in cve_item.get('descriptions', []):
                    if desc.get('lang') == 'en':
                        cve_record['Description'] = desc.get('value', '')
                        break

                # Extract vendors and products from configurations
                vendors = set()
                products = set()
                for config in cve_item.get('configurations', []):
                    for node in config.get('nodes', []):
                        for cpe_match in node.get('cpeMatch', []):
                            cpe = cpe_match.get('criteria', '')
                            if cpe:
                                # CPE format: cpe:2.3:a:vendor:product:version:...
                                parts = cpe.split(':')
                                if len(parts) > 5:
                                    vendors.add(parts[3])
                                    products.add(parts[4])
                
                cve_record['Vendors'] = list(vendors)
                cve_record['Products'] = list(products)

                # Extract CVSS data (checking both V3.1 and V2)
                metrics = cve_item.get('metrics', {})
                if 'cvssMetricV31' in metrics:
                    cvss_data = metrics['cvssMetricV31'][0].get('cvssData', {})
                    cve_record['Base_Score'] = cvss_data.get('baseScore')
                    cve_record['Vector_String'] = cvss_data.get('vectorString')
                    cve_record['Severity'] = metrics['cvssMetricV31'][0].get('baseSeverity')
                elif 'cvssMetricV2' in metrics:
                    cvss_data = metrics['cvssMetricV2'][0].get('cvssData', {})
                    cve_record['Base_Score'] = cvss_data.get('baseScore')
                    cve_record['Vector_String'] = cvss_data.get('vectorString')
                    cve_record['Severity'] = metrics['cvssMetricV2'][0].get('baseSeverity')
                
                # Extract references (just URLs)
                cve_record['References'] = [ref.get('url', '') for ref in cve_item.get('references', [])]
                
                all_cve_data.append(cve_record)
            
            # Update start_index for next page
            start_index += results_per_page
            
            # If totalResults is less than or equal to start_index, we've got all results
            if data.get('totalResults', 0) <= start_index:
                break
        
        print(f"Total CVEs fetched: {len(all_cve_data)}")
        return all_cve_data
    
    except Exception as e:
        print(f"ERROR: Unexpected error fetching data from NVD: {e}")
        return all_cve_data if all_cve_data else None

def fill_missing_data_from_mitre(cve_data):
    """
    Fill missing vendor/product data using MITRE API
    """
    print("\nFilling missing vendor/product data from MITRE...")
    
    for i, cve_record in enumerate(cve_data):
        # Check if vendor or product data is missing
        if not cve_record['Vendors'] or not cve_record['Products']:
            cve_id = cve_record['CVE_ID']
            print(f"Fetching additional data for {cve_id} ({i+1}/{len(cve_data)})")
            
            # Add exponential backoff for MITRE API calls as well
            retry_count = 0
            mitre_details = None
            
            while retry_count < MAX_RETRIES and mitre_details is None:
                try:
                    # Fetch details from MITRE
                    mitre_details = fetch_cve_details(cve_id)
                    
                    if mitre_details:
                        # Fill missing vendor data
                        if not cve_record['Vendors'] and mitre_details.get('Vendors'):
                            cve_record['Vendors'] = mitre_details['Vendors']
                        
                        # Fill missing product data
                        if not cve_record['Products'] and mitre_details.get('Products'):
                            cve_record['Products'] = mitre_details['Products']
                        
                        # Fill missing CVSS data if available
                        if not cve_record['Base_Score'] and mitre_details.get('Base_Score'):
                            cve_record['Base_Score'] = mitre_details['Base_Score']
                            cve_record['Vector_String'] = mitre_details.get('Vector_String')
                            cve_record['Severity'] = mitre_details.get('Severity')
                    
                except Exception as e:
                    retry_count += 1
                    backoff_time = min(INITIAL_BACKOFF * (2 ** retry_count) + random.uniform(0, 1), MAX_BACKOFF)
                    print(f"WARNING: Error fetching MITRE data for {cve_id}: {e}. Retrying in {backoff_time:.2f}s")
                    time.sleep(backoff_time)
            
            # Add a small delay to be respectful to the API
            time.sleep(RATE_LIMIT_DELAY)
    
    return cve_data

def main(days_back=1, output_dir=None):
    """
    Main function to fetch and process CVE data
    
    Args:
        days_back: Number of days to look back for CVEs (default: 1)
        output_dir: Directory to save the output file (default: current directory)
    """
    print(f"Starting NIST CVE scraper, looking back {days_back} days")
    
    start_time = datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=days_back)
    end_time = datetime.utcnow()
    print(f"Time range: {start_time.strftime('%Y-%m-%d %H:%M:%S')} UTC to {end_time.strftime('%Y-%m-%d %H:%M:%S')} UTC")
    
    # Fetch the CVE data
    cve_data = fetch_recent_cves(days_back)
    
    if cve_data:
        print(f"Initial CVEs retrieved from NIST: {len(cve_data)}")
        
        # Fill missing data from MITRE
        cve_data = fill_missing_data_from_mitre(cve_data)
        
        # Create a DataFrame
        df = pd.DataFrame(cve_data)
        
        # Generate filename with current timestamp
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_file = f"recent_cves_{timestamp}.csv"
        
        # Use specified output directory if provided
        if output_dir:
            os.makedirs(output_dir, exist_ok=True)
            output_file = os.path.join(output_dir, output_file)
        
        # Convert lists to strings for CSV
        df['Vendors'] = df['Vendors'].apply(lambda x: '; '.join(x) if x else '')
        df['Products'] = df['Products'].apply(lambda x: '; '.join(x) if x else '')
        df['References'] = df['References'].apply(lambda x: '; '.join(x) if x else '')
        
        # Save to CSV
        df.to_csv(output_file, index=False)
        print(f"Data successfully saved to {output_file}")
        print(f"Total CVEs retrieved: {len(cve_data)}")
        return output_file
    else:
        print("WARNING: No data was retrieved")
        return None

if __name__ == "__main__":
    import argparse
    
    parser = argparse.ArgumentParser(description='Fetch recent CVEs from NVD')
    parser.add_argument('--days', type=int, default=1, help='Number of days to look back (default: 1)')
    parser.add_argument('--output-dir', type=str, help='Directory to save output file')
    
    args = parser.parse_args()
    
    main(days_back=args.days, output_dir=args.output_dir)

if __name__ == "__main__":
    import argparse
    
    parser = argparse.ArgumentParser(description='Fetch recent CVEs from NVD')
    parser.add_argument('--days', type=int, default=1, help='Number of days to look back (default: 1)')
    parser.add_argument('--output-dir', type=str, help='Directory to save output file')
    
    args = parser.parse_args()
    
    main(days_back=args.days, output_dir=args.output_dir)

