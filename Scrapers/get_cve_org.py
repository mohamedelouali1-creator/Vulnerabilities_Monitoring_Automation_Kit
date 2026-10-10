import requests
import pandas as pd
from datetime import datetime
import json

def extract_vendors_products_from_description(description):
    """Extract vendor and product information from CVE description text"""
    vendors = set()
    products = set()
    
    if not description:
        return list(vendors), list(products)
    
    description_lower = description.lower()
    
    # Common vendor patterns
    vendor_patterns = {
        'microsoft': ['microsoft', 'ms ', 'windows', 'office', 'sharepoint', 'exchange', 'azure'],
        'oracle': ['oracle', 'java', 'mysql', 'solaris'],
        'adobe': ['adobe', 'flash', 'acrobat', 'photoshop'],
        'google': ['google', 'chrome', 'android'],
        'apple': ['apple', 'macos', 'ios', 'safari', 'webkit'],
        'cisco': ['cisco'],
        'ibm': ['ibm', 'websphere', 'db2'],
        'redhat': ['red hat', 'redhat', 'rhel'],
        'canonical': ['canonical', 'ubuntu'],
        'mozilla': ['mozilla', 'firefox', 'thunderbird'],
        'apache': ['apache'],
        'nginx': ['nginx'],
        'php': ['php group', 'php team'],
        'python': ['python software foundation', 'python'],
        'nodejs': ['node.js', 'nodejs'],
        'icu-project': ['international components for unicode', 'icu project', 'icu-project']
    }
    
    # Product patterns - specific products mentioned in descriptions
    product_patterns = {
        'international components for unicode': ['international components for unicode', 'icu for c/c++', 'icu4c'],
        'windows': ['windows'],
        'linux': ['linux'],
        'chrome': ['chrome'],
        'firefox': ['firefox'],
        'safari': ['safari'],
        'java': ['java'],
        'php': ['php'],
        'apache': ['apache http server', 'apache httpd'],
        'nginx': ['nginx'],
        'mysql': ['mysql'],
        'postgresql': ['postgresql'],
        'nodejs': ['node.js', 'nodejs']
    }
    
    # Extract vendors
    for vendor, patterns in vendor_patterns.items():
        for pattern in patterns:
            if pattern in description_lower:
                vendors.add(vendor)
                break
    
    # Extract products
    for product, patterns in product_patterns.items():
        for pattern in patterns:
            if pattern in description_lower:
                products.add(product)
                break
    
    # Special case: extract version numbers and product names from common patterns
    import re
    
    # Pattern: "ProductName version X.X" or "ProductName X.X"
    version_patterns = [
        r'(\w+(?:\s+\w+)*)\s+(?:version\s+)?(\d+(?:\.\d+)*)',
        r'(\w+(?:\s+\w+)*)\s+through\s+(\d+(?:\.\d+)*)',
        r'(\w+(?:\s+\w+)*)\s+up\s+to\s+(\d+(?:\.\d+)*)'
    ]
    
    for pattern in version_patterns:
        matches = re.finditer(pattern, description_lower)
        for match in matches:
            potential_product = match.group(1).strip()
            # Filter out common words that aren't products
            if potential_product not in ['the', 'and', 'or', 'in', 'for', 'through', 'allows', 'via']:
                if len(potential_product) > 2:  # Avoid single letters
                    products.add(potential_product)
    
    return list(vendors), list(products)

def fetch_cve_details(cve_id):
    """
    Fetch details for a specific CVE ID from MITRE API
    """
    # Construct the URL
    url = f"https://cveawg.mitre.org/api/cve/{cve_id}"
    
    try:
        # Send GET request to the API
        response = requests.get(url)
        response.raise_for_status()  # Raise an exception for bad status codes

        # Parse the JSON response
        data = response.json()
        
        # Initialize dictionary to store CVE details
        cve_metadata = data.get('cveMetadata', {})
        cve_details = {
            'id': data.get('dataType'),
            'CVE_ID': cve_metadata.get('cveId'),
            'Description': '',
            'Published_Date': cve_metadata.get('datePublished'),
            'Last_Modified_Date': cve_metadata.get('dateUpdated'),
            'Base_Score': None,
            'Vector_String': None,
            'Severity': None,
            'CVSS_Version': None,
            'Vendors': [],
            'Products': [],
            'References': [],
            'Credits': [],
            'CWE_IDs': [],
            'Problem_Types': []
        }
        
        containers = data.get('containers', {})
        cna_container = containers.get('cna', {})
        
        # Get description (using English description if available)
        descriptions = cna_container.get('descriptions', [])
        description_text = ''
        for desc in descriptions:
            if desc.get('lang') == 'en':
                description_value = desc.get('value', '')
                # Skip if description is just "n/a"
                if description_value and description_value.lower() != 'n/a':
                    cve_details['Description'] = description_value
                    description_text = description_value
                break
        
        # If no description found in modern format, try legacy format
        if not description_text:
            legacy_record = cna_container.get('x_legacyV4Record', {})
            if legacy_record:
                legacy_desc = legacy_record.get('description', {}).get('description_data', [])
                for desc in legacy_desc:
                    if desc.get('lang') in ['en', 'eng']:
                        description_value = desc.get('value', '')
                        if description_value and description_value.lower() != 'n/a':
                            cve_details['Description'] = description_value
                            description_text = description_value
                            break
        
        # Get affected products and vendors
        affected = cna_container.get('affected', [])
        unique_vendors = set()
        unique_products = set()
        affected_products = []
        
        for item in affected:
            vendor = item.get('vendor', '')
            product = item.get('product', '')
            
            # Filter out "n/a" values and normalize them
            if vendor and vendor.lower() not in ['n/a', 'na', 'not applicable', 'unknown']:
                unique_vendors.add(vendor)
            if product and product.lower() not in ['n/a', 'na', 'not applicable', 'unknown']:
                unique_products.add(product)
            
            # Store detailed affected product information
            product_info = {
                'vendor': vendor if vendor.lower() != 'n/a' else '',
                'product': product if product.lower() != 'n/a' else '',
                'platforms': item.get('platforms', []),
                'default_status': item.get('defaultStatus', ''),
                'versions': []
            }
            
            # Get version information
            for version in item.get('versions', []):
                version_value = version.get('version', '')
                # Skip "n/a" versions
                if version_value and version_value.lower() != 'n/a':
                    version_info = {
                        'version': version_value,
                        'status': version.get('status', ''),
                        'version_type': version.get('versionType', ''),
                        'less_than_or_equal': version.get('lessThanOrEqual', ''),
                        'less_than': version.get('lessThan', ''),
                        'greater_than_or_equal': version.get('greaterThanOrEqual', ''),
                        'greater_than': version.get('greaterThan', '')
                    }
                    product_info['versions'].append(version_info)
            
            # Only add if we have meaningful data
            if product_info['vendor'] or product_info['product'] or product_info['versions']:
                affected_products.append(product_info)
        
        # Try to extract vendor/product info from legacy format if modern format has no data
        if not unique_vendors and not unique_products:
            legacy_record = cna_container.get('x_legacyV4Record', {})
            if legacy_record:
                affects = legacy_record.get('affects', {})
                vendor_data = affects.get('vendor', {}).get('vendor_data', [])
                
                for vendor_entry in vendor_data:
                    vendor_name = vendor_entry.get('vendor_name', '')
                    if vendor_name and vendor_name.lower() not in ['n/a', 'na', 'not applicable', 'unknown']:
                        unique_vendors.add(vendor_name)
                    
                    product_data = vendor_entry.get('product', {}).get('product_data', [])
                    for product_entry in product_data:
                        product_name = product_entry.get('product_name', '')
                        if product_name and product_name.lower() not in ['n/a', 'na', 'not applicable', 'unknown']:
                            unique_products.add(product_name)
        
        # If still no vendor/product data found, try to extract from description
        if not unique_vendors and not unique_products and description_text:
            print(f"  Extracting vendor/product info from description for {cve_id}...")
            desc_vendors, desc_products = extract_vendors_products_from_description(description_text)
            unique_vendors.update(desc_vendors)
            unique_products.update(desc_products)
            
            if desc_vendors or desc_products:
                print(f"  Found from description - Vendors: {desc_vendors}, Products: {desc_products}")
        
        cve_details['Vendors'] = list(unique_vendors)
        cve_details['Products'] = list(unique_products)
        cve_details['Affected_Products'] = affected_products
        
        # Get credits if available
        credits = cna_container.get('credits', [])
        cve_details['Credits'] = [
            {
                'type': credit.get('type'),
                'value': credit.get('value'),
                'lang': credit.get('lang')
            }
            for credit in credits
            if credit.get('value') and credit.get('value').lower() != 'n/a'
        ]
        
        # Get problem types and CWE IDs
        problem_types = cna_container.get('problemTypes', [])
        cwe_ids = []
        problem_descriptions = []
        
        for problem_type in problem_types:
            descriptions = problem_type.get('descriptions', [])
            for desc in descriptions:
                if desc.get('cweId'):
                    cwe_ids.append(desc.get('cweId'))
                if desc.get('description'):
                    desc_value = desc.get('description')
                    # Skip "n/a" descriptions
                    if desc_value and desc_value.lower() not in ['n/a', 'na', 'not applicable']:
                        problem_descriptions.append(desc_value)
        
        cve_details['CWE_IDs'] = cwe_ids
        cve_details['Problem_Types'] = problem_descriptions
        
        # Get metrics (CVSS scores) - Enhanced to handle multiple versions
        metrics_found = False
        
        # Check CNA container metrics first
        cna_metrics = cna_container.get('metrics', [])
        for metric in cna_metrics:
            if not metrics_found:
                # Check for CVSS v4.0
                if 'cvssV4_0' in metric:
                    cvss_data = metric['cvssV4_0']
                    cve_details['Base_Score'] = cvss_data.get('baseScore')
                    cve_details['Vector_String'] = cvss_data.get('vectorString')
                    cve_details['Severity'] = cvss_data.get('baseSeverity')
                    cve_details['CVSS_Version'] = '4.0'
                    metrics_found = True
                # Check for CVSS v3.1
                elif 'cvssV3_1' in metric:
                    cvss_data = metric['cvssV3_1']
                    cve_details['Base_Score'] = cvss_data.get('baseScore')
                    cve_details['Vector_String'] = cvss_data.get('vectorString')
                    cve_details['Severity'] = cvss_data.get('baseSeverity')
                    cve_details['CVSS_Version'] = '3.1'
                    metrics_found = True
                # Check for CVSS v3.0
                elif 'cvssV3_0' in metric:
                    cvss_data = metric['cvssV3_0']
                    cve_details['Base_Score'] = cvss_data.get('baseScore')
                    cve_details['Vector_String'] = cvss_data.get('vectorString')
                    cve_details['Severity'] = cvss_data.get('baseSeverity')
                    cve_details['CVSS_Version'] = '3.0'
                    metrics_found = True
                # Check for CVSS v2.0
                elif 'cvssV2_0' in metric:
                    cvss_data = metric['cvssV2_0']
                    cve_details['Base_Score'] = cvss_data.get('baseScore')
                    cve_details['Vector_String'] = cvss_data.get('vectorString')
                    cve_details['Severity'] = cvss_data.get('baseSeverity')
                    cve_details['CVSS_Version'] = '2.0'
                    metrics_found = True
        
        # If no metrics found in CNA, check ADP containers
        if not metrics_found:
            adp_containers = containers.get('adp', [])
            for container in adp_containers:
                metrics = container.get('metrics', [])
                for metric in metrics:
                    if not metrics_found:
                        # Check for CVSS v4.0
                        if 'cvssV4_0' in metric:
                            cvss_data = metric['cvssV4_0']
                            cve_details['Base_Score'] = cvss_data.get('baseScore')
                            cve_details['Vector_String'] = cvss_data.get('vectorString')
                            cve_details['Severity'] = cvss_data.get('baseSeverity')
                            cve_details['CVSS_Version'] = '4.0'
                            metrics_found = True
                        # Check for CVSS v3.1
                        elif 'cvssV3_1' in metric:
                            cvss_data = metric['cvssV3_1']
                            cve_details['Base_Score'] = cvss_data.get('baseScore')
                            cve_details['Vector_String'] = cvss_data.get('vectorString')
                            cve_details['Severity'] = cvss_data.get('baseSeverity')
                            cve_details['CVSS_Version'] = '3.1'
                            metrics_found = True
                        # Check for CVSS v3.0
                        elif 'cvssV3_0' in metric:
                            cvss_data = metric['cvssV3_0']
                            cve_details['Base_Score'] = cvss_data.get('baseScore')
                            cve_details['Vector_String'] = cvss_data.get('vectorString')
                            cve_details['Severity'] = cvss_data.get('baseSeverity')
                            cve_details['CVSS_Version'] = '3.0'
                            metrics_found = True
                        # Check for CVSS v2.0
                        elif 'cvssV2_0' in metric:
                            cvss_data = metric['cvssV2_0']
                            cve_details['Base_Score'] = cvss_data.get('baseScore')
                            cve_details['Vector_String'] = cvss_data.get('vectorString')
                            cve_details['Severity'] = cvss_data.get('baseSeverity')
                            cve_details['CVSS_Version'] = '2.0'
                            metrics_found = True
        
        # Get references from both CNA and legacy format
        refs = cna_container.get('references', [])
        reference_urls = []
        
        # Extract from modern format
        for ref in refs:
            url = ref.get('url', '')
            if url and url.lower() not in ['n/a', 'na']:
                reference_urls.append(url)
        
        # Extract from legacy format if no modern references found
        if not reference_urls:
            legacy_record = cna_container.get('x_legacyV4Record', {})
            if legacy_record:
                legacy_refs = legacy_record.get('references', {}).get('reference_data', [])
                for ref in legacy_refs:
                    url = ref.get('url', '')
                    if url and url.lower() not in ['n/a', 'na']:
                        reference_urls.append(url)
        
        # Also check ADP containers for references
        if not reference_urls:
            adp_containers = containers.get('adp', [])
            for container in adp_containers:
                adp_refs = container.get('references', [])
                for ref in adp_refs:
                    url = ref.get('url', '')
                    if url and url.lower() not in ['n/a', 'na']:
                        reference_urls.append(url)
        
        cve_details['References'] = list(set(reference_urls))  # Remove duplicates
        
        return cve_details
    
    except requests.exceptions.RequestException as e:
        print(f"Error fetching data for {cve_id}: {e}")
        return None
    except Exception as e:
        print(f"Error processing data for {cve_id}: {e}")
        return None

def save_to_csv(cve_details, filename=None):
    """
    Save CVE details to a CSV file
    """
    if cve_details:
        # Create a flattened version of the data for CSV
        flat_data = {
            'id': cve_details['id'],
            'CVE_ID': cve_details['CVE_ID'],
            'Description': cve_details['Description'],
            'Published_Date': cve_details['Published_Date'],
            'Last_Modified_Date': cve_details['Last_Modified_Date'],
            'Base_Score': cve_details['Base_Score'],
            'Vector_String': cve_details['Vector_String'],
            'Severity': cve_details['Severity'],
            'Vendors': '; '.join(cve_details['Vendors']),
            'Products': '; '.join(cve_details['Products']),
            'References': '; '.join(cve_details['References'])
        }
        
        # Convert to DataFrame
        df = pd.DataFrame([flat_data])
        
        # Generate filename if not provided
        if not filename:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"cve_details_{timestamp}.csv"
        
        # Save to CSV
        df.to_csv(filename, index=False)
        print(f"Data successfully saved to {filename}")
    else:
        print("No data to save")

def main():
    # Example usage with a specific CVE ID
    cve_id = "CVE-2017-14952"
    
    print(f"Fetching details for {cve_id}...")
    cve_details = fetch_cve_details(cve_id)
    
    if cve_details:
        print("\nCVE Details:")
        # Print basic information
        print(f"ID: {cve_details.get('id', 'N/A')}")
        print(f"CVE ID: {cve_details.get('CVE_ID', 'N/A')}")
        print(f"Description: {cve_details.get('Description', 'N/A')}")
        print(f"Published Date: {cve_details.get('Published_Date', 'N/A')}")
        print(f"Last Modified Date: {cve_details.get('Last_Modified_Date', 'N/A')}")
        
        # Print CVSS information
        print(f"\nCVSS Information:")
        print(f"Base Score: {cve_details.get('Base_Score', 'N/A')}")
        print(f"Vector String: {cve_details.get('Vector_String', 'N/A')}")
        print(f"Severity: {cve_details.get('Severity', 'N/A')}")
        print(f"CVSS Version: {cve_details.get('CVSS_Version', 'N/A')}")
        
        # Print CWE information
        if cve_details.get('CWE_IDs'):
            print(f"\nCWE IDs:")
            for cwe in cve_details['CWE_IDs']:
                print(f"- {cwe}")
        
        # Print problem types
        if cve_details.get('Problem_Types'):
            print(f"\nProblem Types:")
            for problem in cve_details['Problem_Types']:
                print(f"- {problem}")
        
        # Print vendors and products
        print("\nVendors:")
        for vendor in cve_details.get('Vendors', []):
            print(f"- {vendor}")
            
        print("\nProducts:")
        for product in cve_details.get('Products', []):
            print(f"- {product}")
        
        # Print credits
        if cve_details.get('Credits'):
            print("\nCredits:")
            for credit in cve_details['Credits']:
                print(f"- {credit.get('type', 'N/A')}: {credit.get('value', 'N/A')}")
        
        # Print references
        if cve_details.get('References'):
            print("\nReferences:")
            for ref in cve_details['References']:
                print(f"- {ref}")
        
        # Save to CSV
        save_to_csv(cve_details)
    else:
        print(f"Failed to fetch details for {cve_id}")

if __name__ == "__main__":
    main()
