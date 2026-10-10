import requests
from bs4 import BeautifulSoup
import pandas as pd
from datetime import datetime
import time
import re
from Scrapers.get_cve_org import fetch_cve_details

def fetch_alerts_data():
    # URL of the website
    url = "https://cyberveille.esante.gouv.fr/alertes-et-vulnerabilites"
    params = {
        "cyb_cvss_score": "All",
        "items_per_page": "20",
        "order": "cyb_field_views_timestamp_to_date_1",
        "sort": "desc",
        "page": "0"
    }

    try:
        # Send GET request to the website
        response = requests.get(url, params=params)
        response.raise_for_status()  # Raise an exception for bad status codes

        # Parse the HTML content
        soup = BeautifulSoup(response.text, 'html.parser')

        # Find the table containing the alerts
        table = soup.find('table', {'class': 'cols-7 av-table table table-bordered'})
        
        if not table:
            print("Could not find the alerts table on the page")
            return None

        # Initialize lists to store the data
        alerts_data = []

        # Find all rows in the table body
        rows = table.find('tbody').find_all('tr')

        for row in rows:
            # Extract cells from each row
            cells = row.find_all('td')
            
            if len(cells) >= 6:  # Ensure we have all expected columns
                # Extract data from cells
                date = cells[0].get_text(strip=True)
                alert_type = cells[1].get_text(strip=True)
                title = cells[2].get_text(strip=True)
                
                # Extract CVSS score from the div element
                cvss_div = cells[3].find('div', class_='score-cvss')
                cvss_score = cvss_div.find('span').get_text(strip=True) if cvss_div else "N/A"
                
                # Extract other fields
                is_exploited = cells[4].get_text(strip=True)
                has_fix = cells[5].get_text(strip=True)
                has_workaround = cells[6].get_text(strip=True)
                
                # Get the alert URL if available
                alert_link = cells[2].find('a')
                url = alert_link['href'] if alert_link else ""
                if url and not url.startswith('http'):
                    url = 'https://cyberveille.esante.gouv.fr' + url

                # Extract CVE ID from title using regex
                cve_match = re.search(r'CVE-\d{4}-\d+', title)
                cve_id = cve_match.group(0) if cve_match else None

                # Get CVE details from MITRE API if CVE ID is found
                cve_details = fetch_cve_details(cve_id) if cve_id else None

                # Create a dictionary for the row data
                alert_data = {
                    'CVE_ID': cve_id,
                    'Title': title,
                    'Date': date,
                    'CVSS': cvss_score,
                    'CVE_Details_Description': cve_details.get('Description') if cve_details else '',
                    'CVE_Details_Vector_String': cve_details.get('Vector_String') if cve_details else '',
                    'CVE_Details_Vendors': '; '.join(cve_details.get('Vendors', [])) if cve_details else '',
                    'CVE_Details_Products': '; '.join(cve_details.get('Products', [])) if cve_details else '',
                    'Exploited': 'Yes' if is_exploited.lower() == 'oui' else 'No',
                    'Patched': 'Yes' if has_fix.lower() == 'oui' else 'No',
                    'Bypassed': 'Yes' if has_workaround.lower() == 'oui' else 'No',
                    'CVE_Details_References': '; '.join(cve_details.get('References', [])) if cve_details else '',
                    'CVE_Details_Base_Score': cve_details.get('Base_Score') if cve_details else None,
                    'CVE_Details_Severity': cve_details.get('Severity') if cve_details else '',
                    'Alert_URL': url
                }

                print(f"Processing {cve_id if cve_id else 'Unknown CVE'} from {title}")
                alerts_data.append(alert_data)

        return alerts_data

    except requests.exceptions.RequestException as e:
        print(f"Error fetching data from eSante: {e}")
        return None
    except Exception as e:
        print(f"Error processing data: {e}")
        return None

def main():
    print("Fetching alerts from eSante...")
    alerts_data = fetch_alerts_data()
    
    if alerts_data:
        # Create a DataFrame
        df = pd.DataFrame(alerts_data)
        
        # Reorder columns to match requested order
        column_order = [
            'CVE_ID',
            'Title',
            'Date',
            'CVSS',
            'CVE_Details_Description',
            'CVE_Details_Vector_String',
            'CVE_Details_Vendors',
            'CVE_Details_Products',
            'Exploited',
            'Patched',
            'Bypassed',
            'CVE_Details_References',
            'CVE_Details_Base_Score',
            'CVE_Details_Severity',
            'Alert_URL'
        ]
        
        # Reorder columns and handle any missing columns
        existing_columns = [col for col in column_order if col in df.columns]
        df = df[existing_columns]
        
        # Generate filename with current timestamp
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_file = f"esante_alerts_with_cve_{timestamp}.csv"
        
        # Save to CSV
        df.to_csv(output_file, index=False, encoding='utf-8-sig')  # utf-8-sig for proper French character encoding
        print(f"\nData successfully saved to {output_file}")
        print(f"Total alerts retrieved: {len(alerts_data)}")
        
        # Print statistics
        cves_found = df['CVE_ID'].notna().sum()
        print(f"CVEs with details retrieved: {cves_found} out of {len(alerts_data)}")
    else:
        print("No data was retrieved")

if __name__ == "__main__":
    main()
