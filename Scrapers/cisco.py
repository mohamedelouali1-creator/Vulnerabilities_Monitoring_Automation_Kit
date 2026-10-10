import time
from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
from bs4 import BeautifulSoup
import pandas as pd
from datetime import datetime
import requests
import re
import os
import tempfile
import datetime
import random
import string
import traceback  # Add traceback for better error reporting

def fetch_cve_details(cve_id):
    """
    Fetch details for a specific CVE ID from MITRE API
    """
    url = f"https://cveawg.mitre.org/api/cve/{cve_id}"
    
    try:
        response = requests.get(url)
        response.raise_for_status()
        data = response.json()
        
        cve_metadata = data.get('cveMetadata', {})
        cve_details = {
            'cve_details_description': '',
            'cve_details_base_score': None,
            'cve_details_vector_string': None,
            'cve_details_severity': None,
            'cve_details_vendors': [],
            'cve_details_products': [],
            'cve_details_references': []
        }
        
        cna_container = data.get('containers', {}).get('cna', {})
        
        # Get description
        descriptions = cna_container.get('descriptions', [])
        for desc in descriptions:
            if desc.get('lang') == 'en':
                cve_details['cve_details_description'] = desc.get('value', '')
                break
        
        # Get affected products and vendors
        affected = cna_container.get('affected', [])
        vendors = set()
        products = set()
        for item in affected:
            vendor = item.get('vendor', '')
            product = item.get('product', '')
            if vendor:
                vendors.add(vendor)
            if product:
                products.add(product)
        
        cve_details['cve_details_vendors'] = list(vendors)
        cve_details['cve_details_products'] = list(products)
        
        # Get metrics
        metrics = cna_container.get('metrics', [])
        for metric in metrics:
            cvss_v3 = metric.get('cvssV3_1', {}) or metric.get('cvssV3_0', {})
            if cvss_v3:
                cve_details['cve_details_base_score'] = cvss_v3.get('baseScore')
                cve_details['cve_details_vector_string'] = cvss_v3.get('vectorString')
                cve_details['cve_details_severity'] = cvss_v3.get('baseSeverity')
                break
        
        # Get references
        references = cna_container.get('references', [])
        cve_details['cve_details_references'] = [ref.get('url', '') for ref in references if ref.get('url')]
        
        return cve_details
        
    except Exception as e:
        print(f"Error fetching details for {cve_id}: {e}")
        return None

def scrape_cisco_advisories():
    # Generate a guaranteed unique Chrome profile folder
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    rand_suffix = ''.join(random.choices(string.ascii_lowercase + string.digits, k=6))
    temp_dir = os.path.join(tempfile.gettempdir(), f"chrome_profile_{timestamp}_{rand_suffix}")

    chrome_options = webdriver.ChromeOptions()
    chrome_options.add_argument("--headless=new")
    chrome_options.add_argument("--disable-gpu")
    chrome_options.add_argument("--no-sandbox")  # Add this for Task Scheduler environments
    chrome_options.add_argument(f"--user-data-dir={temp_dir}")
    chrome_options.add_argument(f"--disk-cache-dir={temp_dir}")
    chrome_options.add_argument(f"--data-path={temp_dir}")
    chrome_options.add_argument("--disable-dev-shm-usage")
    chrome_options.add_argument("--disable-background-timer-throttling")
    chrome_options.add_argument("--disable-renderer-backgrounding")
    chrome_options.add_argument("--disable-backgrounding-occluded-windows")
    chrome_options.add_argument("--disable-extensions")
    chrome_options.add_argument("--disable-plugins")
    chrome_options.add_argument("--disable-default-apps")
    chrome_options.add_argument("--disable-background-networking")
    chrome_options.add_argument("--disable-sync")
    chrome_options.add_argument("--metrics-recording-only")
    chrome_options.add_argument("--no-first-run")
    chrome_options.add_argument("--safebrowsing-disable-auto-update")
    chrome_options.add_argument("--disable-ipc-flooding-protection")
    chrome_options.add_argument("--disable-hang-monitor")
    chrome_options.add_argument("--disable-popup-blocking")
    chrome_options.add_argument("--disable-prompt-on-repost")
    chrome_options.add_argument("--disable-client-side-phishing-detection")
    chrome_options.add_argument("--disable-component-extensions-with-background-pages")
    chrome_options.add_argument("--disable-features=TranslateUI")
    chrome_options.add_argument("--disable-web-security")
    chrome_options.add_argument("--allow-running-insecure-content")
    chrome_options.add_argument("--window-size=1920,1080")
    chrome_options.add_argument("--disable-blink-features=AutomationControlled")
    chrome_options.add_argument("--disable-notifications")
    chrome_options.add_argument("--ignore-certificate-errors")
    chrome_options.add_argument("--ignore-ssl-errors")
    chrome_options.add_argument("--ignore-certificate-errors-spki-list")
    chrome_options.add_argument("--ignore-ssl-errors-ignore-ssl-errors")
    chrome_options.add_argument("--allow-running-insecure-content")
    
    chrome_options.add_experimental_option("excludeSwitches", ["enable-automation"])
    chrome_options.add_experimental_option("useAutomationExtension", False)
    chrome_options.add_argument(
        "user-agent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/115.0.0.0 Safari/537.36"
    )
    
    print("Initializing Chrome WebDriver...")
    driver = None
    
    try:
        driver = webdriver.Chrome(options=chrome_options)
        print("Chrome WebDriver initialized successfully")
        
        # Navigate to the Cisco Security Advisories page
        url = "https://sec.cloudapps.cisco.com/security/center/publicationListing.x?product=Cisco&sort=-day_sir#~Vulnerabilities"
        driver.get(url)
        
        # Add debugging information
        print(f"Page title: {driver.title}")
        print(f"Current URL: {driver.current_url}")
        
        # Check if we're being redirected to a login page
        if "login" in driver.current_url.lower():
            print("WARNING: Redirected to login page")
        
        # Wait for the table to load with increased timeout
        print("Waiting for table to load...")
        try:
            WebDriverWait(driver, 30).until(  # Increased timeout to 30 seconds
                EC.presence_of_element_located((By.CLASS_NAME, "advisoryAlertTable"))
            )
            print("Table loaded successfully")
        except Exception as e:
            print(f"ERROR: Table load timeout - {e}")
            print("Page source excerpt:", driver.page_source[:1000])  # Print part of page for debugging
            raise Exception("Could not load Cisco advisories table")
        
        # Get all advisories
        advisories = []
        page = 1
        
        while True:
            # Parse the current page
            soup = BeautifulSoup(driver.page_source, 'html.parser')
            table = soup.find('table', class_='advisoryAlertTable')
            
            # Extract advisory information from each row
            for row in table.find_all('tr', class_='rowRepeat'):
                try:
                    advisory_data = {}
                    
                    # Get advisory title and link
                    title_cell = row.find('span', class_='advListItem')
                    if title_cell:
                        link = title_cell.find('a')
                        advisory_data['title'] = link.text.strip()
                        advisory_data['url'] = link['href']
                    
                    # Get impact/severity
                    impact_cell = row.find('td', class_='impactTD')
                    if impact_cell:
                        advisory_data['severity'] = impact_cell.text.strip()
                    
                    # Get CVE and fetch its details
                    cve_cells = row.find_all('span', class_='ng-binding')
                    for cell in cve_cells:
                        if cell and 'CVE-' in cell.text:
                            cve_id = cell.text.strip()
                            advisory_data['cve'] = cve_id
                            # Fetch and add CVE details
                            cve_details = fetch_cve_details(cve_id)
                            if cve_details:
                                advisory_data.update(cve_details)
                            break
                    
                    # Get last updated date
                    date_cells = row.find_all('td')
                    for cell in date_cells:
                        span = cell.find('span', class_='ng-binding')
                        if span and any(month in span.text for month in ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']):
                            advisory_data['last_updated'] = span.text.strip()
                            break
                    
                    # Get version
                    version_cell = row.find('td', width='10%').find('span', class_='ng-binding')
                    if version_cell:
                        advisory_data['version'] = version_cell.text.strip()
                    
                    # Get publication ID and summary from expanded details
                    details = row.find('div', class_='colsChildWrap')
                    if details:
                        pub_id = details.find('span', string='Publication ID:')
                        if pub_id:
                            advisory_data['publication_id'] = pub_id.find_next('span').text.strip()
                        
                        summary = details.find('span', string='Summary:')
                        if summary:
                            advisory_data['summary'] = summary.find_next('span').text.strip().split('Read More...')[0]
                    
                    advisories.append(advisory_data)
                    
                    # Debug: Print advisory information as it's scraped
                    print(f"\n--- Scraped Advisory ---")
                    print(f"Title: {advisory_data.get('title', 'N/A')}")
                    print(f"CVE: {advisory_data.get('cve', 'N/A')}")
                    print(f"Severity: {advisory_data.get('severity', 'N/A')}")
                    print(f"Last Updated: {advisory_data.get('last_updated', 'N/A')}")
                    print(f"-------------------------")
                    
                except Exception as e:
                    print(f"Error processing row: {e}")
                    continue
            
            # Debug: Print current page information
            print(f"\nCompleted scraping page {page} - Found {len(advisories)} advisories so far")
            
            # Check if there's a next page
            next_button = driver.find_element(By.CLASS_NAME, 'nextPage')
            if 'disabled' in next_button.get_attribute('class'):
                break

            # Wait for button to be clickable and scroll into view
            try:
                driver.execute_script("arguments[0].scrollIntoView({block: 'center'});", next_button)
                WebDriverWait(driver, 5).until(EC.element_to_be_clickable((By.CLASS_NAME, 'nextPage')))
                if next_button.is_displayed() and next_button.is_enabled():
                    next_button.click()
                    print(f"Clicked next button for page {page + 1}")
                    time.sleep(5)  # Increased wait time for page to load
                    # Wait for page to reload
                    WebDriverWait(driver, 15).until(
                        EC.presence_of_element_located((By.CLASS_NAME, "advisoryAlertTable"))
                    )
                    page += 1
                else:
                    print("Next button not interactable, stopping pagination.")
                    break
            except Exception as e:
                print(f"Next button not interactable: {e}")
                break
            
            # Optional: limit pages for testing
            if page > 2:  # Remove this if you want all pages
                break
    
    except Exception as e:
        print(f"Error during scraping: {e}")
        # Print more detailed error information
        import traceback
        print(f"Detailed error traceback: {traceback.format_exc()}")
        return []
    finally:
        # Clean up
        if driver:
            try:
                driver.quit()
                print("Chrome WebDriver closed successfully")
            except Exception as e:
                print(f"Error closing WebDriver: {e}")

        import shutil
        if os.path.exists(temp_dir):
            shutil.rmtree(temp_dir, ignore_errors=True)
            print(f"Cleaned up temporary directory: {temp_dir}")
    
    # Debug: Display summary of all scraped advisories
    print("\n===== SCRAPING SUMMARY =====")
    print(f"Total advisories scraped: {len(advisories)}")
    if advisories:
        print("\nTop 5 most recent advisories:")
        for i, adv in enumerate(advisories[:5], 1):
            print(f"{i}. {adv.get('title', 'N/A')} - CVE: {adv.get('cve', 'N/A')} - Last Updated: {adv.get('last_updated', 'N/A')}")
    print("============================\n")
    
    return advisories

if __name__ == "__main__":
    scrape_cisco_advisories()
