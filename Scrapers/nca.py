import time
from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
import pandas as pd
from datetime import datetime
import re
import os
import tempfile
import random
import string

def find_cves_in_url(driver, url):
    """
    Extract CVEs from a given URL using selenium (similar to cve_finder.py)
    """
    if not url or not url.startswith('http'):
        return []
    
    try:
        print(f"Extracting CVEs from: {url}")
        driver.get(url)
        
        # Wait for JavaScript to load
        time.sleep(2)
        
        # Get the fully rendered page source
        page_source = driver.page_source
        
        # Regex pattern for CVE-YYYY-XXXXXXX (YYYY=4 digits, XXXXXXX=1 or more digits)
        pattern = r'CVE-\d{4}-\d+'
        matches = re.findall(pattern, page_source, re.IGNORECASE)
        
        # Return unique matches
        unique_cves = sorted(set(matches))
        if unique_cves:
            print(f"Found {len(unique_cves)} CVEs: {unique_cves}")
        else:
            print("No CVEs found")
        
        return unique_cves
        
    except Exception as e:
        print(f"Error extracting CVEs from {url}: {e}")
        return []

def extract_alert_description(driver, alert_url):
    """
    Extract alert description and best practice URLs from the detail page
    """
    try:
        print(f"Accessing alert detail page for description: {alert_url}")
        driver.get(alert_url)
        
        # Wait for page to load
        time.sleep(3)
        
        description = ''
        best_practice_urls = []
        
        # Method 1: Try to find description in div.html-content p
        try:
            WebDriverWait(driver, 5).until(
                EC.presence_of_element_located((By.CSS_SELECTOR, "div.html-content p"))
            )
            description_elem = driver.find_element(By.CSS_SELECTOR, "div.html-content p")
            description = description_elem.text.strip()
            print(f"Found description in html-content: {description[:100]}..." if len(description) > 100 else f"Found description in html-content: {description}")
        except:
            print("Description not found in div.html-content p")
        
        # Method 2: Try to find description in div.ant-descriptions-view
        if not description:
            try:
                WebDriverWait(driver, 5).until(
                    EC.presence_of_element_located((By.CSS_SELECTOR, "div.ant-descriptions-view"))
                )
                description_elem = driver.find_element(By.CSS_SELECTOR, "div.ant-descriptions-view")
                description = description_elem.text.strip()
                print(f"Found description in ant-descriptions-view: {description[:100]}..." if len(description) > 100 else f"Found description in ant-descriptions-view: {description}")
            except:
                print("Description not found in div.ant-descriptions-view")
        
        # Method 3: Try to find description in p with text-align style
        if not description:
            try:
                WebDriverWait(driver, 5).until(
                    EC.presence_of_element_located((By.CSS_SELECTOR, "p[style*='text-align: left']"))
                )
                description_elem = driver.find_element(By.CSS_SELECTOR, "p[style*='text-align: left']")
                description = description_elem.text.strip()
                print(f"Found description in styled p: {description[:100]}..." if len(description) > 100 else f"Found description in styled p: {description}")
            except:
                print("Description not found in p[style*='text-align: left']")
        
        # Extract Best Practice URLs
        try:
            # Look for "Best Practice And Recommendations" section
            best_practice_section = None
            
            # Method 1: Look for the section with the specific header
            try:
                best_practice_header = driver.find_element(By.XPATH, "//p[contains(text(), 'Best Practice And Recommendations')]")
                best_practice_section = best_practice_header.find_element(By.XPATH, "./following-sibling::div[@class='html-content']")
            except:
                # Method 2: Look for html-content div that contains best practice URLs
                try:
                    html_content_divs = driver.find_elements(By.CSS_SELECTOR, "div.html-content")
                    for div in html_content_divs:
                        if "CERT team encourages" in div.text or "security advisory" in div.text.lower():
                            best_practice_section = div
                            break
                except:
                    pass
            
            if best_practice_section:
                # Extract all URLs from the best practice section
                url_elements = best_practice_section.find_elements(By.CSS_SELECTOR, "a[href]")
                for url_elem in url_elements:
                    url = url_elem.get_attribute("href")
                    if url and url.startswith("http"):
                        best_practice_urls.append(url)
                
                if best_practice_urls:
                    print(f"Found {len(best_practice_urls)} best practice URLs: {best_practice_urls}")
                else:
                    print("No best practice URLs found in the section")
            else:
                print("Best Practice And Recommendations section not found")
                
        except Exception as e:
            print(f"Error extracting best practice URLs: {e}")
        
        if not description:
            print("Could not extract description from any expected location")
        
        return description, best_practice_urls
        
    except Exception as e:
        print(f"Error extracting data from {alert_url}: {e}")
        return '', []

def scrape_nca_alerts():
    # Generate a guaranteed unique Chrome profile folder
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    rand_suffix = ''.join(random.choices(string.ascii_lowercase + string.digits, k=6))
    temp_dir = os.path.join(tempfile.gettempdir(), f"chrome_profile_{timestamp}_{rand_suffix}")

    chrome_options = webdriver.ChromeOptions()
    chrome_options.add_argument("--headless=new")
    chrome_options.add_argument("--disable-gpu")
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
    chrome_options.add_argument("--disable-web-security")
    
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

        url = "https://nca.gov.sa/en/cert/"
        print(f"Navigating to {url}...")
        driver.get(url)

        # Wait until alerts are present
        WebDriverWait(driver, 20).until(
            EC.presence_of_all_elements_located((By.CSS_SELECTOR, "div[class*='hover:shadow-xl']"))
        )

        time.sleep(2)
        alerts = []
        page = 1

        # STEP 1: Scrape all alerts from pages 1 and 2
        print("=== STEP 1: Scraping all alerts from pages 1 and 2 ===")
        
        while True:
            print(f"Processing page {page}...")

            # Get all alert containers as Selenium elements
            selenium_containers = driver.find_elements(By.CSS_SELECTOR, "div[class*='hover:shadow-xl']")

            if not selenium_containers:
                print("No alerts found on this page.")
                break

            for container_elem in selenium_containers:
                alert_data = {}

                # Title
                try:
                    title_elem = container_elem.find_element(By.CSS_SELECTOR, "p.line-clamp-2")
                    alert_data['title'] = title_elem.text.strip()
                except:
                    alert_data['title'] = ''

                # Warning number → create CVE
                try:
                    warning_elem = container_elem.find_element(
                        By.CSS_SELECTOR, "span.text-lg.text-neutral-8.ps-2.font-semibold"
                    )
                    warning_num = warning_elem.text.strip()
                    alert_data['warning_number'] = warning_num
                    alert_data['CVE'] = f"CVE-{warning_num}"
                except:
                    alert_data['warning_number'] = ''
                    alert_data['CVE'] = ''

                # Severity
                try:
                    severity_elem = container_elem.find_element(By.CSS_SELECTOR, "div[data-testid^='tag-']")
                    alert_data['severity'] = severity_elem.text.strip()
                except:
                    alert_data['severity'] = ''

                # Date
                try:
                    date_elem = container_elem.find_element(
                        By.CSS_SELECTOR,
                        "span.text-base.text-neutral-8.leading-6.block.font-semibold.mt-2"
                    )
                    alert_data['date'] = date_elem.text.strip()
                except:
                    alert_data['date'] = ''

                # URL (get href directly from Selenium)
                alert_url = ''
                try:
                    # Try to find the parent <a> tag (most reliable method based on previous testing)
                    try:
                        parent_link = container_elem.find_element(By.XPATH, "./ancestor::a[1]")
                        parent_href = parent_link.get_attribute("href")
                        alert_url = parent_href if parent_href else ''
                        print(f"Found URL for {alert_data.get('title', 'Unknown')}: {alert_url}")
                    except:
                        print(f"No URL found for alert: {alert_data.get('title', 'Unknown')}")
                        alert_url = ''
                    
                except Exception as e:
                    print(f"Exception while finding URL: {e}")
                    alert_url = ''

                alert_data['url'] = alert_url
                alert_data['description'] = ''  # Initialize empty, will be filled in step 2
                alert_data['best_practice_urls'] = ''  # Initialize empty, will be filled in step 2
                alert_data['related_cves'] = ''  # Initialize empty, will be filled in step 3
                
                alerts.append(alert_data)
                print(f"Alert collected: {alert_data['CVE']} - {alert_data['title']}")

            # Only process first 2 pages
            if page >= 2:
                print("Reached 2 pages limit, stopping...")
                break

            # Go to next page
            try:
                page_links = driver.find_elements(By.CSS_SELECTOR, "nav[aria-label='pagination'] ul li a")
                next_page = None
                for link in page_links:
                    if link.text.strip() == str(page + 1):
                        next_page = link
                        break

                if next_page and next_page.is_displayed():
                    driver.execute_script("arguments[0].scrollIntoView({block: 'center'});", next_page)
                    time.sleep(1)
                    driver.execute_script("arguments[0].click();", next_page)
                    time.sleep(3)
                    page += 1
                else:
                    break
            except:
                break

        # STEP 2: Now fetch descriptions for all collected alerts
        print(f"\n=== STEP 2: Fetching descriptions for {len(alerts)} alerts ===")
        
        for i, alert in enumerate(alerts):
            if alert['url']:
                print(f"Processing alert {i+1}/{len(alerts)}: {alert['CVE']}")
                description, best_practice_urls = extract_alert_description(driver, alert['url'])
                alert['description'] = description
                alert['best_practice_urls'] = '; '.join(best_practice_urls) if best_practice_urls else ''
            else:
                print(f"Skipping alert {i+1}/{len(alerts)} (no URL): {alert['CVE']}")
                alert['description'] = ''
                alert['best_practice_urls'] = ''

        # STEP 3: Extract CVEs from best practice URLs
        print(f"\n=== STEP 3: Extracting CVEs from best practice URLs ===")
        
        for i, alert in enumerate(alerts):
            related_cves = set()  # Use set to automatically handle duplicates
            if alert.get('best_practice_urls', ''):
                print(f"Processing CVEs for alert {i+1}/{len(alerts)}: {alert['CVE']}")
                urls = [url.strip() for url in alert['best_practice_urls'].split(';') if url.strip()]
                
                for url in urls:
                    cves_found = find_cves_in_url(driver, url)
                    related_cves.update(cves_found)  # Use update() to add to set
                
                # Convert set to sorted list for consistent output
                related_cves = sorted(list(related_cves))
            else:
                related_cves = []
            
            alert['related_cves'] = '; '.join(related_cves) if related_cves else ''
            if related_cves:
                print(f"Found {len(related_cves)} unique related CVEs for {alert['CVE']}: {related_cves}")

    except Exception as e:
        print(f"Error during scraping: {e}")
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

    return alerts


if __name__ == "__main__":
    scrape_nca_alerts()
