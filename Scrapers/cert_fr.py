import requests
from bs4 import BeautifulSoup
import pandas as pd
from datetime import datetime
import time
import csv

def scrape_cert_fr_alerts():
    alerts = []
    page = 1
    base_url = "https://www.cert.ssi.gouv.fr"
    
    while True:
        try:
            print(f"Scraping page {page}...")
            url = f"{base_url}/avis/page/{page}/"
            
            # Add headers to mimic a browser
            headers = {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
            }
            
            response = requests.get(url, headers=headers)
            response.raise_for_status()  # Raise an exception for bad status codes
            
            soup = BeautifulSoup(response.content, 'html.parser')
            
            # Find the main container with alerts
            cards_div = soup.find('div', class_='cards')
            if not cards_div:
                print(f"No cards div found on page {page}. Stopping...")
                break
                
            items_section = cards_div.find('section', class_='items-expanded')
            if not items_section:
                print(f"No items section found on page {page}. Stopping...")
                break
                
            # Find all alert articles
            alert_articles = items_section.find_all('article', class_='item cert-avis open')
            
            if not alert_articles:
                print(f"No more alerts found on page {page}. Stopping...")
                break
                
            for article in alert_articles:
                try:
                    alert_data = {}
                    
                    # Get header section
                    header_section = article.find('section', class_='item-header')
                    if not header_section:
                        continue
                        
                    # Get title and URL from item-title div
                    title_div = header_section.find('div', class_='item-title')
                    if title_div and title_div.find('h3'):
                        title_element = title_div.find('h3').find('a')
                        if title_element:
                            alert_data['title'] = title_element.text.strip()
                            alert_data['url'] = base_url + title_element['href']
                    
                    # Get metadata from item-meta div
                    meta_div = header_section.find('div', class_='item-meta')
                    if meta_div:
                        # Get reference number
                        ref_element = meta_div.find('span', class_='item-ref')
                        if ref_element:
                            alert_data['reference'] = ref_element.text.strip()
                        
                        # Get publication date
                        date_element = meta_div.find('span', class_='item-date')
                    if date_element:
                        date_text = date_element.text.strip()
                        # Extract date from "Publié le XX XXX XXXX"
                        date_str = date_text.replace('Publié le ', '')
                        alert_data['publication_date'] = date_str
                    
                    # Get description
                    description_element = article.find('section', class_='item-excerpt')
                    if description_element:
                        # Join all paragraphs and clean the text
                        paragraphs = [p.text.strip() for p in description_element.find_all('p') if p.text.strip()]
                        alert_data['description'] = ' '.join(paragraphs)
                    
                    # Get additional details from the alert page
                    if alert_data.get('url'):
                        try:
                            alert_response = requests.get(alert_data['url'], headers=headers)
                            alert_soup = BeautifulSoup(alert_response.content, 'html.parser')
                            
                            # Extract systems affected if available
                            systems_heading = alert_soup.find('h2', string='Systèmes affectés')
                            if systems_heading:
                                systems_list = systems_heading.find_next('ul')
                                if systems_list:
                                    systems = [sys.text.strip() for sys in systems_list.find_all('li')]
                                    alert_data['affected_systems'] = ', '.join(systems)
                            
                            # Extract CVEs from documentation section
                            doc_heading = alert_soup.find('h2', string='Documentation')
                            if doc_heading:
                                doc_list = doc_heading.find_next('ul')
                                if doc_list:
                                    cves = set()  # Using set to avoid duplicates
                                    for li in doc_list.find_all('li'):
                                        text = li.text.strip()
                                        # Look for CVE references
                                        if 'CVE-' in text:
                                            # Extract CVE ID using the standard format
                                            if text.startswith('Référence CVE '):
                                                cve = text.split(' ')[2]  # Get the CVE ID
                                                if cve.startswith('CVE-') and len(cve) > 8:  # Basic validation
                                                    cves.add(cve)
                                    if cves:
                                        alert_data['cve_ids'] = sorted(list(cves))  # Convert set to sorted list
                            
                            # No need for risk information anymore as we're focusing on documentation
                            
                            time.sleep(1)  # Be nice to the server
                        except Exception as e:
                            print(f"Error fetching details for {alert_data.get('reference')}: {str(e)}")
                    
                    alerts.append(alert_data)
                    
                except Exception as e:
                    print(f"Error processing alert: {str(e)}")
                    continue
            
            print(f"Processed {len(alert_articles)} alerts from page {page}")
            page += 1
            time.sleep(2)  # Be nice to the server between pages
            if page > 2:  # Limit to 10 pages for testing
                break
            
        except Exception as e:
            print(f"Error processing page {page}: {str(e)}")
            break
    
    # Check pagination
    if alerts:
        # Look for pagination information
        pagination = soup.find('ul', class_='page-numbers')
        if pagination:
            last_page = None
            for page_link in pagination.find_all('a', class_='page-numbers'):
                try:
                    page_num = int(page_link.text)
                    if last_page is None or page_num > last_page:
                        last_page = page_num
                except ValueError:
                    continue
            if last_page:
                print(f"Total number of pages found: {last_page}")
    
    return alerts

def save_alerts_to_csv(alerts, filename="cert_fr_alerts.csv"):
    """Save scraped alerts to a CSV file"""
    if not alerts:
        print("No alerts to save.")
        return
    
    # Define columns based on available keys in alerts
    fieldnames = set()
    for alert in alerts:
        fieldnames.update(alert.keys())
    
    fieldnames = sorted(list(fieldnames))
    
    try:
        with open(filename, 'w', newline='', encoding='utf-8') as csvfile:
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            writer.writeheader()
            for alert in alerts:
                # Handle lists like CVE IDs
                for key, value in alert.items():
                    if isinstance(value, list):
                        alert[key] = ', '.join(value)
                writer.writerow(alert)
        print(f"Successfully saved {len(alerts)} alerts to {filename}")
    except Exception as e:
        print(f"Error saving alerts to CSV: {str(e)}")

if __name__ == "__main__":
    print("Starting CERT-FR alerts scraper...")
    alerts = scrape_cert_fr_alerts()
    if alerts:
        print(f"Scraped {len(alerts)} alerts successfully.")
        save_alerts_to_csv(alerts)
    else:
        print("No alerts were scraped.")
