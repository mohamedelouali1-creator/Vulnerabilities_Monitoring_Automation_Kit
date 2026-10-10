import sys
import os
from PySide6.QtWidgets import (QApplication,QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame, QScrollArea, 
                             QPushButton, QLineEdit, QCheckBox, QGridLayout, QSizePolicy, QComboBox)
from PySide6.QtCore import Qt, QThread, Signal, QTimer
from PySide6.QtGui import QFont, QBrush, QColor, QCursor

# Add the parent directory to sys.path
sys.path.append(os.path.join(os.path.dirname(__file__), '..', '..'))

from Data_base.models import DatabaseSetup
from datetime import datetime, timedelta

class CVEAlertCard(QFrame):
    """Modern card widget for displaying CVE/Alert information"""
    
    clicked = Signal(str, str, str)  # source, identifier, date
    
    def __init__(self, data, parent=None):
        super().__init__(parent)
        self.data = data
        self.source = data['source']
        # Handle identifier for different sources
        if self.source in ['CERT-FR', 'NCA']:
            self.identifier = data.get('title', data.get('cve', ''))
        else:
            self.identifier = data.get('cve', data.get('title', ''))
        self.date = data['date']
        self.setup_card()
        
    def setup_card(self):
        """Setup the card UI"""
        self.setFixedHeight(200)
        self.setStyleSheet("""
            QFrame {
                background: white;
                border-radius: 14px;
                border: 1px solid #e4dff5;
                padding: 8px;
            }
            QFrame:hover {
                border: 1px solid #7e4cc9;
                background: #faf8ff;
            }
        """)
        self.setCursor(QCursor(Qt.PointingHandCursor))
        
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 10, 14, 10)
        layout.setSpacing(8)
        
        # --- Header (source + date) ---
        header_layout = QHBoxLayout()
        
        # Handle multiple sources for merged cards
        sources = self.data.get('sources', [self.data['source']])
        if len(sources) > 1:
            # Show combined sources by name instead of count
            source_text = ' + '.join(sources)
            source_tooltip = f"Merged from {len(sources)} sources: {', '.join(sources)}"
        else:
            source_text = self.data['source']
            source_tooltip = source_text
        
        source_label = QLabel(source_text)
        source_label.setToolTip(source_tooltip)
        source_label.setStyleSheet(self.get_source_style(self.data['source'], len(sources) > 1))
        source_label.setAlignment(Qt.AlignCenter)
        source_label.setFixedHeight(26)
        header_layout.addWidget(source_label)
        
        header_layout.addStretch()
        
        date_label = QLabel(self.data['date'])
        date_label.setStyleSheet("""
            QLabel {
                color: #666;
                font-size: 11px;
                padding: 3px 6px;
                border-radius: 6px;
                background-color: #f3f0fa;
            }
        """)
        header_layout.addWidget(date_label)
        
        layout.addLayout(header_layout)
        
        # --- Main title ---
        if self.data['source'] in ['CERT-FR', 'NCA'] or 'CERT-FR' in str(self.data.get('sources', [])) or 'NCA' in str(self.data.get('sources', [])):
            main_text = self.data.get('title', self.data.get('cve', 'N/A'))
            # If title is empty or None, fallback to CVE
            if not main_text or main_text.strip() == '':
                main_text = self.data.get('cve', 'N/A')
        else:
            main_text = self.data.get('cve', 'N/A')
        
        main_label = QLabel(main_text[:60] + '...' if len(main_text) > 60 else main_text)
        main_label.setStyleSheet("""
            QLabel {
                color: #4a1f7d;
                font-size: 15px;
                font-weight: bold;
            }
        """)
        main_label.setWordWrap(True)
        layout.addWidget(main_label)
        
        # --- Footer (severity + score) ---
        footer_layout = QHBoxLayout()
        
        severity = self.data.get('severity', 'N/A')
        if severity and severity != 'N/A':
            severity_label = QLabel(severity)
            severity_label.setStyleSheet(self.get_severity_style(severity))
            severity_label.setAlignment(Qt.AlignCenter)
            severity_label.setFixedHeight(22)
            footer_layout.addWidget(severity_label)
        
        footer_layout.addStretch()
        
        score = self.data.get('score', '')
        if score and str(score).strip() != '':
            score_label = QLabel(f"CVSS: {score}")
            score_label.setStyleSheet("""
                QLabel {
                    color: #555;
                    font-size: 11px;
                    padding: 3px 6px;
                    background-color: #f3f0fa;
                    border-radius: 6px;
                }
            """)
            footer_layout.addWidget(score_label)
        
        layout.addLayout(footer_layout)
        
        # --- Description ---
        description = self.data.get('description', '')
        if description:
            desc_label = QLabel(description[:85] + '...' if len(description) > 85 else description)
            desc_label.setStyleSheet("""
                QLabel {
                    color: #777;
                    font-size: 11px;
                }
            """)
            desc_label.setWordWrap(True)
            layout.addWidget(desc_label)
    
    def get_source_style(self, source, is_merged=False):
        """Get styling for source badge"""
        if is_merged:
            # Special styling for merged cards
            return """
                QLabel {
                    background: qlineargradient(x1: 0, y1: 0, x2: 1, y2: 0,
                        stop: 0 #61269f, stop: 0.5 #7d3cbc, stop: 1 #9952d1);
                    color: white;
                    font-size: 12px;
                    font-weight: bold;
                    border-radius: 13px;
                    padding: 4px 10px;
                    border: 2px solid #4a1f7d;
                }
            """
        else:
            colors = {
                'NIST': '#61269f',
                'eSanté': '#7d3cbc',
                'Cisco': '#9952d1',
                'GitHub': '#4a1f7d',
                'CERT-FR': '#8a4fbf',
                'NCA': '#b366d9'
            }
            color = colors.get(source.split(' + ')[0], '#61269f')  # Get first source color for combined sources
            return f"""
                QLabel {{
                    background-color: {color};
                    color: white;
                    font-size: 12px;
                    font-weight: bold;
                    border-radius: 13px;
                    padding: 4px 10px;
                }}
            """
    
    def get_severity_style(self, severity):
        """Get styling for severity badge"""
        severity_upper = severity.upper()
        if severity_upper == 'CRITICAL':
            bg_color = '#d92e2e'
        elif severity_upper == 'HIGH':
            bg_color = '#ff6b35'
        elif severity_upper in ['MEDIUM', 'MODERATE']:
            bg_color = '#f4a100'
        elif severity_upper == 'LOW':
            bg_color = '#9acd32'
        else:
            bg_color = '#d3d3d3'
        
        return f"""
            QLabel {{
                background-color: {bg_color};
                color: white;
                font-size: 11px;
                font-weight: bold;
                border-radius: 11px;
                padding: 3px 10px;
            }}
        """
    
    def mousePressEvent(self, event):
        """Emit click signal"""
        if event.button() == Qt.LeftButton:
            self.clicked.emit(self.source, self.identifier, self.date)
        super().mousePressEvent(event)

class RecentDataFetcher(QThread):
    """Thread to fetch recent CVE data from database"""
    data_ready = Signal(list)
    
    def __init__(self):
        super().__init__()
        self.search_text = ""
        self.time_filter = "Last 30 days"
        self.source_filters = {
            'NIST': True,
            'eSanté': True,
            'Cisco': True,
            'GitHub': True,
            'CERT-FR': True,
            'NCA': True
        }
        
    def set_filters(self, search_text, time_filter, source_filters):
        self.search_text = search_text
        self.time_filter = time_filter
        self.source_filters = source_filters
    
    def get_time_condition(self):
        """Get the appropriate time condition based on selected filter"""
        if self.time_filter == "Today":
            return "DATE(published_date) = CURDATE()", "DATE(date) = CURDATE()", "DATE(last_updated) = CURDATE()", "DATE(lastModified) = CURDATE()", "DATE(publish_date) = CURDATE()", "date = CURDATE()"
        elif self.time_filter == "Last 48h":
            return ("published_date >= DATE_SUB(NOW(), INTERVAL 2 DAY)", 
                   "date >= DATE_SUB(NOW(), INTERVAL 2 DAY)", 
                   "last_updated >= DATE_SUB(NOW(), INTERVAL 2 DAY)", 
                   "lastModified >= DATE_SUB(NOW(), INTERVAL 2 DAY)", 
                   "publish_date >= DATE_SUB(NOW(), INTERVAL 2 DAY)", 
                   "date >= DATE_SUB(CURDATE(), INTERVAL 2 DAY)")
        elif self.time_filter == "Last 72h":
            return ("published_date >= DATE_SUB(NOW(), INTERVAL 3 DAY)", 
                   "date >= DATE_SUB(NOW(), INTERVAL 3 DAY)", 
                   "last_updated >= DATE_SUB(NOW(), INTERVAL 3 DAY)", 
                   "lastModified >= DATE_SUB(NOW(), INTERVAL 3 DAY)", 
                   "publish_date >= DATE_SUB(NOW(), INTERVAL 3 DAY)", 
                   "date >= DATE_SUB(CURDATE(), INTERVAL 3 DAY)")
        else:  # Last 30 days (default)
            return ("published_date >= DATE_SUB(NOW(), INTERVAL 30 DAY)", 
                   "date >= DATE_SUB(NOW(), INTERVAL 30 DAY)", 
                   "last_updated >= DATE_SUB(NOW(), INTERVAL 30 DAY)", 
                   "lastModified >= DATE_SUB(NOW(), INTERVAL 30 DAY)", 
                   "publish_date >= DATE_SUB(NOW(), INTERVAL 30 DAY)", 
                   "date >= DATE_SUB(CURDATE(), INTERVAL 30 DAY)")
    
    def run(self):
        """Fetch recent CVE data from all sources"""
        try:
            db_setup = DatabaseSetup()
            if db_setup.create_connection(database='dxc_db'):
                cursor = db_setup.connection.cursor()
                
                recent_data = []
                
                # Get time conditions for each source
                nist_time, esante_time, cisco_time, github_time, certfr_time, nca_time = self.get_time_condition()
                
                # NIST CVEs
                if self.source_filters.get('NIST', True):
                    try:
                        query = f"""
                            SELECT 'NIST' as source, cve_id as cve, description, 
                                   published_date as date, base_score, severity, vendors, products
                            FROM nist_cve 
                            WHERE {nist_time}
                        """
                        params = []
                        
                        if self.search_text:
                            query += " AND (cve_id LIKE %s OR description LIKE %s)"
                            search_param = f"%{self.search_text}%"
                            params.extend([search_param, search_param])
                        
                        query += " ORDER BY published_date DESC LIMIT 100"
                        cursor.execute(query, params)
                        results = cursor.fetchall()
                        
                        for row in results:
                            # Derive severity from CVSS if not present
                            severity = row[5] or ''
                            score = row[4]
                            if not severity and score:
                                try:
                                    score_float = float(score)
                                    if score_float >= 9.0:
                                        severity = 'CRITICAL'
                                    elif score_float >= 7.0:
                                        severity = 'HIGH'
                                    elif score_float >= 4.0:
                                        severity = 'MEDIUM'
                                    elif score_float > 0.0:
                                        severity = 'LOW'
                                except (ValueError, TypeError):
                                    pass
                            
                            recent_data.append({
                                'source': row[0],
                                'cve': row[1] or '',
                                'description': row[2] or '',
                                'date': row[3].strftime('%Y-%m-%d') if row[3] else '',
                                'score': row[4] or '',
                                'severity': severity,
                                'vendors': row[6] or '',
                                'products': row[7] or ''
                            })
                    except Exception as e:
                        print(f"Error fetching NIST recent data: {e}")
                
                # eSanté CVEs
                if self.source_filters.get('eSanté', True):
                    try:
                        query = f"""
                            SELECT 'eSanté' as source, cve_id as cve, cve_details_description as description,
                                   date, cvss as score, cve_details_severity as severity, 
                                   cve_details_vendors as vendors, cve_details_products as products
                            FROM esante_cve 
                            WHERE {esante_time}
                        """
                        params = []
                        
                        if self.search_text:
                            query += " AND (cve_id LIKE %s OR cve_details_description LIKE %s)"
                            search_param = f"%{self.search_text}%"
                            params.extend([search_param, search_param])
                        
                        query += " ORDER BY date DESC LIMIT 100"
                        cursor.execute(query, params)
                        results = cursor.fetchall()
                        
                        for row in results:
                            # Derive severity from CVSS if not present
                            severity = row[5] or ''
                            score = row[4]
                            if not severity and score:
                                try:
                                    score_float = float(score)
                                    if score_float >= 9.0:
                                        severity = 'CRITICAL'
                                    elif score_float >= 7.0:
                                        severity = 'HIGH'
                                    elif score_float >= 4.0:
                                        severity = 'MEDIUM'
                                    elif score_float > 0.0:
                                        severity = 'LOW'
                                except (ValueError, TypeError):
                                    pass
                            
                            recent_data.append({
                                'source': row[0],
                                'cve': row[1] or '',
                                'description': row[2] or '',
                                'date': row[3].strftime('%Y-%m-%d') if row[3] else '',
                                'score': row[4] or '',
                                'severity': severity,
                                'vendors': row[6] or '',
                                'products': row[7] or ''
                            })
                    except Exception as e:
                        print(f"Error fetching eSanté recent data: {e}")
                
                # Cisco CVEs
                if self.source_filters.get('Cisco', True):
                    try:
                        query = f"""
                            SELECT 'Cisco' as source, cve, cve_details_description as description,
                                   last_updated as date, cve_details_base_score as score, 
                                   cve_details_severity as severity, cve_details_vendors as vendors, 
                                   cve_details_products as products
                            FROM cisco_cve 
                            WHERE {cisco_time}
                        """
                        params = []
                        
                        if self.search_text:
                            query += " AND (cve LIKE %s OR cve_details_description LIKE %s)"
                            search_param = f"%{self.search_text}%"
                            params.extend([search_param, search_param])
                        
                        query += " ORDER BY last_updated DESC LIMIT 100"
                        cursor.execute(query, params)
                        results = cursor.fetchall()
                        
                        for row in results:
                            # Derive severity from CVSS if not present
                            severity = row[5] or ''
                            score = row[4]
                            if not severity and score:
                                try:
                                    score_float = float(score)
                                    if score_float >= 9.0:
                                        severity = 'CRITICAL'
                                    elif score_float >= 7.0:
                                        severity = 'HIGH'
                                    elif score_float >= 4.0:
                                        severity = 'MEDIUM'
                                    elif score_float > 0.0:
                                        severity = 'LOW'
                                except (ValueError, TypeError):
                                    pass
                            
                            recent_data.append({
                                'source': row[0],
                                'cve': row[1] or '',
                                'description': row[2] or '',
                                'date': row[3].strftime('%Y-%m-%d') if row[3] else '',
                                'score': row[4] or '',
                                'severity': severity,
                                'vendors': row[6] or '',
                                'products': row[7] or ''
                            })
                    except Exception as e:
                        print(f"Error fetching Cisco recent data: {e}")
                
                # GitHub CVEs
                if self.source_filters.get('GitHub', True):
                    try:
                        query = f"""
                            SELECT 'GitHub' as source, ID as cve, description,
                                   lastModified as date, baseScore as score, '' as severity,
                                   clients as vendors, products
                            FROM github_cve 
                            WHERE {github_time}
                        """
                        params = []
                        
                        if self.search_text:
                            query += " AND (ID LIKE %s OR description LIKE %s)"
                            search_param = f"%{self.search_text}%"
                            params.extend([search_param, search_param])
                        
                        query += " ORDER BY lastModified DESC LIMIT 100"
                        cursor.execute(query, params)
                        results = cursor.fetchall()
                        
                        for row in results:
                            # Always derive severity from score for GitHub data since severity is empty
                            score = row[4]
                            severity = ''
                            if score:
                                try:
                                    score_float = float(score)
                                    if score_float >= 9.0:
                                        severity = 'CRITICAL'
                                    elif score_float >= 7.0:
                                        severity = 'HIGH'
                                    elif score_float >= 4.0:
                                        severity = 'MEDIUM'
                                    elif score_float > 0.0:
                                        severity = 'LOW'
                                except (ValueError, TypeError):
                                    pass
                            
                            recent_data.append({
                                'source': row[0],
                                'cve': row[1] or '',
                                'description': row[2] or '',
                                'date': row[3].strftime('%Y-%m-%d') if row[3] else '',
                                'score': row[4] or '',
                                'severity': severity,
                                'vendors': row[6] or '',
                                'products': row[7] or ''
                            })
                    except Exception as e:
                        print(f"Error fetching GitHub recent data: {e}")
                
                # CERT-FR Alerts
                if self.source_filters.get('CERT-FR', True):
                    try:
                        query = f"""
                            SELECT 'CERT-FR' as source, cve_ids as cve, resume as description,
                                   publish_date as date, base_score as score, '' as severity,
                                   vendors, products, title
                            FROM certfr_cve 
                            WHERE {certfr_time}
                        """
                        params = []
                        
                        if self.search_text:
                            query += " AND (title LIKE %s OR resume LIKE %s OR cve_ids LIKE %s)"
                            search_param = f"%{self.search_text}%"
                            params.extend([search_param, search_param, search_param])
                        
                        query += " ORDER BY publish_date DESC LIMIT 50"
                        cursor.execute(query, params)
                        results = cursor.fetchall()
                        
                        for row in results:
                            # For CERT-FR, derive severity from score if available
                            score = row[4] if row[4] else ''
                            severity = ''
                            if score:
                                try:
                                    score_float = float(score)
                                    if score_float >= 9.0:
                                        severity = 'CRITICAL'
                                    elif score_float >= 7.0:
                                        severity = 'HIGH'
                                    elif score_float >= 4.0:
                                        severity = 'MEDIUM'
                                    elif score_float > 0.0:
                                        severity = 'LOW'
                                except (ValueError, TypeError):
                                    pass
                            else:
                                severity = 'HIGH'  # Default for CERT-FR alerts without score
                            
                            recent_data.append({
                                'source': row[0],
                                'cve': row[1] or '',
                                'title': row[8] or '',
                                'description': row[2] or '',
                                'date': row[3].strftime('%Y-%m-%d') if row[3] else '',
                                'score': score,
                                'severity': severity,
                                'vendors': row[6] or '',
                                'products': row[7] or ''
                            })
                    except Exception as e:
                        print(f"Error fetching CERT-FR recent data: {e}")
                
                # NCA Alerts
                if self.source_filters.get('NCA', True):
                    try:
                        # Build query with proper date handling for DD/MM/YYYY format
                        query = """
                            SELECT 'NCA' as source, CVE as cve, description,
                                   date as date, '' as score, 
                                   severity, '' as vendors, '' as products, title
                            FROM nca_cve 
                            WHERE date IS NOT NULL AND date != ''
                        """
                        params = []
                        
                        # Add time filter - convert DD/MM/YYYY to DATE for comparison
                        if self.time_filter == "Today":
                            query += " AND STR_TO_DATE(date, '%d/%m/%Y') = CURDATE()"
                        elif self.time_filter == "Last 48h":
                            query += " AND STR_TO_DATE(date, '%d/%m/%Y') >= DATE_SUB(CURDATE(), INTERVAL 2 DAY)"
                        elif self.time_filter == "Last 72h":
                            query += " AND STR_TO_DATE(date, '%d/%m/%Y') >= DATE_SUB(CURDATE(), INTERVAL 3 DAY)"
                        else:  # Last 30 days (default)
                            query += " AND STR_TO_DATE(date, '%d/%m/%Y') >= DATE_SUB(CURDATE(), INTERVAL 30 DAY)"
                        
                        # Add search filter for NCA
                        if self.search_text:
                            query += " AND (title LIKE %s OR description LIKE %s OR CVE LIKE %s OR related_cves LIKE %s)"
                            search_param = f"%{self.search_text}%"
                            params.extend([search_param, search_param, search_param, search_param])
                        
                        query += " ORDER BY STR_TO_DATE(date, '%d/%m/%Y') DESC LIMIT 50"
                        
                        cursor.execute(query, params)
                        results = cursor.fetchall()
                        
                        for row in results:
                            # For NCA, severity is usually provided, but assign default score based on severity
                            severity = row[5] or ''
                            score = ''
                            if severity:
                                severity_upper = severity.upper()
                                if severity_upper == 'CRITICAL':
                                    score = '9.5 - 10'
                                elif severity_upper == 'HIGH':
                                    score = '8.0 - 8.9'
                                elif severity_upper == 'MEDIUM':
                                    score = '4.0 - 7.9'
                                elif severity_upper == 'LOW':
                                    score = '1.0 - 3.9'

                            # Ensure we have proper title and CVE data
                            cve_id = row[1] or ''
                            title = row[8] or ''
                            
                            # If no title but we have CVE, use CVE as identifier
                            if not title and cve_id:
                                display_title = cve_id
                            elif title:
                                display_title = title
                            else:
                                display_title = 'NCA Alert'
                            

                            # Parse date properly - convert DD/MM/YYYY to YYYY-MM-DD for display
                            date_str = row[3] if row[3] else ''
                            if date_str:
                                try:
                                    # Convert DD/MM/YYYY to YYYY-MM-DD
                                    from datetime import datetime
                                    date_obj = datetime.strptime(date_str, '%d/%m/%Y')
                                    date_str = date_obj.strftime('%Y-%m-%d')
                                except ValueError:
                                    # If parsing fails, keep original format
                                    pass
                            
                            recent_data.append({
                                'source': row[0],
                                'cve': cve_id,
                                'title': display_title,
                                'description': row[2] or '',
                                'date': date_str,
                                'score': score,
                                'severity': severity,
                                'vendors': row[6] or '',
                                'products': row[7] or ''
                            })
                            
                    except Exception as e:
                        print(f"Error fetching NCA recent data: {e}")
                        import traceback
                        traceback.print_exc()
                
                # Sort all recent data by date (most recent first)
                recent_data.sort(key=lambda x: x['date'], reverse=True)
                
                # Limit to top 200 most recent
                recent_data = recent_data[:200]
                
                cursor.close()
                db_setup.connection.close()
                
                self.data_ready.emit(recent_data)
                
        except Exception as e:
            print(f"Error fetching recent data: {e}")
            self.data_ready.emit([])

class RecentSection(QWidget):
    """Recent CVEs section showing latest vulnerabilities across all sources as cards"""
    
    # Signal to communicate with main dashboard for navigation
    navigate_to_source = Signal(str, str, str)  # source, identifier, date
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.data_fetcher = None
        self.cards_data = []
        self.setup_content()
        
        # Auto-refresh every 10 minutes for data
        self.refresh_timer = QTimer()
        self.refresh_timer.timeout.connect(self.load_recent_data)
        self.refresh_timer.start(600000)  # 10 minutes
        
        # Clock refresh timer - updates every second
        self.clock_timer = QTimer()
        self.clock_timer.timeout.connect(self.refresh_clock)
        self.clock_timer.start(1000)  # 1 second
        
        # Load data initially
        QTimer.singleShot(100, self.load_recent_data)

    def refresh_clock(self):
        """Update the clock display in the header"""
        current_time = datetime.now().strftime("%H:%M:%S")
        # Find the time label in the header and update it
        for widget in self.findChildren(QLabel):
            if hasattr(widget, 'objectName') and widget.objectName() == 'time_label':
                widget.setText(current_time)
                break

    def setup_content(self):
        """Setup recent CVEs content with cards"""
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(30, 20, 30, 20)
        main_layout.setSpacing(20)
        
        # Section header
        header_layout = QHBoxLayout()
        
        title_label = QLabel("Recent CVEs & Security Alerts")
        title_label.setStyleSheet("""
            QLabel {
                color: #61269f;
                font-size: 24px;
                font-weight: bold;
                background: transparent;
            }
        """)
        header_layout.addWidget(title_label)
        
        header_layout.addStretch()
        
        # Current time
        self.time_label = QLabel(datetime.now().strftime("%H:%M:%S"))
        self.time_label.setObjectName('time_label')  # Set object name for easy finding
        self.time_label.setStyleSheet("""
            QLabel {
                color: #666;
                font-size: 12px;
                background: transparent;
                padding: 5px 10px;
                border: 1px solid #e6d9f2;
                border-radius: 15px;
            }
        """)
        header_layout.addWidget(self.time_label)
        
        main_layout.addLayout(header_layout)
        
        # Description
        desc_label = QLabel("Latest CVEs and security alerts from the past 30 days across all monitored sources")
        desc_label.setStyleSheet("""
            QLabel {
                color: #666;
                font-size: 14px;
                background: transparent;
                margin-bottom: 10px;
            }
        """)
        main_layout.addWidget(desc_label)
        
        # Search and Filter Section
        self.create_search_filters(main_layout)
        
        # Cards container
        self.create_cards_container(main_layout)
        
    def create_search_filters(self, layout):
        """Create search bar and source filters"""
        filter_frame = QFrame()
        filter_frame.setStyleSheet("""
            QFrame {
                background-color: #f8f7fe;
                border: 1px solid #e6d9f2;
                border-radius: 8px;
                padding: 10px;
            }
        """)
        
        filter_layout = QVBoxLayout(filter_frame)
        filter_layout.setSpacing(10)
        
        # Search row
        search_layout = QHBoxLayout()
        
        # Search input
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Search CVEs and alerts by ID, title, or description...")
        self.search_input.setStyleSheet("""
            QLineEdit {
                padding: 8px 12px;
                border: 1px solid #9d7cb8;
                border-radius: 20px;
                font-size: 13px;
                background-color: #ffffff;
                min-width: 300px;
            }
            QLineEdit:focus {
                border-color: #61269f;
                background-color: #fefffe;
            }
        """)
        self.search_input.textChanged.connect(self.on_search_changed)
        search_layout.addWidget(self.search_input)
        
        # Search button
        search_btn = QPushButton("Search")
        search_btn.setStyleSheet("""
            QPushButton {
                background-color: #61269f;
                color: #ffffff;
                border: none;
                padding: 8px 20px;
                border-radius: 20px;
                font-weight: bold;
                font-size: 13px;
            }
            QPushButton:hover {
                background-color: #7d3cbc;
            }
            QPushButton:pressed {
                background-color: #4a1f7d;
            }
        """)
        search_btn.clicked.connect(self.load_recent_data)
        search_layout.addWidget(search_btn)
        
        search_layout.addStretch()
        filter_layout.addLayout(search_layout)
        
        # Filters row - now includes time filter
        filters_layout = QHBoxLayout()
        filters_layout.setSpacing(15)
        
        # Time filter
        time_layout = QHBoxLayout()
        time_layout.setSpacing(4)
        time_label = QLabel("Time:")
        time_label.setStyleSheet("""
            QLabel {
                color: #61269f;
                font-weight: bold;
                font-size: 13px;
            }
        """)
        
        # Time filter combo box
        self.time_combo = QComboBox()
        time_options = ["Today", "Last 48h", "Last 72h", "Last 30 days"]
        self.time_combo.addItems(time_options)
        self.time_combo.setCurrentText("Last 30 days")  # Default selection
        self.time_combo.setStyleSheet("""
            QComboBox {
                color: #333;
                font-size: 12px;
                spacing: 5px;
                padding: 5px 8px;
                border: 1px solid #9d7cb8;
                border-radius: 5px;
                background-color: #ffffff;
                min-width: 100px;
            }
            QComboBox:focus {
                border-color: #61269f;
                background-color: #fefffe;
            }
            QComboBox::drop-down {
                border: none;
            }
            QComboBox::down-arrow {
                image: none;
                border-left: 5px solid transparent;
                border-right: 5px solid transparent;
                border-top: 5px solid #61269f;
                margin-right: 5px;
            }
        """)
        self.time_combo.currentTextChanged.connect(self.on_time_filter_changed)
        
        time_layout.addWidget(time_label)
        time_layout.addWidget(self.time_combo)
        filters_layout.addLayout(time_layout)
        
        # Sources filter label
        sources_label = QLabel("Sources:")
        sources_label.setStyleSheet("""
            QLabel {
                color: #61269f;
                font-weight: bold;
                font-size: 13px;
            }
        """)
        filters_layout.addWidget(sources_label)
        
        # Create checkboxes for each source
        self.source_checkboxes = {}
        sources = ['NIST', 'eSanté', 'Cisco', 'GitHub', 'CERT-FR', 'NCA']
        
        for source in sources:
            checkbox = QCheckBox(source)
            checkbox.setChecked(True)  # All sources checked by default
            checkbox.setStyleSheet("""
                QCheckBox {
                    color: #333;
                    font-size: 12px;
                    spacing: 5px;
                }
                QCheckBox::indicator {
                    width: 16px;
                    height: 16px;
                    border-radius: 3px;
                    border: 2px solid #9d7cb8;
                }
                QCheckBox::indicator:checked {
                    background-color: #61269f;
                    border-color: #61269f;
                }
                QCheckBox::indicator:checked::after {
                    content: "✓";
                    color: white;
                    font-weight: bold;
                }
            """)
            checkbox.toggled.connect(self.on_source_filter_changed)
            self.source_checkboxes[source] = checkbox
            filters_layout.addWidget(checkbox)
        
        filters_layout.addStretch()
        filter_layout.addLayout(filters_layout)
        
        layout.addWidget(filter_frame)
    
    def create_cards_container(self, layout):
        """Create scrollable container for cards"""
        # Create scroll area
        scroll_area = QScrollArea()
        scroll_area.setWidgetResizable(True)
        scroll_area.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        scroll_area.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        scroll_area.setStyleSheet("""
            QScrollArea {
                border: none;
                background-color: transparent;
            }
            QScrollBar:vertical {
                background: #f1f3f4;
                width: 12px;
                border-radius: 6px;
                margin: 0;
            }
            QScrollBar::handle:vertical {
                background: qlineargradient(x1: 0, y1: 0, x2: 1, y2: 0,
                    stop: 0 #61269f, stop: 1 #7d3cbc);
                border-radius: 6px;
                min-height: 25px;
            }
        """)
        
        # Create widget to hold cards
        self.cards_widget = QWidget()
        self.cards_layout = QGridLayout(self.cards_widget)
        self.cards_layout.setSpacing(10)
        self.cards_layout.setContentsMargins(10, 10, 10, 10)
        
        # Set scroll area widget
        scroll_area.setWidget(self.cards_widget)
        layout.addWidget(scroll_area)
        
    def on_search_changed(self):
        """Handle search text changes with delay"""
        if hasattr(self, 'search_timer'):
            self.search_timer.stop()
        
        self.search_timer = QTimer()
        self.search_timer.setSingleShot(True)
        self.search_timer.timeout.connect(self.load_recent_data)
        self.search_timer.start(500)  # 500ms delay
    
    def on_source_filter_changed(self):
        """Handle source filter changes"""
        self.load_recent_data()
        
    def on_time_filter_changed(self):
        """Handle time filter changes"""
        self.load_recent_data()
        
    def load_recent_data(self):
        """Load recent CVE data"""
        if self.data_fetcher and self.data_fetcher.isRunning():
            return
        
        # Get source filters
        source_filters = {}
        for source, checkbox in self.source_checkboxes.items():
            source_filters[source] = checkbox.isChecked()
            
        self.data_fetcher = RecentDataFetcher()
        self.data_fetcher.set_filters(
            self.search_input.text(),
            self.time_combo.currentText(),
            source_filters
        )
        self.data_fetcher.data_ready.connect(self.populate_cards)
        self.data_fetcher.start()
        
    def merge_duplicate_cards(self, data):
        """Merge cards with same identifier (CVE ID or title) from different sources, regardless of date"""
        merged_data = {}
        
        for item in data:
            # Create a unique key based on identifier only (not including date)
            if item['source'] in ['CERT-FR', 'NCA']:
                # For CERT-FR and NCA, use title as primary identifier
                identifier = item.get('title', item.get('cve', ''))
            else:
                # For other sources, use CVE ID as primary identifier
                identifier = item.get('cve', item.get('title', ''))
            
            # Clean and normalize identifier for comparison
            identifier = identifier.strip() if identifier else ''
            
            # Skip items without proper identifier
            if not identifier:
                continue
            
            # Create unique key based on identifier only (removed date from key)
            key = identifier
            
            if key in merged_data:
                # Merge with existing item
                existing = merged_data[key]
                
                # Combine sources
                existing_sources = existing.get('sources', [existing['source']])
                if item['source'] not in existing_sources:
                    existing_sources.append(item['source'])
                
                merged_data[key]['sources'] = existing_sources
                merged_data[key]['source'] = ' + '.join(existing_sources)  # Display combined sources
                
                # For date, use the most recent one
                if item.get('date') and existing.get('date'):
                    try:
                        item_date = datetime.strptime(item['date'], '%Y-%m-%d')
                        existing_date = datetime.strptime(existing['date'], '%Y-%m-%d')
                        if item_date > existing_date:
                            merged_data[key]['date'] = item['date']
                    except ValueError:
                        # If date parsing fails, keep existing date
                        pass
                elif item.get('date') and not existing.get('date'):
                    merged_data[key]['date'] = item['date']
                
                # Merge other fields (prefer non-empty values)
                for field in ['description', 'score', 'severity', 'vendors', 'products']:
                    if not existing.get(field) and item.get(field):
                        merged_data[key][field] = item[field]
                    elif existing.get(field) and item.get(field) and existing[field] != item[field]:
                        # If both have different values, combine them
                        if field in ['vendors', 'products']:
                            # For vendors/products, combine unique values
                            existing_vals = set(existing[field].split('; ')) if existing[field] else set()
                            new_vals = set(item[field].split('; ')) if item[field] else set()
                            combined_vals = existing_vals.union(new_vals)
                            merged_data[key][field] = '; '.join(sorted(combined_vals))
                        elif field == 'description':
                            # For description, keep the longer one
                            if len(item[field]) > len(existing[field]):
                                merged_data[key][field] = item[field]
                        elif field in ['score', 'severity']:
                            # For score/severity, prefer the one with actual numeric score
                            if field == 'score' and item[field] and str(item[field]).replace('.', '').isdigit():
                                merged_data[key][field] = item[field]
                            elif field == 'severity' and item[field] and item[field].upper() in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
                                merged_data[key][field] = item[field]
                
                # Update title for merged cards
                if item['source'] in ['CERT-FR', 'NCA'] and item.get('title'):
                    if not merged_data[key].get('title'):
                        merged_data[key]['title'] = item['title']
                
            else:
                # Add new item
                new_item = item.copy()
                new_item['sources'] = [item['source']]
                merged_data[key] = new_item
        
        return list(merged_data.values())

    def populate_cards(self, data):
        """Populate the UI with CVE/Alert cards"""
        # Clear existing cards
        for i in reversed(range(self.cards_layout.count())):
            child = self.cards_layout.itemAt(i).widget()
            if child:
                child.setParent(None)
        
        # Merge duplicate cards before displaying
        merged_data = self.merge_duplicate_cards(data)
        self.cards_data = merged_data
        
        # Add cards in a grid layout (3 columns)
        row = 0
        col = 0
        max_cols = 3
        
        for cve_data in merged_data:
            card = CVEAlertCard(cve_data)
            card.clicked.connect(self.on_card_clicked)
            
            self.cards_layout.addWidget(card, row, col)
            
            col += 1
            if col >= max_cols:
                col = 0
                row += 1
        
        # Add stretch to push cards to top
        self.cards_layout.setRowStretch(row + 1, 1)
        
        # Update cards widget size
        self.cards_widget.updateGeometry()
    
    def on_card_clicked(self, source, identifier, date):
        """Handle card click to navigate to source table"""
        print(f"Recent card clicked: {source} - {identifier} - {date}")
        print(f"Emitting navigate_to_source signal...")
        
        # For merged cards, use the first source for navigation
        if ' + ' in source:
            primary_source = source.split(' + ')[0]
        else:
            primary_source = source
        
        # For NCA and CERT-FR, we need to pass the appropriate identifier
        if primary_source in ['CERT-FR', 'NCA']:
            pass 
        
        # Emit signal to main dashboard for navigation
        self.navigate_to_source.emit(primary_source, identifier, date)
        print(f"Signal emitted successfully")