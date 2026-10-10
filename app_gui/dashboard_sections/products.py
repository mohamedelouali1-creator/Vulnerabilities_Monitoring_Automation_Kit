import sys
import os
from PySide6.QtWidgets import (QApplication, QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame, QScrollArea, 
                             QPushButton, QLineEdit, QGridLayout, QSizePolicy, QDialog, QComboBox)
from PySide6.QtCore import Qt, QThread, Signal, QTimer
from PySide6.QtGui import QFont, QBrush, QColor, QCursor

# Add the parent directory to sys.path
sys.path.append(os.path.join(os.path.dirname(__file__), '..', '..'))

from Data_base.models import DatabaseSetup
from datetime import datetime

class CVEAlertCard(QFrame):
    """Alert card for displaying CVE information related to a product"""
    
    clicked = Signal(str, str, str)  # source, identifier, date
    
    def __init__(self, data, parent=None):
        super().__init__(parent)
        self.data = data
        # Handle merged sources
        if ' + ' in data['source']:
            self.source = data['source']
        else:
            self.source = data['source']
        # Handle identifier for different sources
        sources = data.get('sources', [data['source']])
        if any(src in ['CERT-FR', 'NCA'] for src in sources):
            self.identifier = data.get('title', data.get('cve', ''))
        else:
            self.identifier = data.get('cve', data.get('title', ''))
        self.date = data['date']
        self.setup_card()
        
    def setup_card(self):
        """Setup the card UI"""
        self.setFixedHeight(180)
        self.setStyleSheet("""
            QFrame {
                background: white;
                border-radius: 12px;
                border: 1px solid #e4dff5;
                padding: 6px;
                margin: 2px;
            }
            QFrame:hover {
                border: 1px solid #7e4cc9;
                background: #faf8ff;
            }
        """)
        self.setCursor(QCursor(Qt.PointingHandCursor))
        
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 8, 12, 8)
        layout.setSpacing(6)
        
        # Header (source + date)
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
        source_label.setFixedHeight(22)
        header_layout.addWidget(source_label)
        
        header_layout.addStretch()
        
        date_label = QLabel(self.data['date'])
        date_label.setStyleSheet("""
            QLabel {
                color: #666;
                font-size: 10px;
                padding: 2px 5px;
                border-radius: 5px;
                background-color: #f3f0fa;
            }
        """)
        header_layout.addWidget(date_label)
        
        layout.addLayout(header_layout)
        
        # Main title (CVE or title)
        if self.data['source'] in ['CERT-FR', 'NCA'] or 'CERT-FR' in str(self.data.get('sources', [])) or 'NCA' in str(self.data.get('sources', [])):
            main_text = self.data.get('title', self.data.get('cve', 'N/A'))
        else:
            main_text = self.data.get('cve', 'N/A')
        
        main_label = QLabel(main_text[:50] + '...' if len(main_text) > 50 else main_text)
        main_label.setStyleSheet("""
            QLabel {
                color: #4a1f7d;
                font-size: 13px;
                font-weight: bold;
            }
        """)
        main_label.setWordWrap(True)
        layout.addWidget(main_label)
        
        # Footer (severity + score)
        footer_layout = QHBoxLayout()
        
        severity = self.data.get('severity', 'N/A')
        if severity and severity != 'N/A':
            severity_label = QLabel(severity)
            severity_label.setStyleSheet(self.get_severity_style(severity))
            severity_label.setAlignment(Qt.AlignCenter)
            severity_label.setFixedHeight(20)
            footer_layout.addWidget(severity_label)
        
        footer_layout.addStretch()
        
        score = self.data.get('score', '')
        if score and str(score).strip() != '':
            score_label = QLabel(f"CVSS: {score}")
            score_label.setStyleSheet("""
                QLabel {
                    color: #555;
                    font-size: 10px;
                    padding: 2px 5px;
                    background-color: #f3f0fa;
                    border-radius: 5px;
                }
            """)
            footer_layout.addWidget(score_label)
        
        layout.addLayout(footer_layout)
        
        # Description
        description = self.data.get('description', '')
        if description:
            desc_label = QLabel(description[:60] + '...' if len(description) > 60 else description)
            desc_label.setStyleSheet("""
                QLabel {
                    color: #777;
                    font-size: 10px;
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
                    font-size: 11px;
                    font-weight: bold;
                    border-radius: 11px;
                    padding: 3px 8px;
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
                    font-size: 11px;
                    font-weight: bold;
                    border-radius: 11px;
                    padding: 3px 8px;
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
                font-size: 10px;
                font-weight: bold;
                border-radius: 10px;
                padding: 2px 8px;
            }}
        """

    def mousePressEvent(self, event):
        """Emit click signal"""
        print(f"CVEAlertCard clicked: {self.source} - {self.identifier} - {self.date}")
        if event.button() == Qt.LeftButton:
            self.clicked.emit(self.source, self.identifier, self.date)
        super().mousePressEvent(event)

class ProductDataFetcher(QThread):
    """Thread to fetch product data from database"""
    data_ready = Signal(dict)
    
    def __init__(self):
        super().__init__()
        self.search_text = ""
        self.risk_filter = "All Risks"
        
    def set_filters(self, search_text, risk_filter):
        self.search_text = search_text
        self.risk_filter = risk_filter
    
    def normalize_product_name(self, name):
        """Normalize product names for consistent grouping"""
        if not name:
            return ""
        
        # Convert to lowercase and strip whitespace
        normalized = name.lower().strip()
        
        # Remove common prefixes/suffixes
        normalized = normalized.replace('(tm)', '').replace('®', '').replace('©', '')
        normalized = normalized.strip()
        
        return normalized
    
    def run(self):
        """Fetch product data from all sources"""
        try:
            db_setup = DatabaseSetup()
            if db_setup.create_connection(database='dxc_db'):
                cursor = db_setup.connection.cursor()
                
                product_counts = {}
                product_alerts = {}
                
                # NIST products
                try:
                    query = """
                        SELECT cve_id, products, description, published_date, base_score, severity, vendors
                        FROM nist_cve 
                        WHERE products IS NOT NULL AND products != ''
                    """
                    params = []
                    
                    if self.search_text:
                        query += " AND products LIKE %s"
                        params.append(f"%{self.search_text}%")
                    
                    cursor.execute(query, params)
                    results = cursor.fetchall()
                    
                    for row in results:
                        products_field = row[1] or ''
                        # Split by both semicolon and comma
                        products = []
                        for separator in [';', ',']:
                            if separator in products_field:
                                products.extend([p.strip() for p in products_field.split(separator)])
                                break
                        else:
                            products = [products_field.strip()]
                        
                        for product in products:
                            if product:
                                normalized = self.normalize_product_name(product)
                                if normalized:
                                    if normalized not in product_counts:
                                        product_counts[normalized] = 0
                                        product_alerts[normalized] = []
                                    
                                    product_counts[normalized] += 1
                                    
                                    # Derive severity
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
                                    
                                    product_alerts[normalized].append({
                                        'source': 'NIST',
                                        'cve': row[0] or '',
                                        'description': row[2] or '',
                                        'date': row[3].strftime('%Y-%m-%d') if row[3] else '',
                                        'score': row[4] or '',
                                        'severity': severity,
                                        'vendors': row[6] or ''
                                    })
                except Exception as e:
                    print(f"Error fetching NIST products: {e}")
                
                # eSanté products
                try:
                    query = """
                        SELECT cve_id, cve_details_products, cve_details_description, date, cvss, cve_details_severity, cve_details_vendors
                        FROM esante_cve 
                        WHERE cve_details_products IS NOT NULL AND cve_details_products != ''
                    """
                    params = []
                    
                    if self.search_text:
                        query += " AND cve_details_products LIKE %s"
                        params.append(f"%{self.search_text}%")
                    
                    cursor.execute(query, params)
                    results = cursor.fetchall()
                    
                    for row in results:
                        products_field = row[1] or ''
                        products = []
                        for separator in [';', ',']:
                            if separator in products_field:
                                products.extend([p.strip() for p in products_field.split(separator)])
                                break
                        else:
                            products = [products_field.strip()]
                        
                        for product in products:
                            if product:
                                normalized = self.normalize_product_name(product)
                                if normalized:
                                    if normalized not in product_counts:
                                        product_counts[normalized] = 0
                                        product_alerts[normalized] = []
                                    
                                    product_counts[normalized] += 1
                                    
                                    # Derive severity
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
                                    
                                    product_alerts[normalized].append({
                                        'source': 'eSanté',
                                        'cve': row[0] or '',
                                        'description': row[2] or '',
                                        'date': row[3].strftime('%Y-%m-%d') if row[3] else '',
                                        'score': row[4] or '',
                                        'severity': severity,
                                        'vendors': row[6] or ''
                                    })
                except Exception as e:
                    print(f"Error fetching eSanté products: {e}")
                
                # Cisco products
                try:
                    query = """
                        SELECT cve, cve_details_products, cve_details_description, last_updated, cve_details_base_score, cve_details_severity, cve_details_vendors
                        FROM cisco_cve 
                        WHERE cve_details_products IS NOT NULL AND cve_details_products != ''
                    """
                    params = []
                    
                    if self.search_text:
                        query += " AND cve_details_products LIKE %s"
                        params.append(f"%{self.search_text}%")
                    
                    cursor.execute(query, params)
                    results = cursor.fetchall()
                    
                    for row in results:
                        products_field = row[1] or ''
                        products = []
                        for separator in [';', ',']:
                            if separator in products_field:
                                products.extend([p.strip() for p in products_field.split(separator)])
                                break
                        else:
                            products = [products_field.strip()]
                        
                        for product in products:
                            if product:
                                normalized = self.normalize_product_name(product)
                                if normalized:
                                    if normalized not in product_counts:
                                        product_counts[normalized] = 0
                                        product_alerts[normalized] = []
                                    
                                    product_counts[normalized] += 1
                                    
                                    # Derive severity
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
                                    
                                    product_alerts[normalized].append({
                                        'source': 'Cisco',
                                        'cve': row[0] or '',
                                        'description': row[2] or '',
                                        'date': row[3].strftime('%Y-%m-%d') if row[3] else '',
                                        'score': row[4] or '',
                                        'severity': severity,
                                        'vendors': row[6] or ''
                                    })
                except Exception as e:
                    print(f"Error fetching Cisco products: {e}")
                
                # GitHub products
                try:
                    query = """
                        SELECT ID, products, description, lastModified, baseScore, clients
                        FROM github_cve 
                        WHERE products IS NOT NULL AND products != ''
                    """
                    params = []
                    
                    if self.search_text:
                        query += " AND products LIKE %s"
                        params.append(f"%{self.search_text}%")
                    
                    cursor.execute(query, params)
                    results = cursor.fetchall()
                    
                    for row in results:
                        products_field = row[1] or ''
                        products = []
                        for separator in [';', ',']:
                            if separator in products_field:
                                products.extend([p.strip() for p in products_field.split(separator)])
                                break
                        else:
                            products = [products_field.strip()]
                        
                        for product in products:
                            if product:
                                normalized = self.normalize_product_name(product)
                                if normalized:
                                    if normalized not in product_counts:
                                        product_counts[normalized] = 0
                                        product_alerts[normalized] = []
                                    
                                    product_counts[normalized] += 1
                                    
                                    # Derive severity from score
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
                                    
                                    product_alerts[normalized].append({
                                        'source': 'GitHub',
                                        'cve': row[0] or '',
                                        'description': row[2] or '',
                                        'date': row[3].strftime('%Y-%m-%d') if row[3] else '',
                                        'score': row[4] or '',
                                        'severity': severity,
                                        'vendors': row[5] or ''
                                    })
                except Exception as e:
                    print(f"Error fetching GitHub products: {e}")
                
                # CERT-FR products
                try:
                    query = """
                        SELECT cve_ids, products, resume, publish_date, base_score, vendors, title
                        FROM certfr_cve 
                        WHERE products IS NOT NULL AND products != ''
                    """
                    params = []
                    
                    if self.search_text:
                        query += " AND products LIKE %s"
                        params.append(f"%{self.search_text}%")
                    
                    cursor.execute(query, params)
                    results = cursor.fetchall()
                    
                    for row in results:
                        products_field = row[1] or ''
                        products = []
                        for separator in [';', ',']:
                            if separator in products_field:
                                products.extend([p.strip() for p in products_field.split(separator)])
                                break
                        else:
                            products = [products_field.strip()]
                        
                        for product in products:
                            if product:
                                normalized = self.normalize_product_name(product)
                                if normalized:
                                    if normalized not in product_counts:
                                        product_counts[normalized] = 0
                                        product_alerts[normalized] = []
                                    
                                    product_counts[normalized] += 1
                                    
                                    # Derive severity from score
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
                                        severity = 'HIGH'
                                    
                                    product_alerts[normalized].append({
                                        'source': 'CERT-FR',
                                        'cve': row[0] or '',
                                        'title': row[6] or '',
                                        'description': row[2] or '',
                                        'date': row[3].strftime('%Y-%m-%d') if row[3] else '',
                                        'score': score,
                                        'severity': severity,
                                        'vendors': row[5] or ''
                                    })
                except Exception as e:
                    print(f"Error fetching CERT-FR products: {e}")
                
                cursor.close()
                db_setup.connection.close()
                
                # Combine counts and alerts
                result = {
                    'counts': product_counts,
                    'alerts': product_alerts
                }
                
                self.data_ready.emit(result)
                
        except Exception as e:
            print(f"Error fetching product data: {e}")
            self.data_ready.emit({'counts': {}, 'alerts': {}})

class ProductsSection(QWidget):
    """Products section showing product cards with CVE occurrence counts"""
    
    # Signal to communicate with main dashboard for navigation
    navigate_to_source = Signal(str, str, str)  # source, identifier, date
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.data_fetcher = None
        self.product_data = {'counts': {}, 'alerts': {}}
        self.current_view = "products"  # "products" or "alerts"
        self.current_product = ""
        self.current_alerts = []
        self.setup_content()
        
        # Auto-refresh every 15 minutes
        self.refresh_timer = QTimer()
        self.refresh_timer.timeout.connect(self.load_product_data)
        self.refresh_timer.start(900000)  # 15 minutes
        
        # Clock refresh timer
        self.clock_timer = QTimer()
        self.clock_timer.timeout.connect(self.refresh_clock)
        self.clock_timer.start(1000)  # 1 second
        
        # Load data initially
        QTimer.singleShot(100, self.load_product_data)

    def refresh_clock(self):
        """Update the clock display in the header"""
        current_time = datetime.now().strftime("%H:%M:%S")
        for widget in self.findChildren(QLabel):
            if hasattr(widget, 'objectName') and widget.objectName() == 'time_label':
                widget.setText(current_time)
                break

    def setup_content(self):
        """Setup products content with cards"""
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(30, 20, 30, 20)
        main_layout.setSpacing(20)
        
        # Section header
        header_layout = QHBoxLayout()
        
        self.title_label = QLabel("Products Security Overview")
        self.title_label.setStyleSheet("""
            QLabel {
                color: #61269f;
                font-size: 24px;
                font-weight: bold;
                background: transparent;
            }
        """)
        header_layout.addWidget(self.title_label)
        
        header_layout.addStretch()
        
        # Current time
        self.time_label = QLabel(datetime.now().strftime("%H:%M:%S"))
        self.time_label.setObjectName('time_label')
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
        self.desc_label = QLabel("Products ranked by number of associated CVEs across all monitored sources")
        self.desc_label.setStyleSheet("""
            QLabel {
                color: #666;
                font-size: 14px;
                background: transparent;
                margin-bottom: 10px;
            }
        """)
        main_layout.addWidget(self.desc_label)
        
        # Search and filter section
        self.create_search_section(main_layout)
        
        # Cards container
        self.create_cards_container(main_layout)
        
    def create_search_section(self, layout):
        """Create search and filter section"""
        search_frame = QFrame()
        search_frame.setStyleSheet("""
            QFrame {
                background-color: #f8f7fe;
                border: 1px solid #e6d9f2;
                border-radius: 8px;
                padding: 10px;
            }
        """)
        
        search_layout = QVBoxLayout(search_frame)
        search_layout.setSpacing(10)
        
        # First row - Search
        search_row = QHBoxLayout()
        
        # Search input
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Search products by name...")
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
        search_row.addWidget(self.search_input)
        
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
        search_btn.clicked.connect(self.load_product_data)
        search_row.addWidget(search_btn)
        
        search_row.addStretch()
        search_layout.addLayout(search_row)
        
        # Second row - Risk filter
        filter_row = QHBoxLayout()
        
        # Risk filter
        risk_layout = QHBoxLayout()
        risk_layout.setSpacing(8)
        
        risk_label = QLabel("Risk Level:")
        risk_label.setStyleSheet("""
            QLabel {
                color: #61269f;
                font-weight: bold;
                font-size: 13px;
            }
        """)
        
        self.risk_combo = QComboBox()
        risk_options = ["All Risks", "High Risk (20+ CVEs)", "Medium Risk (10-19 CVEs)", 
                       "Low Risk (5-9 CVEs)", "Minimal Risk (<5 CVEs)"]
        self.risk_combo.addItems(risk_options)
        self.risk_combo.setCurrentText("All Risks")
        self.risk_combo.setStyleSheet("""
            QComboBox {
                color: #333;
                font-size: 12px;
                spacing: 5px;
                padding: 5px 8px;
                border: 1px solid #9d7cb8;
                border-radius: 5px;
                background-color: #ffffff;
                min-width: 150px;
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
        self.risk_combo.currentTextChanged.connect(self.on_risk_filter_changed)
        
        risk_layout.addWidget(risk_label)
        risk_layout.addWidget(self.risk_combo)
        filter_row.addLayout(risk_layout)
        
        # Return button (initially hidden)
        self.return_btn = QPushButton("← Return to Products")
        self.return_btn.setStyleSheet("""
            QPushButton {
                background-color: #7d3cbc;
                color: #ffffff;
                border: none;
                padding: 8px 20px;
                border-radius: 20px;
                font-weight: bold;
                font-size: 13px;
            }
            QPushButton:hover {
                background-color: #9952d1;
            }
            QPushButton:pressed {
                background-color: #61269f;
            }
        """)
        self.return_btn.clicked.connect(self.return_to_products)
        self.return_btn.hide()  # Initially hidden
        filter_row.addWidget(self.return_btn)
        
        filter_row.addStretch()
        search_layout.addLayout(filter_row)
        
        layout.addWidget(search_frame)
    
    def create_cards_container(self, layout):
        """Create scrollable container for product cards"""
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
        self.cards_layout.setSpacing(15)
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
        self.search_timer.timeout.connect(self.load_product_data)
        self.search_timer.start(500)  # 500ms delay
        
    def on_risk_filter_changed(self):
        """Handle risk filter changes"""
        if self.current_view == "products":
            self.load_product_data()
        
    def filter_products_by_risk(self, product_counts):
        """Filter products based on selected risk level"""
        risk_filter = self.risk_combo.currentText()
        
        if risk_filter == "All Risks":
            return product_counts
        elif risk_filter == "High Risk (20+ CVEs)":
            return {k: v for k, v in product_counts.items() if v >= 20}
        elif risk_filter == "Medium Risk (10-19 CVEs)":
            return {k: v for k, v in product_counts.items() if 10 <= v <= 19}
        elif risk_filter == "Low Risk (5-9 CVEs)":
            return {k: v for k, v in product_counts.items() if 5 <= v <= 9}
        elif risk_filter == "Minimal Risk (<5 CVEs)":
            return {k: v for k, v in product_counts.items() if v < 5}
        
        return product_counts
        
    def load_product_data(self):
        """Load product data from database"""
        if self.data_fetcher and self.data_fetcher.isRunning():
            return
            
        self.data_fetcher = ProductDataFetcher()
        self.data_fetcher.set_filters(
            self.search_input.text(),
            self.risk_combo.currentText()
        )
        self.data_fetcher.data_ready.connect(self.populate_cards)
        self.data_fetcher.start()
        
    def populate_cards(self, data):
        """Populate the UI with product cards"""
        # Clear existing cards
        for i in reversed(range(self.cards_layout.count())):
            child = self.cards_layout.itemAt(i).widget()
            if child:
                child.setParent(None)
        
        self.product_data = data
        product_counts = data['counts']
        
        # Apply risk filter
        filtered_counts = self.filter_products_by_risk(product_counts)
        
        # Sort products by count (descending)
        sorted_products = sorted(filtered_counts.items(), key=lambda x: x[1], reverse=True)
        
        # Add product cards in a grid layout (4 columns)
        row = 0
        col = 0
        max_cols = 4
        
        for product_name, count in sorted_products:
            # Use original case for display
            display_name = product_name.title()
            card = ProductCard(display_name, count)
            card.clicked.connect(self.on_product_clicked)
            
            self.cards_layout.addWidget(card, row, col)
            
            col += 1
            if col >= max_cols:
                col = 0
                row += 1
        
        # Add stretch to push cards to top
        self.cards_layout.setRowStretch(row + 1, 1)
        
        # Update cards widget size
        self.cards_widget.updateGeometry()
    
    def on_product_clicked(self, product_name):
        """Handle product card click to show related alerts"""
        # Find the normalized product name
        normalized_name = product_name.lower().strip()
        
        if normalized_name in self.product_data['alerts']:
            alerts = self.product_data['alerts'][normalized_name]
            self.show_product_alerts(product_name, alerts)
        else:
            print(f"No alerts found for product: {product_name}")
    
    def merge_duplicate_cards(self, data):
        """Merge cards with same identifier (CVE ID or title) from different sources"""
        merged_data = {}
        
        for item in data:
            # Create a unique key based on identifier
            identifier = ""
            
            if item['source'] in ['CERT-FR', 'NCA']:
                # For CERT-FR and NCA, prioritize title, fallback to CVE
                identifier = item.get('title', '').strip()
                if not identifier:
                    identifier = item.get('cve', '').strip()
            else:
                # For other sources, prioritize CVE, fallback to title
                identifier = item.get('cve', '').strip()
                if not identifier:
                    identifier = item.get('title', '').strip()
            
            # Skip items without proper identifier
            if not identifier:
                print(f"Skipping item without identifier: {item}")
                continue
            
            # Normalize identifier for comparison (case insensitive)
            key = identifier.lower()
            
            if key in merged_data:
                # Merge with existing item
                existing = merged_data[key]
                print(f"Merging duplicate: {identifier} from {item['source']} with existing from {existing['source']}")
                
                # Combine sources
                existing_sources = existing.get('sources', [existing['source']])
                if item['source'] not in existing_sources:
                    existing_sources.append(item['source'])
                    merged_data[key]['sources'] = existing_sources
                    merged_data[key]['source'] = ' + '.join(existing_sources)
                
                # Keep the most recent date
                if item.get('date') and existing.get('date'):
                    try:
                        item_date = datetime.strptime(item['date'], '%Y-%m-%d')
                        existing_date = datetime.strptime(existing['date'], '%Y-%m-%d')
                        if item_date > existing_date:
                            merged_data[key]['date'] = item['date']
                    except ValueError:
                        pass
                elif item.get('date') and not existing.get('date'):
                    merged_data[key]['date'] = item['date']
                
                # Merge other fields intelligently
                for field in ['description', 'score', 'severity', 'vendors']:
                    existing_value = existing.get(field, '')
                    item_value = item.get(field, '')
                    
                    if not existing_value and item_value:
                        merged_data[key][field] = item_value
                    elif existing_value and item_value and existing_value != item_value:
                        if field == 'description':
                            # Keep the longer description
                            if len(str(item_value)) > len(str(existing_value)):
                                merged_data[key][field] = item_value
                        elif field == 'score':
                            # Prefer numeric scores
                            try:
                                float(item_value)
                                merged_data[key][field] = item_value
                            except:
                                pass
                        elif field == 'severity':
                            # Prefer higher severity
                            severity_order = {'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1}
                            existing_rank = severity_order.get(str(existing_value).upper(), 0)
                            item_rank = severity_order.get(str(item_value).upper(), 0)
                            if item_rank > existing_rank:
                                merged_data[key][field] = item_value
                        elif field == 'vendors':
                            # Combine unique vendors
                            existing_vendors = set(str(existing_value).split('; ')) if existing_value else set()
                            new_vendors = set(str(item_value).split('; ')) if item_value else set()
                            combined = existing_vendors.union(new_vendors)
                            merged_data[key][field] = '; '.join(sorted(combined))
                
                # Ensure title is preserved for CERT-FR and NCA
                if item['source'] in ['CERT-FR', 'NCA'] and item.get('title'):
                    if not merged_data[key].get('title') or len(item['title']) > len(merged_data[key].get('title', '')):
                        merged_data[key]['title'] = item['title']
                
            else:
                # Add new item
                new_item = item.copy()
                new_item['sources'] = [item['source']]
                merged_data[key] = new_item
                print(f"Added new item: {identifier} from {item['source']}")
        
        result = list(merged_data.values())
        print(f"Merge complete: {len(data)} items merged into {len(result)} items")
        return result
    
    def show_product_alerts(self, product_name, alerts_data):
        """Show alerts for a specific product in the same section"""
        self.current_view = "alerts"
        self.current_product = product_name
        
        print(f"Before merge: {len(alerts_data)} alerts")
        # Merge duplicate cards before displaying
        merged_alerts = self.merge_duplicate_cards(alerts_data)
        print(f"After merge: {len(merged_alerts)} alerts")
        
        self.current_alerts = merged_alerts
        
        # Update UI for alerts view
        self.title_label.setText(f"Security Alerts for: {product_name}")
        if len(merged_alerts) < len(alerts_data):
            self.desc_label.setText(f"{len(merged_alerts)} unique security alerts found for this product (merged from {len(alerts_data)} total)")
        else:
            self.desc_label.setText(f"{len(merged_alerts)} security alerts found for this product")
        
        # Hide search controls and show return button
        self.search_input.hide()
        self.risk_combo.hide()
        self.return_btn.show()
        
        # Clear existing cards
        for i in reversed(range(self.cards_layout.count())):
            child = self.cards_layout.itemAt(i).widget()
            if child:
                child.setParent(None)
        
        # Add alert cards
        row = 0
        col = 0
        max_cols = 4
        
        for alert_data in merged_alerts:
            card = CVEAlertCard(alert_data)
            card.clicked.connect(self.on_alert_card_clicked)
            self.cards_layout.addWidget(card, row, col)
            
            col += 1
            if col >= max_cols:
                col = 0
                row += 1
        
        # Add stretch to push cards to top
        self.cards_layout.setRowStretch(row + 1, 1)
        
        # Update cards widget size
        self.cards_widget.updateGeometry()
    
    def on_alert_card_clicked(self, source, identifier, date):
        """Handle alert card click to navigate to source table"""
        print(f"Products alert card clicked: {source} - {identifier} - {date}")
        
        # For merged cards, use the first source for navigation
        if ' + ' in source:
            primary_source = source.split(' + ')[0]
            print(f"Merged card detected, using primary source: {primary_source}")
        else:
            primary_source = source
        
        # Emit signal to main dashboard for navigation
        self.navigate_to_source.emit(primary_source, identifier, date)
        print(f"Navigation signal emitted: {primary_source}, {identifier}, {date}")

    def return_to_products(self):
        """Return to products view"""
        self.current_view = "products"
        
        # Update UI for products view
        self.title_label.setText("Products Security Overview")
        self.desc_label.setText("Products ranked by number of associated CVEs across all monitored sources")
        
        # Show search controls and hide return button
        self.search_input.show()
        self.risk_combo.show()
        self.return_btn.hide()
        
        # Reload product data
        self.populate_cards(self.product_data)

class ProductCard(QFrame):
    """Product card widget displaying product name and occurrence count"""
    
    clicked = Signal(str)  # product name
    
    def __init__(self, product_name, count, parent=None):
        super().__init__(parent)
        self.product_name = product_name
        self.count = count
        self.setup_card()
        
    def setup_card(self):
        """Setup the card UI"""
        self.setFixedHeight(160)
        self.setFixedWidth(280)
        self.setStyleSheet("""
            QFrame {
                background: qlineargradient(x1: 0, y1: 0, x2: 0, y2: 1,
                    stop: 0 #ffffff, stop: 1 #f8f7fe);
                border-radius: 14px;
                border: 2px solid #e4dff5;
                padding: 8px;
            }
            QFrame:hover {
                border: 2px solid #61269f;
                background: qlineargradient(x1: 0, y1: 0, x2: 0, y2: 1,
                    stop: 0 #faf8ff, stop: 1 #f0e6f7);
            }
        """)
        self.setCursor(QCursor(Qt.PointingHandCursor))
        
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(8)
        
        # Product name
        name_label = QLabel(self.product_name)
        name_label.setStyleSheet("""
            QLabel {
                color: #4a1f7d;
                font-size: 16px;
                font-weight: bold;
                background: transparent;
            }
        """)
        name_label.setWordWrap(True)
        name_label.setAlignment(Qt.AlignCenter)
        layout.addWidget(name_label)
        
        layout.addStretch()
        
        # Count display
        count_label = QLabel(f"{self.count} CVEs")
        count_label.setStyleSheet("""
            QLabel {
                color: #61269f;
                font-size: 18px;
                font-weight: bold;
                background: rgba(97, 38, 159, 0.1);
                padding: 8px 12px;
                border-radius: 15px;
                border: 1px solid #61269f;
            }
        """)
        count_label.setAlignment(Qt.AlignCenter)
        layout.addWidget(count_label)
        
        # Severity indicator (based on count)
        if self.count >= 20:
            indicator_color = "#d92e2e"
            indicator_text = "High Risk"
        elif self.count >= 10:
            indicator_color = "#ff6b35"
            indicator_text = "Medium Risk"
        elif self.count >= 5:
            indicator_color = "#f4a100"
            indicator_text = "Low Risk"
        else:
            indicator_color = "#9acd32"
            indicator_text = "Minimal Risk"
        
        indicator_label = QLabel(indicator_text)
        indicator_label.setStyleSheet(f"""
            QLabel {{
                color: white;
                font-size: 11px;
                font-weight: bold;
                background-color: {indicator_color};
                padding: 4px 8px;
                border-radius: 10px;
            }}
        """)
        indicator_label.setAlignment(Qt.AlignCenter)
        layout.addWidget(indicator_label)
        
    def mousePressEvent(self, event):
        """Emit click signal"""
        if event.button() == Qt.LeftButton:
            self.clicked.emit(self.product_name)
        super().mousePressEvent(event)

# main function
def main():
    app = QApplication(sys.argv)
    window = ProductsSection()
    window.show()
    sys.exit(app.exec_())
    
if __name__ == "__main__":
    main()
