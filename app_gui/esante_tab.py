import sys
import os
from PySide6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, 
                             QHBoxLayout, QTableWidget, QTableWidgetItem, QLineEdit, 
                             QPushButton, QComboBox, QLabel, QHeaderView, QFrame,
                             QScrollArea, QSizePolicy, QAbstractItemView, QDialog, QTextEdit)
from PySide6.QtCore import Qt, QThread, Signal, QTimer
from PySide6.QtGui import QFont, QIcon, QPixmap, QPainter, QColor, QPalette, QBrush

# Add the parent directory to sys.path to import from Data_base
sys.path.append(os.path.join(os.path.dirname(__file__), '..'))

from Data_base.models import DatabaseSetup

import os
import sys

def resource_path(relative_path):
    """ Get absolute path to resource, works for dev and PyInstaller """
    try:
        base_path = sys._MEIPASS
    except AttributeError:
        base_path = os.path.abspath(".")
    return os.path.join(base_path, relative_path)

class DetailDialog(QDialog):
    """Dialog to show full content of a cell"""
    
    def __init__(self, title, content, parent=None):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setGeometry(200, 200, 700, 500)
        
        # Set color scheme
        self.setStyleSheet("""
            QDialog {
                background-color: #fefffe;
                color: #333;
            }
            QTextEdit {
                background-color: #fefffe;
                border: 2px solid #61269f;
                border-radius: 8px;
                padding: 15px;
                font-family: 'Segoe UI', Arial, sans-serif;
                font-size: 13px;
                selection-background-color: #9d7cb8;
                line-height: 1.4;
            }
        """)
        
        # Layout
        layout = QVBoxLayout()
        
        # Title label
        title_label = QLabel(f"<b>{title}</b>")
        title_label.setStyleSheet("""
            QLabel {
                font-size: 16px;
                color: #61269f;
                padding: 10px;
                margin-bottom: 5px;
            }
        """)
        layout.addWidget(title_label)
        
        # Text display
        text_edit = QTextEdit()
        formatted_content = self.format_content(content, title)
        text_edit.setHtml(formatted_content)
        text_edit.setReadOnly(True)
        layout.addWidget(text_edit)
        
        # Close button
        close_btn = QPushButton("Close")
        close_btn.setStyleSheet("""
            QPushButton {
                background-color: #61269f;
                color: #fefffe;
                border: none;
                padding: 10px 30px;
                border-radius: 8px;
                font-weight: bold;
                font-size: 13px;
                margin-top: 10px;
            }
            QPushButton:hover {
                background-color: #7d3cbc;
            }
            QPushButton:pressed {
                background-color: #4a1f7d;
            }
        """)
        close_btn.clicked.connect(self.close)
        layout.addWidget(close_btn)
        
        self.setLayout(layout)
    
    def format_content(self, content, title):
        """Format content with organized lists for semicolon-separated values"""
        if not content or content.strip() == '':
            return "<i>No content available</i>"
        
        # Check if content contains semicolons (indicating a list)
        if ';' in content and len(content.split(';')) > 1:
            items = [item.strip() for item in content.split(';') if item.strip()]
            
            # Create an organized list
            if len(items) > 1:
                html_content = f"<p><b>Found {len(items)} items:</b></p><ul>"
                for i, item in enumerate(items, 1):
                    # Handle URLs specially
                    if item.startswith(('http://', 'https://', 'www.')):
                        html_content += f'<li><a href="{item}" style="color: #61269f;">{item}</a></li>'
                    else:
                        html_content += f"<li>{item}</li>"
                html_content += "</ul>"
                return html_content
        
        # Check for comma-separated values as fallback
        elif ',' in content and len(content.split(',')) > 2:
            items = [item.strip() for item in content.split(',') if item.strip()]
            
            if len(items) > 2:
                html_content = f"<p><b>Found {len(items)} items:</b></p><ul>"
                for item in items:
                    if item.startswith(('http://', 'https://', 'www.')):
                        html_content += f'<li><a href="{item}" style="color: #61269f;">{item}</a></li>'
                    else:
                        html_content += f"<li>{item}</li>"
                html_content += "</ul>"
                return html_content
        
        # For regular content, format with basic HTML
        # Replace newlines with <br> and make URLs clickable
        formatted = content.replace('\n', '<br>')
        
        # Simple URL detection and linking
        import re
        url_pattern = r'(https?://[^\s<>"{}|\\^`\[\]]+)'
        formatted = re.sub(url_pattern, r'<a href="\1" style="color: #61269f;">\1</a>', formatted)
        
        return f"<p>{formatted}</p>"

class DataFetcher(QThread):
    """Thread to fetch data from database without blocking UI"""
    data_ready = Signal(list)
    
    def __init__(self):
        super().__init__()
        self.search_text = ""
        self.vendor_filter = ""
        self.product_filter = ""
        self.severity_filter = ""
        
    def set_filters(self, search_text, vendor_filter, product_filter, severity_filter):
        self.search_text = search_text
        self.vendor_filter = vendor_filter
        self.product_filter = product_filter
        self.severity_filter = severity_filter
        
    def run(self):
        """Fetch data from database with filters"""
        try:
            db_setup = DatabaseSetup()
            if db_setup.create_connection(database='dxc_db'):
                cursor = db_setup.connection.cursor()
                
                # Build query with filters for eSanté data - updated column names
                query = """
                    SELECT id, cve_id, title, date, cvss, 
                           cve_details_description, cve_details_vector_string, cve_details_vendors, 
                           cve_details_products, exploited, patched, bypassed, 
                           cve_details_references, cve_details_base_score, cve_details_severity, last_fetch
                    FROM esante_cve 
                    WHERE 1=1
                """
                params = []
                
                # Add search filter
                if self.search_text:
                    query += " AND (cve_id LIKE %s OR title LIKE %s OR cve_details_description LIKE %s OR cve_details_vendors LIKE %s OR cve_details_products LIKE %s)"
                    search_param = f"%{self.search_text}%"
                    params.extend([search_param, search_param, search_param, search_param, search_param])
                
                # Add vendor filter
                if self.vendor_filter and self.vendor_filter != "All Vendors":
                    query += " AND cve_details_vendors LIKE %s"
                    params.append(f"%{self.vendor_filter}%")
                
                # Add product filter
                if self.product_filter and self.product_filter != "All Products":
                    query += " AND cve_details_products LIKE %s"
                    params.append(f"%{self.product_filter}%")
                
                # Add severity filter
                if self.severity_filter and self.severity_filter != "All Severities":
                    if self.severity_filter == "CRITICAL":
                        query += " AND (cve_details_severity = %s OR cvss >= 9.0 OR cve_details_base_score >= 9.0)"
                        params.append("CRITICAL")
                    elif self.severity_filter == "HIGH":
                        query += " AND (cve_details_severity = %s OR (cvss >= 7.0 AND cvss < 9.0) OR (cve_details_base_score >= 7.0 AND cve_details_base_score < 9.0))"
                        params.append("HIGH")
                    elif self.severity_filter == "MEDIUM":
                        query += " AND (cve_details_severity IN (%s, %s) OR (cvss >= 4.0 AND cvss < 7.0) OR (cve_details_base_score >= 4.0 AND cve_details_base_score < 7.0))"
                        params.extend(["MEDIUM", "MODERATE"])
                    elif self.severity_filter == "LOW":
                        query += " AND (cve_details_severity = %s OR (cvss > 0.0 AND cvss < 4.0) OR (cve_details_base_score > 0.0 AND cve_details_base_score < 4.0))"
                        params.append("LOW")
                
                # Order by last_fetch desc, then by cvss desc
                query += " ORDER BY last_fetch DESC, cvss DESC LIMIT 1000"
                
                cursor.execute(query, params)
                results = cursor.fetchall()
                
                # Convert to list of dictionaries
                data = []
                for row in results:
                    data.append({
                        'id': row[0],
                        'cve_id': row[1] or '',
                        'title': row[2] or '',
                        'date': row[3].strftime('%Y-%m-%d') if row[3] else '',
                        'cvss': row[4] or '',
                        'cve_details_description': row[5] or '',
                        'cve_details_vector_string': row[6] or '',
                        'cve_details_vendors': row[7] or '',
                        'cve_details_products': row[8] or '',
                        'exploited': row[9] or '',
                        'patched': row[10] or '',
                        'bypassed': row[11] or '',
                        'cve_details_references': row[12] or '',
                        'cve_details_base_score': row[13] or '',
                        'cve_details_severity': row[14] or '',
                        'last_fetch': row[15].strftime('%Y-%m-%d') if row[15] else ''
                    })
                
                cursor.close()
                db_setup.connection.close()
                
                self.data_ready.emit(data)
                
        except Exception as e:
            print(f"Error fetching eSanté data: {e}")
            self.data_ready.emit([])

class ESanteTab(QWidget):
    """eSanté vulnerability data tab widget"""
    
    def __init__(self):
        super().__init__()
        self.data_fetcher = None
        self.vendors = []
        self.products = []
        self.severities = ["All Severities", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
        self.setup_ui()
        self.load_filter_options()
        
        # Use QTimer to refresh data after UI is fully loaded
        QTimer.singleShot(100, self.refresh_table)
        
    def setup_ui(self):
        """Setup the user interface"""
        # Main layout with minimal margins
        main_layout = QVBoxLayout()
        main_layout.setContentsMargins(5, 5, 5, 5)
        main_layout.setSpacing(8)
        
        # eSanté Logo and Header - made more compact
        header_layout = QHBoxLayout()
        header_layout.addStretch()
        
        # eSanté Logo - made smaller
        logo_label = QLabel()
        logo_label.setMaximumSize(130, 35)
        logo_label.setMinimumSize(130, 35)
        
        # Get absolute path to the eSanté logo image
        logo_path = resource_path("C:/Users/Simo/Documents/Work_space/DXC_Stage/Icons/esante.png")

        # Load and set the image
        if os.path.exists(logo_path):
            pixmap = QPixmap(logo_path)
            scaled_pixmap = pixmap.scaled(logo_label.size(), Qt.KeepAspectRatio, Qt.SmoothTransformation)
            logo_label.setPixmap(scaled_pixmap)
        else:
            logo_label.setStyleSheet("""
                QLabel {
                    background-color: #61269f;
                    color: #fefffe;
                    font-size: 12px;
                    font-weight: bold;
                    text-align: center;
                    border-radius: 5px;
                }
            """)
            logo_label.setText("eSanté Database")
            logo_label.setAlignment(Qt.AlignCenter)
        
        header_layout.addWidget(logo_label)
        header_layout.addStretch()
        main_layout.addLayout(header_layout)
        
        # Search and Filter Section - made more compact
        filter_frame = QFrame()
        filter_frame.setStyleSheet("""
            QFrame {
                background-color: #f8f7fe;
                border: 1px solid #61269f;
                border-radius: 6px;
                padding: 2px;
            }
        """)
        
        filter_layout = QVBoxLayout(filter_frame)
        filter_layout.setSpacing(6)
        filter_layout.setContentsMargins(8, 6, 8, 6)
        
        # Search row
        search_layout = QHBoxLayout()
        
        # Search box
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Search vulnerabilities (ID, title, description, vendor, product, etc.)...")
        self.search_input.setStyleSheet("""
            QLineEdit {
                padding: 6px 10px;
                border: 1px solid #9d7cb8;
                border-radius: 18px;
                font-size: 12px;
                background-color: #fefffe;
                min-width: 450px;
            }
            QLineEdit:focus {
                border-color: #61269f;
                background-color: #fefffe;
            }
        """)
        self.search_input.textChanged.connect(self.on_search_changed)
        search_layout.addWidget(self.search_input, 3)
        
        # Search button
        search_btn = QPushButton("Search")
        search_btn.setStyleSheet("""
            QPushButton {
                background-color: #61269f;
                color: #fefffe;
                border: none;
                padding: 6px 18px;
                border-radius: 18px;
                font-weight: bold;
                font-size: 12px;
                min-width: 70px;
            }
            QPushButton:hover {
                background-color: #7d3cbc;
            }
            QPushButton:pressed {
                background-color: #4a1f7d;
            }
        """)
        search_btn.clicked.connect(self.load_data)
        search_layout.addWidget(search_btn)
        
        filter_layout.addLayout(search_layout)
        
        # Filters row - made more compact
        filters_layout = QHBoxLayout()
        filters_layout.setSpacing(15)
        
        # Vendor filter
        vendor_layout = QHBoxLayout()
        vendor_layout.setSpacing(4)
        vendor_label = QLabel("Vendor:")
        vendor_label.setStyleSheet("font-weight: bold; color: #61269f; font-size: 11px;")
        vendor_label.setMinimumWidth(45)
        self.vendor_combo = QComboBox()
        self.vendor_combo.setStyleSheet("""
            QComboBox {
                padding: 5px 8px;
                border: 1px solid #9d7cb8;
                border-radius: 5px;
                background-color: #fefffe;
                min-width: 120px;
                font-size: 10px;
            }
            QComboBox:focus {
                border-color: #61269f;
            }
        """)
        self.vendor_combo.currentTextChanged.connect(self.on_filter_changed)
        vendor_layout.addWidget(vendor_label)
        vendor_layout.addWidget(self.vendor_combo)
        filters_layout.addLayout(vendor_layout)
        
        # Product filter
        product_layout = QHBoxLayout()
        product_layout.setSpacing(4)
        product_label = QLabel("Product:")
        product_label.setStyleSheet("font-weight: bold; color: #61269f; font-size: 11px;")
        product_label.setMinimumWidth(45)
        self.product_combo = QComboBox()
        self.product_combo.setStyleSheet("""
            QComboBox {
                padding: 5px 8px;
                border: 1px solid #9d7cb8;
                border-radius: 5px;
                background-color: #fefffe;
                min-width: 120px;
                font-size: 10px;
            }
            QComboBox:focus {
                border-color: #61269f;
            }
        """)
        self.product_combo.currentTextChanged.connect(self.on_filter_changed)
        product_layout.addWidget(product_label)
        product_layout.addWidget(self.product_combo)
        filters_layout.addLayout(product_layout)
        
        # Severity filter
        severity_layout = QHBoxLayout()
        severity_layout.setSpacing(4)
        severity_label = QLabel("Severity:")
        severity_label.setStyleSheet("font-weight: bold; color: #61269f; font-size: 11px;")
        severity_label.setMinimumWidth(45)
        self.severity_combo = QComboBox()
        self.severity_combo.addItems(self.severities)
        self.severity_combo.setStyleSheet("""
            QComboBox {
                padding: 5px 8px;
                border: 1px solid #9d7cb8;
                border-radius: 5px;
                background-color: #fefffe;
                min-width: 120px;
                font-size: 10px;
            }
            QComboBox:focus {
                border-color: #61269f;
            }
        """)
        self.severity_combo.currentTextChanged.connect(self.on_filter_changed)
        severity_layout.addWidget(severity_label)
        severity_layout.addWidget(self.severity_combo)
        filters_layout.addLayout(severity_layout)
        
        filters_layout.addStretch()
        filter_layout.addLayout(filters_layout)
        
        main_layout.addWidget(filter_frame)
        
        # Table - remove frame limitations and add proper scrolling
        self.table = QTableWidget()
        self.setup_table()
        
        # Set table to expand and fill all available space
        self.table.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        
        # Add table directly to main layout (no wrapper frame)
        main_layout.addWidget(self.table, 1)  # Give table all remaining space
        
        self.setLayout(main_layout)
        
        # Set widget to expand
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        
        # Set transparent background
        self.setStyleSheet("""
            QWidget {
                background-color: transparent;
                font-family: 'Segoe UI', Arial, sans-serif;
                color: #333;
            }
        """)
        
    def setup_table(self):
        """Setup the vulnerability table"""
        # Define columns for eSanté data
        columns = ['Date', 'Title', 'CVE', 'CVSS', 'Description', 'Severity', 'Vector String', 'Vendors', 'Products', 'Exploited', 'Patched', 'Bypassed', 'References']
        self.table.setColumnCount(len(columns))
        self.table.setHorizontalHeaderLabels(columns)
        
        # Enhanced table styling with no frame limitations
        self.table.setStyleSheet("""
        QTableWidget {
            gridline-color: #d6c7e5;
            border: 1px solid #61269f;
            border-radius: 5px;
            font-size: 11px;
            background-color: #ffffff;
            font-family: 'Segoe UI', Arial, sans-serif;
        }
        QTableWidget::item {
            padding: 6px 8px;
            border-bottom: 1px solid #e6d9f2;
            height: 22px;
        }
        QTableWidget::item:selected {
            background-color: #c3a3e3;
        }
        QTableWidget::item:hover {
            background-color: #f0e6f7;
        }
        QHeaderView::section {
            background-color: #61269f;
            color: #fefffe;
            padding: 10px 6px;
            border: 1px solid #9d7cb8;
            font-weight: bold;
            font-size: 11px;
            height: 35px;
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
        QScrollBar::handle:vertical:hover {
            background: qlineargradient(x1: 0, y1: 0, x2: 1, y2: 0,
                stop: 0 #7d3cbc, stop: 1 #9952d1);
        }
        QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
            border: none;
            background: none;
            height: 0px;
        }
        QScrollBar:horizontal {
            background: #f1f3f4;
            height: 12px;
            border-radius: 6px;
            margin: 0;
        }
        QScrollBar::handle:horizontal {
            background: qlineargradient(x1: 0, y1: 0, x2: 0, y2: 1,
                stop: 0 #61269f, stop: 1 #7d3cbc);
            border-radius: 6px;
            min-width: 25px;
        }
        QScrollBar::handle:horizontal:hover {
            background: qlineargradient(x1: 0, y1: 0, x2: 0, y2: 1,
                stop: 0 #7d3cbc, stop: 1 #9952d1);
        }
        QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {
            border: none;
            background: none;
            width: 0px;
        }
        """)
        
        # Table properties
        self.table.setAlternatingRowColors(False)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSortingEnabled(True)
        self.table.verticalHeader().setVisible(False)
        
        # Set smaller row height for more compact view
        self.table.verticalHeader().setDefaultSectionSize(25)
        
        # Set column widths to fit exactly in the available space
        header = self.table.horizontalHeader()
        
        # Use stretch and fixed modes for columns to fill available space
        header.setSectionResizeMode(0, QHeaderView.Fixed)        # Date
        header.setSectionResizeMode(1, QHeaderView.Fixed)      # Title - stretches
        header.setSectionResizeMode(2, QHeaderView.Fixed)        # CVE
        header.setSectionResizeMode(3, QHeaderView.Fixed)        # CVSS
        header.setSectionResizeMode(4, QHeaderView.Stretch)      # Description - stretches
        header.setSectionResizeMode(5, QHeaderView.Fixed)        # Severity
        header.setSectionResizeMode(6, QHeaderView.ResizeToContents)  # Vector String
        header.setSectionResizeMode(7, QHeaderView.Stretch)      # Vendors - stretches
        header.setSectionResizeMode(8, QHeaderView.Stretch)      # Products - stretches
        header.setSectionResizeMode(9, QHeaderView.Fixed)        # Exploited
        header.setSectionResizeMode(10, QHeaderView.Fixed)       # Patched
        header.setSectionResizeMode(11, QHeaderView.Fixed)       # Bypassed
        header.setSectionResizeMode(12, QHeaderView.Stretch)     # References - stretches
        
        # Set fixed widths for specific columns
        self.table.setColumnWidth(0, 90)   # Date
        self.table.setColumnWidth(1, 170)  # Title
        self.table.setColumnWidth(2, 120)  # CVE
        self.table.setColumnWidth(3, 60)   # CVSS
        self.table.setColumnWidth(5, 80)   # Severity
        self.table.setColumnWidth(9, 70)   # Exploited
        self.table.setColumnWidth(10, 70)  # Patched
        self.table.setColumnWidth(11, 70)  # Bypassed
        
        # Disable horizontal scrollbar since we're fitting to width
        self.table.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.table.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        
        # Connect double-click event
        self.table.cellDoubleClicked.connect(self.on_cell_double_clicked)
        
    def on_cell_double_clicked(self, row, column):
        """Handle double-click on table cell to show detailed content"""
        item = self.table.item(row, column)
        if item:
            column_name = self.table.horizontalHeaderItem(column).text()
            content = item.text()
            
            # Show full content in tooltip for long text
            if hasattr(item, 'toolTip') and item.toolTip():
                content = item.toolTip()
            
            # Create and show detail dialog
            dialog = DetailDialog(f"{column_name} Details", content, self)
            dialog.exec()
        
    def load_filter_options(self):
        """Load vendor and product options for filters"""
        try:
            db_setup = DatabaseSetup()
            if db_setup.create_connection(database='dxc_db'):
                cursor = db_setup.connection.cursor()
                
                # Get unique vendors - updated column name
                cursor.execute("SELECT DISTINCT cve_details_vendors FROM esante_cve WHERE cve_details_vendors IS NOT NULL AND cve_details_vendors != ''")
                vendor_results = cursor.fetchall()
                
                vendors = set(['All Vendors'])
                for row in vendor_results:
                    if row[0]:
                        # Split by common delimiters
                        vendor_parts = row[0].replace(';', ',').replace('|', ',').split(',')
                        for vendor in vendor_parts:
                            vendor = vendor.strip()
                            if vendor:
                                vendors.add(vendor)
                
                self.vendors = sorted(list(vendors))
                self.vendor_combo.clear()
                self.vendor_combo.addItems(self.vendors)
                self.vendor_combo.setCurrentText("All Vendors")
                
                # Get unique products - updated column name
                cursor.execute("SELECT DISTINCT cve_details_products FROM esante_cve WHERE cve_details_products IS NOT NULL AND cve_details_products != ''")
                product_results = cursor.fetchall()
                
                products = set(['All Products'])
                for row in product_results:
                    if row[0]:
                        # Split by common delimiters
                        product_parts = row[0].replace(';', ',').replace('|', ',').split(',')
                        for product in product_parts:
                            product = product.strip()
                            if product:
                                products.add(product)
                
                self.products = sorted(list(products))
                self.product_combo.clear()
                self.product_combo.addItems(self.products)
                self.product_combo.setCurrentText("All Products")
                
                cursor.close()
                db_setup.connection.close()
                
        except Exception as e:
            print(f"Error loading filter options: {e}")
            
    def on_search_changed(self):
        """Handle search text changes with delay"""
        if hasattr(self, 'search_timer'):
            self.search_timer.stop()
        
        self.search_timer = QTimer()
        self.search_timer.setSingleShot(True)
        self.search_timer.timeout.connect(self.load_data)
        self.search_timer.start(500)
        
    def on_filter_changed(self):
        """Handle filter changes"""
        self.load_data()
        
    def load_data(self):
        """Load vulnerability data from database"""
        if self.data_fetcher and self.data_fetcher.isRunning():
            return
            
        self.data_fetcher = DataFetcher()
        self.data_fetcher.set_filters(
            self.search_input.text(),
            self.vendor_combo.currentText(),
            self.product_combo.currentText(),
            self.severity_combo.currentText()
        )
        self.data_fetcher.data_ready.connect(self.populate_table)
        self.data_fetcher.start()
        
    def refresh_table(self):
        """Refresh the table data"""
        self.load_data()
        
    def populate_table(self, data):
        """Populate table with vulnerability data"""
        self.table.setRowCount(len(data))
        
        for row, vuln in enumerate(data):
            # Date - shows date (not last_fetch)
            date_item = QTableWidgetItem(vuln['date'])
            date_item.setTextAlignment(Qt.AlignCenter)
            date_item.setFont(QFont("Segoe UI", 9))
            self.table.setItem(row, 0, date_item)
            
            # Title
            title_text = vuln['title']
            title_item = QTableWidgetItem(title_text[:40] + '...' if len(title_text) > 40 else title_text)
            title_item.setToolTip(title_text)
            title_item.setFont(QFont("Segoe UI", 9))
            self.table.setItem(row, 1, title_item)
            
            # CVE ID
            cve_item = QTableWidgetItem(vuln['cve_id'])
            cve_item.setTextAlignment(Qt.AlignCenter)
            cve_item.setFont(QFont("Consolas", 9, QFont.Bold))
            self.table.setItem(row, 2, cve_item)
            
            # CVSS Score - prioritize cvss over cve_details_base_score
            score = vuln['cvss'] or vuln['cve_details_base_score']
            score_text = str(score) if score else 'N/A'
            score_item = QTableWidgetItem(score_text)
            score_item.setTextAlignment(Qt.AlignCenter)
            score_item.setFont(QFont("Arial", 9, QFont.Bold))
            
            # Add tooltip with severity level
            if score:
                try:
                    score_float = float(score)
                    if score_float >= 9.0:
                        severity_level = "CRITICAL"
                    elif score_float >= 7.0:
                        severity_level = "HIGH"
                    elif score_float >= 4.0:
                        severity_level = "MEDIUM"
                    elif score_float > 0.0:
                        severity_level = "LOW"
                    else:
                        severity_level = "NONE"
                    score_item.setToolTip(f"CVSS Score: {score}\nSeverity: {severity_level}")
                except (ValueError, TypeError):
                    score_item.setToolTip(f"CVSS Score: {score}")
            else:
                score_item.setToolTip("CVSS Score: Not Available")
                
            self.table.setItem(row, 3, score_item)
            
            # Description
            desc_text = vuln['cve_details_description']
            desc_item = QTableWidgetItem(desc_text[:60] + '...' if len(desc_text) > 60 else desc_text)
            desc_item.setToolTip(desc_text)
            desc_item.setFont(QFont("Segoe UI", 9))
            self.table.setItem(row, 4, desc_item)
            
            # Severity - use cve_details_severity
            severity_text = vuln['cve_details_severity']
            
            # Handle different possible severity values and normalize them
            if severity_text:
                severity_text = str(severity_text).upper().strip()
                
                if severity_text in ['CRITICAL', 'CRIT']:
                    display_severity = 'CRITICAL'
                elif severity_text in ['HIGH', 'H']:
                    display_severity = 'HIGH'
                elif severity_text in ['MEDIUM', 'MED', 'M', 'MODERATE']:
                    display_severity = 'MEDIUM'
                elif severity_text in ['LOW', 'L']:
                    display_severity = 'LOW'
                elif severity_text in ['NONE', 'N', 'INFORMATIONAL', 'INFO']:
                    display_severity = 'NONE'
                else:
                    display_severity = severity_text
            else:
                # Derive from CVSS score if severity is empty
                score = vuln['cvss'] or vuln['cve_details_base_score']
                if score:
                    try:
                        score_float = float(score)
                        if score_float >= 9.0:
                            display_severity = "CRITICAL"
                        elif score_float >= 7.0:
                            display_severity = "HIGH"
                        elif score_float >= 4.0:
                            display_severity = "MEDIUM"
                        elif score_float > 0.0:
                            display_severity = "LOW"
                        else:
                            display_severity = "NONE"
                    except (ValueError, TypeError):
                        display_severity = 'N/A'
                else:
                    display_severity = 'N/A'
            
            severity_item = QTableWidgetItem(display_severity)
            severity_item.setTextAlignment(Qt.AlignCenter)
            severity_item.setFont(QFont("Arial", 9, QFont.Bold))
            self.table.setItem(row, 5, severity_item)
            
            # Vector String
            vector_item = QTableWidgetItem(vuln['cve_details_vector_string'])
            vector_item.setFont(QFont("Consolas", 8))
            vector_item.setToolTip(vuln['cve_details_vector_string'])
            self.table.setItem(row, 6, vector_item)
            
            # Vendors
            vendors_text = vuln['cve_details_vendors']
            vendors_item = QTableWidgetItem(vendors_text[:30] + '...' if len(vendors_text) > 30 else vendors_text)
            vendors_item.setToolTip(vendors_text)
            vendors_item.setFont(QFont("Segoe UI", 9))
            self.table.setItem(row, 7, vendors_item)
            
            # Products
            products_text = vuln['cve_details_products']
            products_item = QTableWidgetItem(products_text[:30] + '...' if len(products_text) > 30 else products_text)
            products_item.setToolTip(products_text)
            products_item.setFont(QFont("Segoe UI", 9))
            self.table.setItem(row, 8, products_item)
            
            # Exploited
            exploited_item = QTableWidgetItem(vuln['exploited'])
            exploited_item.setTextAlignment(Qt.AlignCenter)
            exploited_item.setFont(QFont("Segoe UI", 9))
            self.table.setItem(row, 9, exploited_item)
            
            # Patched
            patched_item = QTableWidgetItem(vuln['patched'])
            patched_item.setTextAlignment(Qt.AlignCenter)
            patched_item.setFont(QFont("Segoe UI", 9))
            self.table.setItem(row, 10, patched_item)
            
            # Bypassed
            bypassed_item = QTableWidgetItem(vuln['bypassed'])
            bypassed_item.setTextAlignment(Qt.AlignCenter)
            bypassed_item.setFont(QFont("Segoe UI", 9))
            self.table.setItem(row, 11, bypassed_item)
            
            # References
            refs_text = vuln['cve_details_references']
            refs_item = QTableWidgetItem(refs_text[:35] + '...' if len(refs_text) > 35 else refs_text)
            refs_item.setToolTip(refs_text)
            refs_item.setFont(QFont("Segoe UI", 9))
            self.table.setItem(row, 12, refs_item)
            
        # Apply colors AFTER all items are set
        self.apply_cell_colors()

    def apply_cell_colors(self):
        """Apply colors to table cells"""
        # Color CVSS score column based on values
        for row in range(self.table.rowCount()):
            score_item = self.table.item(row, 3)  # CVSS column (index 3 now)
            if score_item and score_item.text() != 'N/A':
                try:
                    score = float(score_item.text())
                    
                    if score >= 9.0:
                        color = QColor('#DC143C')
                    elif score >= 7.0:
                        color = QColor('#FF6B35')
                    elif score >= 4.0:
                        color = QColor('#FFA500')
                    elif score > 0.0:
                        color = QColor('#9ACD32')
                    else:
                        color = QColor('#D3D3D3')
                        
                    score_item.setForeground(QBrush(color))
                    
                except (ValueError, TypeError):
                    continue
        
        # Color severity column
        for row in range(self.table.rowCount()):
            severity_item = self.table.item(row, 5)  # Severity column (index 5 now)
            if severity_item:
                severity = severity_item.text()
                
                if severity == 'CRITICAL':
                    color = QColor('#DC143C')
                elif severity == 'HIGH':
                    color = QColor('#FF6B35')
                elif severity == 'MEDIUM':
                    color = QColor('#FFA500')
                elif severity == 'LOW':
                    color = QColor('#9ACD32')
                elif severity == 'NONE':
                    color = QColor('#D3D3D3')
                else:
                    continue
                
                severity_item.setForeground(QBrush(color))

    def highlight_row(self, identifier, date):
        """Highlight and select a specific row based on identifier and date"""
        for row in range(self.table.rowCount()):
            cve_item = self.table.item(row, 2)  # CVE column
            date_item = self.table.item(row, 0)  # Date column
            
            if cve_item and date_item:
                if cve_item.text() == identifier and date_item.text() == date:
                    # Select the row
                    self.table.selectRow(row)
                    # Ensure the row is visible and centered
                    self.table.scrollToItem(cve_item, QAbstractItemView.PositionAtCenter)
                    # Set focus on the table
                    self.table.setFocus()
                    print(f"Row highlighted and scrolled to: {identifier} at {date}")
                    break

class ESanteWindow(QMainWindow):
    """Main window for eSanté vulnerability viewer"""
    
    def __init__(self):
        super().__init__()
        self.setWindowTitle("CVE Radar - eSanté Vulnerabilities")
        self.setGeometry(100, 100, 1600, 900)
        
        # Set window icon
        self.setWindowIcon(QIcon())
        
        # Create central widget
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        
        # Create layout
        layout = QVBoxLayout(central_widget)
        layout.setContentsMargins(0, 0, 0, 0)
        
        # Add eSanté tab
        esante_tab = ESanteTab()
        layout.addWidget(esante_tab)

def main():
    """Main function to run the application"""
    app = QApplication(sys.argv)
    
    # Set application properties
    app.setApplicationName("CVE Radar - eSanté")
    app.setApplicationVersion("1.0")
    
    # Create and show window
    window = ESanteWindow()
    window.show()
    
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
