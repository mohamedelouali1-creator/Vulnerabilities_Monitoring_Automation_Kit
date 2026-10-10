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
                    html_content += f"<li>{item}</li>"
                html_content += "</ul>"
                return html_content
        
        # Check for comma-separated values as fallback
        elif ',' in content and len(content.split(',')) > 2:
            items = [item.strip() for item in content.split(',') if item.strip()]
            
            if len(items) > 2:
                html_content = f"<p><b>Found {len(items)} items:</b></p><ul>"
                for item in items:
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
                
                # Build query with filters - added references column
                query = """
                    SELECT id, cve_id, description, published_date, base_score, 
                           vector_string, vendors, products, severity, last_modified, `references`
                    FROM nist_cve 
                    WHERE 1=1
                """
                params = []
                
                # Add search filter
                if self.search_text:
                    query += " AND (cve_id LIKE %s OR description LIKE %s OR vendors LIKE %s OR products LIKE %s)"
                    search_param = f"%{self.search_text}%"
                    params.extend([search_param, search_param, search_param, search_param])
                
                # Add vendor filter
                if self.vendor_filter and self.vendor_filter != "All Vendors":
                    query += " AND vendors LIKE %s"
                    params.append(f"%{self.vendor_filter}%")
                
                # Add product filter
                if self.product_filter and self.product_filter != "All Products":
                    query += " AND products LIKE %s"
                    params.append(f"%{self.product_filter}%")
                
                # Add severity filter - handle both database severity and CVSS-derived severity
                if self.severity_filter and self.severity_filter != "All Severities":
                    if self.severity_filter == "CRITICAL":
                        query += " AND (severity = %s OR base_score >= 9.0)"
                        params.append("CRITICAL")
                    elif self.severity_filter == "HIGH":
                        query += " AND (severity = %s OR (base_score >= 7.0 AND base_score < 9.0))"
                        params.append("HIGH")
                    elif self.severity_filter == "MEDIUM":
                        query += " AND (severity IN (%s, %s) OR (base_score >= 4.0 AND base_score < 7.0))"
                        params.extend(["MEDIUM", "MODERATE"])
                    elif self.severity_filter == "LOW":
                        query += " AND (severity = %s OR (base_score > 0.0 AND base_score < 4.0))"
                        params.append("LOW")
                
                # Order by last_modified desc, then by base_score desc
                query += " ORDER BY last_modified DESC, base_score DESC LIMIT 1000"
                
                cursor.execute(query, params)
                results = cursor.fetchall()
                
                # Convert to list of dictionaries - added references
                data = []
                for row in results:
                    data.append({
                        'id': row[0],
                        'cve_id': row[1] or '',
                        'description': row[2] or '',
                        'published_date': row[3].strftime('%Y-%m-%d') if row[3] else '',  # Include time
                        'base_score': row[4] or '',
                        'vector_string': row[5] or '',
                        'vendors': row[6] or '',
                        'products': row[7] or '',
                        'severity': row[8] or '',
                        'last_modified': row[9].strftime('%Y-%m-%d') if row[9] else '',
                        'references': row[10] or ''
                    })
                
                cursor.close()
                db_setup.connection.close()
                
                self.data_ready.emit(data)
                
        except Exception as e:
            print(f"Error fetching data: {e}")
            self.data_ready.emit([])

class NISTTab(QWidget):
    """NIST CVE data tab widget"""
    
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
        
        # NIST Logo and Header - made more compact
        header_layout = QHBoxLayout()
        header_layout.addStretch()
        
        # NIST Logo with actual image - made smaller
        logo_label = QLabel()
        logo_label.setMaximumSize(130, 35)
        logo_label.setMinimumSize(130, 35)
        
        # Get absolute path to the NIST logo image
        logo_path = resource_path("C:/Users/Simo/Documents/Work_space/DXC_Stage/Icons/Nist.png")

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
            logo_label.setText("NIST CVE Database")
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
        self.search_input.setPlaceholderText("Search CVEs (ID, description, vendor, product, etc.)...")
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
        """Setup the CVE table"""
        # Define columns
        columns = ['Date', 'CVE', 'CVSS', 'Description', 'Severity', 'Vector String', 'Vendors', 'Products', 'References']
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
        self.table.verticalHeader().setDefaultSectionSize(30)
        
        # Set column widths to fit exactly in the available space
        header = self.table.horizontalHeader()
        
        # Use stretch mode for some columns to fill available space
        header.setSectionResizeMode(0, QHeaderView.Fixed)        # Date
        header.setSectionResizeMode(1, QHeaderView.Fixed)        # CVE <- This sets CVE column to fixed width
        header.setSectionResizeMode(2, QHeaderView.Fixed)        # CVSS
        header.setSectionResizeMode(3, QHeaderView.Stretch)      # Description - stretches
        header.setSectionResizeMode(4, QHeaderView.Fixed)        # Severity
        header.setSectionResizeMode(5, QHeaderView.ResizeToContents)  # Vector String
        header.setSectionResizeMode(6, QHeaderView.Stretch)      # Vendors - stretches
        header.setSectionResizeMode(7, QHeaderView.Stretch)      # Products - stretches
        header.setSectionResizeMode(8, QHeaderView.Stretch)      # References - stretches
        
        # Set fixed widths for specific columns
        self.table.setColumnWidth(0, 90)   # Date
        self.table.setColumnWidth(1, 130)  # CVE
        self.table.setColumnWidth(2, 70)   # CVSS
        self.table.setColumnWidth(4, 90)   # Severity
        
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
                
                # Get unique vendors
                cursor.execute("SELECT DISTINCT vendors FROM nist_cve WHERE vendors IS NOT NULL AND vendors != ''")
                vendor_results = cursor.fetchall()
                
                vendors = set(['All Vendors'])  # Set default as "All Vendors"
                for row in vendor_results:
                    if row[0]:
                        vendor_parts = row[0].replace(';', ',').split(',')
                        for vendor in vendor_parts:
                            vendor = vendor.strip()
                            if vendor:
                                vendors.add(vendor)
                
                self.vendors = sorted(list(vendors))
                self.vendor_combo.clear()
                self.vendor_combo.addItems(self.vendors)
                self.vendor_combo.setCurrentText("All Vendors")  # Set default
                
                # Get unique products
                cursor.execute("SELECT DISTINCT products FROM nist_cve WHERE products IS NOT NULL AND products != ''")
                product_results = cursor.fetchall()
                
                products = set(['All Products'])  # Set default as "All Products"
                for row in product_results:
                    if row[0]:
                        product_parts = row[0].replace(';', ',').split(',')
                        for product in product_parts:
                            product = product.strip()
                            if product:
                                products.add(product)
                
                self.products = sorted(list(products))
                self.product_combo.clear()
                self.product_combo.addItems(self.products)
                self.product_combo.setCurrentText("All Products")  # Set default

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
        self.search_timer.start(500)  # 500ms delay
        
    def on_filter_changed(self):
        """Handle filter changes"""
        self.load_data()
        
    def load_data(self):
        """Load CVE data from database"""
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
        
    def get_severity_color(self, score):
        """Get color based on CVSS score"""
        if not score:
            return QColor('#D3D3D3')
        
        try:
            score_float = float(score)
            if score_float >= 9.0:
                return QColor('#DC143C')
            elif score_float >= 7.0:
                return QColor('#FF6B35')
            elif score_float >= 4.0:
                return QColor('#FFA500')
            elif score_float > 0.0:
                return QColor('#9ACD32')
            else:
                return QColor('#D3D3D3')
        except (ValueError, TypeError):
            return QColor('#D3D3D3')
    
    def populate_table(self, data):
        """Populate table with CVE data"""
        self.table.setRowCount(len(data))
        
        for row, cve in enumerate(data):
            # Date - now shows last_modified instead of published_date
            date_item = QTableWidgetItem(cve['last_modified'])
            date_item.setTextAlignment(Qt.AlignCenter)
            date_item.setFont(QFont("Segoe UI", 10))
            self.table.setItem(row, 0, date_item)
            
            # CVE ID
            cve_item = QTableWidgetItem(cve['cve_id'])
            cve_item.setTextAlignment(Qt.AlignCenter)
            cve_item.setFont(QFont("Consolas", 10, QFont.Bold))
            self.table.setItem(row, 1, cve_item)
            
            # CVSS Score - just create item without colors first
            score = cve['base_score']
            score_text = str(score) if score else 'N/A'
            score_item = QTableWidgetItem(score_text)
            score_item.setTextAlignment(Qt.AlignCenter)
            score_item.setFont(QFont("Arial", 10, QFont.Bold))
            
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
                
            self.table.setItem(row, 2, score_item)
            
            # Description
            desc_text = cve['description']
            desc_item = QTableWidgetItem(desc_text[:140] + '...' if len(desc_text) > 140 else desc_text)
            desc_item.setToolTip(desc_text)
            desc_item.setFont(QFont("Segoe UI", 10))
            self.table.setItem(row, 3, desc_item)
            
            # Severity - just create item without colors first
            severity_text = cve['severity']
            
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
                score = cve['base_score']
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
            severity_item.setFont(QFont("Arial", 10, QFont.Bold))
            self.table.setItem(row, 4, severity_item)
            
            # Vector String
            vector_item = QTableWidgetItem(cve['vector_string'])
            vector_item.setFont(QFont("Consolas", 9))
            vector_item.setToolTip(cve['vector_string'])
            self.table.setItem(row, 5, vector_item)
            
            # Vendors
            vendors_text = cve['vendors']
            vendors_item = QTableWidgetItem(vendors_text[:55] + '...' if len(vendors_text) > 55 else vendors_text)
            vendors_item.setToolTip(vendors_text)
            vendors_item.setFont(QFont("Segoe UI", 10))
            self.table.setItem(row, 6, vendors_item)
            
            # Products
            products_text = cve['products']
            products_item = QTableWidgetItem(products_text[:55] + '...' if len(products_text) > 55 else products_text)
            products_item.setToolTip(products_text)
            products_item.setFont(QFont("Segoe UI", 10))
            self.table.setItem(row, 7, products_item)
            
            # References - added new column
            references_text = cve.get('references', '')
            references_item = QTableWidgetItem(references_text[:70] + '...' if len(references_text) > 70 else references_text)
            references_item.setToolTip(references_text)
            references_item.setFont(QFont("Segoe UI", 10))
            self.table.setItem(row, 8, references_item)
            
        # Apply colors AFTER all items are set
        self.apply_cell_colors()

    def apply_cell_colors(self):
        """Apply colors to table cells - separate method like in test.py"""
        # Color CVSS score column based on values
        for row in range(self.table.rowCount()):
            score_item = self.table.item(row, 2)  # CVSS column
            if score_item and score_item.text() != 'N/A':
                color = self.get_severity_color(score_item.text())
                score_item.setForeground(QBrush(color))
        
        # Color severity column
        for row in range(self.table.rowCount()):
            severity_item = self.table.item(row, 4)  # Severity column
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
        print(f"=== NIST TAB: Attempting to highlight row ===")
        print(f"Looking for identifier: '{identifier}'")
        print(f"Looking for date: '{date}'")
        print(f"Table has {self.table.rowCount()} rows")
        
        # First, let's see what's actually in the table
        if self.table.rowCount() > 0:
            print("Sample of table data:")
            for row in range(min(3, self.table.rowCount())):
                cve_item = self.table.item(row, 1)
                date_item = self.table.item(row, 0)
                if cve_item and date_item:
                    print(f"Row {row}: CVE='{cve_item.text()}', Date='{date_item.text()}'")
        
        found = False
        for row in range(self.table.rowCount()):
            cve_item = self.table.item(row, 1)  # CVE column
            date_item = self.table.item(row, 0)  # Date column
            
            if cve_item and date_item:
                cve_text = cve_item.text().strip()
                date_text = date_item.text().strip()
                
                # Try exact match first
                if cve_text == identifier and date_text == date:
                    found = True
                    print(f"Exact match found at row {row}")
                # Try CVE match only (date might be formatted differently)
                elif cve_text == identifier:
                    print(f"CVE match found at row {row} (CVE: {cve_text}, Date: {date_text} vs {date})")
                    found = True
                
                if found:
                    # Select the row
                    self.table.selectRow(row)
                    # Ensure the row is visible and centered
                    self.table.scrollToItem(cve_item, QAbstractItemView.PositionAtCenter)
                    # Set focus on the table
                    self.table.setFocus()
                    print(f"Row highlighted and scrolled to: {identifier} at row {row}")
                    
                    # Also try to refresh the table selection visually
                    self.table.setCurrentCell(row, 1)
                    return
        
        if not found:
            print(f"No matching row found for {identifier}")
            # Try a broader search - just look for the CVE ID anywhere
            for row in range(self.table.rowCount()):
                cve_item = self.table.item(row, 1)
                if cve_item and identifier.upper() in cve_item.text().upper():
                    print(f"Partial CVE match found at row {row}: {cve_item.text()}")
                    self.table.selectRow(row)
                    self.table.scrollToItem(cve_item, QAbstractItemView.PositionAtCenter)
                    self.table.setFocus()
                    self.table.setCurrentCell(row, 1)
                    return
            
            print("No CVE match found at all")

class NISTWindow(QMainWindow):
    """Main window for NIST CVE viewer"""
    
    def __init__(self):
        super().__init__()
        self.setWindowTitle("CVE Radar - NIST CVEs")
        self.setGeometry(100, 100, 1600, 900)
        
        # Set window icon (placeholder)
        self.setWindowIcon(QIcon())
        
        # Create central widget
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        
        # Create layout
        layout = QVBoxLayout(central_widget)
        layout.setContentsMargins(0, 0, 0, 0)
        
        # Add NIST tab
        nist_tab = NISTTab()
        layout.addWidget(nist_tab)
        
        # Set application style
        self.setStyleSheet("""
            }
        """)

def main():
    """Main function to run the application"""
    app = QApplication(sys.argv)
    
    # Set application properties
    app.setApplicationName("CVE Radar - NIST")
    app.setApplicationVersion("1.0")
    
    # Create and show window
    window = NISTWindow()
    window.show()
    
    sys.exit(app.exec())

if __name__ == "__main__":
    main()
