import sys
import os
from PySide6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, 
                             QHBoxLayout, QTableWidget, QTableWidgetItem, QLineEdit, 
                             QPushButton, QComboBox, QLabel, QHeaderView, QFrame,
                             QScrollArea, QSizePolicy, QAbstractItemView, QDialog, QTextEdit,
                             QProgressDialog)
from PySide6.QtCore import Qt, QThread, Signal, QTimer
from PySide6.QtGui import QFont, QIcon, QPixmap, QPainter, QColor, QPalette, QBrush

# Add the parent directory to sys.path to import from Data_base
sys.path.append(os.path.join(os.path.dirname(__file__), '..'))

from Data_base.models import DatabaseSetup
from Scrapers.get_cve_org import fetch_cve_details

import os
import sys

def resource_path(relative_path):
    """ Get absolute path to resource, works for dev and PyInstaller """
    try:
        base_path = sys._MEIPASS
    except AttributeError:
        base_path = os.path.abspath(".")
    return os.path.join(base_path, relative_path)

class CVEDetailsFetcher(QThread):
    """Thread to fetch CVE details without blocking UI"""
    details_ready = Signal(list)
    progress_update = Signal(int)
    
    def __init__(self, cve_ids):
        super().__init__()
        self.cve_ids = cve_ids
        
    def run(self):
        """Fetch CVE details for all CVE IDs"""
        details = []
        total_cves = len(self.cve_ids)
        
        for i, cve_id in enumerate(self.cve_ids):
            try:
                cve_details = fetch_cve_details(cve_id)
                details.append((cve_id, cve_details))
                
                # Update progress
                progress = int((i + 1) / total_cves * 100)
                self.progress_update.emit(progress)
                
            except Exception as e:
                print(f"Error fetching details for {cve_id}: {e}")
                details.append((cve_id, None))
                
        self.details_ready.emit(details)

class DetailDialog(QDialog):
    """Dialog to show full content of a cell"""
    
    def __init__(self, title, content, parent=None, is_cve_column=False):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setGeometry(200, 200, 1100, 700)  # Made wider (was 900)
        self.is_cve_column = is_cve_column
        self.fetcher_thread = None
        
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
            QTableWidget {
                background-color: #fefffe;
                border: 2px solid #61269f;
                border-radius: 8px;
                font-family: 'Segoe UI', Arial, sans-serif;
                font-size: 12px;
                gridline-color: #d6c7e5;
            }
            QTableWidget::item {
                padding: 8px;
                border-bottom: 1px solid #e6d9f2;
            }
            QTableWidget QHeaderView::section {
                background-color: #61269f;
                color: #fefffe;
                padding: 8px;
                border: 1px solid #9d7cb8;
                font-weight: bold;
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
        
        # Content display
        if self.is_cve_column and content.strip():
            self.create_cve_details_view_with_progress(layout, content)
        else:
            self.create_text_view(layout, content)
        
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
    
    def create_cve_details_view_with_progress(self, layout, content):
        """Create CVE details view with progress dialog"""
        # Parse CVE IDs from the content
        cve_ids = [cve.strip() for cve in content.split(';') if cve.strip()]
        
        if not cve_ids:
            self.create_text_view(layout, content)
            return
        
        # Create progress dialog
        self.progress_dialog = QProgressDialog("Fetching CVE details...", "Cancel", 0, 100, self)
        self.progress_dialog.setWindowTitle("Loading CVE Information")
        self.progress_dialog.setWindowModality(Qt.WindowModal)
        self.progress_dialog.setAutoClose(True)
        self.progress_dialog.setAutoReset(False)
        self.progress_dialog.setStyleSheet("""
            QProgressDialog {
                background-color: #fefffe;
                color: #333;
            }
            QProgressBar {
                border: 2px solid #61269f;
                border-radius: 8px;
                background-color: #f8f7fe;
                text-align: center;
                font-weight: bold;
            }
            QProgressBar::chunk {
                background-color: #61269f;
                border-radius: 6px;
            }
            QPushButton {
                background-color: #61269f;
                color: #fefffe;
                border: none;
                padding: 8px 20px;
                border-radius: 6px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #7d3cbc;
            }
        """)
        
        # Create placeholder table
        self.cve_table = QTableWidget()
        headers = ['CVE ID', 'Description', 'CVSS Score', 'Severity', 'Published Date', 'Vendors', 'Products']
        self.cve_table.setColumnCount(len(headers))
        self.cve_table.setHorizontalHeaderLabels(headers)
        self.cve_table.setRowCount(len(cve_ids))
        
        # Set column widths
        self.cve_table.setColumnWidth(0, 130)  # CVE ID
        self.cve_table.setColumnWidth(1, 350)  # Description (wider)
        self.cve_table.setColumnWidth(2, 90)   # CVSS Score
        self.cve_table.setColumnWidth(3, 90)   # Severity
        self.cve_table.setColumnWidth(4, 110)  # Published Date
        self.cve_table.setColumnWidth(5, 160)  # Vendors
        self.cve_table.setColumnWidth(6, 160)  # Products
        
        # Add loading placeholders
        for row, cve_id in enumerate(cve_ids):
            # CVE ID
            cve_item = QTableWidgetItem(cve_id)
            cve_item.setFont(QFont("Consolas", 10, QFont.Bold))
            self.cve_table.setItem(row, 0, cve_item)
            
            # Loading placeholders for other columns
            for col in range(1, 7):
                loading_item = QTableWidgetItem("Loading...")
                loading_item.setTextAlignment(Qt.AlignCenter)
                self.cve_table.setItem(row, col, loading_item)
        
        # Set table properties
        self.cve_table.setAlternatingRowColors(True)
        self.cve_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.cve_table.verticalHeader().setVisible(False)
        self.cve_table.horizontalHeader().setStretchLastSection(True)
        
        layout.addWidget(self.cve_table)
        
        # Start fetching CVE details
        self.fetcher_thread = CVEDetailsFetcher(cve_ids)
        self.fetcher_thread.progress_update.connect(self.progress_dialog.setValue)
        self.fetcher_thread.details_ready.connect(self.populate_cve_table)
        self.progress_dialog.canceled.connect(self.cancel_fetching)
        
        # Show progress dialog and start fetching
        self.progress_dialog.show()
        self.fetcher_thread.start()
    
    def cancel_fetching(self):
        """Cancel the CVE fetching process"""
        if self.fetcher_thread and self.fetcher_thread.isRunning():
            self.fetcher_thread.terminate()
            self.fetcher_thread.wait()
        
    def populate_cve_table(self, details_list):
        """Populate the CVE table with fetched details"""
        self.progress_dialog.close()
        
        for row, (cve_id, cve_details) in enumerate(details_list):
            if cve_details:
                # Description
                desc = cve_details.get('Description', 'N/A')
                desc_item = QTableWidgetItem(desc[:120] + '...' if len(desc) > 120 else desc)
                desc_item.setToolTip(desc)
                self.cve_table.setItem(row, 1, desc_item)
                
                # CVSS Score
                score = cve_details.get('Base_Score', 'N/A')
                score_item = QTableWidgetItem(str(score))
                score_item.setTextAlignment(Qt.AlignCenter)
                if score != 'N/A' and score is not None:
                    try:
                        score_float = float(score)
                        if score_float >= 9.0:
                            score_item.setForeground(QBrush(QColor('#DC143C')))
                        elif score_float >= 7.0:
                            score_item.setForeground(QBrush(QColor('#FF6B35')))
                        elif score_float >= 4.0:
                            score_item.setForeground(QBrush(QColor('#FFA500')))
                        elif score_float > 0.0:
                            score_item.setForeground(QBrush(QColor('#9ACD32')))
                    except:
                        pass
                self.cve_table.setItem(row, 2, score_item)
                
                # Severity - with colors
                severity = cve_details.get('Severity', 'N/A')
                severity_item = QTableWidgetItem(str(severity))
                severity_item.setTextAlignment(Qt.AlignCenter)
                
                # Add colors to severity column
                if severity:
                    severity_upper = str(severity).upper()
                    if severity_upper == 'CRITICAL':
                        severity_item.setForeground(QBrush(QColor('#DC143C')))
                    elif severity_upper == 'HIGH':
                        severity_item.setForeground(QBrush(QColor('#FF6B35')))
                    elif severity_upper == 'MEDIUM':
                        severity_item.setForeground(QBrush(QColor('#FFA500')))
                    elif severity_upper == 'LOW':
                        severity_item.setForeground(QBrush(QColor('#9ACD32')))
                
                self.cve_table.setItem(row, 3, severity_item)
                
                # Published Date
                pub_date = cve_details.get('Published_Date', 'N/A')
                if pub_date and pub_date != 'N/A':
                    try:
                        # Try to format the date
                        from datetime import datetime
                        if 'T' in str(pub_date):
                            formatted_date = datetime.fromisoformat(pub_date.replace('Z', '+00:00')).strftime('%Y-%m-%d')
                        else:
                            formatted_date = str(pub_date)
                    except:
                        formatted_date = str(pub_date)
                else:
                    formatted_date = 'N/A'
                date_item = QTableWidgetItem(formatted_date)
                date_item.setTextAlignment(Qt.AlignCenter)
                self.cve_table.setItem(row, 4, date_item)
                
                # Vendors
                vendors = cve_details.get('Vendors', [])
                vendors_text = '; '.join(vendors) if vendors else 'N/A'
                vendors_item = QTableWidgetItem(vendors_text[:50] + '...' if len(vendors_text) > 50 else vendors_text)
                vendors_item.setToolTip(vendors_text)
                self.cve_table.setItem(row, 5, vendors_item)
                
                # Products
                products = cve_details.get('Products', [])
                products_text = '; '.join(products) if products else 'N/A'
                products_item = QTableWidgetItem(products_text[:50] + '...' if len(products_text) > 50 else products_text)
                products_item.setToolTip(products_text)
                self.cve_table.setItem(row, 6, products_item)
            else:
                # Fill with N/A if fetch failed
                for col in range(1, 7):
                    na_item = QTableWidgetItem('N/A')
                    na_item.setTextAlignment(Qt.AlignCenter)
                    self.cve_table.setItem(row, col, na_item)
        
        # Connect double-click event for nested dialogs
        self.cve_table.cellDoubleClicked.connect(lambda row, col: self.on_cve_table_double_click(self.cve_table, row, col))

    def create_cve_details_view(self, layout, content):
        """Create a detailed view for CVE information (legacy method)"""
        # This method is kept for compatibility but replaced by create_cve_details_view_with_progress
        self.create_cve_details_view_with_progress(layout, content)
    
    def create_text_view(self, layout, content):
        """Create a text view for non-CVE content"""
        text_edit = QTextEdit()
        formatted_content = self.format_content(content, "")
        text_edit.setHtml(formatted_content)
        text_edit.setReadOnly(True)
        layout.addWidget(text_edit)
    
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

    def on_cve_table_double_click(self, table, row, column):
        """Handle double-click on CVE details table to show nested dialog"""
        item = table.item(row, column)
        if item:
            column_name = table.horizontalHeaderItem(column).text()
            content = item.text()
            
            # Show full content in tooltip for long text
            if hasattr(item, 'toolTip') and item.toolTip():
                content = item.toolTip()
            
            # Create nested detail dialog
            nested_dialog = QDialog(self)
            nested_dialog.setWindowTitle(f"{column_name} - Detailed View")
            nested_dialog.setGeometry(300, 300, 800, 500)
            nested_dialog.setStyleSheet("""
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
            
            # Layout for nested dialog
            nested_layout = QVBoxLayout()
            
            # Title label
            title_label = QLabel(f"<b>{column_name} Details</b>")
            title_label.setStyleSheet("""
                QLabel {
                    font-size: 16px;
                    color: #61269f;
                    padding: 10px;
                    margin-bottom: 5px;
                }
            """)
            nested_layout.addWidget(title_label)
            
            # Text content
            text_edit = QTextEdit()
            formatted_content = self.format_content(content, column_name)
            text_edit.setHtml(formatted_content)
            text_edit.setReadOnly(True)
            nested_layout.addWidget(text_edit)
            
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
            close_btn.clicked.connect(nested_dialog.close)
            nested_layout.addWidget(close_btn)
            
            nested_dialog.setLayout(nested_layout)
            nested_dialog.exec()

    def closeEvent(self, event):
        """Handle dialog close event"""
        # Cancel any running fetcher thread
        if self.fetcher_thread and self.fetcher_thread.isRunning():
            self.fetcher_thread.terminate()
            self.fetcher_thread.wait()
        event.accept()

class DataFetcher(QThread):
    """Thread to fetch data from database without blocking UI"""
    data_ready = Signal(list)
    
    def __init__(self):
        super().__init__()
        self.search_text = ""
        self.vendor_filter = ""
        self.product_filter = ""
        
    def set_filters(self, search_text, vendor_filter, product_filter):
        self.search_text = search_text
        self.vendor_filter = vendor_filter
        self.product_filter = product_filter
        
    def run(self):
        """Fetch data from database with filters"""
        try:
            db_setup = DatabaseSetup()
            if db_setup.create_connection(database='dxc_db'):
                cursor = db_setup.connection.cursor()
                
                # Build query with filters for CERT-FR data
                query = """
                    SELECT id, title, publish_date, resume, cve_ids,
                           affected_systems, vendors, products, base_score, last_fetch
                    FROM certfr_cve 
                    WHERE 1=1
                """
                params = []
                
                # Add search filter
                if self.search_text:
                    query += " AND (title LIKE %s OR resume LIKE %s OR cve_ids LIKE %s OR affected_systems LIKE %s)"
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
                
                # Order by publish_date desc, then by base_score desc
                query += " ORDER BY publish_date DESC, base_score DESC LIMIT 1000"
                
                cursor.execute(query, params)
                results = cursor.fetchall()
                
                # Convert to list of dictionaries
                data = []
                for row in results:
                    data.append({
                        'id': row[0],
                        'title': row[1] or '',
                        'publish_date': row[2].strftime('%Y-%m-%d') if row[2] else '',
                        'resume': row[3] or '',
                        'cve_ids': row[4] or '',
                        'affected_systems': row[5] or '',
                        'vendors': row[6] or '',
                        'products': row[7] or '',
                        'base_score': row[8] or '',
                        'last_fetch': row[9].strftime('%Y-%m-%d') if row[9] else ''
                    })
                
                cursor.close()
                db_setup.connection.close()
                
                self.data_ready.emit(data)
                
        except Exception as e:
            print(f"Error fetching CERT-FR data: {e}")
            self.data_ready.emit([])

class CERTFRTab(QWidget):
    """CERT-FR CVE data tab widget"""
    
    def __init__(self):
        super().__init__()
        self.data_fetcher = None
        self.vendors = []
        self.products = []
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
        
        # CERT-FR Logo and Header - made more compact
        header_layout = QHBoxLayout()
        header_layout.addStretch()
        
        # CERT-FR Logo - made smaller
        logo_label = QLabel()
        logo_label.setMaximumSize(130, 35)
        logo_label.setMinimumSize(130, 35)
        
        # Get absolute path to the CERT-FR logo image
        logo_path = resource_path("C:/Users/Simo/Documents/Work_space/DXC_Stage/Icons/certfr.png")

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
            logo_label.setText("CERT-FR Database")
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
        self.search_input.setPlaceholderText("Search alerts (title, description, CVE, affected systems, etc.)...")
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
        # Define columns for CERT-FR data
        columns = ['Date', 'Title', 'CVE', 'Description', 'Affected Systems']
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
        header.setSectionResizeMode(1, QHeaderView.Stretch)      # Title - stretches
        header.setSectionResizeMode(2, QHeaderView.Fixed)        # CVE
        header.setSectionResizeMode(3, QHeaderView.Stretch)      # Description - stretches
        header.setSectionResizeMode(4, QHeaderView.Stretch)      # Affected Systems - stretches
        
        # Set fixed widths for specific columns
        self.table.setColumnWidth(0, 90)   # Date
        self.table.setColumnWidth(2, 150)  # CVE
        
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
            
            # Check if this is the CVE column (index 2)
            is_cve_column = (column == 2)
            
            # Create and show detail dialog with CVE-specific handling
            dialog = DetailDialog(f"{column_name} Details", content, self, is_cve_column)
            dialog.exec()
        
    def load_filter_options(self):
        """Load vendor and product options for filters"""
        try:
            db_setup = DatabaseSetup()
            if db_setup.create_connection(database='dxc_db'):
                cursor = db_setup.connection.cursor()
                
                # Get unique vendors
                cursor.execute("SELECT DISTINCT vendors FROM certfr_cve WHERE vendors IS NOT NULL AND vendors != ''")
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
                
                # Get unique products
                cursor.execute("SELECT DISTINCT products FROM certfr_cve WHERE products IS NOT NULL AND products != ''")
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
        """Load CVE data from database"""
        if self.data_fetcher and self.data_fetcher.isRunning():
            return
            
        self.data_fetcher = DataFetcher()
        self.data_fetcher.set_filters(
            self.search_input.text(),
            self.vendor_combo.currentText(),
            self.product_combo.currentText()
        )
        self.data_fetcher.data_ready.connect(self.populate_table)
        self.data_fetcher.start()
        
    def refresh_table(self):
        """Refresh the table data"""
        self.load_data()
        
    def populate_table(self, data):
        """Populate table with CVE data"""
        self.table.setRowCount(len(data))
        
        for row, alert in enumerate(data):
            # Date - shows publish_date
            date_item = QTableWidgetItem(alert['publish_date'])
            date_item.setTextAlignment(Qt.AlignCenter)
            date_item.setFont(QFont("Segoe UI", 9))
            self.table.setItem(row, 0, date_item)
            
            # Title
            title_text = alert['title']
            title_item = QTableWidgetItem(title_text[:60] + '...' if len(title_text) > 60 else title_text)
            title_item.setToolTip(title_text)
            title_item.setFont(QFont("Segoe UI", 9))
            self.table.setItem(row, 1, title_item)
            
            # CVE - shows cve_ids (can be multiple CVEs)
            cve_text = alert['cve_ids']
            cve_item = QTableWidgetItem(cve_text[:30] + '...' if len(cve_text) > 30 else cve_text)
            cve_item.setTextAlignment(Qt.AlignCenter)
            cve_item.setFont(QFont("Consolas", 9, QFont.Bold))
            cve_item.setToolTip(cve_text)
            self.table.setItem(row, 2, cve_item)
            
            # Description - shows resume
            desc_text = alert['resume']
            desc_item = QTableWidgetItem(desc_text[:80] + '...' if len(desc_text) > 80 else desc_text)
            desc_item.setToolTip(desc_text)
            desc_item.setFont(QFont("Segoe UI", 9))
            self.table.setItem(row, 3, desc_item)
            
            # Affected Systems
            systems_text = alert['affected_systems']
            systems_item = QTableWidgetItem(systems_text[:60] + '...' if len(systems_text) > 60 else systems_text)
            systems_item.setToolTip(systems_text)
            systems_item.setFont(QFont("Segoe UI", 9))
            self.table.setItem(row, 4, systems_item)

    def highlight_row(self, identifier, date):
        """Highlight and select a specific row based on identifier and date"""
        for row in range(self.table.rowCount()):
            title_item = self.table.item(row, 1)  # Title column for CERT-FR
            date_item = self.table.item(row, 0)  # Date column
            
            if title_item and date_item:
                # For CERT-FR, we match by title (since identifier might be title for alerts)
                if title_item.text() == identifier or date_item.text() == date:
                    # Select the row
                    self.table.selectRow(row)
                    # Ensure the row is visible and centered
                    self.table.scrollToItem(title_item, QAbstractItemView.PositionAtCenter)
                    # Set focus on the table
                    self.table.setFocus()
                    print(f"Row highlighted and scrolled to: {identifier} at {date}")
                    break

class CERTFRWindow(QMainWindow):
    """Main window for CERT-FR CVE viewer"""
    
    def __init__(self):
        super().__init__()
        self.setWindowTitle("CVE Radar - CERT-FR Alerts")
        self.setGeometry(100, 100, 1600, 900)
        
        # Set window icon
        self.setWindowIcon(QIcon())
        
        # Create central widget
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        
        # Create layout
        layout = QVBoxLayout(central_widget)
        layout.setContentsMargins(0, 0, 0, 0)
        
        # Add CERT-FR tab
        certfr_tab = CERTFRTab()
        layout.addWidget(certfr_tab)

def main():
    """Main function to run the application"""
    app = QApplication(sys.argv)
    
    # Set application properties
    app.setApplicationName("CVE Radar - CERT-FR")
    app.setApplicationVersion("1.0")
    
    # Create and show window
    window = CERTFRWindow()
    window.show()
    
    sys.exit(app.exec())

if __name__ == "__main__":
    main()
