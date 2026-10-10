import sys
import os
from PySide6.QtWidgets import (QApplication, QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame, QScrollArea, 
                             QPushButton, QLineEdit, QGridLayout, QSizePolicy, QTextEdit, QComboBox,
                             QProgressBar, QListWidget, QListWidgetItem, QTabWidget, QCheckBox, QSpinBox,
                             QDateEdit, QGroupBox, QFormLayout, QMessageBox, QDialog, QDialogButtonBox)
from PySide6.QtCore import Qt, QThread, Signal, QTimer, QDate

# Add the parent directory to sys.path
sys.path.append(os.path.join(os.path.dirname(__file__), '..', '..'))

from Data_base.models import DatabaseSetup
from datetime import datetime, date, timedelta
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.mime.base import MIMEBase
from email import encoders
import os

class ReportGenerator(QThread):
    """Thread to generate security reports"""
    progress_updated = Signal(int, str)
    report_ready = Signal(str, dict)
    error_occurred = Signal(str)
    
    def __init__(self):
        super().__init__()
        self.report_date = None
        self.report_type = "daily"
        
    def set_parameters(self, report_date, report_type="daily"):
        self.report_date = report_date
        self.report_type = report_type
    
    def run(self):
        """Generate the security report"""
        try:
            self.progress_updated.emit(10, "Connecting to database...")
            
            db_setup = DatabaseSetup()
            if not db_setup.create_connection(database='dxc_db'):
                self.error_occurred.emit("Failed to connect to database")
                return
            
            cursor = db_setup.connection.cursor()
            
            # Determine date range
            if self.report_type == "daily":
                start_date = self.report_date
                end_date = self.report_date
            elif self.report_type == "weekly":
                start_date = self.report_date - timedelta(days=7)
                end_date = self.report_date
            
            self.progress_updated.emit(20, "Fetching CVE data...")
            
            # Fetch data from all sources
            vendor_data = {}
            total_cves = 0
            
            # NIST data
            self.progress_updated.emit(30, "Processing NIST data...")
            nist_query = """
                SELECT cve_id, vendors, products, description, base_score, severity, published_date
                FROM nist_cve 
                WHERE DATE(published_date) BETWEEN %s AND %s
                AND vendors IS NOT NULL AND vendors != ''
            """
            cursor.execute(nist_query, (start_date, end_date))
            nist_results = cursor.fetchall()
            
            for row in nist_results:
                self.process_vendor_data(vendor_data, row, 'NIST')
                total_cves += 1
            
            # eSanté data
            self.progress_updated.emit(40, "Processing eSanté data...")
            esante_query = """
                SELECT cve_id, cve_details_vendors, cve_details_products, cve_details_description, 
                       cvss, cve_details_severity, date
                FROM esante_cve 
                WHERE DATE(date) BETWEEN %s AND %s
                AND cve_details_vendors IS NOT NULL AND cve_details_vendors != ''
            """
            cursor.execute(esante_query, (start_date, end_date))
            esante_results = cursor.fetchall()
            
            for row in esante_results:
                self.process_vendor_data(vendor_data, row, 'eSanté')
                total_cves += 1
            
            # Cisco data
            self.progress_updated.emit(50, "Processing Cisco data...")
            cisco_query = """
                SELECT cve, cve_details_vendors, cve_details_products, cve_details_description,
                       cve_details_base_score, cve_details_severity, last_updated
                FROM cisco_cve 
                WHERE DATE(last_updated) BETWEEN %s AND %s
                AND cve_details_vendors IS NOT NULL AND cve_details_vendors != ''
            """
            cursor.execute(cisco_query, (start_date, end_date))
            cisco_results = cursor.fetchall()
            
            for row in cisco_results:
                self.process_vendor_data(vendor_data, row, 'Cisco')
                total_cves += 1
            
            # GitHub data
            self.progress_updated.emit(60, "Processing GitHub data...")
            github_query = """
                SELECT ID, clients, products, description, baseScore, lastModified
                FROM github_cve 
                WHERE DATE(lastModified) BETWEEN %s AND %s
                AND clients IS NOT NULL AND clients != ''
            """
            cursor.execute(github_query, (start_date, end_date))
            github_results = cursor.fetchall()
            
            for row in github_results:
                # GitHub uses 'clients' as vendors
                github_row = (row[0], row[1], row[2], row[3], row[4], '', row[5])
                self.process_vendor_data(vendor_data, github_row, 'GitHub')
                total_cves += 1
            
            # CERT-FR data
            self.progress_updated.emit(70, "Processing CERT-FR data...")
            certfr_query = """
                SELECT cve_ids, vendors, products, resume, base_score, title, publish_date
                FROM certfr_cve 
                WHERE DATE(publish_date) BETWEEN %s AND %s
                AND vendors IS NOT NULL AND vendors != ''
            """
            cursor.execute(certfr_query, (start_date, end_date))
            certfr_results = cursor.fetchall()
            
            for row in certfr_results:
                # CERT-FR structure: cve_ids, vendors, products, description, score, severity, date
                certfr_row = (row[0], row[1], row[2], row[3], row[4], 'HIGH', row[6])
                self.process_vendor_data(vendor_data, certfr_row, 'CERT-FR')
                total_cves += 1
            
            cursor.close()
            db_setup.connection.close()
            
            self.progress_updated.emit(90, "Formatting report...")
            
            # Generate HTML report (without summaries)
            html_report = self.generate_html_report(vendor_data, start_date, end_date, total_cves)
            
            self.progress_updated.emit(100, "Report generated successfully!")
            
            report_info = {
                'vendor_count': len(vendor_data),
                'total_cves': total_cves,
                'date_range': f"{start_date} to {end_date}",
                'vendor_data': vendor_data
            }
            
            self.report_ready.emit(html_report, report_info)
            
        except Exception as e:
            self.error_occurred.emit(f"Error generating report: {str(e)}")
    
    def process_vendor_data(self, vendor_data, row, source):
        """Process vendor data from database row"""
        cve_id, vendors_field, products_field, description, score, severity, date_field = row
        
        # Parse vendors
        vendors = []
        if vendors_field:
            for separator in [';', ',']:
                if separator in vendors_field:
                    vendors.extend([v.strip() for v in vendors_field.split(separator)])
                    break
            else:
                vendors = [vendors_field.strip()]
        
        for vendor in vendors:
            if vendor:
                vendor_normalized = vendor.lower().strip()
                
                if vendor_normalized not in vendor_data:
                    vendor_data[vendor_normalized] = {
                        'display_name': vendor.title(),
                        'alerts': [],
                        'products': set(),
                        'cves': set(),
                        'severities': set()
                    }
                
                # Derive severity if not present
                if not severity and score:
                    try:
                        score_float = float(score)
                        if score_float >= 9.0:
                            severity = 'CRITICAL'
                        elif score_float >= 7.0:
                            severity = 'HIGH'
                        elif score_float >= 4.0:
                            severity = 'MEDIUM'
                        else:
                            severity = 'LOW'
                    except:
                        severity = 'UNKNOWN'
                
                vendor_data[vendor_normalized]['alerts'].append({
                    'cve': cve_id or '',
                    'source': source,
                    'description': description or '',
                    'score': score or '',
                    'severity': severity or 'UNKNOWN',
                    'date': date_field
                })
                
                if cve_id:
                    vendor_data[vendor_normalized]['cves'].add(cve_id)
                if products_field:
                    for product in products_field.replace(';', ',').split(','):
                        if product.strip():
                            vendor_data[vendor_normalized]['products'].add(product.strip())
                if severity:
                    vendor_data[vendor_normalized]['severities'].add(severity)
    
    def generate_html_report(self, vendor_data, start_date, end_date, total_cves):
        """Generate HTML report without summary section"""
        html = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <meta charset="UTF-8">
            <title>CVE Security Report - {start_date} to {end_date}</title>
            <style>
                body {{
                    font-family: 'Arial', sans-serif;
                    line-height: 1.6;
                    margin: 0;
                    padding: 20px;
                    background-color: #f8f9fa;
                }}
                .header {{
                    background: linear-gradient(135deg, #61269f, #7d3cbc);
                    color: white;
                    padding: 30px;
                    border-radius: 10px;
                    text-align: center;
                    margin-bottom: 30px;
                }}
                .summary {{
                    background: white;
                    padding: 20px;
                    border-radius: 8px;
                    margin-bottom: 20px;
                    box-shadow: 0 2px 5px rgba(0,0,0,0.1);
                }}
                .vendor-section {{
                    background: white;
                    margin-bottom: 25px;
                    border-radius: 8px;
                    overflow: hidden;
                    box-shadow: 0 2px 5px rgba(0,0,0,0.1);
                }}
                .vendor-header {{
                    background: linear-gradient(135deg, #61269f, #7d3cbc);
                    color: white;
                    padding: 15px 20px;
                    font-size: 18px;
                    font-weight: bold;
                }}
                .vendor-content {{
                    padding: 20px;
                }}
                .cve-list {{
                    display: flex;
                    flex-wrap: wrap;
                    gap: 10px;
                    margin: 10px 0;
                }}
                .cve-badge {{
                    background: #e9ecef;
                    padding: 5px 10px;
                    border-radius: 15px;
                    font-size: 12px;
                    border-left: 3px solid #61269f;
                }}
                .severity-critical {{ border-left-color: #dc3545; }}
                .severity-high {{ border-left-color: #fd7e14; }}
                .severity-medium {{ border-left-color: #ffc107; }}
                .severity-low {{ border-left-color: #28a745; }}
                .products {{
                    margin: 15px 0;
                    font-style: italic;
                    color: #666;
                }}
                .footer {{
                    text-align: center;
                    margin-top: 30px;
                    color: #666;
                    font-size: 12px;
                }}
            </style>
        </head>
        <body>
            <div class="header">
                <h1>CVE Security Report</h1>
                <h2>{start_date} to {end_date}</h2>
                <p>Generated on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
            </div>
            
            <div class="summary">
                <h3>Executive Summary</h3>
                <ul>
                    <li><strong>Total CVEs/Alerts:</strong> {total_cves}</li>
                    <li><strong>Affected Vendors:</strong> {len(vendor_data)}</li>
                    <li><strong>Report Period:</strong> {start_date} to {end_date}</li>
                </ul>
            </div>
        """
        
        # Sort vendors by number of CVEs (descending)
        sorted_vendors = sorted(vendor_data.items(), 
                              key=lambda x: len(x[1]['alerts']), 
                              reverse=True)
        
        for vendor_key, vendor_info in sorted_vendors:
            vendor_name = vendor_info['display_name']
            alerts = vendor_info['alerts']
            products = vendor_info['products']
            
            html += f"""
            <div class="vendor-section">
                <div class="vendor-header">
                    {vendor_name} ({len(alerts)} alerts)
                </div>
                <div class="vendor-content">
                    <h4>CVEs/Alerts:</h4>
                    <div class="cve-list">
            """
            
            for alert in alerts:
                severity_class = f"severity-{alert['severity'].lower()}" if alert['severity'] else ""
                html += f'<span class="cve-badge {severity_class}">{alert["cve"]} ({alert["source"]}) - {alert["severity"]}</span>'
            
            html += f"""
                    </div>
                    
                    <h4>Affected Products:</h4>
                    <div class="products">
                        {', '.join(list(products)[:10]) if products else 'No specific products identified'}
                        {'...' if len(products) > 10 else ''}
                    </div>
                </div>
            </div>
            """
        
        html += f"""
            <div class="footer">
                <p>Report generated by CVE Radar Dashboard | {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
                <p>This is an automated security report. Please review all alerts carefully.</p>
            </div>
        </body>
        </html>
        """
        
        return html

class EmailSender(QThread):
    """Thread to send emails"""
    progress_updated = Signal(int, str)
    email_sent = Signal(bool, str)
    
    def __init__(self):
        super().__init__()
        self.smtp_server = "smtp.gmail.com"
        self.smtp_port = 587
        self.sender_email = ""
        self.sender_password = ""
        self.recipients = []
        self.subject = ""
        self.html_content = ""
        
    def set_email_params(self, sender_email, sender_password, recipients, subject, html_content):
        self.sender_email = sender_email
        self.sender_password = sender_password
        self.recipients = recipients
        self.subject = subject
        self.html_content = html_content
    
    def run(self):
        """Send email"""
        try:
            self.progress_updated.emit(20, "Connecting to Gmail SMTP...")
            
            # Create message
            msg = MIMEMultipart('alternative')
            msg['From'] = self.sender_email
            msg['To'] = ', '.join(self.recipients)
            msg['Subject'] = self.subject
            
            # Add HTML content
            html_part = MIMEText(self.html_content, 'html')
            msg.attach(html_part)
            
            self.progress_updated.emit(50, "Authenticating...")
            
            # Connect to Gmail SMTP
            server = smtplib.SMTP(self.smtp_server, self.smtp_port)
            server.starttls()
            server.login(self.sender_email, self.sender_password)
            
            self.progress_updated.emit(80, "Sending email...")
            
            # Send email
            server.send_message(msg)
            server.quit()
            
            self.progress_updated.emit(100, "Email sent successfully!")
            self.email_sent.emit(True, "Email sent successfully!")
            
        except Exception as e:
            self.email_sent.emit(False, f"Failed to send email: {str(e)}")

class EmailConfigDialog(QDialog):
    """Dialog for configuring email settings"""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Email Configuration")
        self.setFixedSize(400, 300)
        self.setup_ui()
        
    def setup_ui(self):
        layout = QVBoxLayout(self)
        
        # Email configuration
        form_layout = QFormLayout()
        
        self.email_input = QLineEdit()
        self.email_input.setPlaceholderText("your-email@gmail.com")
        form_layout.addRow("Gmail Address:", self.email_input)
        
        self.password_input = QLineEdit()
        self.password_input.setEchoMode(QLineEdit.Password)
        self.password_input.setPlaceholderText("App password or account password")
        form_layout.addRow("Password:", self.password_input)
        
        self.recipients_input = QTextEdit()
        self.recipients_input.setMaximumHeight(80)
        self.recipients_input.setPlaceholderText("Enter email addresses, one per line")
        form_layout.addRow("Recipients:", self.recipients_input)
        
        layout.addLayout(form_layout)
        
        # Note about app passwords
        note_label = QLabel("For Gmail, use App Passwords instead of your regular password.\nGo to Google Account Settings > Security > App passwords")
        note_label.setStyleSheet("color: #666; font-size: 11px; margin: 10px 0;")
        note_label.setWordWrap(True)
        layout.addWidget(note_label)
        
        # Buttons
        button_layout = QHBoxLayout()
        self.ok_button = QPushButton("OK")
        self.cancel_button = QPushButton("Cancel")
        
        self.ok_button.clicked.connect(self.accept)
        self.cancel_button.clicked.connect(self.reject)
        
        button_layout.addWidget(self.ok_button)
        button_layout.addWidget(self.cancel_button)
        layout.addLayout(button_layout)
    
    def get_email_config(self):
        """Get email configuration"""
        recipients = [email.strip() for email in self.recipients_input.toPlainText().split('\n') if email.strip()]
        return {
            'email': self.email_input.text(),
            'password': self.password_input.text(),
            'recipients': recipients
        }

class RapportSection(QWidget):
    """Send Report section for generating and sending security reports"""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.report_generator = None
        self.email_sender = None
        self.current_report_html = ""
        self.setup_content()
        
        # Clock refresh timer
        self.clock_timer = QTimer()
        self.clock_timer.timeout.connect(self.refresh_clock)
        self.clock_timer.start(1000)
    
    def refresh_clock(self):
        """Update the clock display in the header"""
        current_time = datetime.now().strftime("%H:%M:%S")
        for widget in self.findChildren(QLabel):
            if hasattr(widget, 'objectName') and widget.objectName() == 'time_label':
                widget.setText(current_time)
                break
    
    def setup_content(self):
        """Setup report generation content"""
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(15, 15, 15, 15)
        main_layout.setSpacing(15)
        
        # Header
        header_layout = QHBoxLayout()
        
        title_label = QLabel("Generate & Send Security Report")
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
        desc_label = QLabel("Create comprehensive security reports and send them via email")
        desc_label.setStyleSheet("""
            QLabel {
                color: #666;
                font-size: 14px;
                background: transparent;
                margin-bottom: 10px;
            }
        """)
        main_layout.addWidget(desc_label)
        
        # Create scrollable content area
        scroll_area = QScrollArea()
        scroll_area.setWidgetResizable(True)
        scroll_area.setHorizontalScrollBarPolicy(Qt.ScrollBarAsNeeded)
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
            QScrollBar::handle:vertical:hover {
                background: qlineargradient(x1: 0, y1: 0, x2: 1, y2: 0,
                    stop: 0 #7d3cbc, stop: 1 #9952d1);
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
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical,
            QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {
                border: none;
                background: none;
                height: 0px;
                width: 0px;
            }
        """)
        
        # Create scrollable widget
        scroll_widget = QWidget()
        scroll_widget.setStyleSheet("background-color: transparent;")
        
        # Main content in tabs
        self.create_main_tabs(scroll_widget)
        
        scroll_area.setWidget(scroll_widget)
        main_layout.addWidget(scroll_area)
    
    def create_main_tabs(self, parent_widget):
        """Create main tab widget"""
        layout = QVBoxLayout(parent_widget)
        layout.setContentsMargins(5, 5, 5, 5)
        
        tab_widget = QTabWidget()
        tab_widget.setStyleSheet("""
            QTabWidget::pane {
                border: 1px solid #e6d9f2;
                border-radius: 8px;
                background: white;
            }
            QTabBar::tab {
                background: #f8f7fe;
                color: #61269f;
                padding: 10px 20px;
                margin: 2px;
                border-radius: 5px;
                font-weight: bold;
            }
            QTabBar::tab:selected {
                background: #61269f;
                color: white;
            }
        """)
        
        # Configuration tab
        config_tab = self.create_config_tab()
        tab_widget.addTab(config_tab, "Configuration")
        
        # Preview tab
        preview_tab = self.create_preview_tab()
        tab_widget.addTab(preview_tab, "Preview")
        
        layout.addWidget(tab_widget)
    
    def create_config_tab(self):
        """Create configuration tab"""
        widget = QWidget()
        layout = QVBoxLayout(widget)
        layout.setSpacing(20)
        
        # Report Configuration
        config_group = QGroupBox("Vendor Report Configuration")
        config_group.setStyleSheet("""
            QGroupBox {
                font-weight: bold;
                color: #61269f;
                border: 2px solid #e6d9f2;
                border-radius: 8px;
                margin: 10px 0;
                padding-top: 10px;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 10px;
                padding: 0 5px 0 5px;
            }
        """)
        
        config_layout = QFormLayout(config_group)
        
        # Vendor selection
        vendor_layout = QHBoxLayout()
        self.vendor_combo = QComboBox()
        self.vendor_combo.setEditable(True)  # Allow typing
        self.vendor_combo.setStyleSheet(self.get_input_style())
        vendor_layout.addWidget(self.vendor_combo)
        
        refresh_vendors_btn = QPushButton("Refresh")
        refresh_vendors_btn.setStyleSheet("""
            QPushButton {
                background-color: #7d3cbc;
                color: white;
                border: none;
                padding: 5px 10px;
                border-radius: 5px;
                font-size: 11px;
            }
            QPushButton:hover {
                background-color: #9952d1;
            }
        """)
        refresh_vendors_btn.clicked.connect(self.load_vendors)
        vendor_layout.addWidget(refresh_vendors_btn)
        
        config_layout.addRow("Target Vendor:", vendor_layout)
        
        # Report type selection - only Daily and Weekly
        self.report_type_combo = QComboBox()
        self.report_type_combo.addItems(["Daily Report", "Weekly Report"])
        self.report_type_combo.setStyleSheet(self.get_input_style())
        config_layout.addRow("Report Type:", self.report_type_combo)
        
        # Date selection
        self.date_edit = QDateEdit()
        self.date_edit.setDate(QDate.currentDate())
        self.date_edit.setCalendarPopup(True)
        self.date_edit.setStyleSheet(self.get_input_style())
        config_layout.addRow("Report Date:", self.date_edit)
        
        layout.addWidget(config_group)
        
        # Email Configuration
        email_group = QGroupBox("Email Configuration")
        email_group.setStyleSheet(config_group.styleSheet())
        email_layout = QFormLayout(email_group)
        
        # Gmail address
        self.email_input = QLineEdit()
        self.email_input.setPlaceholderText("your-email@gmail.com")
        self.email_input.setStyleSheet(self.get_input_style())
        email_layout.addRow("Gmail Address:", self.email_input)
        
        # App password
        self.password_input = QLineEdit()
        self.password_input.setEchoMode(QLineEdit.Password)
        self.password_input.setPlaceholderText("Gmail App Password")
        self.password_input.setStyleSheet(self.get_input_style())
        email_layout.addRow("App Password:", self.password_input)
        
        # Recipients
        self.recipients_input = QTextEdit()
        self.recipients_input.setMaximumHeight(80)
        self.recipients_input.setPlaceholderText("Enter email addresses, one per line")
        self.recipients_input.setStyleSheet("""
            QTextEdit {
                padding: 8px 12px;
                border: 1px solid #9d7cb8;
                border-radius: 5px;
                background-color: white;
                font-size: 12px;
            }
            QTextEdit:focus {
                border-color: #61269f;
            }
        """)
        email_layout.addRow("Recipients:", self.recipients_input)
        
        # Note about app passwords
        note_label = QLabel("For Gmail, use App Passwords instead of your regular password.\nGo to Google Account Settings > Security > App passwords")
        note_label.setStyleSheet("color: #666; font-size: 11px; margin: 10px 0;")
        note_label.setWordWrap(True)
        email_layout.addRow("", note_label)
        
        layout.addWidget(email_group)
        
        # Actions
        actions_group = QGroupBox("Actions")
        actions_group.setStyleSheet(config_group.styleSheet())
        actions_layout = QVBoxLayout(actions_group)
        
        # Action buttons
        button_layout = QHBoxLayout()
        
        self.generate_btn = QPushButton("Generate Vendor Report")
        self.generate_btn.setStyleSheet("""
            QPushButton {
                background-color: #61269f;
                color: white;
                border: none;
                padding: 15px 25px;
                border-radius: 8px;
                font-weight: bold;
                font-size: 14px;
            }
            QPushButton:hover {
                background-color: #7d3cbc;
            }
            QPushButton:disabled {
                background-color: #ccc;
            }
        """)
        self.generate_btn.clicked.connect(self.generate_vendor_report)
        button_layout.addWidget(self.generate_btn)
        
        self.send_btn = QPushButton("Send Report")
        self.send_btn.setStyleSheet("""
            QPushButton {
                background-color: #28a745;
                color: white;
                border: none;
                padding: 15px 25px;
                border-radius: 8px;
                font-weight: bold;
                font-size: 14px;
            }
            QPushButton:hover {
                background-color: #218838;
            }
            QPushButton:disabled {
                background-color: #ccc;
            }
        """)
        self.send_btn.setEnabled(False)
        self.send_btn.clicked.connect(self.send_report)
        button_layout.addWidget(self.send_btn)
        
        actions_layout.addLayout(button_layout)
        
        # Progress bar
        self.progress_bar = QProgressBar()
        self.progress_bar.setStyleSheet("""
            QProgressBar {
                border: 2px solid #e6d9f2;
                border-radius: 5px;
                text-align: center;
                font-weight: bold;
            }
            QProgressBar::chunk {
                background-color: #61269f;
                border-radius: 3px;
            }
        """)
        self.progress_bar.setVisible(False)
        actions_layout.addWidget(self.progress_bar)
        
        # Status label
        self.status_label = QLabel("")
        self.status_label.setStyleSheet("color: #666; font-style: italic;")
        actions_layout.addWidget(self.status_label)
        
        layout.addWidget(actions_group)
        
        layout.addStretch()
        
        # Load vendors on initialization
        QTimer.singleShot(100, self.load_vendors)
        
        return widget
    
    def create_preview_tab(self):
        """Create preview tab"""
        widget = QWidget()
        layout = QVBoxLayout(widget)
        
        # Preview controls
        controls_layout = QHBoxLayout()
        
        refresh_btn = QPushButton("Refresh Preview")
        refresh_btn.setStyleSheet("""
            QPushButton {
                background-color: #61269f;
                color: white;
                border: none;
                padding: 8px 15px;
                border-radius: 5px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #7d3cbc;
            }
        """)
        refresh_btn.clicked.connect(self.refresh_preview)
        controls_layout.addWidget(refresh_btn)
        
        controls_layout.addStretch()
        
        layout.addLayout(controls_layout)
        
        # Preview area with scroll bars
        self.preview_area = QTextEdit()
        self.preview_area.setReadOnly(True)
        self.preview_area.setStyleSheet("""
            QTextEdit {
                border: 1px solid #e6d9f2;
                border-radius: 8px;
                background: white;
                font-family: Arial, sans-serif;
                font-size: 12px;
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
        """)
        self.preview_area.setHtml("<h3>No report generated yet</h3><p>Click 'Generate Report' to create a preview.</p>")
        layout.addWidget(self.preview_area)
        
        return widget
    
    def generate_vendor_report(self):
        """Generate vendor-specific security report"""
        vendor_name = self.vendor_combo.currentText().strip()
        if not vendor_name:
            QMessageBox.warning(self, "No Vendor Selected", "Please select or enter a vendor name.")
            return
            
        if hasattr(self, 'vendor_report_generator') and self.vendor_report_generator.isRunning():
            return
        
        # Get configuration - only daily or weekly
        report_type = self.report_type_combo.currentText().lower().split()[0]  # "daily" or "weekly"
        report_date = self.date_edit.date().toPython()
        
        # Show progress
        self.progress_bar.setVisible(True)
        self.progress_bar.setValue(0)
        self.generate_btn.setEnabled(False)
        self.status_label.setText(f"Generating {report_type} report for {vendor_name}...")
        
        # Start generation
        self.vendor_report_generator = VendorReportGenerator()
        self.vendor_report_generator.set_parameters(report_date, vendor_name, report_type)
        self.vendor_report_generator.progress_updated.connect(self.update_progress)
        self.vendor_report_generator.report_ready.connect(self.on_vendor_report_ready)
        self.vendor_report_generator.error_occurred.connect(self.on_report_error)
        self.vendor_report_generator.start()

    def update_progress(self, value, message):
        """Update progress bar and status"""
        self.progress_bar.setValue(value)
        self.status_label.setText(message)
    
    def on_report_ready(self, html_content, report_info):
        """Handle report generation completion"""
        self.current_report_html = html_content
        self.preview_area.setHtml(html_content)
        
        self.progress_bar.setVisible(False)
        self.generate_btn.setEnabled(True)
        self.send_btn.setEnabled(True)
        
        self.status_label.setText(f"Report generated: {report_info['vendor_count']} vendors, {report_info['total_cves']} CVEs")
    
    def on_vendor_report_ready(self, html_content, report_info):
        """Handle vendor report generation completion"""
        self.current_report_html = html_content
        self.preview_area.setHtml(html_content)
        
        self.progress_bar.setVisible(False)
        self.generate_btn.setEnabled(True)
        self.send_btn.setEnabled(True)
        
        report_type = self.report_type_combo.currentText().lower().split()[0]
        self.status_label.setText(f"{report_type.title()} vendor report generated: {report_info['total_cves']} CVEs found for {report_info['vendor_name']}")
    
    def on_report_error(self, error_message):
        """Handle report generation error"""
        self.progress_bar.setVisible(False)
        self.generate_btn.setEnabled(True)
        self.status_label.setText(f"Error: {error_message}")
        
        QMessageBox.warning(self, "Report Generation Error", error_message)
    
    def load_vendors(self):
        """Load available vendors from database"""
        if hasattr(self, 'vendor_fetcher') and self.vendor_fetcher.isRunning():
            return
            
        self.vendor_fetcher = VendorFetcher()
        self.vendor_fetcher.vendors_ready.connect(self.populate_vendors)
        self.vendor_fetcher.start()
    
    def populate_vendors(self, vendors):
        """Populate vendor combo box"""
        current_text = self.vendor_combo.currentText()
        self.vendor_combo.clear()
        self.vendor_combo.addItems(vendors)
        
        # Restore previous selection if it exists
        if current_text in vendors:
            self.vendor_combo.setCurrentText(current_text)
    
    def send_report(self):
        """Send report via email"""
        if not self.current_report_html:
            QMessageBox.warning(self, "No Report", "Please generate a report first.")
            return
        
        # Get email configuration from UI
        email = self.email_input.text().strip()
        password = self.password_input.text().strip()
        recipients_text = self.recipients_input.toPlainText().strip()
        
        if not email or not password or not recipients_text:
            QMessageBox.warning(self, "Incomplete Email Configuration", "Please fill in all email fields (Gmail address, app password, and recipients).")
            return
        
        recipients = [email.strip() for email in recipients_text.split('\n') if email.strip()]
        if not recipients:
            QMessageBox.warning(self, "No Recipients", "Please enter at least one recipient email address.")
            return
        
        # Prepare email - update subject for vendor report
        vendor_name = self.vendor_combo.currentText().strip()
        report_type = self.report_type_combo.currentText()
        subject = f"{report_type} - Vendor Security Report - {vendor_name} ({self.date_edit.date().toString('yyyy-MM-dd')})"
        
        # Show progress
        self.progress_bar.setVisible(True)
        self.progress_bar.setValue(0)
        self.send_btn.setEnabled(False)
        self.status_label.setText("Sending email...")
        
        # Start email sending
        self.email_sender = EmailSender()
        self.email_sender.set_email_params(
            email,
            password,
            recipients,
            subject,
            self.current_report_html
        )
        self.email_sender.progress_updated.connect(self.update_progress)
        self.email_sender.email_sent.connect(self.on_email_sent)
        self.email_sender.start()

    def on_email_sent(self, success, message):
        """Handle email sending completion"""
        self.progress_bar.setVisible(False)
        self.send_btn.setEnabled(True)
        self.status_label.setText(message)
        
        vendor_name = self.vendor_combo.currentText().strip()
        report_type = self.report_type_combo.currentText()
        
        if success:
            QMessageBox.information(self, "Email Sent", f"{report_type} vendor report for {vendor_name} sent successfully!")
        else:
            QMessageBox.warning(self, "Email Error", message)

    def refresh_preview(self):
        """Refresh the preview"""
        if self.current_report_html:
            self.preview_area.setHtml(self.current_report_html)
        else:
            self.preview_area.setHtml("<h3>No report generated yet</h3><p>Click 'Generate Report' to create a preview.</p>")

    def get_input_style(self):
        """Get standard input styling"""
        return """
            QComboBox, QDateEdit, QLineEdit {
                padding: 8px 12px;
                border: 1px solid #9d7cb8;
                border-radius: 5px;
                background-color: white;
                font-size: 12px;
            }
            QComboBox:focus, QDateEdit:focus, QLineEdit:focus {
                border-color: #61269f;
            }
        """

class VendorReportGenerator(QThread):
    """Thread to generate vendor-specific security reports"""
    progress_updated = Signal(int, str)
    report_ready = Signal(str, dict)
    error_occurred = Signal(str)
    
    def __init__(self):
        super().__init__()
        self.report_date = None
        self.vendor_name = ""
        self.report_type = "daily"
        
    def set_parameters(self, report_date, vendor_name, report_type="daily"):
        self.report_date = report_date
        self.vendor_name = vendor_name
        self.report_type = report_type
    
    def run(self):
        """Generate the vendor-specific security report"""
        try:
            self.progress_updated.emit(10, "Connecting to database...")
            
            db_setup = DatabaseSetup()
            if not db_setup.create_connection(database='dxc_db'):
                self.error_occurred.emit("Failed to connect to database")
                return
            
            cursor = db_setup.connection.cursor()
            
            # Determine date range based on report type
            if self.report_type == "daily":
                start_date = self.report_date
                end_date = self.report_date
            elif self.report_type == "weekly":
                start_date = self.report_date - timedelta(days=7)
                end_date = self.report_date
            
            self.progress_updated.emit(20, f"Fetching CVE data for {self.vendor_name}...")
            
            vendor_cves = []
            
            # NIST data
            self.progress_updated.emit(30, "Processing NIST data...")
            nist_query = """
                SELECT cve_id, vendors, products, description, base_score, severity, published_date
                FROM nist_cve 
                WHERE vendors LIKE %s
            """
            cursor.execute(nist_query, (f"%{self.vendor_name}%",))
            nist_results = cursor.fetchall()
            
            for row in nist_results:
                vendor_cves.append({
                    'source': 'NIST',
                    'cve_id': row[0] or '',
                    'description': row[3] or '',
                    'date': row[6].strftime('%Y-%m-%d') if row[6] else '',
                    'score': row[4] or '',
                    'severity': self.derive_severity(row[5], row[4]),
                    'products': row[2] or ''
                })
            
            # eSanté data
            self.progress_updated.emit(40, "Processing eSanté data...")
            esante_query = """
                SELECT cve_id, cve_details_vendors, cve_details_products, cve_details_description, 
                       cvss, cve_details_severity, date
                FROM esante_cve 
                WHERE cve_details_vendors LIKE %s
            """
            cursor.execute(esante_query, (f"%{self.vendor_name}%",))
            esante_results = cursor.fetchall()
            
            for row in esante_results:
                vendor_cves.append({
                    'source': 'eSanté',
                    'cve_id': row[0] or '',
                    'description': row[3] or '',
                    'date': row[6].strftime('%Y-%m-%d') if row[6] else '',
                    'score': row[4] or '',
                    'severity': self.derive_severity(row[5], row[4]),
                    'products': row[2] or ''
                })
            
            # Cisco data
            self.progress_updated.emit(50, "Processing Cisco data...")
            cisco_query = """
                SELECT cve, cve_details_vendors, cve_details_products, cve_details_description,
                       cve_details_base_score, cve_details_severity, last_updated
                FROM cisco_cve 
                WHERE cve_details_vendors LIKE %s
            """
            cursor.execute(cisco_query, (f"%{self.vendor_name}%",))
            cisco_results = cursor.fetchall()
            
            for row in cisco_results:
                vendor_cves.append({
                    'source': 'Cisco',
                    'cve_id': row[0] or '',
                    'description': row[3] or '',
                    'date': row[6].strftime('%Y-%m-%d') if row[6] else '',
                    'score': row[4] or '',
                    'severity': self.derive_severity(row[5], row[4]),
                    'products': row[2] or ''
                })
            
            # GitHub data
            self.progress_updated.emit(60, "Processing GitHub data...")
            github_query = """
                SELECT ID, clients, products, description, baseScore, lastModified
                FROM github_cve 
                WHERE clients LIKE %s
            """
            cursor.execute(github_query, (f"%{self.vendor_name}%",))
            github_results = cursor.fetchall()
            
            for row in github_results:
                vendor_cves.append({
                    'source': 'GitHub',
                    'cve_id': row[0] or '',
                    'description': row[3] or '',
                    'date': row[5].strftime('%Y-%m-%d') if row[5] else '',
                    'score': row[4] or '',
                    'severity': self.derive_severity('', row[4]),
                    'products': row[2] or ''
                })
            
            # CERT-FR data
            self.progress_updated.emit(70, "Processing CERT-FR data...")
            certfr_query = """
                SELECT cve_ids, vendors, products, resume, base_score, title, publish_date
                FROM certfr_cve 
                WHERE vendors LIKE %s
            """
            cursor.execute(certfr_query, (f"%{self.vendor_name}%",))
            certfr_results = cursor.fetchall()
            
            for row in certfr_results:
                vendor_cves.append({
                    'source': 'CERT-FR',
                    'cve_id': row[0] or '',
                    'description': row[3] or '',
                    'date': row[6].strftime('%Y-%m-%d') if row[6] else '',
                    'score': row[4] or '',
                    'severity': self.derive_severity('', row[4]) or 'HIGH',
                    'products': row[2] or ''
                })
            
            cursor.close()
            db_setup.connection.close()
            
            self.progress_updated.emit(90, "Formatting report...")
            
            # Sort CVEs by severity and date
            severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'UNKNOWN': 4}
            vendor_cves.sort(key=lambda x: (severity_order.get(x['severity'], 4), x['date']), reverse=True)
            
            # Generate HTML report without summary
            html_report = self.generate_vendor_html_report(vendor_cves)
            
            self.progress_updated.emit(100, "Vendor report generated successfully!")
            
            report_info = {
                'vendor_name': self.vendor_name,
                'total_cves': len(vendor_cves),
                'report_date': self.report_date.strftime('%Y-%m-%d'),
                'cves': vendor_cves
            }
            
            self.report_ready.emit(html_report, report_info)
            
        except Exception as e:
            self.error_occurred.emit(f"Error generating vendor report: {str(e)}")
    
    def derive_severity(self, severity, score):
        """Derive severity from score if not present"""
        if severity and severity.strip():
            return severity.upper()
        
        if score:
            try:
                score_float = float(score)
                if score_float >= 9.0:
                    return 'CRITICAL'
                elif score_float >= 7.0:
                    return 'HIGH'
                elif score_float >= 4.0:
                    return 'MEDIUM'
                elif score_float > 0.0:
                    return 'LOW'
            except (ValueError, TypeError):
                pass
        
        return 'UNKNOWN'
    
    def generate_vendor_html_report(self, vendor_cves):
        """Generate HTML report for vendor without summary"""
        report_type_display = self.report_type.title()
        
        html = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <meta charset="UTF-8">
            <title>{report_type_display} Vendor Security Report - {self.vendor_name}</title>
            <style>
                body {{
                    font-family: 'Arial', sans-serif;
                    line-height: 1.6;
                    margin: 0;
                    padding: 20px;
                    background-color: #f8f9fa;
                }}
                .header {{
                    background: linear-gradient(135deg, #61269f, #7d3cbc);
                    color: white;
                    padding: 30px;
                    border-radius: 10px;
                    text-align: center;
                    margin-bottom: 30px;
                }}
                .report-info {{
                    background: white;
                    padding: 20px;
                    border-radius: 8px;
                    margin-bottom: 20px;
                    box-shadow: 0 2px 5px rgba(0,0,0,0.1);
                }}
                .cve-table {{
                    background: white;
                    border-radius: 8px;
                    overflow: hidden;
                    box-shadow: 0 2px 5px rgba(0,0,0,0.1);
                    margin-bottom: 20px;
                }}
                table {{
                    width: 100%;
                    border-collapse: collapse;
                }}
                th, td {{
                    padding: 12px;
                    text-align: left;
                    border-bottom: 1px solid #ddd;
                }}
                th {{
                    background: linear-gradient(135deg, #61269f, #7d3cbc);
                    color: white;
                    font-weight: bold;
                }}
                .severity-critical {{ background-color: #ffebee; color: #c62828; font-weight: bold; }}
                .severity-high {{ background-color: #fff3e0; color: #ef6c00; font-weight: bold; }}
                .severity-medium {{ background-color: #fffde7; color: #f57f17; font-weight: bold; }}
                .severity-low {{ background-color: #e8f5e8; color: #2e7d32; font-weight: bold; }}
                .severity-unknown {{ background-color: #f5f5f5; color: #666; }}
                .products-cell {{
                    max-width: 300px;
                    word-wrap: break-word;
                }}
                .footer {{
                    text-align: center;
                    margin-top: 30px;
                    color: #666;
                    font-size: 12px;
                }}
            </style>
        </head>
        <body>
            <div class="header">
                <h1>{report_type_display} Vendor Security Report</h1>
                <h2>{self.vendor_name}</h2>
                <p>Report Date: {self.report_date.strftime('%Y-%m-%d')}</p>
                <p>Generated on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
            </div>
            
            <div class="report-info">
                <h3>Report Information</h3>
                <ul>
                    <li><strong>Target Vendor:</strong> {self.vendor_name}</li>
                    <li><strong>Report Type:</strong> {report_type_display}</li>
                    <li><strong>Report Date:</strong> {self.report_date.strftime('%Y-%m-%d')}</li>
                    <li><strong>Total CVEs Found:</strong> {len(vendor_cves)}</li>
                    <li><strong>Sources Analyzed:</strong> NIST, eSanté, Cisco, GitHub, CERT-FR</li>
                </ul>
            </div>
            
            <div class="cve-table">
                <h3 style="padding: 15px; margin: 0; background: #f8f9fa; border-bottom: 1px solid #ddd;">CVEs Linked to {self.vendor_name}</h3>
                <table>
                    <thead>
                        <tr>
                            <th>CVE ID</th>
                            <th>Source</th>
                            <th>Severity</th>
                            <th>CVSS Score</th>
                            <th>Date</th>
                            <th>Products</th>
                        </tr>
                    </thead>
                    <tbody>
        """
        
        for cve in vendor_cves:
            severity_class = f"severity-{cve['severity'].lower()}" if cve['severity'] else "severity-unknown"
            # Show all products without truncation
            products = cve['products'] or 'No specific products identified'
            
            html += f"""
                        <tr>
                            <td><strong>{cve['cve_id']}</strong></td>
                            <td>{cve['source']}</td>
                            <td class="{severity_class}">{cve['severity']}</td>
                            <td>{cve['score'] or 'N/A'}</td>
                            <td>{cve['date']}</td>
                            <td class="products-cell">{products}</td>
                        </tr>
            """
        
        html += f"""
                    </tbody>
                </table>
            </div>
            
            <div class="footer">
                <p>Report generated by CVE Radar Dashboard | {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
                <p>This is an automated {self.report_type} security report for {self.vendor_name}. Please review all CVEs carefully.</p>
            </div>
        </body>
        </html>
        """
        
        return html

class VendorFetcher(QThread):
    """Thread to fetch available vendors from database"""
    vendors_ready = Signal(list)
    
    def run(self):
        """Fetch unique vendors from all sources"""
        try:
            db_setup = DatabaseSetup()
            if db_setup.create_connection(database='dxc_db'):
                cursor = db_setup.connection.cursor()
                
                vendors = set()
                
                # NIST vendors
                cursor.execute("SELECT DISTINCT vendors FROM nist_cve WHERE vendors IS NOT NULL AND vendors != ''")
                for row in cursor.fetchall():
                    if row[0]:
                        vendor_parts = row[0].replace(';', ',').split(',')
                        for vendor in vendor_parts:
                            vendor = vendor.strip()
                            if vendor:
                                vendors.add(vendor)
                
                # eSanté vendors
                cursor.execute("SELECT DISTINCT cve_details_vendors FROM esante_cve WHERE cve_details_vendors IS NOT NULL AND cve_details_vendors != ''")
                for row in cursor.fetchall():
                    if row[0]:
                        vendor_parts = row[0].replace(';', ',').split(',')
                        for vendor in vendor_parts:
                            vendor = vendor.strip()
                            if vendor:
                                vendors.add(vendor)
                
                # Cisco vendors
                cursor.execute("SELECT DISTINCT cve_details_vendors FROM cisco_cve WHERE cve_details_vendors IS NOT NULL AND cve_details_vendors != ''")
                for row in cursor.fetchall():
                    if row[0]:
                        vendor_parts = row[0].replace(';', ',').split(',')
                        for vendor in vendor_parts:
                            vendor = vendor.strip()
                            if vendor:
                                vendors.add(vendor)
                
                # GitHub vendors (clients)
                cursor.execute("SELECT DISTINCT clients FROM github_cve WHERE clients IS NOT NULL AND clients != ''")
                for row in cursor.fetchall():
                    if row[0]:
                        vendor_parts = row[0].replace(';', ',').split(',')
                        for vendor in vendor_parts:
                            vendor = vendor.strip()
                            if vendor:
                                vendors.add(vendor)
                
                # CERT-FR vendors
                cursor.execute("SELECT DISTINCT vendors FROM certfr_cve WHERE vendors IS NOT NULL AND vendors != ''")
                for row in cursor.fetchall():
                    if row[0]:
                        vendor_parts = row[0].replace(';', ',').split(',')
                        for vendor in vendor_parts:
                            vendor = vendor.strip()
                            if vendor:
                                vendors.add(vendor)
                
                cursor.close()
                db_setup.connection.close()
                
                # Sort and emit
                sorted_vendors = sorted(list(vendors))
                self.vendors_ready.emit(sorted_vendors)
                
        except Exception as e:
            print(f"Error fetching vendors: {e}")
            self.vendors_ready.emit([])