import sys
import os
import re
from PySide6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame, QGridLayout, QScrollArea, QSizePolicy)
from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QFont, QPixmap

# Add matplotlib imports for charts with error handling
MATPLOTLIB_AVAILABLE = False
try:
    import matplotlib
    matplotlib.use('Qt5Agg')
    import matplotlib.pyplot as plt
    from matplotlib.backends.backend_qt5agg import FigureCanvasQTAgg as FigureCanvas
    from matplotlib.figure import Figure
    MATPLOTLIB_AVAILABLE = True
    print("Matplotlib successfully imported for HomeSection")
except ImportError as e:
    print(f"Matplotlib not available for charts: {e}")
    # Create dummy classes to prevent errors
    class FigureCanvas:
        def __init__(self, *args, **kwargs):
            pass
        def setStyleSheet(self, *args):
            pass
    
    class Figure:
        def __init__(self, *args, **kwargs):
            pass
        def add_subplot(self, *args):
            return None
        def patch(self):
            return self
        def set_facecolor(self, *args):
            pass
        def tight_layout(self):
            pass
except Exception as e:
    print(f"Matplotlib backend error: {e}")
    MATPLOTLIB_AVAILABLE = False
    
import os
import sys

def resource_path(relative_path):
    """ Get absolute path to resource, works for dev and PyInstaller """
    try:
        base_path = sys._MEIPASS
    except AttributeError:
        base_path = os.path.abspath(".")
    return os.path.join(base_path, relative_path)

from Data_base.models import DatabaseSetup
from datetime import datetime, date

def create_summary_card(title, total, critical, high, medium, low):
    """
    Creates a summary card widget with the given data.
    
    Args:
        title (str): The source name (e.g., "NIST CVEs").
        total (int): Total count.
        critical (int): Critical count.
        high (int): High severity count.
        medium (int): Medium severity count.
        low (int): Low severity count.
    
    Returns:
        QFrame: The constructed summary card widget.
    """
    card = QFrame()
    card.setObjectName("card")
    card.setMinimumSize(190, 110)  # Use minimum size instead of fixed
    card.setMaximumSize(190, 130)  # Add maximum size for flexibility
    card.setStyleSheet("""
        QFrame#card {
            background: #fcf9ff;
        }""")

    # Main layout
    layout = QVBoxLayout(card)
    layout.setContentsMargins(6, 6, 6, 6)
    layout.setSpacing(3)  # Reduced spacing

    # Title with border
    title_label = QLabel(title)
    title_label.setObjectName("titleLabel")
    title_label.setFont(QFont("Segoe UI", 11, QFont.Bold))
    title_label.setAlignment(Qt.AlignCenter)
    title_label.setStyleSheet("""
        QLabel {
            color: #8B5A9F;
            background: transparent;
            border: 1px solid #9d7cb8;
            border-radius: 4px;
            padding: 3px 8px;
            margin-bottom: 1px;
        }
    """)
    layout.addWidget(title_label)

    # Info container with border
    info_container = QFrame()
    info_container.setObjectName("infoContainer")
    info_container.setStyleSheet("""
        QFrame#infoContainer {
            background: transparent;
            border: 1px solid #9d7cb8;
            border-radius: 4px;
            padding: 2px;
        }
    """)
    info_layout = QVBoxLayout(info_container)
    info_layout.setContentsMargins(4, 3, 4, 3)
    info_layout.setSpacing(2)

    # Total count
    total_label = QLabel(f"Total: <b>{total}</b>")
    total_label.setFont(QFont("Segoe UI", 9))  # Slightly smaller font
    total_label.setAlignment(Qt.AlignCenter)
    info_layout.addWidget(total_label)

    # Severity grid (2x3 layout to accommodate separators)
    sev_grid = QGridLayout()
    sev_grid.setSpacing(1)
    sev_grid.setContentsMargins(0, 0, 0, 0)

    # Critical (top-left)
    crit_label = QLabel(f"<span style='color:#E53935'>Critical: {critical}</span>")
    crit_label.setFont(QFont("Segoe UI", 8))
    sev_grid.addWidget(crit_label, 0, 0)

    # Separator between Critical and High
    sep1 = QLabel("|")
    sep1.setFont(QFont("Segoe UI", 8))
    sep1.setStyleSheet("QLabel { color: #D1D5DB; }")
    sep1.setAlignment(Qt.AlignCenter)
    sev_grid.addWidget(sep1, 0, 1)

    # High (top-right)
    high_label = QLabel(f"<span style='color:#FB8C00'>High: {high}</span>")
    high_label.setFont(QFont("Segoe UI", 8))
    sev_grid.addWidget(high_label, 0, 2)

    # Medium (bottom-left)
    med_label = QLabel(f"<span style='color:#FDD835'>Medium: {medium}</span>")
    med_label.setFont(QFont("Segoe UI", 8))
    sev_grid.addWidget(med_label, 1, 0)

    # Separator between Medium and Low
    sep2 = QLabel("|")
    sep2.setFont(QFont("Segoe UI", 8))
    sep2.setStyleSheet("QLabel { color: #D1D5DB; }")
    sep2.setAlignment(Qt.AlignCenter)
    sev_grid.addWidget(sep2, 1, 1)

    # Low (bottom-right)
    low_label = QLabel(f"<span style='color:#43A047'>Low: {low}</span>")
    low_label.setFont(QFont("Segoe UI", 8))
    sev_grid.addWidget(low_label, 1, 2)

    info_layout.addLayout(sev_grid)
    layout.addWidget(info_container)

    return card

class HomeSection(QWidget):
    """Home section with overview and statistics"""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.stat_cards = {}
        self.card_data = {}  # Store card data for updates
        self.last_update_label = None
        self.current_time_label = None
        self.vendor_chart = None
        self.severity_chart = None
        self.setup_content()
        
        # Timer for real-time updates
        self.update_timer = QTimer()
        self.update_timer.timeout.connect(self.update_time_and_data)
        self.update_timer.start(30000)  # Update every 30 seconds
        
        # Timer for clock
        self.clock_timer = QTimer()
        self.clock_timer.timeout.connect(self.update_clock)
        self.clock_timer.start(1000)  # Update every second
        
    def setup_content(self):
        """Setup home content with scroll area"""
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)
        
        # Compact header (fixed at top)
        self.create_compact_header(main_layout)
        
        # Add centered timer section below header
        self.create_timer_section(main_layout)
        
        # Main content area with flexible layout
        content_area = QWidget()
        content_layout = QVBoxLayout(content_area)
        content_layout.setContentsMargins(30, 20, 30, 20)
        content_layout.setSpacing(20)
        
        # Add charts section
        self.create_charts_section(content_layout)
        
        # Add expandable spacer to push cards to bottom
        content_layout.addStretch(1) 
        
        # Today's alerts summary cards (fixed at bottom)
        self.create_summary_grid(content_layout)
        
        main_layout.addWidget(content_area)
        
    def create_compact_header(self, layout):
        """Create compact header with CVE Radar title, timer, and logo"""
        # Header wrapper with margin
        header_wrapper = QFrame()
        header_wrapper.setStyleSheet("QFrame { background: transparent; border: none; }")
        wrapper_layout = QVBoxLayout(header_wrapper)
        wrapper_layout.setContentsMargins(20, 20, 20, 0)
        
        header_container = QFrame()
        header_container.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)
        header_container.setStyleSheet("""
            QFrame {
                background: qlineargradient(x1: 0, y1: 0, x2: 1, y2: 1,
                    stop: 0 #61269f, stop: 0.3 #7d3cbc, stop: 0.7 #9952d1, stop: 1 #61269f);
                border-radius: 20px;
                border: 2px solid rgba(255, 255, 255, 0.2);
            }
        """)
        
        header_layout = QHBoxLayout(header_container)
        header_layout.setContentsMargins(30, 15, 30, 15)
        header_layout.setSpacing(20)
        
        # Left side - CVE Radar title
        title_section = QVBoxLayout()
        title_section.setSpacing(5)
        
        # Main title
        main_title = QLabel("CVE RADAR")
        main_title.setStyleSheet("""
            QLabel {
                color: #ffffff;
                font-size: 28px;
                font-weight: bold;
                font-family: 'Segoe UI', 'Arial Black', sans-serif;
                background: transparent;
                text-shadow: 2px 2px 4px rgba(0, 0, 0, 0.3);
                letter-spacing: 2px;
                border: none;
            }
        """)
        title_section.addWidget(main_title)
        
        # Subtitle
        subtitle = QLabel("Real-time Cybersecurity Vulnerability Monitoring")
        subtitle.setStyleSheet("""
            QLabel {
                color: rgba(255, 255, 255, 0.9);
                font-size: 12px;
                font-weight: 500;
                background: transparent;
                font-style: italic;
                border: none;
            }
        """)
        title_section.addWidget(subtitle)
        
        header_layout.addLayout(title_section)
        
        # Center - Timer section
        timer_section = QVBoxLayout()
        timer_section.setAlignment(Qt.AlignCenter)
        timer_section.setSpacing(8)
        
        # Current time
        self.current_time_label = QLabel()
        self.current_time_label.setStyleSheet("""
            QLabel {
                color: #ffffff;
                font-size: 24px;
                font-weight: bold;
                background: rgba(255, 255, 255, 0.15);
                border: 2px solid rgba(255, 255, 255, 0.3);
                border-radius: 12px;
                padding: 8px 16px;
                font-family: 'Consolas', 'Courier New', monospace;
                text-shadow: 1px 1px 2px rgba(0, 0, 0, 0.3);
                letter-spacing: 1px;
            }
        """)
        self.current_time_label.setAlignment(Qt.AlignCenter)
        timer_section.addWidget(self.current_time_label)
        
        # Last update time
        self.last_update_label = QLabel("Loading...")
        self.last_update_label.setStyleSheet("""
            QLabel {
                color: rgba(255, 255, 255, 0.9);
                font-size: 10px;
                font-weight: 500;
                background: rgba(255, 255, 255, 0.1);
                border: 1px solid rgba(255, 255, 255, 0.2);
                border-radius: 6px;
                padding: 4px 8px;
                font-family: 'Segoe UI', sans-serif;
            }
        """)
        self.last_update_label.setAlignment(Qt.AlignCenter)
        timer_section.addWidget(self.last_update_label)
        
        header_layout.addLayout(timer_section)
        
        # Right side - Logo
        logo_section = QVBoxLayout()
        logo_section.setAlignment(Qt.AlignRight | Qt.AlignCenter)
        
        # Logo image
        logo_label = QLabel()
        try:
            # Try to load logo.png from the project directory
            logo_path = resource_path("C:/Users/Simo/Documents/Work_space/DXC_Stage/Icons/dxc.png")
            if os.path.exists(logo_path):
                pixmap = QPixmap(logo_path)
                # Scale logo to fit nicely in header
                scaled_pixmap = pixmap.scaled(80, 60, Qt.KeepAspectRatio, Qt.SmoothTransformation)
                logo_label.setPixmap(scaled_pixmap)
            else:
                # Fallback text if logo not found
                logo_label.setText("🛡️")
                logo_label.setStyleSheet("""
                    QLabel {
                        color: #ffffff;
                        font-size: 40px;
                        background: transparent;
                    }
                """)
        except Exception as e:
            print(f"Could not load logo: {e}")
            # Fallback text
            logo_label.setText("🛡️")
            logo_label.setStyleSheet("""
                QLabel {
                    color: #ffffff;
                    font-size: 40px;
                    background: transparent;
                }
            """)
        
        logo_label.setAlignment(Qt.AlignCenter)
        logo_section.addWidget(logo_label)
        
        header_layout.addLayout(logo_section)
        
        wrapper_layout.addWidget(header_container)
        layout.addWidget(header_wrapper)
        
        # Update clock and fetch time immediately
        self.update_clock()
        self.update_last_fetch_time()

    def create_timer_section(self, layout):
        """Create description section below header"""
        timer_wrapper = QFrame()
        timer_wrapper.setStyleSheet("QFrame { background: transparent; border: none; }")
        wrapper_layout = QVBoxLayout(timer_wrapper)
        wrapper_layout.setContentsMargins(20, 5, 20, 5)  # Reduced from (20, 10, 20, 10)
        
        timer_container = QFrame()
        timer_container.setStyleSheet("""
            QFrame {
                background: qlineargradient(x1: 0, y1: 0, x2: 1, y2: 0,
                    stop: 0 rgba(97, 38, 159, 0.1), stop: 0.5 rgba(157, 124, 184, 0.15), stop: 1 rgba(97, 38, 159, 0.1));
                border: 2px solid rgba(139, 90, 159, 0.3);
                border-radius: 15px;
            }
        """)
        
        timer_layout = QVBoxLayout(timer_container)
        timer_layout.setContentsMargins(0, 0, 0, 0)  # Reduced from (30, 15, 30, 15)
        timer_layout.setSpacing(0)
        timer_layout.setAlignment(Qt.AlignCenter)
        
        # App description only
        description_label = QLabel("""
        <div style="text-align: center;">
            <p style="margin: 2px 0; font-size: 14px; font-weight: bold; color: #61269f;">CVE Radar Dashboard</p>
            <p style="margin: 1px 0; font-size: 10px; color: #9952d1;">
                Real-time tracking • Severity analysis • Vendor insights • Automated updates
            </p>
        </div>
        """)
        description_label.setStyleSheet("""
            QLabel {
                background: rgba(255, 255, 255, 0.5);
                border: 1px solid rgba(139, 90, 159, 0.2);
                border-radius: 10px;
                padding: 6px 12px;  /* Reduced from 12px 20px */
                margin: 0px;
            }
        """)
        description_label.setAlignment(Qt.AlignCenter)
        timer_layout.addWidget(description_label)
        
        wrapper_layout.addWidget(timer_container)
        layout.addWidget(timer_wrapper)
        
        # Update clock and fetch time immediately
        self.update_clock()
        self.update_last_fetch_time()

    def create_summary_grid(self, layout):
        """Create today's summary cards using the provided function"""
        # Cards section with flexible sizing
        cards_section = QFrame()
        cards_section.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)
        cards_section.setStyleSheet("""
            QFrame {
                background: transparent;
                border: none;
            }
        """)
        cards_section.move(50, 400)
        cards_section_layout = QVBoxLayout(cards_section)
        cards_section_layout.setContentsMargins(0, 0, 0, 0)  # Reduced from (0, 10, 0, 10)
        cards_section_layout.setSpacing(5)  # Reduced from 8
        
        # Title with reduced margins
        stats_title = QLabel("Today's Security Alerts Summary")
        stats_title.setStyleSheet("""
            QLabel {
                color: #61269f;
                font-size: 18px;
                font-weight: bold;
                background: transparent;
                margin: 0px;
                padding: 5px 0px;
                border-bottom: 2px solid #e6d9f2;
            }
        """)
        cards_section_layout.addWidget(stats_title)
        
        # Cards container with horizontal layout and scroll capability
        cards_scroll = QScrollArea()
        cards_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        cards_scroll.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        cards_scroll.setWidgetResizable(True)
        cards_scroll.setStyleSheet("""
            QScrollArea {
                background: transparent;
                border: none;
            }
        """)
        
        cards_container = QWidget()
        cards_container.setStyleSheet("""
            QWidget {
                background: transparent;
                border: none;
            }
        """)
        
        cards_layout = QHBoxLayout(cards_container)
        cards_layout.setSpacing(6)  # Reduced from 8
        cards_layout.setContentsMargins(0, 0, 0, 0)
        
        # Database sources configuration
        sources_config = [
            ("NIST CVEs", "nist_cve"),
            ("Esanté Alerts", "esante_cve"), 
            ("Cisco Advisories", "cisco_cve"),
            ("NCA Alerts", "nca_cve"),
            ("GitHub CVEs", "github_cve"),
            ("CERT-FR", "certfr_cve")
        ]
        
        # Create cards horizontally
        for i, (source_name, table_name) in enumerate(sources_config):
            # Initialize with zero values
            card = create_summary_card(source_name, 0, 0, 0, 0, 0)
            
            # Apply consistent styling to all cards
            card.setStyleSheet("""
                QFrame#card {
                    background: #fcf9ff;
                    border: 2px solid #E5E7EB;
                    border-radius: 12px;
                }
                QFrame#card:hover {
                    border-color: #8B5A9F;
                    background: #fefefe;
                }
            """)
            
            # Store reference for updates
            self.stat_cards[source_name] = card
            self.card_data[table_name] = {
                'source_name': source_name,
                'total': 0,
                'critical': 0,
                'high': 0,
                'medium': 0,
                'low': 0
            }
            
            cards_layout.addWidget(card)
        
        cards_scroll.setWidget(cards_container)
        cards_section_layout.addWidget(cards_scroll)
        
        # Add the cards section to the main layout
        layout.addWidget(cards_section)
        
        # Load today's data
        self.load_todays_data()
        
    def create_charts_section(self, layout):
        """Create charts section with vendor pie chart and severity bar chart"""
        if not MATPLOTLIB_AVAILABLE:
            # Create placeholder for charts when matplotlib is not available
            placeholder_container = QFrame()
            placeholder_container.setStyleSheet("""
                QFrame {
                    background: #fcf9ff;
                    border: 2px solid #E5E7EB;
                    border-radius: 12px;
                }
            """)
            placeholder_container.setFixedHeight(200)
            
            placeholder_layout = QVBoxLayout(placeholder_container)
            placeholder_layout.setContentsMargins(10, 10, 10, 10)
            
            placeholder_label = QLabel("📊 Charts require matplotlib\nInstall with: pip install matplotlib")
            placeholder_label.setStyleSheet("""
                QLabel {
                    color: #61269f;
                    font-size: 16px;
                    font-weight: bold;
                    background: transparent;
                    border: none;
                    text-align: center;
                }
            """)
            placeholder_label.setAlignment(Qt.AlignCenter)
            placeholder_layout.addWidget(placeholder_label)
            
            layout.addWidget(placeholder_container)
            return
        
        # Charts container
        charts_container = QFrame()
        charts_container.setStyleSheet("""
            QFrame {
                background: transparent;
                border: none;
            }
        """)
        charts_container.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        charts_container.setFixedHeight(350)
        
        charts_layout = QHBoxLayout(charts_container)
        charts_layout.setSpacing(10)
        charts_layout.setContentsMargins(0, 0, 0, 0)
        
        # Left chart - Vendor Distribution (Pie Chart)
        vendor_frame = QFrame()
        vendor_frame.setStyleSheet("""
            QFrame {
                background: #fcf9ff;
                border: 2px solid #E5E7EB;
                border-radius: 12px;
            }
        """)
        vendor_layout = QVBoxLayout(vendor_frame)
        vendor_layout.setContentsMargins(8, 5, 8, 8)
        vendor_frame.setFixedWidth(520)
        
        vendor_title = QLabel("Top 5 Vendors Distribution")
        vendor_title.setStyleSheet("""
            QLabel {
                color: #61269f;
                font-size: 16px;
                font-weight: bold;
                background: transparent;
                border: none;
                padding: 5px 0px;
            }
        """)
        vendor_title.setAlignment(Qt.AlignCenter)
        vendor_layout.addWidget(vendor_title)
        
        # Create vendor pie chart
        self.vendor_chart = self.create_vendor_pie_chart()
        vendor_layout.addWidget(self.vendor_chart)
        
        # Right chart - Severity Distribution (Bar Chart)
        severity_frame = QFrame()
        severity_frame.setStyleSheet("""
            QFrame {
                background: #fcf9ff;
                border: 2px solid #E5E7EB;
                border-radius: 12px;
            }
        """)
        severity_layout = QVBoxLayout(severity_frame)
        severity_layout.setContentsMargins(0, 0, 0, 0)
        
        severity_title = QLabel("Severity Distribution")
        severity_title.setStyleSheet("""
            QLabel {
                color: #61269f;
                font-size: 16px;
                font-weight: bold;
                background: transparent;
                border: none;
                padding: 5px 0px;
            }
        """)
        severity_title.setAlignment(Qt.AlignCenter)
        severity_layout.addWidget(severity_title)
        
        # Create severity bar chart
        self.severity_chart = self.create_severity_bar_chart()
        severity_layout.addWidget(self.severity_chart)
        
        charts_layout.addWidget(vendor_frame)
        charts_layout.addWidget(severity_frame)
        
        layout.addWidget(charts_container)

    def normalize_vendor_name(self, vendor_name):
        """Normalize vendor names by removing extra spaces, converting to lowercase"""
        if not vendor_name or vendor_name.strip() == '':
            return 'Unknown'
        
        # Convert to lowercase and strip spaces
        normalized = str(vendor_name).strip().lower()
        
        # Handle common variations
        vendor_mappings = {
            'microsoft': 'Microsoft',
            'cisco': 'Cisco',
            'oracle': 'Oracle',
            'google': 'Google',
            'apple': 'Apple',
            'adobe': 'Adobe',
            'ibm': 'IBM',
            'redhat': 'Red Hat',
            'red hat': 'Red Hat',
            'vmware': 'VMware',
            'intel': 'Intel'
        }
        
        return vendor_mappings.get(normalized, normalized.title())

    def get_vendor_data(self):
        """Get vendor distribution data from all sources"""
        vendor_counts = {}
        
        try:
            db_setup = DatabaseSetup()
            if db_setup.create_connection(database='dxc_db'):
                cursor = db_setup.connection.cursor()
                
                # Tables and their vendor columns - corrected column names
                vendor_queries = {
                    "nist_cve": "SELECT vendors FROM nist_cve WHERE vendors IS NOT NULL AND vendors != ''",
                    "cisco_cve": "SELECT cve_details_vendors FROM cisco_cve WHERE cve_details_vendors IS NOT NULL AND cve_details_vendors != ''",
                    "esante_cve": "SELECT cve_details_vendors FROM esante_cve WHERE cve_details_vendors IS NOT NULL AND cve_details_vendors != ''",
                    "github_cve": "SELECT clients FROM github_cve WHERE clients IS NOT NULL AND clients != ''",
                    "certfr_cve": "SELECT vendors FROM certfr_cve WHERE vendors IS NOT NULL AND vendors != ''",
                    "nca_cve": "SELECT 'NCA' as vendor FROM nca_cve WHERE date = %s"  # Add date filter
                }
                
                for table, query in vendor_queries.items():
                    try:
                        if table == "nca_cve":
                            from datetime import date
                            today = date.today()
                            date_str = today.strftime("%d/%m/%Y")
                            cursor.execute(query, (date_str,))
                        else:
                            cursor.execute(query)
                        results = cursor.fetchall()
                        
                        for row in results:
                            vendor = row[0]
                            if vendor:
                                # Handle multiple vendors separated by comma or semicolon
                                vendors = re.split('[,;]', str(vendor))
                                for v in vendors:
                                    normalized_vendor = self.normalize_vendor_name(v)
                                    vendor_counts[normalized_vendor] = vendor_counts.get(normalized_vendor, 0) + 1
                    except Exception as e:
                        print(f"Error querying {table}: {e}")
                
                cursor.close()
                db_setup.connection.close()
                
        except Exception as e:
            print(f"Error getting vendor data: {e}")
        
        # Get top 7 vendors (increased from 5)
        sorted_vendors = sorted(vendor_counts.items(), key=lambda x: x[1], reverse=True)
        top_7 = sorted_vendors[:10]
        others_count = sum(count for _, count in sorted_vendors[7:])
        
        if others_count > 0:
            top_7.append(('Others', others_count))
            
        return top_7

    def get_severity_data(self):
        """Get severity distribution data from all sources"""
        severity_counts = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0}
        
        try:
            db_setup = DatabaseSetup()
            if db_setup.create_connection(database='dxc_db'):
                cursor = db_setup.connection.cursor()
                
                # Table configurations for severity counting - corrected column names
                table_configs = {
                    "nist_cve": {
                        "severity_column": "severity",
                        "score_column": "base_score"
                    },
                    "esante_cve": {
                        "severity_column": "cve_details_severity",
                        "score_column": "cve_details_base_score"
                    },
                    "cisco_cve": {
                        "severity_column": "cve_details_severity",
                        "score_column": "cve_details_base_score"
                    },
                    "github_cve": {
                        "severity_column": None,
                        "score_column": "baseScore"
                    },
                    "certfr_cve": {
                        "severity_column": None,
                        "score_column": "base_score"
                    },
                    "nca_cve": {
                        "severity_column": "severity",
                        "score_column": None
                    }
                }
                
                for table_name, config in table_configs.items():
                    try:
                        if config['score_column'] and config['severity_column']:
                            query = f"""
                                SELECT 
                                    SUM(CASE WHEN CAST({config['score_column']} AS DECIMAL(5,2)) >= 9.0 OR {config['severity_column']} = 'CRITICAL' THEN 1 ELSE 0 END) as critical,
                                    SUM(CASE WHEN (CAST({config['score_column']} AS DECIMAL(5,2)) >= 7.0 AND CAST({config['score_column']} AS DECIMAL(5,2)) < 9.0) OR {config['severity_column']} = 'HIGH' THEN 1 ELSE 0 END) as high,
                                    SUM(CASE WHEN (CAST({config['score_column']} AS DECIMAL(5,2)) >= 4.0 AND CAST({config['score_column']} AS DECIMAL(5,2)) < 7.0) OR {config['severity_column']} IN ('MEDIUM', 'MODERATE') THEN 1 ELSE 0 END) as medium,
                                    SUM(CASE WHEN (CAST({config['score_column']} AS DECIMAL(5,2)) > 0.0 AND CAST({config['score_column']} AS DECIMAL(5,2)) < 4.0) OR {config['severity_column']} = 'LOW' THEN 1 ELSE 0 END) as low
                                FROM {table_name}
                            """
                        elif config['severity_column']:
                            query = f"""
                                SELECT 
                                    SUM(CASE WHEN {config['severity_column']} = 'CRITICAL' THEN 1 ELSE 0 END) as critical,
                                    SUM(CASE WHEN {config['severity_column']} = 'HIGH' THEN 1 ELSE 0 END) as high,
                                    SUM(CASE WHEN {config['severity_column']} IN ('MEDIUM', 'MODERATE') THEN 1 ELSE 0 END) as medium,
                                    SUM(CASE WHEN {config['severity_column']} = 'LOW' THEN 1 ELSE 0 END) as low
                                FROM {table_name}
                            """
                        else:
                            query = f"""
                                SELECT 
                                    SUM(CASE WHEN CAST({config['score_column']} AS DECIMAL(5,2)) >= 9.0 THEN 1 ELSE 0 END) as critical,
                                    SUM(CASE WHEN CAST({config['score_column']} AS DECIMAL(5,2)) >= 7.0 AND CAST({config['score_column']} AS DECIMAL(5,2)) < 9.0 THEN 1 ELSE 0 END) as high,
                                    SUM(CASE WHEN CAST({config['score_column']} AS DECIMAL(5,2)) >= 4.0 AND CAST({config['score_column']} AS DECIMAL(5,2)) < 7.0 THEN 1 ELSE 0 END) as medium,
                                    SUM(CASE WHEN CAST({config['score_column']} AS DECIMAL(5,2)) > 0.0 AND CAST({config['score_column']} AS DECIMAL(5,2)) < 4.0 THEN 1 ELSE 0 END) as low
                                FROM {table_name}
                            """
                        
                        cursor.execute(query)
                        result = cursor.fetchone()
                        
                        if result:
                            # Convert to int to avoid Decimal issues
                            severity_counts['Critical'] += int(result[0] or 0)
                            severity_counts['High'] += int(result[1] or 0)
                            severity_counts['Medium'] += int(result[2] or 0)
                            severity_counts['Low'] += int(result[3] or 0)
                            
                    except Exception as e:
                        print(f"Error querying severity for {table_name}: {e}")
                
                cursor.close()
                db_setup.connection.close()
                
        except Exception as e:
            print(f"Error getting severity data: {e}")
        
        return severity_counts

    def create_vendor_pie_chart(self):
        """Create vendor distribution pie chart"""
        if not MATPLOTLIB_AVAILABLE:
            placeholder = QLabel("Chart requires matplotlib")
            placeholder.setStyleSheet("QLabel { color: #61269f; font-size: 12px; }")
            placeholder.setAlignment(Qt.AlignCenter)
            return placeholder
            
        try:
            # Increased figure size for bigger pie chart and legend
            fig = Figure(figsize=(10, 6), dpi=80)
            fig.patch.set_facecolor('#fcf9ff')
            
            ax = fig.add_subplot(111)
            
            # Get vendor data
            vendor_data = self.get_vendor_data()
            
            if vendor_data:
                labels = [item[0] for item in vendor_data]
                sizes = [item[1] for item in vendor_data]
                
                # Extended theme matching colors for more vendors
                colors = ['#61269f', '#7d3cbc', '#9952d1', '#b068e6', '#c77efb', '#de94ff', '#a555d6', '#8e3ec4']
                
                # Create pie chart with vendor names on slices and move it to the left
                wedges, texts, autotexts = ax.pie(sizes, labels=labels, autopct='%1.1f%%', 
                                                colors=colors[:len(sizes)], startangle=90,
                                                radius=1.0, center=(-0.3, 0))  # Move center to left
                
                # Customize text with larger fonts
                for autotext in autotexts:
                    autotext.set_color('white')
                    autotext.set_fontweight('bold')
                    autotext.set_fontsize(8)
                    
                # Customize vendor name labels on the pie
                for text in texts:
                    text.set_fontsize(8)
                    text.set_fontweight('bold')
                    text.set_color('#2D3748')
                
                # Add legend with custom positioning and styling (moved more to the right)
                legend = ax.legend(wedges, labels, 
                                 title="Vendors",
                                 loc="center left",
                                 bbox_to_anchor=(0.9, 0, 0.5, 1),
                                 fontsize=9,
                                 title_fontsize=10)
                
                # Style the legend
                legend.get_title().set_color('#61269f')
                legend.get_title().set_fontweight('bold')
                legend.get_frame().set_facecolor('#fcf9ff')
                legend.get_frame().set_edgecolor('#E5E7EB')
                legend.get_frame().set_linewidth(1)
                legend.get_frame().set_alpha(0.9)
                
                # Style legend text
                for text in legend.get_texts():
                    text.set_color('#2D3748')
                    
                # Adjust the layout to accommodate moved pie chart
                ax.set_xlim(-1.5, 1.5)
                ax.set_ylim(-1.2, 1.2)
            else:
                ax.text(0.5, 0.5, 'No data available', ha='center', va='center', 
                       fontsize=12, color='#61269f')
            
            ax.set_facecolor('#fcf9ff')
            # Adjust layout with more padding for the legend
            fig.tight_layout(pad=1.0)
            
            canvas = FigureCanvas(fig)
            canvas.setStyleSheet("background-color: transparent;")
            return canvas
        except Exception as e:
            print(f"Error creating vendor pie chart: {e}")
            placeholder = QLabel("Chart error")
            placeholder.setStyleSheet("QLabel { color: #61269f; font-size: 12px; }")
            placeholder.setAlignment(Qt.AlignCenter)
            return placeholder

    def create_severity_bar_chart(self):
        """Create severity distribution bar chart"""
        if not MATPLOTLIB_AVAILABLE:
            placeholder = QLabel("Chart requires matplotlib")
            placeholder.setStyleSheet("QLabel { color: #61269f; font-size: 12px; }")
            placeholder.setAlignment(Qt.AlignCenter)
            return placeholder
            
        try:
            fig = Figure(figsize=(6, 4), dpi=80)
            fig.patch.set_facecolor('#fcf9ff')
            
            ax = fig.add_subplot(111)
            
            # Get severity data
            severity_data = self.get_severity_data()
            
            severities = ['Critical', 'High', 'Medium', 'Low']
            counts = [severity_data[sev] for sev in severities]
            colors = ['#E53935', '#FB8C00', '#FDD835', '#43A047']  # Matching the card colors
            
            bars = ax.bar(severities, counts, color=colors, alpha=0.8)
            
            # Customize the chart
            ax.set_ylabel('Number of Alerts', fontsize=10, color='#2D3748')
            ax.set_title('Alert Distribution by Severity', fontsize=12, color='#61269f', fontweight='bold')
            ax.set_facecolor('#fcf9ff')
            
            # Add value labels on bars - fix decimal multiplication error
            max_count = max(counts) if counts else 1
            for bar, count in zip(bars, counts):
                height = bar.get_height()
                if max_count > 0:
                    # Convert to float to avoid Decimal multiplication issues
                    offset = float(max_count) * 0.01
                    ax.text(bar.get_x() + bar.get_width()/2., height + offset,
                           f'{int(count)}', ha='center', va='bottom', fontsize=9, fontweight='bold')
            
            # Customize grid and spines
            ax.grid(True, alpha=0.3, linestyle='--')
            ax.spines['top'].set_visible(False)
            ax.spines['right'].set_visible(False)
            ax.spines['left'].set_color('#E5E7EB')
            ax.spines['bottom'].set_color('#E5E7EB')
            
            # Rotate x-axis labels if needed
            if MATPLOTLIB_AVAILABLE:
                plt.setp(ax.get_xticklabels(), rotation=0, ha='center')
            
            fig.tight_layout()
            
            canvas = FigureCanvas(fig)
            canvas.setStyleSheet("background-color: transparent;")
            return canvas
        except Exception as e:
            print(f"Error creating severity bar chart: {e}")
            placeholder = QLabel("Chart error")
            placeholder.setStyleSheet("QLabel { color: #61269f; font-size: 12px; }")
            placeholder.setAlignment(Qt.AlignCenter)
            return placeholder

    def load_todays_data(self):
        """Load today's data from database for all sources"""
        try:
            today = date.today()
            db_setup = DatabaseSetup()
            if db_setup.create_connection(database='dxc_db'):
                cursor = db_setup.connection.cursor()
                
                # Define table configurations with their date and severity columns - corrected column names
                table_configs = {
                    "nist_cve": {
                        "date_column": "published_date",
                        "severity_column": "severity",
                        "score_column": "base_score"
                    },
                    "esante_cve": {
                        "date_column": "date",
                        "severity_column": "cve_details_severity",
                        "score_column": "cve_details_base_score"
                    },
                    "cisco_cve": {
                        "date_column": "last_updated",
                        "severity_column": "cve_details_severity",
                        "score_column": "cve_details_base_score"
                    },
                    "github_cve": {
                        "date_column": "lastModified",
                        "severity_column": None,
                        "score_column": "baseScore"
                    },
                    "certfr_cve": {
                        "date_column": "publish_date",
                        "severity_column": None,
                        "score_column": "base_score"
                    },
                    "nca_cve": {
                        "date_column": "date",  # string DD/MM/YYYY
                        "severity_column": "severity",
                        "score_column": None
                    }
                }
                
                for table_name, config in table_configs.items():
                    try:
                        # Get today's total count - fix decimal issues
                        if config['score_column'] and config['severity_column']:
                            query = f"""
                                SELECT COUNT(*), 
                                       SUM(CASE WHEN CAST({config['score_column']} AS DECIMAL(5,2)) >= 9.0 OR {config['severity_column']} = 'CRITICAL' THEN 1 ELSE 0 END) as critical,
                                       SUM(CASE WHEN (CAST({config['score_column']} AS DECIMAL(5,2)) >= 7.0 AND CAST({config['score_column']} AS DECIMAL(5,2)) < 9.0) OR {config['severity_column']} = 'HIGH' THEN 1 ELSE 0 END) as high,
                                       SUM(CASE WHEN (CAST({config['score_column']} AS DECIMAL(5,2)) >= 4.0 AND CAST({config['score_column']} AS DECIMAL(5,2)) < 7.0) OR {config['severity_column']} IN ('MEDIUM', 'MODERATE') THEN 1 ELSE 0 END) as medium,
                                       SUM(CASE WHEN (CAST({config['score_column']} AS DECIMAL(5,2)) > 0.0 AND CAST({config['score_column']} AS DECIMAL(5,2)) < 4.0) OR {config['severity_column']} = 'LOW' THEN 1 ELSE 0 END) as low
                                FROM {table_name} 
                                WHERE DATE({config['date_column']}) = %s
                            """
                            cursor.execute(query, (today,))
                        elif config['severity_column']:
                            # Special handling for NCA (string date DD/MM/YYYY, severity values are capitalized)
                            if table_name == "nca_cve":
                                query = f"""
                                    SELECT COUNT(*),
                                           SUM(CASE WHEN {config['severity_column']} = 'Critical' THEN 1 ELSE 0 END) as critical,
                                           SUM(CASE WHEN {config['severity_column']} = 'High' THEN 1 ELSE 0 END) as high,
                                           SUM(CASE WHEN {config['severity_column']} IN ('Medium', 'Moderate') THEN 1 ELSE 0 END) as medium,
                                           SUM(CASE WHEN {config['severity_column']} = 'Low' THEN 1 ELSE 0 END) as low
                                    FROM {table_name}
                                    WHERE {config['date_column']} = %s
                                """
                                date_str = today.strftime("%d/%m/%Y")
                                cursor.execute(query, (date_str,))
                            else:
                                query = f"""
                                    SELECT COUNT(*),
                                           SUM(CASE WHEN {config['severity_column']} = 'CRITICAL' THEN 1 ELSE 0 END) as critical,
                                           SUM(CASE WHEN {config['severity_column']} = 'HIGH' THEN 1 ELSE 0 END) as high,
                                           SUM(CASE WHEN {config['severity_column']} IN ('MEDIUM', 'MODERATE') THEN 1 ELSE 0 END) as medium,
                                           SUM(CASE WHEN {config['severity_column']} = 'LOW' THEN 1 ELSE 0 END) as low
                                    FROM {table_name}
                                    WHERE DATE({config['date_column']}) = %s
                                """
                                cursor.execute(query, (today,))
                        else:
                            query = f"""
                                SELECT COUNT(*), 
                                       SUM(CASE WHEN CAST({config['score_column']} AS DECIMAL(5,2)) >= 9.0 THEN 1 ELSE 0 END) as critical,
                                       SUM(CASE WHEN CAST({config['score_column']} AS DECIMAL(5,2)) >= 7.0 AND CAST({config['score_column']} AS DECIMAL(5,2)) < 9.0 THEN 1 ELSE 0 END) as high,
                                       SUM(CASE WHEN CAST({config['score_column']} AS DECIMAL(5,2)) >= 4.0 AND CAST({config['score_column']} AS DECIMAL(5,2)) < 7.0 THEN 1 ELSE 0 END) as medium,
                                       SUM(CASE WHEN CAST({config['score_column']} AS DECIMAL(5,2)) > 0.0 AND CAST({config['score_column']} AS DECIMAL(5,2)) < 4.0 THEN 1 ELSE 0 END) as low
                                FROM {table_name} 
                                WHERE DATE({config['date_column']}) = %s
                            """
                            cursor.execute(query, (today,))
                        result = cursor.fetchone()
                        if result:
                            total_count = int(result[0] or 0)
                            critical_count = int(result[1] or 0)
                            high_count = int(result[2] or 0)
                            medium_count = int(result[3] or 0)
                            low_count = int(result[4] or 0)
                            self.update_card_data(table_name, total_count, critical_count, high_count, medium_count, low_count)
                    except Exception as e:
                        print(f"Error loading data for {table_name}: {e}")
                        self.update_card_data(table_name, 0, 0, 0, 0, 0)
                
                cursor.close()
                db_setup.connection.close()
                
        except Exception as e:
            print(f"Error loading today's data: {e}")
            
    def update_card_data(self, table_name, total, critical, high, medium, low):
        """Update a specific card with today's data"""
        try:
            if table_name in self.card_data:
                # Update stored data
                self.card_data[table_name].update({
                    'total': total,
                    'critical': critical,
                    'high': high,
                    'medium': medium,
                    'low': low
                })
                
                source_name = self.card_data[table_name]['source_name']
                
                # Find the card container
                if source_name in self.stat_cards:
                    old_card = self.stat_cards[source_name]
                    parent_layout = old_card.parent().layout()
                    
                    if parent_layout:
                        # Find position of old card in horizontal layout
                        for i in range(parent_layout.count()):
                            if parent_layout.itemAt(i).widget() == old_card:
                                # Remove old card
                                old_card.setParent(None)
                                
                                # Create new card with updated data
                                new_card = create_summary_card(
                                    source_name, total, critical, high, medium, low
                                )
                                
                                # Apply styling
                                new_card.setStyleSheet("""
                                    QFrame#card {
                                        background: #fcf9ff;
                                        border: 2px solid #E5E7EB;
                                        border-radius: 12px;
                                    }
                                    QFrame#card:hover {
                                        border-color: #8B5A9F;
                                        background: #fefefe;
                                    }
                                """)
                                
                                # Insert at the same position
                                parent_layout.insertWidget(i, new_card)
                                
                                # Update reference
                                self.stat_cards[source_name] = new_card
                                break
                    
        except Exception as e:
            print(f"Error updating card for {table_name}: {e}")
            
    def update_clock(self):
        """Update the current time display"""
        if self.current_time_label:
            current_time = datetime.now().strftime("%H:%M:%S")
            self.current_time_label.setText(current_time)
            
    def update_last_fetch_time(self):
        """Update the last fetch time from database"""
        try:
            db_setup = DatabaseSetup()
            if db_setup.create_connection(database='dxc_db'):
                cursor = db_setup.connection.cursor()
                
                # Get the most recent last_fetch time from any table
                tables = ["nist_cve", "esante_cve", "cisco_cve", "github_cve", "certfr_cve", "nca_cve"]
                latest_fetch = None
                
                for table in tables:
                    try:
                        cursor.execute(f"SELECT MAX(last_fetch) FROM {table}")
                        result = cursor.fetchone()
                        if result and result[0]:
                            if latest_fetch is None or result[0] > latest_fetch:
                                latest_fetch = result[0]
                    except:
                        continue
                
                cursor.close()
                db_setup.connection.close()
                
                if latest_fetch and self.last_update_label:
                    formatted_time = latest_fetch.strftime("%Y-%m-%d %H:%M")
                    self.last_update_label.setText(f"Last Update: {formatted_time}")
                elif self.last_update_label:
                    self.last_update_label.setText("Last Update: Unknown")
                    
        except Exception as e:
            print(f"Error getting last fetch time: {e}")
            if self.last_update_label:
                self.last_update_label.setText("Last Update: Error")

    def update_time_and_data(self):
        """Update both time displays and reload today's data"""
        self.update_clock()
        self.update_last_fetch_time()
        self.load_todays_data()
        self.update_charts()

    def update_charts(self):
        """Update both vendor and severity charts with new data"""
        try:
            if MATPLOTLIB_AVAILABLE and hasattr(self, 'vendor_chart') and hasattr(self, 'severity_chart'):
                # Get the parent layouts
                vendor_parent = self.vendor_chart.parent()
                severity_parent = self.severity_chart.parent()
                
                if vendor_parent and severity_parent:
                    vendor_layout = vendor_parent.layout()
                    severity_layout = severity_parent.layout()
                    
                    # Remove old charts
                    self.vendor_chart.setParent(None)
                    self.severity_chart.setParent(None)
                    
                    # Create new charts with updated data
                    self.vendor_chart = self.create_vendor_pie_chart()
                    self.severity_chart = self.create_severity_bar_chart()
                    
                    # Add updated charts back to their layouts
                    vendor_layout.addWidget(self.vendor_chart)
                    severity_layout.addWidget(self.severity_chart)
                    
        except Exception as e:
            print(f"Error updating charts: {e}")