import sys
import os
from PySide6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QLabel, 
                             QFrame, QPushButton, QCheckBox,
                             QScrollArea, QSizePolicy, QStackedWidget, QTabWidget)
from PySide6.QtCore import Qt, QTimer, QEasingCurve, QRect
from PySide6.QtGui import QFont, QPixmap, QPainter, QColor, QBrush, QIcon

# Add the parent directory to sys.path to import from Data_base
sys.path.append(os.path.join(os.path.dirname(__file__), '..'))

from Data_base.models import DatabaseSetup
from datetime import datetime

# Import individual data source tabs
try:
    from nist_tab import NISTTab
    print("Successfully imported NISTTab")
except ImportError as e:
    print(f"Warning: Could not import NISTTab: {e}")
    NISTTab = None

try:
    from esante_tab import ESanteTab
    print("Successfully imported ESanteTab")
except ImportError as e:
    print(f"Warning: Could not import ESanteTab: {e}")
    ESanteTab = None

try:
    from cisco_tab import CiscoTab
    print("Successfully imported CiscoTab")
except ImportError as e:
    print(f"Warning: Could not import CiscoTab: {e}")
    CiscoTab = None

try:
    from github_tab import GitHubTab
    print("Successfully imported GitHubTab")
except ImportError as e:
    print(f"Warning: Could not import GitHubTab: {e}")
    GitHubTab = None

try:
    from certfr_tab import CERTFRTab
    print("Successfully imported CERTFRTab")
except ImportError as e:
    print(f"Warning: Could not import CERTFRTab: {e}")
    CERTFRTab = None

try:
    from nca_tab import NCATab
    print("Successfully imported NCATab")
except ImportError as e:
    print(f"Warning: Could not import NCATab: {e}")
    NCATab = None

# Import dashboard sections with enhanced error handling for matplotlib dependencies
try:
    from dashboard_sections.home import HomeSection
    print("Successfully imported HomeSection with chart functionality")
except ImportError as e:
    print(f"Warning: Could not import HomeSection from dashboard_sections.home: {e}")
    print("Note: Chart functionality requires matplotlib. Install with: pip install matplotlib")
    HomeSection = None

try:
    from dashboard_sections.recent import RecentSection
except ImportError:
    print("Warning: Could not import RecentSection from dashboard_sections.recent")
    RecentSection = None

try:
    from dashboard_sections.critical import CriticalSection
except ImportError:
    print("Warning: Could not import CriticalSection from dashboard_sections.critical")
    CriticalSection = None

try:
    from dashboard_sections.products import ProductsSection
except ImportError:
    print("Warning: Could not import ProductsSection from dashboard_sections.products")
    ProductsSection = None

try:
    from dashboard_sections.vendors import VendorsSection
except ImportError:
    print("Warning: Could not import VendorsSection from dashboard_sections.vendors")
    VendorsSection = None

try:
    from dashboard_sections.rapport import RapportSection
except ImportError:
    print("Warning: Could not import RapportSection from dashboard_sections.rapport")
    RapportSection = None
    
import os
import sys

def resource_path(relative_path):
    """ Get absolute path to resource, works for dev and PyInstaller """
    try:
        base_path = sys._MEIPASS
    except AttributeError:
        base_path = os.path.abspath(".")
    return os.path.join(base_path, relative_path)

class SidebarButton(QPushButton):
    """Custom sidebar button with hover effects and selection state"""
    
    def __init__(self, text, icon_text="", parent=None):
        super().__init__(parent)
        self.setText(text)
        self.icon_text = icon_text
        self.is_selected = False
        self.setup_style()
        
    def setup_style(self):
        """Setup button styling"""
        self.setFixedHeight(50)
        self.setFont(QFont("Segoe UI", 12, QFont.Medium))
        self.setCursor(Qt.PointingHandCursor)
        self.update_style()
        
    def update_style(self):
        """Update button style based on state"""
        if self.is_selected:
            self.setStyleSheet("""
                QPushButton {
                    background: qlineargradient(x1: 0, y1: 0, x2: 1, y2: 0,
                        stop: 0 rgba(255, 255, 255, 0.25), stop: 1 rgba(255, 255, 255, 0.15));
                    color: #ffffff;
                    border: none;
                    border-left: 4px solid #ffffff;
                    padding: 12px 20px;
                    text-align: left;
                    font-weight: bold;
                    border-radius: 0px 25px 25px 0px;
                    margin: 2px 0px 2px 0px;
                }
            """)
        else:
            self.setStyleSheet("""
                QPushButton {
                    background: transparent;
                    color: rgba(255, 255, 255, 0.8);
                    border: none;
                    padding: 12px 20px;
                    text-align: left;
                    font-weight: normal;
                    border-radius: 0px 25px 25px 0px;
                    margin: 2px 0px 2px 0px;
                }
                QPushButton:hover {
                    background: rgba(255, 255, 255, 0.1);
                    color: #ffffff;
                    border-left: 2px solid rgba(255, 255, 255, 0.5);
                }
                QPushButton:pressed {
                    background: rgba(255, 255, 255, 0.2);
                }
            """)
    
    def set_selected(self, selected):
        """Set button selection state"""
        self.is_selected = selected
        self.update_style()

class LeftSidebar(QFrame):
    """Beautiful left sidebar with navigation buttons"""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.buttons = []
        self.current_section = "Home"
        self.setup_ui()
        
    def setup_ui(self):
        """Setup sidebar UI"""
        self.setFixedWidth(280)
        self.setStyleSheet("""
            QFrame {
                background: qlineargradient(x1: 0, y1: 0, x2: 0, y2: 1,
                    stop: 0 #61269f, stop: 0.5 #7d3cbc, stop: 1 #4a1f7d);
                border: none;
                border-radius: 0px 25px 25px 0px;
                margin: 10px 0px 10px 0px;
            }
        """)
        
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        
        # Header section with logo and title
        self.create_header_section(layout)
        
        # Navigation buttons section
        self.create_navigation_section(layout)
        
        # Footer section
        self.create_footer_section(layout)
        
    def create_header_section(self, layout):
        """Create header section with logo and title"""
        header_layout = QVBoxLayout()
        header_layout.setSpacing(15)
        header_layout.setContentsMargins(30, 20, 30, 30)
        
        # CVE Radar logo/icon - using image (made bigger)
        logo_frame = QFrame()
        logo_frame.setFixedSize(120, 120)  # Increased from 80x80 to 120x120
        logo_frame.setStyleSheet("""
            QFrame {
                background: transparent;
                border: 2px solid rgba(255, 255, 255, 0.3);
                border-radius: 60px;
                border: none;
            }
        """)
        
        # Logo layout
        logo_layout = QVBoxLayout(logo_frame)
        logo_layout.setContentsMargins(0, 0, 0, 0)
        
        # Load and display logo image
        logo_label = QLabel()
        logo_label.setAlignment(Qt.AlignCenter)
        
        # Get absolute path to the logo image
        logo_path = resource_path("C:/Users/Simo/Documents/Work_space/DXC_Stage/Icons/logo.png")

        # Load and set the image
        if os.path.exists(logo_path):
            pixmap = QPixmap(logo_path)
            # Scale image to fit in the frame (110x110 to leave some padding)
            scaled_pixmap = pixmap.scaled(110, 110, Qt.KeepAspectRatio, Qt.SmoothTransformation)
            logo_label.setPixmap(scaled_pixmap)
        else:
            # Fallback to text if image not found
            logo_label.setText("CVE")
            logo_label.setStyleSheet("""
                QLabel {
                    color: #ffffff;
                    font-size: 24px;
                    font-weight: bold;
                    background: transparent;
                    border: none;
                }
            """)
        
        logo_layout.addWidget(logo_label)
        
        # Center the logo
        logo_container = QHBoxLayout()
        logo_container.addStretch()
        logo_container.addWidget(logo_frame)
        logo_container.addStretch()
        header_layout.addLayout(logo_container)
        
        # Title
        title_label = QLabel("CVE Radar")
        title_label.setAlignment(Qt.AlignCenter)
        title_label.setStyleSheet("""
            QLabel {
                color: #ffffff;
                font-size: 22px;
                font-weight: bold;
                background: transparent;
                margin: 5px 0px;
            }
        """)
        header_layout.addWidget(title_label)
        
        # Subtitle
        subtitle_label = QLabel("Dashboard")
        subtitle_label.setAlignment(Qt.AlignCenter)
        subtitle_label.setStyleSheet("""
            QLabel {
                color: rgba(255, 255, 255, 0.7);
                font-size: 14px;
                font-weight: normal;
                background: transparent;
                margin-bottom: 10px;
            }
        """)
        header_layout.addWidget(subtitle_label)
        
        layout.addLayout(header_layout)
        
    def create_navigation_section(self, layout):
        """Create navigation buttons section"""
        nav_layout = QVBoxLayout()
        nav_layout.setSpacing(5)
        nav_layout.setContentsMargins(0, 0, 0, 0)
        
        # Navigation buttons
        button_configs = [
            ("Home", "Home"),
            ("Recent", "Recent"),
            ("Most Critical", "Most Critical"),
            ("Products", "Products"),
            ("Vendors", "Vendors"),
            ("Send Report", "Send Report")
        ]
        
        for icon_text, text in button_configs:
            button = SidebarButton(f"  {text}", icon_text)
            button.clicked.connect(lambda checked, section=text: self.switch_section(section))
            self.buttons.append(button)
            nav_layout.addWidget(button)
        
        # Set Home as selected by default
        if self.buttons:
            self.buttons[0].set_selected(True)
        
        layout.addLayout(nav_layout)
        layout.addStretch()  # Push footer to bottom
        
    def create_footer_section(self, layout):
        """Create footer section"""
        footer_layout = QVBoxLayout()
        footer_layout.setContentsMargins(30, 20, 30, 20)
        footer_layout.setSpacing(10)
        
        # Separator line
        separator = QFrame()
        separator.setFixedHeight(1)
        separator.setStyleSheet("""
            QFrame {
                background: rgba(255, 255, 255, 0.2);
                border: none;
            }
        """)
        footer_layout.addWidget(separator)
        
        # Status indicator
        status_layout = QHBoxLayout()
        status_layout.setSpacing(8)
        
        status_dot = QLabel("●")
        status_dot.setStyleSheet("""
            QLabel {
                color: #00ff88;
                font-size: 12px;
                background: transparent;
            }
        """)
        
        status_text = QLabel("System Active")
        status_text.setStyleSheet("""
            QLabel {
                color: rgba(255, 255, 255, 0.8);
                font-size: 11px;
                background: transparent;
            }
        """)
        
        status_layout.addWidget(status_dot)
        status_layout.addWidget(status_text)
        status_layout.addStretch()
        footer_layout.addLayout(status_layout)
        
        # Version info
        version_label = QLabel("v1.0.0")
        version_label.setStyleSheet("""
            QLabel {
                color: rgba(255, 255, 255, 0.5);
                font-size: 10px;
                background: transparent;
            }
        """)
        footer_layout.addWidget(version_label)

        # Owner name at the bottom
        owner_label = QLabel("Owner: EL OUALI Mohamed")
        owner_label.setAlignment(Qt.AlignCenter)
        owner_label.setStyleSheet("""
            QLabel {
                color: rgba(255, 255, 255, 0.7);
                font-size: 11px;
                font-style: italic;
                margin-top: 12px;
                background: transparent;
            }
        """)
        footer_layout.addWidget(owner_label)
        
        layout.addLayout(footer_layout)
        
    def switch_section(self, section):
        """Switch to a different section"""
        self.current_section = section
        
        # Update button states
        for i, button in enumerate(self.buttons):
            button.set_selected(button.text().strip() == section)
        
        # Emit signal to parent to change content
        if hasattr(self.parent(), 'switch_content_section'):
            self.parent().switch_content_section(section)

class ContentSection(QWidget):
    """Base class for content sections"""
    
    def __init__(self, title, parent=None):
        super().__init__(parent)
        self.title = title
        self.setup_base_ui()
        
    def setup_base_ui(self):
        """Setup base UI structure"""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(30, 20, 30, 20)
        layout.setSpacing(20)
        
        # Section header
        header_layout = QHBoxLayout()
        
        title_label = QLabel(self.title)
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
        time_label = QLabel(datetime.now().strftime("%H:%M:%S"))
        time_label.setStyleSheet("""
            QLabel {
                color: #666;
                font-size: 12px;
                background: transparent;
                padding: 5px 10px;
                border: 1px solid #e6d9f2;
                border-radius: 15px;
            }
        """)
        header_layout.addWidget(time_label)
        
        layout.addLayout(header_layout)
        
        # Content area
        self.content_layout = QVBoxLayout()
        layout.addLayout(self.content_layout)
        
    def setup_content(self):
        """Override this method to add specific content"""
        pass

class DashboardTab(QWidget):
    """Main dashboard tab with sidebar navigation"""
    
    def __init__(self):
        super().__init__()
        self.sections = {}
        self.setup_ui()
        self.create_sections()
        
    def setup_ui(self):
        """Setup main dashboard UI"""
        # Main layout
        main_layout = QHBoxLayout(self)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)
        
        # Left sidebar
        self.sidebar = LeftSidebar(self)
        main_layout.addWidget(self.sidebar)
        
        # Content area
        self.content_stack = QStackedWidget()
        self.content_stack.setStyleSheet("""
            QStackedWidget {
                background: #fefffe;
                border: none;
            }
        """)
        main_layout.addWidget(self.content_stack)
        
        # Set widget background
        self.setStyleSheet("""
            QWidget {
                background-color: #fefffe;
                font-family: 'Segoe UI', Arial, sans-serif;
                color: #333;
            }
        """)
        
    def create_sections(self):
        """Create all content sections using imported modules"""
        # Create sections using imported classes if available, otherwise use placeholders
        section_mapping = {
            "Home": HomeSection,
            "Recent": RecentSection,
            "Most Critical": CriticalSection,
            "Products": ProductsSection,
            "Vendors": VendorsSection,
            "Send Report": RapportSection
        }
        
        for section_name, section_class in section_mapping.items():
            if section_class is not None:
                section = section_class(self)
                # Connect navigation signals for sections that have them
                if hasattr(section, 'navigate_to_source'):
                    section.navigate_to_source.connect(self.handle_source_navigation)
                    print(f"Connected navigation signal for {section_name} section")
                else:
                    print(f"No navigation signal found for {section_name} section")
                self.sections[section_name] = section
                self.content_stack.addWidget(section)
                print(f"Created {section_name} section")
            else:
                self.create_placeholder_section(section_name)
    
    def handle_source_navigation(self, source, identifier, date):
        """Handle navigation from dashboard sections to source-specific tabs"""
        print(f"=== NAVIGATION HANDLER CALLED ===")
        print(f"Source: {source}")
        print(f"Identifier: {identifier}")
        print(f"Date: {date}")
        
        # Map sources to tab names
        source_tab_mapping = {
            'NIST': 'NIST',
            'eSanté': 'Esanté', 
            'Cisco': 'Cisco',
            'GitHub': 'GitHub',
            'CERT-FR': 'CERT-FR',
            'NCA': 'NCA'
        }
        
        tab_name = source_tab_mapping.get(source)
        print(f"Mapped tab name: {tab_name}")
        
        if tab_name:
            # Navigate up the widget hierarchy to find the main tab widget
            main_tab_widget = self.find_main_tab_widget()
            print(f"Found main tab widget: {main_tab_widget}")
            
            if main_tab_widget:
                # Find the tab index by name
                print(f"Searching through {main_tab_widget.count()} tabs...")
                for i in range(main_tab_widget.count()):
                    current_tab_text = main_tab_widget.tabText(i)
                    print(f"Tab {i}: '{current_tab_text}'")
                    if current_tab_text == tab_name:
                        print(f"Found matching tab at index {i}")
                        # Switch to the tab
                        main_tab_widget.setCurrentIndex(i)
                        print(f"Switched to {tab_name} tab")
                        
                        # Get the tab widget and highlight the row
                        tab_widget = main_tab_widget.widget(i)
                        print(f"Tab widget: {tab_widget}")
                        if tab_widget:
                            # Give the tab time to load if needed, then highlight
                            QTimer.singleShot(200, lambda: self.highlight_row_in_tab(tab_widget, identifier, date))
                            return
                print(f"Tab '{tab_name}' not found in main tab widget")
            else:
                print("Could not find main tab widget")
        else:
            print(f"No tab mapping found for source: {source}")

    def find_main_tab_widget(self):
        """Find the main tab widget by traversing up the widget hierarchy"""
        print("=== FINDING MAIN TAB WIDGET ===")
        current_widget = self
        
        # Traverse up the widget hierarchy to find the main window
        while current_widget.parent():
            current_widget = current_widget.parent()
            print(f"Checking parent: {type(current_widget).__name__}")
            if isinstance(current_widget, QMainWindow):
                print("Found QMainWindow")
                # Found the main window, now look for the main tab widget
                central_widget = current_widget.centralWidget()
                print(f"Central widget: {central_widget}")
                if central_widget:
                    # Look for MainTabWidget in the central widget
                    tab_widgets = central_widget.findChildren(QTabWidget)
                    print(f"Found {len(tab_widgets)} QTabWidget instances")
                    for i, child in enumerate(tab_widgets):
                        print(f"TabWidget {i}: {type(child).__name__}")
                        if isinstance(child, MainTabWidget):
                            print(f"Found MainTabWidget: {child}")
                            return child
                    
                    # Fallback: return the first QTabWidget found
                    if tab_widgets:
                        print(f"Using fallback QTabWidget: {tab_widgets[0]}")
                        return tab_widgets[0]
                break
        
        print("Main tab widget not found")
        return None

    def highlight_row_in_tab(self, tab_widget, identifier, date):
        """Highlight a specific row in the given tab widget"""
        print(f"=== HIGHLIGHTING ROW ===")
        print(f"Tab widget: {tab_widget}")
        print(f"Identifier: {identifier}")
        print(f"Date: {date}")
        
        try:
            # Check if this is a SourceSection wrapper
            if hasattr(tab_widget, 'tab_instance'):
                actual_tab = tab_widget.tab_instance
                print(f"Found tab instance: {type(actual_tab).__name__}")
            else:
                actual_tab = tab_widget
                print(f"Using tab widget directly: {type(actual_tab).__name__}")
            
            # Try to highlight the row
            if hasattr(actual_tab, 'highlight_row'):
                print(f"Calling highlight_row method...")
                actual_tab.highlight_row(identifier, date)
                print(f"Successfully called highlight_row for {identifier} on {date}")
            else:
                print(f"Tab does not have highlight_row method")
                available_methods = [method for method in dir(actual_tab) if not method.startswith('_') and callable(getattr(actual_tab, method))]
                print(f"Available methods: {available_methods}")
                
                # Fallback: try to search for the identifier
                if hasattr(actual_tab, 'search_input'):
                    print(f"Fallback: Setting search text to {identifier}")
                    actual_tab.search_input.setText(identifier)
                    if hasattr(actual_tab, 'refresh_table'):
                        actual_tab.refresh_table()
                        print("Called refresh_table")
                    elif hasattr(actual_tab, 'load_data'):
                        actual_tab.load_data()
                        print("Called load_data")
                else:
                    print("No search_input found for fallback")
                
        except Exception as e:
            print(f"Error highlighting row: {e}")
            import traceback
            traceback.print_exc()

    def create_placeholder_section(self, section_name):
        """Create a placeholder section for sections that couldn't be imported"""
        section = ContentSection(section_name, self)
        
        # Add placeholder content
        placeholder = QLabel(f"🚧\n{section_name} Section\nComing Soon")
        placeholder.setStyleSheet("""
            QLabel {
                color: #9d7cb8;
                font-size: 24px;
                background: transparent;
                text-align: center;
                padding: 100px;
            }
        """)
        placeholder.setAlignment(Qt.AlignCenter)
        section.content_layout.addWidget(placeholder)
        
        self.sections[section_name] = section
        self.content_stack.addWidget(section)
        print(f"Created placeholder for {section_name} section")
            
    def switch_content_section(self, section_name):
        """Switch to a different content section"""
        if section_name in self.sections:
            self.content_stack.setCurrentWidget(self.sections[section_name])
            print(f"Switched to {section_name} section")
        else:
            print(f"Section {section_name} not found")

class SourceSection(QWidget):
    """Base class for source-specific tabs - now uses actual tab implementations"""
    
    def __init__(self, source_name, tab_class=None, parent=None):
        super().__init__(parent)
        self.source_name = source_name
        self.tab_class = tab_class
        self.setup_source_ui()
        
    def setup_source_ui(self):
        """Setup source-specific UI using actual tab implementation or placeholder"""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        
        if self.tab_class is not None:
            # Use the actual tab implementation
            self.tab_instance = self.tab_class()
            layout.addWidget(self.tab_instance)
            print(f"Created {self.source_name} tab with actual implementation")
        else:
            self.create_placeholder_ui(layout)
            print(f"Created placeholder for {self.source_name} tab")

    def create_placeholder_ui(self, layout):
        """Create placeholder UI for sources that couldn't be imported"""
        layout.setContentsMargins(30, 20, 30, 20)
        layout.setSpacing(20)
        
        # Source header
        header_layout = QHBoxLayout()
        
        title_label = QLabel(f"{self.source_name} - Vulnerability Data")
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
        time_label = QLabel(datetime.now().strftime("%H:%M:%S"))
        time_label.setStyleSheet("""
            QLabel {
                color: #666;
                font-size: 12px;
                background: transparent;
                padding: 5px 10px;
                border: 1px solid #e6d9f2;
                border-radius: 15px;
            }
        """)
        header_layout.addWidget(time_label)
        
        layout.addLayout(header_layout)
        
        # Content area with placeholder
        content_frame = QFrame()
        content_frame.setStyleSheet("""
            QFrame {
                background: transparent;
                border: 2px solid #E5E7EB;
                border-radius: 12px;
            }
        """)
        content_layout = QVBoxLayout(content_frame)
        content_layout.setContentsMargins(40, 40, 40, 40)
        
        placeholder = QLabel(f"📊\n{self.source_name} Data Viewer\nComing Soon\n\nThis section will display detailed vulnerability data from {self.source_name}")
        placeholder.setStyleSheet("""
            QLabel {
                color: #61269f;
                font-size: 18px;
                background: transparent;
                text-align: center;
                line-height: 1.5;
            }
        """)
        placeholder.setAlignment(Qt.AlignCenter)
        content_layout.addWidget(placeholder)
        
        layout.addWidget(content_frame)

class MainTabWidget(QTabWidget):
    """Main tab widget with custom styling"""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setup_tabs()
        self.setup_styling()
        
    def setup_tabs(self):
        """Setup all tabs"""
        # Dashboard tab (existing functionality)
        dashboard_tab = DashboardTab()
        self.addTab(dashboard_tab, "Dashboard")
        
        # Source-specific tabs with actual implementations and enhanced navigation
        source_tabs = [
            ("NIST", "National Institute of Standards and Technology", NISTTab),
            ("Esanté", "French Health Data Hub", ESanteTab),
            ("Cisco", "Cisco Security Advisories", CiscoTab),
            ("GitHub", "GitHub Security Advisories", GitHubTab),
            ("CERT-FR", "French Computer Emergency Response Team", CERTFRTab),
            ("NCA", "National Cyber Agency", NCATab)
        ]
        
        for tab_name, description, tab_class in source_tabs:
            tab_widget = SourceSection(tab_name, tab_class, self)
            self.addTab(tab_widget, tab_name)
            print(f"Added {tab_name} tab")
    
    def default_highlight_row(self, tab_widget, identifier, date):
        """Default method to highlight a row in a source tab"""
        # This method is now replaced by highlight_row_in_tab but kept for compatibility
        self.highlight_row_in_tab(tab_widget, identifier, date)
    
    def default_search_and_highlight(self, tab_widget, identifier):
        """Default method to search and highlight in a source tab"""
        try:
            if hasattr(tab_widget, 'tab_instance'):
                actual_tab = tab_widget.tab_instance
            else:
                actual_tab = tab_widget
                
            # Set search text if the tab has a search input
            if hasattr(actual_tab, 'search_input'):
                actual_tab.search_input.setText(identifier)
                # Trigger search
                if hasattr(actual_tab, 'load_data'):
                    actual_tab.load_data()
                print(f"Searched for {identifier}")
            else:
                print(f"Tab widget does not support search")
        except Exception as e:
            print(f"Error searching: {e}")
            
    def setup_styling(self):
        """Setup tab widget styling"""
        self.setStyleSheet("""
            QTabWidget {
                background: #fefffe;
                border: none;
            }
            
            QTabWidget::pane {
                background: #fefffe;
                border: none;
                top: -1px;
            }
            
            QTabBar {
                background: transparent;
            }
            
            QTabBar::tab {
                background: qlineargradient(x1: 0, y1: 0, x2: 0, y2: 1,
                    stop: 0 #f8f6ff, stop: 1 #e6d9f2);
                color: #61269f;
                border: 2px solid #d1c4e0;
                border-bottom: none;
                border-radius: 8px 8px 0px 0px;
                padding: 12px 20px;
                margin: 0px 2px;
                font-size: 13px;
                font-weight: 600;
                min-width: 80px;
            }
            
            QTabBar::tab:selected {
                background: qlineargradient(x1: 0, y1: 0, x2: 0, y2: 1,
                    stop: 0 #61269f, stop: 1 #7d3cbc);
                color: #ffffff;
                border-color: #61269f;
                font-weight: bold;
            }
            
            QTabBar::tab:hover:!selected {
                background: qlineargradient(x1: 0, y1: 0, x2: 0, y2: 1,
                    stop: 0 #eee8f5, stop: 1 #ddd0ea);
                border-color: #9d7cb8;
            }
            
            QTabBar::tab:first {
                margin-left: 10px;
            }
            
            QTabBar::tab:last {
                margin-right: 10px;
            }
        """)

class DashboardWindow(QMainWindow):
    """Main window for Dashboard viewer"""
    
    def __init__(self):
        super().__init__()
        self.setWindowTitle("CVE Radar - Multi-Source Dashboard")
        self.setGeometry(100, 100, 1400, 800)
        
        # Set window icon
        self.setWindowIcon(QIcon())
        
        # Create central widget
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        
        # Create layout
        layout = QVBoxLayout(central_widget)
        layout.setContentsMargins(0, 0, 0, 0)
        
        # Add main tab widget
        main_tabs = MainTabWidget()
        layout.addWidget(main_tabs)

    def on_source_filter_changed(self):
        """Handle source filter checkbox changes"""
        # This method is no longer needed but kept for compatibility
        pass

def main():
    """Main function to run the application"""
    app = QApplication(sys.argv)
    
    # Set application properties
    app.setApplicationName("CVE Radar - Dashboard")
    app.setApplicationVersion("1.0")
    
    # Set matplotlib backend before importing HomeSection
    try:
        import matplotlib
        import matplotlib.pyplot as plt
        # Ensure Qt5Agg backend is available
        matplotlib.use('Qt5Agg')
        print("Matplotlib is available - chart functionality enabled")
    except ImportError:
        print("Warning: Matplotlib not found. Chart functionality will be limited.")
        print("To enable charts, install matplotlib: pip install matplotlib")
    except Exception as e:
        print(f"Warning: Matplotlib backend issue: {e}")
    
    # Create and show window
    window = DashboardWindow()
    window.show()
    window.showMaximized()

    sys.exit(app.exec())

if __name__ == "__main__":
    main()