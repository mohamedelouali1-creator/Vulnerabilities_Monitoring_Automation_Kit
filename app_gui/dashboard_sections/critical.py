import sys
import os
from PySide6.QtWidgets import (QApplication, QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame, QScrollArea, 
                             QPushButton, QLineEdit, QCheckBox, QGridLayout, QSizePolicy, QSpinBox)
from PySide6.QtCore import Qt, QThread, Signal, QTimer
from PySide6.QtGui import QFont, QBrush, QColor, QCursor

# Add the parent directory to sys.path
sys.path.append(os.path.join(os.path.dirname(__file__), '..', '..'))

from Data_base.models import DatabaseSetup
from datetime import datetime, timedelta

class CriticalCVECard(QFrame):
    """Modern card widget for displaying Critical CVE/Alert information"""
    
    clicked = Signal(str, str, str)  # source, identifier, date
    
    def __init__(self, data, parent=None):
        super().__init__(parent)
        self.data = data
        self.source = data['source']
        self.identifier = data.get('cve', data.get('title', ''))
        self.date = data['date']
        self.setup_card()
        
    def setup_card(self):
        """Setup the card UI"""
        self.setFixedHeight(195)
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
        
        # --- Header (source + severity badge) ---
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
        
        # Severity badge (prominent display)
        severity = self.data.get('severity', 'N/A')
        if severity and severity != 'N/A':
            severity_label = QLabel(severity)
            severity_label.setStyleSheet(self.get_severity_style(severity))
            severity_label.setAlignment(Qt.AlignCenter)
            severity_label.setFixedHeight(28)
            header_layout.addWidget(severity_label)
        
        layout.addLayout(header_layout)
        
        # --- Main title ---
        if self.data['source'] in ['CERT-FR', 'NCA'] or 'CERT-FR' in str(self.data.get('sources', [])) or 'NCA' in str(self.data.get('sources', [])):
            main_text = self.data.get('title', self.data.get('cve', 'N/A'))
        else:
            main_text = self.data.get('cve', 'N/A')
        
        main_label = QLabel(main_text[:55] + '...' if len(main_text) > 55 else main_text)
        main_label.setStyleSheet("""
            QLabel {
                color: #61269f;
                font-size: 15px;
                font-weight: bold;
            }
        """)
        main_label.setWordWrap(True)
        layout.addWidget(main_label)
        
        # --- CVSS Score (prominent display) ---
        score_layout = QHBoxLayout()
        
        score = self.data.get('score', '')
        if score:
            score_label = QLabel(f"CVSS: {score}")
            score_label.setStyleSheet(self.get_score_style(score))
            score_label.setAlignment(Qt.AlignCenter)
            score_label.setFixedHeight(32)
            score_layout.addWidget(score_label)
        
        score_layout.addStretch()
        
        # Date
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
        score_layout.addWidget(date_label)
        
        layout.addLayout(score_layout)
        
        # --- Description ---
        description = self.data.get('description', '')
        if description:
            desc_label = QLabel(description[:75] + '...' if len(description) > 75 else description)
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
        """Get styling for severity badge (enhanced for critical section)"""
        severity_upper = severity.upper()
        if severity_upper == 'CRITICAL':
            bg_color = '#d32f2f'
            size = 'font-size: 12px; padding: 4px 12px;'
        elif severity_upper == 'HIGH':
            bg_color = '#ff6b35'
            size = 'font-size: 11px; padding: 3px 10px;'
        elif severity_upper in ['MEDIUM', 'MODERATE']:
            bg_color = '#f4a100'
            size = 'font-size: 11px; padding: 3px 10px;'
        elif severity_upper == 'LOW':
            bg_color = '#9acd32'
            size = 'font-size: 10px; padding: 3px 8px;'
        else:
            bg_color = '#d3d3d3'
            size = 'font-size: 10px; padding: 3px 8px;'
        
        return f"""
            QLabel {{
                background-color: {bg_color};
                color: white;
                font-weight: bold;
                border-radius: 14px;
                {size}
            }}
        """
    
    def get_score_style(self, score):
        """Get styling for CVSS score (prominent display)"""
        try:
            score_float = float(score)
            if score_float >= 9.0:
                bg_color = '#d32f2f'
                text_color = 'white'
            elif score_float >= 7.0:
                bg_color = '#ff6b35'
                text_color = 'white'
            elif score_float >= 4.0:
                bg_color = '#f4a100'
                text_color = 'white'
            else:
                bg_color = '#9acd32'
                text_color = 'black'
        except:
            bg_color = '#d3d3d3'
            text_color = 'black'
        
        return f"""
            QLabel {{
                background-color: {bg_color};
                color: {text_color};
                font-size: 13px;
                font-weight: bold;
                border-radius: 16px;
                padding: 6px 14px;
                min-width: 80px;
            }}
        """
    
    def mousePressEvent(self, event):
        """Emit click signal"""
        if event.button() == Qt.LeftButton:
            self.clicked.emit(self.source, self.identifier, self.date)
        super().mousePressEvent(event)

class CriticalDataFetcher(QThread):
    """Thread to fetch critical CVE data from database"""
    data_ready = Signal(list)
    
    def __init__(self):
        super().__init__()
        self.search_text = ""
        self.score_threshold = 8.0
        self.source_filters = {
            'NIST': True,
            'eSanté': True,
            'Cisco': True,
            'GitHub': True,
            'CERT-FR': True,
            'NCA': True
        }
        
    def set_filters(self, search_text, score_threshold, source_filters):
        self.search_text = search_text
        self.score_threshold = score_threshold
        self.source_filters = source_filters
    
    def run(self):
        """Fetch critical CVE data from all sources"""
        try:
            db_setup = DatabaseSetup()
            if db_setup.create_connection(database='dxc_db'):
                cursor = db_setup.connection.cursor()
                
                critical_data = []
                
                # NIST CVEs
                if self.source_filters.get('NIST', True):
                    try:
                        query = """
                            SELECT 'NIST' as source, cve_id as cve, description, 
                                   published_date as date, base_score, severity, vendors, products
                            FROM nist_cve 
                            WHERE base_score >= %s
                        """
                        params = [self.score_threshold]
                        
                        if self.search_text:
                            query += " AND (cve_id LIKE %s OR description LIKE %s)"
                            search_param = f"%{self.search_text}%"
                            params.extend([search_param, search_param])
                        
                        query += " ORDER BY base_score DESC, published_date DESC LIMIT 100"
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
                            
                            critical_data.append({
                                'source': row[0],
                                'cve': row[1] or '',
                                'description': row[2] or '',
                                'date': row[3].strftime('%Y-%m-%d') if row[3] else '',
                                'score': row[4] or 0,
                                'severity': severity,
                                'vendors': row[6] or '',
                                'products': row[7] or ''
                            })
                    except Exception as e:
                        print(f"Error fetching NIST critical data: {e}")
                
                # eSanté CVEs
                if self.source_filters.get('eSanté', True):
                    try:
                        query = """
                            SELECT 'eSanté' as source, cve_id as cve, cve_details_description as description,
                                   date, cvss as score, cve_details_severity as severity, 
                                   cve_details_vendors as vendors, cve_details_products as products
                            FROM esante_cve 
                            WHERE cvss >= %s
                        """
                        params = [self.score_threshold]
                        
                        if self.search_text:
                            query += " AND (cve_id LIKE %s OR cve_details_description LIKE %s)"
                            search_param = f"%{self.search_text}%"
                            params.extend([search_param, search_param])
                        
                        query += " ORDER BY cvss DESC, date DESC LIMIT 100"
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
                            
                            critical_data.append({
                                'source': row[0],
                                'cve': row[1] or '',
                                'description': row[2] or '',
                                'date': row[3].strftime('%Y-%m-%d') if row[3] else '',
                                'score': row[4] or 0,
                                'severity': severity,
                                'vendors': row[6] or '',
                                'products': row[7] or ''
                            })
                    except Exception as e:
                        print(f"Error fetching eSanté critical data: {e}")
                
                # Cisco CVEs
                if self.source_filters.get('Cisco', True):
                    try:
                        query = """
                            SELECT 'Cisco' as source, cve, cve_details_description as description,
                                   last_updated as date, cve_details_base_score as score, 
                                   cve_details_severity as severity, cve_details_vendors as vendors, 
                                   cve_details_products as products
                            FROM cisco_cve 
                            WHERE cve_details_base_score >= %s
                        """
                        params = [self.score_threshold]
                        
                        if self.search_text:
                            query += " AND (cve LIKE %s OR cve_details_description LIKE %s)"
                            search_param = f"%{self.search_text}%"
                            params.extend([search_param, search_param])
                        
                        query += " ORDER BY cve_details_base_score DESC, last_updated DESC LIMIT 100"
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
                            
                            critical_data.append({
                                'source': row[0],
                                'cve': row[1] or '',
                                'description': row[2] or '',
                                'date': row[3].strftime('%Y-%m-%d') if row[3] else '',
                                'score': row[4] or 0,
                                'severity': severity,
                                'vendors': row[6] or '',
                                'products': row[7] or ''
                            })
                    except Exception as e:
                        print(f"Error fetching Cisco critical data: {e}")
                
                # GitHub CVEs
                if self.source_filters.get('GitHub', True):
                    try:
                        query = """
                            SELECT 'GitHub' as source, ID as cve, description,
                                   lastModified as date, baseScore as score, '' as severity,
                                   clients as vendors, products
                            FROM github_cve 
                            WHERE baseScore >= %s
                        """
                        params = [self.score_threshold]
                        
                        if self.search_text:
                            query += " AND (ID LIKE %s OR description LIKE %s)"
                            search_param = f"%{self.search_text}%"
                            params.extend([search_param, search_param])
                        
                        query += " ORDER BY baseScore DESC, lastModified DESC LIMIT 100"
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
                            
                            critical_data.append({
                                'source': row[0],
                                'cve': row[1] or '',
                                'description': row[2] or '',
                                'date': row[3].strftime('%Y-%m-%d') if row[3] else '',
                                'score': row[4] or 0,
                                'severity': severity,
                                'vendors': row[6] or '',
                                'products': row[7] or ''
                            })
                    except Exception as e:
                        print(f"Error fetching GitHub critical data: {e}")
                
                # CERT-FR Alerts (fix CVSS score filtering)
                if self.source_filters.get('CERT-FR', True):
                    try:
                        query = """
                            SELECT 'CERT-FR' as source, cve_ids as cve, resume as description,
                                   publish_date as date, base_score as score, '' as severity,
                                   vendors, products, title
                            FROM certfr_cve 
                            WHERE (base_score >= %s OR (base_score IS NULL AND %s <= 8.5))
                        """
                        # For CERT-FR, if no score exists, we assume it's high priority (8.5)
                        # Only include NULL scores if threshold is 8.5 or lower
                        params = [self.score_threshold, self.score_threshold]
                        
                        if self.search_text:
                            query += " AND (title LIKE %s OR resume LIKE %s OR cve_ids LIKE %s)"
                            search_param = f"%{self.search_text}%"
                            params.extend([search_param, search_param, search_param])
                        
                        query += " ORDER BY base_score DESC, publish_date DESC LIMIT 50"
                        cursor.execute(query, params)
                        results = cursor.fetchall()
                        
                        for row in results:
                            # For CERT-FR, derive severity from score if available
                            score = row[4] if row[4] else 8.5  # Default high score if no score
                            
                            # Only include if score meets threshold
                            if float(score) < self.score_threshold:
                                continue
                                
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
                                    severity = 'HIGH'  # Default for CERT-FR alerts
                            else:
                                severity = 'HIGH'  # Default for CERT-FR alerts
                            
                            critical_data.append({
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
                        print(f"Error fetching CERT-FR critical data: {e}")
                
                # NCA Alerts (fix CVSS score filtering)
                if self.source_filters.get('NCA', True):
                    try:
                        # Enhanced NCA query with better date handling and score filtering
                        query = """
                            SELECT 'NCA' as source, CVE as cve, description,
                                   CASE 
                                       WHEN date REGEXP '^[0-9]{4}-[0-9]{2}-[0-9]{2}$' THEN STR_TO_DATE(date, '%Y-%m-%d')
                                       WHEN date REGEXP '^[0-9]{2}/[0-9]{2}/[0-9]{4}$' THEN STR_TO_DATE(date, '%d/%m/%Y')
                                       WHEN date REGEXP '^[0-9]{4}/[0-9]{2}/[0-9]{2}$' THEN STR_TO_DATE(date, '%Y/%m/%d')
                                       ELSE STR_TO_DATE(CONCAT(YEAR(NOW()), '-01-01'), '%Y-%m-%d')
                                   END as date, 
                                   '' as score, severity, '' as vendors, '' as products, title,
                                   CASE 
                                       WHEN severity='CRITICAL' THEN 9.8
                                       WHEN severity='URGENT' THEN 9.2
                                       WHEN severity='HIGH' THEN 8.5
                                       WHEN severity='IMPORTANT' THEN 8.0
                                       ELSE 7.5
                                   END as calculated_score
                            FROM nca_cve 
                            WHERE severity IN ('HIGH', 'CRITICAL', 'URGENT', 'IMPORTANT')
                            AND CASE 
                                WHEN severity='CRITICAL' THEN 9.8
                                WHEN severity='URGENT' THEN 9.2
                                WHEN severity='HIGH' THEN 8.5
                                WHEN severity='IMPORTANT' THEN 8.0
                                ELSE 7.5
                            END >= %s
                        """
                        params = [self.score_threshold]
                        
                        if self.search_text:
                            query += " AND (title LIKE %s OR description LIKE %s OR CVE LIKE %s)"
                            search_param = f"%{self.search_text}%"
                            params.extend([search_param, search_param, search_param])
                        
                        # Enhanced ordering for NCA alerts
                        query += """
                            ORDER BY calculated_score DESC,
                                CASE 
                                    WHEN date REGEXP '^[0-9]{4}-[0-9]{2}-[0-9]{2}$' THEN STR_TO_DATE(date, '%Y-%m-%d')
                                    WHEN date REGEXP '^[0-9]{2}/[0-9]{2}/[0-9]{4}$' THEN STR_TO_DATE(date, '%d/%m/%Y')
                                    WHEN date REGEXP '^[0-9]{4}/[0-9]{2}/[0-9]{2}$' THEN STR_TO_DATE(date, '%Y/%m/%d')
                                    ELSE STR_TO_DATE(CONCAT(YEAR(NOW()), '-01-01'), '%Y-%m-%d')
                                END DESC 
                            LIMIT 50
                        """
                        
                        cursor.execute(query, params)
                        results = cursor.fetchall()
                        
                        for row in results:
                            # Enhanced severity and score mapping for NCA
                            severity = (row[5] or '').upper()
                            
                            # Use calculated score from query
                            score = row[9]  # calculated_score column
                            
                            # Format date properly
                            date_obj = row[3]
                            if date_obj:
                                try:
                                    formatted_date = date_obj.strftime('%Y-%m-%d')
                                except (AttributeError, ValueError):
                                    formatted_date = str(date_obj)[:10] if str(date_obj) else ''
                            else:
                                formatted_date = ''
                            

                            critical_data.append({
                                'source': row[0],
                                'cve': row[1] or '',
                                'title': row[8] or '',
                                'description': row[2] or '',
                                'date': formatted_date,
                                'score': score,
                                'severity': severity,
                                'vendors': row[6] or '',
                                'products': row[7] or ''
                            })
                            
                    except Exception as e:
                        print(f"Error fetching NCA critical data: {e}")
                        # Try fallback query without complex date parsing but with score filtering
                        try:
                            fallback_query = """
                                SELECT 'NCA' as source, CVE as cve, description,
                                       date, '' as score, severity, '' as vendors, '' as products, title,
                                       CASE 
                                           WHEN severity='CRITICAL' THEN 9.8
                                           WHEN severity='URGENT' THEN 9.2
                                           WHEN severity='HIGH' THEN 8.5
                                           WHEN severity='IMPORTANT' THEN 8.0
                                           ELSE 7.5
                                       END as calculated_score
                                FROM nca_cve 
                                WHERE severity IN ('HIGH', 'CRITICAL', 'URGENT', 'IMPORTANT')
                                AND CASE 
                                    WHEN severity='CRITICAL' THEN 9.8
                                    WHEN severity='URGENT' THEN 9.2
                                    WHEN severity='HIGH' THEN 8.5
                                    WHEN severity='IMPORTANT' THEN 8.0
                                    ELSE 7.5
                                END >= %s
                            """
                            params = [self.score_threshold]
                            
                            if self.search_text:
                                fallback_query += " AND (title LIKE %s OR description LIKE %s OR CVE LIKE %s)"
                                search_param = f"%{self.search_text}%"
                                params.extend([search_param, search_param, search_param])
                            
                            fallback_query += " ORDER BY calculated_score DESC, date DESC LIMIT 50"
                            
                            cursor.execute(fallback_query, params)
                            fallback_results = cursor.fetchall()
                            
                            for row in fallback_results:
                                severity = (row[5] or '').upper()
                                score = row[9]  # calculated_score
                                
                                critical_data.append({
                                    'source': row[0],
                                    'cve': row[1] or '',
                                    'title': row[8] or '',
                                    'description': row[2] or '',
                                    'date': str(row[3]) if row[3] else '',
                                    'score': score,
                                    'severity': severity,
                                    'vendors': row[6] or '',
                                    'products': row[7] or ''
                                })
                        except Exception as fallback_error:
                            print(f"Error in NCA fallback query: {fallback_error}")
                
                # Enhanced sorting logic with multiple criteria
                def sort_key(item):
                    # Primary sort: CVSS Score (highest first)
                    try:
                        score = float(item['score']) if item['score'] else 0
                    except (ValueError, TypeError):
                        score = 0
                    
                    # Secondary sort: Severity level
                    severity_order = {
                        'CRITICAL': 0, 
                        'URGENT': 1, 
                        'HIGH': 2, 
                        'IMPORTANT': 3,
                        'MEDIUM': 4, 
                        'MODERATE': 4,
                        'LOW': 5, 
                        '': 6
                    }
                    severity_rank = severity_order.get(item['severity'].upper() if item['severity'] else '', 6)
                    
                    # Tertiary sort: Date (most recent first)
                    try:
                        date_obj = datetime.strptime(item['date'], '%Y-%m-%d') if item['date'] else datetime.min
                    except (ValueError, TypeError):
                        date_obj = datetime.min
                    
                    # Quaternary sort: Source priority for tie-breaking
                    source_priority = {
                        'NIST': 0,
                        'eSanté': 1,
                        'CERT-FR': 2,
                        'NCA': 3,
                        'Cisco': 4,
                        'GitHub': 5
                    }
                    source_rank = source_priority.get(item['source'], 6)
                    
                    return (-score, severity_rank, -date_obj.timestamp(), source_rank)
                
                # Apply sorting
                critical_data.sort(key=sort_key)
                
                # Limit to top 200 most critical items
                critical_data = critical_data[:200]
                
                cursor.close()
                db_setup.connection.close()
                
                self.data_ready.emit(critical_data)
                
        except Exception as e:
            print(f"Error fetching critical data: {e}")
            self.data_ready.emit([])

class CriticalSection(QWidget):
    """Critical CVEs section showing highest severity vulnerabilities across all sources as cards"""
    
    # Signal to communicate with main dashboard for navigation
    navigate_to_source = Signal(str, str, str)  # source, identifier, date
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.data_fetcher = None
        self.cards_data = []
        self.setup_content()
        
        # Auto-refresh every 15 minutes for critical data
        self.refresh_timer = QTimer()
        self.refresh_timer.timeout.connect(self.load_critical_data)
        self.refresh_timer.start(900000)  # 15 minutes
        
        # Clock refresh timer - updates every second
        self.clock_timer = QTimer()
        self.clock_timer.timeout.connect(self.refresh_clock)
        self.clock_timer.start(1000)  # 1 second
        
        # Load data initially
        QTimer.singleShot(100, self.load_critical_data)

    def refresh_clock(self):
        """Update the clock display in the header"""
        current_time = datetime.now().strftime("%H:%M:%S")
        if hasattr(self, 'time_label'):
            self.time_label.setText(current_time)

    def setup_content(self):
        """Setup critical CVEs content with cards"""
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(30, 20, 30, 20)
        main_layout.setSpacing(20)
        
        # Section header
        header_layout = QHBoxLayout()
        
        title_label = QLabel("Most Critical CVEs & Security Alerts")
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
        desc_label = QLabel("Highest severity CVEs and security alerts sorted by CVSS score and severity level")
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
        self.search_input.setPlaceholderText("Search critical CVEs and alerts by ID, title, or description...")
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
        search_btn.clicked.connect(self.load_critical_data)
        search_layout.addWidget(search_btn)
        
        search_layout.addStretch()
        filter_layout.addLayout(search_layout)
        
        # Filters row - includes score threshold instead of time filter
        filters_layout = QHBoxLayout()
        filters_layout.setSpacing(15)
        
        # Score threshold filter
        score_layout = QHBoxLayout()
        score_layout.setSpacing(4)
        score_label = QLabel("Min CVSS Score:")
        score_label.setStyleSheet("""
            QLabel {
                color: #61269f;
                font-weight: bold;
                font-size: 13px;
            }
        """)
        
        # Score threshold spin box
        self.score_spinbox = QSpinBox()
        self.score_spinbox.setRange(0, 10)
        self.score_spinbox.setValue(8)  # Default threshold
        self.score_spinbox.setSuffix(" / 10")
        self.score_spinbox.setStyleSheet("""
            QSpinBox {
                color: #333;
                font-size: 12px;
                padding: 5px 8px;
                border: 1px solid #9d7cb8;
                border-radius: 5px;
                background-color: #ffffff;
                min-width: 80px;
            }
            QSpinBox:focus {
                border-color: #61269f;
                background-color: #fefffe;
            }
        """)
        self.score_spinbox.valueChanged.connect(self.on_score_threshold_changed)
        
        score_layout.addWidget(score_label)
        score_layout.addWidget(self.score_spinbox)
        filters_layout.addLayout(score_layout)
        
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
        self.search_timer.timeout.connect(self.load_critical_data)
        self.search_timer.start(500)  # 500ms delay
    
    def on_source_filter_changed(self):
        """Handle source filter changes"""
        self.load_critical_data()
        
    def on_score_threshold_changed(self):
        """Handle score threshold changes"""
        self.load_critical_data()
        
    def load_critical_data(self):
        """Load critical CVE data"""
        if self.data_fetcher and self.data_fetcher.isRunning():
            return
        
        # Get source filters
        source_filters = {}
        for source, checkbox in self.source_checkboxes.items():
            source_filters[source] = checkbox.isChecked()
            
        self.data_fetcher = CriticalDataFetcher()
        self.data_fetcher.set_filters(
            self.search_input.text(),
            float(self.score_spinbox.value()),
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
                
                # For score, keep the highest one (critical section prioritizes high scores)
                if item.get('score') and existing.get('score'):
                    try:
                        item_score = float(item['score'])
                        existing_score = float(existing['score'])
                        if item_score > existing_score:
                            merged_data[key]['score'] = item['score']
                    except (ValueError, TypeError):
                        pass
                elif item.get('score') and not existing.get('score'):
                    merged_data[key]['score'] = item['score']
                
                # Merge other fields (prefer non-empty values)
                for field in ['description', 'severity', 'vendors', 'products']:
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
                        elif field == 'severity':
                            # For severity, prefer the higher severity
                            severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
                            item_rank = severity_order.get(item[field].upper(), 4)
                            existing_rank = severity_order.get(existing[field].upper(), 4)
                            if item_rank < existing_rank:  # Lower rank means higher severity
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
        """Populate the UI with Critical CVE/Alert cards"""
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
            card = CriticalCVECard(cve_data)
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
        print(f"Critical card clicked: {source} - {identifier} - {date}")
        
        # For merged cards, use the first source for navigation
        if ' + ' in source:
            primary_source = source.split(' + ')[0]
        else:
            primary_source = source
        
        # Emit signal to main dashboard for navigation
        self.navigate_to_source.emit(primary_source, identifier, date)

# main function
def main():
    """Main function to run the Critical CVEs section standalone"""
    try:
        app = QApplication(sys.argv)
        
        # Set application properties
        app.setApplicationName("Critical CVEs Dashboard")
        app.setApplicationVersion("1.0")
        app.setOrganizationName("DXC Technology")
        
        # Create and configure main window
        window = CriticalSection()
        window.setWindowTitle("Critical CVEs & Security Alerts Dashboard")
        window.setMinimumSize(1200, 800)
        window.resize(1400, 1000)
        
        # Center window on screen
        screen = app.primaryScreen().geometry()
        window_geometry = window.frameGeometry()
        window_geometry.moveCenter(screen.center())
        window.move(window_geometry.topLeft())
        
        # Show window and start application
        window.show()
        
        # Handle application exit
        sys.exit(app.exec_())
        
    except Exception as e:
        print(f"Error starting application: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
