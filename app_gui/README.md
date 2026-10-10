# CVE Radar Dashboard

A modern, interactive dashboard application for monitoring and analyzing security vulnerabilities (CVEs) from multiple data sources.

## Overview

The CVE Radar Dashboard provides a unified interface for security professionals to monitor, search, and analyze vulnerability data collected from various authoritative sources. Built with PySide6 (Qt for Python), it offers a modern UI with interactive features including data visualization, cross-source navigation, and detailed vulnerability information.

## Features

- **Modern UI**: Clean, responsive interface with custom styling and animations
- **Multi-Source Integration**: Access data from NIST, Cisco, e-Santé, GitHub, CERT-FR, and NCA
- **Interactive Dashboard**: Quick overview of recent and critical vulnerabilities
- **Data Visualization**: Charts and statistics to identify trends and priorities
- **Cross-Source Navigation**: Navigate between different data sources seamlessly
- **Search Functionality**: Find specific vulnerabilities across all sources
- **Product & Vendor Analysis**: View vulnerabilities by affected products and vendors
- **Reporting**: Generate and share vulnerability reports

## Screenshot

(Add a screenshot of the dashboard here)

## Components

The application consists of several key components:

- **Main Dashboard**: Central hub with vulnerability statistics and visualizations
- **Data Source Tabs**: Individual tabs for each data source with detailed information
- **Navigation Sidebar**: Quick access to different dashboard sections
- **Data Visualization Sections**: Charts and statistics for different vulnerability aspects

## Structure

- `dashboard.py`: Main application file that orchestrates all components
- `dashboard_sections/`: Directory containing specialized dashboard sections
  - `home.py`: Home section with overview statistics
  - `recent.py`: Recent vulnerabilities section
  - `critical.py`: Most critical vulnerabilities section
  - `products.py`: Product-specific vulnerability analysis
  - `vendors.py`: Vendor-specific vulnerability analysis
  - `rapport.py`: Reporting functionality
- `*_tab.py`: Individual tab modules for each data source (nist_tab.py, cisco_tab.py, etc.)

## Dependencies

- **Python 3.8+**
- **PySide6**: Qt framework for Python
- **Matplotlib**: For data visualization charts
- **MySQL Connector**: For database connectivity
- **Data_base Module**: For accessing the underlying CVE database

## Installation

1. Ensure Python 3.8+ is installed
2. Install dependencies:
   ```bash
   pip install PySide6 matplotlib mysql-connector-python
   ```
3. Make sure the database is set up as specified in the Data_base module

## Usage

Run the dashboard with:

```bash
python dashboard.py
```

## Navigation Tips

- Use the sidebar to navigate between different dashboard sections
- Click on vulnerability entries to see detailed information
- Use the tabs at the top to switch between different data sources
- Apply filters to focus on specific types of vulnerabilities
- Click on chart elements to drill down into specific data

## Development

### Adding a New Data Source

1. Create a new tab module (e.g., `new_source_tab.py`)
2. Implement the required interface methods
3. Import the new tab in `dashboard.py`
4. Add the new source to the `source_tabs` list in the `MainTabWidget` class

### Adding a New Dashboard Section

1. Create a new section module in the `dashboard_sections` directory
2. Implement the required interface and signals
3. Import the new section in `dashboard.py`
4. Add the section to the `section_mapping` dictionary in the `DashboardTab` class

## Troubleshooting

- **Charts not displaying**: Ensure matplotlib is installed and properly configured
- **Missing data**: Check database connectivity and ensure data extraction processes have run
- **Tab loading errors**: Verify that all required modules are available in the Python path
- **UI scaling issues**: Check Qt scaling factors for your display settings

## License

Copyright (c) 2023 EL OUALI Mohamed

## Credits

Developed by EL OUALI Mohamed