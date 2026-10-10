"""
Database Setup Script for DXC CVE Database
This script creates the MySQL database 'dxc_db' and all required tables.
"""

import mysql.connector
from mysql.connector import Error
import logging
from datetime import datetime
import argparse
import traceback
import os
import tempfile
import json

# Configure logging with timestamp, level, and file output for debugging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(os.path.join(tempfile.gettempdir(), "dxc_db_debug.log")),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

class DatabaseSetup:
    def __init__(self, host='localhost', user='root', password='', port=3306):
        """
        Initialize database connection parameters
        
        Args:
            host (str): MySQL server host
            user (str): MySQL username
            password (str): MySQL password
            port (int): MySQL port
        """
        self.host = host
        self.user = user
        self.password = password
        self.port = port
        self.database_name = 'dxc_db'
        self.connection = None
        
        # Log environment info but mask password
        env_info = {
            'host': host, 
            'user': user, 
            'password': '***', 
            'port': port,
            'database': self.database_name,
            'temp_dir': tempfile.gettempdir(),
            'cwd': os.getcwd(),
            'script_path': __file__
        }
        logger.info(f"Database setup initialized with: {env_info}")
        
    def create_connection(self, database=None):
        """Create a connection to MySQL server"""
        try:
            connection_params = {
                'host': self.host,
                'user': self.user,
                'password': self.password,
                'port': self.port
            }
            
            if database:
                connection_params['database'] = database
            
            # Log connection attempt
            log_params = connection_params.copy()
            log_params['password'] = '***'
            logger.info(f"Connecting to MySQL with parameters: {log_params}")
                
            self.connection = mysql.connector.connect(**connection_params)
            
            if self.connection.is_connected():
                db_info = self.connection.get_server_info()
                logger.info(f"Successfully connected to MySQL server version {db_info}")
                
                # Test the connection by running a simple query
                cursor = self.connection.cursor()
                cursor.execute("SELECT @@version")
                version = cursor.fetchone()
                cursor.close()
                logger.info(f"MySQL version details: {version[0]}")
                
                return True
                
        except Error as e:
            logger.error(f"Error connecting to MySQL: {e}")
            logger.error(traceback.format_exc())
            
            # More detailed diagnostics for connection issues
            logger.error(f"Connection details (password masked): host={self.host}, user={self.user}, port={self.port}")
            
            # Check if we can ping the host
            import subprocess
            try:
                ping_cmd = f"ping -c 1 {self.host}" if os.name != 'nt' else f"ping -n 1 {self.host}"
                ping_result = subprocess.run(ping_cmd, shell=True, capture_output=True, text=True)
                logger.info(f"Ping test to {self.host}: {'Successful' if ping_result.returncode == 0 else 'Failed'}")
                if ping_result.returncode != 0:
                    logger.error(f"Ping output: {ping_result.stdout}\n{ping_result.stderr}")
            except Exception as ping_error:
                logger.error(f"Error during ping test: {ping_error}")
            
            return False
    
    def create_database(self):
        """Create the dxc_db database if it doesn't exist"""
        try:
            cursor = self.connection.cursor()
            
            # Create database
            create_db_query = f"CREATE DATABASE IF NOT EXISTS {self.database_name}"
            cursor.execute(create_db_query)
            logger.info(f"Database '{self.database_name}' created successfully")
            
            # Use the database
            cursor.execute(f"USE {self.database_name}")
            logger.info(f"Using database '{self.database_name}'")
            
            cursor.close()
            return True
            
        except Error as e:
            logger.error(f"Error creating database: {e}")
            return False
    
    def create_tables(self):
        """Create all required tables"""
        
        # Define all table creation queries
        table_queries = {
            'certfr_cve': """
                CREATE TABLE IF NOT EXISTS `certfr_cve` (
                  `id` int NOT NULL AUTO_INCREMENT,
                  `title` varchar(255) DEFAULT NULL,
                  `publish_date` datetime DEFAULT NULL,
                  `resume` text,
                  `cve_ids` text,
                  `affected_systems` text,
                  `vendors` text,
                  `products` text,
                  `base_score` float DEFAULT NULL,
                  `last_fetch` datetime DEFAULT NULL,
                  PRIMARY KEY (`id`)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
            """,
            
            'cisco_cve': """
                CREATE TABLE IF NOT EXISTS `cisco_cve` (
                  `id` int NOT NULL AUTO_INCREMENT,
                  `cve` varchar(32) DEFAULT NULL,
                  `advisory` varchar(255) DEFAULT NULL,
                  `last_updated` datetime DEFAULT NULL,
                  `cve_details_base_score` float DEFAULT NULL,
                  `cve_details_description` text,
                  `cve_details_vector_string` varchar(255) DEFAULT NULL,
                  `cve_details_vendors` text,
                  `cve_details_products` text,
                  `level` varchar(64) DEFAULT NULL,
                  `version` varchar(64) DEFAULT NULL,
                  `cve_details_references` text,
                  `cve_details_severity` varchar(32) DEFAULT NULL,
                  `last_fetch` datetime DEFAULT NULL,
                  PRIMARY KEY (`id`)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
            """,
            
            'esante_cve': """
                CREATE TABLE IF NOT EXISTS `esante_cve` (
                  `id` int NOT NULL AUTO_INCREMENT,
                  `cve_id` varchar(32) DEFAULT NULL,
                  `title` varchar(255) DEFAULT NULL,
                  `date` datetime DEFAULT NULL,
                  `cvss` float DEFAULT NULL,
                  `cve_details_description` text,
                  `cve_details_vector_string` varchar(255) DEFAULT NULL,
                  `cve_details_vendors` text,
                  `cve_details_products` text,
                  `exploited` varchar(32) DEFAULT NULL,
                  `patched` varchar(32) DEFAULT NULL,
                  `bypassed` varchar(32) DEFAULT NULL,
                  `cve_details_references` text,
                  `cve_details_base_score` float DEFAULT NULL,
                  `cve_details_severity` varchar(32) DEFAULT NULL,
                  `last_fetch` datetime DEFAULT NULL,
                  PRIMARY KEY (`id`)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
            """,
            
            'github_cve': """
                CREATE TABLE IF NOT EXISTS `github_cve` (
                  `g_id` int NOT NULL AUTO_INCREMENT,
                  `ID` varchar(32) DEFAULT NULL,
                  `lastModified` datetime DEFAULT NULL,
                  `baseScore` float DEFAULT NULL,
                  `description` text,
                  `vectorString` varchar(255) DEFAULT NULL,
                  `clients` text,
                  `products` text,
                  `version` varchar(64) DEFAULT NULL,
                  `metricVersion` varchar(64) DEFAULT NULL,
                  `url_references` text,
                  `last_fetch` datetime DEFAULT NULL,
                  PRIMARY KEY (`g_id`),
                  UNIQUE KEY `ID` (`ID`)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
            """,
            
            'nca_cve': """
                CREATE TABLE IF NOT EXISTS `nca_cve` (
                  `id` int NOT NULL AUTO_INCREMENT,
                  `CVE` varchar(32) DEFAULT NULL,
                  `title` varchar(255) DEFAULT NULL,
                  `date` varchar(64) DEFAULT NULL,
                  `severity` varchar(64) DEFAULT NULL,
                  `url` varchar(512) DEFAULT NULL,
                  `description` text,
                  `best_practice_urls` text,
                  `related_cves` text,
                  `last_fetch` datetime DEFAULT NULL,
                  PRIMARY KEY (`id`)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
            """,
            
            'nist_cve': """
                CREATE TABLE IF NOT EXISTS `nist_cve` (
                  `id` int NOT NULL AUTO_INCREMENT,
                  `cve_id` varchar(32) NOT NULL,
                  `description` text,
                  `published_date` date DEFAULT NULL,
                  `last_modified` datetime DEFAULT NULL,
                  `base_score` float DEFAULT NULL,
                  `vector_string` varchar(255) DEFAULT NULL,
                  `vendors` text,
                  `products` text,
                  `references` text,
                  `severity` varchar(32) DEFAULT NULL,
                  `last_fetch` datetime DEFAULT NULL,
                  PRIMARY KEY (`id`)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
            """
        }
        
        try:
            cursor = self.connection.cursor()
            
            for table_name, query in table_queries.items():
                logger.info(f"Creating table: {table_name}")
                cursor.execute(query)
                logger.info(f"Table '{table_name}' created successfully")
            
            cursor.close()
            return True
            
        except Error as e:
            logger.error(f"Error creating tables: {e}")
            return False
    
    def verify_tables(self):
        """Verify that all tables were created successfully"""
        try:
            cursor = self.connection.cursor()
            
            # Get list of tables
            cursor.execute("SHOW TABLES")
            tables = cursor.fetchall()
            
            expected_tables = {
                'certfr_cve', 'cisco_cve', 'esante_cve', 
                'github_cve', 'nca_cve', 'nist_cve'
            }
            
            existing_tables = {table[0] for table in tables}
            
            logger.info(f"Found tables: {existing_tables}")
            
            missing_tables = expected_tables - existing_tables
            if missing_tables:
                logger.warning(f"Missing tables: {missing_tables}")
                return False
            else:
                logger.info("All expected tables are present")
                return True
                
            cursor.close()
            
        except Error as e:
            logger.error(f"Error verifying tables: {e}")
            return False
    
    def verify_table_schema(self, table_name, record):
        """
        Verify that record structure matches table schema
        
        Args:
            table_name (str): Database table name
            record (dict): Record to validate
            
        Returns:
            tuple: (bool, dict) - Success status and dictionary of issues
        """
        try:
            if not self.connection or not self.connection.is_connected():
                logger.error(f"No active database connection for schema verification of {table_name}")
                return False, {"error": "No database connection"}
            
            cursor = self.connection.cursor()
            
            # Get table schema
            cursor.execute(f"DESCRIBE {table_name}")
            columns = {row[0]: {
                'type': row[1],
                'null': row[2],
                'key': row[3],
                'default': row[4],
                'extra': row[5]
            } for row in cursor.fetchall()}
            
            cursor.close()
            
            # Log schema for debugging
            logger.debug(f"Table schema for {table_name}: {json.dumps(columns, default=str)}")
            
            # Check if record fields match schema
            issues = {}
            record_fields = set(record.keys())
            schema_fields = set(columns.keys())
            
            # Check for missing required fields
            missing_fields = [field for field in schema_fields 
                             if columns[field]['null'] == 'NO' and 
                                columns[field]['default'] is None and
                                columns[field]['extra'] != 'auto_increment' and
                                field not in record_fields]
            
            if missing_fields:
                issues['missing_required'] = missing_fields
                logger.warning(f"Record missing required fields for {table_name}: {missing_fields}")
            
            # Check field types
            type_issues = []
            for field, value in record.items():
                if field in schema_fields and value is not None:
                    field_type = columns[field]['type'].lower()
                    
                    # Check numeric types
                    if ('int' in field_type or 'float' in field_type or 'double' in field_type or 
                        'decimal' in field_type or 'numeric' in field_type):
                        if not isinstance(value, (int, float)) and value is not None:
                            type_issues.append(f"Field '{field}' expected numeric but got {type(value).__name__}")
                    
                    # Check date/time types
                    elif 'datetime' in field_type or 'date' in field_type or 'timestamp' in field_type:
                        if not isinstance(value, (datetime, datetime.date)) and value is not None:
                            type_issues.append(f"Field '{field}' expected date/time but got {type(value).__name__}")
                    
                    # Check string types - ensure they're not too long
                    elif 'varchar' in field_type or 'char' in field_type:
                        if not isinstance(value, str) and value is not None:
                            type_issues.append(f"Field '{field}' expected string but got {type(value).__name__}")
                        else:
                            # Check varchar length constraints
                            try:
                                max_length = int(field_type.split('(')[1].split(')')[0])
                                if isinstance(value, str) and len(value) > max_length:
                                    type_issues.append(f"Field '{field}' value too long: {len(value)} > {max_length}")
                            except (IndexError, ValueError):
                                pass  # Can't extract length constraint
            
            if type_issues:
                issues['type_issues'] = type_issues
                logger.warning(f"Record has type issues for {table_name}: {', '.join(type_issues)}")
            
            # Unknown fields (not in schema) - just informational
            unknown_fields = record_fields - schema_fields
            if unknown_fields:
                issues['unknown_fields'] = list(unknown_fields)
                logger.info(f"Record has fields not in {table_name} schema: {unknown_fields}")
            
            return len(issues) == 0, issues
            
        except Error as e:
            logger.error(f"Database error during schema verification for {table_name}: {e}")
            return False, {"error": str(e)}
        except Exception as e:
            logger.error(f"Unexpected error during schema verification for {table_name}: {e}")
            logger.error(traceback.format_exc())
            return False, {"error": str(e)}
    
    def get_connection_info(self):
        """Return diagnostic information about the database connection"""
        info = {
            "connected": False,
            "server_info": None,
            "thread_id": None,
            "database": None,
            "charset": None,
            "timezone": None
        }
        
        if not self.connection:
            return info
        
        try:
            if self.connection.is_connected():
                info["connected"] = True
                info["server_info"] = self.connection.get_server_info()
                info["thread_id"] = self.connection.connection_id
                info["database"] = self.connection.database
                info["charset"] = self.connection.charset
                
                cursor = self.connection.cursor()
                cursor.execute("SELECT @@system_time_zone, @@session.time_zone")
                tz_info = cursor.fetchone()
                if tz_info:
                    info["timezone"] = {"system": tz_info[0], "session": tz_info[1]}
                cursor.close()
        except Exception as e:
            info["error"] = str(e)
            
        return info
    
    def ping_and_reconnect(self):
        """Test connection and reconnect if needed"""
        try:
            if not self.connection or not self.connection.is_connected():
                logger.warning("Database connection lost, attempting to reconnect...")
                return self.create_connection(database=self.database_name)
            
            # Try to ping
            self.connection.ping(reconnect=True, attempts=3, delay=1)
            return True
        except Error as e:
            logger.error(f"Failed to ping or reconnect to database: {e}")
            return False
    
    def insert_nist_cve(self, cve_data):
        """
        Insert CVE data into the nist_cve table
        
        Args:
            cve_data (dict or list): Single CVE dictionary or list of CVE dictionaries
                Each dictionary should contain CVE data with keys:
                - cve_id (str): CVE identifier
                - description (str): CVE description
                - published_date (date): Publication date
                - last_modified (datetime or str): Last modification date
                - base_score (float): CVSS base score
                - vector_string (str): CVSS vector string
                - vendors (str): Affected vendors (JSON string or comma-separated)
                - products (str): Affected products (JSON string or comma-separated)
                - references (str): Reference URLs (JSON string or comma-separated)
                - severity (str): Severity level
                - last_fetch (datetime): When data was fetched (optional, defaults to now)
                
        Returns:
            int or list: Inserted record ID(s) if successful, None if failed
        """
        try:
            # Verify connection is active
            if not self.ping_and_reconnect():
                logger.error("Cannot insert NIST CVE data - no active database connection")
                return None

            # Log connection info
            conn_info = self.get_connection_info()
            logger.debug(f"Database connection info before NIST insertion: {json.dumps(conn_info, default=str)}")

            # Log detailed input data info
            if isinstance(cve_data, dict):
                logger.info(f"Inserting single NIST CVE record")
                record_count = 1
                cve_list = [cve_data]
                single_record = True
            elif isinstance(cve_data, list):
                record_count = len(cve_data)
                logger.info(f"Inserting {record_count} NIST CVE records")
                cve_list = cve_data
                single_record = False
            else:
                logger.error(f"Invalid NIST CVE data type: {type(cve_data).__name__}")
                return None
            
            # Log sample data for debugging
            if cve_list:
                sample = cve_list[0]
                sample_str = json.dumps({k: str(v)[:100] + ('...' if isinstance(v, str) and len(str(v)) > 100 else '') 
                                        for k, v in sample.items()}, indent=2)
                logger.debug(f"NIST CVE sample record: {sample_str}")

            cursor = self.connection.cursor()

            # Step 1: Empty the nist_cve table
            logger.info("Emptying nist_cve table...")
            cursor.execute("DELETE FROM nist_cve")
            deleted_rows = cursor.rowcount
            logger.info(f"nist_cve table emptied successfully ({deleted_rows} rows deleted)")

            # Verify schema compatibility with first record
            if cve_list:
                logger.debug("Verifying schema compatibility...")
                is_valid, issues = self.verify_table_schema('nist_cve', cve_list[0])
                if not is_valid:
                    logger.warning(f"Schema validation issues: {issues}")
                    # We'll try to proceed anyway and fix issues during insertion

            # Sort by last_modified from most recent to oldest
            def parse_last_modified(cve):
                last_mod = cve.get('last_modified')
                if isinstance(last_mod, str):
                    try:
                        # Handle format YYYY-MM-DDTHH:MM:SS.xxx
                        return datetime.fromisoformat(last_mod.replace('Z', '+00:00'))
                    except (ValueError, TypeError):
                        return datetime.min
                elif isinstance(last_mod, datetime):
                    return last_mod
                else:
                    return datetime.min

            logger.info("Sorting NIST CVEs by last_modified date...")
            sorted_cve_list = sorted(cve_list, key=parse_last_modified, reverse=True)
            logger.info(f"Sorted {len(sorted_cve_list)} NIST CVEs")

            inserted_ids = []
            error_count = 0
            type_conversion_fixes = 0

            # Prepare the insertion query once
            insert_query = """
                INSERT INTO nist_cve (
                    cve_id, description, published_date, last_modified, 
                    base_score, vector_string, vendors, products, 
                    `references`, severity, last_fetch
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """

            for i, cve in enumerate(sorted_cve_list):
                try:
                    # Progress logging
                    if i % 50 == 0 and i > 0:
                        logger.info(f"Progress: inserted {i}/{len(sorted_cve_list)} NIST CVEs...")
                    
                    # Data type validation and fixing
                    # ---------------------------------
                    
                    # Fix cve_id if needed
                    if not cve.get('cve_id'):
                        logger.warning(f"NIST record {i}: Missing cve_id, skipping")
                        continue
                    
                    # Ensure cve_id is string
                    if not isinstance(cve.get('cve_id'), str):
                        original = cve['cve_id']
                        cve['cve_id'] = str(cve['cve_id'])
                        logger.debug(f"NIST record {i}: Converted cve_id from {type(original).__name__} to string: {original} -> {cve['cve_id']}")
                        type_conversion_fixes += 1
                    
                    # Set default last_fetch if not provided
                    if 'last_fetch' not in cve or cve['last_fetch'] is None:
                        cve['last_fetch'] = datetime.now()
                        type_conversion_fixes += 1
                    
                    # Parse last_modified if it's a string
                    if isinstance(cve.get('last_modified'), str):
                        try:
                            cve['last_modified'] = datetime.fromisoformat(cve['last_modified'].replace('Z', '+00:00'))
                            type_conversion_fixes += 1
                        except (ValueError, TypeError):
                            logger.warning(f"NIST record {i}: Invalid last_modified format: {cve.get('last_modified')}, setting to None")
                            cve['last_modified'] = None
                            type_conversion_fixes += 1
                    
                    # Ensure base_score is float
                    if cve.get('base_score') is not None and not isinstance(cve['base_score'], (int, float)):
                        try:
                            original = cve['base_score']
                            cve['base_score'] = float(cve['base_score'])
                            logger.debug(f"NIST record {i}: Converted base_score from {type(original).__name__} to float: {original} -> {cve['base_score']}")
                            type_conversion_fixes += 1
                        except (ValueError, TypeError):
                            logger.warning(f"NIST record {i}: Invalid base_score value: {cve.get('base_score')}, setting to None")
                            cve['base_score'] = None
                            type_conversion_fixes += 1
                    
                    # Ensure published_date is date
                    if isinstance(cve.get('published_date'), str):
                        try:
                            cve['published_date'] = datetime.fromisoformat(cve['published_date'].replace('Z', '+00:00')).date()
                            type_conversion_fixes += 1
                        except (ValueError, TypeError):
                            logger.warning(f"NIST record {i}: Invalid published_date format: {cve.get('published_date')}, setting to None")
                            cve['published_date'] = None
                            type_conversion_fixes += 1

                    # Prepare values tuple
                    values = (
                        cve.get('cve_id'),
                        cve.get('description'),
                        cve.get('published_date'),
                        cve.get('last_modified'),
                        cve.get('base_score'),
                        cve.get('vector_string'),
                        cve.get('vendors'),
                        cve.get('products'),
                        cve.get('references'),
                        cve.get('severity'),
                        cve.get('last_fetch')
                    )

                    # Execute insertion
                    cursor.execute(insert_query, values)
                    record_id = cursor.lastrowid
                    inserted_ids.append(record_id)

                    # Detailed logging for first few records
                    if i < 2:
                        logger.debug(f"NIST record {i}: Successfully inserted CVE {cve.get('cve_id')} with ID {record_id}")

                except Error as e:
                    error_count += 1
                    logger.error(f"Database error for NIST record {i}, CVE {cve.get('cve_id', 'unknown')}: {e}")
                    # Log problematic record
                    logger.error(f"Problematic record: {json.dumps({k: str(v) for k, v in cve.items()}, default=str)[:500]}...")
                    
                    if error_count >= 10:
                        logger.error(f"Too many insertion errors ({error_count}), aborting NIST insertion")
                        break
                        
                except Exception as e:
                    error_count += 1
                    logger.error(f"Unexpected error for NIST record {i}, CVE {cve.get('cve_id', 'unknown')}: {e}")
                    logger.error(traceback.format_exc())
                    
                    if error_count >= 10:
                        logger.error(f"Too many insertion errors ({error_count}), aborting NIST insertion")
                        break

            # Commit and provide final results
            try:
                self.connection.commit()
                logger.info(f"NIST insertion complete: {len(inserted_ids)} records inserted, {error_count} errors, {type_conversion_fixes} type fixes")
                
                # Verify records were actually inserted
                cursor.execute("SELECT COUNT(*) FROM nist_cve")
                final_count = cursor.fetchone()[0]
                logger.info(f"Final NIST record count in database: {final_count}")
                
                cursor.close()
                
                if len(inserted_ids) == 0:
                    logger.error("No NIST records were inserted despite no errors")
                    return None
                    
                return inserted_ids[0] if single_record else inserted_ids
                
            except Error as e:
                logger.error(f"Failed to commit NIST insertions: {e}")
                self.connection.rollback()
                cursor.close()
                return None
                
        except Error as e:
            logger.error(f"Database error during NIST CVE insertion: {e}")
            if self.connection:
                self.connection.rollback()
            return None
        except Exception as e:
            logger.error(f"Unexpected error during NIST CVE insertion: {e}")
            logger.error(traceback.format_exc())
            if self.connection:
                self.connection.rollback()
            return None

    def drop_and_recreate_nist_table(self):
        """Drop and recreate the nist_cve table"""
        try:
            if not self.connection or not self.connection.is_connected():
                logger.error("No active database connection")
                return False
            
            cursor = self.connection.cursor()
            
            # Drop the table if it exists
            logger.info("Dropping nist_cve table if it exists...")
            cursor.execute("DROP TABLE IF EXISTS nist_cve")
            
            # Recreate the table
            logger.info("Creating nist_cve table...")
            create_table_query = """
                CREATE TABLE `nist_cve` (
                  `id` int NOT NULL AUTO_INCREMENT,
                  `cve_id` varchar(32) NOT NULL,
                  `description` text,
                  `published_date` date DEFAULT NULL,
                  `last_modified` datetime DEFAULT NULL,
                  `base_score` float DEFAULT NULL,
                  `vector_string` varchar(255) DEFAULT NULL,
                  `vendors` text,
                  `products` text,
                  `references` text,
                  `severity` varchar(32) DEFAULT NULL,
                  `last_fetch` datetime DEFAULT NULL,
                  PRIMARY KEY (`id`)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
            """
            
            cursor.execute(create_table_query)
            self.connection.commit()
            cursor.close()
            
            logger.info("Successfully dropped and recreated nist_cve table")
            return True
            
        except Error as e:
            logger.error(f"Error dropping and recreating nist_cve table: {e}")
            return False

    def insert_esante_cve(self, cve_data):
        """
        Empty the esante_cve table and insert new CVE data
        
        Args:
            cve_data (dict or list): Single CVE dictionary or list of CVE dictionaries
                Each dictionary should contain CVE data with keys:
                - cve_id (str): CVE identifier
                - title (str): CVE title
                - date (datetime): Date
                - cvss (float): CVSS score
                - cve_details_description (str): CVE description
                - cve_details_vector_string (str): CVSS vector string
                - cve_details_vendors (str): Affected vendors
                - cve_details_products (str): Affected products
                - exploited (str): Exploitation status
                - patched (str): Patch status
                - bypassed (str): Bypass status
                - cve_details_references (str): Reference URLs
                - cve_details_base_score (float): CVSS base score
                - cve_details_severity (str): Severity level
                - last_fetch (datetime): When data was fetched (optional, defaults to now)
                
        Returns:
            int or list: Inserted record ID(s) if successful, None if failed
        """
        try:
            if not self.connection or not self.connection.is_connected():
                logger.error("No active database connection")
                return None
            
            cursor = self.connection.cursor()
            
            # Step 1: Empty the esante_cve table
            logger.info("Emptying esante_cve table...")
            cursor.execute("DELETE FROM esante_cve")
            logger.info("esante_cve table emptied successfully")
            
            # Handle both single dict and list of dicts
            if isinstance(cve_data, dict):
                cve_list = [cve_data]
                single_record = True
            else:
                cve_list = cve_data
                single_record = False
            
            inserted_ids = []
            
            # Step 2: Insert new data
            for cve in cve_list:
                # Set default last_fetch if not provided
                if 'last_fetch' not in cve or cve['last_fetch'] is None:
                    cve['last_fetch'] = datetime.now()
                
                insert_query = """
                    INSERT INTO esante_cve (
                        cve_id, title, date, cvss, cve_details_description,
                        cve_details_vector_string, cve_details_vendors, cve_details_products,
                        exploited, patched, bypassed, cve_details_references,
                        cve_details_base_score, cve_details_severity, last_fetch
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """
                
                values = (
                    cve.get('cve_id'),
                    cve.get('title'),
                    cve.get('date'),
                    cve.get('cvss'),
                    cve.get('cve_details_description'),
                    cve.get('cve_details_vector_string'),
                    cve.get('cve_details_vendors'),
                    cve.get('cve_details_products'),
                    cve.get('exploited'),
                    cve.get('patched'),
                    cve.get('bypassed'),
                    cve.get('cve_details_references'),
                    cve.get('cve_details_base_score'),
                    cve.get('cve_details_severity'),
                    cve.get('last_fetch')
                )
                
                cursor.execute(insert_query, values)
                record_id = cursor.lastrowid
                inserted_ids.append(record_id)
                
                logger.info(f"Successfully inserted eSante CVE record with ID: {record_id}, CVE: {cve.get('cve_id')}")
            
            self.connection.commit()
            cursor.close()
            
            logger.info(f"Successfully inserted {len(inserted_ids)} eSante CVE records")
            return inserted_ids[0] if single_record else inserted_ids
            
        except Error as e:
            logger.error(f"Error inserting eSante CVE data: {e}")
            if self.connection:
                self.connection.rollback()
            return None
        except Exception as e:
            logger.error(f"Unexpected error inserting eSante CVE data: {e}")
            if self.connection:
                self.connection.rollback()
            return None

    def insert_cisco_cve(self, cve_data):
        """
        Empty the cisco_cve table and insert new CVE data with enhanced error handling
        
        Args:
            cve_data (dict or list): Single CVE dictionary or list of CVE dictionaries
                
        Returns:
            int or list: Inserted record ID(s) if successful, None if failed
        """
        try:
            if not self.connection or not self.connection.is_connected():
                logger.error("No active database connection for Cisco insertion")
                return None
            
            cursor = self.connection.cursor()
            
            # Step 1: Empty the cisco_cve table
            logger.info("Emptying cisco_cve table...")
            try:
                cursor.execute("DELETE FROM cisco_cve")
                self.connection.commit()
                logger.info("cisco_cve table emptied successfully")
            except Error as e:
                logger.error(f"Error emptying cisco_cve table: {e}")
                return None
            
            # Handle both single dict and list of dicts
            if isinstance(cve_data, dict):
                cve_list = [cve_data]
                single_record = True
            else:
                cve_list = cve_data
                single_record = False
            
            # Verify schema compatibility with first record
            if cve_list:
                self.verify_table_schema('cisco_cve', cve_list[0])
            
            inserted_ids = []
            insertion_errors = 0
            
            # Step 2: Insert new data
            for i, cve in enumerate(cve_list):
                try:
                    # Set default last_fetch if not provided
                    if 'last_fetch' not in cve or cve['last_fetch'] is None:
                        cve['last_fetch'] = datetime.now()
                    
                    # Data type validation and conversion
                    # Convert base_score to float if it's a string
                    if cve.get('cve_details_base_score') and not isinstance(cve['cve_details_base_score'], (int, float)):
                        try:
                            cve['cve_details_base_score'] = float(cve['cve_details_base_score'])
                        except (ValueError, TypeError):
                            logger.warning(f"Could not convert base score to float: {cve.get('cve_details_base_score')}")
                            cve['cve_details_base_score'] = None
                    
                    # Ensure date is in correct format
                    if cve.get('last_updated') and not isinstance(cve['last_updated'], datetime):
                        try:
                            if isinstance(cve['last_updated'], str):
                                cve['last_updated'] = datetime.fromisoformat(cve['last_updated'].replace('Z', '+00:00'))
                            else:
                                logger.warning(f"Invalid last_updated format: {type(cve['last_updated'])}")
                                cve['last_updated'] = None
                        except:
                            logger.warning(f"Could not parse last_updated: {cve.get('last_updated')}")
                            cve['last_updated'] = None
                    
                    insert_query = """
                        INSERT INTO cisco_cve (
                            cve, advisory, last_updated, cve_details_base_score,
                            cve_details_description, cve_details_vector_string, cve_details_vendors,
                            cve_details_products, level, version, cve_details_references,
                            cve_details_severity, last_fetch
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """
                    
                    values = (
                        cve.get('cve'),
                        cve.get('advisory'),
                        cve.get('last_updated'),
                        cve.get('cve_details_base_score'),
                        cve.get('cve_details_description'),
                        cve.get('cve_details_vector_string'),
                        cve.get('cve_details_vendors'),
                        cve.get('cve_details_products'),
                        cve.get('level'),
                        cve.get('version'),
                        cve.get('cve_details_references'),
                        cve.get('cve_details_severity'),
                        cve.get('last_fetch')
                    )
                    
                    # Log the first few insertions for debugging
                    if i < 2:
                        logger.debug(f"Cisco insertion {i}: {insert_query}")
                        # Log values with truncation for large fields
                        debug_values = []
                        for v in values:
                            if isinstance(v, str) and len(v) > 100:
                                debug_values.append(f"{v[:100]}... (truncated)")
                            else:
                                debug_values.append(v)
                        logger.debug(f"Cisco insertion {i} values: {debug_values}")
                    
                    cursor.execute(insert_query, values)
                    record_id = cursor.lastrowid
                    inserted_ids.append(record_id)
                    
                    if i % 50 == 0 and i > 0:
                        logger.info(f"Inserted {i}/{len(cve_list)} Cisco CVE records...")
                    
                except Error as e:
                    logger.error(f"Database error inserting Cisco CVE at index {i}: {e}")
                    insertion_errors += 1
                    if insertion_errors >= 5:
                        logger.error(f"Too many insertion errors ({insertion_errors}), aborting Cisco insertion")
                        break
                except Exception as e:
                    logger.error(f"Unexpected error inserting Cisco CVE at index {i}: {e}")
                    logger.error(traceback.format_exc())
                    insertion_errors += 1
                    if insertion_errors >= 5:
                        logger.error(f"Too many insertion errors ({insertion_errors}), aborting Cisco insertion")
                        break
            
            # Commit all insertions
            try:
                self.connection.commit()
                logger.info(f"Committed {len(inserted_ids)} Cisco CVE records to database")
            except Error as e:
                logger.error(f"Error committing Cisco CVE insertions: {e}")
                self.connection.rollback()
                cursor.close()
                return None
            
            cursor.close()
            
            # Final check - make sure we actually inserted records
            if not inserted_ids:
                logger.error("No Cisco CVE records were inserted")
                return None
                
            logger.info(f"Successfully inserted {len(inserted_ids)} Cisco CVE records with {insertion_errors} errors")
            return inserted_ids[0] if single_record else inserted_ids
            
        except Error as e:
            logger.error(f"Database error during Cisco CVE insertion: {e}")
            logger.error(traceback.format_exc())
            if self.connection:
                self.connection.rollback()
            return None
        except Exception as e:
            logger.error(f"Unexpected error during Cisco CVE insertion: {e}")
            logger.error(traceback.format_exc())
            if self.connection:
                self.connection.rollback()
            return None

    def insert_nca_cve(self, cve_data):
        """
        Empty the nca_cve table and insert new CVE data with enhanced error handling
        
        Args:
            cve_data (dict or list): Single CVE dictionary or list of CVE dictionaries
                
        Returns:
            int or list: Inserted record ID(s) if successful, None if failed
        """
        try:
            if not self.connection or not self.connection.is_connected():
                logger.error("No active database connection for NCA insertion")
                return None
            
            cursor = self.connection.cursor()
            
            # Step 1: Empty the nca_cve table
            logger.info("Emptying nca_cve table...")
            try:
                cursor.execute("DELETE FROM nca_cve")
                self.connection.commit()
                logger.info("nca_cve table emptied successfully")
            except Error as e:
                logger.error(f"Error emptying nca_cve table: {e}")
                return None
            
            # Handle both single dict and list of dicts
            if isinstance(cve_data, dict):
                cve_list = [cve_data]
                single_record = True
            else:
                cve_list = cve_data
                single_record = False
            
            # Verify schema compatibility with first record
            if cve_list:
                self.verify_table_schema('nca_cve', cve_list[0])
            
            inserted_ids = []
            insertion_errors = 0
            
            # Step 2: Insert new data
            for i, cve in enumerate(cve_list):
                try:
                    # Set default last_fetch if not provided
                    if 'last_fetch' not in cve or cve['last_fetch'] is None:
                        cve['last_fetch'] = datetime.now()
                    
                    # Data type validation and conversion for string fields
                    for field in ['CVE', 'title', 'date', 'severity', 'url', 'description', 'best_practice_urls', 'related_cves']:
                        if cve.get(field) is not None and not isinstance(cve[field], str):
                            cve[field] = str(cve[field])
                    
                    insert_query = """
                        INSERT INTO nca_cve (
                            CVE, title, date, severity, url, description,
                            best_practice_urls, related_cves, last_fetch
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """
                    
                    values = (
                        cve.get('CVE'),
                        cve.get('title'),
                        cve.get('date'),
                        cve.get('severity'),
                        cve.get('url'),
                        cve.get('description'),
                        cve.get('best_practice_urls'),
                        cve.get('related_cves'),
                        cve.get('last_fetch')
                    )
                    
                    # Log the first few insertions for debugging
                    if i < 2:
                        logger.debug(f"NCA insertion {i}: {insert_query}")
                        # Log values with truncation for large fields
                        debug_values = []
                        for v in values:
                            if isinstance(v, str) and len(v) > 100:
                                debug_values.append(f"{v[:100]}... (truncated)")
                            else:
                                debug_values.append(v)
                        logger.debug(f"NCA insertion {i} values: {debug_values}")
                    
                    cursor.execute(insert_query, values)
                    record_id = cursor.lastrowid
                    inserted_ids.append(record_id)
                    
                    if i % 50 == 0 and i > 0:
                        logger.info(f"Inserted {i}/{len(cve_list)} NCA CVE records...")
                    
                except Error as e:
                    logger.error(f"Database error inserting NCA CVE at index {i}: {e}")
                    logger.error(f"Problematic record: {json.dumps(cve, default=str)[:500]}")
                    insertion_errors += 1
                    if insertion_errors >= 5:
                        logger.error(f"Too many insertion errors ({insertion_errors}), aborting NCA insertion")
                        break
                except Exception as e:
                    logger.error(f"Unexpected error inserting NCA CVE at index {i}: {e}")
                    logger.error(traceback.format_exc())
                    insertion_errors += 1
                    if insertion_errors >= 5:
                        logger.error(f"Too many insertion errors ({insertion_errors}), aborting NCA insertion")
                        break
            
            # Commit all insertions
            try:
                self.connection.commit()
                logger.info(f"Committed {len(inserted_ids)} NCA CVE records to database")
            except Error as e:
                logger.error(f"Error committing NCA CVE insertions: {e}")
                self.connection.rollback()
                cursor.close()
                return None
            
            cursor.close()
            
            # Final check - make sure we actually inserted records
            if len(inserted_ids) == 0:
                logger.warning("No NCA CVE records were inserted")
                # Return empty list instead of None to indicate successful operation with no data
                return []
                
            logger.info(f"Successfully inserted {len(inserted_ids)} NCA CVE records with {insertion_errors} errors")
            return inserted_ids[0] if single_record else inserted_ids
            
        except Error as e:
            logger.error(f"Database error during NCA CVE insertion: {e}")
            logger.error(traceback.format_exc())
            if self.connection:
                self.connection.rollback()
            return None
        except Exception as e:
            logger.error(f"Unexpected error during NCA CVE insertion: {e}")
            logger.error(traceback.format_exc())
            if self.connection:
                self.connection.rollback()
            return None

    def insert_github_cve(self, cve_data):
        """
        Empty the github_cve table and insert new CVE data
        
        Args:
            cve_data (dict or list): Single CVE dictionary or list of CVE dictionaries
                Each dictionary should contain CVE data with keys:
                - ID (str): CVE identifier
                - lastModified (datetime): Last modification date
                - baseScore (float): CVSS base score
                - description (str): CVE description
                - vectorString (str): CVSS vector string
                - clients (str): Affected clients
                - products (str): Affected products
                - version (str): Version information
                - metricVersion (str): Metric version
                - url_references (str): Reference URLs
                - last_fetch (datetime): When data was fetched (optional, defaults to now)
                
        Returns:
            int or list: Inserted record ID(s) if successful, None if failed
        """
        try:
            if not self.connection or not self.connection.is_connected():
                logger.error("No active database connection")
                return None
            
            cursor = self.connection.cursor()
            
            # Step 1: Empty the github_cve table
            logger.info("Emptying github_cve table...")
            cursor.execute("DELETE FROM github_cve")
            logger.info("github_cve table emptied successfully")
            
            # Handle both single dict and list of dicts
            if isinstance(cve_data, dict):
                cve_list = [cve_data]
                single_record = True
            else:
                cve_list = cve_data
                single_record = False
            
            inserted_ids = []
            
            # Step 2: Insert new data
            for cve in cve_list:
                # Set default last_fetch if not provided
                if 'last_fetch' not in cve or cve['last_fetch'] is None:
                    cve['last_fetch'] = datetime.now()
                
                insert_query = """
                    INSERT INTO github_cve (
                        ID, lastModified, baseScore, description, vectorString,
                        clients, products, version, metricVersion, url_references, last_fetch
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON DUPLICATE KEY UPDATE
                        lastModified = VALUES(lastModified),
                        baseScore = VALUES(baseScore),
                        description = VALUES(description),
                        vectorString = VALUES(vectorString),
                        clients = VALUES(clients),
                        products = VALUES(products),
                        version = VALUES(version),
                        metricVersion = VALUES(metricVersion),
                        url_references = VALUES(url_references),
                        last_fetch = VALUES(last_fetch)
                """
                
                values = (
                    cve.get('ID'),
                    cve.get('lastModified'),
                    cve.get('baseScore'),
                    cve.get('description'),
                    cve.get('vectorString'),
                    cve.get('clients'),
                    cve.get('products'),
                    cve.get('version'),
                    cve.get('metricVersion'),
                    cve.get('url_references'),
                    cve.get('last_fetch')
                )
                
                cursor.execute(insert_query, values)
                record_id = cursor.lastrowid
                inserted_ids.append(record_id)
                
                logger.info(f"Successfully inserted/updated GitHub CVE record with ID: {record_id}, CVE: {cve.get('ID')}")
            
            self.connection.commit()
            cursor.close()
            
            logger.info(f"Successfully inserted/updated {len(inserted_ids)} GitHub CVE records")
            return inserted_ids[0] if single_record else inserted_ids
            
        except Error as e:
            logger.error(f"Error inserting GitHub CVE data: {e}")
            if self.connection:
                self.connection.rollback()
            return None
        except Exception as e:
            logger.error(f"Unexpected error inserting GitHub CVE data: {e}")
            if self.connection:
                self.connection.rollback()
            return None

    def insert_certfr_cve(self, cve_data):
        """
        Empty the certfr_cve table and insert new CVE data
        
        Args:
            cve_data (dict or list): Single CVE dictionary or list of CVE dictionaries
                Each dictionary should contain CVE data with keys:
                - title (str): Alert title
                - publish_date (datetime): Publication date
                - resume (str): Alert resume/summary
                - cve_ids (str): CVE identifiers (semicolon-separated)
                - affected_systems (str): Affected systems
                - vendors (str): Affected vendors
                - products (str): Affected products
                - base_score (float): CVSS base score
                - last_fetch (datetime): When data was fetched (optional, defaults to now)
                
        Returns:
            int or list: Inserted record ID(s) if successful, None if failed
        """
        try:
            if not self.connection or not self.connection.is_connected():
                logger.error("No active database connection")
                return None
            
            cursor = self.connection.cursor()
            
            # Step 1: Empty the certfr_cve table
            logger.info("Emptying certfr_cve table...")
            cursor.execute("DELETE FROM certfr_cve")
            logger.info("certfr_cve table emptied successfully")
            
            # Handle both single dict and list of dicts
            if isinstance(cve_data, dict):
                cve_list = [cve_data]
                single_record = True
            else:
                cve_list = cve_data
                single_record = False
            
            inserted_ids = []
            
            # Step 2: Insert new data
            for cve in cve_list:
                # Set default last_fetch if not provided
                if 'last_fetch' not in cve or cve['last_fetch'] is None:
                    cve['last_fetch'] = datetime.now()
                
                insert_query = """
                    INSERT INTO certfr_cve (
                        title, publish_date, resume, cve_ids, affected_systems,
                        vendors, products, base_score, last_fetch
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                """
                
                values = (
                    cve.get('title'),
                    cve.get('publish_date'),
                    cve.get('resume'),
                    cve.get('cve_ids'),
                    cve.get('affected_systems'),
                    cve.get('vendors'),
                    cve.get('products'),
                    cve.get('base_score'),
                    cve.get('last_fetch')
                )
                
                cursor.execute(insert_query, values)
                record_id = cursor.lastrowid
                inserted_ids.append(record_id)
                
                logger.info(f"Successfully inserted CERT-FR CVE record with ID: {record_id}, Title: {cve.get('title', 'N/A')[:50]}...")
            
            self.connection.commit()
            cursor.close()
            
            logger.info(f"Successfully inserted {len(inserted_ids)} CERT-FR CVE records")
            return inserted_ids[0] if single_record else inserted_ids
            
        except Error as e:
            logger.error(f"Error inserting CERT-FR CVE data: {e}")
            if self.connection:
                self.connection.rollback()
            return None
        except Exception as e:
            logger.error(f"Unexpected error inserting CERT-FR CVE data: {e}")
            if self.connection:
                self.connection.rollback()
            return None

    def setup_database(self):
        """Main method to set up the complete database"""
        logger.info("Starting database setup...")
        
        # Step 1: Connect to MySQL server
        if not self.create_connection():
            logger.error("Failed to connect to MySQL server")
            return False
        
        # Step 2: Create database
        if not self.create_database():
            logger.error("Failed to create database")
            return False
        
        # Step 3: Create tables
        if not self.create_tables():
            logger.error("Failed to create tables")
            return False
        
        # Step 4: Verify tables
        if not self.verify_tables():
            logger.error("Table verification failed")
            return False
        
        logger.info("Database setup completed successfully!")
        return True

    def test_insert_data(self):
        """Insert sample data into each table for testing purposes"""
        logger.info("Starting data insertion test...")

        # Sample data for nist_cve
        nist_data = {
            'cve_id': 'CVE-2023-12345',
            'description': 'A test vulnerability.',
            'published_date': '2023-01-01',
            'last_modified': datetime.now(),
            'base_score': 7.5,
            'vector_string': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
            'vendors': 'TestVendor',
            'products': 'TestProduct',
            'references': 'http://example.com/test',
            'severity': 'HIGH',
        }
        self.insert_nist_cve(nist_data)

        # Sample data for esante_cve
        esante_data = {
            'cve_id': 'CVE-2023-23456',
            'title': 'eSante Test CVE',
            'date': datetime.now(),
            'cvss': 8.0,
            'cve_details_description': 'Description for eSante CVE.',
            'cve_details_vector_string': 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H',
            'cve_details_vendors': 'eSanteVendor',
            'cve_details_products': 'eSanteProduct',
            'exploited': 'Yes',
            'patched': 'No',
            'bypassed': 'No',
            'cve_details_references': 'http://esante.example.com',
            'cve_details_base_score': 8.0,
            'cve_details_severity': 'HIGH',
        }
        self.insert_esante_cve(esante_data)

        # Sample data for cisco_cve
        cisco_data = {
            'cve': 'CVE-2023-34567',
            'advisory': 'cisco-sa-test',
            'last_updated': datetime.now(),
            'cve_details_base_score': 9.8,
            'cve_details_description': 'Cisco test description.',
            'cve_details_vector_string': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
            'cve_details_vendors': 'Cisco',
            'cve_details_products': 'CiscoProduct',
            'level': 'Critical',
            'version': '1.0',
            'cve_details_references': 'http://cisco.com/test',
            'cve_details_severity': 'CRITICAL',
        }
        self.insert_cisco_cve(cisco_data)

        # Sample data for nca_cve
        nca_data = {
            'CVE': 'CVE-2023-45678',
            'title': 'NCA Test Alert',
            'date': '2023-03-01',
            'severity': 'High',
            'url': 'http://nca.example.com',
            'description': 'NCA test description.',
            'best_practice_urls': 'http://nca.example.com/bp',
            'related_cves': 'CVE-2023-45677',
        }
        self.insert_nca_cve(nca_data)

        # Sample data for github_cve
        github_data = {
            'ID': 'CVE-2023-56789',
            'lastModified': datetime.now(),
            'baseScore': 5.3,
            'description': 'GitHub test description.',
            'vectorString': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
            'clients': 'TestClient',
            'products': 'TestRepo',
            'version': 'v1.2.3',
            'metricVersion': '3.1',
            'url_references': 'http://github.com/test',
        }
        self.insert_github_cve(github_data)

        # Sample data for certfr_cve
        certfr_data = {
            'title': 'CERT-FR Test Alert',
            'publish_date': datetime.now(),
            'resume': 'CERT-FR test summary.',
            'cve_ids': 'CVE-2023-67890',
            'affected_systems': 'TestOS',
            'vendors': 'CERTFRVendor',
            'products': 'CERTFRProduct',
            'base_score': 6.5,
        }
        self.insert_certfr_cve(certfr_data)

        logger.info("Data insertion test finished.")

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Database setup and test script.')
    parser.add_argument('--test_insert', action='store_true', help='Run the data insertion test.')
    args = parser.parse_args()

    db_setup = DatabaseSetup(host='localhost', user='root', password='', port=3306)
    
    if args.test_insert:
        # Connect to the database before running the test
        if db_setup.create_connection(database=db_setup.database_name):
            db_setup.test_insert_data()
        else:
            logger.error("Could not connect to the database to run the insertion test.")
    else:
        # Run the full database setup process
        db_setup.setup_database()
