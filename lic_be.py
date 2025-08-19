#!/usr/bin/env python3

import psutil
import socket
import time
import psycopg2
from psycopg2.extensions import ISOLATION_LEVEL_AUTOCOMMIT
import os
import logging
from logging.handlers import RotatingFileHandler
import subprocess
from pathlib import Path

# ===========================
# Configuration
# ===========================
DB_HOST = "192.168.2.111"
DB_PORT = "5432"
DB_NAME = "demo"
DB_USER = "postgres"
DB_PASSWORD = "Welcom@123"

INTERVAL = 900  # 15 minutes

# Log file path
LOG_FILE = "/home/eswar/demo/logs/system_monitor.log"

# Keywords to search for license-related software
LICENSE_KEYWORDS = ['innovous', 'zenus', 'voltas']  # Add more if needed

# Directories to scan for license files or installations
SEARCH_DIRS = ['/opt', '/usr/local', '/etc', '/home']

# ===========================
# Ensure Log Directory Exists & Setup Logging
# ===========================
log_dir = os.path.dirname(LOG_FILE)
os.makedirs(log_dir, exist_ok=True)

handler = RotatingFileHandler(LOG_FILE, maxBytes=5 * 1024 * 1024, backupCount=3)
handler.setFormatter(logging.Formatter('%(asctime)s [%(levelname)s] %(message)s'))

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[
        handler,
        logging.StreamHandler()
    ]
)


# ===========================
# Get Server's Primary IP Address
# ===========================
def get_primary_ip():
    """Get the primary IP address of the server (usually from default route)"""
    try:
        # Connect to external IP (doesn't send data) to find local IP
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))  # Google DNS, safe
            ip = s.getsockname()[0]
        return ip
    except Exception as e:
        logging.warning(f"Could not get IP via socket: {e}")
    
    # Fallback: Check all interfaces
    for interface, addrs in psutil.net_if_addrs().items():
        for addr in addrs:
            if addr.family == socket.AF_INET and not addr.address.startswith("127."):
                return addr.address
    return "127.0.0.1"  # Last resort


# ===========================
# Collect System Details
# ===========================
def get_system_details():
    try:
        # === CHANGE: Use IP instead of hostname ===
        ip_address = get_primary_ip()
        hostname = socket.gethostname()  # Still keep for logging

        # CPU
        cpu_cores = psutil.cpu_count(logical=False)
        cpu_threads = psutil.cpu_count(logical=True)
        cpu_freq = psutil.cpu_freq().current if psutil.cpu_freq() else 0.0
        cpu_usage = psutil.cpu_percent(interval=1)

        # Memory
        memory = psutil.virtual_memory()
        memory_total = round(memory.total / (1024 ** 3), 2)
        memory_used = round(memory.used / (1024 ** 3), 2)
        memory_free = round(memory.available / (1024 ** 3), 2)
        memory_percent = memory.percent

        # Disk
        disk = psutil.disk_usage('/')
        disk_total = round(disk.total / (1024 ** 3), 2)
        disk_used = round(disk.used / (1024 ** 3), 2)
        disk_free = round(disk.free / (1024 ** 3), 2)
        disk_percent = disk.percent

        # Network
        net = psutil.net_io_counters()
        bytes_sent = round(net.bytes_sent / (1024 ** 3), 2)
        bytes_recv = round(net.bytes_recv / (1024 ** 3), 2)

        # Load average
        try:
            load_1, load_5, load_15 = os.getloadavg()
            load_1 = round(load_1, 2)
            load_5 = round(load_5, 2)
            load_15 = round(load_15, 2)
        except Exception as e:
            logging.warning(f"Could not get load average: {e}")
            load_1 = load_5 = load_15 = None

        # Uptime
        uptime_seconds = int(time.time() - psutil.boot_time())

        # Running processes
        processes = len(psutil.pids())

        # Get license info
        license_info = get_license_info()

        return {
            'ip_address': ip_address,           # ? Now using IP
            'hostname': hostname,               # Still logged for reference
            'cpu_cores': cpu_cores,
            'cpu_threads': cpu_threads,
            'cpu_frequency_mhz': cpu_freq,
            'cpu_usage_percent': cpu_usage,
            'memory_total_gb': memory_total,
            'memory_used_gb': memory_used,
            'memory_free_gb': memory_free,
            'memory_usage_percent': memory_percent,
            'disk_total_gb': disk_total,
            'disk_used_gb': disk_used,
            'disk_free_gb': disk_free,
            'disk_usage_percent': disk_percent,
            'network_bytes_sent_gb': bytes_sent,
            'network_bytes_recv_gb': bytes_recv,
            'load_1min': load_1,
            'load_5min': load_5,
            'load_15min': load_15,
            'uptime_seconds': uptime_seconds,
            'running_processes': processes,
            'license_info': license_info,
            'timestamp': time.strftime('%Y-%m-%d %H:%M:%S')
        }
    except Exception as e:
        logging.error(f"Failed to collect system details: {e}")
        return None


# ===========================
# Detect License-Related Software
# ===========================
def get_license_info():
    """
    Searches for traces of license-managed software like 'innovous', 'zenus', 'voltas'.
    Checks:
      - Running processes
      - Installed paths (/opt, /usr/local, etc.)
      - License files (.lic, .dat, lservrc)
    Returns comma-separated string of matched keywords.
    """
    found_licenses = set()

    # 1. Check running processes
    for proc in psutil.process_iter(['name', 'cmdline']):
        try:
            name = proc.name().lower()
            cmdline = ' '.join(proc.cmdline()).lower() if proc.cmdline() else ''
            full_text = name + ' ' + cmdline

            for keyword in LICENSE_KEYWORDS:
                if keyword.lower() in full_text:
                    found_licenses.add(keyword)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    # 2. Check common directories for matching folders/files
    for base_dir in SEARCH_DIRS:
        if not Path(base_dir).exists():
            continue
        try:
            for item in Path(base_dir).rglob('*'):
                if item.is_file() or item.is_dir():
                    name = str(item).lower()
                    for keyword in LICENSE_KEYWORDS:
                        if keyword.lower() in name:
                            found_licenses.add(keyword)
                            break
                    if item.is_file() and ('lic' in item.suffix or 'license' in item.name.lower()):
                        try:
                            with open(item, 'r', errors='ignore') as f:
                                content = f.read(2048).lower()
                                for keyword in LICENSE_KEYWORDS:
                                    if keyword.lower() in content:
                                        found_licenses.add(keyword)
                        except:
                            pass
        except Exception as e:
            logging.debug(f"Error scanning {base_dir}: {e}")

    # 3. Check for running services
    try:
        result = subprocess.run(['systemctl', 'list-units', '--type=service', '--all'],
                                capture_output=True, text=True, timeout=10)
        for line in result.stdout.splitlines():
            line = line.lower()
            for keyword in LICENSE_KEYWORDS:
                if keyword.lower() in line:
                    found_licenses.add(keyword)
    except Exception as e:
        logging.warning(f"Could not check systemctl services: {e}")

    # 4. Check environment variables
    env_vars = ['LM_LICENSE_FILE', 'LICENSETOKEN', 'LICENSE_SERVER']
    for var in env_vars:
        val = os.getenv(var, '').lower()
        for keyword in LICENSE_KEYWORDS:
            if keyword.lower() in val:
                found_licenses.add(keyword)

    return ', '.join(sorted(found_licenses)) if found_licenses else 'None'


# ===========================
# Create Table if Not Exists (using IP as table name)
# ===========================
def create_table_if_not_exists(ip_address):
    conn = None
    try:
        conn = psycopg2.connect(
            host=DB_HOST,
            port=DB_PORT,
            database=DB_NAME,
            user=DB_USER,
            password=DB_PASSWORD
        )
        conn.set_isolation_level(ISOLATION_LEVEL_AUTOCOMMIT)
        cursor = conn.cursor()

        # Replace dots with underscores to make valid identifier
        table_name = ip_address.replace('.', '_')
        # Ensure it's within 63 characters
        table_name = table_name[:63]
        # Quote to preserve exact name
        table_name_quoted = f'"{table_name}"'

        create_table_sql = f'''
        CREATE TABLE IF NOT EXISTS {table_name_quoted} (
            id SERIAL PRIMARY KEY,
            entry_type TEXT UNIQUE NOT NULL DEFAULT 'current',
            timestamp TIMESTAMP NOT NULL,
            cpu_cores INTEGER,
            cpu_threads INTEGER,
            cpu_frequency_mhz DOUBLE PRECISION,
            cpu_usage_percent DOUBLE PRECISION,
            memory_total_gb DOUBLE PRECISION,
            memory_used_gb DOUBLE PRECISION,
            memory_free_gb DOUBLE PRECISION,
            memory_usage_percent DOUBLE PRECISION,
            disk_total_gb DOUBLE PRECISION,
            disk_used_gb DOUBLE PRECISION,
            disk_free_gb DOUBLE PRECISION,
            disk_usage_percent DOUBLE PRECISION,
            network_bytes_sent_gb DOUBLE PRECISION,
            network_bytes_recv_gb DOUBLE PRECISION,
            load_1min DOUBLE PRECISION,
            load_5min DOUBLE PRECISION,
            load_15min DOUBLE PRECISION,
            uptime_seconds INTEGER,
            running_processes INTEGER,
            license_info TEXT
        );
        '''
        cursor.execute(create_table_sql)
        logging.info(f"? Table '{table_name}' is ready (named after IP).")
        return table_name_quoted  # Return quoted name for use in queries

    except Exception as e:
        logging.error(f"? Error creating table: {e}")
        return None
    finally:
        if conn:
            conn.close()


# ===========================
# Upsert (Insert or Update) Single Row
# ===========================
def upsert_system_data(table_name, data):
    try:
        conn = psycopg2.connect(
            host=DB_HOST,
            port=DB_PORT,
            database=DB_NAME,
            user=DB_USER,
            password=DB_PASSWORD
        )
        cursor = conn.cursor()

        upsert_sql = f'''
        INSERT INTO {table_name} (
            entry_type, timestamp,
            cpu_cores, cpu_threads, cpu_frequency_mhz, cpu_usage_percent,
            memory_total_gb, memory_used_gb, memory_free_gb, memory_usage_percent,
            disk_total_gb, disk_used_gb, disk_free_gb, disk_usage_percent,
            network_bytes_sent_gb, network_bytes_recv_gb,
            load_1min, load_5min, load_15min,
            uptime_seconds, running_processes, license_info
        ) VALUES (
            'current', %s, %s, %s, %s, %s,
            %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
            %s, %s, %s, %s, %s, %s
        )
        ON CONFLICT (entry_type)
        DO UPDATE SET
            timestamp = EXCLUDED.timestamp,
            cpu_cores = EXCLUDED.cpu_cores,
            cpu_threads = EXCLUDED.cpu_threads,
            cpu_frequency_mhz = EXCLUDED.cpu_frequency_mhz,
            cpu_usage_percent = EXCLUDED.cpu_usage_percent,
            memory_total_gb = EXCLUDED.memory_total_gb,
            memory_used_gb = EXCLUDED.memory_used_gb,
            memory_free_gb = EXCLUDED.memory_free_gb,
            memory_usage_percent = EXCLUDED.memory_usage_percent,
            disk_total_gb = EXCLUDED.disk_total_gb,
            disk_used_gb = EXCLUDED.disk_used_gb,
            disk_free_gb = EXCLUDED.disk_free_gb,
            disk_usage_percent = EXCLUDED.disk_usage_percent,
            network_bytes_sent_gb = EXCLUDED.network_bytes_sent_gb,
            network_bytes_recv_gb = EXCLUDED.network_bytes_recv_gb,
            load_1min = EXCLUDED.load_1min,
            load_5min = EXCLUDED.load_5min,
            load_15min = EXCLUDED.load_15min,
            uptime_seconds = EXCLUDED.uptime_seconds,
            running_processes = EXCLUDED.running_processes,
            license_info = EXCLUDED.license_info;
        '''

        cursor.execute(upsert_sql, (
            data['timestamp'],
            data['cpu_cores'], data['cpu_threads'], data['cpu_frequency_mhz'], data['cpu_usage_percent'],
            data['memory_total_gb'], data['memory_used_gb'], data['memory_free_gb'], data['memory_usage_percent'],
            data['disk_total_gb'], data['disk_used_gb'], data['disk_free_gb'], data['disk_usage_percent'],
            data['network_bytes_sent_gb'], data['network_bytes_recv_gb'],
            data['load_1min'], data['load_5min'], data['load_15min'],
            data['uptime_seconds'], data['running_processes'],
            data['license_info']
        ))

        conn.commit()
        logging.info(f"?? Data upserted into table '{table_name}'.")
    except Exception as e:
        logging.error(f"? Failed to upsert data: {e}")
    finally:
        if conn:
            cursor.close()
            conn.close()


# ===========================
# Main Loop: Run Every 15 Minutes
# ===========================
if __name__ == "__main__":
    logging.info("?? System monitor started. Will update single row every 15 minutes. Press Ctrl+C to stop.")

    while True:
        try:
            logging.info("?? Collecting system details...")
            system_data = get_system_details()

            if not system_data:
                logging.warning("Skipping this cycle due to data collection failure.")
            else:
                server_ip = system_data['ip_address']
                server_hostname = system_data['hostname']
                logging.info(f"?? Server IP: {server_ip} (Hostname: {server_hostname})")
                logging.info(f"?? Detected Licenses: {system_data['license_info']}")

                table_name = create_table_if_not_exists(server_ip)
                if table_name:
                    upsert_system_data(table_name, system_data)
                else:
                    logging.error("? Skipping data insert due to table creation failure.")

        except KeyboardInterrupt:
            logging.info("?? Monitor stopped by user (Ctrl+C).")
            break
        except Exception as e:
            logging.critical(f"?? Unexpected error in main loop: {e}")

        logging.info(f"? Waiting {INTERVAL//60} minutes until next update...")
        time.sleep(INTERVAL)