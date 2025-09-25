🖥️ System Monitor with License Detection

This Python script monitors system resource usage (CPU, memory, disk, network, uptime, processes) along with license-related software detection (e.g., innovous, zenus, voltas).
It stores the data in a PostgreSQL database and updates a single row every 15 minutes.

🚀 Features

Collects system details:

CPU cores, threads, frequency, and usage

Memory total, used, free, and utilization %

Disk storage usage

Network I/O (bytes sent/received)

Load average (1, 5, 15 min)

Uptime and running processes

Detects license-managed software by:

Scanning running processes

Checking installation directories

Detecting license files (.lic, .dat, etc.)

Checking systemd services

Checking environment variables (LM_LICENSE_FILE, etc.)

Saves data into PostgreSQL table (one table per server hostname)

Uses upsert logic: always updates a single row (entry_type = 'current')

Logs to both console and a rotating log file

📂 Project Structure
.
├── system_monitor.py   # Main script
├── logs/
│   └── system_monitor.log
└── README.md           # Documentation

⚙️ Configuration

Edit the database and monitoring settings in the script:

DB_HOST = "172.16.16.21"
DB_PORT = "5432"
DB_NAME = "demo"
DB_USER = "postgres"
DB_PASSWORD = "root"

INTERVAL = 900  # 15 minutes
LOG_FILE = "/home/eswar/demo/logs/system_monitor.log"

LICENSE_KEYWORDS = ['innovous', 'zenus', 'voltas']
SEARCH_DIRS = ['/opt', '/usr/local', '/etc', '/home']

🛠️ Requirements

Python 3.8+

PostgreSQL database (accessible from monitoring server)

Install dependencies:

pip install psutil psycopg2

▶️ Running the Script

Run in background (recommended):

nohup python3 system_monitor.py &


Or run normally:

python3 system_monitor.py

🗄️ Database Schema

For each server, a table named after its hostname is created (special characters replaced with _).

Example schema:

CREATE TABLE "myserver" (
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

📊 Example Log Output
2025-09-25 14:10:00 [INFO] System monitor started. Will update single row every 15 minutes.
2025-09-25 14:10:00 [INFO] Collecting system details...
2025-09-25 14:10:01 [INFO] Server Hostname: server01
2025-09-25 14:10:01 [INFO] Detected Licenses: innovous
2025-09-25 14:10:01 [INFO] Table 'server01' is ready (with license info).
2025-09-25 14:10:01 [INFO] Data upserted into 'server01'. License info: innovous
2025-09-25 14:10:01 [INFO] Waiting 15 minutes until next update...

📝 Notes

Runs indefinitely until stopped (Ctrl+C).

Log file rotates at 5 MB (keeps 3 backups).

To monitor multiple servers, deploy this script on each server.

License detection keywords can be extended in LICENSE_KEYWORDS.

📌 Future Improvements

Add email/Slack alerts for threshold breaches (CPU, memory, etc.)

Store historical records instead of only the latest snapshot

Build a dashboard (e.g., Grafana) on top of PostgreSQL for visualization
