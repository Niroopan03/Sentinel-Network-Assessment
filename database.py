import sqlite3
import json
from pathlib import Path

DB_PATH = Path(__file__).with_name("sentinel.db")

def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

def init_db():
    with get_connection() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            target TEXT NOT NULL,
            scan_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            status TEXT NOT NULL,
            os_name TEXT DEFAULT 'Not detected',
            os_accuracy TEXT DEFAULT 'N/A',
            os_vendor TEXT DEFAULT 'Unknown',
            os_family TEXT DEFAULT 'Unknown',
            os_generation TEXT DEFAULT 'Unknown',
            scan_note TEXT DEFAULT '',
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS ports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            protocol TEXT,
            port_number INTEGER,
            state TEXT,
            service TEXT,
            product TEXT,
            version TEXT,
            risk TEXT,
            reason TEXT,
            FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE CASCADE
        )""")

def create_user(username, email, password_hash):
    with get_connection() as conn:
        conn.execute("INSERT INTO users(username,email,password_hash) VALUES(?,?,?)",
                     (username, email, password_hash))

def get_user_by_email(email):
    with get_connection() as conn:
        return conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()

def save_scan(user_id, target, status, os_info=None, scan_note=""):
    os_info = os_info or {}
    with get_connection() as conn:
        cur = conn.execute("""INSERT INTO scans
            (user_id,target,status,os_name,os_accuracy,os_vendor,os_family,os_generation,scan_note)
            VALUES(?,?,?,?,?,?,?,?,?)""",
            (user_id, target, status, os_info.get("os_name", "Not detected"),
             os_info.get("accuracy", "N/A"), os_info.get("vendor", "Unknown"),
             os_info.get("family", "Unknown"), os_info.get("generation", "Unknown"), scan_note))
        return cur.lastrowid

def save_ports(scan_id, ports):
    with get_connection() as conn:
        for p in ports:
            conn.execute("""INSERT INTO ports
                (scan_id,protocol,port_number,state,service,product,version,risk,reason)
                VALUES(?,?,?,?,?,?,?,?,?)""",
                (scan_id, p.get("protocol"), p.get("port"), p.get("state"),
                 p.get("service"), p.get("product"), p.get("version"),
                 p.get("risk"), p.get("reason")))

def get_dashboard_stats(user_id):
    with get_connection() as conn:
        scans = conn.execute("SELECT COUNT(*) FROM scans WHERE user_id=?", (user_id,)).fetchone()[0]
        open_ports = conn.execute("""SELECT COUNT(*) FROM ports p JOIN scans s ON s.id=p.scan_id
            WHERE s.user_id=? AND p.state='open'""", (user_id,)).fetchone()[0]
        high_risk = conn.execute("""SELECT COUNT(*) FROM ports p JOIN scans s ON s.id=p.scan_id
            WHERE s.user_id=? AND p.state='open' AND p.risk IN ('High','Critical')""",
            (user_id,)).fetchone()[0]
        return {"scans": scans, "open_ports": open_ports, "high_risk": high_risk}

def get_recent_scans(user_id, limit=6):
    with get_connection() as conn:
        return conn.execute("""SELECT s.*, COUNT(CASE WHEN p.state='open' THEN 1 END) AS open_ports
            FROM scans s LEFT JOIN ports p ON p.scan_id=s.id
            WHERE s.user_id=? GROUP BY s.id ORDER BY s.id DESC LIMIT ?""",
            (user_id, limit)).fetchall()

def get_scan_history(user_id):
    with get_connection() as conn:
        return conn.execute("""SELECT s.*, COUNT(CASE WHEN p.state='open' THEN 1 END) AS open_ports
            FROM scans s LEFT JOIN ports p ON p.scan_id=s.id
            WHERE s.user_id=? GROUP BY s.id ORDER BY s.id DESC""", (user_id,)).fetchall()

def get_scan(scan_id, user_id):
    with get_connection() as conn:
        return conn.execute("SELECT * FROM scans WHERE id=? AND user_id=?",
                            (scan_id, user_id)).fetchone()

def get_scan_ports(scan_id):
    with get_connection() as conn:
        return conn.execute("SELECT * FROM ports WHERE scan_id=? ORDER BY port_number",
                            (scan_id,)).fetchall()
