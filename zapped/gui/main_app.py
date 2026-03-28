# zapped/gui/main_app.py

# ========== FIX IMPORTS FIRST ==========
import os
import sys
import tkinter as tk

# Get current directory and fix paths
current_dir = os.path.dirname(os.path.abspath(__file__))  # This is zapped/gui
project_root = os.path.dirname(current_dir)  # This is zapped directory
zapped_root = os.path.dirname(project_root)  # This is the project root (C:\Users\HP\PycharmProjects\zapped)

# Debug info
print(f"🔍 DEBUG - Current dir (gui): {current_dir}")
print(f"🔍 DEBUG - Project root (zapped): {project_root}")
print(f"🔍 DEBUG - Zapped root (project): {zapped_root}")

# Add to Python path in correct order
sys.path.insert(0, zapped_root)  # Project root first
sys.path.insert(0, project_root)  # zapped directory
sys.path.insert(0, current_dir)  # gui directory

# Add module directories
module_dirs = [
    os.path.join(project_root, 'detectors'),
    os.path.join(project_root, 'alerts'),
    os.path.join(project_root, 'monitors'),
    os.path.join(project_root, 'auth'),
    os.path.join(project_root, 'utils'),
]

for dir_path in module_dirs:
    if os.path.exists(dir_path) and dir_path not in sys.path:
        sys.path.insert(0, dir_path)

# Create required directories
os.makedirs('data', exist_ok=True)
os.makedirs('logs', exist_ok=True)
os.makedirs('reports', exist_ok=True)
os.makedirs('assets', exist_ok=True)

# ========== PYTHON 3.13 COMPATIBILITY CHECK ==========
PYTHON_VERSION = sys.version_info
print(f"🐍 Python {PYTHON_VERSION.major}.{PYTHON_VERSION.minor}.{PYTHON_VERSION.micro} detected")

# Test if we can import data science packages
try:
    import numpy as np

    NUMPY_AVAILABLE = True
    print(f"✅ numpy {np.__version__} loaded")
except ImportError:
    NUMPY_AVAILABLE = False
    print("⚠️ numpy not available - some ML features disabled")

try:
    import pandas as pd

    PANDAS_AVAILABLE = True
    print(f"✅ pandas {pd.__version__} loaded")
except ImportError:
    PANDAS_AVAILABLE = False
    print("⚠️ pandas not available - some features disabled")

try:
    import sklearn

    SKLEARN_AVAILABLE = True
    print(f"✅ scikit-learn {sklearn.__version__} loaded")
except ImportError:
    SKLEARN_AVAILABLE = False
    print("⚠️ scikit-learn not available - ML features disabled")

# ========== IMPORT MALWARE DETECTOR ==========
MALWARE_DETECTOR_AVAILABLE = False
ThreatDetector = None

try:
    print("🔍 Trying to import ThreatDetector...")
    # Try multiple import strategies
    try:
        from detectors.malware_detector import ThreatDetector

        MALWARE_DETECTOR_AVAILABLE = True
        print("✅ Malware detector imported successfully")
    except ImportError as e1:
        print(f"⚠️ First import attempt failed: {e1}")
        # Try alternative paths
        try:
            # Try absolute import
            malware_path = os.path.join(project_root, 'detectors', 'malware_detector.py')
            if os.path.exists(malware_path):
                import importlib.util

                spec = importlib.util.spec_from_file_location("malware_detector", malware_path)
                malware_module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(malware_module)
                ThreatDetector = malware_module.ThreatDetector
                MALWARE_DETECTOR_AVAILABLE = True
                print("✅ Malware detector loaded via absolute path")
            else:
                print(f"❌ Malware detector file not found at: {malware_path}")
        except Exception as e2:
            print(f"⚠️ All import attempts failed: {e2}")
except Exception as e:
    print(f"⚠️ Error importing malware detector: {e}")

# ========== NOW IMPORT THE REST ==========
import customtkinter as ctk
import threading
import json
import hashlib
import time
from datetime import datetime
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import psutil
import sqlite3
from collections import defaultdict
from pynput import keyboard
import re
import urllib.parse
from typing import Dict, List, Set
import traceback


class StatisticsManager:
    """Manages persistent statistics across all users"""

    def __init__(self, stats_file="data/statistics.json"):
        self.stats_file = stats_file
        self.stats = self._load_stats()

    def _load_stats(self):
        """Load statistics from file"""
        os.makedirs("data", exist_ok=True)
        if os.path.exists(self.stats_file):
            try:
                with open(self.stats_file, 'r') as f:
                    return json.load(f)
            except:
                pass
        return self._get_default_stats()

    def _get_default_stats(self):
        """Return default statistics"""
        return {
            'threat_count': 0,
            'files_created': 0,
            'files_modified': 0,
            'files_deleted': 0,
            'files_renamed': 0,
            'malware_scans_completed': 0,
            'network_alerts': 0,
            'process_alerts': 0,
            'registry_changes': 0,
            'last_updated': datetime.now().isoformat()
        }

    def save_stats(self):
        """Save statistics to file"""
        self.stats['last_updated'] = datetime.now().isoformat()
        try:
            with open(self.stats_file, 'w') as f:
                json.dump(self.stats, f, indent=2)
            return True
        except Exception as e:
            print(f"Error saving stats: {e}")
            return False

    def increment(self, key, amount=1):
        """Increment a statistic"""
        if key in self.stats:
            self.stats[key] += amount
        else:
            self.stats[key] = amount
        self.save_stats()

    def set(self, key, value):
        """Set a statistic"""
        self.stats[key] = value
        self.save_stats()

    def get_all(self):
        """Get all statistics"""
        return self.stats.copy()

    def get(self, key):
        """Get a specific statistic"""
        return self.stats.get(key, 0)


# ========== ORIGINAL HELPER CLASSES ==========
class KeyLogger:
    def __init__(self, app):
        self.app = app
        self.is_logging = False
        self.keyboard_listener = None
        self.keystrokes = []
        self.keystroke_count = 0
        self.window_activity = defaultdict(int)
        self.current_window = "Unknown"

    def start_logging(self):
        """Start keyboard monitoring"""
        try:
            self.keyboard_listener = keyboard.Listener(
                on_press=self.on_press,
                on_release=self.on_release
            )
            self.keyboard_listener.start()
            self.is_logging = True
            if hasattr(self.app, 'log_message'):
                self.app.log_message("🔑 Keylogger started - Monitoring keyboard activity")
            return True
        except Exception as e:
            if hasattr(self.app, 'log_message'):
                self.app.log_message(f"❌ Error starting keylogger: {str(e)}")
            return False

    def stop_logging(self):
        """Stop keyboard monitoring"""
        if self.keyboard_listener:
            self.keyboard_listener.stop()
        self.is_logging = False
        if hasattr(self.app, 'log_message'):
            self.app.log_message("🔑 Keylogger stopped")

    def on_press(self, key):
        """Handle key press events"""
        try:
            self.keystroke_count += 1
            timestamp = datetime.now().strftime("%H:%M:%S")

            # Format the key
            try:
                if hasattr(key, 'char') and key.char:
                    key_str = key.char
                elif hasattr(key, 'name'):
                    key_str = f"[{key.name}]"
                else:
                    key_str = str(key)
            except:
                key_str = str(key)

            # Log the keystroke
            keystroke_entry = f"[{timestamp}] {key_str}"
            self.keystrokes.append(keystroke_entry)

            # Keep only last 100 keystrokes
            if len(self.keystrokes) > 100:
                self.keystrokes = self.keystrokes[-100:]

            # Update window activity
            self.window_activity[self.current_window] += 1

            # Update stats in GUI if app is available
            if hasattr(self.app, 'update_keylogger_stats'):
                self.app.update_keylogger_stats()

        except Exception as e:
            pass  # Silent fail for keylogger

    def on_release(self, key):
        """Handle key release events"""
        pass  # Not needed for basic logging

    def get_stats(self):
        """Get keylogger statistics"""
        return {
            'total_keystrokes': self.keystroke_count,
            'recent_keystrokes': self.keystrokes[-20:] if self.keystrokes else [],
            'top_windows': dict(sorted(self.window_activity.items(), key=lambda x: x[1], reverse=True)[:5]),
            'current_window': self.current_window
        }

    def update_window_title(self, title):
        """Update the current window title"""
        if title and title != self.current_window:
            self.current_window = title[:50]  # Truncate long titles


class EnhancedThreatDetector:
    def __init__(self, app):
        self.app = app
        self.suspicious_patterns = {
            'executables': ['.exe', '.dll', '.bat', '.ps1', '.com', '.scr', '.msi', '.cmd', '.vbs', '.js'],
            'suspicious_names': ['virus', 'malware', 'trojan', 'keylogger', 'ransomware', 'backdoor', 'rootkit'],
            'double_extensions': ['.exe.exe', '.pdf.exe', '.doc.scr', '.jpg.exe'],
            'system_locations': ['system32', 'windows', 'temp', 'appdata']
        }

        # Initialize the advanced malware detector (but don't test yet)
        self.malware_detector = None

        # Don't initialize ThreatDetector here - do it lazily when needed
        self._signature_path = os.path.join('data', 'signature_db.json')
        self._detector_initialized = False

    def setup_email_scheduler(self):
        """Setup automatic email reports"""
        if hasattr(self, 'email_system') and self.email_system and self.email_system.is_enabled:

            def check_send_time():
                current_time = datetime.now().strftime("%H:%M")
                report_time = self.email_system.config.get('daily_report_time', '18:00')

                if current_time == report_time and not hasattr(self, 'report_sent_today'):
                    # Send daily report
                    report_data = {
                        'threat_count': self.threat_count,
                        'network_alerts': self.network_alerts,
                        'process_alerts': self.process_alerts,
                        'files_created': self.files_created,
                        'files_modified': self.files_modified,
                        'files_deleted': self.files_deleted,
                        'files_renamed': self.files_renamed,
                        'suspicious_connections': self.network_monitor.get_connection_stats().get('suspicious_count',
                                                                                                  0) if self.network_monitor else 0,
                        'port_scans': 0,
                        'unique_ips': self.network_monitor.get_connection_stats().get('unique_ips',
                                                                                      0) if self.network_monitor else 0,
                        'cpu_usage': self.process_monitor.get_system_stats().get('cpu_usage',
                                                                                 0) if self.process_monitor else 0,
                        'memory_usage': self.process_monitor.get_system_stats().get('memory_usage',
                                                                                    0) if self.process_monitor else 0,
                        'disk_usage': psutil.disk_usage('/').percent if psutil else 0,
                        'process_count': self.process_monitor.get_system_stats().get('process_count',
                                                                                     0) if self.process_monitor else 0
                    }

                    self.email_system.send_daily_report(report_data)
                    self.report_sent_today = True

                elif current_time != report_time:
                    # Reset flag when time changes
                    if hasattr(self, 'report_sent_today'):
                        delattr(self, 'report_sent_today')

                # Check every minute
                self.root.after(60000, check_send_time)

            check_send_time()


    def _initialize_detector(self):
        """Lazy initialization of malware detector"""
        if not self._detector_initialized and MALWARE_DETECTOR_AVAILABLE:
            try:
                if os.path.exists(self._signature_path):
                    self.malware_detector = ThreatDetector(self._signature_path)
                else:
                    self.malware_detector = ThreatDetector()

                self._detector_initialized = True
                return True
            except Exception as e:
                print(f"⚠️ Could not initialize malware detector: {e}")
                return False
        return self._detector_initialized

    def analyze_file(self, file_path):
        """Analyze file for potential threats using both simple and advanced detection"""
        threats = []
        filename = os.path.basename(file_path).lower()

        # Basic pattern detection
        for ext in self.suspicious_patterns['executables']:
            if filename.endswith(ext):
                threats.append(f"Suspicious executable: {ext}")

        for name in self.suspicious_patterns['suspicious_names']:
            if name in filename:
                threats.append(f"Suspicious filename contains: {name}")

        for pattern in self.suspicious_patterns['double_extensions']:
            if pattern in filename:
                threats.append(f"Double extension trick: {pattern}")

        # File size check
        try:
            file_size = os.path.getsize(file_path)
            if filename.endswith('.exe') and file_size < 10000:  # Less than 10KB
                threats.append(f"Unusually small executable: {file_size} bytes")
        except:
            pass

        # Advanced malware detection if available
        if self._initialize_detector() and os.path.exists(file_path):
            try:
                # Quick scan with the malware detector
                scan_result = self.malware_detector.quick_scan(file_path)

                if isinstance(scan_result, dict) and 'error' not in scan_result:
                    # Check if there are threats in the result
                    if 'detected_threats' in scan_result and len(scan_result['detected_threats']) > 0:
                        threats.append(f"Advanced detection: {len(scan_result['detected_threats'])} threats found")
                        # Add specific threats
                        for threat in scan_result['detected_threats'][:3]:  # Show first 3 threats
                            if isinstance(threat, dict):
                                threats.append(
                                    f"  - {threat.get('file', 'Unknown')}: {threat.get('threat_level', 'Unknown')}")

                        # Update stats if we found threats
                        if hasattr(self.app, 'update_stats_display'):
                            self.app.update_stats_display()  # <-- ADD THIS LINE HERE

                elif isinstance(scan_result, str):
                    # Check if threats were found in JSON string
                    if 'malicious' in scan_result.lower() or 'threat' in scan_result.lower():
                        threats.append("Advanced malware detection flagged this file")
                        if hasattr(self.app, 'update_stats_display'):
                            self.app.update_stats_display()  # <-- AND HERE

            except Exception as e:
                if hasattr(self.app, 'log_message'):
                    self.app.log_message(f"Advanced scan error for {filename}: {str(e)}")
                else:
                    print(f"Advanced scan error for {filename}: {str(e)}")

        return threats

    def scan_directory_for_malware(self, directory_path):
        """Scan entire directory for malware using advanced detection"""
        if not self._initialize_detector():
            return {"error": "Malware detector not available"}

        try:
            if hasattr(self.app, 'log_message'):
                self.app.log_message(f"🔬 Starting malware scan of: {directory_path}")
            result = self.malware_detector.deep_scan(directory_path)

            if isinstance(result, dict):
                return result
            elif isinstance(result, str):
                # Try to parse as JSON
                try:
                    return json.loads(result)
                except:
                    return {"raw_result": result}
            else:
                return {"result": str(result)}

        except Exception as e:
            if hasattr(self.app, 'log_message'):
                self.app.log_message(f"❌ Malware scan error: {str(e)}")
            return {"error": str(e)}


class BrowserHistoryTracker:
    def __init__(self, app):
        self.app = app
        self.download_sources = {}

    def scan_browser_downloads(self):
        """Scan browser history for recent downloads"""
        try:
            downloads_path = os.path.expanduser("~/Downloads")
            if os.path.exists(downloads_path):
                for file in os.listdir(downloads_path):
                    file_path = os.path.join(downloads_path, file)
                    if os.path.isfile(file_path):
                        source = self.guess_download_source(file)
                        self.download_sources[file_path] = source
        except Exception as e:
            self.app.log_message(f"Browser scan error: {str(e)}")

    def guess_download_source(self, filename):
        """Intelligently guess download source based on filename patterns"""
        filename_lower = filename.lower()

        if any(term in filename_lower for term in ['chrome', 'google']):
            return "Google Chrome Download"
        elif 'firefox' in filename_lower:
            return "Mozilla Firefox Download"
        elif 'edge' in filename_lower:
            return "Microsoft Edge Download"
        elif any(ext in filename_lower for ext in ['.pdf', '.doc', '.docx']):
            return "Document Download (Browser)"
        elif any(ext in filename_lower for ext in ['.exe', '.msi', '.dmg']):
            return "Software Download"
        elif any(term in filename_lower for term in ['install', 'setup', 'update']):
            return "Software Installer"
        elif any(term in filename_lower for term in ['image', 'photo', 'picture']):
            return "Image Download"
        else:
            return "Browser Download"


class EnhancedFileMonitor(FileSystemEventHandler):
    def __init__(self, app):
        self.app = app
        self.file_states = {}
        self.last_modified_times = {}
        self.threat_detector = EnhancedThreatDetector(app)
        self.browser_tracker = BrowserHistoryTracker(app)

    def on_created(self, event):
        """Handle file/folder creation with proper detection"""
        try:
            if self.is_temporary_file(event.src_path):
                return

            timestamp = datetime.now().strftime("%H:%M:%S")

            if event.is_directory:
                message = f"📁 [{timestamp}] Folder CREATED: {event.src_path}"
                alert = f"📁 New folder: {os.path.basename(event.src_path)}"
                self.app.files_created += 1
                # Save to persistent statistics
                self.app.stats_manager.set('files_created', self.app.files_created)
            else:
                message = f"📄 [{timestamp}] File CREATED: {event.src_path}"
                alert = f"📄 New file: {os.path.basename(event.src_path)}"
                self.app.files_created += 1
                # Save to persistent statistics
                self.app.stats_manager.set('files_created', self.app.files_created)

                # Analyze the file immediately
                self.analyze_new_file(event.src_path)

            self.app.log_message(message)
            self.app.add_alert(alert)
            self.app.update_stats()
            self.app.update_stats_display()

            if not event.is_directory and os.path.exists(event.src_path):
                self.file_states[event.src_path] = {
                    'size': os.path.getsize(event.src_path),
                    'modified': os.path.getmtime(event.src_path),
                    'created_time': time.time()
                }

        except Exception as e:
            self.app.log_message(f"Error in on_created: {str(e)}")

    def analyze_new_file(self, file_path):
        """Analyze a newly created file with advanced detection"""
        try:
            if not os.path.exists(file_path):
                return

            # Enhanced threat detection
            threats = self.threat_detector.analyze_file(file_path)
            if threats:
                for threat in threats:
                    alert = f"🚨 THREAT DETECTED: {os.path.basename(file_path)} - {threat}"
                    self.app.add_alert(alert, "threat")
                    self.app.threat_count += 1
                    # Save to persistent statistics
                    self.app.stats_manager.set('threat_count', self.app.threat_count)
                    self.app.update_stats()  # Original update
                    self.app.update_stats_display()  # Update display

            # Download tracking for files in Downloads folder
            if "download" in file_path.lower():
                download_source = self.browser_tracker.guess_download_source(os.path.basename(file_path))

                # Check if it's a suspicious file type
                threat_level = "Low"
                if file_path.lower().endswith(('.exe', '.dll', '.msi', '.bat', '.ps1')):
                    threat_level = "High"

                malware_result = "Clean"
                if threats:
                    malware_result = "Suspicious"

                self.app.download_tracker.track_download(file_path, download_source, threat_level, malware_result)
                alert = f"📥 Download detected: {os.path.basename(file_path)} | Source: {download_source} | Risk: {threat_level}"
                self.app.add_alert(alert)

                # If it's an executable, do deeper scan
                if file_path.lower().endswith(('.exe', '.dll', '.msi')):
                    self.app.schedule_malware_scan(file_path)

        except Exception as e:
            self.app.log_message(f"File analysis error: {str(e)}")

    def on_modified(self, event):
        """Handle file modifications with detailed information"""
        try:
            if event.is_directory:
                return

            if self.is_temporary_file(event.src_path):
                return

            current_time = time.time()
            file_path = event.src_path

            if file_path in self.last_modified_times:
                if current_time - self.last_modified_times[file_path] < 1:
                    return

            self.last_modified_times[file_path] = current_time

            if os.path.exists(file_path):
                current_size = os.path.getsize(file_path)
                current_modified = os.path.getmtime(file_path)

                old_state = self.file_states.get(file_path, {})
                old_size = old_state.get('size', 0)
                old_modified = old_state.get('modified', 0)

                created_time = old_state.get('created_time', 0)
                if current_time - created_time < 2:
                    return

                timestamp = datetime.now().strftime("%H:%M:%S")

                if old_size == 0:
                    return
                elif current_size != old_size:
                    size_change = current_size - old_size
                    change_type = f"size changed ({old_size} → {current_size}, Δ{size_change:+} bytes)"
                    self.app.files_modified += 1
                    # Save to persistent statistics
                    self.app.stats_manager.set('files_modified', self.app.files_modified)
                elif current_modified != old_modified:
                    change_type = "metadata modified"
                    self.app.files_modified += 1
                    # Save to persistent statistics
                    self.app.stats_manager.set('files_modified', self.app.files_modified)
                else:
                    change_type = "modified"
                    self.app.files_modified += 1
                    # Save to persistent statistics
                    self.app.stats_manager.set('files_modified', self.app.files_modified)

                message = f"📝 [{timestamp}] File MODIFIED: {file_path} | {change_type}"
                alert = f"📝 Modified: {os.path.basename(file_path)} | {change_type}"

                self.app.log_message(message)
                self.app.add_alert(alert)
                self.app.update_stats()
                self.app.update_stats_display()

                self.file_states[file_path] = {
                    'size': current_size,
                    'modified': current_modified,
                    'created_time': created_time
                }

        except Exception as e:
            self.app.log_message(f"Error in on_modified: {str(e)}")

    def on_deleted(self, event):
        """Handle file/folder deletion"""
        try:
            if self.is_temporary_file(event.src_path):
                return

            timestamp = datetime.now().strftime("%H:%M:%S")

            if event.is_directory:
                message = f"🗑️ [{timestamp}] Folder DELETED: {event.src_path}"
                alert = f"🗑️ Folder deleted: {os.path.basename(event.src_path)}"
                self.app.files_deleted += 1
                # Save to persistent statistics
                self.app.stats_manager.set('files_deleted', self.app.files_deleted)
            else:
                message = f"🗑️ [{timestamp}] File DELETED: {event.src_path}"
                alert = f"🗑️ File deleted: {os.path.basename(event.src_path)}"
                self.app.files_deleted += 1
                # Save to persistent statistics
                self.app.stats_manager.set('files_deleted', self.app.files_deleted)

                if event.src_path in self.file_states:
                    del self.file_states[event.src_path]

            self.app.log_message(message)
            self.app.add_alert(alert)
            self.app.update_stats()
            self.app.update_stats_display()

        except Exception as e:
            self.app.log_message(f"Error in on_deleted: {str(e)}")

    def on_moved(self, event):
        """Handle file/folder moves and renames"""
        try:
            if self.is_temporary_file(event.src_path) or self.is_temporary_file(event.dest_path):
                return

            timestamp = datetime.now().strftime("%H:%M:%S")

            if event.is_directory:
                message = f"📂 [{timestamp}] Folder RENAMED: {event.src_path} → {event.dest_path}"
                alert = f"📂 Folder renamed: {os.path.basename(event.src_path)} → {os.path.basename(event.dest_path)}"
                self.app.files_renamed += 1
                # Save to persistent statistics
                self.app.stats_manager.set('files_renamed', self.app.files_renamed)
            else:
                message = f"📄 [{timestamp}] File RENAMED: {event.src_path} → {event.dest_path}"
                alert = f"📄 File renamed: {os.path.basename(event.src_path)} → {os.path.basename(event.dest_path)}"
                self.app.files_renamed += 1
                # Save to persistent statistics
                self.app.stats_manager.set('files_renamed', self.app.files_renamed)

                if event.src_path in self.file_states:
                    self.file_states[event.dest_path] = self.file_states[event.src_path]
                    del self.file_states[event.src_path]

            self.app.log_message(message)
            self.app.add_alert(alert)
            self.app.update_stats()

        except Exception as e:
            self.app.log_message(f"Error in on_moved: {str(e)}")

    def is_temporary_file(self, file_path):
        """Check if file is a temporary/system file that should be ignored"""
        temp_patterns = ['~$', '.tmp', '.temp', '.crdownload', '.part']
        file_name = os.path.basename(file_path)
        return any(pattern in file_name for pattern in temp_patterns)


class DownloadTracker:
    def __init__(self, app):
        self.app = app
        self.download_history = {}
        self.setup_downloads_db()

    def setup_downloads_db(self):
        """Initialize SQLite database for download tracking"""
        try:
            os.makedirs('data', exist_ok=True)
            conn = sqlite3.connect('data/downloads.db')
            cursor = conn.cursor()
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS downloads (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    filename TEXT,
                    download_url TEXT,
                    file_path TEXT,
                    file_size INTEGER,
                    download_time TIMESTAMP,
                    file_hash TEXT,
                    threat_level TEXT,
                    malware_scan_result TEXT
                )
            ''')
            conn.commit()
            conn.close()
        except Exception as e:
            self.app.log_message(f"Database error: {str(e)}")

    def track_download(self, file_path, download_url=None, threat_level="Low", malware_result="Not scanned"):
        """Track a downloaded file and its source"""
        try:
            if os.path.exists(file_path):
                file_size = os.path.getsize(file_path)
                file_hash = self.app.generate_file_hash(file_path)
                download_time = datetime.now().isoformat()

                conn = sqlite3.connect('data/downloads.db')
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO downloads (filename, download_url, file_path, file_size, download_time, file_hash, threat_level, malware_scan_result)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ''', (os.path.basename(file_path), download_url, file_path, file_size, download_time, file_hash,
                      threat_level, malware_result))
                conn.commit()
                conn.close()

                self.download_history[file_path] = {
                    'url': download_url,
                    'time': download_time,
                    'size': file_size,
                    'hash': file_hash,
                    'threat_level': threat_level,
                    'malware_result': malware_result
                }

                return True
        except Exception as e:
            self.app.log_message(f"Download tracking error: {str(e)}")
        return False


# ========== ZAPPED MAIN APPLICATION WITH NEW THEME ==========
class ZappedApp:
    def __init__(self, current_user=None):
        # Set theme
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("dark-blue")

        self.root = ctk.CTk()
        self.root.title(f"ZAPPED Security Monitor - {current_user['username'] if current_user else 'No User'}")

        # ===== PERFECT CENTERING =====
        window_width = 1400
        window_height = 900
        screen_width = self.root.winfo_screenwidth()
        screen_height = self.root.winfo_screenheight()
        x = (screen_width - window_width) // 2
        y = (screen_height - window_height) // 2
        self.root.geometry(f'{window_width}x{window_height}+{x}+{y}')
        # =============================

        # Store current user
        self.current_user = current_user

        # Colors for dark red/white theme
        self.colors = {
            'primary': '#8B0000',
            'secondary': '#660000',
            'accent': '#B22222',
            'light': '#ffffff',
            'dark': '#1a0000',
            'gray': '#2a2a2a',
            'text': '#ffffff',
            'text_dark': '#333333',
            'success': '#28a745',
            'warning': '#ffc107',
            'danger': '#dc3545',
            'info': '#17a2b8'
        }

        # ===== STATISTICS MANAGER =====
        self.stats_manager = StatisticsManager()

        # Load saved statistics
        saved_stats = self.stats_manager.get_all()
        self.threat_count = saved_stats.get('threat_count', 0)
        self.files_created = saved_stats.get('files_created', 0)
        self.files_modified = saved_stats.get('files_modified', 0)
        self.files_deleted = saved_stats.get('files_deleted', 0)
        self.files_renamed = saved_stats.get('files_renamed', 0)
        self.malware_scans_completed = saved_stats.get('malware_scans_completed', 0)
        self.network_alerts = saved_stats.get('network_alerts', 0)
        self.process_alerts = saved_stats.get('process_alerts', 0)
        self.registry_changes = saved_stats.get('registry_changes', 0)

        # ADD DEBUG PRINT TO CONFIRM
        print(f"📊 Loaded statistics - Files Deleted: {self.files_deleted}, Threats: {self.threat_count}")
        # ============================================

        # Initialize components
        self.download_tracker = DownloadTracker(self)
        self.keylogger = KeyLogger(self)

        # Initialize malware detector
        self.threat_detector = None
        if MALWARE_DETECTOR_AVAILABLE:
            try:
                signature_path = os.path.join('data', 'signature_db.json')
                os.makedirs('data', exist_ok=True)

                if not os.path.exists(signature_path):
                    try:
                        from detectors.malware_detector import MalwareDetector
                        detector = MalwareDetector()
                        detector.save_signatures(signature_path)
                        print("✅ Created new signature database")
                    except ImportError as e:
                        print(f"⚠️ Could not create signature database: {e}")

                self.threat_detector = ThreatDetector(signature_path)
                print("✅ Malware detector initialized")

            except Exception as e:
                print(f"⚠️ Could not initialize ThreatDetector: {e}")
                self.threat_detector = None

        # NO MORE ZERO ASSIGNMENTS HERE!

        self.is_monitoring = False
        self.observer = None
        self.baseline_data = {}

        # Initialize monitors with fallbacks
        self.network_monitor = None
        self.process_monitor = None

        try:
            from monitors.network_monitor import NetworkMonitor
            self.network_monitor = NetworkMonitor(self)
            print("✅ Network monitor initialized")
        except ImportError as e:
            print(f"⚠️ Network monitor not available: {e}")
            self.network_monitor = self._create_minimal_network_monitor()

        try:
            from monitors.process_monitor import ProcessMonitor
            self.process_monitor = ProcessMonitor(self)
            print("✅ Process monitor initialized")
        except ImportError as e:
            print(f"⚠️ Process monitor not available: {e}")
            self.process_monitor = self._create_minimal_process_monitor()

        # Setup UI
        self.setup_ui()

    def _create_minimal_network_monitor(self):
        """Create a minimal NetworkMonitor when import fails"""

        class MinimalNetworkMonitor:
            def __init__(self, app):
                self.app = app
                self.is_monitoring = False
                self.suspicious_connections = []

            def start_monitoring(self):
                self.is_monitoring = True
                self.app.add_monitoring_log("🌐 Basic network monitoring started")
                return True

            def stop_monitoring(self):
                self.is_monitoring = False
                self.app.add_monitoring_log("🌐 Network monitoring stopped")

            def get_connection_stats(self):
                return {
                    'total_connections': 0,
                    'current_connections': 0,
                    'unique_ips': 0,
                    'suspicious_count': 0,
                    'recent_alerts': []
                }

        return MinimalNetworkMonitor(self)

    def _create_minimal_process_monitor(self):
        """Create a minimal ProcessMonitor when import fails"""

        class MinimalProcessMonitor:
            def __init__(self, app):
                self.app = app
                self.is_monitoring = False
                self.suspicious_processes = []

            def start_monitoring(self):
                self.is_monitoring = True
                self.app.add_monitoring_log("⚙️ Basic process monitoring started")
                return True

            def stop_monitoring(self):
                self.is_monitoring = False
                self.app.add_monitoring_log("⚙️ Process monitoring stopped")

            def get_system_stats(self):
                return {
                    'cpu_usage': 0,
                    'memory_usage': 0,
                    'memory_total': 0,
                    'memory_used': 0,
                    'disk_usage': 0,
                    'disk_total': 0,
                    'disk_used': 0,
                    'process_count': 0,
                    'suspicious_process_count': 0
                }

        return MinimalProcessMonitor(self)

    def setup_ui(self):
        """Setup the main application UI with navigation"""
        # Main container
        self.main_container = ctk.CTkFrame(self.root, fg_color=self.colors['dark'])
        self.main_container.pack(fill="both", expand=True)

        # Navigation sidebar
        self.setup_navigation()

        # Content area
        self.content_area = ctk.CTkFrame(self.main_container, fg_color="#ffffff")
        self.content_area.pack(side="right", fill="both", expand=True)

        # Create pages - IN THIS ORDER
        self.pages = {}
        self.create_home_page()  # 1st
        self.create_user_page()  # 2nd
        self.create_monitoring_page()  # 3rd
        self.create_threats_page()  # 4th
        self.create_statistics_page()
        self.create_reports_page()# 5th - ADD THIS AS LAST

        # Show home page initially
        self.show_page("home")

    def setup_navigation(self):
        """Setup navigation sidebar with role-based access"""
        nav_frame = ctk.CTkFrame(
            self.main_container,
            width=250,
            fg_color=self.colors['primary'],
            corner_radius=0
        )
        nav_frame.pack(side="left", fill="y")
        nav_frame.pack_propagate(False)

        # Logo
        logo_frame = ctk.CTkFrame(nav_frame, fg_color="transparent")
        logo_frame.pack(pady=30)

        logo_text = ctk.CTkLabel(
            logo_frame,
            text="⚡ ZAPPED",
            font=ctk.CTkFont(size=28, weight="bold", family="Arial Black"),
            text_color=self.colors['light']
        )
        logo_text.pack()

        subtitle = ctk.CTkLabel(
            logo_frame,
            text="Security Monitor",
            font=ctk.CTkFont(size=12),
            text_color="#ffcccc"
        )
        subtitle.pack()

        # User info
        if self.current_user:
            user_frame = ctk.CTkFrame(nav_frame, fg_color="transparent")
            user_frame.pack(pady=20, padx=20)

            # Different avatars based on role
            if self.current_user['role'] == "Administrator":
                avatar = "👑"
            elif self.current_user['role'] == "Security Analyst":
                avatar = "🔒"
            else:  # Monitor
                avatar = "👤"

            user_icon = ctk.CTkLabel(
                user_frame,
                text=avatar,
                font=ctk.CTkFont(size=24)
            )
            user_icon.pack()

            username = ctk.CTkLabel(
                user_frame,
                text=self.current_user['username'],
                font=ctk.CTkFont(size=14, weight="bold"),
                text_color=self.colors['light']
            )
            username.pack()

            role = ctk.CTkLabel(
                user_frame,
                text=self.current_user['role'],
                font=ctk.CTkFont(size=11),
                text_color="#ffcccc"
            )
            role.pack()

        # Navigation buttons - DIFFERENT FOR EACH ROLE
        nav_buttons_frame = ctk.CTkFrame(nav_frame, fg_color="transparent")
        nav_buttons_frame.pack(fill="x", padx=20, pady=30)

        # Define available pages based on role
        if self.current_user['role'] == "Monitor":
            # MONITOR: Only Reports and Statistics
            nav_buttons = [
                ("📊 Statistics", "statistics"),
                ("📋 Reports", "reports"),
                ("🚪 Logout", "logout")
            ]
        elif self.current_user['role'] == "Security Analyst":
            # ANALYST: Everything except User Management
            nav_buttons = [
                ("🏠 Home", "home"),
                ("🛡️ Monitoring", "monitoring"),
                ("🚨 Threats", "threats"),
                ("📊 Statistics", "statistics"),
                ("📋 Reports", "reports"),
                ("🚪 Logout", "logout")
            ]
        else:  # ADMINISTRATOR: Full access
            nav_buttons = [
                ("🏠 Home", "home"),
                ("👤 User", "user"),
                ("🛡️ Monitoring", "monitoring"),
                ("🚨 Threats", "threats"),
                ("📊 Statistics", "statistics"),
                ("📋 Reports", "reports"),
                ("🚪 Logout", "logout")
            ]

        self.nav_buttons = {}
        for text, page in nav_buttons:
            if page == "logout":
                btn = ctk.CTkButton(
                    nav_buttons_frame,
                    text=text,
                    command=self.logout,
                    fg_color="transparent",
                    hover_color=self.colors['secondary'],
                    text_color=self.colors['light'],
                    anchor="w",
                    height=45,
                    font=ctk.CTkFont(size=14)
                )
            else:
                btn = ctk.CTkButton(
                    nav_buttons_frame,
                    text=text,
                    command=lambda p=page: self.show_page(p),
                    fg_color="transparent",
                    hover_color=self.colors['secondary'],
                    text_color=self.colors['light'],
                    anchor="w",
                    height=45,
                    font=ctk.CTkFont(size=14)
                )
            btn.pack(fill="x", pady=2)
            self.nav_buttons[page] = btn

        # System status
        status_frame = ctk.CTkFrame(nav_frame, fg_color=self.colors['secondary'])
        status_frame.pack(side="bottom", fill="x", padx=10, pady=10)

        status_time = ctk.CTkLabel(
            status_frame,
            text=datetime.now().strftime("%H:%M:%S"),
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=self.colors['light']
        )
        status_time.pack()

        # Update time every second
        def update_time():
            status_time.configure(text=datetime.now().strftime("%H:%M:%S"))
            self.root.after(1000, update_time)

        update_time()

    def create_stat_card(self, parent, title, icon, value, color):
        """Create a statistic card"""
        card = ctk.CTkFrame(parent, fg_color="#ffffff", corner_radius=10, border_width=1, border_color="#e0e0e0")

        # Icon and title
        top_frame = ctk.CTkFrame(card, fg_color="transparent")
        top_frame.pack(fill="x", padx=20, pady=(20, 10))

        icon_label = ctk.CTkLabel(
            top_frame,
            text=icon,
            font=ctk.CTkFont(size=24)
        )
        icon_label.pack(side="left")

        title_label = ctk.CTkLabel(
            top_frame,
            text=title,
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#666666"
        )
        title_label.pack(side="left", padx=(10, 0))

        # Value
        value_label = ctk.CTkLabel(
            card,
            text=value,
            font=ctk.CTkFont(size=32, weight="bold"),
            text_color=color
        )
        value_label.pack(pady=(0, 20))

        return card

    def create_home_page(self):
        """Create home/dashboard page with responsive layout"""
        page = ctk.CTkFrame(self.content_area, fg_color="#ffffff")
        self.pages["home"] = page

        # Configure grid for responsive layout
        page.grid_rowconfigure(0, weight=0)  # Header fixed
        page.grid_rowconfigure(1, weight=1)  # Content expands
        page.grid_columnconfigure(0, weight=1)

        # Header (fixed height)
        header = ctk.CTkFrame(page, fg_color=self.colors['primary'], height=100)
        header.grid(row=0, column=0, sticky="ew")
        header.grid_propagate(False)

        header_content = ctk.CTkFrame(header, fg_color="transparent")
        header_content.pack(expand=True, fill="both", padx=40, pady=20)

        title = ctk.CTkLabel(
            header_content,
            text="Dashboard",
            font=ctk.CTkFont(size=32, weight="bold"),
            text_color=self.colors['light']
        )
        title.pack(anchor="w")

        subtitle = ctk.CTkLabel(
            header_content,
            text="Real-time security monitoring overview",
            font=ctk.CTkFont(size=14),
            text_color="#ffcccc"
        )
        subtitle.pack(anchor="w")

        # Main content area (scrollable if needed)
        content = ctk.CTkFrame(page, fg_color="#ffffff")
        content.grid(row=1, column=0, sticky="nsew", padx=40, pady=30)
        content.grid_columnconfigure(0, weight=1)

        # Welcome message - full width
        welcome_frame = ctk.CTkFrame(content, fg_color="#f8f9fa", corner_radius=10)
        welcome_frame.pack(fill="x", pady=(0, 30))

        username = self.current_user.get('username', 'Unknown') if self.current_user else 'Unknown'

        welcome_text = f"""
    Welcome to ZAPPED Security Monitor!

    ZAPPED monitors your local machine for suspicious changes including:
    • File modifications, new executables, unauthorized registry changes
    • Lightweight behavioral analysis to flag potential malware
    • Network activity monitoring and threat detection
    • Real-time alerts and comprehensive reporting

    System Status: {"🟢 ACTIVE" if self.is_monitoring else "🟡 STANDBY"}
    Logged in as: {username}
    Last Updated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
    """

        welcome_label = ctk.CTkLabel(
            welcome_frame,
            text=welcome_text,
            font=ctk.CTkFont(size=12),
            text_color=self.colors['text_dark'],
            justify="left"
        )
        welcome_label.pack(padx=20, pady=20, anchor="w")

        # Quick stats - responsive grid
        stats_frame = ctk.CTkFrame(content, fg_color="transparent")
        stats_frame.pack(fill="x", pady=(0, 30))

        # Configure stats grid with responsive columns
        stats_grid = ctk.CTkFrame(stats_frame, fg_color="transparent")
        stats_grid.pack(fill="x")

        # Set minimum width for each stat card
        for i in range(4):
            stats_grid.grid_columnconfigure(i, weight=1, minsize=180)

        # Stat cards
        stats = [
            ("Files Monitored", "📁", str(self.files_created + self.files_modified), self.colors['primary']),
            ("Threats Detected", "🚨", str(self.threat_count), self.colors['danger']),
            ("Network Alerts", "🌐", str(self.network_alerts), self.colors['warning']),
            ("Process Alerts", "⚙️", str(self.process_alerts), self.colors['info'])
        ]

        for i, (title, icon, value, color) in enumerate(stats):
            card = ctk.CTkFrame(stats_grid, fg_color="#ffffff", corner_radius=10,
                                border_width=1, border_color="#e0e0e0")
            card.grid(row=0, column=i, sticky="ew", padx=(0 if i == 0 else 10, 0))

            # Icon and title
            top = ctk.CTkFrame(card, fg_color="transparent")
            top.pack(fill="x", padx=15, pady=(15, 5))

            ctk.CTkLabel(top, text=icon, font=ctk.CTkFont(size=24)).pack(side="left")
            ctk.CTkLabel(top, text=title, font=ctk.CTkFont(size=12, weight="bold"),
                         text_color="#666666").pack(side="left", padx=(8, 0))

            # Value
            ctk.CTkLabel(card, text=value, font=ctk.CTkFont(size=28, weight="bold"),
                         text_color=color).pack(pady=(0, 15))

        # Quick actions - responsive
        actions_frame = ctk.CTkFrame(content, fg_color="#f8f9fa", corner_radius=10)
        actions_frame.pack(fill="both", expand=True)

        actions_title = ctk.CTkLabel(
            actions_frame,
            text="Quick Actions",
            font=ctk.CTkFont(size=20, weight="bold"),
            text_color=self.colors['primary']
        )
        actions_title.pack(anchor="w", padx=25, pady=(20, 15))

        # Action buttons grid
        actions_grid = ctk.CTkFrame(actions_frame, fg_color="transparent")
        actions_grid.pack(fill="both", expand=True, padx=25, pady=(0, 25))

        # Configure action grid for responsive buttons
        actions_grid.grid_columnconfigure(0, weight=1, minsize=200)
        actions_grid.grid_columnconfigure(1, weight=1, minsize=200)
        actions_grid.grid_rowconfigure(0, weight=1)
        actions_grid.grid_rowconfigure(1, weight=1)

        # All 4 action buttons
        actions = [
            ("View Threats", "🚨", lambda: self.show_page("threats"), self.colors['danger']),
            ("Generate Report", "📊", lambda: self.show_page("reports"), self.colors['info']),
            ("Network Demo", "🌐", self.demonstrate_network_monitoring, self.colors['warning']),
            ("Process Demo", "⚙️", self.demonstrate_process_monitoring, self.colors['primary'])
        ]

        # Place buttons in 2x2 grid
        positions = [(0, 0), (0, 1), (1, 0), (1, 1)]
        for idx, (row, col) in enumerate(positions):
            title, icon, command, color = actions[idx]
            btn = ctk.CTkButton(
                actions_grid,
                text=f"{icon} {title}",
                command=command,
                fg_color=color,
                hover_color=color,
                height=60,
                font=ctk.CTkFont(size=15, weight="bold"),
                text_color="#ffffff",
                corner_radius=8
            )
            btn.grid(row=row, column=col, padx=(0 if col == 0 else 10, 0 if col == 1 else 10),
                     pady=(0 if row == 0 else 10, 0 if row == 1 else 10), sticky="nsew")

    def create_user_page(self):
        """Create user information page with detailed user info"""
        page = ctk.CTkFrame(self.content_area, fg_color="#ffffff")
        self.pages["user"] = page

        # Header with user icon
        header = self.create_page_header(page, f"👤 User Profile - {self.current_user['username']}")

        # Content
        content = ctk.CTkFrame(page, fg_color="#ffffff")
        content.pack(fill="both", expand=True, padx=40, pady=30)

        if self.current_user:
            # User info card
            info_card = ctk.CTkFrame(content, fg_color="#f8f9fa", corner_radius=10)
            info_card.pack(fill="x", pady=(0, 20))

            # User avatar based on role
            avatar_frame = ctk.CTkFrame(info_card, fg_color="transparent")
            avatar_frame.pack(pady=(20, 10))

            role = self.current_user['role'].lower()
            if 'admin' in role:
                avatar_icon = "👑"
                role_color = self.colors['danger']
            elif 'analyst' in role or 'security' in role:
                avatar_icon = "🔒"
                role_color = self.colors['warning']
            elif 'developer' in role:
                avatar_icon = "💻"
                role_color = self.colors['info']
            else:
                avatar_icon = "👤"
                role_color = self.colors['primary']

            avatar_label = ctk.CTkLabel(
                avatar_frame,
                text=avatar_icon,
                font=ctk.CTkFont(size=48)
            )
            avatar_label.pack()

            username_label = ctk.CTkLabel(
                avatar_frame,
                text=self.current_user['username'],
                font=ctk.CTkFont(size=24, weight="bold"),
                text_color=self.colors['primary']
            )
            username_label.pack()

            role_badge = ctk.CTkLabel(
                avatar_frame,
                text=self.current_user['role'],
                font=ctk.CTkFont(size=12, weight="bold"),
                text_color="#ffffff",
                fg_color=role_color,
                corner_radius=10,
                padx=15,
                pady=5
            )
            role_badge.pack(pady=5)

            # User details grid
            details_frame = ctk.CTkFrame(info_card, fg_color="transparent")
            details_frame.pack(padx=30, pady=20)

            user_details = [
                ("👤 Username", self.current_user['username']),
                ("🏷️ Full Name", self.current_user.get('full_name', 'Not specified')),
                ("🎯 Role", self.current_user['role']),
                ("📧 Email", self.current_user.get('email', 'Not specified')),
                ("🔑 Account Type",
                 "Administrator" if 'admin' in self.current_user['role'].lower() else "Standard User"),
                ("📅 Last Login", datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
                ("🆔 User ID", f"ZAPPED-{hash(self.current_user['username']) % 10000:04d}")
            ]

            for label, value in user_details:
                row = ctk.CTkFrame(details_frame, fg_color="transparent")
                row.pack(fill="x", pady=8)

                label_widget = ctk.CTkLabel(
                    row,
                    text=label,
                    font=ctk.CTkFont(size=12, weight="bold"),
                    text_color=self.colors['primary'],
                    width=120
                )
                label_widget.pack(side="left", padx=(0, 10))

                value_widget = ctk.CTkLabel(
                    row,
                    text=value,
                    font=ctk.CTkFont(size=12),
                    text_color=self.colors['text_dark'],
                    justify="left"
                )
                value_widget.pack(side="left")

            # Permissions section based on role
            permissions_frame = ctk.CTkFrame(content, fg_color="#f8f9fa", corner_radius=10)
            permissions_frame.pack(fill="x", pady=(0, 20))

            permissions_title = ctk.CTkLabel(
                permissions_frame,
                text="🔐 User Permissions",
                font=ctk.CTkFont(size=18, weight="bold"),
                text_color=self.colors['primary']
            )
            permissions_title.pack(anchor="w", padx=20, pady=(20, 10))

            # Define permissions based on role
            if 'admin' in self.current_user['role'].lower():
                permissions = [
                    "✅ Full system access",
                    "✅ Manage all users",
                    "✅ Configure system settings",
                    "✅ View all logs and reports",
                    "✅ Run all security scans",
                    "✅ Install/update signatures",
                    "✅ Export/import configurations"
                ]
            elif 'analyst' in self.current_user['role'].lower() or 'security' in self.current_user['role'].lower():
                permissions = [
                    "✅ View security alerts",
                    "✅ Run malware scans",
                    "✅ Monitor system activity",
                    "✅ Generate reports",
                    "⚠️ Limited user management",
                    "❌ No system configuration",
                    "❌ No signature updates"
                ]
            elif 'developer' in self.current_user['role'].lower():
                permissions = [
                    "✅ View system logs",
                    "✅ Test security features",
                    "✅ Access API endpoints",
                    "⚠️ Limited monitoring",
                    "❌ No user management",
                    "❌ No system configuration",
                    "❌ No production scans"
                ]
            else:  # Monitor role
                permissions = [
                    "✅ View monitoring dashboard",
                    "✅ See basic alerts",
                    "⚠️ Limited scan access",
                    "❌ No user management",
                    "❌ No system configuration",
                    "❌ No report generation",
                    "❌ No signature access"
                ]

            for permission in permissions:
                perm_label = ctk.CTkLabel(
                    permissions_frame,
                    text=f"• {permission}",
                    font=ctk.CTkFont(size=12),
                    text_color="#666666",
                    anchor="w"
                )
                perm_label.pack(anchor="w", padx=30, pady=2)

            # Session info
            session_frame = ctk.CTkFrame(content, fg_color="#e8f4fd", corner_radius=10)
            session_frame.pack(fill="x")

            session_title = ctk.CTkLabel(
                session_frame,
                text="📱 Current Session",
                font=ctk.CTkFont(size=16, weight="bold"),
                text_color=self.colors['info']
            )
            session_title.pack(anchor="w", padx=20, pady=(15, 10))

            session_info = [
                ("🖥️ Workstation", os.environ.get('COMPUTERNAME', 'Unknown')),
                ("🌐 IP Address", "127.0.0.1 (Local)"),
                ("⏰ Login Time", datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
                ("📊 Session Duration", "Just logged in"),
                ("🔒 Session ID", f"SESS-{int(datetime.now().timestamp()) % 100000:05d}")
            ]

            for icon, info in session_info:
                info_row = ctk.CTkFrame(session_frame, fg_color="transparent")
                info_row.pack(anchor="w", padx=30, pady=3)
                ctk.CTkLabel(info_row, text=icon, font=ctk.CTkFont(size=14)).pack(side="left", padx=(0, 10))
                ctk.CTkLabel(info_row, text=info, font=ctk.CTkFont(size=11), text_color="#555555").pack(side="left")

        else:
            # No user logged in
            no_user_frame = ctk.CTkFrame(content, fg_color="#f8f9fa", corner_radius=10)
            no_user_frame.pack(fill="both", expand=True)

            ctk.CTkLabel(
                no_user_frame,
                text="🔒 No User Logged In",
                font=ctk.CTkFont(size=24, weight="bold"),
                text_color=self.colors['primary']
            ).pack(pady=50)

            ctk.CTkLabel(
                no_user_frame,
                text="Please log in to view user profile information.",
                font=ctk.CTkFont(size=14),
                text_color="#666666"
            ).pack(pady=10)

    def create_monitoring_page(self):
        """Create monitoring page with file system monitoring"""
        page = ctk.CTkFrame(self.content_area, fg_color="#ffffff")
        self.pages["monitoring"] = page

        # Header
        header = self.create_page_header(page, "🛡️ System Monitoring")

        # Content with tabs - ADD KEYLOGGER TAB
        tabview = ctk.CTkTabview(page, fg_color="#ffffff", segmented_button_fg_color=self.colors['primary'])
        tabview.pack(fill="both", expand=True, padx=20, pady=20)

        # File Monitoring tab
        tab1 = tabview.add("📁 File Monitoring")
        self.setup_file_monitoring_tab(tab1)

        # Network Monitoring tab
        tab2 = tabview.add("🌐 Network Monitoring")
        self.setup_network_monitoring_tab(tab2)

        # Process Monitoring tab
        tab3 = tabview.add("⚙️ Process Monitoring")
        self.setup_process_monitoring_tab(tab3)

        # KEYLOGGER TAB - ADD THIS
        tab4 = tabview.add("🔑 Keylogger")
        self.setup_keylogger_tab(tab4)

    def setup_file_monitoring_tab(self, parent):
        """Setup file monitoring tab"""
        # Controls
        controls_frame = ctk.CTkFrame(parent, fg_color="#f8f9fa", corner_radius=10)
        controls_frame.pack(fill="x", pady=(0, 20))

        controls_title = ctk.CTkLabel(
            controls_frame,
            text="Monitoring Controls",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color=self.colors['primary']
        )
        controls_title.pack(anchor="w", padx=20, pady=(20, 10))

        # Directory selection
        dir_frame = ctk.CTkFrame(controls_frame, fg_color="transparent")
        dir_frame.pack(fill="x", padx=20, pady=(0, 10))

        ctk.CTkLabel(
            dir_frame,
            text="Directories to Monitor:",
            font=ctk.CTkFont(weight="bold"),
            text_color=self.colors['text_dark']
        ).pack(anchor="w", pady=(0, 10))

        self.documents_var = ctk.BooleanVar(value=True)
        self.downloads_var = ctk.BooleanVar(value=True)
        self.desktop_var = ctk.BooleanVar(value=True)

        dirs_frame = ctk.CTkFrame(dir_frame, fg_color="transparent")
        dirs_frame.pack(fill="x")

        documents_cb = ctk.CTkCheckBox(dirs_frame, text="📁 Documents", variable=self.documents_var,
                                       text_color=self.colors['text_dark'])
        documents_cb.pack(side="left", padx=(0, 20))

        downloads_cb = ctk.CTkCheckBox(dirs_frame, text="📥 Downloads", variable=self.downloads_var,
                                       text_color=self.colors['text_dark'])
        downloads_cb.pack(side="left", padx=(0, 20))

        desktop_cb = ctk.CTkCheckBox(dirs_frame, text="🖥️ Desktop", variable=self.desktop_var,
                                     text_color=self.colors['text_dark'])
        desktop_cb.pack(side="left")

        # Action buttons
        buttons_frame = ctk.CTkFrame(controls_frame, fg_color="transparent")
        buttons_frame.pack(fill="x", padx=20, pady=20)

        self.baseline_btn = ctk.CTkButton(
            buttons_frame,
            text="📊 Create Baseline",
            command=self.create_baseline,
            fg_color=self.colors['info'],
            hover_color=self.colors['info'],
            height=45,
            font=ctk.CTkFont(size=12)
        )
        self.baseline_btn.pack(side="left", fill="x", expand=True, padx=(0, 10))

        self.monitor_btn = ctk.CTkButton(
            buttons_frame,
            text="🟢 Start Monitoring" if not self.is_monitoring else "🔴 Stop Monitoring",
            command=self.toggle_monitoring,
            fg_color=self.colors['success'] if not self.is_monitoring else self.colors['danger'],
            hover_color=self.colors['success'] if not self.is_monitoring else self.colors['danger'],
            height=45,
            font=ctk.CTkFont(size=12, weight="bold")
        )
        self.monitor_btn.pack(side="left", fill="x", expand=True, padx=(10, 0))

        # Logs display
        logs_frame = ctk.CTkFrame(parent, fg_color="#f8f9fa", corner_radius=10)
        logs_frame.pack(fill="both", expand=True)

        logs_title = ctk.CTkLabel(
            logs_frame,
            text="📝 File Activity Logs",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color=self.colors['primary']
        )
        logs_title.pack(anchor="w", padx=20, pady=(20, 10))

        self.monitoring_logs = ctk.CTkTextbox(logs_frame, wrap="word", font=ctk.CTkFont(family="Consolas", size=11))
        self.monitoring_logs.pack(fill="both", expand=True, padx=20, pady=(0, 20))
        self.monitoring_logs.insert("1.0", "File monitoring logs will appear here...\n")
        self.monitoring_logs.configure(state="disabled")

    def setup_network_monitoring_tab(self, parent):
        """Setup network monitoring tab"""
        # Controls
        controls_frame = ctk.CTkFrame(parent, fg_color="#f8f9fa", corner_radius=10)
        controls_frame.pack(fill="x", pady=(0, 20))

        controls_title = ctk.CTkLabel(
            controls_frame,
            text="Network Monitoring",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color=self.colors['primary']
        )
        controls_title.pack(anchor="w", padx=20, pady=(20, 10))

        # Start/Stop button
        self.network_monitor_btn = ctk.CTkButton(
            controls_frame,
            text="🌐 Start Network Monitoring",
            command=self.toggle_network_monitoring,
            fg_color=self.colors['info'],
            hover_color=self.colors['info'],
            height=45,
            font=ctk.CTkFont(size=12, weight="bold")
        )
        self.network_monitor_btn.pack(padx=20, pady=(0, 20), fill="x")

        # Stats display
        stats_frame = ctk.CTkFrame(parent, fg_color="#f8f9fa", corner_radius=10)
        stats_frame.pack(fill="both", expand=True)

        stats_title = ctk.CTkLabel(
            stats_frame,
            text="📊 Network Statistics",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color=self.colors['primary']
        )
        stats_title.pack(anchor="w", padx=20, pady=(20, 10))

        self.network_stats_text = ctk.CTkTextbox(stats_frame, wrap="word", height=200,
                                                 font=ctk.CTkFont(family="Consolas", size=11))
        self.network_stats_text.pack(fill="both", expand=True, padx=20, pady=(0, 20))
        self.update_network_stats()

    def setup_process_monitoring_tab(self, parent):
        """Setup process monitoring tab"""
        # Controls
        controls_frame = ctk.CTkFrame(parent, fg_color="#f8f9fa", corner_radius=10)
        controls_frame.pack(fill="x", pady=(0, 20))

        controls_title = ctk.CTkLabel(
            controls_frame,
            text="Process Monitoring",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color=self.colors['primary']
        )
        controls_title.pack(anchor="w", padx=20, pady=(20, 10))

        # Start/Stop button
        self.process_monitor_btn = ctk.CTkButton(
            controls_frame,
            text="⚙️ Start Process Monitoring",
            command=self.toggle_process_monitoring,
            fg_color=self.colors['warning'],
            hover_color=self.colors['warning'],
            height=45,
            font=ctk.CTkFont(size=12, weight="bold")
        )
        self.process_monitor_btn.pack(padx=20, pady=(0, 20), fill="x")

        # Stats display
        stats_frame = ctk.CTkFrame(parent, fg_color="#f8f9fa", corner_radius=10)
        stats_frame.pack(fill="both", expand=True)

        stats_title = ctk.CTkLabel(
            stats_frame,
            text="📊 Process Statistics",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color=self.colors['primary']
        )
        stats_title.pack(anchor="w", padx=20, pady=(20, 10))

        self.process_stats_text = ctk.CTkTextbox(stats_frame, wrap="word", height=200,
                                                 font=ctk.CTkFont(family="Consolas", size=11))
        self.process_stats_text.pack(fill="both", expand=True, padx=20, pady=(0, 20))
        self.update_process_stats()

    def setup_keylogger_tab(self, parent):
        """Setup keylogger monitoring tab"""
        # Controls
        controls_frame = ctk.CTkFrame(parent, fg_color="#f8f9fa", corner_radius=10)
        controls_frame.pack(fill="x", pady=(0, 20))

        controls_title = ctk.CTkLabel(
            controls_frame,
            text="Keyboard Activity Monitor",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color=self.colors['primary']
        )
        controls_title.pack(anchor="w", padx=20, pady=(20, 10))

        # Keylogger status and controls
        status_frame = ctk.CTkFrame(controls_frame, fg_color="transparent")
        status_frame.pack(fill="x", padx=20, pady=(0, 10))

        # Status indicator
        self.keylogger_status = ctk.CTkLabel(
            status_frame,
            text="🔴 Keylogger Stopped",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color=self.colors['danger']
        )
        self.keylogger_status.pack(side="left", padx=(0, 20))

        # Start/Stop button
        self.keylogger_btn = ctk.CTkButton(
            status_frame,
            text="▶ Start Keylogger",
            command=self.toggle_keylogger,
            fg_color=self.colors['success'],
            hover_color=self.colors['success'],
            height=35,
            width=150
        )
        self.keylogger_btn.pack(side="left")

        # Stats display
        stats_frame = ctk.CTkFrame(parent, fg_color="#f8f9fa", corner_radius=10)
        stats_frame.pack(fill="x", pady=(0, 20))

        stats_title = ctk.CTkLabel(
            stats_frame,
            text="📊 Keylogger Statistics",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color=self.colors['primary']
        )
        stats_title.pack(anchor="w", padx=20, pady=(20, 10))

        # Stats grid
        stats_grid = ctk.CTkFrame(stats_frame, fg_color="transparent")
        stats_grid.pack(fill="x", padx=20, pady=(0, 20))

        # Total keystrokes
        row1 = ctk.CTkFrame(stats_grid, fg_color="transparent")
        row1.pack(fill="x", pady=5)
        ctk.CTkLabel(row1, text="Total Keystrokes:", font=ctk.CTkFont(weight="bold"), width=150).pack(side="left")
        self.total_keystrokes_label = ctk.CTkLabel(row1, text="0", font=ctk.CTkFont(size=14, weight="bold"))
        self.total_keystrokes_label.pack(side="left")

        # Current window
        row2 = ctk.CTkFrame(stats_grid, fg_color="transparent")
        row2.pack(fill="x", pady=5)
        ctk.CTkLabel(row2, text="Active Window:", font=ctk.CTkFont(weight="bold"), width=150).pack(side="left")
        self.current_window_label = ctk.CTkLabel(row2, text="None", font=ctk.CTkFont(size=12))
        self.current_window_label.pack(side="left")

        # Recent keystrokes display
        log_frame = ctk.CTkFrame(parent, fg_color="#f8f9fa", corner_radius=10)
        log_frame.pack(fill="both", expand=True)

        log_title = ctk.CTkLabel(
            log_frame,
            text="📝 Recent Keystrokes (Last 50)",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color=self.colors['primary']
        )
        log_title.pack(anchor="w", padx=20, pady=(20, 10))

        # Text area for keystrokes
        self.keystroke_text = ctk.CTkTextbox(
            log_frame,
            wrap="word",
            font=ctk.CTkFont(family="Consolas", size=11),
            height=200
        )
        self.keystroke_text.pack(fill="both", expand=True, padx=20, pady=(0, 20))
        self.keystroke_text.insert("1.0", "Keylogger not started. Click 'Start Keylogger' to begin monitoring...")
        self.keystroke_text.configure(state="disabled")

        # Clear button
        clear_btn = ctk.CTkButton(
            log_frame,
            text="🗑️ Clear Log",
            command=self.clear_keylogger_log,
            fg_color=self.colors['secondary'],
            hover_color=self.colors['secondary'],
            height=35,
            width=120
        )
        clear_btn.pack(pady=(0, 20))

    def toggle_keylogger(self):
        """Toggle keylogger on/off"""
        if not self.keylogger.is_logging:
            if self.keylogger.start_logging():
                self.keylogger_btn.configure(text="⏸ Stop Keylogger", fg_color=self.colors['danger'])
                self.keylogger_status.configure(text="🟢 Keylogger Running", text_color=self.colors['success'])
                self.update_keylogger_stats()
                # Start periodic updates
                self.update_keylogger_display()
        else:
            self.keylogger.stop_logging()
            self.keylogger_btn.configure(text="▶ Start Keylogger", fg_color=self.colors['success'])
            self.keylogger_status.configure(text="🔴 Keylogger Stopped", text_color=self.colors['danger'])

    def update_keylogger_stats(self):
        """Update keylogger statistics display"""
        if hasattr(self, 'total_keystrokes_label'):
            stats = self.keylogger.get_stats()
            self.total_keystrokes_label.configure(text=str(stats['total_keystrokes']))
            self.current_window_label.configure(text=stats['current_window'])

    def update_keylogger_display(self):
        """Update keylogger display periodically"""
        if self.keylogger.is_logging:
            stats = self.keylogger.get_stats()

            # Update keystroke display
            self.keystroke_text.configure(state="normal")
            self.keystroke_text.delete("1.0", "end")

            if stats['recent_keystrokes']:
                for keystroke in stats['recent_keystrokes']:
                    self.keystroke_text.insert("end", keystroke + "\n")
            else:
                self.keystroke_text.insert("1.0", "Waiting for keystrokes...")

            self.keystroke_text.configure(state="disabled")
            self.keystroke_text.see("end")

            # Update every second
            self.root.after(1000, self.update_keylogger_display)

    def clear_keylogger_log(self):
        """Clear keylogger log"""
        self.keylogger.keystrokes = []
        self.keystroke_text.configure(state="normal")
        self.keystroke_text.delete("1.0", "end")
        self.keystroke_text.insert("1.0", "Log cleared. Waiting for new keystrokes...")
        self.keystroke_text.configure(state="disabled")
        self.add_monitoring_log("🗑️ Keylogger log cleared")

    def create_threats_page(self):
        """Create threats page with malware scanning results"""
        page = ctk.CTkFrame(self.content_area, fg_color="#ffffff")
        self.pages["threats"] = page

        # Header
        header = self.create_page_header(page, "🚨 Threat Detection")

        # Content with tabs
        tabview = ctk.CTkTabview(page, fg_color="#ffffff", segmented_button_fg_color=self.colors['danger'])
        tabview.pack(fill="both", expand=True, padx=20, pady=20)

        # Malware Scanner tab
        tab1 = tabview.add("🔬 Malware Scanner")
        self.setup_malware_scanner_tab(tab1)

        # Email Alerts tab
        tab2 = tabview.add("📧 Email Alerts")
        self.setup_email_alerts_tab(tab2)

        # Threat History tab
        tab3 = tabview.add("📋 Threat History")
        self.setup_threat_history_tab(tab3)

    def create_statistics_page(self):
        """Create statistics page with monitoring results"""
        page = ctk.CTkFrame(self.content_area, fg_color="#ffffff")
        self.pages["statistics"] = page

        # Header
        header = self.create_page_header(page, "📊 System Statistics")

        # Content with tabs
        tabview = ctk.CTkTabview(page, fg_color="#ffffff", segmented_button_fg_color=self.colors['info'])
        tabview.pack(fill="both", expand=True, padx=20, pady=20)

        # Monitoring Statistics tab
        tab1 = tabview.add("📈 Monitoring Stats")
        self.setup_monitoring_stats_tab(tab1)

        # Malware Scan Results tab
        tab2 = tabview.add("🦠 Scan Results")
        self.setup_scan_results_tab(tab2)

        # System Health tab
        tab3 = tabview.add("💻 System Health")
        self.setup_system_health_tab(tab3)

        # Start auto-refresh when page is created
        self.auto_refresh_var = ctk.BooleanVar(value=True)

    def create_reports_page(self):
        """Create reports generation page with all features - COMPACT VERSION"""
        page = ctk.CTkFrame(self.content_area, fg_color="#ffffff")
        self.pages["reports"] = page

        # Header
        header = ctk.CTkFrame(page, fg_color=self.colors['primary'], height=80)
        header.pack(fill="x")
        header.pack_propagate(False)

        header_content = ctk.CTkFrame(header, fg_color="transparent")
        header_content.pack(expand=True, fill="both", padx=40)

        ctk.CTkLabel(
            header_content,
            text="📊 Security Reports",
            font=ctk.CTkFont(size=28, weight="bold"),
            text_color=self.colors['light']
        ).pack(side="left")

        ctk.CTkLabel(
            header_content,
            text="Generate and manage security reports",
            font=ctk.CTkFont(size=14),
            text_color="#ffcccc"
        ).pack(side="left", padx=(20, 0))

        # Main content
        content = ctk.CTkFrame(page, fg_color="#ffffff")
        content.pack(fill="both", expand=True, padx=40, pady=20)

        # ===== REPORT GENERATION CARD =====
        gen_card = ctk.CTkFrame(content, fg_color="#f8f9fa", corner_radius=10)
        gen_card.pack(fill="x", pady=(0, 15))

        gen_title = ctk.CTkLabel(
            gen_card,
            text="📋 Generate New Report",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color=self.colors['primary']
        )
        gen_title.pack(anchor="w", padx=15, pady=(12, 2))

        gen_subtitle = ctk.CTkLabel(
            gen_card,
            text="Select report type and options",
            font=ctk.CTkFont(size=11),
            text_color="#666666"
        )
        gen_subtitle.pack(anchor="w", padx=15, pady=(0, 10))

        # ===== TWO-COLUMN LAYOUT =====
        columns_frame = ctk.CTkFrame(gen_card, fg_color="transparent")
        columns_frame.pack(fill="x", padx=15, pady=(0, 10))

        # Left Column - Report Types
        left_col = ctk.CTkFrame(columns_frame, fg_color="transparent")
        left_col.pack(side="left", fill="both", expand=True)

        ctk.CTkLabel(
            left_col,
            text="REPORT TYPE",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=self.colors['primary']
        ).pack(anchor="w")

        self.report_type_var = ctk.StringVar(value="summary")

        # ALL 6 REPORT TYPES in left column
        types = [
            ("summary", "📋 Summary Report"),
            ("threats", "🚨 Threat Report"),
            ("files", "📁 File Activity"),
            ("network", "🌐 Network Report"),
            ("process", "⚙️ Process Report"),
            ("keystrokes", "🔑 Keystroke Report")
        ]

        for value, text in types:
            row = ctk.CTkFrame(left_col, fg_color="transparent")
            row.pack(fill="x", pady=1)

            ctk.CTkRadioButton(
                row,
                text=text,
                variable=self.report_type_var,
                value=value,
                text_color="#333333",
                font=ctk.CTkFont(size=10)
            ).pack(side="left")

        # Right Column - Date Range and Format
        right_col = ctk.CTkFrame(columns_frame, fg_color="transparent")
        right_col.pack(side="left", fill="both", expand=True, padx=(10, 0))

        # Date Range
        ctk.CTkLabel(
            right_col,
            text="DATE RANGE",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=self.colors['primary']
        ).pack(anchor="w")

        self.report_range_var = ctk.StringVar(value="today")

        ranges = [
            ("today", "Today"),
            ("week", "Last 7 Days"),
            ("month", "Last 30 Days"),
            ("all", "All Time")
        ]

        for value, text in ranges:
            ctk.CTkRadioButton(
                right_col,
                text=text,
                variable=self.report_range_var,
                value=value,
                text_color="#333333",
                font=ctk.CTkFont(size=9)
            ).pack(anchor="w", pady=1)

        # Separator
        ctk.CTkFrame(right_col, height=1, fg_color="#e0e0e0").pack(fill="x", pady=6)

        # Export Format - ONLY TXT
        ctk.CTkLabel(
            right_col,
            text="EXPORT FORMAT",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=self.colors['primary']
        ).pack(anchor="w")

        self.report_format_var = ctk.StringVar(value="txt")

        # ONLY ONE OPTION - TXT
        ctk.CTkRadioButton(
            right_col,
            text="📄 Text (.txt)",
            variable=self.report_format_var,
            value="txt",
            text_color="#333333",
            font=ctk.CTkFont(size=10)
        ).pack(anchor="w", pady=2)

        # Generate Button - smaller
        ctk.CTkButton(
            gen_card,
            text="GENERATE REPORT",
            command=self.generate_report,
            fg_color=self.colors['primary'],
            hover_color=self.colors['secondary'],
            height=32,
            font=ctk.CTkFont(size=11, weight="bold")
        ).pack(pady=(5, 12), padx=15, fill="x")

        # ===== RECENT REPORTS SECTION =====
        recent_frame = ctk.CTkFrame(content, fg_color="#f8f9fa", corner_radius=10)
        recent_frame.pack(fill="both", expand=True, pady=(0, 0))

        recent_header = ctk.CTkFrame(recent_frame, fg_color="transparent")
        recent_header.pack(fill="x", padx=15, pady=(12, 5))

        ctk.CTkLabel(
            recent_header,
            text="📋 Recent Reports",
            font=ctk.CTkFont(size=15, weight="bold"),
            text_color=self.colors['primary']
        ).pack(side="left")

        # Reports List
        self.recent_reports_list = ctk.CTkTextbox(
            recent_frame,
            wrap="word",
            height=130,
            font=ctk.CTkFont(family="Consolas", size=10),
            fg_color="#ffffff",
            border_width=1,
            border_color="#e0e0e0"
        )
        self.recent_reports_list.pack(fill="both", expand=True, padx=15, pady=(0, 8))

        # Button Frame
        button_frame = ctk.CTkFrame(recent_frame, fg_color="transparent")
        button_frame.pack(fill="x", padx=15, pady=(0, 12))

        # Open Folder Button
        open_btn = ctk.CTkButton(
            button_frame,
            text="📂 Open Reports Folder",
            command=self.open_reports_folder,
            fg_color=self.colors['info'],
            hover_color="#138496",
            height=30,
            font=ctk.CTkFont(size=10)
        )
        open_btn.pack(side="left", padx=(0, 5), fill="x", expand=True)

        # Refresh Button
        refresh_btn = ctk.CTkButton(
            button_frame,
            text="🔄 Refresh List",
            command=self.load_recent_reports,
            fg_color=self.colors['primary'],
            hover_color=self.colors['secondary'],
            height=30,
            font=ctk.CTkFont(size=10)
        )
        refresh_btn.pack(side="left", padx=(5, 0), fill="x", expand=True)

        # Load reports
        self.load_recent_reports()

    def generate_report(self):
        """Generate security report"""
        report_type = self.report_type_var.get()
        date_range = self.report_range_var.get()
        format_type = self.report_format_var.get()  # This will always be "txt" now

        self.add_monitoring_log(f"📊 Generating {report_type} report...")

        # Create reports directory
        os.makedirs("reports", exist_ok=True)

        # Generate filename - always .txt
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"reports/{report_type}_{timestamp}.txt"  # Force .txt extension

        try:
            if report_type == "summary":
                content = self.generate_summary_report(date_range)
            elif report_type == "threats":
                content = self.generate_threat_report(date_range)
            elif report_type == "files":
                content = self.generate_file_report(date_range)
            elif report_type == "network":
                content = self.generate_network_report(date_range)
            elif report_type == "process":
                content = self.generate_process_report(date_range)
            elif report_type == "keystrokes":
                content = self.generate_keystroke_report(date_range)

            # Save report
            with open(filename, 'w', encoding='utf-8') as f:
                f.write(content)

            self.add_monitoring_log(f"✅ Report saved: {filename}")
            self.load_recent_reports()

        except Exception as e:
            self.add_monitoring_log(f"❌ Report generation failed: {e}")

    def generate_summary_report(self, date_range):
        """Generate summary report"""
        report = []
        report.append("=" * 60)
        report.append("ZAPPED SECURITY MONITOR - SUMMARY REPORT")
        report.append("=" * 60)
        report.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        report.append(f"Date Range: {date_range}")
        report.append("")

        # System Info
        report.append("SYSTEM INFORMATION")
        report.append("-" * 40)
        report.append(f"Computer: {os.environ.get('COMPUTERNAME', 'Unknown')}")
        report.append(f"User: {self.current_user['username'] if self.current_user else 'Unknown'}")
        report.append(f"Python: {sys.version}")
        report.append("")

        # Monitoring Stats
        report.append("MONITORING STATISTICS")
        report.append("-" * 40)
        report.append(f"Files Created: {self.files_created}")
        report.append(f"Files Modified: {self.files_modified}")
        report.append(f"Files Deleted: {self.files_deleted}")
        report.append(f"Files Renamed: {self.files_renamed}")
        report.append(
            f"Total File Events: {self.files_created + self.files_modified + self.files_deleted + self.files_renamed}")
        report.append("")

        # Threat Stats
        report.append("THREAT DETECTION")
        report.append("-" * 40)
        report.append(f"Total Threats: {self.threat_count}")
        report.append(f"Malware Scans: {self.malware_scans_completed}")
        report.append(f"Network Alerts: {self.network_alerts}")
        report.append(f"Process Alerts: {self.process_alerts}")
        report.append(f"Registry Changes: {getattr(self, 'registry_changes', 0)}")
        report.append("")

        # Keylogger Stats
        if self.keylogger:
            stats = self.keylogger.get_stats()
            report.append("KEYLOGGER STATISTICS")
            report.append("-" * 40)
            report.append(f"Total Keystrokes: {stats['total_keystrokes']}")
            report.append(f"Active Window: {stats['current_window']}")
            report.append("")

        return "\n".join(report)

    def generate_threat_report(self, date_range):
        """Generate detailed threat report"""
        report = []
        report.append("=" * 60)
        report.append("ZAPPED SECURITY MONITOR - THREAT REPORT")
        report.append("=" * 60)
        report.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        report.append(f"Date Range: {date_range}")
        report.append("")
        report.append(f"Total Threats Detected: {self.threat_count}")
        report.append("")

        if self.threat_count > 0:
            report.append("THREAT DETAILS")
            report.append("-" * 40)
            # Add threat details from your threat database
            report.append("Threat details would appear here...")
        else:
            report.append("No threats detected in this period.")

        return "\n".join(report)

    def generate_file_report(self, date_range):
        """Generate file activity report"""
        report = []
        report.append("=" * 60)
        report.append("ZAPPED SECURITY MONITOR - FILE ACTIVITY REPORT")
        report.append("=" * 60)
        report.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        report.append(f"Date Range: {date_range}")
        report.append("")
        report.append(f"Files Created: {self.files_created}")
        report.append(f"Files Modified: {self.files_modified}")
        report.append(f"Files Deleted: {self.files_deleted}")
        report.append(f"Files Renamed: {self.files_renamed}")

        return "\n".join(report)

    def generate_network_report(self, date_range):
        """Generate network activity report"""
        report = []
        report.append("=" * 60)
        report.append("ZAPPED SECURITY MONITOR - NETWORK REPORT")
        report.append("=" * 60)
        report.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        report.append(f"Date Range: {date_range}")
        report.append("")

        if self.network_monitor:
            stats = self.network_monitor.get_connection_stats()
            report.append(f"Total Connections: {stats.get('total_connections', 0)}")
            report.append(f"Current Connections: {stats.get('current_connections', 0)}")
            report.append(f"Unique IPs: {stats.get('unique_ips', 0)}")
            report.append(f"Suspicious Connections: {stats.get('suspicious_count', 0)}")

        return "\n".join(report)

    def generate_process_report(self, date_range):
        """Generate process activity report"""
        report = []
        report.append("=" * 60)
        report.append("ZAPPED SECURITY MONITOR - PROCESS REPORT")
        report.append("=" * 60)
        report.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        report.append(f"Date Range: {date_range}")
        report.append("")

        if self.process_monitor:
            stats = self.process_monitor.get_system_stats()
            report.append(f"CPU Usage: {stats.get('cpu_usage', 0):.1f}%")
            report.append(f"Memory Usage: {stats.get('memory_usage', 0):.1f}%")
            report.append(f"Running Processes: {stats.get('process_count', 0)}")
            report.append(f"Suspicious Processes: {stats.get('suspicious_process_count', 0)}")

        return "\n".join(report)

    def generate_keystroke_report(self, date_range):
        """Generate keystroke activity report"""
        report = []
        report.append("=" * 60)
        report.append("ZAPPED SECURITY MONITOR - KEYSTROKE REPORT")
        report.append("=" * 60)
        report.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        report.append(f"Date Range: {date_range}")
        report.append("")

        if self.keylogger:
            stats = self.keylogger.get_stats()
            report.append(f"Total Keystrokes: {stats['total_keystrokes']}")
            report.append(f"Active Window: {stats['current_window']}")
            report.append("")
            report.append("RECENT KEYSTROKES")
            report.append("-" * 40)
            for keystroke in stats['recent_keystrokes']:
                report.append(keystroke)

        return "\n".join(report)

    def load_recent_reports(self):
        """Load list of recent reports"""
        if not hasattr(self, 'recent_reports_list'):
            return

        self.recent_reports_list.configure(state="normal")
        self.recent_reports_list.delete("1.0", "end")

        # Configure text colors
        self.recent_reports_list.tag_config("filename", foreground="#000000")  # Pure black for filenames
        self.recent_reports_list.tag_config("details", foreground="#333333")  # Dark gray for details
        self.recent_reports_list.tag_config("normal", foreground="#000000")  # Pure black for normal text

        if os.path.exists("reports"):
            reports = sorted(os.listdir("reports"), reverse=True)[:10]
            if reports:
                for report in reports:
                    file_path = os.path.join("reports", report)
                    size = os.path.getsize(file_path)
                    modified = datetime.fromtimestamp(os.path.getmtime(file_path)).strftime("%Y-%m-%d %H:%M")

                    # Insert filename in black
                    self.recent_reports_list.insert("end", f"📄 {report}\n", "filename")

                    # Insert details in dark gray
                    self.recent_reports_list.insert("end", f"   Size: {size} bytes | Modified: {modified}\n\n",
                                                    "details")
            else:
                self.recent_reports_list.insert("end",
                                                "No reports generated yet.\n\nClick 'Generate Report' to create your first report!",
                                                "normal")
        else:
            self.recent_reports_list.insert("end",
                                            "Reports folder not found.\n\nGenerate a report to create the folder.",
                                            "normal")

        self.recent_reports_list.configure(state="disabled")


    def open_reports_folder(self):
        """Open the reports folder in file explorer"""
        try:
            reports_path = os.path.abspath("reports")
            if not os.path.exists(reports_path):
                os.makedirs(reports_path)
            os.startfile(reports_path)
            self.add_monitoring_log(f"📂 Opened reports folder: {reports_path}")
        except Exception as e:
            self.add_monitoring_log(f"❌ Failed to open reports folder: {e}")


    def setup_monitoring_stats_tab(self, parent):
        """Setup monitoring statistics tab with REAL data"""
        stats_frame = ctk.CTkFrame(parent, fg_color="#f8f9fa", corner_radius=10)
        stats_frame.pack(fill="both", expand=True, padx=10, pady=10)

        # Title
        title = ctk.CTkLabel(
            stats_frame,
            text="📊 Real-time Monitoring Statistics",
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color=self.colors['primary']
        )
        title.pack(pady=20)

        # Stats grid
        stats_grid = ctk.CTkFrame(stats_frame, fg_color="transparent")
        stats_grid.pack(fill="both", expand=True, padx=20, pady=10)

        # Create dictionary to store value labels for dynamic updating
        self.stats_labels = {}

        # ===== FILE MONITORING STATS =====
        file_stats_frame = ctk.CTkFrame(stats_grid, fg_color="#ffffff", corner_radius=10, border_width=1,
                                        border_color="#e0e0e0")
        file_stats_frame.pack(fill="x", pady=10)

        file_title = ctk.CTkLabel(
            file_stats_frame,
            text="📁 File System Monitoring",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color=self.colors['primary']
        )
        file_title.pack(pady=(15, 10))

        file_stats = [
            ("Files Created", "files_created", "+", self.colors['success']),
            ("Files Modified", "files_modified", "↻", self.colors['warning']),
            ("Files Deleted", "files_deleted", "−", self.colors['danger']),
            ("Files Renamed", "files_renamed", "✎", self.colors['info']),
            ("Total File Events", "total_events", "📊", self.colors['primary'])
        ]

        for label, attr, icon, color in file_stats:
            row = ctk.CTkFrame(file_stats_frame, fg_color="transparent")
            row.pack(fill="x", padx=20, pady=5)

            # Icon
            ctk.CTkLabel(row, text=icon, font=ctk.CTkFont(size=14), text_color=color, width=30).pack(side="left")

            # Label
            ctk.CTkLabel(row, text=label + ":", font=ctk.CTkFont(weight="bold"), text_color="#666666", width=150).pack(
                side="left")

            # Value - create dynamic label
            value_label = ctk.CTkLabel(row, text="0", font=ctk.CTkFont(size=14, weight="bold"), text_color=color)
            value_label.pack(side="left")

            # Store for later updates
            self.stats_labels[attr] = value_label

        # ===== THREAT DETECTION STATS =====
        threat_stats_frame = ctk.CTkFrame(stats_grid, fg_color="#ffffff", corner_radius=10, border_width=1,
                                          border_color="#e0e0e0")
        threat_stats_frame.pack(fill="x", pady=10)

        threat_title = ctk.CTkLabel(
            threat_stats_frame,
            text="🚨 Threat Detection",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color=self.colors['danger']
        )
        threat_title.pack(pady=(15, 10))

        threat_stats = [
            ("Total Threats", "threat_count", "⚠️", self.colors['danger']),
            ("Malware Scans", "malware_scans_completed", "🔬", self.colors['warning']),
            ("Network Alerts", "network_alerts", "🌐", self.colors['warning']),
            ("Process Alerts", "process_alerts", "⚙️", self.colors['info']),
            ("Registry Changes", "registry_changes", "📝", self.colors['primary'])
        ]

        for label, attr, icon, color in threat_stats:
            row = ctk.CTkFrame(threat_stats_frame, fg_color="transparent")
            row.pack(fill="x", padx=20, pady=5)

            # Icon
            ctk.CTkLabel(row, text=icon, font=ctk.CTkFont(size=14), text_color=color, width=30).pack(side="left")

            # Label
            ctk.CTkLabel(row, text=label + ":", font=ctk.CTkFont(weight="bold"), text_color="#666666", width=150).pack(
                side="left")

            # Value - create dynamic label
            value_label = ctk.CTkLabel(row, text="0", font=ctk.CTkFont(size=14, weight="bold"), text_color=color)
            value_label.pack(side="left")

            # Store for later updates
            self.stats_labels[attr] = value_label

        # ===== NETWORK STATS =====
        network_frame = ctk.CTkFrame(stats_grid, fg_color="#ffffff", corner_radius=10, border_width=1,
                                     border_color="#e0e0e0")
        network_frame.pack(fill="x", pady=10)

        network_title = ctk.CTkLabel(
            network_frame,
            text="🌐 Network Activity",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color=self.colors['info']
        )
        network_title.pack(pady=(15, 10))

        network_stats = [
            ("Total Connections", "network_total", "🔌", self.colors['info']),
            ("Current Connections", "network_current", "⚡", self.colors['warning']),
            ("Unique IPs", "network_ips", "🌍", self.colors['primary']),
            ("Suspicious", "network_suspicious", "🚫", self.colors['danger'])
        ]

        for label, attr, icon, color in network_stats:
            row = ctk.CTkFrame(network_frame, fg_color="transparent")
            row.pack(fill="x", padx=20, pady=5)
            ctk.CTkLabel(row, text=icon, font=ctk.CTkFont(size=14), text_color=color, width=30).pack(side="left")
            ctk.CTkLabel(row, text=label + ":", font=ctk.CTkFont(weight="bold"), text_color="#666666", width=150).pack(
                side="left")

            value_label = ctk.CTkLabel(row, text="0", font=ctk.CTkFont(size=14, weight="bold"), text_color=color)
            value_label.pack(side="left")
            self.stats_labels[attr] = value_label

        # ===== PROCESS STATS =====
        process_frame = ctk.CTkFrame(stats_grid, fg_color="#ffffff", corner_radius=10, border_width=1,
                                     border_color="#e0e0e0")
        process_frame.pack(fill="x", pady=10)

        process_title = ctk.CTkLabel(
            process_frame,
            text="⚙️ Process Activity",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color=self.colors['warning']
        )
        process_title.pack(pady=(15, 10))

        process_stats = [
            ("CPU Usage", "cpu_usage", "💻", self.colors['info']),
            ("Memory Usage", "memory_usage", "📀", self.colors['warning']),
            ("Running Processes", "process_count", "📊", self.colors['primary']),
            ("Suspicious", "process_suspicious", "⚠️", self.colors['danger'])
        ]

        for label, attr, icon, color in process_stats:
            row = ctk.CTkFrame(process_frame, fg_color="transparent")
            row.pack(fill="x", padx=20, pady=5)
            ctk.CTkLabel(row, text=icon, font=ctk.CTkFont(size=14), text_color=color, width=30).pack(side="left")
            ctk.CTkLabel(row, text=label + ":", font=ctk.CTkFont(weight="bold"), text_color="#666666", width=150).pack(
                side="left")

            value_label = ctk.CTkLabel(row, text="0", font=ctk.CTkFont(size=14, weight="bold"), text_color=color)
            value_label.pack(side="left")
            self.stats_labels[attr] = value_label

        # Button frame
        button_frame = ctk.CTkFrame(stats_frame, fg_color="transparent")
        button_frame.pack(fill="x", pady=20)

        # Manual refresh button
        refresh_btn = ctk.CTkButton(
            button_frame,
            text="🔄 Refresh Now",
            command=self.update_stats_display,
            fg_color=self.colors['info'],
            hover_color=self.colors['info'],
            height=40,
            width=150
        )
        refresh_btn.pack(side="left", padx=(0, 10))

        # Auto-refresh toggle
        self.auto_refresh_var = ctk.BooleanVar(value=True)
        auto_refresh_cb = ctk.CTkCheckBox(
            button_frame,
            text="Auto-refresh (3s)",
            variable=self.auto_refresh_var,
            command=self.toggle_auto_refresh,
            text_color=self.colors['text_dark']
        )
        auto_refresh_cb.pack(side="left", padx=10)

        # Initial update
        self.update_stats_display()

    def setup_scan_results_tab(self, parent):
        """Setup malware scan results tab"""
        results_frame = ctk.CTkFrame(parent, fg_color="#f8f9fa", corner_radius=10)
        results_frame.pack(fill="both", expand=True, padx=10, pady=10)

        # Title
        title = ctk.CTkLabel(
            results_frame,
            text="🦠 Malware Scan History",
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color=self.colors['danger']
        )
        title.pack(pady=20)

        # Recent scans
        scans_frame = ctk.CTkFrame(results_frame, fg_color="#ffffff", corner_radius=10, border_width=1,
                                   border_color="#e0e0e0")
        scans_frame.pack(fill="both", expand=True, padx=20, pady=10)

        scans_title = ctk.CTkLabel(
            scans_frame,
            text="Recent Scan Results",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color=self.colors['primary']
        )
        scans_title.pack(pady=(10, 15))

        # This would show actual scan results from database
        # For now, show placeholder
        placeholder = ctk.CTkLabel(
            scans_frame,
            text="Scan results will appear here after malware scans are performed.\n\nGo to 'Threats → Malware Scanner' to run scans.",
            font=ctk.CTkFont(size=12),
            text_color="#666666",
            justify="center"
        )
        placeholder.pack(expand=True)

        # Quick scan button
        scan_btn = ctk.CTkButton(
            results_frame,
            text="🔬 Run Quick Scan Now",
            command=lambda: self.show_page("threats"),
            fg_color=self.colors['warning'],
            hover_color=self.colors['warning'],
            height=40
        )
        scan_btn.pack(pady=20)

    def setup_system_health_tab(self, parent):
        """Setup system health monitoring tab"""
        health_frame = ctk.CTkFrame(parent, fg_color="#f8f9fa", corner_radius=10)
        health_frame.pack(fill="both", expand=True, padx=10, pady=10)

        # Title
        title = ctk.CTkLabel(
            health_frame,
            text="💻 System Health Monitor",
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color=self.colors['success']
        )
        title.pack(pady=20)

        # System stats
        try:
            import psutil

            # Get system stats
            cpu_percent = psutil.cpu_percent(interval=1)
            memory = psutil.virtual_memory()
            disk = psutil.disk_usage('/')

            stats = [
                ("CPU Usage", f"{cpu_percent}%", self._get_health_color(cpu_percent, 80, 90)),
                ("Memory Usage", f"{memory.percent}%", self._get_health_color(memory.percent, 80, 90)),
                ("Disk Usage", f"{disk.percent}%", self._get_health_color(disk.percent, 80, 90)),
                ("Running Processes", str(len(psutil.pids())), self.colors['info']),
                ("System Uptime", self._format_uptime(), self.colors['info'])
            ]

            for label, value, color in stats:
                row = ctk.CTkFrame(health_frame, fg_color="transparent")
                row.pack(fill="x", padx=40, pady=8)
                ctk.CTkLabel(row, text=label + ":", font=ctk.CTkFont(weight="bold"), text_color="#666666",
                             width=150).pack(side="left")
                ctk.CTkLabel(row, text=value, font=ctk.CTkFont(size=14, weight="bold"), text_color=color).pack(
                    side="left")

        except ImportError:
            ctk.CTkLabel(
                health_frame,
                text="System health monitoring requires psutil package.",
                text_color=self.colors['warning']
            ).pack(pady=50)

    def _get_health_color(self, value, warning_threshold, danger_threshold):
        """Get color based on health value"""
        if value >= danger_threshold:
            return self.colors['danger']
        elif value >= warning_threshold:
            return self.colors['warning']
        else:
            return self.colors['success']

    def _format_uptime(self):
        """Format system uptime"""
        try:
            import psutil
            import time
            uptime_seconds = time.time() - psutil.boot_time()

            days = int(uptime_seconds // 86400)
            hours = int((uptime_seconds % 86400) // 3600)
            minutes = int((uptime_seconds % 3600) // 60)

            if days > 0:
                return f"{days}d {hours}h {minutes}m"
            elif hours > 0:
                return f"{hours}h {minutes}m"
            else:
                return f"{minutes}m"
        except:
            return "Unknown"

    def update_stats_display(self):
        """Update all statistics labels with current values"""
        if not hasattr(self, 'stats_labels'):
            return

        try:
            # File stats - these are already tracked globally
            self.stats_labels['files_created'].configure(text=str(self.files_created))
            self.stats_labels['files_modified'].configure(text=str(self.files_modified))
            self.stats_labels['files_deleted'].configure(text=str(self.files_deleted))
            self.stats_labels['files_renamed'].configure(text=str(self.files_renamed))

            total_events = self.files_created + self.files_modified + self.files_deleted + self.files_renamed
            self.stats_labels['total_events'].configure(text=str(total_events))

            # Threat stats - these persist from admin actions
            self.stats_labels['threat_count'].configure(text=str(self.threat_count))
            self.stats_labels['malware_scans_completed'].configure(text=str(self.malware_scans_completed))
            self.stats_labels['network_alerts'].configure(text=str(self.network_alerts))
            self.stats_labels['process_alerts'].configure(text=str(self.process_alerts))

            registry_changes = getattr(self, 'registry_changes', 0)
            self.stats_labels['registry_changes'].configure(text=str(registry_changes))

            # Network stats - get fresh data
            if self.network_monitor:
                net_stats = self.network_monitor.get_connection_stats()
                self.stats_labels['network_total'].configure(text=str(net_stats.get('total_connections', 0)))
                self.stats_labels['network_current'].configure(text=str(net_stats.get('current_connections', 0)))
                self.stats_labels['network_ips'].configure(text=str(net_stats.get('unique_ips', 0)))
                self.stats_labels['network_suspicious'].configure(text=str(net_stats.get('suspicious_count', 0)))

            # Process stats - get fresh data
            if self.process_monitor:
                proc_stats = self.process_monitor.get_system_stats()

                cpu_usage = proc_stats.get('cpu_usage', 0)
                mem_usage = proc_stats.get('memory_usage', 0)

                self.stats_labels['cpu_usage'].configure(
                    text=f"{cpu_usage:.1f}%",
                    text_color=self._get_health_color(cpu_usage, 70, 90)
                )
                self.stats_labels['memory_usage'].configure(
                    text=f"{mem_usage:.1f}%",
                    text_color=self._get_health_color(mem_usage, 70, 90)
                )
                self.stats_labels['process_count'].configure(text=str(proc_stats.get('process_count', 0)))
                self.stats_labels['process_suspicious'].configure(
                    text=str(proc_stats.get('suspicious_process_count', 0)))

        except Exception as e:
            print(f"Error updating stats display: {e}")

    def toggle_auto_refresh(self):
        """Toggle auto-refresh on/off"""
        if self.auto_refresh_var.get():
            self.update_stats_display()  # Start the refresh cycle
            self.add_monitoring_log("🔄 Statistics auto-refresh enabled")
        else:
            self.add_monitoring_log("⏸️ Statistics auto-refresh disabled")

    def toggle_auto_refresh(self):
        """Toggle auto-refresh on/off"""
        if self.auto_refresh_var.get():
            self.update_stats_display()  # Start the refresh cycle
            self.add_monitoring_log("🔄 Statistics auto-refresh enabled")
        else:
            self.add_monitoring_log("⏸️ Statistics auto-refresh disabled")

    def track_registry_change(self):
        """Track a registry change"""
        if not hasattr(self, 'registry_changes'):
            self.registry_changes = 0
        self.registry_changes += 1

    def setup_malware_scanner_tab(self, parent):
        """Setup malware scanner tab with better display"""
        # Scanner controls
        controls_frame = ctk.CTkFrame(parent, fg_color="#f8f9fa", corner_radius=10)
        controls_frame.pack(fill="x", pady=(0, 20))

        controls_title = ctk.CTkLabel(
            controls_frame,
            text="Malware Scanner",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color=self.colors['danger']
        )
        controls_title.pack(anchor="w", padx=20, pady=(20, 10))

        # Target selection
        target_frame = ctk.CTkFrame(controls_frame, fg_color="transparent")
        target_frame.pack(fill="x", padx=20, pady=(0, 10))

        ctk.CTkLabel(
            target_frame,
            text="Scan Target:",
            font=ctk.CTkFont(weight="bold"),
            text_color=self.colors['text_dark']
        ).pack(anchor="w", pady=(0, 10))

        self.scan_target_var = ctk.StringVar(value="Downloads")

        targets_frame = ctk.CTkFrame(target_frame, fg_color="transparent")
        targets_frame.pack(fill="x")

        targets = [
            ("📥 Downloads", "Downloads"),
            ("📁 Documents", "Documents"),
            ("🖥️ Desktop", "Desktop"),
            ("📂 Custom", "Custom")
        ]

        for text, value in targets:
            radio = ctk.CTkRadioButton(
                targets_frame,
                text=text,
                variable=self.scan_target_var,
                value=value,
                text_color=self.colors['text_dark']
            )
            radio.pack(side="left", padx=(0, 20))

        self.custom_path_entry = ctk.CTkEntry(
            target_frame,
            placeholder_text="Enter custom path...",
            height=35
        )
        self.custom_path_entry.pack(pady=10, fill="x")
        self.custom_path_entry.configure(state="disabled")

        # Scan type
        scan_type_frame = ctk.CTkFrame(controls_frame, fg_color="transparent")
        scan_type_frame.pack(fill="x", padx=20, pady=(0, 10))

        ctk.CTkLabel(
            scan_type_frame,
            text="Scan Type:",
            font=ctk.CTkFont(weight="bold"),
            text_color=self.colors['text_dark']
        ).pack(anchor="w", pady=(0, 10))

        self.scan_type_var = ctk.StringVar(value="Quick")

        ctk.CTkRadioButton(
            scan_type_frame,
            text="⚡ Quick Scan",
            variable=self.scan_type_var,
            value="Quick",
            text_color=self.colors['text_dark']
        ).pack(side="left", padx=(0, 20))

        ctk.CTkRadioButton(
            scan_type_frame,
            text="🔍 Deep Scan",
            variable=self.scan_type_var,
            value="Deep",
            text_color=self.colors['text_dark']
        ).pack(side="left")

        # Scan button
        self.scan_btn = ctk.CTkButton(
            controls_frame,
            text="🔬 Start Malware Scan",
            command=self.start_malware_scan,
            fg_color=self.colors['danger'],
            hover_color=self.colors['danger'],
            height=50,
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color="#ffffff"
        )
        self.scan_btn.pack(padx=20, pady=20, fill="x")

        # Results display - MADE LARGER LIKE FILE ACTIVITY LOGS
        results_frame = ctk.CTkFrame(parent, fg_color="#f8f9fa", corner_radius=10)
        results_frame.pack(fill="both", expand=True)  # Changed to expand

        results_title = ctk.CTkLabel(
            results_frame,
            text="📋 Scan Results",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color=self.colors['danger']
        )
        results_title.pack(anchor="w", padx=20, pady=(20, 10))

        # Create a frame for the textbox with scrollbar
        text_frame = ctk.CTkFrame(results_frame, fg_color="transparent")
        text_frame.pack(fill="both", expand=True, padx=20, pady=(0, 20))

        # Create scrollbar
        text_scrollbar = ctk.CTkScrollbar(text_frame)
        text_scrollbar.pack(side="right", fill="y")

        # Create textbox - MADE LARGER
        self.scan_results_text = ctk.CTkTextbox(
            text_frame,
            wrap="word",
            font=ctk.CTkFont(family="Consolas", size=11),
            height=300,  # Increased height
            yscrollcommand=text_scrollbar.set
        )
        self.scan_results_text.pack(fill="both", expand=True, side="left")
        text_scrollbar.configure(command=self.scan_results_text.yview)

        self.scan_results_text.insert("1.0", "Scan results will appear here...\n\n")
        self.scan_results_text.insert("end", "Instructions:\n")
        self.scan_results_text.insert("end", "1. Select scan target and type\n")
        self.scan_results_text.insert("end", "2. Click 'Start Malware Scan'\n")
        self.scan_results_text.insert("end", "3. Results will appear below\n")
        self.scan_results_text.insert("end", "4. Scroll to see all results\n\n")
        self.scan_results_text.insert("end", "Ready to scan!")
        self.scan_results_text.configure(state="disabled")

        # Add clear results button
        clear_btn = ctk.CTkButton(
            results_frame,
            text="🗑️ Clear Results",
            command=self.clear_scan_results,
            fg_color=self.colors['secondary'],
            hover_color=self.colors['secondary'],
            height=35,
            width=120
        )
        clear_btn.pack(pady=(0, 20))

    def setup_email_alerts_tab(self, parent):
        """Setup email alerts tab with report button"""
        try:
            # Try to import EmailAlertSystem
            try:
                from alerts.email_alert import EmailAlertSystem
                self.email_system = EmailAlertSystem("data/email_config.json")
                email_available = True
            except ImportError as e:
                print(f"Email alert system not available: {e}")
                email_available = False
                self.email_system = None

            # Email controls
            controls_frame = ctk.CTkFrame(parent, fg_color="#f8f9fa", corner_radius=10)
            controls_frame.pack(fill="x", pady=(0, 20))

            controls_title = ctk.CTkLabel(
                controls_frame,
                text="Email Alert System",
                font=ctk.CTkFont(size=16, weight="bold"),
                text_color=self.colors['primary']
            )
            controls_title.pack(anchor="w", padx=20, pady=(20, 10))

            # ALWAYS SHOW BUTTONS - just disable them if email not available
            buttons_enabled = email_available and self.email_system and self.email_system.is_enabled

            # Test connection button
            self.test_email_btn = ctk.CTkButton(
                controls_frame,
                text="📧 Test Email Connection",
                command=self.test_email_connection,
                fg_color=self.colors['info'],
                hover_color=self.colors['info'],
                height=35,
                state="normal" if buttons_enabled else "disabled"
            )
            self.test_email_btn.pack(padx=20, pady=(0, 10), fill="x")

            # Send test alert button
            self.send_test_alert_btn = ctk.CTkButton(
                controls_frame,
                text="🚨 Send Test Alert",
                command=self.send_test_email_alert,
                fg_color=self.colors['warning'],
                hover_color=self.colors['warning'],
                height=35,
                state="normal" if buttons_enabled else "disabled"
            )
            self.send_test_alert_btn.pack(padx=20, pady=(0, 10), fill="x")

            # Send Report Now button
            self.send_report_btn = ctk.CTkButton(
                controls_frame,
                text="📊 Send Report Now",
                command=self.send_email_report_now,
                fg_color=self.colors['primary'],
                hover_color=self.colors['secondary'],
                height=35,
                state="normal" if buttons_enabled else "disabled"
            )
            self.send_report_btn.pack(padx=20, pady=(0, 20), fill="x")

            # Email status or setup instructions
            if buttons_enabled:
                # Show status
                status_frame = ctk.CTkFrame(parent, fg_color="#f8f9fa", corner_radius=10)
                status_frame.pack(fill="both", expand=True)

                status_title = ctk.CTkLabel(
                    status_frame,
                    text="📊 Email System Status",
                    font=ctk.CTkFont(size=16, weight="bold"),
                    text_color=self.colors['primary']
                )
                status_title.pack(anchor="w", padx=20, pady=(20, 10))

                self.email_status_text = ctk.CTkTextbox(
                    status_frame,
                    wrap="word",
                    height=150,
                    font=ctk.CTkFont(family="Consolas", size=11)
                )
                self.email_status_text.pack(fill="both", expand=True, padx=20, pady=(0, 20))

                # Update email status
                status = "Enabled"
                config = self.email_system.config if hasattr(self.email_system, 'config') else {}
                status_info = f"""Email System Status: {status}

    Configuration:
    • SMTP Server: {config.get('smtp_server', 'Not configured')}
    • Sender Email: {config.get('sender_email', 'Not configured')}
    • Receiver Emails: {', '.join(config.get('receiver_emails', [])) or 'Not configured'}
    • Alert Levels: {', '.join(config.get('alert_levels', []))}
    """
                self.email_status_text.insert("1.0", status_info)
                self.email_status_text.configure(state="disabled")
            else:
                # Show setup instructions with note about config file
                setup_frame = ctk.CTkFrame(parent, fg_color="#f8f9fa", corner_radius=10)
                setup_frame.pack(fill="both", expand=True)

                setup_title = ctk.CTkLabel(
                    setup_frame,
                    text="📧 Email Alert Setup Required",
                    font=ctk.CTkFont(size=16, weight="bold"),
                    text_color=self.colors['primary']
                )
                setup_title.pack(anchor="w", padx=20, pady=(20, 10))

                instructions = ctk.CTkTextbox(setup_frame, wrap="word", height=250)
                instructions.pack(fill="both", expand=True, padx=20, pady=(0, 20))

                setup_text = """
    To enable email alerts:

    1. Create a configuration file at: data/email_config.json
    2. Add your SMTP settings:
    {
        "enabled": true,
        "smtp_server": "smtp.gmail.com",
        "smtp_port": 587,
        "use_tls": true,
        "username": "your_email@gmail.com",
        "password": "your_app_password",
        "sender_email": "your_email@gmail.com",
        "receiver_emails": ["admin@yourdomain.com"],
        "alert_levels": ["critical", "high", "medium"]
    }

    3. For Gmail, you need to:
       • Enable 2-Step Verification
       • Generate an App Password at: https://myaccount.google.com/apppasswords
       • Use the 16-character app password

    4. Restart ZAPPED to load the configuration.

    The buttons above are currently disabled until email is configured.
    """
                instructions.insert("1.0", setup_text)
                instructions.configure(state="disabled")

        except Exception as e:
            ctk.CTkLabel(
                parent,
                text=f"Email alert system error: {e}",
                text_color=self.colors['danger']
            ).pack(pady=50)

    def setup_threat_history_tab(self, parent):
        """Setup threat history tab"""
        # Threat history display
        history_frame = ctk.CTkFrame(parent, fg_color="#f8f9fa", corner_radius=10)
        history_frame.pack(fill="both", expand=True)

        history_title = ctk.CTkLabel(
            history_frame,
            text="📋 Threat History",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color=self.colors['danger']
        )
        history_title.pack(anchor="w", padx=20, pady=(20, 10))

        self.threat_history_text = ctk.CTkTextbox(
            history_frame,
            wrap="word",
            font=ctk.CTkFont(family="Consolas", size=11)
        )
        self.threat_history_text.pack(fill="both", expand=True, padx=20, pady=(0, 20))

        # Load threat history
        self.load_threat_history()

    def load_threat_history(self):
        """Load and display threat history"""
        try:
            # Load from database or file
            history = self.get_threat_history_from_db()

            self.threat_history_text.configure(state="normal")
            self.threat_history_text.delete("1.0", "end")

            if history:
                for threat in history:
                    self.threat_history_text.insert("end", f"{threat}\n\n")
            else:
                self.threat_history_text.insert("1.0", "No threat history found.\n")

            self.threat_history_text.configure(state="disabled")
        except Exception as e:
            self.threat_history_text.insert("1.0", f"Error loading threat history: {e}")

    def get_threat_history_from_db(self):
        """Get threat history from database"""
        # Implement database query here
        return []

    def create_page_header(self, parent, title):
        """Create a standardized page header"""
        header = ctk.CTkFrame(parent, fg_color=self.colors['primary'], height=80)
        header.pack(fill="x")
        header.pack_propagate(False)

        header_content = ctk.CTkFrame(header, fg_color="transparent")
        header_content.pack(expand=True, fill="both", padx=40, pady=20)

        title_label = ctk.CTkLabel(
            header_content,
            text=title,
            font=ctk.CTkFont(size=24, weight="bold"),
            text_color=self.colors['light']
        )
        title_label.pack(anchor="w")

        return header

    def show_page(self, page_name):
        """Show the specified page with role-based access control"""

        # Check if Monitor is trying to access restricted pages
        if self.current_user and self.current_user.get('role') == "Monitor":
            restricted_pages = ["home", "user", "monitoring", "threats"]
            if page_name in restricted_pages:
                self.add_monitoring_log("⛔ Monitor users cannot access this page")
                page_name = "statistics"

        if page_name == "reports":
            self.load_recent_reports()

        # ===== ADD THIS - Refresh data when viewing pages =====
        if page_name == "statistics":
            # Force update statistics with latest data
            self.update_stats_display()
            self.add_monitoring_log("📊 Statistics updated with latest data")
        elif page_name == "reports":
            self.load_recent_reports()
        # ====================================================

        for name, page in self.pages.items():
            if name == page_name:
                page.pack(fill="both", expand=True)
                if name in self.nav_buttons:
                    for btn_name, btn in self.nav_buttons.items():
                        if btn_name == name:
                            btn.configure(fg_color=self.colors['secondary'])
                        else:
                            btn.configure(fg_color="transparent")
            else:
                page.pack_forget()

    def logout(self):
        """Handle logout - return to login page"""
        self.add_monitoring_log("👋 Logging out...")

        # Stop all monitoring
        if self.is_monitoring:
            self.stop_file_monitoring()

        if self.network_monitor and self.network_monitor.is_monitoring:
            self.network_monitor.stop_monitoring()

        if self.process_monitor and self.process_monitor.is_monitoring:
            self.process_monitor.stop_monitoring()

        if self.keylogger and self.keylogger.is_logging:
            self.keylogger.stop_logging()

        # Destroy current window
        self.root.destroy()

        # Return to login
        self.return_to_login()

    def return_to_login(self):
        """Return to login screen"""
        print("\n" + "=" * 60)
        print("🔄 Returning to login screen...")
        print("=" * 60)

        # Import login app
        try:
            from zapped.gui.login_app import LoginApp
            login_app = LoginApp()
            new_user = login_app.run()

            if new_user:
                print(f"✅ Logged in as: {new_user['username']}")
                # Start new instance with different user
                app = ZappedApp(new_user)
                app.run()
            else:
                print("❌ Login cancelled - exiting")
                sys.exit(0)

        except Exception as e:
            print(f"❌ Error returning to login: {e}")
            sys.exit(1)

    # ========== EXISTING METHODS ==========
    def toggle_monitoring(self):
        if not self.is_monitoring:
            self.start_file_monitoring()
            self.monitor_btn.configure(text="🔴 Stop Monitoring", fg_color=self.colors['danger'])
            self.add_monitoring_log("🟢 File monitoring started")
        else:
            self.stop_file_monitoring()
            self.monitor_btn.configure(text="🟢 Start Monitoring", fg_color=self.colors['success'])
            self.add_monitoring_log("🔴 File monitoring stopped")

    def start_file_monitoring(self):
        """Start real-time file monitoring with watchdog"""
        try:
            directories = self.get_directories_to_scan()
            if not directories:
                self.add_monitoring_log("❌ No directories selected for monitoring!")
                return

            self.observer = Observer()
            event_handler = EnhancedFileMonitor(self)

            monitored_count = 0
            for directory in directories:
                if os.path.exists(directory):
                    self.observer.schedule(event_handler, directory, recursive=True)
                    self.add_monitoring_log(f"🔍 Monitoring directory: {directory}")
                    monitored_count += 1
                else:
                    self.add_monitoring_log(f"❌ Directory not found: {directory}")
            if monitored_count > 0:
                self.observer.start()
                self.is_monitoring = True
                self.add_monitoring_log(f"✅ Real-time monitoring started on {monitored_count} directories")
            else:
                self.add_monitoring_log("❌ No valid directories to monitor!")

        except Exception as e:
            self.add_monitoring_log(f"❌ Error starting file monitoring: {str(e)}")

    def stop_file_monitoring(self):
        """Stop real-time file monitoring"""
        if self.observer:
            self.observer.stop()
            self.observer.join()
            self.observer = None

        self.is_monitoring = False
        self.add_monitoring_log("File monitoring stopped")

    def toggle_network_monitoring(self):
        """Toggle network monitoring"""
        if self.network_monitor:
            if not self.network_monitor.is_monitoring:
                if self.network_monitor.start_monitoring():
                    self.network_monitor_btn.configure(text="🌐 Stop Network Monitoring",
                                                       fg_color=self.colors['danger'])
                    self.add_monitoring_log("🌐 Network monitoring started")
            else:
                self.network_monitor.stop_monitoring()
                self.network_monitor_btn.configure(text="🌐 Start Network Monitoring",
                                                   fg_color=self.colors['info'])
                self.add_monitoring_log("🌐 Network monitoring stopped")

    def toggle_process_monitoring(self):
        """Toggle process monitoring"""
        if self.process_monitor:
            if not self.process_monitor.is_monitoring:
                if self.process_monitor.start_monitoring():
                    self.process_monitor_btn.configure(text="⚙️ Stop Process Monitoring",
                                                       fg_color=self.colors['danger'])
                    self.add_monitoring_log("⚙️ Process monitoring started")
            else:
                self.process_monitor.stop_monitoring()
                self.process_monitor_btn.configure(text="⚙️ Start Process Monitoring",
                                                   fg_color=self.colors['warning'])
                self.add_monitoring_log("⚙️ Process monitoring stopped")

    def demonstrate_network_monitoring(self):
        """Demonstrate network monitoring features"""
        self.show_page("monitoring")

        # Try to switch to network tab (if your tabview has an index method)
        try:
            # This assumes your tabview is named or accessible
            # You may need to adjust this based on your UI structure
            pass
        except:
            pass

        self.add_monitoring_log("🌐 Network Monitoring Demo - Generating test traffic...")

        def run_demo():
            import socket
            import time

            # Generate DNS lookups (safe network activity)
            test_hosts = [
                'google.com',
                'github.com',
                'microsoft.com',
                'amazon.com',
                'stackoverflow.com',
                'python.org'
            ]

            for i, host in enumerate(test_hosts, 1):
                try:
                    # DNS lookup - this creates network activity
                    ip = socket.gethostbyname(host)
                    self.add_monitoring_log(f"   [{i}/{len(test_hosts)}] {host} → {ip}")
                except Exception as e:
                    self.add_monitoring_log(f"   [{i}/{len(test_hosts)}] {host} failed")
                time.sleep(1)  # Wait 1 second between each

            # Additional network activity - HTTP requests
            self.add_monitoring_log("   🌐 Testing HTTP connections...")
            try:
                import urllib.request
                for host in ['example.com', 'httpbin.org']:
                    try:
                        response = urllib.request.urlopen(f'http://{host}', timeout=2)
                        self.add_monitoring_log(f"   ✅ HTTP connection to {host} successful")
                    except:
                        self.add_monitoring_log(f"   ⚠️ HTTP connection to {host} timed out")
                    time.sleep(1)
            except:
                pass

            self.add_monitoring_log("✅ Network demo complete! Check the Network Monitoring tab and Statistics page.")

        import threading
        threading.Thread(target=run_demo, daemon=True).start()

    def demonstrate_process_monitoring(self):
        """Demonstrate process monitoring features"""
        self.show_page("monitoring")

        # Try to switch to process tab
        try:
            pass
        except:
            pass

        self.add_monitoring_log("⚙️ Process Monitoring Demo - Generating test processes...")

        def run_demo():
            import time
            import subprocess
            import os
            import threading as td

            # Stage 1: Launch normal processes
            self.add_monitoring_log("   📝 Stage 1: Launching normal processes...")

            if os.name == 'nt':  # Windows
                # Notepad (normal process)
                subprocess.Popen(['notepad.exe'], shell=True)
                self.add_monitoring_log("   ✅ Launched: notepad.exe")
                time.sleep(2)

                # Calculator (normal process)
                subprocess.Popen(['calc.exe'], shell=True)
                self.add_monitoring_log("   ✅ Launched: calc.exe")
                time.sleep(2)

            # Stage 2: Launch "suspicious" processes (for demonstration)
            self.add_monitoring_log("   ⚠️ Stage 2: Launching processes that may be flagged...")

            if os.name == 'nt':  # Windows
                # Command Prompt (often flagged)
                subprocess.Popen(['cmd.exe', '/c', 'echo ZAPPED test process & timeout /t 5'], shell=True)
                self.add_monitoring_log("   🔍 Launched: cmd.exe (may be flagged as suspicious)")
                time.sleep(2)

                # PowerShell (often flagged)
                subprocess.Popen(['powershell.exe', '-Command', 'Write-Host "ZAPPED test"'], shell=True)
                self.add_monitoring_log("   🔍 Launched: powershell.exe (may be flagged as suspicious)")
                time.sleep(2)

            # Stage 3: CPU spike simulation
            self.add_monitoring_log("   🔥 Stage 3: Simulating CPU spike...")

            def cpu_intensive_task():
                x = 0
                for i in range(5000000):
                    x += i * i
                return x

            # Run CPU intensive task in thread
            cpu_thread = td.Thread(target=cpu_intensive_task)
            cpu_thread.start()
            self.add_monitoring_log("   📊 CPU usage should increase temporarily")
            time.sleep(3)

            # Stage 4: Memory spike simulation
            self.add_monitoring_log("   💾 Stage 4: Simulating memory spike...")

            # Create large list (memory intensive)
            large_list = [0] * 5000000  # ~40MB on 64-bit
            self.add_monitoring_log("   📊 Memory usage should increase temporarily")
            time.sleep(2)
            del large_list  # Free memory

            self.add_monitoring_log("✅ Process demo complete! Check the Process Monitoring tab and Statistics page.")

        import threading
        threading.Thread(target=run_demo, daemon=True).start()

    def demonstrate_port_scan(self):
        """Demonstrate port scan detection (for advanced demo)"""
        self.show_page("monitoring")

        self.add_monitoring_log("🔍 Port Scan Demonstration - This may trigger alerts...")

        def run_demo():
            import socket
            import time

            # Common ports to scan
            ports = [21, 22, 23, 25, 80, 443, 3389, 4444, 8080]

            self.add_monitoring_log(f"   Scanning {len(ports)} ports on localhost...")

            for i, port in enumerate(ports, 1):
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(0.1)
                    result = sock.connect_ex(('127.0.0.1', port))
                    if result == 0:
                        self.add_monitoring_log(f"   [{i}/{len(ports)}] Port {port}: OPEN")
                    else:
                        self.add_monitoring_log(f"   [{i}/{len(ports)}] Port {port}: closed")
                    sock.close()
                except:
                    pass
                time.sleep(0.1)  # Fast scan

            self.add_monitoring_log("✅ Port scan demo complete! Check for alerts.")

        threading.Thread(target=run_demo, daemon=True).start()

    def update_network_stats(self):
        """Update network statistics display"""
        if self.network_monitor:
            stats = self.network_monitor.get_connection_stats()
            self.network_stats_text.configure(state="normal")
            self.network_stats_text.delete("1.0", "end")

            stats_text = f"""Network Statistics:
• Total Connections: {stats.get('total_connections', 0)}
• Current Connections: {stats.get('current_connections', 0)}
• Unique IPs: {stats.get('unique_ips', 0)}
• Suspicious Connections: {stats.get('suspicious_count', 0)}

Recent Alerts:"""

            for alert in stats.get('recent_alerts', []):
                stats_text += f"\n  • {alert.get('reason', 'Unknown')}"

            self.network_stats_text.insert("1.0", stats_text)
            self.network_stats_text.configure(state="disabled")

    def update_process_stats(self):
        """Update process statistics display"""
        if self.process_monitor:
            stats = self.process_monitor.get_system_stats()
            self.process_stats_text.configure(state="normal")
            self.process_stats_text.delete("1.0", "end")

            stats_text = f"""System Statistics:
• CPU Usage: {stats.get('cpu_usage', 0):.1f}%
• Memory Usage: {stats.get('memory_usage', 0):.1f}%
• Total Memory: {stats.get('memory_total', 0) // (1024 ** 3)} GB
• Used Memory: {stats.get('memory_used', 0) // (1024 ** 3)} GB
• Disk Usage: {stats.get('disk_usage', 0):.1f}%
• Total Disk: {stats.get('disk_total', 0) // (1024 ** 3)} GB
• Used Disk: {stats.get('disk_used', 0) // (1024 ** 3)} GB
• Process Count: {stats.get('process_count', 0)}
• Suspicious Processes: {stats.get('suspicious_process_count', 0)}"""

            self.process_stats_text.insert("1.0", stats_text)
            self.process_stats_text.configure(state="disabled")

    def start_malware_scan(self):
        if not MALWARE_DETECTOR_AVAILABLE:
            self.add_monitoring_log("❌ Malware detector not available")
            return

        def run_scan():
            self.scan_btn.configure(state="disabled", text="Scanning...")
            target = self.scan_target_var.get()

            if target == "Custom":
                path = self.custom_path_entry.get()
            else:
                user_profile = os.path.expanduser("~")
                paths = {
                    "Downloads": os.path.join(user_profile, "Downloads"),
                    "Documents": os.path.join(user_profile, "Documents"),
                    "Desktop": os.path.join(user_profile, "Desktop")
                }
                path = paths.get(target, os.path.join(user_profile, "Downloads"))

            self.add_monitoring_log(f"🔍 Starting {self.scan_type_var.get()} scan of: {path}")

            try:
                if self.scan_type_var.get() == "Quick":
                    result = self.threat_detector.quick_scan(path)
                else:
                    result = self.threat_detector.deep_scan(path)

                # Display results
                self.scan_results_text.configure(state="normal")
                self.scan_results_text.delete("1.0", "end")
                self.scan_results_text.insert("1.0", f"Scan Results for: {path}\n")
                self.scan_results_text.insert("end", f"Scan Type: {self.scan_type_var.get()}\n")
                self.scan_results_text.insert("end", f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                self.scan_results_text.insert("end", "=" * 50 + "\n\n")

                if isinstance(result, dict):
                    if 'error' in result:
                        self.scan_results_text.insert("end", f"Error: {result['error']}\n")
                    else:
                        self.format_scan_results(result)

                        # If threats were found, update threat count and stats
                        if 'detected_threats' in result and result['detected_threats']:
                            self.threat_count += len(result['detected_threats'])
                            self.update_stats_display()  # <-- ADD THIS LINE HERE

                else:
                    self.scan_results_text.insert("end", str(result))

                self.scan_results_text.configure(state="disabled")
                self.add_monitoring_log(f"✅ Scan completed: {path}")
                self.malware_scans_completed += 1
                self.update_stats_display()  # <-- ADD THIS LINE HERE TOO

            except Exception as e:
                self.add_monitoring_log(f"❌ Scan error: {e}")
                self.scan_results_text.configure(state="normal")
                self.scan_results_text.delete("1.0", "end")
                self.scan_results_text.insert("1.0", f"Error: {str(e)}")
                self.scan_results_text.configure(state="disabled")
            finally:
                self.root.after(0, lambda: self.scan_btn.configure(
                    state="normal", text="🔬 Start Malware Scan"))

        threading.Thread(target=run_scan, daemon=True).start()

    def format_scan_results(self, result):
        """Format scan results for display"""
        if 'scan_summary' in result:
            summary = result['scan_summary']
            self.scan_results_text.insert("end", f"📊 Scan Summary:\n")
            self.scan_results_text.insert("end", f"  Total files scanned: {summary.get('total_files', 'N/A')}\n")
            self.scan_results_text.insert("end", f"  Malicious files: {summary.get('malicious_files', 'N/A')}\n")
            self.scan_results_text.insert("end", f"  Clean files: {summary.get('clean_files', 'N/A')}\n\n")

        if 'detected_threats' in result and result['detected_threats']:
            self.scan_results_text.insert("end", f"🚨 Detected Threats ({len(result['detected_threats'])}):\n")
            for i, threat in enumerate(result['detected_threats'][:10], 1):
                self.scan_results_text.insert("end", f"  {i}. {threat.get('file', 'Unknown')}\n")
                self.scan_results_text.insert("end", f"     Threat level: {threat.get('threat_level', 'Unknown')}\n")
                for indicator in threat.get('indicators', [])[:3]:
                    self.scan_results_text.insert("end", f"     - {indicator}\n")
                self.scan_results_text.insert("end", "\n")
        else:
            self.scan_results_text.insert("end", "✅ No threats detected!\n")

    def add_monitoring_log(self, message):
        """Add message to monitoring logs"""
        timestamp = datetime.now().strftime("%H:%M:%S")
        self.monitoring_logs.configure(state="normal")
        self.monitoring_logs.insert("end", f"[{timestamp}] {message}\n")
        self.monitoring_logs.see("end")
        self.monitoring_logs.configure(state="disabled")

    def test_email_connection(self):
        """Test email connection"""
        # Check if config file exists
        if not os.path.exists("data/email_config.json"):
            self.add_monitoring_log("❌ Email config file not found: data/email_config.json")
            self.add_monitoring_log("   Create this file with your SMTP settings")
            return

        if not hasattr(self, 'email_system') or not self.email_system:
            self.add_monitoring_log("❌ Email system not available")
            self.add_monitoring_log("   Try restarting ZAPPED after creating config file")
            return

        self.add_monitoring_log("📧 Testing email connection...")
        self.add_monitoring_log(f"   Config file: data/email_config.json")
        self.add_monitoring_log(f"   Email enabled: {self.email_system.is_enabled}")

        success, message = self.email_system.test_connection()
        if success:
            self.add_monitoring_log(f"✅ Email test SUCCESS: {message}")
        else:
            self.add_monitoring_log(f"❌ Email test FAILED: {message}")

    def send_test_email_alert(self):
        """Send test email alert"""
        if hasattr(self, 'email_system') and self.email_system:
            success = self.email_system.send_alert(
                "ZAPPED Test Alert",
                "This is a test alert from ZAPPED Security Monitor.\n\n"
                "If you're receiving this, your email configuration is working correctly.\n"
                f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
                'test',
                'test'
            )
            self.add_monitoring_log(f"Test alert: {'✅ Sent' if success else '❌ Failed'}")

    def send_email_report_now(self):
        """Send email report immediately"""
        if hasattr(self, 'email_system') and self.email_system:
            # Get current statistics
            report_data = {
                'threat_count': self.threat_count,
                'network_alerts': self.network_alerts,
                'process_alerts': self.process_alerts,
                'files_created': self.files_created,
                'files_modified': self.files_modified,
                'files_deleted': self.files_deleted,
                'files_renamed': self.files_renamed,
                'suspicious_connections': self.network_monitor.get_connection_stats().get('suspicious_count',
                                                                                          0) if self.network_monitor else 0,
                'unique_ips': self.network_monitor.get_connection_stats().get('unique_ips',
                                                                              0) if self.network_monitor else 0,
                'cpu_usage': self.process_monitor.get_system_stats().get('cpu_usage', 0) if self.process_monitor else 0,
                'memory_usage': self.process_monitor.get_system_stats().get('memory_usage',
                                                                            0) if self.process_monitor else 0,
                'process_count': self.process_monitor.get_system_stats().get('process_count',
                                                                             0) if self.process_monitor else 0
            }

            # Send the report
            success = self.email_system.send_daily_report(report_data)
            if success:
                self.add_monitoring_log("✅ Daily report sent via email")
            else:
                self.add_monitoring_log("❌ Failed to send email report")
        else:
            self.add_monitoring_log("❌ Email system not available")

    def quick_malware_scan(self, target_type):
        """Quick malware scan of specific location"""
        if not MALWARE_DETECTOR_AVAILABLE or not self.threat_detector:
            self.add_monitoring_log("❌ Malware detector not available. Install pefile and yara-python.")
            return

        def run_scan():
            self.add_monitoring_log(f"Starting quick malware scan of {target_type}...")

            # Determine target path
            user_profile = os.path.expanduser("~")
            if target_type == "downloads":
                target_path = os.path.join(user_profile, "Downloads")
            elif target_type == "documents":
                target_path = os.path.join(user_profile, "Documents")
            elif target_type == "desktop":
                target_path = os.path.join(user_profile, "Desktop")
            else:
                target_path = target_type

            if not os.path.exists(target_path):
                self.add_monitoring_log(f"❌ Path not found: {target_path}")
                return

            try:
                # Use the threat detector's quick scan
                result = self.threat_detector.quick_scan(target_path)

                if isinstance(result, dict):
                    if 'error' in result:
                        self.add_monitoring_log(f"❌ Scan error: {result['error']}")
                    else:
                        self.add_monitoring_log(f"✅ Quick scan completed: {target_path}")

                        # Parse and display results
                        if 'detected_threats' in result and result['detected_threats']:
                            threat_count = len(result['detected_threats'])
                            self.add_monitoring_log(f"🚨 Found {threat_count} potential threats!")
                            self.threat_count += threat_count
                            self.update_stats_display()  # <-- ADD THIS LINE HERE
                else:
                    self.add_monitoring_log(f"✅ Scan completed. Raw result length: {len(str(result))}")

                self.malware_scans_completed += 1
                self.update_stats_display()  # <-- ADD THIS LINE HERE

            except Exception as e:
                self.add_monitoring_log(f"❌ Scan error: {str(e)}")

        threading.Thread(target=run_scan, daemon=True).start()

    def create_baseline(self):
        def run_baseline():
            self.baseline_btn.configure(state="disabled", text="Creating Baseline...")
            self.add_monitoring_log("Starting baseline creation...")

            directories = self.get_directories_to_scan()
            if not directories:
                self.add_monitoring_log("❌ No directories selected for monitoring!")
                self.baseline_btn.configure(state="normal", text="📊 Create Baseline")
                return

            baseline_data = {
                'created': datetime.now().isoformat(),
                'files': {},
                'directories': directories
            }

            file_count = 0
            for directory in directories:
                self.add_monitoring_log(f"Scanning directory: {directory}")
                try:
                    for root, dirs, files in os.walk(directory):
                        for file in files:
                            filepath = os.path.join(root, file)
                            try:
                                file_hash = self.generate_file_hash(filepath)
                                if file_hash:
                                    file_stat = os.stat(filepath)
                                    baseline_data['files'][filepath] = {
                                        'hash': file_hash,
                                        'size': file_stat.st_size,
                                        'modified': file_stat.st_mtime,
                                        'created': file_stat.st_ctime
                                    }
                                    file_count += 1
                            except Exception as e:
                                continue
                except Exception as e:
                    self.add_monitoring_log(f"Error scanning {directory}: {str(e)}")

            # Save baseline
            os.makedirs('data', exist_ok=True)
            with open('data/baseline.json', 'w') as f:
                json.dump(baseline_data, f, indent=2)

            self.root.after(0, self.finish_baseline, baseline_data, file_count)

        threading.Thread(target=run_baseline, daemon=True).start()

    def finish_baseline(self, baseline_data, file_count):
        self.baseline_data = baseline_data
        self.add_monitoring_log(f"✓ System baseline created with {file_count} files!")
        self.baseline_btn.configure(state="normal", text="📊 Create Baseline")
        self.add_monitoring_log("✅ Baseline established - System is ready for monitoring")

    def get_directories_to_scan(self):
        """Get list of directories based on user selection"""
        directories = []
        user_profile = os.path.expanduser("~")

        if self.documents_var.get():
            documents_path = os.path.join(user_profile, "Documents")
            if os.path.exists(documents_path):
                directories.append(documents_path)

        if self.downloads_var.get():
            downloads_path = os.path.join(user_profile, "Downloads")
            if os.path.exists(downloads_path):
                directories.append(downloads_path)

        if self.desktop_var.get():
            desktop_path = os.path.join(user_profile, "Desktop")
            if os.path.exists(desktop_path):
                directories.append(desktop_path)

        return directories

    def generate_file_hash(self, filepath):
        """Generate SHA-256 hash of a file"""
        try:
            hasher = hashlib.sha256()
            with open(filepath, 'rb') as f:
                for chunk in iter(lambda: f.read(4096), b""):
                    hasher.update(chunk)
            return hasher.hexdigest()
        except Exception as e:
            self.add_monitoring_log(f"Error hashing {filepath}: {str(e)}")
            return None

    def export_report(self):
        """Export report functionality"""
        self.add_monitoring_log("📄 Report export requested")
        # Implement report export logic here

    def schedule_malware_scan(self, file_path):
        """Schedule a malware scan for a specific file"""
        if not MALWARE_DETECTOR_AVAILABLE:
            return

        def scan_file():
            try:
                if os.path.exists(file_path):
                    result = self.threat_detector.quick_scan(file_path)
                    if isinstance(result, dict) and 'detected_threats' in result:
                        if result['detected_threats']:
                            self.add_monitoring_log(f"🚨 Scheduled scan found threats in: {os.path.basename(file_path)}")
            except:
                pass

        threading.Thread(target=scan_file, daemon=True).start()

    def log_message(self, message):
        """Log a message to the monitoring logs"""
        self.add_monitoring_log(message)

    def add_alert(self, alert, alert_type="info"):
        """Add an alert to the system"""
        # This is called by other modules to add alerts
        self.add_monitoring_log(f"ALERT: {alert}")

    def update_stats(self):
        """Update statistics display"""
        # This would update any stats displays in the UI
        pass

    def update_keylogger_stats(self):
        """Update keylogger statistics display"""
        # This would update keylogger stats in the UI
        pass

    def clear_scan_results(self):
        """Clear the scan results display"""
        self.scan_results_text.configure(state="normal")
        self.scan_results_text.delete("1.0", "end")
        self.scan_results_text.insert("1.0", "Scan results cleared.\nReady for new scan...")
        self.scan_results_text.configure(state="disabled")
        self.add_monitoring_log("🗑️ Scan results cleared")

    def run(self):
        """Run the application"""
        self.add_monitoring_log("🚀 ZAPPED Security Monitor initialized!")

        if MALWARE_DETECTOR_AVAILABLE:
            self.add_monitoring_log("🦠 Advanced malware detection ENABLED")

            if hasattr(self, 'threat_detector') and self.threat_detector:
                try:
                    if hasattr(self.threat_detector, 'malware_detector'):
                        sig_count = len(self.threat_detector.malware_detector.signatures.get('hashes', {}))
                        string_count = len(self.threat_detector.malware_detector.signatures.get('strings', []))
                        self.add_monitoring_log(
                            f"✓ Loaded {sig_count} hash signatures and {string_count} string signatures")

                    self.add_monitoring_log("✅ Malware detector ready")
                except Exception as e:
                    self.add_monitoring_log(f"⚠️ Error checking malware detector: {str(e)}")
            else:
                self.add_monitoring_log("⚠️ Threat detector not available - running in basic mode")
        else:
            self.add_monitoring_log(
                "⚠️ Basic malware detection only (install pefile and yara-python for full features)")

        self.root.mainloop()

    def __del__(self):
        if hasattr(self, 'observer') and self.observer:
            self.observer.stop()
            self.observer.join()
        if hasattr(self, 'keylogger'):
            self.keylogger.stop_logging()


# ========== MAIN ENTRY POINT ==========
if __name__ == "__main__":
    # For testing without login - CREATE A MOCK USER
    mock_user = {
        'username': 'test_admin',
        'role': 'Administrator',
        'full_name': 'Test Administrator',
        'email': 'test@zapped.local'
    }
    app = ZappedApp(mock_user)  # <-- Pass the mock user
    app.run()
