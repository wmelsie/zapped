import customtkinter as ctk
import threading
import os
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


class KeyLogger:
    def __init__(self, app):
        self.app = app
        self.listener = None
        self.is_logging = False
        self.keystroke_count = 0
        self.window_activity = defaultdict(int)
        self.current_window = "Unknown"
        self.keystroke_log = []

    def on_press(self, key):
        if self.is_logging:
            self.keystroke_count += 1
            try:
                # Convert key to readable format
                key_str = self.key_to_string(key)

                # Log the keystroke
                timestamp = datetime.now().strftime("%H:%M:%S")
                self.keystroke_log.append(f"[{timestamp}] {key_str}")

                # Keep only last 100 keystrokes
                if len(self.keystroke_log) > 100:
                    self.keystroke_log.pop(0)

                # Update activity for current window
                self.window_activity[self.current_window] += 1

                # Update GUI in thread-safe way
                self.app.update_keylogger_stats()

            except Exception as e:
                pass

    def key_to_string(self, key):
        """Convert key to readable string"""
        try:
            if hasattr(key, 'char') and key.char is not None:
                return key.char
            elif key == keyboard.Key.space:
                return "SPACE"
            elif key == keyboard.Key.enter:
                return "ENTER"
            elif key == keyboard.Key.backspace:
                return "BACKSPACE"
            elif key == keyboard.Key.tab:
                return "TAB"
            elif key == keyboard.Key.esc:
                return "ESC"
            else:
                return str(key).replace("Key.", "")
        except:
            return str(key)

    def start_logging(self):
        if not self.is_logging:
            try:
                self.listener = keyboard.Listener(on_press=self.on_press)
                self.listener.start()
                self.is_logging = True
                self.app.log_message("🔑 Keylogger started - Monitoring keyboard activity")
                return True
            except Exception as e:
                self.app.log_message(f"❌ Keylogger error: {str(e)}")
                return False
        return True

    def stop_logging(self):
        if self.is_logging and self.listener:
            self.listener.stop()
            self.is_logging = False
            self.app.log_message("🔑 Keylogger stopped")

    def get_stats(self):
        return {
            'total_keystrokes': self.keystroke_count,
            'top_windows': dict(sorted(self.window_activity.items(), key=lambda x: x[1], reverse=True)[:5]),
            'recent_keystrokes': self.keystroke_log[-20:]  # Last 20 keystrokes
        }


class ThreatDetector:
    def __init__(self, app):
        self.app = app
        self.suspicious_patterns = {
            'executables': ['.exe', '.dll', '.bat', '.ps1', '.com', '.scr', '.msi', '.cmd', '.vbs', '.js'],
            'suspicious_names': ['virus', 'malware', 'trojan', 'keylogger', 'ransomware', 'backdoor', 'rootkit'],
            'double_extensions': ['.exe.exe', '.pdf.exe', '.doc.scr', '.jpg.exe'],
            'system_locations': ['system32', 'windows', 'temp', 'appdata']
        }

    def analyze_file(self, file_path):
        """Analyze file for potential threats"""
        threats = []
        filename = os.path.basename(file_path).lower()

        # Check file extension
        for ext in self.suspicious_patterns['executables']:
            if filename.endswith(ext):
                threats.append(f"Suspicious executable: {ext}")

        # Check suspicious names
        for name in self.suspicious_patterns['suspicious_names']:
            if name in filename:
                threats.append(f"Suspicious filename contains: {name}")

        # Check double extensions
        for pattern in self.suspicious_patterns['double_extensions']:
            if pattern in filename:
                threats.append(f"Double extension trick: {pattern}")

        # Check file size (unusually small executables)
        try:
            file_size = os.path.getsize(file_path)
            if filename.endswith('.exe') and file_size < 10000:  # Less than 10KB
                threats.append(f"Unusually small executable: {file_size} bytes")
        except:
            pass

        return threats


class BrowserHistoryTracker:
    def __init__(self, app):
        self.app = app
        self.download_sources = {}

    def scan_browser_downloads(self):
        """Scan browser history for recent downloads"""
        try:
            # This is a simplified version - in production you'd parse actual browser databases
            downloads_path = os.path.expanduser("~/Downloads")
            if os.path.exists(downloads_path):
                for file in os.listdir(downloads_path):
                    file_path = os.path.join(downloads_path, file)
                    if os.path.isfile(file_path):
                        # Simulate finding download source from browser history
                        source = self.guess_download_source(file)
                        self.download_sources[file_path] = source
        except Exception as e:
            self.app.log_message(f"Browser scan error: {str(e)}")

    def guess_download_source(self, filename):
        """Intelligently guess download source based on filename patterns"""
        filename_lower = filename.lower()

        # Common download patterns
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
        self.threat_detector = ThreatDetector(app)
        self.browser_tracker = BrowserHistoryTracker(app)

    def on_created(self, event):
        """Handle file/folder creation with proper detection"""
        try:
            # Skip if this is a temporary file or system file
            if self.is_temporary_file(event.src_path):
                return

            timestamp = datetime.now().strftime("%H:%M:%S")

            if event.is_directory:
                message = f"📁 [{timestamp}] Folder CREATED: {event.src_path}"
                alert = f"📁 New folder: {os.path.basename(event.src_path)}"
                self.app.files_created += 1
            else:
                message = f"📄 [{timestamp}] File CREATED: {event.src_path}"
                alert = f"📄 New file: {os.path.basename(event.src_path)}"
                self.app.files_created += 1

                # Analyze the file immediately
                self.analyze_new_file(event.src_path)

            self.app.log_message(message)
            self.app.add_alert(alert)
            self.app.update_stats()

            # Store initial state
            if not event.is_directory and os.path.exists(event.src_path):
                self.file_states[event.src_path] = {
                    'size': os.path.getsize(event.src_path),
                    'modified': os.path.getmtime(event.src_path),
                    'created_time': time.time()
                }

        except Exception as e:
            self.app.log_message(f"Error in on_created: {str(e)}")

    def analyze_new_file(self, file_path):
        """Analyze a newly created file"""
        try:
            if not os.path.exists(file_path):
                return

            # Threat detection
            threats = self.threat_detector.analyze_file(file_path)
            if threats:
                for threat in threats:
                    alert = f"🚨 THREAT DETECTED: {os.path.basename(file_path)} - {threat}"
                    self.app.add_alert(alert, "threat")
                    self.app.threat_count += 1
                    self.app.update_stats()

            # Download tracking for files in Downloads folder
            if "download" in file_path.lower():
                download_source = self.browser_tracker.guess_download_source(os.path.basename(file_path))
                self.app.download_tracker.track_download(file_path, download_source)
                alert = f"📥 Download detected: {os.path.basename(file_path)} | Source: {download_source}"
                self.app.add_alert(alert)

        except Exception as e:
            self.app.log_message(f"File analysis error: {str(e)}")

    def on_modified(self, event):
        """Handle file modifications with detailed information"""
        try:
            if event.is_directory:
                return

            # Skip temporary files
            if self.is_temporary_file(event.src_path):
                return

            current_time = time.time()
            file_path = event.src_path

            # Avoid duplicate modification events
            if file_path in self.last_modified_times:
                if current_time - self.last_modified_times[file_path] < 1:
                    return

            self.last_modified_times[file_path] = current_time

            if os.path.exists(file_path):
                current_size = os.path.getsize(file_path)
                current_modified = os.path.getmtime(file_path)

                # Get previous state
                old_state = self.file_states.get(file_path, {})
                old_size = old_state.get('size', 0)
                old_modified = old_state.get('modified', 0)

                # Skip if this is the initial creation (handled by on_created)
                created_time = old_state.get('created_time', 0)
                if current_time - created_time < 2:  # File created within last 2 seconds
                    return

                timestamp = datetime.now().strftime("%H:%M:%S")

                # Determine type of modification
                if old_size == 0:
                    return  # Already handled by on_created
                elif current_size != old_size:
                    size_change = current_size - old_size
                    change_type = f"size changed ({old_size} → {current_size}, Δ{size_change:+} bytes)"
                    self.app.files_modified += 1
                elif current_modified != old_modified:
                    change_type = "metadata modified"
                    self.app.files_modified += 1
                else:
                    change_type = "modified"
                    self.app.files_modified += 1

                message = f"📝 [{timestamp}] File MODIFIED: {file_path} | {change_type}"
                alert = f"📝 Modified: {os.path.basename(file_path)} | {change_type}"

                self.app.log_message(message)
                self.app.add_alert(alert)
                self.app.update_stats()

                # Update state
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
            else:
                message = f"🗑️ [{timestamp}] File DELETED: {event.src_path}"
                alert = f"🗑️ File deleted: {os.path.basename(event.src_path)}"
                self.app.files_deleted += 1

                if event.src_path in self.file_states:
                    del self.file_states[event.src_path]

            self.app.log_message(message)
            self.app.add_alert(alert)
            self.app.update_stats()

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
            else:
                message = f"📄 [{timestamp}] File RENAMED: {event.src_path} → {event.dest_path}"
                alert = f"📄 File renamed: {os.path.basename(event.src_path)} → {os.path.basename(event.dest_path)}"
                self.app.files_renamed += 1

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
                    threat_level TEXT
                )
            ''')
            conn.commit()
            conn.close()
        except Exception as e:
            self.app.log_message(f"Database error: {str(e)}")

    def track_download(self, file_path, download_url=None, threat_level="Low"):
        """Track a downloaded file and its source"""
        try:
            if os.path.exists(file_path):
                file_size = os.path.getsize(file_path)
                file_hash = self.app.generate_file_hash(file_path)
                download_time = datetime.now().isoformat()

                conn = sqlite3.connect('data/downloads.db')
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO downloads (filename, download_url, file_path, file_size, download_time, file_hash, threat_level)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                ''', (os.path.basename(file_path), download_url, file_path, file_size, download_time, file_hash,
                      threat_level))
                conn.commit()
                conn.close()

                self.download_history[file_path] = {
                    'url': download_url,
                    'time': download_time,
                    'size': file_size,
                    'hash': file_hash,
                    'threat_level': threat_level
                }

                return True
        except Exception as e:
            self.app.log_message(f"Download tracking error: {str(e)}")
        return False


class ZappedApp:
    def __init__(self):
        # Setup modern theme
        ctk.set_appearance_mode("Light")
        ctk.set_default_color_theme("blue")

        self.root = ctk.CTk()
        self.root.title("Zapped - Advanced Security Monitor")
        self.root.geometry("1200x800")

        # Initialize components
        self.download_tracker = DownloadTracker(self)
        self.keylogger = KeyLogger(self)

        # Statistics tracking
        self.threat_count = 0
        self.files_created = 0
        self.files_modified = 0
        self.files_deleted = 0
        self.files_renamed = 0

        self.is_monitoring = False
        self.observer = None
        self.baseline_data = {}

        self.setup_ui()

    def setup_ui(self):
        # Main container with navigation
        self.main_container = ctk.CTkFrame(self.root)
        self.main_container.pack(fill="both", expand=True, padx=10, pady=10)

        # Create pages
        self.pages = {}
        self.create_welcome_page()
        self.create_monitoring_page()
        self.create_statistics_page()

        # Show welcome page initially
        self.show_page("welcome")

    def create_welcome_page(self):
        page = ctk.CTkFrame(self.main_container)
        self.pages["welcome"] = page

        # Header
        header = ctk.CTkFrame(page, fg_color="#1E40AF", corner_radius=10)
        header.pack(fill="x", pady=(0, 20))

        title = ctk.CTkLabel(
            header,
            text="⚡ ZAPPED - Advanced Security Monitoring System",
            font=ctk.CTkFont(size=24, weight="bold"),
            text_color="white"
        )
        title.pack(pady=30)

        # Welcome content
        content_frame = ctk.CTkFrame(page, fg_color="transparent")
        content_frame.pack(fill="both", expand=True, padx=50, pady=20)

        welcome_text = """
ZAPPED is a comprehensive security monitoring system designed to protect your system 
from various threats through advanced file integrity monitoring and behavioral analysis.

🔒 Key Features:

• Real-time File System Monitoring
• Threat Detection & Analysis  
• Behavioral Keylogger Monitoring
• Download Tracking & Analysis
• Comprehensive Security Reporting
• Live Statistics & Analytics

🛡️ How it works:

1. Create a baseline of your system files
2. Monitor for unauthorized changes
3. Detect suspicious activities and files
4. Analyze behavioral patterns
5. Generate detailed security reports

Navigate using the buttons below to explore different features.
"""

        info_text = ctk.CTkTextbox(content_frame, height=300, font=ctk.CTkFont(size=14))
        info_text.pack(fill="both", expand=True, pady=20)
        info_text.insert("1.0", welcome_text)
        info_text.configure(state="disabled")

        # Navigation buttons
        nav_frame = ctk.CTkFrame(content_frame, fg_color="transparent")
        nav_frame.pack(fill="x", pady=20)

        monitoring_btn = ctk.CTkButton(
            nav_frame,
            text="🚀 Start Monitoring",
            command=lambda: self.show_page("monitoring"),
            fg_color="#059669",
            hover_color="#047857",
            height=50,
            font=ctk.CTkFont(size=16, weight="bold")
        )
        monitoring_btn.pack(side="left", padx=10, pady=10, fill="x", expand=True)

        stats_btn = ctk.CTkButton(
            nav_frame,
            text="📊 View Statistics",
            command=lambda: self.show_page("statistics"),
            fg_color="#7C3AED",
            hover_color="#6D28D9",
            height=50,
            font=ctk.CTkFont(size=16, weight="bold")
        )
        stats_btn.pack(side="left", padx=10, pady=10, fill="x", expand=True)

        # Copyright
        self.add_copyright(page)

    def create_monitoring_page(self):
        page = ctk.CTkFrame(self.main_container)
        self.pages["monitoring"] = page

        # Header with navigation
        header = ctk.CTkFrame(page, fg_color="#1E40AF", corner_radius=10)
        header.pack(fill="x", pady=(0, 20))

        header_content = ctk.CTkFrame(header, fg_color="transparent")
        header_content.pack(fill="x", padx=20, pady=15)

        title = ctk.CTkLabel(
            header_content,
            text="🛡️ Security Monitoring Dashboard",
            font=ctk.CTkFont(size=22, weight="bold"),
            text_color="white"
        )
        title.pack(side="left")

        nav_buttons = ctk.CTkFrame(header_content, fg_color="transparent")
        nav_buttons.pack(side="right")

        welcome_btn = ctk.CTkButton(
            nav_buttons,
            text="🏠 Welcome",
            command=lambda: self.show_page("welcome"),
            width=100,
            fg_color="#6B7280",
            hover_color="#4B5563"
        )
        welcome_btn.pack(side="left", padx=5)

        stats_btn = ctk.CTkButton(
            nav_buttons,
            text="📊 Statistics",
            command=lambda: self.show_page("statistics"),
            width=100,
            fg_color="#7C3AED",
            hover_color="#6D28D9"
        )
        stats_btn.pack(side="left", padx=5)

        # Three-column layout
        content_frame = ctk.CTkFrame(page, fg_color="transparent")
        content_frame.pack(fill="both", expand=True)

        # Left panel - Controls
        left_panel = ctk.CTkFrame(content_frame, width=300)
        left_panel.pack(side="left", fill="y", padx=(0, 10))
        left_panel.pack_propagate(False)

        # Middle panel - Logs
        middle_panel = ctk.CTkFrame(content_frame)
        middle_panel.pack(side="left", fill="both", expand=True, padx=(0, 10))

        # Right panel - Alerts
        right_panel = ctk.CTkFrame(content_frame, width=300)
        right_panel.pack(side="right", fill="y")
        right_panel.pack_propagate(False)

        self.setup_controls(left_panel)
        self.setup_logs(middle_panel)
        self.setup_alerts(right_panel)

        # Copyright
        self.add_copyright(page)

    def create_statistics_page(self):
        page = ctk.CTkFrame(self.main_container)
        self.pages["statistics"] = page

        # Header with navigation
        header = ctk.CTkFrame(page, fg_color="#1E40AF", corner_radius=10)
        header.pack(fill="x", pady=(0, 20))

        header_content = ctk.CTkFrame(header, fg_color="transparent")
        header_content.pack(fill="x", padx=20, pady=15)

        title = ctk.CTkLabel(
            header_content,
            text="📊 Live Statistics & Analytics",
            font=ctk.CTkFont(size=22, weight="bold"),
            text_color="white"
        )
        title.pack(side="left")

        nav_buttons = ctk.CTkFrame(header_content, fg_color="transparent")
        nav_buttons.pack(side="right")

        welcome_btn = ctk.CTkButton(
            nav_buttons,
            text="🏠 Welcome",
            command=lambda: self.show_page("welcome"),
            width=100,
            fg_color="#6B7280",
            hover_color="#4B5563"
        )
        welcome_btn.pack(side="left", padx=5)

        monitoring_btn = ctk.CTkButton(
            nav_buttons,
            text="🛡️ Monitoring",
            command=lambda: self.show_page("monitoring"),
            width=100,
            fg_color="#059669",
            hover_color="#047857"
        )
        monitoring_btn.pack(side="left", padx=5)

        # Statistics content
        self.setup_statistics_content(page)

        # Copyright
        self.add_copyright(page)

    def setup_controls(self, parent):
        controls_title = ctk.CTkLabel(
            parent,
            text="Security Controls",
            font=ctk.CTkFont(size=18, weight="bold")
        )
        controls_title.pack(pady=20)

        # File Monitoring Section
        file_section = ctk.CTkFrame(parent)
        file_section.pack(pady=10, padx=20, fill="x")

        file_label = ctk.CTkLabel(
            file_section,
            text="File Integrity Monitoring",
            font=ctk.CTkFont(weight="bold")
        )
        file_label.pack(pady=5)

        self.baseline_btn = ctk.CTkButton(
            file_section,
            text="📊 Create Baseline",
            command=self.create_baseline,
            fg_color="#1E40AF",
            hover_color="#1E3A8A",
            height=40,
            font=ctk.CTkFont(size=12)
        )
        self.baseline_btn.pack(pady=5, fill="x")

        self.monitor_btn = ctk.CTkButton(
            file_section,
            text="🔍 Start File Monitoring",
            command=self.toggle_monitoring,
            fg_color="#059669",
            hover_color="#047857",
            height=40,
            font=ctk.CTkFont(size=12)
        )
        self.monitor_btn.pack(pady=5, fill="x")

        # Keylogger Section
        keylogger_section = ctk.CTkFrame(parent)
        keylogger_section.pack(pady=10, padx=20, fill="x")

        keylogger_label = ctk.CTkLabel(
            keylogger_section,
            text="Behavioral Monitoring",
            font=ctk.CTkFont(weight="bold")
        )
        keylogger_label.pack(pady=5)

        self.keylogger_btn = ctk.CTkButton(
            keylogger_section,
            text="🔑 Start Keylogger",
            command=self.toggle_keylogger,
            fg_color="#7C3AED",
            hover_color="#6D28D9",
            height=40,
            font=ctk.CTkFont(size=12)
        )
        self.keylogger_btn.pack(pady=5, fill="x")

        # Scan directories frame
        scan_frame = ctk.CTkFrame(parent)
        scan_frame.pack(pady=10, padx=20, fill="x")

        scan_label = ctk.CTkLabel(
            scan_frame,
            text="Directories to Monitor:",
            font=ctk.CTkFont(weight="bold")
        )
        scan_label.pack(pady=5)

        self.documents_var = ctk.BooleanVar(value=True)
        self.downloads_var = ctk.BooleanVar(value=True)
        self.desktop_var = ctk.BooleanVar(value=True)

        documents_cb = ctk.CTkCheckBox(scan_frame, text="📁 Documents", variable=self.documents_var)
        documents_cb.pack(anchor="w", pady=2)
        downloads_cb = ctk.CTkCheckBox(scan_frame, text="📥 Downloads", variable=self.downloads_var)
        downloads_cb.pack(anchor="w", pady=2)
        desktop_cb = ctk.CTkCheckBox(scan_frame, text="🖥️ Desktop", variable=self.desktop_var)
        desktop_cb.pack(anchor="w", pady=2)

        # Status panel
        status_frame = ctk.CTkFrame(parent)
        status_frame.pack(pady=20, padx=20, fill="x")

        status_title = ctk.CTkLabel(
            status_frame,
            text="System Status",
            font=ctk.CTkFont(size=14, weight="bold")
        )
        status_title.pack(pady=10)

        self.baseline_status = self.create_status_row(status_frame, "Baseline:", "Not Created")
        self.monitor_status = self.create_status_row(status_frame, "File Monitoring:", "Inactive")
        self.keylogger_status = self.create_status_row(status_frame, "Keylogger:", "Inactive")
        self.files_status = self.create_status_row(status_frame, "Files Tracked:", "0")
        self.threats_status = self.create_status_row(status_frame, "Threats Detected:", "0")

    def setup_logs(self, parent):
        logs_frame = ctk.CTkFrame(parent)
        logs_frame.pack(fill="both", expand=True)

        logs_title = ctk.CTkLabel(
            logs_frame,
            text="📝 Detailed System Logs",
            font=ctk.CTkFont(size=16, weight="bold")
        )
        logs_title.pack(anchor="w", pady=10, padx=20)

        self.logs_text = ctk.CTkTextbox(logs_frame, wrap="word")
        self.logs_text.pack(fill="both", expand=True, padx=20, pady=(0, 10))

        # Add scrollbar
        self.logs_text._textbox.configure(wrap="word")

    def setup_alerts(self, parent):
        alerts_frame = ctk.CTkFrame(parent)
        alerts_frame.pack(fill="both", expand=True)

        alerts_title = ctk.CTkLabel(
            alerts_frame,
            text="🔔 Security Alerts",
            font=ctk.CTkFont(size=16, weight="bold")
        )
        alerts_title.pack(anchor="w", pady=10, padx=20)

        self.alerts_text = ctk.CTkTextbox(alerts_frame, wrap="word")
        self.alerts_text.pack(fill="both", expand=True, padx=20, pady=(0, 10))

        # Quick actions
        actions_frame = ctk.CTkFrame(parent)
        actions_frame.pack(fill="x", pady=10)

        clear_btn = ctk.CTkButton(
            actions_frame,
            text="🔄 Clear Logs",
            command=self.clear_logs,
            height=35,
            font=ctk.CTkFont(size=12)
        )
        clear_btn.pack(pady=5, fill="x", padx=20)

        export_btn = ctk.CTkButton(
            actions_frame,
            text="💾 Export Report",
            command=self.export_report,
            height=35,
            font=ctk.CTkFont(size=12)
        )
        export_btn.pack(pady=5, fill="x", padx=20)

    def setup_statistics_content(self, parent):
        content_frame = ctk.CTkFrame(parent, fg_color="transparent")
        content_frame.pack(fill="both", expand=True, padx=20, pady=20)

        # Two-column layout for statistics
        stats_left = ctk.CTkFrame(content_frame)
        stats_left.pack(side="left", fill="both", expand=True, padx=(0, 10))

        stats_right = ctk.CTkFrame(content_frame)
        stats_right.pack(side="right", fill="both", expand=True, padx=(10, 0))

        # File Activity Statistics
        file_stats_frame = ctk.CTkFrame(stats_left)
        file_stats_frame.pack(fill="both", expand=True, pady=(0, 10))

        file_stats_title = ctk.CTkLabel(
            file_stats_frame,
            text="📈 File Activity Statistics",
            font=ctk.CTkFont(size=16, weight="bold")
        )
        file_stats_title.pack(pady=15)

        self.files_created_stat = self.create_stat_display(file_stats_frame, "Files Created:", "0")
        self.files_modified_stat = self.create_stat_display(file_stats_frame, "Files Modified:", "0")
        self.files_deleted_stat = self.create_stat_display(file_stats_frame, "Files Deleted:", "0")
        self.files_renamed_stat = self.create_stat_display(file_stats_frame, "Files Renamed:", "0")
        self.threats_detected_stat = self.create_stat_display(file_stats_frame, "Threats Detected:", "0",
                                                              color="#DC2626")

        # Keylogger Statistics
        keylogger_stats_frame = ctk.CTkFrame(stats_left)
        keylogger_stats_frame.pack(fill="both", expand=True)

        keylogger_stats_title = ctk.CTkLabel(
            keylogger_stats_frame,
            text="⌨️ Keyboard Activity",
            font=ctk.CTkFont(size=16, weight="bold")
        )
        keylogger_stats_title.pack(pady=15)

        self.keystrokes_stat = self.create_stat_display(keylogger_stats_frame, "Total Keystrokes:", "0")
        self.active_window_stat = self.create_stat_display(keylogger_stats_frame, "Active Window:", "None")

        # Recent Keystrokes
        keystrokes_frame = ctk.CTkFrame(stats_right)
        keystrokes_frame.pack(fill="both", expand=True, pady=(0, 10))

        keystrokes_title = ctk.CTkLabel(
            keystrokes_frame,
            text="🔍 Recent Keystrokes",
            font=ctk.CTkFont(size=16, weight="bold")
        )
        keystrokes_title.pack(pady=15)

        self.keystrokes_text = ctk.CTkTextbox(keystrokes_frame, height=200)
        self.keystrokes_text.pack(fill="both", expand=True, padx=15, pady=(0, 15))
        self.keystrokes_text.insert("1.0", "Keylogger not active. Start keylogger to see keystrokes.")
        self.keystrokes_text.configure(state="disabled")

        # Top Applications
        apps_frame = ctk.CTkFrame(stats_right)
        apps_frame.pack(fill="both", expand=True)

        apps_title = ctk.CTkLabel(
            apps_frame,
            text="📊 Top Applications",
            font=ctk.CTkFont(size=16, weight="bold")
        )
        apps_title.pack(pady=15)

        self.apps_text = ctk.CTkTextbox(apps_frame, height=150)
        self.apps_text.pack(fill="both", expand=True, padx=15, pady=(0, 15))
        self.apps_text.insert("1.0", "No application data available.")
        self.apps_text.configure(state="disabled")

    def create_stat_display(self, parent, label, value, color="#1E40AF"):
        frame = ctk.CTkFrame(parent, fg_color="transparent")
        frame.pack(fill="x", pady=8, padx=20)

        lbl = ctk.CTkLabel(frame, text=label, font=ctk.CTkFont(size=14))
        lbl.pack(side="left")

        val = ctk.CTkLabel(frame, text=value, text_color=color,
                           font=ctk.CTkFont(size=14, weight="bold"))
        val.pack(side="right")
        return val

    def create_status_row(self, parent, label, value):
        frame = ctk.CTkFrame(parent, fg_color="transparent")
        frame.pack(fill="x", pady=3, padx=10)

        lbl = ctk.CTkLabel(frame, text=label, font=ctk.CTkFont(weight="bold"), width=120)
        lbl.pack(side="left")

        val = ctk.CTkLabel(frame, text=value, text_color="#6B7280")
        val.pack(side="right")
        return val

    def add_copyright(self, parent):
        copyright_frame = ctk.CTkFrame(parent, fg_color="transparent")
        copyright_frame.pack(fill="x", pady=10)

        copyright_label = ctk.CTkLabel(
            copyright_frame,
            text="© 2024 Zapped Security Monitor - Educational Purpose Only",
            font=ctk.CTkFont(size=12),
            text_color="#6B7280"
        )
        copyright_label.pack()

    def show_page(self, page_name):
        """Show the specified page and hide others"""
        for name, page in self.pages.items():
            if name == page_name:
                page.pack(fill="both", expand=True)
            else:
                page.pack_forget()

        # Update statistics when showing statistics page
        if page_name == "statistics":
            self.update_statistics_page()

    def update_statistics_page(self):
        """Update all statistics on the statistics page"""
        # Update file statistics
        self.files_created_stat.configure(text=str(self.files_created))
        self.files_modified_stat.configure(text=str(self.files_modified))
        self.files_deleted_stat.configure(text=str(self.files_deleted))
        self.files_renamed_stat.configure(text=str(self.files_renamed))
        self.threats_detected_stat.configure(text=str(self.threat_count))

        # Update keylogger statistics
        stats = self.keylogger.get_stats()
        self.keystrokes_stat.configure(text=str(stats['total_keystrokes']))

        # Update recent keystrokes
        self.keystrokes_text.configure(state="normal")
        self.keystrokes_text.delete("1.0", "end")
        if stats['recent_keystrokes']:
            for keystroke in stats['recent_keystrokes']:
                self.keystrokes_text.insert("end", keystroke + "\n")
        else:
            self.keystrokes_text.insert("1.0", "No recent keystrokes recorded.")
        self.keystrokes_text.configure(state="disabled")

        # Update top applications
        self.apps_text.configure(state="normal")
        self.apps_text.delete("1.0", "end")
        if stats['top_windows']:
            for app, count in stats['top_windows'].items():
                self.apps_text.insert("end", f"{app}: {count} keystrokes\n")
        else:
            self.apps_text.insert("1.0", "No application data available.")
        self.apps_text.configure(state="disabled")

    def update_keylogger_stats(self):
        """Thread-safe update of keylogger statistics"""
        if hasattr(self, 'keystrokes_stat'):
            self.root.after(0, self.update_statistics_page)

    def update_stats(self):
        """Update statistics display"""
        if hasattr(self, 'threats_status'):
            self.threats_status.configure(text=str(self.threat_count))
        self.update_statistics_page()

    # === FILE MONITORING METHODS ===

    def generate_file_hash(self, filepath):
        """Generate SHA-256 hash of a file"""
        try:
            hasher = hashlib.sha256()
            with open(filepath, 'rb') as f:
                for chunk in iter(lambda: f.read(4096), b""):
                    hasher.update(chunk)
            return hasher.hexdigest()
        except Exception as e:
            self.log_message(f"Error hashing {filepath}: {str(e)}")
            return None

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

    def create_baseline(self):
        def run_baseline():
            self.baseline_btn.configure(state="disabled", text="Creating Baseline...")
            self.log_message("Starting baseline creation...")

            directories = self.get_directories_to_scan()
            if not directories:
                self.log_message("❌ No directories selected for monitoring!")
                self.baseline_btn.configure(state="normal", text="📊 Create Baseline")
                return

            baseline_data = {
                'created': datetime.now().isoformat(),
                'files': {},
                'directories': directories
            }

            file_count = 0
            for directory in directories:
                self.log_message(f"Scanning directory: {directory}")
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
                    self.log_message(f"Error scanning {directory}: {str(e)}")

            # Save baseline
            with open('data/baseline.json', 'w') as f:
                json.dump(baseline_data, f, indent=2)

            self.root.after(0, self.finish_baseline, baseline_data, file_count)

        threading.Thread(target=run_baseline, daemon=True).start()

    def finish_baseline(self, baseline_data, file_count):
        self.baseline_data = baseline_data
        self.baseline_status.configure(text=f"Created ({file_count} files)")
        self.files_status.configure(text=str(file_count))
        self.log_message(f"✓ System baseline created with {file_count} files!")
        self.baseline_btn.configure(state="normal", text="📊 Create Baseline")
        self.add_alert("✅ Baseline established - System is ready for monitoring")

    def start_file_monitoring(self):
        """Start real-time file monitoring with watchdog"""
        try:
            directories = self.get_directories_to_scan()
            if not directories:
                self.log_message("❌ No directories selected for monitoring!")
                return

            self.observer = Observer()
            event_handler = EnhancedFileMonitor(self)

            monitored_count = 0
            for directory in directories:
                if os.path.exists(directory):
                    self.observer.schedule(event_handler, directory, recursive=True)
                    self.log_message(f"🔍 Monitoring directory: {directory}")
                    monitored_count += 1
                else:
                    self.log_message(f"❌ Directory not found: {directory}")

            if monitored_count > 0:
                self.observer.start()
                self.is_monitoring = True
                self.monitor_status.configure(text="Active")
                self.monitor_btn.configure(text="🛑 Stop Monitoring", fg_color="#DC2626", hover_color="#B91C1C")
                self.log_message(f"✅ Real-time monitoring started on {monitored_count} directories")
                self.add_alert("🟢 Monitoring activated - Watching for ALL file/folder changes")
            else:
                self.log_message("❌ No valid directories to monitor!")

        except Exception as e:
            self.log_message(f"❌ Error starting file monitoring: {str(e)}")

    def stop_file_monitoring(self):
        """Stop real-time file monitoring"""
        if self.observer:
            self.observer.stop()
            self.observer.join()
            self.observer = None

        self.is_monitoring = False
        self.monitor_status.configure(text="Inactive")
        self.monitor_btn.configure(text="🔍 Start Monitoring", fg_color="#059669", hover_color="#047857")
        self.log_message("File monitoring stopped")
        self.add_alert("🟡 Monitoring stopped")

    def toggle_monitoring(self):
        if not self.is_monitoring:
            self.start_file_monitoring()
        else:
            self.stop_file_monitoring()

    def toggle_keylogger(self):
        if not self.keylogger.is_logging:
            if self.keylogger.start_logging():
                self.keylogger_status.configure(text="Active")
                self.keylogger_btn.configure(text="🔑 Stop Keylogger", fg_color="#DC2626")
                self.add_alert("🔑 Keylogger started - Monitoring keyboard activity")
        else:
            self.keylogger.stop_logging()
            self.keylogger_status.configure(text="Inactive")
            self.keylogger_btn.configure(text="🔑 Start Keylogger", fg_color="#7C3AED")
            self.add_alert("🔑 Keylogger stopped")

    def add_alert(self, message, alert_type="info"):
        timestamp = datetime.now().strftime("%H:%M:%S")

        if alert_type == "threat":
            formatted_message = f"[{timestamp}] 🚨 {message}"
        else:
            formatted_message = f"[{timestamp}] {message}"

        self.alerts_text.insert("end", formatted_message + "\n")
        self.alerts_text.see("end")

        # Update statistics based on alert type
        if "created" in message.lower() and "folder" not in message.lower():
            self.files_created += 1
        elif "modified" in message.lower():
            self.files_modified += 1
        elif "deleted" in message.lower():
            self.files_deleted += 1
        elif "renamed" in message.lower():
            self.files_renamed += 1

        self.update_stats()

    def log_message(self, message):
        timestamp = datetime.now().strftime("%H:%M:%S")
        self.logs_text.insert("end", f"[{timestamp}] {message}\n")
        self.logs_text.see("end")

    def clear_logs(self):
        self.alerts_text.delete("1.0", "end")
        self.logs_text.delete("1.0", "end")
        self.log_message("Logs cleared")

    def export_report(self):
        try:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"reports/zapped_report_{timestamp}.txt"

            os.makedirs('reports', exist_ok=True)

            with open(filename, 'w') as f:
                f.write("ZAPPED SECURITY REPORT\n")
                f.write("=" * 50 + "\n")
                f.write(f"Generated: {datetime.now()}\n\n")

                f.write("FILE ACTIVITY STATISTICS:\n")
                f.write(f"Files Created: {self.files_created}\n")
                f.write(f"Files Modified: {self.files_modified}\n")
                f.write(f"Files Deleted: {self.files_deleted}\n")
                f.write(f"Files Renamed: {self.files_renamed}\n")
                f.write(f"Threats Detected: {self.threat_count}\n\n")

                f.write("KEYLOGGER STATISTICS:\n")
                stats = self.keylogger.get_stats()
                f.write(f"Total Keystrokes: {stats['total_keystrokes']}\n")
                f.write("Top Applications:\n")
                for app, count in stats['top_windows'].items():
                    f.write(f"  {app}: {count} keystrokes\n")
                f.write("\n")

                f.write("SECURITY ALERTS:\n")
                f.write(self.alerts_text.get("1.0", "end-1c"))
                f.write("\n\nDETAILED LOGS:\n")
                f.write(self.logs_text.get("1.0", "end-1c"))

            self.log_message(f"✅ Report exported: {filename}")
            self.add_alert(f"📄 Report saved: {filename}")
        except Exception as e:
            self.log_message(f"❌ Export error: {str(e)}")

    def run(self):
        self.log_message("🚀 Zapped Advanced Security Monitor initialized!")
        self.log_message("📁 Select directories and create a baseline to start monitoring")
        self.log_message("🔑 Keylogger ready - Start to monitor keyboard activity")
        self.root.mainloop()

    def __del__(self):
        if hasattr(self, 'observer') and self.observer:
            self.observer.stop()
            self.observer.join()
        if hasattr(self, 'keylogger'):
            self.keylogger.stop_logging()