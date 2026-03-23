# zapped/monitors/process_monitor.py
import psutil
import threading
import time
from datetime import datetime
import os
import logging
from collections import defaultdict

logger = logging.getLogger(__name__)


class ProcessMonitor:
    """Process and system resource monitoring"""

    def __init__(self, app):
        self.app = app
        self.is_monitoring = False
        self.monitor_thread = None
        self.process_history = defaultdict(list)
        self.suspicious_processes = []

        # Suspicious process names/patterns
        self.suspicious_names = [
            'cmd.exe', 'powershell.exe', 'wscript.exe', 'cscript.exe',
            'mshta.exe', 'regsvr32.exe', 'rundll32.exe', 'certutil.exe',
            'bitsadmin.exe', 'wmic.exe', 'schtasks.exe', 'taskkill.exe'
        ]

        # Suspicious command line patterns
        self.suspicious_patterns = [
            'powershell -e', 'powershell -enc', 'cmd /c',
            'wscript.shell', 'shell.application',
            'regsvr32 /s /u', 'rundll32 javascript:',
            'certutil -urlcache -split -f', 'bitsadmin /transfer'
        ]

        # Resource usage thresholds
        self.cpu_threshold = 80  # 80% CPU usage
        self.memory_threshold = 80  # 80% memory usage
        self.process_count_threshold = 200  # Too many processes

    def start_monitoring(self):
        """Start process monitoring"""
        if not self.is_monitoring:
            self.is_monitoring = True
            self.monitor_thread = threading.Thread(target=self._monitor_processes, daemon=True)
            self.monitor_thread.start()
            logger.info("Process monitoring started")
            return True
        return False

    def stop_monitoring(self):
        """Stop process monitoring"""
        self.is_monitoring = False
        if self.monitor_thread:
            self.monitor_thread.join(timeout=2)
        logger.info("Process monitoring stopped")

    def _monitor_processes(self):
        """Main process monitoring loop"""
        while self.is_monitoring:
            try:
                # Monitor system resources
                self._monitor_resources()

                # Monitor suspicious processes
                self._monitor_suspicious_processes()

                # Monitor process creation
                self._monitor_new_processes()

                # Update every 3 seconds
                time.sleep(3)

            except Exception as e:
                logger.error(f"Process monitoring error: {e}")
                time.sleep(5)

    def _monitor_resources(self):
        """Monitor system resource usage"""
        # CPU usage
        cpu_percent = psutil.cpu_percent(interval=1)
        if cpu_percent > self.cpu_threshold:
            self._add_resource_alert(
                f"High CPU usage: {cpu_percent}%",
                'high' if cpu_percent > 90 else 'medium'
            )

        # Memory usage
        memory = psutil.virtual_memory()
        if memory.percent > self.memory_threshold:
            self._add_resource_alert(
                f"High memory usage: {memory.percent}%",
                'high' if memory.percent > 90 else 'medium'
            )

        # Process count
        process_count = len(psutil.pids())
        if process_count > self.process_count_threshold:
            self._add_resource_alert(
                f"High process count: {process_count}",
                'medium'
            )

    def _monitor_suspicious_processes(self):
        """Monitor for suspicious running processes"""
        for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
            try:
                proc_info = proc.info
                process_name = proc_info['name'].lower() if proc_info['name'] else ""
                cmdline = ' '.join(proc_info['cmdline']) if proc_info['cmdline'] else ""

                # Check for suspicious names
                if any(suspicious in process_name for suspicious in self.suspicious_names):
                    self._add_process_alert(
                        proc_info['pid'],
                        process_name,
                        f"Suspicious process name: {process_name}",
                        'medium'
                    )

                # Check for suspicious command line patterns
                if cmdline:
                    for pattern in self.suspicious_patterns:
                        if pattern.lower() in cmdline.lower():
                            self._add_process_alert(
                                proc_info['pid'],
                                process_name,
                                f"Suspicious command line pattern: {pattern}",
                                'high'
                            )
                            break

                # Check for hidden/obfuscated processes
                if self._is_hidden_process(proc_info['pid']):
                    self._add_process_alert(
                        proc_info['pid'],
                        process_name,
                        "Potential hidden process",
                        'high'
                    )

            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

    def _monitor_new_processes(self):
        """Monitor for newly created processes"""
        current_pids = set(psutil.pids())

        # Compare with previous scan (simplified)
        if hasattr(self, 'previous_pids'):
            new_pids = current_pids - self.previous_pids

            for pid in new_pids:
                try:
                    proc = psutil.Process(pid)
                    proc_info = proc.as_dict(attrs=['pid', 'name', 'create_time', 'cmdline'])

                    # Alert on new suspicious processes
                    process_name = proc_info['name'].lower() if proc_info['name'] else ""
                    if any(suspicious in process_name for suspicious in self.suspicious_names):
                        self._add_process_alert(
                            pid,
                            process_name,
                            f"New suspicious process created: {process_name}",
                            'high'
                        )

                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue

        self.previous_pids = current_pids

    def _is_hidden_process(self, pid):
        """Check if process might be hidden (simplified)"""
        try:
            proc = psutil.Process(pid)

            # Check for processes with no parent (could be hidden)
            if proc.ppid() == 0 and pid != 0:
                return True

            # Check for processes with unusual paths
            exe_path = proc.exe()
            if exe_path and ('temp' in exe_path.lower() or 'appdata' in exe_path.lower()):
                return True

        except:
            pass

        return False

    def _add_resource_alert(self, message, threat_level):
        """Add resource alert"""
        alert = {
            'timestamp': datetime.now().isoformat(),
            'type': 'resource',
            'message': message,
            'threat_level': threat_level
        }

        # Avoid duplicates
        for existing in self.suspicious_processes[-5:]:
            if (existing.get('message') == message and
                    existing.get('type') == 'resource'):
                return

        self.suspicious_processes.append(alert)

        if hasattr(self.app, 'add_alert'):
            icon = "🚨" if threat_level == 'high' else "⚠️"
            self.app.add_alert(f"{icon} System Alert: {message}", "threat")

    def _add_process_alert(self, pid, process_name, reason, threat_level):
        """Add process alert"""
        alert = {
            'timestamp': datetime.now().isoformat(),
            'type': 'process',
            'pid': pid,
            'process': process_name,
            'reason': reason,
            'threat_level': threat_level
        }

        # Avoid duplicates
        for existing in self.suspicious_processes[-10:]:
            if (existing.get('pid') == pid and
                    existing.get('reason') == reason):
                return

        self.suspicious_processes.append(alert)

        if hasattr(self.app, 'add_alert'):
            icon = "🦠" if threat_level == 'high' else "⚠️"
            self.app.add_alert(f"{icon} Process Alert: {reason}", "threat")

    def get_system_stats(self):
        """Get current system statistics"""
        try:
            cpu_percent = psutil.cpu_percent(interval=0.5)
            memory = psutil.virtual_memory()
            disk = psutil.disk_usage('/')

            return {
                'cpu_usage': cpu_percent,
                'memory_usage': memory.percent,
                'memory_total': memory.total,
                'memory_used': memory.used,
                'disk_usage': disk.percent,
                'disk_total': disk.total,
                'disk_used': disk.used,
                'process_count': len(psutil.pids()),
                'boot_time': datetime.fromtimestamp(psutil.boot_time()).isoformat(),
                'suspicious_process_count': len([p for p in self.suspicious_processes if p['type'] == 'process'])
            }
        except:
            return {}

    def get_process_list(self, limit=50):
        """Get list of running processes"""
        processes = []
        try:
            for proc in psutil.process_iter(['pid', 'name', 'cpu_percent', 'memory_percent', 'create_time', 'status']):
                try:
                    proc_info = proc.info
                    processes.append({
                        'pid': proc_info['pid'],
                        'name': proc_info['name'] or 'Unknown',
                        'cpu': proc_info['cpu_percent'],
                        'memory': proc_info['memory_percent'],
                        'created': datetime.fromtimestamp(proc_info['create_time']).isoformat() if proc_info[
                            'create_time'] else 'Unknown',
                        'status': proc_info['status']
                    })

                    if len(processes) >= limit:
                        break

                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        except:
            pass

        return processes

    def kill_process(self, pid):
        """Kill a process by PID"""
        try:
            proc = psutil.Process(pid)
            proc.terminate()

            # Wait and force kill if needed
            try:
                proc.wait(timeout=3)
            except:
                proc.kill()

            return True
        except Exception as e:
            logger.error(f"Failed to kill process {pid}: {e}")
            return False