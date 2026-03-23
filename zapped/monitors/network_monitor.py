# zapped/monitors/network_monitor.py
import socket
import psutil
import threading
import time
from datetime import datetime
from collections import defaultdict
import logging

logger = logging.getLogger(__name__)


class NetworkMonitor:
    """Network traffic and connection monitoring"""

    def __init__(self, app):
        self.app = app
        self.is_monitoring = False
        self.monitor_thread = None
        self.connection_stats = defaultdict(int)
        self.suspicious_connections = []

        # Known malicious/suspicious ports
        self.suspicious_ports = {
            4444: 'Metasploit/Backdoor',
            6667: 'IRC (often used by bots)',
            31337: 'Back Orifice',
            12345: 'NetBus',
            54321: 'Back Orifice 2000',
            22: 'SSH Brute Force',
            3389: 'RDP Attacks',
            5900: 'VNC Attacks',
            23: 'Telnet (insecure)',
            21: 'FTP (insecure)',
            25: 'SMTP (spam)',
            1433: 'MSSQL Attacks',
            3306: 'MySQL Attacks',
            8080: 'Proxy/Webshell'
        }

        # Known malicious IP ranges (simplified)
        self.suspicious_ip_ranges = [
            '10.0.0.', '192.168.', '172.16.', '172.17.', '172.18.', '172.19.',
            '172.20.', '172.21.', '172.22.', '172.23.', '172.24.', '172.25.',
            '172.26.', '172.27.', '172.28.', '172.29.', '172.30.', '172.31.'
        ]

        self.connection_history = []
        self.port_scan_threshold = 10  # Max connections from same IP in 1 minute
        self.ip_connection_counts = defaultdict(list)

    def start_monitoring(self):
        """Start network monitoring"""
        if not self.is_monitoring:
            self.is_monitoring = True
            self.monitor_thread = threading.Thread(target=self._monitor_network, daemon=True)
            self.monitor_thread.start()
            logger.info("Network monitoring started")
            return True
        return False

    def stop_monitoring(self):
        """Stop network monitoring"""
        self.is_monitoring = False
        if self.monitor_thread:
            self.monitor_thread.join(timeout=2)
        logger.info("Network monitoring stopped")

    def _monitor_network(self):
        """Main network monitoring loop"""
        while self.is_monitoring:
            try:
                # Get current network connections
                connections = psutil.net_connections(kind='inet')

                # Analyze connections
                self._analyze_connections(connections)

                # Check for port scans
                self._detect_port_scans()

                # Log suspicious activity
                self._log_suspicious_activity()

                # Update stats every 5 seconds
                time.sleep(5)

            except Exception as e:
                logger.error(f"Network monitoring error: {e}")
                time.sleep(10)

    def _analyze_connections(self, connections):
        """Analyze network connections for suspicious patterns"""
        current_time = time.time()

        for conn in connections:
            try:
                if conn.raddr:  # Has remote address
                    ip = conn.raddr.ip
                    port = conn.raddr.port

                    # Record connection
                    conn_record = {
                        'timestamp': current_time,
                        'ip': ip,
                        'port': port,
                        'status': conn.status,
                        'pid': conn.pid,
                        'local_port': conn.laddr.port if conn.laddr else None
                    }

                    self.connection_history.append(conn_record)

                    # Check for suspicious ports
                    if port in self.suspicious_ports:
                        self._add_suspicious_connection(
                            ip, port,
                            f"Suspicious port {port} ({self.suspicious_ports[port]})"
                        )

                    # Check for internal IP connections (potential lateral movement)
                    if any(ip.startswith(range_prefix) for range_prefix in self.suspicious_ip_ranges):
                        if ip not in ['127.0.0.1', '::1']:  # Skip localhost
                            self._add_suspicious_connection(
                                ip, port,
                                f"Internal network connection from {ip}"
                            )

                    # Track connection counts for port scan detection
                    self.ip_connection_counts[ip].append(current_time)

            except Exception as e:
                continue

    def _detect_port_scans(self):
        """Detect potential port scanning activity"""
        current_time = time.time()
        scan_threshold = 60  # 1 minute window

        for ip, timestamps in list(self.ip_connection_counts.items()):
            # Remove old timestamps
            recent_timestamps = [t for t in timestamps if current_time - t < scan_threshold]
            self.ip_connection_counts[ip] = recent_timestamps

            # Check if threshold exceeded
            if len(recent_timestamps) > self.port_scan_threshold:
                self._add_suspicious_connection(
                    ip, None,
                    f"Possible port scan detected: {len(recent_timestamps)} connections in 60 seconds"
                )

                # Clear after detection
                self.ip_connection_counts[ip] = []

    def _add_suspicious_connection(self, ip, port, reason):
        """Add suspicious connection to alert list"""
        alert = {
            'timestamp': datetime.now().isoformat(),
            'ip': ip,
            'port': port,
            'reason': reason,
            'threat_level': 'high'
        }

        # Avoid duplicate alerts
        for existing in self.suspicious_connections[-10:]:  # Check last 10
            if (existing['ip'] == ip and existing['reason'] == reason and
                    existing['port'] == port):
                return

        self.suspicious_connections.append(alert)

        # Notify app
        if hasattr(self.app, 'add_alert'):
            self.app.add_alert(f"🌐 Network Threat: {reason}", "threat")

        logger.warning(f"Suspicious connection: {reason}")

    def _log_suspicious_activity(self):
        """Log any suspicious activity found"""
        # Clean old alerts (keep last 100)
        if len(self.suspicious_connections) > 100:
            self.suspicious_connections = self.suspicious_connections[-100:]

    def get_connection_stats(self):
        """Get current connection statistics"""
        stats = {
            'total_connections': len(self.connection_history),
            'suspicious_count': len(self.suspicious_connections),
            'unique_ips': len(set(c['ip'] for c in self.connection_history if 'ip' in c)),
            'current_connections': len(psutil.net_connections(kind='inet')),
            'recent_alerts': self.suspicious_connections[-10:]  # Last 10 alerts
        }
        return stats

    def get_active_connections(self):
        """Get currently active network connections"""
        try:
            connections = []
            for conn in psutil.net_connections(kind='inet'):
                if conn.raddr:
                    connections.append({
                        'local': f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "N/A",
                        'remote': f"{conn.raddr.ip}:{conn.raddr.port}",
                        'status': conn.status,
                        'pid': conn.pid,
                        'process': self._get_process_name(conn.pid)
                    })
            return connections
        except:
            return []

    def _get_process_name(self, pid):
        """Get process name from PID"""
        try:
            if pid:
                proc = psutil.Process(pid)
                return proc.name()
        except:
            pass
        return "Unknown"

    def clear_history(self):
        """Clear connection history"""
        self.connection_history.clear()
        self.suspicious_connections.clear()
        self.ip_connection_counts.clear()