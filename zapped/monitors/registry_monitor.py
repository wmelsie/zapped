# zapped/monitors/registry_monitor.py
import os
import logging
import json
from datetime import datetime
import threading
import time

logger = logging.getLogger(__name__)

# Windows registry monitoring (conditional import)
try:
    import winreg

    WINDOWS_AVAILABLE = True
except ImportError:
    WINDOWS_AVAILABLE = False
    logger.warning("Windows registry monitoring not available on this platform")


class RegistryMonitor:
    """Windows registry change monitoring"""

    def __init__(self, app):
        self.app = app
        self.is_monitoring = False
        self.monitor_thread = None
        self.registry_baseline = {}
        self.registry_changes = []

        # Critical registry keys to monitor
        self.critical_keys = [
            # Startup locations
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            r"Software\Microsoft\Windows\CurrentVersion\RunServices",

            # Browser settings
            r"Software\Microsoft\Internet Explorer\Main",
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",

            # Security settings
            r"System\CurrentControlSet\Control\SecurityProviders",
            r"Software\Microsoft\Windows Defender",

            # Service configurations
            r"System\CurrentControlSet\Services",

            # Policy settings
            r"Software\Microsoft\Windows\CurrentVersion\Policies",

            # Network settings
            r"System\CurrentControlSet\Services\Tcpip\Parameters",

            # File associations
            r"Software\Classes"
        ]

        # Suspicious registry values
        self.suspicious_values = [
            'powershell', 'cmd', 'wscript', 'cscript', 'mshta',
            'regsvr32', 'rundll32', 'certutil', 'bitsadmin',
            'javascript:', 'vbscript:', 'http://', 'https://'
        ]

    def is_windows(self):
        """Check if running on Windows"""
        return WINDOWS_AVAILABLE and os.name == 'nt'

    def start_monitoring(self):
        """Start registry monitoring"""
        if not self.is_windows():
            logger.warning("Registry monitoring only available on Windows")
            return False

        if not self.is_monitoring:
            self.is_monitoring = True
            self.monitor_thread = threading.Thread(target=self._monitor_registry, daemon=True)
            self.monitor_thread.start()
            logger.info("Registry monitoring started")
            return True
        return False

    def stop_monitoring(self):
        """Stop registry monitoring"""
        self.is_monitoring = False
        if self.monitor_thread:
            self.monitor_thread.join(timeout=2)
        logger.info("Registry monitoring stopped")

    def _monitor_registry(self):
        """Main registry monitoring loop"""
        # Create initial baseline
        self._create_baseline()

        while self.is_monitoring:
            try:
                # Check for registry changes
                self._check_registry_changes()

                # Check every 10 seconds
                time.sleep(10)

            except Exception as e:
                logger.error(f"Registry monitoring error: {e}")
                time.sleep(30)

    def _create_baseline(self):
        """Create baseline of critical registry keys"""
        if not self.is_windows():
            return

        for key_path in self.critical_keys:
            try:
                # Try HKEY_CURRENT_USER
                try:
                    key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_READ)
                    values = self._read_registry_key(key)
                    self.registry_baseline[f"HKCU\\{key_path}"] = values
                    winreg.CloseKey(key)
                except:
                    pass

                # Try HKEY_LOCAL_MACHINE
                try:
                    key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_READ)
                    values = self._read_registry_key(key)
                    self.registry_baseline[f"HKLM\\{key_path}"] = values
                    winreg.CloseKey(key)
                except:
                    pass

            except Exception as e:
                logger.debug(f"Failed to read registry key {key_path}: {e}")

    def _read_registry_key(self, key):
        """Read all values from a registry key"""
        values = {}
        index = 0
        while True:
            try:
                name, value, type_ = winreg.EnumValue(key, index)
                values[name] = {
                    'value': str(value),
                    'type': type_
                }
                index += 1
            except OSError:
                break
        return values

    def _check_registry_changes(self):
        """Check for registry changes from baseline"""
        if not self.is_windows():
            return

        current_state = {}

        # Read current state
        for key_path in self.critical_keys:
            try:
                # HKEY_CURRENT_USER
                try:
                    key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_READ)
                    values = self._read_registry_key(key)
                    current_state[f"HKCU\\{key_path}"] = values
                    winreg.CloseKey(key)
                except:
                    current_state[f"HKCU\\{key_path}"] = {}

                # HKEY_LOCAL_MACHINE
                try:
                    key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_READ)
                    values = self._read_registry_key(key)
                    current_state[f"HKLM\\{key_path}"] = values
                    winreg.CloseKey(key)
                except:
                    current_state[f"HKLM\\{key_path}"] = {}

            except Exception as e:
                logger.debug(f"Failed to check registry key {key_path}: {e}")

        # Compare with baseline
        for full_key_path, baseline_values in self.registry_baseline.items():
            current_values = current_state.get(full_key_path, {})

            # Check for new values
            for value_name, value_data in current_values.items():
                if value_name not in baseline_values:
                    self._add_registry_change(
                        full_key_path,
                        value_name,
                        None,
                        value_data['value'],
                        "New registry value created"
                    )

                    # Check if suspicious
                    if any(suspicious in str(value_data['value']).lower()
                           for suspicious in self.suspicious_values):
                        self._add_registry_change(
                            full_key_path,
                            value_name,
                            None,
                            value_data['value'],
                            "SUSPICIOUS: New registry value with suspicious content",
                            'critical'
                        )

            # Check for modified values
            for value_name, baseline_data in baseline_values.items():
                if value_name in current_values:
                    current_value = current_values[value_name]['value']
                    baseline_value = baseline_data['value']

                    if current_value != baseline_value:
                        self._add_registry_change(
                            full_key_path,
                            value_name,
                            baseline_value,
                            current_value,
                            "Registry value modified"
                        )

        # Update baseline (optional - could keep original)
        # self.registry_baseline = current_state

    def _add_registry_change(self, key_path, value_name, old_value, new_value, reason, threat_level='medium'):
        """Add registry change to alert list"""
        change = {
            'timestamp': datetime.now().isoformat(),
            'key': key_path,
            'value': value_name,
            'old_value': str(old_value)[:200] if old_value else None,
            'new_value': str(new_value)[:200],
            'reason': reason,
            'threat_level': threat_level
        }

        # Avoid duplicates
        for existing in self.registry_changes[-10:]:
            if (existing['key'] == key_path and
                    existing['value'] == value_name and
                    existing['new_value'] == str(new_value)[:200]):
                return

        self.registry_changes.append(change)

        if hasattr(self.app, 'add_alert'):
            icon = "🔴" if threat_level == 'critical' else "🟡"
            self.app.add_alert(f"{icon} Registry Change: {reason}", "threat")

        logger.warning(f"Registry change: {reason}")

    def get_registry_changes(self):
        """Get recent registry changes"""
        return self.registry_changes[-50:]  # Last 50 changes

    def save_baseline(self, filepath=None):
        """Save registry baseline to file"""
        if not filepath:
            filepath = os.path.join('data', 'registry_baseline.json')

        try:
            os.makedirs(os.path.dirname(filepath), exist_ok=True)
            with open(filepath, 'w') as f:
                json.dump({
                    'timestamp': datetime.now().isoformat(),
                    'baseline': self.registry_baseline
                }, f, indent=2)
            logger.info(f"Registry baseline saved to {filepath}")
            return True
        except Exception as e:
            logger.error(f"Failed to save registry baseline: {e}")
            return False

    def load_baseline(self, filepath=None):
        """Load registry baseline from file"""
        if not filepath:
            filepath = os.path.join('data', 'registry_baseline.json')

        try:
            if os.path.exists(filepath):
                with open(filepath, 'r') as f:
                    data = json.load(f)
                    self.registry_baseline = data.get('baseline', {})
                logger.info(f"Registry baseline loaded from {filepath}")
                return True
        except Exception as e:
            logger.error(f"Failed to load registry baseline: {e}")

        return False