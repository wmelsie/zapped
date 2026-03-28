# zapped/alerts/email_alert.py
import smtplib
import ssl
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import json
import os
import logging
from datetime import datetime
import threading
import time
from typing import List, Dict, Optional
import re

logger = logging.getLogger(__name__)


class EmailAlertSystem:
    """Enhanced email alert system with better error handling and professional templates"""

    def __init__(self, config_path=None):
        """
        Initialize the email alert system

        Args:
            config_path: Path to email configuration file
        """
        self.config = self._load_config(config_path)
        self.is_enabled = self.config.get('enabled', False)
        self.last_sent_time = {}
        self.smtp_server = None
        self.lock = threading.Lock()  # Thread safety
        self.setup_logging()
        self.validate_config()

        if self.is_enabled:
            logger.info(f"Email alert system initialized for {self.config['smtp_server']}")

    def setup_logging(self):
        """Setup logging for email system"""
        if not os.path.exists('logs'):
            os.makedirs('logs', exist_ok=True)

        self.email_logger = logging.getLogger('zapped_email')
        if not self.email_logger.handlers:
            handler = logging.FileHandler('logs/email_alerts.log', encoding='utf-8')
            formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
            handler.setFormatter(formatter)
            self.email_logger.addHandler(handler)
            self.email_logger.setLevel(logging.INFO)

    def validate_config(self):
        """Validate email configuration"""
        if not self.is_enabled:
            self.email_logger.info("Email alerts are disabled in configuration")
            return

        required_fields = ['sender_email', 'receiver_emails', 'smtp_server']
        missing_fields = []

        for field in required_fields:
            if not self.config.get(field):
                missing_fields.append(field)

        if missing_fields:
            error_msg = f"Missing required config fields: {', '.join(missing_fields)}"
            self.email_logger.error(error_msg)
            self.is_enabled = False
            return

        if not self.config['receiver_emails']:
            self.email_logger.error("No receiver emails configured")
            self.is_enabled = False
            return

        # Validate email format
        for email in [self.config['sender_email']] + self.config['receiver_emails']:
            if not self._is_valid_email(email):
                self.email_logger.warning(f"Invalid email format: {email}")

        self.email_logger.info("Email configuration validated successfully")

    def _is_valid_email(self, email):
        """Simple email validation"""
        pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        return re.match(pattern, email) is not None

    def _load_config(self, config_path):
        """Load email configuration with better defaults"""
        default_config = {
            'enabled': False,
            'smtp_server': 'smtp.gmail.com',
            'smtp_port': 587,
            'use_tls': True,
            'use_ssl': False,
            'username': '',
            'password': '',
            'sender_email': '',
            'receiver_emails': [],
            'alert_levels': ['critical', 'high', 'medium'],
            'send_interval': 300,
            'daily_report_time': '18:00',
            'test_mode': False,
            'max_retries': 3,
            'timeout': 30,
            'log_all_emails': True,
            'email_templates': {
                'critical': '#D32F2F',  # Dark Red
                'high': '#FF5722',  # Deep Orange
                'medium': '#FF9800',  # Orange
                'low': '#4CAF50',  # Green
                'info': '#2196F3',  # Blue
                'test': '#9C27B0'  # Purple for tests
            }
        }

        # Load from file if exists
        if config_path and os.path.exists(config_path):
            try:
                with open(config_path, 'r') as f:
                    user_config = json.load(f)
                    default_config.update(user_config)
                    logger.info(f"Loaded email config from {config_path}")
            except Exception as e:
                logger.error(f"Failed to load email config: {e}")
                # Create backup of corrupted config
                self._backup_config(config_path)

        # Load from environment variables
        self._load_from_env(default_config)

        # Clean password (remove spaces for Gmail app passwords)
        if default_config.get('password'):
            default_config['password'] = default_config['password'].strip()

        return default_config

    def _backup_config(self, config_path):
        """Backup corrupted config file"""
        try:
            import shutil
            backup_path = config_path + '.backup'
            shutil.copy2(config_path, backup_path)
            logger.warning(f"Backed up corrupted config to {backup_path}")
        except:
            pass

    def _load_from_env(self, config):
        """Load configuration from environment variables"""
        env_mapping = {
            'ZAPPED_SMTP_SERVER': 'smtp_server',
            'ZAPPED_SMTP_PORT': 'smtp_port',
            'ZAPPED_EMAIL_USERNAME': 'username',
            'ZAPPED_EMAIL_PASSWORD': 'password',
            'ZAPPED_SENDER_EMAIL': 'sender_email',
            'ZAPPED_EMAIL_ENABLED': 'enabled'
        }

        for env_var, config_key in env_mapping.items():
            env_value = os.getenv(env_var)
            if env_value:
                self._apply_env_value(config, config_key, env_value)

        # Handle comma-separated emails
        emails_env = os.getenv('ZAPPED_RECEIVER_EMAILS')
        if emails_env:
            config['receiver_emails'] = [email.strip() for email in emails_env.split(',')]

    def _apply_env_value(self, config, key, value):
        """Apply environment variable value to config with type conversion"""
        if key in ['smtp_port', 'send_interval', 'max_retries', 'timeout']:
            try:
                config[key] = int(value)
            except:
                pass
        elif key == 'enabled':
            config[key] = value.lower() in ['true', '1', 'yes', 'on']
        else:
            config[key] = value

    def test_connection(self):
        """Test SMTP connection with detailed diagnostics"""
        if not self.is_enabled:
            return False, "Email alerts not enabled in configuration"

        if not self.config.get('username') or not self.config.get('password'):
            return False, "Username or password not configured"

        server = None
        try:
            # Connection test
            test_result = self._perform_smtp_test()
            return test_result

        except Exception as e:
            error_msg = f"Connection test failed: {str(e)}"
            self.email_logger.error(error_msg)
            return False, error_msg

    def _perform_smtp_test(self):
        """Perform actual SMTP connection test"""
        server = None
        try:
            server_type = "SSL" if self.config.get('use_ssl') else "TLS" if self.config.get('use_tls') else "Plain"
            self.email_logger.info(
                f"Testing {server_type} connection to {self.config['smtp_server']}:{self.config['smtp_port']}")

            if self.config.get('use_ssl', False):
                context = ssl.create_default_context()
                server = smtplib.SMTP_SSL(
                    self.config['smtp_server'],
                    self.config['smtp_port'],
                    context=context,
                    timeout=self.config.get('timeout', 30)
                )
            elif self.config.get('use_tls', True):
                server = smtplib.SMTP(
                    self.config['smtp_server'],
                    self.config['smtp_port'],
                    timeout=self.config.get('timeout', 30)
                )
                server.starttls()
            else:
                server = smtplib.SMTP(
                    self.config['smtp_server'],
                    self.config['smtp_port'],
                    timeout=self.config.get('timeout', 30)
                )

            # Login
            server.login(self.config['username'], self.config['password'])

            # Test send capability
            test_msg = MIMEMultipart('alternative')
            test_msg['Subject'] = "Zapped Security Monitor - Connection Test"
            test_msg['From'] = self.config['sender_email']
            test_msg['To'] = self.config['sender_email']  # Send to self for test

            text = "Zapped Security Monitor - Connection Test Successful"
            html = """<html><body><h2>✅ Connection Test Successful</h2><p>Your Zapped email configuration is working correctly.</p></body></html>"""

            test_msg.attach(MIMEText(text, 'plain'))
            test_msg.attach(MIMEText(html, 'html'))

            server.send_message(test_msg)
            server.quit()

            success_msg = f"✅ SMTP connection successful ({self.config['smtp_server']}:{self.config['smtp_port']})"
            self.email_logger.info(success_msg)
            return True, success_msg

        except smtplib.SMTPAuthenticationError as e:
            error_msg = self._handle_auth_error(e)
            return False, error_msg
        except smtplib.SMTPConnectError as e:
            error_msg = f"Connection failed: {e}. Check firewall and network settings."
            return False, error_msg
        except Exception as e:
            error_msg = f"Connection error: {e}"
            return False, error_msg
        finally:
            if server:
                try:
                    server.quit()
                except:
                    pass

    def _handle_auth_error(self, error):
        """Handle authentication errors with helpful messages"""
        error_msg = f"Authentication failed: {error}\n"

        if 'gmail' in self.config['smtp_server'].lower():
            error_msg += "\n🔧 Gmail Troubleshooting Guide:\n"
            error_msg += "1. Enable 2-Step Verification in your Google Account\n"
            error_msg += "2. Generate an App Password at: https://myaccount.google.com/apppasswords\n"
            error_msg += "3. Select 'Mail' as the app and 'Windows Computer' as the device\n"
            error_msg += "4. Use the 16-character app password (remove any spaces)\n"
            error_msg += "5. Make sure 'Less secure app access' is NOT enabled (deprecated)\n"
        elif 'outlook' in self.config['smtp_server'].lower() or 'office365' in self.config['smtp_server'].lower():
            error_msg += "\n🔧 Outlook/Office 365 Troubleshooting:\n"
            error_msg += "1. Enable SMTP AUTH in Microsoft 365 admin center\n"
            error_msg += "2. Use your normal password (not app password)\n"
            error_msg += "3. Ensure account allows less secure apps if needed\n"

        return error_msg

    def send_alert(self, subject, message, alert_level='medium', alert_type='security'):
        """
        Send an email alert with thread safety

        Args:
            subject: Email subject
            message: Alert message content
            alert_level: Alert level (critical, high, medium, low, info)
            alert_type: Type of alert (security, test, daily_report)

        Returns:
            bool: True if alert was queued for sending
        """
        if not self.is_enabled:
            self.email_logger.debug("Email alerts disabled, not sending")
            return False

        # Check alert level threshold
        if alert_level not in self.config['alert_levels']:
            self.email_logger.debug(f"Alert level '{alert_level}' below threshold, not sending")
            return False

        # Rate limiting check
        if not self._check_rate_limit(subject, alert_level):
            return False

        # Send in background thread
        thread = threading.Thread(
            target=self._send_with_retry,
            args=(subject, message, alert_level, alert_type),
            daemon=True
        )
        thread.start()

        self.email_logger.info(f"Alert queued for sending: {subject} [{alert_level}]")
        return True

    def _check_rate_limit(self, subject, alert_level):
        """Check if we should rate limit this alert"""
        with self.lock:
            alert_key = f"{alert_level}_{hash(subject) % 1000}"
            current_time = time.time()
            last_sent = self.last_sent_time.get(alert_key, 0)

            if current_time - last_sent < self.config['send_interval']:
                self.email_logger.debug(f"Rate limited: {alert_key}")
                return False

            self.last_sent_time[alert_key] = current_time
            return True

    def _send_with_retry(self, subject, message, alert_level, alert_type):
        """Send email with retry logic"""
        max_retries = self.config.get('max_retries', 3)

        for attempt in range(max_retries):
            try:
                if self._send_email(subject, message, alert_level, alert_type):
                    return True
                else:
                    self.email_logger.warning(f"Email send failed (attempt {attempt + 1})")
            except Exception as e:
                self.email_logger.error(f"Email send error on attempt {attempt + 1}: {e}")

            # Wait before retry (exponential backoff)
            if attempt < max_retries - 1:
                wait_time = (2 ** attempt) * 5
                self.email_logger.info(f"Retrying in {wait_time} seconds...")
                time.sleep(wait_time)

        self.email_logger.error(f"Failed to send email after {max_retries} attempts")
        return False

    def _send_email(self, subject, message, alert_level, alert_type):
        """Send email with enhanced templates"""
        if self.config.get('test_mode', False):
            self.email_logger.info(f"TEST MODE: Would send {alert_level.upper()} alert: {subject}")
            return True

        try:
            # Get color based on alert level
            colors = self.config.get('email_templates', {})
            color = colors.get(alert_level, '#6c757d')

            # Create message with appropriate template
            if alert_type == 'daily_report':
                html, text = self._create_daily_report_template(subject, message, color)
            elif alert_type == 'test':
                html, text = self._create_test_template(subject, message, color)
            else:
                html, text = self._create_security_alert_template(subject, message, alert_level, color)

            msg = MIMEMultipart('alternative')
            msg['Subject'] = f"[ZAPPED - {alert_level.upper()}] {subject}"
            msg['From'] = self.config['sender_email']
            msg['To'] = ', '.join(self.config['receiver_emails'])

            msg.attach(MIMEText(text, 'plain'))
            msg.attach(MIMEText(html, 'html'))

            # Send email
            server = self._connect_smtp()
            server.send_message(msg)
            server.quit()

            # Log success
            self._log_email_sent(subject, alert_level, 'success')
            self.email_logger.info(f"Email sent successfully: {subject}")
            return True

        except Exception as e:
            self.email_logger.error(f"Email send failed: {e}")
            self._log_email_sent(subject, alert_level, 'failed', str(e))
            return False

    def _create_security_alert_template(self, subject, message, alert_level, color):
        """Create HTML template for security alerts"""
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        alert_id = f"{int(time.time())}-{hash(subject) % 10000:04d}"

        html = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <meta charset="UTF-8">
            <style>
                body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; line-height: 1.6; color: #333; margin: 0; padding: 0; background: #f5f5f5; }}
                .container {{ max-width: 700px; margin: 20px auto; background: #ffffff; border-radius: 10px; overflow: hidden; box-shadow: 0 5px 20px rgba(0,0,0,0.1); }}
                .header {{ background: linear-gradient(135deg, {color}, #B71C1C); color: white; padding: 25px; text-align: center; }}
                .content {{ padding: 30px; }}
                .alert-box {{ background: #f9f9f9; padding: 20px; border-radius: 8px; border-left: 5px solid {color}; margin: 20px 0; }}
                .alert-level {{ display: inline-block; background: {color}; color: white; padding: 5px 15px; border-radius: 20px; font-weight: bold; margin-bottom: 10px; }}
                .message {{ font-family: 'Consolas', 'Courier New', monospace; background: white; padding: 15px; border-radius: 5px; white-space: pre-wrap; word-wrap: break-word; border: 1px solid #e0e0e0; }}
                .actions {{ background: #e8f4fd; padding: 20px; border-radius: 8px; margin-top: 25px; border-left: 4px solid #2196F3; }}
                .footer {{ background: #2c3e50; color: #ecf0f1; padding: 20px; text-align: center; font-size: 12px; }}
                .system-info {{ background: #f8f9fa; padding: 15px; border-radius: 5px; margin: 15px 0; font-size: 12px; color: #666; }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <h1 style="margin: 0; font-size: 28px;">⚡ ZAPPED SECURITY ALERT</h1>
                    <div style="margin-top: 10px; font-size: 16px;">
                        <span class="alert-level">{alert_level.upper()}</span>
                        <span style="margin-left: 15px;">{timestamp}</span>
                    </div>
                </div>

                <div class="content">
                    <h2 style="color: {color}; margin-top: 0; border-bottom: 2px solid {color}; padding-bottom: 10px;">{subject}</h2>

                    <div class="alert-box">
                        <div class="message">{message}</div>
                    </div>

                    <div class="system-info">
                        <strong>📋 System Information:</strong><br>
                        Alert ID: {alert_id}<br>
                        Generated: {timestamp}<br>
                        System: {os.environ.get('COMPUTERNAME', 'Unknown System')}
                    </div>

                    <div class="actions">
                        <h3 style="margin-top: 0; color: #2196F3;">🚨 RECOMMENDED ACTIONS</h3>
                        <ul style="margin-bottom: 0;">
                            <li>Review this alert immediately in Zapped Dashboard</li>
                            <li>Investigate the affected system or file</li>
                            <li>Update security signatures if available</li>
                            <li>Document remediation steps taken</li>
                            <li>Report any false positives for system tuning</li>
                        </ul>
                    </div>
                </div>

                <div class="footer">
                    <p style="margin: 0;">
                        <strong>🔒 Zapped Advanced Security Monitoring System</strong><br>
                        This is an automated security alert. Do not reply to this email.<br>
                        © 2024 Zapped Security | Educational Purpose Only
                    </p>
                </div>
            </div>
        </body>
        </html>
        """

        text = f"""
        ZAPPED SECURITY ALERT - {alert_level.upper()}
        =============================================

        Alert Time: {timestamp}
        Alert Level: {alert_level.upper()}
        Subject: {subject}

        Alert Details:
        {message}

        System Information:
        Alert ID: {alert_id}
        System: {os.environ.get('COMPUTERNAME', 'Unknown System')}

        Recommended Actions:
        1. Review this alert in Zapped Security Dashboard
        2. Investigate the affected system immediately
        3. Update security signatures if available
        4. Document any remediation steps taken
        5. Report false positives for system improvement

        ---
        Generated by Zapped Security Monitor
        © 2024 Zapped Security | Educational Purpose Only
        """

        return html, text

    def _create_test_template(self, subject, message, color):
        """Create template for test emails"""
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

        html = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <meta charset="UTF-8">
            <style>
                body {{ font-family: Arial, sans-serif; line-height: 1.6; color: #333; margin: 0; padding: 0; }}
                .container {{ max-width: 600px; margin: 20px auto; padding: 20px; }}
                .success {{ background: #4CAF50; color: white; padding: 25px; border-radius: 8px; text-align: center; }}
                .details {{ background: #f9f9f9; padding: 20px; border-radius: 8px; margin-top: 20px; border-left: 5px solid {color}; }}
                .config-info {{ background: white; padding: 15px; border-radius: 5px; margin: 15px 0; border: 1px solid #e0e0e0; }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="success">
                    <h1 style="margin: 0; font-size: 28px;">✅ Email Test Successful!</h1>
                    <p style="font-size: 16px; margin-top: 10px;">Your Zapped email configuration is working correctly.</p>
                </div>
                <div class="details">
                    <h2 style="color: {color}; margin-top: 0;">Test Details</h2>
                    <p><strong>Test Time:</strong> {timestamp}</p>
                    <p><strong>Subject:</strong> {subject}</p>
                    <div class="config-info">
                        <strong>📋 Configuration Tested:</strong><br>
                        {message}
                    </div>
                    <p style="color: #666; font-size: 14px;">
                        This test confirms that Zapped can successfully send security alerts to your configured email addresses.
                    </p>
                </div>
            </div>
        </body>
        </html>
        """

        text = f"""
        Zapped Email Test Successful
        =============================

        Test Time: {timestamp}

        ✅ CONFIRMATION: Your Zapped email configuration is working correctly!

        Test Details:
        {message}

        This test confirms that Zapped can successfully send security alerts to your configured email addresses.

        ---
        Generated by Zapped Security Monitor
        """
        return html, text

    def _create_daily_report_template(self, subject, message, color):
        """Create HTML and plain text templates for daily reports"""
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

        # HTML version
        html = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <meta charset="UTF-8">
            <style>
                body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; line-height: 1.6; color: #333; margin: 0; padding: 0; background: #f5f5f5; }}
                .container {{ max-width: 700px; margin: 20px auto; background: #ffffff; border-radius: 10px; overflow: hidden; box-shadow: 0 5px 20px rgba(0,0,0,0.1); }}
                .header {{ background: linear-gradient(135deg, {color}, #B71C1C); color: white; padding: 25px; text-align: center; }}
                .content {{ padding: 30px; }}
                .stats {{ background: #f9f9f9; padding: 20px; border-radius: 8px; margin: 20px 0; font-family: 'Consolas', monospace; }}
                .footer {{ background: #2c3e50; color: #ecf0f1; padding: 20px; text-align: center; font-size: 12px; }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <h1 style="margin: 0;">⚡ ZAPPED DAILY REPORT</h1>
                    <div style="margin-top: 10px;">{timestamp}</div>
                </div>
                <div class="content">
                    <h2 style="color: {color};">Security Summary</h2>
                    <div class="stats">
                        <pre style="margin: 0; white-space: pre-wrap;">{message}</pre>
                    </div>
                </div>
                <div class="footer">
                    <p>Generated by ZAPPED Security Monitor</p>
                    <p>© 2024 ZAPPED Security | Educational Purpose Only</p>
                </div>
            </div>
        </body>
        </html>
        """

        # Plain text version
        text = f"""
        ZAPPED DAILY SECURITY REPORT
        ============================
        Generated: {timestamp}

        {message}

        ---
        Generated by ZAPPED Security Monitor
        """

        return html, text

    def _connect_smtp(self):
        """Connect to SMTP server"""
        if self.config.get('use_ssl', False):
            context = ssl.create_default_context()
            server = smtplib.SMTP_SSL(
                self.config['smtp_server'],
                self.config['smtp_port'],
                context=context,
                timeout=self.config.get('timeout', 30)
            )
        elif self.config.get('use_tls', True):
            server = smtplib.SMTP(
                self.config['smtp_server'],
                self.config['smtp_port'],
                timeout=self.config.get('timeout', 30)
            )
            server.starttls()
        else:
            server = smtplib.SMTP(
                self.config['smtp_server'],
                self.config['smtp_port'],
                timeout=self.config.get('timeout', 30)
            )

        if self.config['username'] and self.config['password']:
            server.login(self.config['username'], self.config['password'])

        return server

    def _log_email_sent(self, subject, alert_level, status, error=None):
        """Log email activity"""
        log_entry = {
            'timestamp': datetime.now().isoformat(),
            'subject': subject,
            'alert_level': alert_level,
            'status': status,
            'recipients': self.config['receiver_emails'],
            'error': error
        }

        if self.config.get('log_all_emails', True):
            self._save_email_log(log_entry)

    def _save_email_log(self, log_entry):
        """Save email log to file"""
        log_file = os.path.join('logs', 'email_history.json')
        os.makedirs('logs', exist_ok=True)

        try:
            logs = []
            if os.path.exists(log_file):
                with open(log_file, 'r') as f:
                    try:
                        logs = json.load(f)
                    except:
                        logs = []

            logs.append(log_entry)
            if len(logs) > 1000:
                logs = logs[-1000:]

            with open(log_file, 'w') as f:
                json.dump(logs, f, indent=2)

        except Exception as e:
            self.email_logger.error(f"Failed to save email log: {e}")

    def send_test_email(self):
        """Send a comprehensive test email"""
        if not self.is_enabled:
            return False, "Email alerts not enabled"

        test_subject = "Zapped Security Monitor - Configuration Test"
        test_message = f"""
        🔧 ZAPPED EMAIL CONFIGURATION TEST

        Congratulations! Your email configuration is working correctly.

        📋 Configuration Details:
        • SMTP Server: {self.config['smtp_server']}:{self.config['smtp_port']}
        • Connection Type: {'SSL' if self.config.get('use_ssl') else 'TLS' if self.config.get('use_tls') else 'Plain'}
        • Sender: {self.config['sender_email']}
        • Receiver(s): {', '.join(self.config['receiver_emails'])}
        • Test Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

        ✅ What this means:
        1. Your SMTP credentials are correct
        2. Connection to email server is working
        3. Zapped can send security alerts
        4. Future alerts will be delivered successfully

        ⚠️ Security Notes:
        • Keep your email credentials secure
        • Monitor your inbox for security alerts
        • Configure alert levels appropriately

        ---
        This is an automated test from Zapped Security Monitor.
        Do not reply to this email.
        """

        success = self.send_alert(test_subject, test_message, 'critical', 'test')
        if success:
            return True, "Test email sent successfully"
        return False, "Failed to send test email"

    def send_daily_report(self, report_data):
        """Send enhanced daily security report"""
        if not self.is_enabled:
            self.email_logger.debug("Email disabled, not sending daily report")
            return False

        current_date = datetime.now().strftime('%Y-%m-%d')
        subject = f"Daily Security Report - {current_date}"

        # Format report with red/white theme
        report_text = self._format_daily_report(report_data)

        return self.send_alert(subject, report_text, 'medium', 'daily_report')

    def _format_daily_report(self, report_data):
        """Format daily report with statistics"""
        # Calculate stats
        total_threats = report_data.get('threat_count', 0)
        network_alerts = report_data.get('network_alerts', 0)
        process_alerts = report_data.get('process_alerts', 0)
        file_changes = report_data.get('files_modified', 0) + report_data.get('files_created', 0)

        report = f"""
        📊 ZAPPED DAILY SECURITY REPORT
        ================================

        Report Period: Last 24 Hours
        Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

        🔴 THREAT SUMMARY:
        • Total Threats Detected: {total_threats}
        • Network Security Alerts: {network_alerts}
        • Suspicious Processes: {process_alerts}
        • File System Changes: {file_changes}

        📁 FILE ACTIVITY:
        • Files Created: {report_data.get('files_created', 0)}
        • Files Modified: {report_data.get('files_modified', 0)}
        • Files Deleted: {report_data.get('files_deleted', 0)}
        • Files Renamed: {report_data.get('files_renamed', 0)}

        🌐 NETWORK ACTIVITY:
        • Suspicious Connections: {report_data.get('suspicious_connections', 0)}
        • Port Scan Attempts: {report_data.get('port_scans', 0)}
        • Unique IPs: {report_data.get('unique_ips', 0)}

        💻 SYSTEM HEALTH:
        • Average CPU Usage: {report_data.get('cpu_usage', 0):.1f}%
        • Average Memory Usage: {report_data.get('memory_usage', 0):.1f}%
        • Disk Usage: {report_data.get('disk_usage', 0):.1f}%
        • Running Processes: {report_data.get('process_count', 0)}

        🎯 RECOMMENDATIONS:
        1. Review all threats in Zapped Dashboard
        2. Update malware signatures regularly
        3. Check for unauthorized accounts/services
        4. Verify backup integrity
        5. Review firewall rules

        ---
        Generated by ZAPPED Security Monitoring System
        Report ID: {int(time.time())}-DAILY
        """

        return report

    def save_config(self, config_path=None):
        """Save email configuration to file"""
        if not config_path:
            config_path = os.path.join('data', 'email_config.json')

        try:
            os.makedirs(os.path.dirname(config_path), exist_ok=True)

            # Don't save password if it's from environment
            save_config = self.config.copy()
            if 'ZAPPED_EMAIL_PASSWORD' in os.environ:
                save_config['password'] = '[ENVIRONMENT_VARIABLE]'

            with open(config_path, 'w') as f:
                json.dump(save_config, f, indent=2)

            self.email_logger.info(f"Email config saved to {config_path}")
            return True
        except Exception as e:
            self.email_logger.error(f"Failed to save email config: {e}")
            return False


# Quick test function
def test_email_system():
    """Quick test for the email system"""
    print("Testing Email Alert System...")

    # Create test config
    config = {
        'enabled': True,
        'smtp_server': 'smtp.gmail.com',
        'smtp_port': 587,
        'use_tls': True,
        'username': 'test@example.com',
        'password': 'testpassword',
        'sender_email': 'test@example.com',
        'receiver_emails': ['test@example.com'],
        'alert_levels': ['critical', 'high', 'medium']
    }

    # Save test config
    os.makedirs('data', exist_ok=True)
    config_path = 'data/email_config_test.json'
    with open(config_path, 'w') as f:
        json.dump(config, f, indent=2)

    # Test system
    email_system = EmailAlertSystem(config_path)

    if email_system.is_enabled:
        print("✅ Email system initialized")
        success, message = email_system.test_connection()
        print(f"Connection test: {'✅' if success else '❌'} {message}")
    else:
        print("❌ Email system disabled")

    return email_system


if __name__ == "__main__":
    # Run quick test
    test_email_system()