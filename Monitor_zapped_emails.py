# monitor_zapped_emails.py
import os
import time
from datetime import datetime

print("👁️  Live Zapped Email Monitor")
print("=" * 50)
print("Watching for email activity...")
print("Press Ctrl+C to stop\n")

log_file = os.path.join('logs', 'email_alerts.log')
history_file = os.path.join('logs', 'email_history.json')

# Create logs directory if needed
os.makedirs('logs', exist_ok=True)

# Initialize tracking
last_size = os.path.getsize(log_file) if os.path.exists(log_file) else 0
last_history_count = 0

try:
    while True:
        # Check main log
        if os.path.exists(log_file):
            current_size = os.path.getsize(log_file)

            if current_size > last_size:
                print(f"\n[{datetime.now().strftime('%H:%M:%S')}] 📝 NEW LOG ENTRIES:")
                with open(log_file, 'r') as f:
                    f.seek(last_size)
                    new_content = f.read()
                    if new_content.strip():
                        print(new_content)
                    else:
                        print("   (Empty log entry)")
                last_size = current_size

        # Check email history
        if os.path.exists(history_file):
            import json

            with open(history_file, 'r') as f:
                try:
                    history = json.load(f)
                    current_count = len(history)

                    if current_count > last_history_count:
                        print(f"\n[{datetime.now().strftime('%H:%M:%S')}] 📧 NEW EMAIL SENT:")
                        new_emails = history[last_history_count:]
                        for email in new_emails:
                            print(f"   • {email.get('subject', 'No subject')[:50]}...")
                            print(f"     Status: {email.get('status', 'unknown')}")
                            if 'error' in email:
                                print(f"     Error: {email['error']}")
                        last_history_count = current_count
                except:
                    pass

        time.sleep(2)  # Check every 2 seconds

except KeyboardInterrupt:
    print("\n\n👋 Monitoring stopped")
except Exception as e:
    print(f"\n❌ Error: {e}")