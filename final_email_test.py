# final_email_test.py
import os
import sys
import time
from datetime import datetime

print("🎯 FINAL Zapped Email Test")
print("=" * 50)

project_root = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, project_root)

# Test 1: Direct email system
print("1. Testing direct email send...")
try:
    from zapped.alerts.email_alert import EmailAlertSystem

    email = EmailAlertSystem()
    if email.is_enabled:
        email.send_alert(
            subject="Final Test - Direct from Zapped",
            message=f"""Final integration test.

Time: {datetime.now().strftime('%H:%M:%S')}
Test: Direct email from Zapped system
Expected: You receive this email

If received: ✅ Zapped email system works!
""",
            alert_level="critical"
        )
        print("   ✅ Test email sent directly")
    else:
        print("   ⚠️ Email disabled in config")
except Exception as e:
    print(f"   ❌ Error: {e}")

# Test 2: Create trigger file
print("\n2. Creating trigger file for Zapped...")
downloads = os.path.expanduser("~/Downloads")
trigger_file = os.path.join(downloads, "ZAPPED_TEST_ALERT.txt")

with open(trigger_file, 'w') as f:
    f.write(f"""
    ZAPPED TEST FILE - DELETE AFTER TESTING

    This file contains suspicious strings:
    - malware.exe
    - ransomware
    - trojan detection
    - powershell encoded command

    Created: {datetime.now()}
    Purpose: Test Zapped email alerts

    If Zapped is monitoring, it should:
    1. Detect this file
    2. Show alert in GUI
    3. Send email alert
    4. Log the detection

    You can delete this file after testing.
    """)

print(f"   ✅ Created: {trigger_file}")
print("   ⏳ If Zapped is running, alert should trigger")

# Test 3: Check setup
print("\n3. Checking setup...")
config_path = os.path.join('data', 'email_config.json')
if os.path.exists(config_path):
    import json

    with open(config_path, 'r') as f:
        config = json.load(f)

    print(f"   📧 Email: {config.get('username')}")
    print(f"   🔓 Enabled: {config.get('enabled')}")
    print(f"   🧪 Test mode: {config.get('test_mode', True)}")

print("\n" + "=" * 50)
print("📋 WHAT TO DO NOW:")
print("1. Run Zapped: python main.py")
print("2. In Zapped GUI:")
print("   - Click 'Create Baseline'")
print("   - Click 'Start File Monitoring'")
print("   - Watch 'Security Alerts' panel")
print("3. Check your email inbox")
print("4. Run: python check_zapped_email_logs.py")