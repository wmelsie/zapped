# check_zapped_email_logs.py
import os
import json

print("📊 Checking Zapped Email Activity")
print("=" * 50)

# Check Zapped's email log
zapped_log = os.path.join('logs', 'email_alerts.log')
if os.path.exists(zapped_log):
    print(f"📁 Email log found: {zapped_log}")
    print("\n📝 Recent entries:")
    with open(zapped_log, 'r') as f:
        lines = f.readlines()[-20:]  # Last 20 lines
        for line in lines:
            if any(keyword in line.lower() for keyword in ['sent', 'failed', 'error', 'alert']):
                print(f"   {line.strip()}")
else:
    print(f"❌ No email log found: {zapped_log}")

# Check email history
history_file = os.path.join('logs', 'email_history.json')
if os.path.exists(history_file):
    print(f"\n📁 Email history found: {history_file}")
    with open(history_file, 'r') as f:
        try:
            history = json.load(f)
            if history:
                print(f"\n📧 Last {min(5, len(history))} emails:")
                for i, email in enumerate(history[-5:], 1):
                    print(f"\n   {i}. {email.get('timestamp', 'Unknown')}")
                    print(f"      Subject: {email.get('subject', 'Unknown')[:50]}...")
                    print(f"      Status: {email.get('status', 'sent')}")
            else:
                print("   No email history yet")
        except:
            print("   Could not read history")
else:
    print(f"\n📁 No email history file yet")

print("\n" + "=" * 50)
print("🎯 To test Zapped emails:")
print("1. Run Zapped: python main.py")
print("2. Start file monitoring")
print("3. Run: python trigger_zapped_alert.py")
print("4. Check both Zapped GUI and your email")