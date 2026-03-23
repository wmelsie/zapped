# trigger_zapped_alert.py
import os
import time

print("🚨 Triggering Zapped Security Alert")
print("=" * 50)

# Create suspicious file in Downloads
downloads_path = os.path.expanduser("~/Downloads")
test_file = os.path.join(downloads_path, "SUSPICIOUS_TEST_malware.exe.txt")

with open(test_file, 'w') as f:
    f.write("""
    This is a TEST file that should trigger Zapped alerts.

    Contains suspicious strings:
    - malware.exe
    - ransomware
    - trojan
    - powershell -e
    - cmd /c

    This file was created to test Zapped email alerts.
    You can safely delete this file after testing.
    """)

print(f"✅ Created test file: {test_file}")
print("\n📧 You should receive:")
print("   1. File creation alert in Zapped GUI")
print("   2. Email alert (if monitoring is active)")

# Wait and clean up
time.sleep(5)
print(f"\n🧹 Cleaning up test file...")
os.remove(test_file)
print("✅ Test file removed")