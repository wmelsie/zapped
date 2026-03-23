# simple_zapped_test.py
import os
import time
import threading

print("🚀 Simple Zapped Email Test")
print("=" * 50)


def test_file_alert():
    """Test file creation alert"""
    print("\n1. Testing file creation alert...")

    # Create suspicious file
    downloads = os.path.expanduser("~/Downloads")
    test_file = os.path.join(downloads, "TEST_malware_alert.exe.txt")

    with open(test_file, 'w') as f:
        f.write("test malware.exe ransomware powershell -e")

    print(f"   ✅ Created: {test_file}")
    print("   ⏳ Zapped should detect and send email")

    # Clean up after 10 seconds
    time.sleep(10)
    os.remove(test_file)
    print("   🧹 Cleaned up test file")


def test_manual_alert():
    """Test manual alert through Zapped"""
    print("\n2. You can also trigger alerts manually:")
    print("   • In Zapped GUI, click 'Create Baseline'")
    print("   • Click 'Start File Monitoring'")
    print("   • Create any file in Downloads/Documents")
    print("   • Check email for alert")


def monitor_logs():
    """Monitor email logs in background"""
    print("\n3. Monitoring email logs...")
    log_file = os.path.join('logs', 'email_alerts.log')

    if os.path.exists(log_file):
        print(f"   📊 Log file: {log_file}")
        print("   Run in separate terminal:")
        print("   python monitor_zapped_emails.py")
    else:
        print("   📊 No logs yet (will be created)")


if __name__ == "__main__":
    test_file_alert()
    test_manual_alert()
    monitor_logs()

    print("\n" + "=" * 50)
    print("📧 Expected Email Alert:")
    print("   Subject: [ZAPPED - HIGH] THREAT DETECTED: ...")
    print("   Body: Details about the detected threat")
    print("\n⏳ Check email within 2 minutes of alert")