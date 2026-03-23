# verify_zapped_email_config.py
import os
import sys

print("🔧 Verifying Zapped Email Integration")
print("=" * 50)

# Add project root
project_root = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, project_root)


# Mock app for testing
class MockApp:
    def add_alert(self, msg, level="info"):
        print(f"[ALERT] {level}: {msg}")

    def log_message(self, msg):
        print(f"[LOG] {msg}")


try:
    # Test Zapped's email system integration
    from zapped.alerts.email_alert import EmailAlertSystem

    print("1. Loading email config...")
    email_system = EmailAlertSystem()

    print(f"   ✅ Email system initialized")
    print(f"   • Enabled: {email_system.is_enabled}")
    print(f"   • Test Mode: {email_system.config.get('test_mode', True)}")
    print(f"   • Alert Levels: {email_system.config.get('alert_levels', [])}")

    # Test sending through Zapped
    print("\n2. Testing Zapped-style alert...")
    success = email_system.send_alert(
        subject="Zapped Integration Test",
        message="This is a test alert sent through Zapped's email system.\n\n" +
                "If you receive this, Zapped can send security alerts.",
        alert_level="critical"
    )

    if success:
        print("   ✅ Alert sent via Zapped system!")
        print("   📧 Check your email within 2 minutes")
    else:
        print("   ❌ Failed to send alert")
        print("   Possible reasons:")
        print("   - Rate limiting (send_interval: 300 seconds)")
        print("   - Alert level not in configured levels")

    # Check if Zapped can access the email system
    print("\n3. Checking Zapped app integration...")
    try:
        from zapped.gui.main_app import ZappedApp

        # This would be called from within Zapped
        print("   ✅ Zapped app can import email system")

    except ImportError as e:
        print(f"   ❌ Zapped import issue: {e}")

except Exception as e:
    print(f"❌ Error: {e}")
    import traceback

    traceback.print_exc()