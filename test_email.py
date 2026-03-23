# test_email.py - Place this in your Project/ folder (same as main.py)
import os
import sys
import json
import getpass


def test_gmail_configuration():
    """Test Gmail configuration with user interaction"""
    print("📧 Zapped Gmail Email Test")
    print("=" * 60)

    # Add project root to path
    project_root = os.path.dirname(os.path.abspath(__file__))
    sys.path.insert(0, project_root)

    # Check config file
    config_path = os.path.join('data', 'email_config.json')

    if not os.path.exists(config_path):
        print(f"❌ email_config.json not found at: {config_path}")
        print("\nCreating default Gmail configuration...")

        # Create data directory
        os.makedirs('data', exist_ok=True)

        # Get user input
        print("\nPlease enter your Gmail configuration:")
        email = input("Your Gmail address: ").strip()

        if not email:
            print("⚠️  No email provided. Using template.")
            email = "your_email@gmail.com"

        # Create template
        template_config = {
            "enabled": True,
            "smtp_server": "smtp.gmail.com",
            "smtp_port": 587,
            "use_tls": True,
            "use_ssl": False,
            "username": email,
            "password": "",
            "sender_email": email,
            "receiver_emails": [email],
            "alert_levels": ["critical", "high", "medium"],
            "send_interval": 300,
            "daily_report_time": "18:00",
            "test_mode": True,  # Start in test mode
            "max_retries": 3,
            "timeout": 30,
            "log_all_emails": True
        }

        with open(config_path, 'w') as f:
            json.dump(template_config, f, indent=2)

        print(f"✅ Created config at: {config_path}")
        print("\n⚠️  IMPORTANT: You need to:")
        print("1. Enable 2-Step Verification in Google Account")
        print("2. Generate App Password at: https://myaccount.google.com/apppasswords")
        print("3. Update the 'password' field in email_config.json")

        response = input("\nDo you have an app password ready? (y/n): ").strip().lower()
        if response == 'y':
            password = getpass.getpass("Enter your 16-character app password: ")
            template_config['password'] = password.replace(' ', '')
            template_config['test_mode'] = False

            with open(config_path, 'w') as f:
                json.dump(template_config, f, indent=2)

            print("✅ Password saved (without spaces)")
        else:
            print("\nℹ️  Running in test mode. No emails will be sent.")
            print("   Update password later and set 'test_mode': false")

    # Load config
    with open(config_path, 'r') as f:
        config = json.load(f)

    print(f"\n📁 Config loaded from: {config_path}")
    print(f"   Enabled: {config.get('enabled', False)}")
    print(f"   Username: {config.get('username', 'Not set')}")

    password = config.get('password', '')
    if password:
        masked = '*' * min(len(password), 16)
        if len(password) > 16:
            masked += '...'
        print(f"   Password: {masked}")
    else:
        print(f"   Password: Not set")

    print(f"   Test Mode: {config.get('test_mode', False)}")
    print(f"   Receiver(s): {', '.join(config.get('receiver_emails', []))}")

    # Check if enabled
    if not config.get('enabled', False):
        print("\n⚠️  Email alerts are disabled in config")
        enable = input("Enable email alerts now? (y/n): ").strip().lower()
        if enable == 'y':
            config['enabled'] = True
            with open(config_path, 'w') as f:
                json.dump(config, f, indent=2)
            print("✅ Email alerts enabled")
        else:
            print("❌ Test cancelled")
            return

    # Check password
    if not config.get('password'):
        print("\n❌ No password configured")
        print("\nTo get a Gmail App Password:")
        print("1. Go to: https://myaccount.google.com/apppasswords")
        print("2. Select 'Mail' and 'Windows Computer'")
        print("3. Copy the 16-character password")

        set_pass = input("\nSet password now? (y/n): ").strip().lower()
        if set_pass == 'y':
            password = getpass.getpass("Enter app password: ")
            config['password'] = password.replace(' ', '')

            with open(config_path, 'w') as f:
                json.dump(config, f, indent=2)

            print("✅ Password saved")
        else:
            print("❌ Test cancelled")
            return

    # Import and test
    try:
        from zapped.alerts.email_alert import EmailAlertSystem
        print("\n✅ EmailAlertSystem imported")
    except ImportError as e:
        print(f"\n❌ Failed to import: {e}")
        print("   Make sure zapped/alerts/email_alert.py exists")
        return

    try:
        # Create instance
        email_system = EmailAlertSystem(config_path)
        print(f"✅ Email system initialized")

        # Test connection
        print("\n🔗 Testing SMTP connection to Gmail...")
        success, message = email_system.test_connection()

        if success:
            print(f"✅ {message}")

            # Ask to send test email
            if config.get('test_mode', False):
                print("\nℹ️  Test mode enabled - emails won't be sent")
                disable_test = input("Disable test mode and send real test email? (y/n): ").strip().lower()
                if disable_test == 'y':
                    config['test_mode'] = False
                    with open(config_path, 'w') as f:
                        json.dump(config, f, indent=2)
                    email_system = EmailAlertSystem(config_path)  # Reload

            if not config.get('test_mode', False):
                print("\n📤 Sending test email...")
                test_success, test_msg = email_system.send_gmail_test()

                if test_success:
                    print("✅ Test email sent successfully!")
                    print("   Check your inbox (and spam folder)")
                    print("   It may take a few minutes to arrive")
                else:
                    print(f"⚠️  Test email may have failed: {test_msg}")
            else:
                print("\n📝 Would send test email (test mode active)")
                print("   Set 'test_mode': false to send real emails")

        else:
            print(f"❌ Connection failed: {message}")
            print("\n🔧 Common Gmail issues:")
            print("1. Use APP PASSWORD, not regular password")
            print("2. Enable 2-Step Verification first")
            print("3. Check if port 587 is blocked")
            print("4. Try these steps:")
            print("   a. Visit: https://myaccount.google.com/security")
            print("   b. Enable 2-Step Verification")
            print("   c. Visit: https://myaccount.google.com/apppasswords")
            print("   d. Generate password for 'Mail' on 'Windows Computer'")
            print("   e. Copy 16-char password (remove spaces)")
            print("   f. Update email_config.json")

    except Exception as e:
        print(f"\n❌ Error during test: {e}")
        import traceback
        traceback.print_exc()

    print("\n" + "=" * 60)
    print("🎯 Next steps:")
    print("1. Check logs/email_alerts.log for details")
    print("2. Run Zapped and trigger an alert to test")
    print("3. Review data/email_config.json for settings")
    print("\n📚 Help: See data/gmail_setup_guide.txt for detailed instructions")


if __name__ == "__main__":
    test_gmail_configuration()