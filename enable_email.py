# enable_email.py - Quick email configuration
import json
import os


def setup_gmail_config():
    """Interactive Gmail configuration setup"""
    print("🔧 Zapped Gmail Configuration Setup")
    print("=" * 50)

    config_path = os.path.join('data', 'email_config.json')

    # Load existing config or create new
    if os.path.exists(config_path):
        with open(config_path, 'r') as f:
            config = json.load(f)
        print(f"📁 Loaded existing config from {config_path}")
    else:
        config = {}
        print("📝 Creating new email configuration")

    print("\nPlease enter your Gmail settings:")
    print("(Press Enter to keep existing value)")

    # Get user input
    fields = [
        ('enabled', 'Enable email alerts? (true/false)', 'bool'),
        ('username', 'Gmail address (e.g., yourname@gmail.com)', 'str'),
        ('password', 'Gmail App Password (16 characters)', 'str'),
        ('sender_email', 'Sender email (usually same as username)', 'str'),
        ('receiver_emails', 'Recipient emails (comma-separated)', 'list'),
        ('alert_levels', 'Alert levels to email (critical,high,medium,low)', 'list'),
    ]

    for key, prompt, type_ in fields:
        current = config.get(key, '')

        if type_ == 'bool':
            current_str = 'true' if current else 'false'
            value = input(f"{prompt} [{current_str}]: ").strip()
            if value:
                config[key] = value.lower() == 'true'
        elif type_ == 'list':
            current_str = ','.join(current) if isinstance(current, list) else str(current)
            value = input(f"{prompt} [{current_str}]: ").strip()
            if value:
                config[key] = [item.strip() for item in value.split(',')]
        else:
            current_str = str(current)
            if key == 'password' and current:
                current_str = '*' * len(current)
            value = input(f"{prompt} [{current_str}]: ").strip()
            if value:
                config[key] = value

    # Set defaults for missing fields
    defaults = {
        'smtp_server': 'smtp.gmail.com',
        'smtp_port': 587,
        'use_tls': True,
        'send_interval': 300,
        'daily_report_time': '18:00',
        'test_mode': False
    }

    for key, default in defaults.items():
        if key not in config:
            config[key] = default

    # Save config
    os.makedirs('data', exist_ok=True)
    with open(config_path, 'w') as f:
        json.dump(config, f, indent=2)

    print(f"\n✅ Configuration saved to {config_path}")

    # Show summary
    print("\n📋 Configuration Summary:")
    print(f"   Enabled: {config.get('enabled')}")
    print(f"   Username: {config.get('username')}")
    print(f"   Password: {'*' * len(config.get('password', ''))}")
    print(f"   SMTP: {config.get('smtp_server')}:{config.get('smtp_port')}")
    print(f"   Receivers: {', '.join(config.get('receiver_emails', []))}")

    # Test if enabled
    if config.get('enabled'):
        print("\n🎯 Run this to test:")
        print("   python test_email.py")

    print("\n📚 For help with Gmail App Passwords, see data/gmail_setup_guide.txt")


if __name__ == "__main__":
    setup_gmail_config()