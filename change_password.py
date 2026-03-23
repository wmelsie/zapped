#!/usr/bin/env python3
"""
Change ZAPPED User Passwords
"""
import json
import hashlib
import os
import getpass


def hash_password(password: str) -> str:
    """Hash password with salt"""
    salt = "zapped_security_salt_2024"
    return hashlib.sha256((password + salt).encode()).hexdigest()


def change_password():
    """Interactive password changer"""
    print("\n" + "=" * 60)
    print("🔐 ZAPPED PASSWORD CHANGER")
    print("=" * 60)

    users_file = "data/users.json"

    # Check if users file exists
    if not os.path.exists(users_file):
        print("❌ No users file found. Run ZAPPED first to create default users.")
        return

    # Load existing users
    with open(users_file, 'r') as f:
        users = json.load(f)

    print("\nAvailable users:")
    for username in users.keys():
        print(f"  • {username}")

    print("\n" + "-" * 40)

    # Select user
    username = input("Enter username to change password: ").strip()

    if username not in users:
        print(f"❌ User '{username}' not found!")
        return

    # Verify current password
    current_pass = getpass.getpass("Current password: ").strip()
    if users[username]["password_hash"] != hash_password(current_pass):
        print("❌ Current password is incorrect!")
        return

    # Get new password
    print("\nPassword requirements:")
    print("  • At least 6 characters")
    print("  • Can include letters, numbers, symbols")

    while True:
        new_pass = getpass.getpass("\nNew password: ").strip()
        if len(new_pass) < 6:
            print("❌ Password must be at least 6 characters")
            continue

        confirm_pass = getpass.getpass("Confirm new password: ").strip()
        if new_pass == confirm_pass:
            break
        else:
            print("❌ Passwords don't match. Try again.")

    # Update password
    users[username]["password_hash"] = hash_password(new_pass)

    # Save back to file
    with open(users_file, 'w') as f:
        json.dump(users, f, indent=2)

    print(f"\n✅ Password changed successfully for '{username}'!")


def reset_to_defaults():
    """Reset all users to default passwords"""
    print("\n" + "=" * 60)
    print("🔄 RESET TO DEFAULT PASSWORDS")
    print("=" * 60)

    confirm = input("This will reset ALL users to default passwords. Continue? (yes/no): ")

    if confirm.lower() == 'yes':
        users = {
            "admin": {
                "username": "admin",
                "password_hash": hash_password("Admin@123"),
                "role": "Administrator",
                "full_name": "System Administrator",
                "email": "admin@zapped.local",
                "avatar": "👑",
                "color": "#8B0000"
            },
            "analyst": {
                "username": "analyst",
                "password_hash": hash_password("Analyst@456"),
                "role": "Security Analyst",
                "full_name": "Security Analyst",
                "email": "analyst@zapped.local",
                "avatar": "🔒",
                "color": "#FFA500"
            },
            "monitor": {
                "username": "monitor",
                "password_hash": hash_password("Monitor@789"),
                "role": "Monitor",
                "full_name": "System Monitor",
                "email": "monitor@zapped.local",
                "avatar": "👤",
                "color": "#17a2b8"
            }
        }

        users_file = "data/users.json"
        with open(users_file, 'w') as f:
            json.dump(users, f, indent=2)

        print("✅ Users reset to default passwords:")
        print("   admin: Admin@123")
        print("   analyst: Analyst@456")
        print("   monitor: Monitor@789")
    else:
        print("❌ Reset cancelled")


if __name__ == "__main__":
    print("1. Change a user's password")
    print("2. Reset all users to defaults")

    choice = input("\nSelect option (1 or 2): ").strip()

    if choice == "1":
        change_password()
    elif choice == "2":
        reset_to_defaults()
    else:
        print("❌ Invalid choice")

    input("\nPress Enter to exit...")