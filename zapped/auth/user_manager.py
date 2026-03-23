# zapped/auth/user_manager.py
import json
import os
import hashlib
import logging
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)


class UserManager:
    """User management for ZAPPED with customizable users"""

    def __init__(self, users_file: str = "data/users.json"):
        self.users_file = users_file
        self.users = self._load_users()

        # Create default users if none exist OR file doesn't exist
        if not self.users or not os.path.exists(self.users_file):
            self._create_default_users()
            self.save_users()

    def _load_users(self) -> Dict:
        """Load users from JSON file"""
        try:
            os.makedirs(os.path.dirname(self.users_file), exist_ok=True)
            if os.path.exists(self.users_file):
                with open(self.users_file, 'r') as f:
                    users = json.load(f)
                    logger.info(f"Loaded {len(users)} users from {self.users_file}")
                    return users
        except Exception as e:
            logger.error(f"Error loading users: {e}")
        return {}

    def _create_default_users(self):
        """Create default users - MODIFY THIS TO ADD YOUR OWN CREDENTIALS"""
        self.users = {
            # ========== DEFAULT ADMIN (Keep this) ==========
            "admin": {
                "username": "admin",
                "password_hash": self._hash_password("ZappedAdmin123!"),
                "role": "Administrator",
                "full_name": "System Administrator",
                "email": "admin@zapped.local",
                "created": "2024-01-01",
                "notes": "Default administrator account"
            },

            # ========== ADD YOUR OWN USERS HERE ==========
            # Example 1: Your personal admin account
            "yourname": {  # Change "yourname" to your preferred username
                "username": "yourname",  # Change this
                "password_hash": self._hash_password("YourSecurePassword123!"),  # Change this
                "role": "Administrator",  # Can be "Administrator", "Security Analyst", "Developer", "Monitor"
                "full_name": "Your Full Name",  # Change this
                "email": "your.email@example.com",  # Change this
                "created": "2024-01-01",
                "notes": "Personal administrator account"
            },

            # Example 2: A developer account
            "developer": {
                "username": "developer",
                "password_hash": self._hash_password("DevPass456!"),
                "role": "Developer",
                "full_name": "System Developer",
                "email": "dev@zapped.local",
                "created": "2024-01-01",
                "notes": "Developer testing account"
            },

            # Example 3: A security analyst
            "analyst": {
                "username": "analyst",
                "password_hash": self._hash_password("Security789!"),
                "role": "Security Analyst",
                "full_name": "Security Analyst",
                "email": "analyst@zapped.local",
                "created": "2024-01-01",
                "notes": "Security monitoring account"
            },

            # ========== DEFAULT MONITOR (Keep this) ==========
            "monitor": {
                "username": "monitor",
                "password_hash": self._hash_password("Watch789!"),
                "role": "Monitor",
                "full_name": "System Monitor",
                "email": "monitor@zapped.local",
                "created": "2024-01-01",
                "notes": "Monitoring-only account"
            }
        }
        logger.info("Created default users for ZAPPED system")

    def _hash_password(self, password: str) -> str:
        """Hash password using SHA-256 with salt"""
        # Add a salt for better security
        salt = "zapped_security_salt_2024"
        return hashlib.sha256((password + salt).encode()).hexdigest()

    def authenticate(self, username: str, password: str) -> Optional[Dict]:
        """Authenticate user with username and password"""
        if username in self.users:
            user = self.users[username]
            # Check password hash
            if user["password_hash"] == self._hash_password(password):
                logger.info(f"User {username} authenticated successfully")
                # Return user data (without password hash)
                return {
                    'username': user['username'],
                    'role': user['role'],
                    'full_name': user.get('full_name', ''),
                    'email': user.get('email', ''),
                    'notes': user.get('notes', '')
                }
        logger.warning(f"Authentication failed for user: {username}")
        return None

    def add_user(self, username: str, password: str, role: str = "Monitor",
                 full_name: str = "", email: str = "", notes: str = "") -> bool:
        """Add a new user to the system"""
        if username in self.users:
            logger.warning(f"User {username} already exists")
            return False

        self.users[username] = {
            "username": username,
            "password_hash": self._hash_password(password),
            "role": role,
            "full_name": full_name,
            "email": email,
            "notes": notes
        }

        self.save_users()
        logger.info(f"Added new user: {username} ({role})")
        return True

    def change_password(self, username: str, old_password: str, new_password: str) -> bool:
        """Change user password"""
        if self.authenticate(username, old_password):
            self.users[username]["password_hash"] = self._hash_password(new_password)
            self.save_users()
            logger.info(f"Password changed for user: {username}")
            return True
        return False

    def delete_user(self, username: str, admin_password: str) -> bool:
        """Delete a user (admin only)"""
        # Verify admin credentials
        admin_user = self.authenticate("admin", admin_password)
        if not admin_user or admin_user['role'] != 'Administrator':
            logger.error("Admin authentication failed for user deletion")
            return False

        if username == "admin":
            logger.error("Cannot delete default admin account")
            return False

        if username in self.users:
            del self.users[username]
            self.save_users()
            logger.info(f"Deleted user: {username}")
            return True

        return False

    def get_user(self, username: str) -> Optional[Dict]:
        """Get user details by username (without password hash)"""
        if username in self.users:
            user = self.users[username].copy()
            # Remove password hash for security
            user.pop('password_hash', None)
            return user
        return None

    def get_all_users(self) -> List[Dict]:
        """Get all users (without password hashes)"""
        users_list = []
        for username, user_data in self.users.items():
            user = user_data.copy()
            # Remove password hash for security
            user.pop('password_hash', None)
            users_list.append(user)
        return users_list

    def save_users(self) -> bool:
        """Save users to file"""
        try:
            with open(self.users_file, 'w') as f:
                json.dump(self.users, f, indent=2)
            logger.info(f"Saved {len(self.users)} users to {self.users_file}")
            return True
        except Exception as e:
            logger.error(f"Error saving users: {e}")
            return False

    def user_count(self) -> int:
        """Get number of users"""
        return len(self.users)

    def get_roles(self) -> List[str]:
        """Get available roles"""
        return ["Administrator", "Security Analyst", "Developer", "Monitor"]


# Helper function to create users from command line
def create_user_interactively():
    """Interactive function to create a new user"""
    import getpass

    print("\n" + "=" * 50)
    print("CREATE NEW ZAPPED USER")
    print("=" * 50)

    user_manager = UserManager()

    # Get user details
    username = input("\nUsername: ").strip()

    if username in user_manager.users:
        print(f"❌ User '{username}' already exists!")
        return

    password = getpass.getpass("Password: ").strip()
    confirm_password = getpass.getpass("Confirm Password: ").strip()

    if password != confirm_password:
        print("❌ Passwords do not match!")
        return

    if len(password) < 8:
        print("⚠️  Warning: Password should be at least 8 characters")

    print("\nAvailable roles:")
    for i, role in enumerate(user_manager.get_roles(), 1):
        print(f"  {i}. {role}")

    role_choice = input(f"\nSelect role (1-{len(user_manager.get_roles())}): ").strip()
    try:
        role_index = int(role_choice) - 1
        role = user_manager.get_roles()[role_index]
    except:
        print("❌ Invalid role selection, using 'Monitor'")
        role = "Monitor"

    full_name = input("Full Name (optional): ").strip()
    email = input("Email (optional): ").strip()
    notes = input("Notes (optional): ").strip()

    # Create the user
    success = user_manager.add_user(username, password, role, full_name, email, notes)

    if success:
        print(f"\n✅ User '{username}' created successfully!")
        print(f"   Role: {role}")
        print(f"   File: {user_manager.users_file}")
    else:
        print(f"\n❌ Failed to create user '{username}'")


if __name__ == "__main__":
    # Run interactive user creation
    create_user_interactively()