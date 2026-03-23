# zapped/gui/login_app.py
import customtkinter as ctk
import tkinter as tk
from tkinter import messagebox
import os
import sys
import json
import hashlib
from datetime import datetime
import logging

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Get paths
current_dir = os.path.dirname(os.path.abspath(__file__))
project_root = os.path.dirname(os.path.dirname(current_dir))
sys.path.insert(0, project_root)


class UserManager:
    """User management for 3 users with different passwords"""

    def __init__(self, users_file: str = "data/users.json"):
        self.users_file = users_file
        self.users = self._load_users()



        # Create default users if none exist
        if not self.users:
            self._create_default_users()
            self.save_users()

    def _load_users(self) -> dict:
        """Load users from JSON file"""
        try:
            os.makedirs(os.path.dirname(self.users_file), exist_ok=True)
            if os.path.exists(self.users_file):
                with open(self.users_file, 'r') as f:
                    return json.load(f)
        except Exception as e:
            logger.error(f"Error loading users: {e}")
        return {}

    def _hash_password(self, password: str) -> str:
        """Hash password with salt"""
        salt = "zapped_security_salt_2024"
        return hashlib.sha256((password + salt).encode()).hexdigest()

    def _create_default_users(self):
        """Create 3 users with different passwords"""
        self.users = {
            # USER 1: ADMINISTRATOR
            "admin": {
                "username": "admin",
                "password_hash": self._hash_password("Admin@123"),
                "role": "Administrator",
                "full_name": "System Administrator",
                "email": "admin@zapped.local",
                "avatar": "👑",
                "color": "#8B0000"  # Dark Red
            },

            # USER 2: SECURITY ANALYST
            "analyst": {
                "username": "analyst",
                "password_hash": self._hash_password("Analyst@456"),
                "role": "Security Analyst",
                "full_name": "Security Analyst",
                "email": "analyst@zapped.local",
                "avatar": "🔒",
                "color": "#FFA500"  # Orange
            },

            # USER 3: MONITOR
            "monitor": {
                "username": "monitor",
                "password_hash": self._hash_password("Monitor@789"),
                "role": "Monitor",
                "full_name": "System Monitor",
                "email": "monitor@zapped.local",
                "avatar": "👤",
                "color": "#17a2b8"  # Blue
            }
        }
        logger.info("Created 3 default users")

    def authenticate(self, username: str, password: str) -> dict:
        """Authenticate user"""
        if username in self.users:
            user = self.users[username]
            if user["password_hash"] == self._hash_password(password):
                logger.info(f"User {username} authenticated")
                # Return user data without password hash
                return {
                    'username': user['username'],
                    'role': user['role'],
                    'full_name': user['full_name'],
                    'email': user['email'],
                    'avatar': user['avatar'],
                    'color': user['color']
                }
        logger.warning(f"Authentication failed for {username}")
        return None

    def get_all_users(self) -> list:
        """Get all users (without password hashes)"""
        users_list = []
        for username, user_data in self.users.items():
            users_list.append({
                'username': user_data['username'],
                'role': user_data['role'],
                'avatar': user_data['avatar'],
                'color': user_data['color']
            })
        return users_list

    def save_users(self) -> bool:
        """Save users to file"""
        try:
            with open(self.users_file, 'w') as f:
                json.dump(self.users, f, indent=2)
            return True
        except Exception as e:
            logger.error(f"Error saving users: {e}")
            return False

    def user_count(self) -> int:
        """Get number of users"""
        return len(self.users)


class LogoManager:
    """Simple logo manager"""

    def get_logo(self, size=(200, 200)):
        """Return None - we'll use text logo"""
        return None


class LoginApp:
    """ZAPPED Login Application"""

    def __init__(self):
        self.user_manager = UserManager()
        self.logo_manager = LogoManager()
        self.current_user = None

        # Create main window
        self.root = ctk.CTk()
        self.root.title("ZAPPED - Secure Login")
        self.root.state("zoomed")

        # Center window
        self.center_window()

        # Set theme
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("dark-blue")

        # Colors
        self.colors = {
            'primary': '#8B0000',  # Dark Red
            'secondary': '#660000',
            'light': '#ffffff',
            'dark': '#1a0000'
        }

        self.setup_ui()
        self.root.bind('<Return>', lambda event: self.login())

    def center_window(self):
        """Center window on screen"""
        self.root.update_idletasks()
        width = self.root.winfo_width()
        height = self.root.winfo_height()
        x = (self.root.winfo_screenwidth() // 2) - (width // 2)
        y = (self.root.winfo_screenheight() // 2) - (height // 2)
        self.root.geometry(f'{width}x{height}+{x}+{y}')

    def setup_ui(self):
        """Setup login UI"""
        # Main container
        self.main_frame = ctk.CTkFrame(self.root, fg_color="transparent")
        self.main_frame.pack(fill="both", expand=True, padx=20, pady=20)

        # Left panel - Logo
        left_panel = ctk.CTkFrame(self.main_frame, fg_color="#1a0000", corner_radius=20)
        left_panel.pack(side="left", fill="both", expand=True, padx=(0, 10))

        logo_frame = ctk.CTkFrame(left_panel, fg_color="transparent")
        logo_frame.pack(expand=True, fill="both", padx=40, pady=40)

        # Logo
        logo_text = ctk.CTkLabel(
            logo_frame,
            text="⚡ ZAPPED",
            font=ctk.CTkFont(size=48, weight="bold"),
            text_color="#ffffff"
        )
        logo_text.pack(pady=(40, 20))

        subtitle = ctk.CTkLabel(
            logo_frame,
            text="Security Monitoring System",
            font=ctk.CTkFont(size=16),
            text_color="#ffcccc"
        )
        subtitle.pack()

        # System info
        info_frame = ctk.CTkFrame(logo_frame, fg_color="transparent")
        info_frame.pack(fill="x", pady=20)

        ctk.CTkLabel(
            info_frame,
            text="ZAPPED SECURITY MONITOR",
            font=ctk.CTkFont(size=24, weight="bold"),
            text_color="#ffffff"
        ).pack(pady=5)

        ctk.CTkLabel(
            info_frame,
            text="Advanced Threat Detection & Monitoring",
            font=ctk.CTkFont(size=14),
            text_color="#ffcccc"
        ).pack(pady=5)

        # Right panel - Login Form
        right_panel = ctk.CTkFrame(self.main_frame, fg_color="#ffffff", corner_radius=20)
        right_panel.pack(side="right", fill="both", expand=True, padx=(10, 0))

        form_container = ctk.CTkFrame(right_panel, fg_color="transparent")
        form_container.pack(expand=True, fill="both", padx=60, pady=60)

        # Welcome
        ctk.CTkLabel(
            form_container,
            text="Welcome Back",
            font=ctk.CTkFont(size=32, weight="bold"),
            text_color="#8B0000"
        ).pack(pady=(0, 10))

        ctk.CTkLabel(
            form_container,
            text="Select your account and login",
            font=ctk.CTkFont(size=14),
            text_color="#666666"
        ).pack(pady=(0, 30))

        # User selection
        users_frame = ctk.CTkFrame(form_container, fg_color="transparent")
        users_frame.pack(fill="x", pady=(0, 20))

        ctk.CTkLabel(
            users_frame,
            text="Select User:",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#8B0000"
        ).pack(anchor="w", pady=(0, 10))

        # Get all users
        users = self.user_manager.get_all_users()

        # Create user selection buttons
        self.user_var = tk.StringVar(value="admin")

        for user in users:
            user_row = ctk.CTkFrame(users_frame, fg_color="transparent")
            user_row.pack(fill="x", pady=5)

            radio = ctk.CTkRadioButton(
                user_row,
                text=f"{user['avatar']} {user['username']} ({user['role']})",
                variable=self.user_var,
                value=user['username'],
                text_color=user['color'],
                font=ctk.CTkFont(size=12, weight="bold")
            )
            radio.pack(side="left")

        # Username field (hidden, auto-filled by selection)
        self.username_entry = ctk.CTkEntry(
            form_container,
            height=45,
            font=ctk.CTkFont(size=14),
            border_color="#8B0000",
            fg_color="#f8f9fa"
        )
        self.username_entry.pack(fill="x", pady=(10, 20))
        self.username_entry.insert(0, "admin")

        # Bind user selection to update username field
        def update_username(*args):
            self.username_entry.delete(0, tk.END)
            self.username_entry.insert(0, self.user_var.get())

        self.user_var.trace('w', update_username)

        # Password field
        password_frame = ctk.CTkFrame(form_container, fg_color="transparent")
        password_frame.pack(fill="x", pady=(0, 20))

        ctk.CTkLabel(
            password_frame,
            text="Password",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#8B0000"
        ).pack(anchor="w", pady=(0, 5))

        self.password_entry = ctk.CTkEntry(
            password_frame,
            placeholder_text="Enter your password",
            show="•",
            height=45,
            font=ctk.CTkFont(size=14),
            border_color="#8B0000",
            fg_color="#f8f9fa"
        )
        self.password_entry.pack(fill="x")

        # Password hint based on selected user
        #self.password_hint = ctk.CTkLabel(
        #    form_container,
        #    text="",
        #    font=ctk.CTkFont(size=11, slant="italic"),
        #
        text_color="#888888"
        #)
        #self.password_hint.pack(pady=(5, 20))

        #def update_hint(*args):
        #    user = self.user_var.get()
        #    if user == "admin":
        #        self.password_hint.configure(text="Hint: Admin@123")
        #    elif user == "analyst":
        #        self.password_hint.configure(text="Hint: Analyst@456")
        #    elif user == "monitor":
        #        self.password_hint.configure(text="Hint: Monitor@789")

        #self.user_var.trace('w', update_hint)
        #update_hint()

        # Login button
        self.login_button = ctk.CTkButton(
            form_container,
            text="SIGN IN",
            command=self.login,
            height=50,
            font=ctk.CTkFont(size=16, weight="bold"),
            fg_color="#8B0000",
            hover_color="#660000",
            text_color="#ffffff"
        )
        self.login_button.pack(fill="x", pady=(10, 20))

        # User count
        ctk.CTkLabel(
            form_container,
            text=f"System configured for {self.user_manager.user_count()} authorized users",
            font=ctk.CTkFont(size=11),
            text_color="#888888"
        ).pack(pady=5)

        # Footer
        ctk.CTkLabel(
            form_container,
            text="© 2024 ZAPPED Security System | Confidential",
            font=ctk.CTkFont(size=10),
            text_color="#aaaaaa"
        ).pack(side="bottom", pady=20)

        # Set focus to password field
        self.password_entry.focus()

    def login(self):
        """Handle login attempt"""
        username = self.username_entry.get().strip()
        password = self.password_entry.get().strip()

        if not username or not password:
            messagebox.showwarning("Input Required", "Please enter password")
            return

        # Disable login button
        self.login_button.configure(state="disabled", text="Authenticating...")
        self.root.update()

        # Authenticate
        user = self.user_manager.authenticate(username, password)

        if user:
            logger.info(f"✅ Successful login: {username}")
            self.current_user = user
            self.root.destroy()
        else:
            self.login_button.configure(state="normal", text="SIGN IN")
            messagebox.showerror("Login Failed", "Invalid password")
            self.password_entry.delete(0, tk.END)
            self.password_entry.focus()

    def run(self):
        """Run login application"""
        self.root.mainloop()
        return self.current_user


if __name__ == "__main__":
    app = LoginApp()
    user = app.run()
    if user:
        print(f"✅ Logged in as: {user['username']} ({user['role']})")
    else:
        print("❌ Login cancelled")