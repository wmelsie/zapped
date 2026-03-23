# zapped/main.py
import os
import sys
import logging

# Setup logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)


def setup_environment():
    """Setup all required directories and paths"""
    print("=" * 60)
    print("⚡ ZAPPED SECURITY MONITOR - Initializing...")
    print("=" * 60)

    # Create required directories
    directories = ['data', 'logs', 'reports', 'assets']
    for directory in directories:
        os.makedirs(directory, exist_ok=True)
        print(f"📁 Created: {directory}/")

    # Get absolute paths
    current_dir = os.path.dirname(os.path.abspath(__file__))  # zapped folder
    project_root = os.path.dirname(current_dir)  # Project root

    print(f"\n📂 Current directory: {current_dir}")
    print(f"📂 Project root: {project_root}")

    # Add to Python path
    if project_root not in sys.path:
        sys.path.insert(0, project_root)
    if current_dir not in sys.path:
        sys.path.insert(0, current_dir)

    # Add module directories
    module_dirs = [
        os.path.join(current_dir, 'gui'),
        os.path.join(current_dir, 'detectors'),
        os.path.join(current_dir, 'monitors'),
        os.path.join(current_dir, 'alerts'),
        os.path.join(current_dir, 'auth'),
        os.path.join(current_dir, 'utils'),
    ]

    for dir_path in module_dirs:
        if os.path.exists(dir_path) and dir_path not in sys.path:
            sys.path.insert(0, dir_path)
            print(f"📦 Added to path: {os.path.basename(dir_path)}")

    print(f"\n🔍 Python path first 3 entries:")
    for i, path in enumerate(sys.path[:3]):
        print(f"  {i}: {path}")

    return current_dir, project_root


def main():
    """Main entry point"""
    try:
        # Setup environment
        zapped_dir, project_root = setup_environment()

        print("\n1. Importing modules...")

        # Import login app
        try:
            from zapped.gui.login_app import LoginApp
            from zapped.gui.main_app import ZappedApp
            print("✅ GUI modules imported successfully")
        except ImportError as e:
            print(f"⚠️ Import failed: {e}")
            # Try direct import
            try:
                sys.path.insert(0, os.path.join(zapped_dir, 'gui'))
                from login_app import LoginApp
                from main_app import ZappedApp
                print("✅ GUI modules imported successfully (direct)")
            except ImportError as e2:
                print(f"❌ Failed to import: {e2}")
                raise

        # ========== LOGIN SCREEN CODE STARTS HERE ==========
        print("\n2. Starting login screen...")
        login_app = LoginApp()
        current_user = login_app.run()

        if current_user:
            print(f"\n✅ Login successful: {current_user['username']}")
            print("3. Starting main application...")
            app = ZappedApp(current_user)
            app.run()
        else:
            print("\n❌ Login cancelled or failed")
        # ========== LOGIN SCREEN CODE ENDS HERE ==========

    except Exception as e:
        print(f"\n❌ FATAL ERROR: {e}")
        import traceback
        traceback.print_exc()

        print("\n" + "=" * 60)
        print("TROUBLESHOOTING:")
        print("1. Make sure all packages are installed: pip install -r requirements.txt")
        print("2. Check that you're running from the project root")
        print("3. Try: python -m zapped.main")
        print("=" * 60)

    print("\n" + "=" * 60)
    print("Application terminated")
    input("Press Enter to close...")


if __name__ == "__main__":
    main()