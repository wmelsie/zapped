# debug_reports.py
import os
import inspect
from zapped.gui.main_app import ZappedApp

print("=" * 60)
print("🔍 REPORTS PAGE DIAGNOSTIC")
print("=" * 60)

# Check if methods exist
print("\n1. CHECKING METHODS:")
methods = ['create_reports_page', 'load_recent_reports', 'open_reports_folder']
for method in methods:
    if hasattr(ZappedApp, method):
        print(f"   ✅ {method} exists")
        # Get line numbers
        lines = inspect.getsourcelines(getattr(ZappedApp, method))
        print(f"      Defined at line {lines[1]}")
    else:
        print(f"   ❌ {method} MISSING")

# Check reports folder
print("\n2. CHECKING REPORTS FOLDER:")
reports_path = os.path.abspath("reports")
print(f"   Path: {reports_path}")
print(f"   Exists: {os.path.exists(reports_path)}")

if os.path.exists(reports_path):
    files = os.listdir(reports_path)
    print(f"   Files found: {len(files)}")
    for f in files[:5]:  # Show first 5
        print(f"      - {f}")

# Check if we can write to reports folder
try:
    test_file = os.path.join(reports_path, "test.txt")
    with open(test_file, 'w') as f:
        f.write("test")
    os.remove(test_file)
    print("   ✅ Can write to reports folder")
except Exception as e:
    print(f"   ❌ Cannot write: {e}")

print("\n3. NEXT STEPS:")
print("   Please share your ENTIRE main_app.py file or at least:")
print("   - The complete ZappedApp class definition")
print("   - All methods from create_home_page to the end")
print("   - Any error messages from the console")
print("=" * 60)