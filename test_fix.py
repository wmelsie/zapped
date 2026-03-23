# test_fix.py - Run this to test if the fix works
import os
import sys

print("🧪 Testing Zapped Malware Detector Fix")
print("=" * 50)

# Get the project structure
project_root = os.path.dirname(os.path.abspath(__file__))
print(f"Project root: {project_root}")

# Check if malware_detector.py exists
detector_path = os.path.join(project_root, 'zapped', 'detectors', 'malware_detector.py')
if os.path.exists(detector_path):
    print(f"✅ malware_detector.py found at: {detector_path}")
else:
    print(f"❌ malware_detector.py NOT found at: {detector_path}")
    # Search for it
    for root, dirs, files in os.walk(project_root):
        if 'malware_detector.py' in files:
            print(f"   Found at: {os.path.join(root, 'malware_detector.py')}")
            break

# Test imports
print("\n🔍 Testing imports...")
try:
    # Add to path
    sys.path.insert(0, project_root)
    sys.path.insert(0, os.path.join(project_root, 'zapped'))
    sys.path.insert(0, os.path.join(project_root, 'zapped', 'detectors'))

    from malware_detector import ThreatDetector

    print("✅ Direct import from malware_detector.py SUCCESS")

    td = ThreatDetector()
    print("✅ ThreatDetector instance created")

    # Test basic functionality
    result = td.quick_scan(__file__)
    print(f"✅ Quick scan test: {type(result)}")

except ImportError as e:
    print(f"❌ Direct import failed: {e}")

    # Try package import
    try:
        from zapped.detectors.malware_detector import ThreatDetector

        print("✅ Package import from zapped.detectors.malware_detector SUCCESS")
    except ImportError as e2:
        print(f"❌ Package import also failed: {e2}")

print("\n🎯 Now run: python main.py")
print("   The malware detector should work correctly!")