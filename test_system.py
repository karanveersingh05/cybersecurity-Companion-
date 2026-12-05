"""
Test script to verify core functionality
Run this before launching the full GUI
"""
import sys
import os

print("=" * 60)
print("Cybersecurity Companion - System Check")
print("=" * 60)

# Test 1: Python version
print("\n[1/8] Checking Python version...")
if sys.version_info >= (3, 10):
    print(f"✓ Python {sys.version_info.major}.{sys.version_info.minor} - OK")
else:
    print(f"✗ Python {sys.version_info.major}.{sys.version_info.minor} - Need 3.10+")
    sys.exit(1)

# Test 2: Import core modules
print("\n[2/8] Checking core dependencies...")
try:
    import numpy
    import pandas
    import sklearn
    print("✓ NumPy, Pandas, scikit-learn - OK")
except ImportError as e:
    print(f"✗ Missing: {e}")
    print("Run: pip install -r requirements.txt")
    sys.exit(1)

# Test 3: Import PyQt6
print("\n[3/8] Checking GUI framework...")
try:
    from PyQt6.QtWidgets import QApplication
    print("✓ PyQt6 - OK")
except ImportError:
    print("✗ PyQt6 not found")
    print("Run: pip install PyQt6")
    sys.exit(1)

# Test 4: Import project modules
print("\n[4/8] Checking project modules...")
try:
    import config
    from database import DatabaseManager
    from detection import PhishingDetector, AnomalyDetector
    from security import SecurityValidator
    print("✓ Project modules - OK")
except ImportError as e:
    print(f"✗ Module import failed: {e}")
    sys.exit(1)

# Test 5: Initialize database
print("\n[5/8] Initializing database...")
try:
    db = DatabaseManager()
    print("✓ Database initialized - OK")
except Exception as e:
    print(f"✗ Database error: {e}")
    sys.exit(1)

# Test 6: Train/load phishing detector
print("\n[6/8] Loading phishing detector...")
try:
    phishing = PhishingDetector()
    print("✓ Phishing detector ready - OK")
except Exception as e:
    print(f"✗ Phishing detector error: {e}")
    sys.exit(1)

# Test 7: Train/load anomaly detector
print("\n[7/8] Loading anomaly detector...")
try:
    anomaly = AnomalyDetector()
    print("✓ Anomaly detector ready - OK")
except Exception as e:
    print(f"✗ Anomaly detector error: {e}")
    sys.exit(1)

# Test 8: Quick functionality test
print("\n[8/8] Running quick functionality test...")
try:
    # Test phishing detection
    result = phishing.analyze_url("https://www.google.com")
    assert 'classification' in result
    print(f"  • Phishing test: {result['classification']}")
    
    # Test anomaly detection
    test_logs = "INFO User login successful\nERROR Login failed"
    result = anomaly.analyze_logs(test_logs)
    assert 'anomaly_count' in result
    print(f"  • Anomaly test: {result['anomaly_count']} anomalies found")
    
    print("✓ Functionality tests passed - OK")
except Exception as e:
    print(f"✗ Functionality test failed: {e}")
    sys.exit(1)

# Optional: Check sentence-transformers
print("\n[Optional] Checking AI assistant dependencies...")
try:
    import sentence_transformers
    import faiss
    print("✓ sentence-transformers, FAISS - OK (Full RAG available)")
except ImportError:
    print("⚠ sentence-transformers/FAISS not found (Fallback mode will be used)")

print("\n" + "=" * 60)
print("✓ ALL CHECKS PASSED!")
print("=" * 60)
print("\nYou can now run the application:")
print("  python main.py")
print("\nFor first-time users, see QUICKSTART.md")
print("=" * 60)
