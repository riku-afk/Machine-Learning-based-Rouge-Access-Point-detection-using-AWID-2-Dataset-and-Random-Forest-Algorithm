#!/usr/bin/env python3
"""
Rogue AP Detection System - Testing Script
This script tests the entire system to ensure everything is working correctly.
"""

import os
import sys
import time
import json
import requests
import subprocess
from pathlib import Path

def print_status(message, status="INFO"):
    """Print colored status messages"""
    colors = {
        "INFO": "\033[94m",
        "SUCCESS": "\033[92m", 
        "WARNING": "\033[93m",
        "ERROR": "\033[91m",
        "RESET": "\033[0m"
    }
    print(f"{colors.get(status, '')}{status}: {message}{colors['RESET']}")

def test_file_structure():
    """Test if all required files exist"""
    print_status("Testing file structure...")
    
    required_files = [
        'requirements.txt',
        'README.md',
        'backend/app.py',
        'backend/ml/trainer.py',
        'backend/ml/predictor.py',
        'database/models.py',
        'frontend/index.html',
        'deployment/scripts/setup.py',
        'deployment/scripts/run.py'
    ]
    
    missing_files = []
    for file_path in required_files:
        if not os.path.exists(file_path):
            missing_files.append(file_path)
    
    if missing_files:
        print_status(f"❌ Missing files: {', '.join(missing_files)}", "ERROR")
        return False
    
    print_status("✅ All required files present", "SUCCESS")
    return True

def test_python_imports():
    """Test if all Python modules can be imported"""
    print_status("Testing Python imports...")
    
    test_imports = [
        ('flask', 'Flask'),
        ('flask_socketio', 'SocketIO'),
        ('flask_cors', 'CORS'),
        ('sklearn', 'scikit-learn'),
        ('pandas', 'pandas'),
        ('numpy', 'numpy'),
        ('sqlite3', 'SQLite3')
    ]
    
    failed_imports = []
    for module, display_name in test_imports:
        try:
            __import__(module)
            print_status(f"   ✓ {display_name}", "SUCCESS")
        except ImportError:
            print_status(f"   ✗ {display_name}", "ERROR")
            failed_imports.append(display_name)
    
    if failed_imports:
        print_status(f"❌ Failed imports: {', '.join(failed_imports)}", "ERROR")
        print_status("Run: pip install -r requirements.txt", "WARNING")
        return False
    
    print_status("✅ All imports successful", "SUCCESS")
    return True

def test_database():
    """Test database functionality"""
    print_status("Testing database...")
    
    try:
        sys.path.insert(0, os.getcwd())
        from database.models import DatabaseModels
        
        # Initialize database
        db = DatabaseModels()
        
        # Test basic operations
        stats = db.get_system_stats()
        print_status(f"   ✓ Database initialized, stats: {stats['total_scanned']} scanned", "SUCCESS")
        
        # Test detection insertion
        test_detection = {
            'ssid': 'TestAP_' + str(int(time.time())),
            'rssi': -45,
            'rtt': 25.5,
            'encryption': 'WPA2',
            'frequency': 2.4,
            'channel': 6,
            'vendor': 'Test',
            'prediction': 0,
            'confidence': 0.85,
            'dt_prediction': 0,
            'rf_prediction': 0
        }
        
        detection_id = db.insert_detection(test_detection)
        print_status(f"   ✓ Test detection inserted with ID: {detection_id}", "SUCCESS")
        
        return True
        
    except Exception as e:
        print_status(f"❌ Database test failed: {e}", "ERROR")
        return False

def test_ml_models():
    """Test machine learning models"""
    print_status("Testing ML models...")
    
    try:
        sys.path.insert(0, os.getcwd())
        
        # Check if models exist
        model_files = [
            'data/models/random_forest_model.pkl',
            'data/models/imputer.pkl'
        ]
        
        missing_models = []
        for model_file in model_files:
            if not os.path.exists(model_file):
                missing_models.append(model_file)
        
        if missing_models:
            print_status("❌ Missing model files. Training models...", "WARNING")
            from backend.ml.trainer import RogueAPTrainer
            trainer = RogueAPTrainer()
            trainer.train_models()
            print_status("✅ Models trained successfully", "SUCCESS")
        
        # Test predictor
        from backend.ml.predictor import RogueAPPredictor
        predictor = RogueAPPredictor()
        
        # Test prediction
        test_data = {
            'ssid': 'TestNetwork',
            'rssi': -45,
            'rtt': 25.5,
            'encryption': 'WPA2',
            'frequency': 2.4,
            'channel': 6,
            'vendor': 'Cisco'
        }
        
        result = predictor.predict_single(test_data)
        prediction = 'ROGUE' if result['prediction'] == 1 else 'LEGITIMATE'
        confidence = result['confidence']
        
        print_status(f"   ✓ Test prediction: {prediction} ({confidence:.1%} confidence)", "SUCCESS")
        
        return True
        
    except Exception as e:
        print_status(f"❌ ML models test failed: {e}", "ERROR")
        return False

def test_api_endpoints():
    """Test API endpoints (requires server to be running)"""
    print_status("Testing API endpoints...")
    
    base_url = "http://localhost:5000/api"
    
    # Test endpoints
    endpoints = [
        '/health',
        '/stats',
        '/alerts',
        '/performance'
    ]
    
    for endpoint in endpoints:
        try:
            response = requests.get(f"{base_url}{endpoint}", timeout=5)
            if response.status_code == 200:
                print_status(f"   ✓ {endpoint} - OK", "SUCCESS")
            else:
                print_status(f"   ✗ {endpoint} - Status {response.status_code}", "ERROR")
                return False
        except requests.exceptions.RequestException:
            print_status(f"   ✗ {endpoint} - Connection failed", "ERROR")
            print_status("   Server may not be running. Start with: python deployment/scripts/run.py", "WARNING")
            return False
    
    # Test detection endpoint
    try:
        test_data = {
            'ssid': 'TestAPI',
            'rssi': -50,
            'rtt': 30.0,
            'encryption': 'WPA2',
            'frequency': 2.4,
            'channel': 6,
            'vendor': 'Test'
        }
        
        response = requests.post(f"{base_url}/detect", 
                               json=test_data, 
                               headers={'Content-Type': 'application/json'},
                               timeout=10)
        
        if response.status_code == 200:
            result = response.json()
            print_status(f"   ✓ /detect - {result['prediction'].upper()} ({result['confidence']:.1%})", "SUCCESS")
        else:
            print_status(f"   ✗ /detect - Status {response.status_code}", "ERROR")
            return False
            
    except requests.exceptions.RequestException as e:
        print_status(f"   ✗ /detect - Failed: {e}", "ERROR")
        return False
    
    print_status("✅ All API endpoints working", "SUCCESS")
    return True

def test_frontend_files():
    """Test frontend files"""
    print_status("Testing frontend files...")
    
    frontend_files = [
        'frontend/index.html',
        'frontend/assets/css/main.css',
        'frontend/assets/js/main.js'
    ]
    
    # Check main HTML file
    if os.path.exists('frontend/index.html'):
        with open('frontend/index.html', 'r') as f:
            content = f.read()
            
        # Check for essential elements
        essential_elements = [
            'Rogue AP Detection',
            'Chart.js',
            'socket.io',
            'detection-form',
            'trend-chart'
        ]
        
        missing_elements = []
        for element in essential_elements:
            if element not in content:
                missing_elements.append(element)
        
        if missing_elements:
            print_status(f"❌ Missing frontend elements: {', '.join(missing_elements)}", "ERROR")
            return False
        
        print_status("✅ Frontend files OK", "SUCCESS")
        return True
    
    else:
        print_status("❌ Frontend index.html not found", "ERROR")
        return False

def test_data_generation():
    """Test data generation"""
    print_status("Testing data generation...")
    
    try:
        sys.path.insert(0, os.getcwd())
        from backend.ml.trainer import RogueAPTrainer
        
        trainer = RogueAPTrainer()
        
        # Generate small test dataset
        df = trainer.generate_sample_data(n_samples=100)
        
        if len(df) == 100:
            legitimate_count = len(df[df['label'] == 0])
            rogue_count = len(df[df['label'] == 1])
            print_status(f"   ✓ Generated 100 samples: {legitimate_count} legitimate, {rogue_count} rogue", "SUCCESS")
            return True
        else:
            print_status("❌ Data generation failed", "ERROR")
            return False
            
    except Exception as e:
        print_status(f"❌ Data generation test failed: {e}", "ERROR")
        return False

def run_comprehensive_test():
    """Run all tests"""
    print_status("🧪 Starting Comprehensive System Test", "INFO")
    print_status("=" * 50, "INFO")
    
    tests = [
        ("File Structure", test_file_structure),
        ("Python Imports", test_python_imports),
        ("Database", test_database),
        ("ML Models", test_ml_models),
        ("Data Generation", test_data_generation),
        ("Frontend Files", test_frontend_files),
        ("API Endpoints", test_api_endpoints)
    ]
    
    passed_tests = 0
    total_tests = len(tests)
    
    for test_name, test_function in tests:
        print_status(f"\n🔍 Running {test_name} Test...", "INFO")
        try:
            if test_function():
                passed_tests += 1
            else:
                print_status(f"❌ {test_name} test failed", "ERROR")
        except Exception as e:
            print_status(f"❌ {test_name} test crashed: {e}", "ERROR")
    
    print_status("=" * 50, "INFO")
    print_status(f"📊 Test Results: {passed_tests}/{total_tests} tests passed", "INFO")
    
    if passed_tests == total_tests:
        print_status("🎉 All tests passed! System is ready.", "SUCCESS")
        return True
    else:
        failed_tests = total_tests - passed_tests
        print_status(f"❌ {failed_tests} tests failed. Please check the errors above.", "ERROR")
        return False

def main():
    """Main test function"""
    if len(sys.argv) > 1 and sys.argv[1] == '--api-only':
        # Test only API endpoints (useful when server is running)
        test_api_endpoints()
    else:
        # Run comprehensive test
        success = run_comprehensive_test()
        sys.exit(0 if success else 1)

if __name__ == "__main__":
    main()