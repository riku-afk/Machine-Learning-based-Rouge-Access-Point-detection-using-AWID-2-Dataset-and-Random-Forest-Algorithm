#!/usr/bin/env python3
"""
Rogue AP Detection System - Setup Script
This script sets up the entire system including dependencies, database, and ML models.
"""

import os
import sys
import subprocess
import sqlite3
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

def run_command(command, description):
    """Run a command and handle errors"""
    print_status(f"Running: {description}")
    try:
        result = subprocess.run(command, shell=True, check=True, 
                              capture_output=True, text=True)
        print_status(f"✅ {description} completed successfully", "SUCCESS")
        return True
    except subprocess.CalledProcessError as e:
        print_status(f"❌ {description} failed: {e.stderr}", "ERROR")
        return False

def check_python_version():
    """Check if Python version is compatible"""
    print_status("Checking Python version...")
    version = sys.version_info
    if version.major == 3 and version.minor >= 8:
        print_status(f"✅ Python {version.major}.{version.minor} is compatible", "SUCCESS")
        return True
    else:
        print_status(f"❌ Python {version.major}.{version.minor} is not compatible. Need Python 3.8+", "ERROR")
        return False

def create_directories():
    """Create necessary directories"""
    print_status("Creating project directories...")
    
    directories = [
        "backend/api",
        "backend/ml", 
        "backend/services",
        "backend/utils",
        "database/repositories",
        "database/migrations",
        "frontend/assets/css",
        "frontend/assets/js/components",
        "frontend/assets/js/services",
        "frontend/assets/js/utils",
        "frontend/assets/images/icons",
        "data/raw",
        "data/processed", 
        "data/models",
        "data/logs",
        "tests/backend",
        "tests/frontend",
        "tests/integration",
        "docs"
    ]
    
    for directory in directories:
        Path(directory).mkdir(parents=True, exist_ok=True)
        
    print_status("✅ All directories created successfully", "SUCCESS")

def install_dependencies():
    """Install Python dependencies"""
    print_status("Installing Python dependencies...")
    
    # Check if requirements.txt exists
    if not os.path.exists("requirements.txt"):
        print_status("❌ requirements.txt not found", "ERROR")
        return False
    
    # Install dependencies
    success = run_command(
        f"{sys.executable} -m pip install -r requirements.txt",
        "Installing dependencies from requirements.txt"
    )
    
    if success:
        print_status("✅ All dependencies installed successfully", "SUCCESS")
    
    return success

def initialize_database():
    """Initialize SQLite database"""
    print_status("Initializing database...")
    
    try:
        # Import and initialize database models
        sys.path.append(os.getcwd())
        from database.models import DatabaseModels
        
        # Initialize database
        db = DatabaseModels()
        print_status("✅ Database initialized successfully", "SUCCESS")
        
        # Add some sample data for testing
        print_status("Adding sample system stats...")
        conn = db.get_connection()
        cursor = conn.cursor()
        
        # Ensure system stats are initialized
        cursor.execute('SELECT COUNT(*) as count FROM system_stats')
        if cursor.fetchone()['count'] == 0:
            cursor.execute('''
                INSERT INTO system_stats (total_scanned, rogue_detected, legitimate_aps)
                VALUES (0, 0, 0)
            ''')
            conn.commit()
        
        conn.close()
        print_status("✅ Database setup completed", "SUCCESS")
        return True
        
    except Exception as e:
        print_status(f"❌ Database initialization failed: {e}", "ERROR")
        return False

def train_ml_models():
    """Train the machine learning models"""
    print_status("Training machine learning models...")
    
    try:
        # Import and run trainer
        sys.path.append(os.getcwd())
        from backend.ml.trainer import RogueAPTrainer
        
        trainer = RogueAPTrainer()
        dt_metrics, rf_metrics = trainer.train_models()
        
        print_status("✅ ML models trained successfully", "SUCCESS")
        print_status(f"   Decision Tree Accuracy: {dt_metrics['accuracy']:.2%}")
        print_status(f"   Random Forest Accuracy: {rf_metrics['accuracy']:.2%}")
        
        return True
        
    except Exception as e:
        print_status(f"❌ ML model training failed: {e}", "ERROR")
        return False

def create_init_files():
    """Create __init__.py files for Python packages"""
    print_status("Creating Python package files...")
    
    init_files = [
        "backend/__init__.py",
        "backend/api/__init__.py", 
        "backend/ml/__init__.py",
        "backend/services/__init__.py",
        "backend/utils/__init__.py",
        "database/__init__.py",
        "database/repositories/__init__.py",
        "tests/__init__.py",
        "tests/backend/__init__.py",
        "tests/frontend/__init__.py",
        "tests/integration/__init__.py"
    ]
    
    for init_file in init_files:
        Path(init_file).touch()
    
    print_status("✅ Python package files created", "SUCCESS")

def create_config_file():
    """Create configuration file"""
    print_status("Creating configuration file...")
    
    config_content = '''"""
Configuration settings for Rogue AP Detection System
"""

import os

class Config:
    # Flask settings
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'rogue-ap-detection-secret-key'
    DEBUG = True
    
    # Database settings
    DATABASE_PATH = 'database/rogue_ap.db'
    
    # ML Model settings
    MODEL_PATH = 'data/models/'
    DATASET_PATH = 'data/raw/network_dataset.csv'
    
    # API settings
    API_HOST = '0.0.0.0'
    API_PORT = 5000
    
    # WebSocket settings
    SOCKETIO_ASYNC_MODE = 'threading'
    
    # Logging settings
    LOG_LEVEL = 'INFO'
    LOG_FILE = 'data/logs/app.log'

class DevelopmentConfig(Config):
    DEBUG = True

class ProductionConfig(Config):
    DEBUG = False

# Default configuration
config = DevelopmentConfig()
'''
    
    with open('backend/config.py', 'w') as f:
        f.write(config_content)
    
    print_status("✅ Configuration file created", "SUCCESS")

def verify_setup():
    """Verify that everything is set up correctly"""
    print_status("Verifying setup...")
    
    # Check critical files
    critical_files = [
        'requirements.txt',
        'backend/app.py',
        'backend/ml/trainer.py',
        'backend/ml/predictor.py',
        'database/models.py',
        'frontend/index.html',
        'database/rogue_ap.db'
    ]
    
    missing_files = []
    for file_path in critical_files:
        if not os.path.exists(file_path):
            missing_files.append(file_path)
    
    if missing_files:
        print_status(f"❌ Missing critical files: {', '.join(missing_files)}", "ERROR")
        return False
    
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
        print_status(f"❌ Missing ML model files: {', '.join(missing_models)}", "ERROR")
        return False
    
    print_status("✅ Setup verification completed successfully", "SUCCESS")
    return True

def main():
    """Main setup function"""
    print_status("🚀 Starting Rogue AP Detection System Setup", "INFO")
    print_status("=" * 50, "INFO")
    
    # Step 1: Check Python version
    if not check_python_version():
        sys.exit(1)
    
    # Step 2: Create directories
    create_directories()
    
    # Step 3: Create Python package files
    create_init_files()
    
    # Step 4: Create configuration
    create_config_file()
    
    # Step 5: Install dependencies
    if not install_dependencies():
        print_status("❌ Setup failed at dependency installation", "ERROR")
        sys.exit(1)
    
    # Step 6: Initialize database
    if not initialize_database():
        print_status("❌ Setup failed at database initialization", "ERROR")
        sys.exit(1)
    
    # Step 7: Train ML models
    if not train_ml_models():
        print_status("❌ Setup failed at ML model training", "ERROR")
        sys.exit(1)
    
    # Step 8: Verify setup
    if not verify_setup():
        print_status("❌ Setup verification failed", "ERROR")
        sys.exit(1)
    
    print_status("=" * 50, "SUCCESS")
    print_status("🎉 Setup completed successfully!", "SUCCESS")
    print_status("=" * 50, "SUCCESS")
    print_status("Next steps:", "INFO")
    print_status("1. Run: python deployment/scripts/run.py", "INFO")
    print_status("2. Open browser to: http://localhost:5000", "INFO")
    print_status("3. Start detecting rogue access points!", "INFO")

if __name__ == "__main__":
    main()