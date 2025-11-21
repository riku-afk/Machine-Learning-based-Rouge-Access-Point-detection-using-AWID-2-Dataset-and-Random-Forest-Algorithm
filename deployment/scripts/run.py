#!/usr/bin/env python3
"""
Rogue AP Detection System - Run Script
This script starts the entire system with proper initialization and monitoring.
"""

import os
import sys
import subprocess
import threading
import time
import webbrowser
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

def check_system_ready():
    """Check if the system is properly set up"""
    print_status("Checking system readiness...")
    
    # Check critical files
    critical_files = [
        'backend/app.py',
        'database/rogue_ap.db',
        'data/models/random_forest_model.pkl',
        'frontend/index.html'
    ]
    
    missing_files = []
    for file_path in critical_files:
        if not os.path.exists(file_path):
            missing_files.append(file_path)
    
    if missing_files:
        print_status("❌ System not ready. Missing files:", "ERROR")
        for file_path in missing_files:
            print_status(f"   - {file_path}", "ERROR")
        print_status("Please run: python deployment/scripts/setup.py", "WARNING")
        return False
    
    print_status("✅ System is ready to start", "SUCCESS")
    return True

def wait_for_server(url="http://localhost:5000", timeout=30):
    """Wait for the server to become available"""
    import urllib.request
    import urllib.error
    
    print_status(f"Waiting for server to start at {url}...")
    
    start_time = time.time()
    while time.time() - start_time < timeout:
        try:
            urllib.request.urlopen(url, timeout=5)
            print_status("✅ Server is running and ready", "SUCCESS")
            return True
        except (urllib.error.URLError, urllib.error.HTTPError):
            time.sleep(1)
            print(".", end="", flush=True)
    
    print_status(f"❌ Server failed to start within {timeout} seconds", "ERROR")
    return False

def open_browser_delayed(url, delay=3):
    """Open browser after a delay"""
    def delayed_open():
        time.sleep(delay)
        print_status(f"Opening browser to {url}...", "INFO")
        try:
            webbrowser.open(url)
            print_status("✅ Browser opened successfully", "SUCCESS")
        except Exception as e:
            print_status(f"❌ Could not open browser: {e}", "WARNING")
            print_status(f"Please manually open: {url}", "INFO")
    
    threading.Thread(target=delayed_open, daemon=True).start()

def run_flask_app():
    """Run the Flask application"""
    print_status("Starting Flask application...", "INFO")
    
    # Add current directory to Python path
    sys.path.insert(0, os.getcwd())
    
    try:
        # Import and run the Flask app
        from backend.app import app, socketio
        
        # Run with SocketIO support
        print_status("🚀 Starting Rogue AP Detection System", "SUCCESS")
        print_status("=" * 50, "SUCCESS")
        print_status("📊 Dashboard: http://localhost:5000", "INFO")
        print_status("🔌 API: http://localhost:5000/api/", "INFO") 
        print_status("🌐 WebSocket: Connected for real-time updates", "INFO")
        print_status("=" * 50, "SUCCESS")
        print_status("Press Ctrl+C to stop the server", "WARNING")
        print_status("=" * 50, "INFO")
        
        # Open browser after a short delay
        open_browser_delayed("http://localhost:5000", delay=2)
        
        # Start the server
        socketio.run(app, 
                    host='0.0.0.0', 
                    port=5000, 
                    debug=False,  # Disable debug to reduce console output
                    allow_unsafe_werkzeug=True)
                    
    except KeyboardInterrupt:
        print_status("\n🛑 Server stopped by user", "WARNING")
    except ImportError as e:
        print_status(f"❌ Import error: {e}", "ERROR")
        print_status("Please run setup first: python deployment/scripts/setup.py", "WARNING")
    except Exception as e:
        print_status(f"❌ Failed to start server: {e}", "ERROR")

def display_system_info():
    """Display system information and instructions"""
    print_status("🛡️ Rogue AP Detection System", "INFO")
    print_status("=" * 60, "INFO")
    print_status("Real-time WiFi Security Monitoring Dashboard", "INFO")
    print_status("", "INFO")
    print_status("Features:", "INFO")
    print_status("• Machine Learning Detection (Decision Tree + Random Forest)", "INFO")
    print_status("• Real-time Dashboard with Charts", "INFO")
    print_status("• WebSocket Alerts", "INFO")
    print_status("• Manual AP Testing", "INFO")
    print_status("• Performance Metrics", "INFO")
    print_status("", "INFO")
    print_status("Usage:", "INFO")
    print_status("1. Fill out the detection form with AP details", "INFO")
    print_status("2. Click 'Detect Rogue AP' to analyze", "INFO")
    print_status("3. Monitor real-time alerts and statistics", "INFO")
    print_status("4. View detection trends and model performance", "INFO")
    print_status("=" * 60, "INFO")

def check_dependencies():
    """Check if required dependencies are installed"""
    print_status("Checking dependencies...")
    
    required_packages = [
        'flask',
        'flask_socketio', 
        'flask_cors',
        'sklearn',
        'pandas',
        'numpy'
    ]
    
    missing_packages = []
    for package in required_packages:
        try:
            __import__(package)
        except ImportError:
            missing_packages.append(package)
    
    if missing_packages:
        print_status("❌ Missing required packages:", "ERROR")
        for package in missing_packages:
            print_status(f"   - {package}", "ERROR")
        print_status("Please run: pip install -r requirements.txt", "WARNING")
        return False
    
    print_status("✅ All dependencies are installed", "SUCCESS")
    return True

def create_logs_directory():
    """Ensure logs directory exists"""
    logs_dir = Path("data/logs")
    logs_dir.mkdir(parents=True, exist_ok=True)

def main():
    """Main run function"""
    # Clear screen for better presentation
    os.system('cls' if os.name == 'nt' else 'clear')
    
    # Display system info
    display_system_info()
    
    # Create logs directory
    create_logs_directory()
    
    # Check dependencies
    if not check_dependencies():
        sys.exit(1)
    
    # Check if system is ready
    if not check_system_ready():
        sys.exit(1)
    
    # Run the Flask application
    run_flask_app()

if __name__ == "__main__":
    main()