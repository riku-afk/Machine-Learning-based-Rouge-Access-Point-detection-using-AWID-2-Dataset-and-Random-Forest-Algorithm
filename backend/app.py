from flask import Flask, request, jsonify, render_template, session
from flask_socketio import SocketIO, emit
from flask_cors import CORS
import sys
import os
import json
import pandas as pd
import numpy as np
import joblib
from datetime import datetime, timedelta, timezone
from werkzeug.utils import secure_filename
import uuid
import threading
import psutil
import platform
from pathlib import Path
from functools import wraps
from flask import request, redirect, make_response
from collections import Counter
from explainer import AWIDExplainer
# Suppress warnings for clean output
import warnings
warnings.filterwarnings('ignore', message='X does not have valid feature names')
warnings.filterwarnings('ignore', category=UserWarning, module='sklearn')

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Import our custom modules
from database.models import DatabaseModels
from backend.services.network_scanner import RealNetworkScanner

app = Flask(__name__, 
           static_folder='../frontend/assets',
           template_folder='../frontend')
app.config['SECRET_KEY'] = 'rogue-ap-detection-secret-key'

# File upload configuration
app.config['UPLOAD_FOLDER'] = 'data/uploads'
app.config['MAX_CONTENT_LENGTH'] = 100 * 1024 * 1024  # 100MB max file size
ALLOWED_EXTENSIONS = {'csv', 'json', 'xlsx', 'xls'}

# Model paths
MODEL_PATH = "data/models/random_forest_model.pkl"

# Ensure upload directory exists
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# Enable CORS for all routes
CORS(app)

# Initialize SocketIO
socketio = SocketIO(app, cors_allowed_origins="*")

# Global variables for models
ml_model = None
imputer = None
explainer = None

# Initialize components
try:
    db = DatabaseModels()
    network_scanner = RealNetworkScanner()
    print("✅ Database and network scanner initialized successfully")
except Exception as e:
    print(f"❌ Error initializing database/scanner: {e}")
    db = None
    network_scanner = None

def sanitize_for_json(obj):
    """Recursively sanitize data to be JSON serializable"""
    if isinstance(obj, dict):
        return {k: sanitize_for_json(v) for k, v in obj.items()}
    elif isinstance(obj, list):
        return [sanitize_for_json(item) for item in obj]
    elif pd.isna(obj) or obj is np.nan or str(obj).lower() == 'nan':
        return None
    elif isinstance(obj, (np.integer, np.floating)):
        if np.isnan(obj) or np.isinf(obj):
            return None
        return float(obj) if isinstance(obj, np.floating) else int(obj)
    elif isinstance(obj, np.ndarray):
        return obj.tolist()
    else:
        return obj

def load_ml_models():
    """Load Model and initialize explainer"""
    global ml_model, explainer
    try:
        ml_model = joblib.load(MODEL_PATH)
        print(f"✅ Random Forest model loaded from {MODEL_PATH}")
        
        # Initialize explainer
        explainer = AWIDExplainer(MODEL_PATH)
        print("✅ Explainer initialized")
        
        return True
    except Exception as e:
        print(f"❌ Error loading model: {e}")
        ml_model = None
        explainer = None
        return False

def preprocess_awid_data(X_data):
    """Preprocess for pipeline input"""
    try:
        # Step 1: Replace '?' with NaN
        X_processed = X_data.replace('?', np.nan)
        
        # Step 2: Convert MAC addresses to numeric (if present)
        mac_columns = ['wlan.sa', 'wlan.da', 'wlan.ta', 'wlan.ra', 'wlan.bssid']
        for col in mac_columns:
            if col in X_processed.columns:
                def mac_to_numeric(mac):
                    if pd.isna(mac) or mac == '?' or mac == np.nan:
                        return np.nan
                    if isinstance(mac, str) and ':' in mac:
                        try:
                            return int(mac.replace(':', ''), 16)
                        except:
                            return np.nan
                    return mac
                
                X_processed[col] = X_processed[col].apply(mac_to_numeric)
        
        # Step 3: Convert all columns to numeric
        for col in X_processed.columns:
            X_processed[col] = pd.to_numeric(X_processed[col], errors='coerce')
        
        # Step 4: DON'T fillna - let the pipeline imputer handle it
        # X_processed = X_processed.fillna(X_processed.median())  # REMOVE THIS LINE
        
        return X_processed
        
    except Exception as e:
        print(f"Preprocessing error: {e}")
        raise


def predict_awid_packets(X_processed):
    """Make predictions using the newly trained model"""
    global ml_model
    
    if ml_model is None:
        raise Exception("Model not loaded")
    
    try:
        print(f"🔮 Making predictions on {len(X_processed)} samples...")
        
        # Check if model is a pipeline or direct model
        if hasattr(ml_model, 'named_steps'):
            # It's a pipeline - it handles preprocessing internally
            predictions = ml_model.predict(X_processed)
            prediction_probabilities = ml_model.predict_proba(X_processed)
        else:
            # It's just the model - data should already be preprocessed
            predictions = ml_model.predict(X_processed)
            prediction_probabilities = ml_model.predict_proba(X_processed)
        
        print(f"✅ Predictions complete")
        return predictions, prediction_probabilities
        
    except Exception as e:
        print(f"❌ Prediction error: {e}")
        raise

def allowed_file(filename):
    """Check if file has allowed extension"""
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def require_auth(f):
    """Decorator to require authentication for routes"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        session_token = request.cookies.get('session_token')
        
        if not session_token:
            if request.path.startswith('/api/'):
                return jsonify({'error': 'Authentication required'}), 401
            else:
                return redirect('/login')
        
        if db is None:
            return jsonify({'error': 'Database not available'}), 500
            
        user = db.validate_session(session_token)
        if not user:
            if request.path.startswith('/api/'):
                return jsonify({'error': 'Invalid or expired session'}), 401
            else:
                return redirect('/login')
        
        request.current_user = {
            'id': user['user_id'],
            'username': user['username'],
            'role': user['role']
        }
        return f(*args, **kwargs)
    
    return decorated_function

def require_role(role):
    """Decorator to require specific role"""
    def decorator(f):
        @wraps(f)
        @require_auth
        def decorated_function(*args, **kwargs):
            if request.current_user['role'] != role and request.current_user['role'] != 'admin':
                return jsonify({'error': 'Insufficient permissions'}), 403
            return f(*args, **kwargs)
        return decorated_function
    return decorator

def require_admin(f):
    """Decorator to require admin role"""
    @wraps(f)
    @require_auth
    def decorated_function(*args, **kwargs):
        if request.current_user['role'] != 'admin':
            return jsonify({'error': 'Admin access required'}), 403
        return f(*args, **kwargs)
    return decorated_function

@socketio.on('request_stats')
def handle_request_stats():
    """Handle stats request from client"""
    try:
        if db is None:
            emit('stats_update', {'error': 'Database not available'})
            return
        
        stats = db.get_system_stats()
        
        # Add detection rate
        total = stats['total_scanned']
        if total > 0:
            stats['rogue_rate'] = round((stats['rogue_detected'] / total) * 100, 2)
            stats['legitimate_rate'] = round((stats['legitimate_aps'] / total) * 100, 2)
        else:
            stats['rogue_rate'] = 0
            stats['legitimate_rate'] = 0
        
        # Add model status
        stats['awid2_models_loaded'] = ml_model is not None
        stats['network_scanner_available'] = network_scanner is not None
        stats['last_updated'] = datetime.now().isoformat()
        
        emit('stats_update', stats)
        print(f"📡 Stats update sent: {stats}")
        
    except Exception as e:
        print(f"Error handling stats request: {e}")
        emit('stats_update', {'error': str(e)})

@socketio.on('request_recent_alerts')  
def handle_request_recent_alerts():
    """Handle recent alerts request"""
    try:
        if db is None:
            emit('recent_alerts_update', {'error': 'Database not available'})
            return
            
        alerts = db.get_recent_alerts(limit=10)
        emit('recent_alerts_update', {'alerts': alerts})
        print(f"📡 Recent alerts sent: {len(alerts)} alerts")
        
    except Exception as e:
        print(f"Error getting recent alerts: {e}")
        emit('recent_alerts_update', {'error': str(e)})

@socketio.on('mark_alert_resolved')
def handle_mark_alert_resolved(data):
    """Handle marking alert as resolved"""
    try:
        alert_id = data.get('alert_id')
        
        if not alert_id or db is None:
            emit('alert_resolution_response', {'success': False, 'error': 'Invalid request'})
            return
        
        # Update alert in database (you'll need to add this method to your DatabaseModels)
        success = db.mark_alert_resolved(alert_id)
        
        if success:
            # Broadcast to all clients that alert was resolved
            socketio.emit('alert_resolved', {'alert_id': alert_id, 'timestamp': datetime.now(timezone.utc).isoformat()})
            emit('alert_resolution_response', {'success': True, 'alert_id': alert_id})
            print(f"✅ Alert {alert_id} marked as resolved")
        else:
            emit('alert_resolution_response', {'success': False, 'error': 'Failed to resolve alert'})
            
    except Exception as e:
        print(f"Error resolving alert: {e}")
        emit('alert_resolution_response', {'success': False, 'error': str(e)})

@socketio.on('test_alert')
def handle_test_alert():
    """Handle test alert request (for debugging)"""
    try:
        test_alert = {
            'id': 'test_' + str(int(datetime.now().timestamp())),
            'message': 'Test alert from WebSocket service',
            'severity': 'medium',
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'attack_type': 'test',
            'confidence': 0.85,
            'source': 'websocket_test',
            'ssid': 'Test_Network',
            'rssi': -65
        }
        
        # Emit test alert to all clients
        socketio.emit('new_alert', test_alert)
        print(f"📡 Test alert sent: {test_alert}")
        
        emit('test_alert_response', {'success': True, 'message': 'Test alert sent'})
        
    except Exception as e:
        print(f"Error sending test alert: {e}")
        emit('test_alert_response', {'success': False, 'error': str(e)})

# Route definitions
@app.route('/')
@require_auth
def dashboard():
    """Serve the main dashboard"""
    return render_template('index.html')

@app.route('/login')
def login_page():
    """Serve login page"""
    return render_template('login.html')

# Authentication endpoints
@app.route('/api/auth/register', methods=['POST'])
def register():
    """User registration endpoint"""
    try:
        data = request.get_json()
        
        if not data:
            return jsonify({'error': 'No data provided'}), 400
        
        username = data.get('username', '').strip()
        email = data.get('email', '').strip()
        password = data.get('password', '')
        confirm_password = data.get('confirm_password', '')
        
        # Validation
        if not username or not email or not password:
            return jsonify({'error': 'Username, email, and password are required'}), 400
        
        if len(username) < 3:
            return jsonify({'error': 'Username must be at least 3 characters long'}), 400
        
        if len(password) < 6:
            return jsonify({'error': 'Password must be at least 6 characters long'}), 400
        
        if password != confirm_password:
            return jsonify({'error': 'Passwords do not match'}), 400
        
        if '@' not in email or '.' not in email.split('@')[1]:
            return jsonify({'error': 'Please enter a valid email address'}), 400
        
        if db is None:
            return jsonify({'error': 'Database not available'}), 500
        
        # Register user
        result = db.register_user(username, email, password)
        
        if result['success']:
            return jsonify({
                'message': 'Account created successfully! You can now login.',
                'user': {
                    'username': result['username'],
                    'email': result['email'],
                    'role': result['role']
                }
            }), 201
        else:
            return jsonify({'error': result['message']}), 400
        
    except Exception as e:
        print(f"Registration error: {e}")
        return jsonify({'error': 'Registration failed. Please try again.'}), 500

@app.route('/api/auth/login', methods=['POST'])
def login():
    """User login endpoint"""
    try:
        data = request.get_json()
        
        if not data or not data.get('username') or not data.get('password'):
            return jsonify({'error': 'Username and password are required'}), 400
        
        if db is None:
            return jsonify({'error': 'Database not available'}), 500
        
        username = data['username'].strip()
        password = data['password']
        
        # Authenticate user
        user = db.authenticate_user(username, password)
        
        if not user:
            return jsonify({'error': 'Invalid credentials'}), 401
        
        if isinstance(user, dict) and 'error' in user:
            return jsonify(user), 401
        
        # Create session
        ip_address = request.environ.get('HTTP_X_FORWARDED_FOR', request.remote_addr)
        user_agent = request.headers.get('User-Agent', '')
        
        session_token = db.create_session(
            user['id'], 
            ip_address=ip_address, 
            user_agent=user_agent
        )
        
        # Create response with secure cookie
        response = make_response(jsonify({
            'message': 'Login successful',
            'user': {
                'username': user['username'],
                'role': user['role']
            }
        }))
        
        response.set_cookie(
            'session_token', 
            session_token, 
            httponly=True,
            secure=False,
            samesite='Lax',
            max_age=86400
        )
        
        return response
        
    except Exception as e:
        return jsonify({'error': 'Login failed', 'details': str(e)}), 500

@app.route('/api/auth/logout', methods=['POST'])
@require_auth
def logout():
    """User logout endpoint"""
    try:
        session_token = request.cookies.get('session_token')
        
        if session_token and db is not None:
            db.logout_session(session_token)
        
        response = make_response(jsonify({'message': 'Logout successful'}))
        response.set_cookie('session_token', '', expires=0)
        
        return response
        
    except Exception as e:
        return jsonify({'error': 'Logout failed', 'details': str(e)}), 500
    
@app.route('/api/auth/verify', methods=['GET'])
def verify_session():
    """Verify current session"""
    try:
        session_token = request.cookies.get('session_token')
        
        if not session_token or db is None:
            return jsonify({'authenticated': False}), 200
        
        user = db.validate_session(session_token)
        
        if not user:
            response = make_response(jsonify({'authenticated': False}))
            response.set_cookie('session_token', '', expires=0)
            return response
        
        return jsonify({
            'authenticated': True,
            'user': {
                'id': user['user_id'],
                'username': user['username'],
                'role': user['role']
            }
        })
        
    except Exception as e:
        return jsonify({'error': 'Session verification failed', 'details': str(e)}), 500
    
@app.route('/api/upload-dataset', methods=['POST'])
@require_auth
def upload_dataset():
    """Upload and process AWID-2 dataset with duplicate prevention"""
    try:
        # Verify user is authenticated
        if not hasattr(request, 'current_user') or not request.current_user:
            return jsonify({'error': 'User not authenticated'}), 401
            
        user_id = request.current_user.get('id')
        if not user_id:
            return jsonify({'error': 'User ID not found'}), 401
        
        print(f"🔍 DEBUG: Current user info: {request.current_user}")
        print(f"🔍 DEBUG: User ID: {user_id}")
        
        if 'file' not in request.files:
            return jsonify({'error': 'No file uploaded'}), 400
        
        file = request.files['file']
        
        if file.filename == '':
            return jsonify({'error': 'No file selected'}), 400
        
        if not allowed_file(file.filename):
            return jsonify({
                'error': f'File type not allowed. Supported formats: {", ".join(ALLOWED_EXTENSIONS)}'
            }), 400
        
        # Check if models are loaded
        if ml_model is None or imputer is None:
            model_load_success = load_ml_models()
            if not model_load_success:
                return jsonify({
                    'error': 'ML models not available',
                    'details': 'Please ensure AWID-2 models are trained and accessible'
                }), 500
        
        # Generate unique filename and upload ID
        original_filename = secure_filename(file.filename)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        unique_id = str(uuid.uuid4())[:8]
        upload_id = str(uuid.uuid4())
        filename = f"{timestamp}_{unique_id}_{original_filename}"
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        
        print(f"📁 [UPLOAD DEBUG] Processing file:")
        print(f"   Original: {original_filename}")
        print(f"   Upload ID: {upload_id}")
        print(f"   File path: {filepath}")
        
        # ✅ KEY FIX: Check if this file is already being processed
        # Use a simple in-memory lock (for production, use Redis or database lock)
        if not hasattr(app, '_processing_files'):
            app._processing_files = set()
        
        # Create a unique processing key
        processing_key = f"{user_id}_{original_filename}_{os.path.getsize(file.stream.tell())}"
        
        if processing_key in app._processing_files:
            print(f"⚠️ DUPLICATE UPLOAD DETECTED: {processing_key}")
            return jsonify({
                'error': 'This file is already being processed',
                'details': 'Please wait for the current upload to complete'
            }), 409  # 409 Conflict
        
        # Mark as processing
        app._processing_files.add(processing_key)
        print(f"🔒 LOCKED: {processing_key}")
        
        try:
            # Save file
            file.save(filepath)
            print(f"✅ [UPLOAD DEBUG] File saved successfully")
            
            # Emit upload started event
            socketio.emit('upload_started', {
                'filename': original_filename,
                'message': 'Processing AWID-2 dataset...',
                'timestamp': datetime.now(timezone.utc).isoformat()
            })
            
            # ✅ Process the uploaded AWID-2 dataset (ONCE)
            print(f"🔄 [UPLOAD DEBUG] Starting dataset processing...")
            print(f"   Processing key: {processing_key}")
            print(f"   Upload ID: {upload_id}")
            
            processing_result = process_awid_dataset(filepath, original_filename, user_id)
            
            if processing_result['success']:
                print(f"✅ [UPLOAD DEBUG] Dataset processing successful")
                try:
                    db.log_user_activity(
                        request.current_user['id'],
                        'dataset_upload',
                        f'Uploaded and processed: {original_filename} ({processing_result["summary"]["total_packets"]} packets)',
                        request.environ.get('HTTP_X_FORWARDED_FOR', request.remote_addr)
                    )
                except Exception as log_error:
                    print(f"Failed to log activity: {log_error}")
                
                print("=" * 80)
                print("📡 CHECKING processing_result keys:")
                print(f"   Keys in processing_result: {list(processing_result.keys())}")
                print(f"   Has aggregated_results: {'aggregated_results' in processing_result}")
                if 'aggregated_results' in processing_result:
                    agg = processing_result['aggregated_results']
                    if agg:
                        print(f"   aggregated_results keys: {list(agg.keys())}")
                        for attack_type in agg.keys():
                            print(f"      {attack_type}: {len(agg[attack_type])} BSSIDs")
                    else:
                        print(f"   ⚠️ aggregated_results is None or empty")
                print("=" * 80)

                # Store FULL results in session for pagination
                session_key = f"upload_results_{upload_id}"
                session_data = {
                    'results': processing_result['results'],
                    'summary': processing_result['summary'],
                    'filename': original_filename,
                    'timestamp': datetime.now(timezone.utc).isoformat(),
                    'upload_id': upload_id
                }
                
                session[session_key] = session_data
                
                print(f"💾 [UPLOAD DEBUG] Session storage:")
                print(f"   Session key: {session_key}")
                print(f"   Total results stored: {len(processing_result['results'])}")
                print(f"   Session data keys: {list(session_data.keys())}")
                
                # Return first page of results (100 items)
                actual_total = processing_result['summary']['total_packets']
        
                # First 100 results for immediate display
                first_page_results = processing_result['results'][:100]
                
                # Calculate pagination based on ACTUAL total
                total_pages = (actual_total + 100 - 1) // 100
                
                pagination_info = {
                    'page': 1,
                    'per_page': 100,
                    'total_results': actual_total,
                    'total_pages': total_pages,
                    'has_next': actual_total > 100,
                    'has_prev': False,
                    'start_index': 1,
                    'end_index': min(100, actual_total)
                }
                
                print(f"📄 [UPLOAD DEBUG] Pagination setup:")
                print(f"   First page results: {len(first_page_results)}")
                print(f"   ACTUAL total packets: {actual_total}")
                print(f"   Total pages: {total_pages}")
                print(f"   Pagination info: {pagination_info}")
                
                # Emit success events
                socketio.emit('dataset_processed', {
                    'filename': original_filename,
                    'timestamp': datetime.now(timezone.utc).isoformat(),
                    'summary': processing_result['summary']
                })
                
                # Emit alert if attacks detected
                attack_count = processing_result['summary']['attack_traffic']
                if attack_count > 0:
                    socketio.emit('dataset_alert', {
                        'filename': original_filename,
                        'attacks_detected': attack_count,
                        'total_packets': processing_result['summary']['total_packets'],
                        'attack_percentage': processing_result['summary']['attack_percentage'],
                        'timestamp': datetime.now(timezone.utc).isoformat()
                    })
                
                response_data = {
                    'success': True,
                    'upload_id': upload_id,
                    'batch_id': processing_result['batch_id'],
                    'filename': original_filename,
                    'summary': processing_result['summary'],
                    'results': first_page_results,
                    'aggregated_results': processing_result['aggregated_results'],
                    'pagination': pagination_info,
                    'total_records': actual_total, 
                    'message': f'AWID-2 dataset processed - {processing_result["summary"]["attack_traffic"]} attacks detected'
                }
                
                print(f"✅ [UPLOAD DEBUG] Response prepared:")
                print(f"   Upload ID: {upload_id}")
                print(f"   Results count: {len(first_page_results)}")
                print(f"   Has pagination: {bool(pagination_info)}")
                print(f"=" * 80)
                print("=" * 80)
                print("📡 FINAL response_data being sent to frontend:")
                print(f"   Keys: {list(response_data.keys())}")
                print(f"   Has aggregated_results: {'aggregated_results' in response_data}")
                if 'aggregated_results' in response_data and response_data['aggregated_results']:
                    print(f"   aggregated_results attack types: {list(response_data['aggregated_results'].keys())}")
                else:
                    print(f"   ❌ WARNING: aggregated_results missing or None in response_data!")
                print("=" * 80)
                print(f"=" * 80)
                
                return jsonify(response_data)
            
            else:
                print(f"❌ [UPLOAD DEBUG] Dataset processing failed: {processing_result.get('error', 'Unknown error')}")
                
                # Clean up file on error
                if os.path.exists(filepath):
                    os.remove(filepath)
                
                socketio.emit('dataset_error', {
                    'filename': original_filename,
                    'error': processing_result['error'],
                    'timestamp': datetime.now(timezone.utc).isoformat()
                })
                
                return jsonify({
                    'error': processing_result['error'],
                    'details': processing_result.get('details', 'Unknown error occurred')
                }), 400
        
        finally:
            # ✅ CRITICAL: Always remove the processing lock
            if processing_key in app._processing_files:
                app._processing_files.remove(processing_key)
                print(f"🔓 UNLOCKED: {processing_key}")
        
    except Exception as e:
        print(f"❌ [UPLOAD DEBUG] Upload error: {e}")
        import traceback
        traceback.print_exc()
        
        # Clean up file if it exists
        if 'filepath' in locals() and os.path.exists(filepath):
            os.remove(filepath)
        
        # Clean up processing lock
        if 'processing_key' in locals() and hasattr(app, '_processing_files'):
            if processing_key in app._processing_files:
                app._processing_files.remove(processing_key)
                print(f"🔓 UNLOCKED (error): {processing_key}")
            
        return jsonify({
            'error': str(e),
            'debug_info': {
                'error_type': type(e).__name__,
                'filename': locals().get('original_filename', 'Unknown')
            }
        }), 500

def aggregate_results_by_detection_and_bssid(results):
    """
    Aggregate results by detection type, then by BSSID with generalized explanation
    """
    from collections import defaultdict
    import numpy as np
    
    # Create nested dictionary structure
    aggregated = {
        'normal': defaultdict(list),
        'injection': defaultdict(list),
        'impersonation': defaultdict(list),
        'flooding': defaultdict(list)
    }
    
    # Map prediction classes to standardized attack types
    class_mapping = {
        'normal': 'normal',
        'Normal Traffic': 'normal',
        'injection': 'injection',
        'Injection Attack': 'injection',
        'impersonation': 'impersonation',
        'Impersonation Attack': 'impersonation',
        'flooding': 'flooding',
        'Flooding Attack': 'flooding'
    }
    
    for result in results:
        # Get prediction class
        prediction_class = result.get('prediction_class', 'unknown')
        prediction_label = result.get('prediction_label', '')
        
        # Normalize class name
        attack_type = class_mapping.get(prediction_class) or class_mapping.get(prediction_label, 'normal')
        
        # Get BSSID from packet_data
        packet_data = result.get('packet_data')
        bssid = 'Unknown BSSID'
        
        if packet_data:
            if isinstance(packet_data, dict):
                bssid = packet_data.get('bssid', 'Unknown BSSID')
            elif isinstance(packet_data, str):
                try:
                    packet_data_dict = json.loads(packet_data)
                    bssid = packet_data_dict.get('bssid', 'Unknown BSSID')
                except:
                    bssid = 'Unknown BSSID'
            
            # Format BSSID
            if bssid and bssid not in ['N/A', 'Unknown BSSID', 'null', None]:
                bssid = format_mac_address_for_display(bssid)
            else:
                bssid = 'Unknown BSSID'
        
        # Add to aggregated structure
        aggregated[attack_type][bssid].append(result)
    
    # Generate BSSID-level explanations
    output = {}
    for attack_type, bssid_groups in aggregated.items():
        if bssid_groups:
            output[attack_type] = {}
            for bssid, packets in sorted(bssid_groups.items()):
                # Generate generalized explanation for this BSSID
                bssid_explanation = generate_bssid_explanation(packets, attack_type)
                
                output[attack_type][bssid] = {
                    'count': len(packets),
                    'packets': packets,
                    'explanation': bssid_explanation  # BSSID-level explanation
                }
    
    return output


def generate_bssid_explanation(packets, attack_type, explainer=None):
    """
    Generate explanation based on ACTUAL packet features, not attack type templates
    
    Args:
        packets: List of packet results for this BSSID
        attack_type: The attack classification (used only for fallback)
        explainer: AWIDExplainer instance for feature analysis
    
    Returns:
        dict: Explanation based on actual aggregated packet features
    """
    
    if not packets or len(packets) == 0:
        return {
            'summary': 'No packets available for analysis',
            'method': 'no_data',
            'top_features': []
        }
    
    try:
        packet_count = len(packets)
        
        # Calculate average confidence
        confidences = [p.get('confidence', 0) for p in packets]
        avg_confidence = np.mean(confidences) if confidences else 0
        
        # Get BSSID
        bssid = 'Unknown'
        first_packet = packets[0]
        packet_data_sample = first_packet.get('packet_data')
        
        if packet_data_sample:
            if isinstance(packet_data_sample, dict):
                bssid = packet_data_sample.get('bssid', 'Unknown')
            elif isinstance(packet_data_sample, str):
                try:
                    pd_dict = json.loads(packet_data_sample)
                    bssid = pd_dict.get('bssid', 'Unknown')
                except:
                    pass
        
        if bssid and bssid not in ['Unknown', 'N/A', 'null', None]:
            bssid = format_mac_address_for_display(bssid)
        
        print(f"🔍 Generating feature-based explanation for BSSID {bssid} ({packet_count} packets)")
        
        # ============================================================
        # STEP 1: Extract and aggregate ACTUAL packet features
        # ============================================================
        
        from collections import defaultdict, Counter
        
        # Collect feature contributions from existing explanations
        feature_contributions = defaultdict(list)  # feature -> [shap_values]
        feature_occurrences = Counter()  # Count occurrences
        
        for packet in packets:
            explanation = packet.get('explanation')
            
            # Parse if string
            if isinstance(explanation, str):
                try:
                    explanation = json.loads(explanation)
                except:
                    explanation = None
            
            # Extract feature importance from packet explanations
            if explanation and isinstance(explanation, dict):
                top_features = explanation.get('top_features', [])
                
                for feature_info in top_features:
                    if isinstance(feature_info, dict):
                        feature_name = feature_info.get('feature', '')
                        shap_value = feature_info.get('shap_value', 0)
                        readable_name = feature_info.get('readable_name', feature_name)
                        
                        if feature_name and shap_value != 0:
                            feature_contributions[feature_name].append({
                                'shap_value': shap_value,
                                'readable_name': readable_name
                            })
                            feature_occurrences[feature_name] += 1
        
        if not feature_contributions:
            print(f"⚠️ No feature contributions found, using fallback")
            return _generate_template_explanation(packets, attack_type, bssid, avg_confidence)
        
        # ============================================================
        # STEP 2: Calculate aggregated feature metrics
        # ============================================================
        
        aggregated_features = []
        
        for feature_name, contributions in feature_contributions.items():
            shap_values = [c['shap_value'] for c in contributions]
            
            avg_shap = np.mean(shap_values)
            sum_shap = np.sum(shap_values)
            abs_avg_shap = np.mean([abs(v) for v in shap_values])
            occurrence_count = feature_occurrences[feature_name]
            readable_name = contributions[0]['readable_name']
            
            # Contribution score: combines magnitude and frequency
            contribution_score = abs_avg_shap * occurrence_count
            
            aggregated_features.append({
                'feature': feature_name,
                'readable_name': readable_name,
                'avg_shap': avg_shap,
                'sum_shap': sum_shap,
                'abs_avg_shap': abs_avg_shap,
                'occurrence_count': occurrence_count,
                'contribution_score': contribution_score
            })
        
        # Sort by contribution score (most influential first)
        aggregated_features.sort(key=lambda x: x['contribution_score'], reverse=True)
        top_5_features = aggregated_features[:5]
        
        print(f"📊 Top 5 features for BSSID {bssid}:")
        for feat in top_5_features:
            print(f"   • {feat['readable_name']}: "
                  f"avg_shap={feat['avg_shap']:.3f}, "
                  f"occurred {feat['occurrence_count']}/{packet_count} times")
        
        # ============================================================
        # STEP 3: Generate summary based on ACTUAL top features
        # ============================================================
        
        summary = _generate_feature_driven_summary(
            top_5_features,
            bssid,
            packet_count,
            avg_confidence,
            attack_type
        )
        
        # ============================================================
        # STEP 4: Detect patterns from actual features (not templates)
        # ============================================================
        
        patterns = _detect_patterns_from_features(top_5_features, attack_type)
        
        # ============================================================
        # STEP 5: Format response
        # ============================================================
        
        formatted_top_features = []
        for feat in top_5_features:
            contribution = "increases" if feat['avg_shap'] > 0 else "decreases"
            
            formatted_top_features.append({
                'readable_name': feat['readable_name'],
                'feature': feat['feature'],
                'avg_shap_value': float(feat['avg_shap']),
                'sum_shap_value': float(feat['sum_shap']),
                'occurrence_count': feat['occurrence_count'],
                'contribution': contribution,
                'explanation': (
                    f"{feat['readable_name']} {contribution} threat likelihood "
                    f"(appeared in {feat['occurrence_count']}/{packet_count} packets)."
                )
            })
        
        return {
            'summary': summary,
            'top_features': formatted_top_features,
            'patterns_detected': patterns,
            'method': 'feature_aggregation',
            'confidence_factors': {
                'avg_confidence': float(avg_confidence),
                'min_confidence': float(min(confidences)) if confidences else 0,
                'max_confidence': float(max(confidences)) if confidences else 0,
                'packet_count': packet_count,
                'attack_type': attack_type,
                'total_features_analyzed': len(feature_contributions),
                'top_5_contribution_score': float(sum(f['contribution_score'] for f in top_5_features))
            }
        }
        
    except Exception as e:
        print(f"❌ Error generating BSSID explanation: {e}")
        import traceback
        traceback.print_exc()
        
        try:
            avg_conf = np.mean([p.get('confidence', 0) for p in packets])
        except:
            avg_conf = 0
        
        return {
            'summary': (
                f"Analysis of {len(packets)} packets from this BSSID. "
                f"Classification confidence: {avg_conf:.1%}."
            ),
            'method': 'error_fallback',
            'top_features': [],
            'confidence_factors': {
                'packet_count': len(packets),
                'avg_confidence': float(avg_conf)
            }
        }


def _generate_feature_driven_summary(top_features, bssid, packet_count, avg_confidence, attack_type):
    """
    Generate summary based on ACTUAL features with attack-type context
    
    NORMAL traffic gets positive explanations
    ATTACK traffic gets feature-driven threat explanations with attack-relevant features prioritized
    """
    
    if not top_features:
        return f"Analysis of {packet_count} packets from BSSID {bssid}. Classification confidence: {avg_confidence:.1%}."
    
    # Start with base information
    summary = f"Analysis of {packet_count} packet{'s' if packet_count > 1 else ''} from BSSID {bssid}: "
    
    # ============================================================
    # ✅ SPECIAL HANDLING FOR NORMAL TRAFFIC
    # ============================================================
    if attack_type == 'normal':
        # Get the top features that CONFIRM it's normal (negative SHAP = supports normal)
        normal_indicators = [f for f in top_features if f['avg_shap'] < 0]
        
        if normal_indicators:
            top_feature = normal_indicators[0]
            feature_name = top_feature['readable_name']
            occurrence = top_feature['occurrence_count']
        else:
            # Fallback if no negative SHAP (shouldn't happen, but just in case)
            top_feature = top_features[0]
            feature_name = top_feature['readable_name']
            occurrence = top_feature['occurrence_count']
        
        # ✅ POSITIVE EXPLANATION for normal traffic
        summary += (
            f"All packets exhibit **normal network behavior** with no malicious indicators detected. "
            f"Key features such as {feature_name} (observed in {occurrence}/{packet_count} packets) "
            f"show patterns consistent with legitimate WiFi communications. "
            f"Traffic characteristics including frame structure, timing, and addressing conform to "
            f"expected 802.11 protocol standards. "
            f"Classification confidence: {avg_confidence:.1%}."
        )
        
        return summary
    
    # ============================================================
    # ✅ ATTACK TRAFFIC - Enhanced feature selection
    # ============================================================
    
    # Define attack-type specific feature preferences
    attack_relevant_keywords = {
        'injection': ['seq', 'sequence', 'frag', 'fragment', 'fcs', 'checksum', 'retry'],
        'flooding': ['time', 'delta', 'rate', 'beacon', 'deauth', 'auth', 'duration'],
        'impersonation': ['mac', 'bssid', 'address', 'source', 'dest', 'transmitter', 'auth']
    }
    
    # Get relevant keywords for this attack type
    relevant_keywords = attack_relevant_keywords.get(attack_type, [])
    
    # Score features by relevance to attack type
    scored_features = []
    for feat in top_features:
        feature_name_lower = feat['readable_name'].lower()
        
        # Check if feature is relevant to this attack type
        relevance_bonus = 0
        for keyword in relevant_keywords:
            if keyword in feature_name_lower:
                relevance_bonus = 2.0  # Boost relevance
                break
        
        # Penalize generic/common features
        if any(generic in feature_name_lower for generic in ['capability', 'block ack', 'ack', 'capability']):
            relevance_bonus -= 1.0  # Reduce priority for generic features
        
        # Calculate final score
        final_score = feat['contribution_score'] * (1 + relevance_bonus)
        
        scored_features.append({
            **feat,
            'final_score': final_score,
            'relevance_bonus': relevance_bonus
        })
    
    # Sort by final score (contribution + relevance)
    scored_features.sort(key=lambda x: x['final_score'], reverse=True)
    
    # Get the most relevant feature
    top_feature = scored_features[0]
    feature_name = top_feature['readable_name'].lower()
    occurrence = top_feature['occurrence_count']
    
    print(f"🎯 Selected feature for {attack_type}: {top_feature['readable_name']} "
          f"(score: {top_feature['final_score']:.2f}, bonus: {top_feature['relevance_bonus']:.1f})")
    
    # Build explanation based on WHAT FEATURE was found
    if 'signal' in feature_name or 'dbm' in feature_name or 'antenna' in feature_name:
        summary += (
            f"The primary detection indicator was **abnormal signal strength patterns** "
            f"(detected in {occurrence}/{packet_count} packets). "
            f"Signal characteristics deviate from expected ranges, suggesting potential "
            f"proximity-based attacks, signal amplification, or device spoofing from unusual distances."
        )
    
    elif 'sequence' in feature_name or 'seq' in feature_name:
        summary += (
            f"The primary detection indicator was **irregular sequence number patterns** "
            f"(detected in {occurrence}/{packet_count} packets). "
            f"Non-sequential frame numbering suggests packet injection where frames are "
            f"artificially inserted rather than originating from legitimate sources."
        )
    
    elif 'fragment' in feature_name or 'frag' in feature_name:
        summary += (
            f"The primary detection indicator was **excessive fragmentation** "
            f"(detected in {occurrence}/{packet_count} packets). "
            f"Abnormally high fragmentation levels indicate attempts to evade detection "
            f"or exploit buffer overflow vulnerabilities in packet reassembly."
        )
    
    elif 'time' in feature_name or 'delta' in feature_name or 'duration' in feature_name:
        summary += (
            f"The primary detection indicator was **abnormal timing patterns** "
            f"(detected in {occurrence}/{packet_count} packets). "
            f"Rapid packet transmission rates exceed normal network behavior, "
            f"indicating potential flooding or denial of service activity."
        )
    
    elif any(x in feature_name for x in ['mac', 'bssid', 'address', 'source', 'dest', 'transmitter']):
        summary += (
            f"The primary detection indicator was **MAC address anomalies** "
            f"(detected in {occurrence}/{packet_count} packets). "
            f"Address field inconsistencies suggest MAC spoofing or impersonation attempts "
            f"where attackers clone legitimate device identities."
        )
    
    elif 'auth' in feature_name and 'deauth' not in feature_name:
        summary += (
            f"The primary detection indicator was **authentication anomalies** "
            f"(detected in {occurrence}/{packet_count} packets). "
            f"Abnormal authentication patterns suggest brute force attempts "
            f"or exploitation of authentication protocol vulnerabilities."
        )
    
    elif 'deauth' in feature_name or 'reason' in feature_name or 'disassoc' in feature_name:
        summary += (
            f"The primary detection indicator was **deauthentication frame patterns** "
            f"(detected in {occurrence}/{packet_count} packets). "
            f"High volumes of deauth frames suggest denial of service attacks "
            f"forcing clients to disconnect from legitimate networks."
        )
    
    elif 'beacon' in feature_name:
        summary += (
            f"The primary detection indicator was **beacon frame anomalies** "
            f"(detected in {occurrence}/{packet_count} packets). "
            f"Abnormal beacon patterns suggest fake access point creation "
            f"or network saturation attacks."
        )
    
    elif 'qos' in feature_name or 'priority' in feature_name or 'tid' in feature_name:
        summary += (
            f"The primary detection indicator was **QoS manipulation** "
            f"(detected in {occurrence}/{packet_count} packets). "
            f"Abnormal priority settings suggest attempts to gain unfair bandwidth "
            f"or bypass traffic management policies."
        )
    
    elif 'fcs' in feature_name or 'checksum' in feature_name or 'badfcs' in feature_name:
        summary += (
            f"The primary detection indicator was **frame integrity issues** "
            f"(detected in {occurrence}/{packet_count} packets). "
            f"Corrupted checksums suggest malformed frames designed to exploit "
            f"parsing vulnerabilities or bypass security checks."
        )
    
    elif 'frame' in feature_name or 'length' in feature_name or ('len' in feature_name and 'length' not in feature_name):
        summary += (
            f"The primary detection indicator was **abnormal frame sizes** "
            f"(detected in {occurrence}/{packet_count} packets). "
            f"Unusual packet lengths may indicate payload manipulation, "
            f"buffer overflow attempts, or protocol violations."
        )
    
    elif 'retry' in feature_name or 'retrans' in feature_name:
        summary += (
            f"The primary detection indicator was **excessive retransmission patterns** "
            f"(detected in {occurrence}/{packet_count} packets). "
            f"Abnormally high retry rates suggest jamming, interference, "
            f"or attempts to exhaust network resources."
        )
    
    elif 'rate' in feature_name or 'datarate' in feature_name:
        summary += (
            f"The primary detection indicator was **unusual data rates** "
            f"(detected in {occurrence}/{packet_count} packets). "
            f"Transmission rate anomalies may indicate protocol manipulation "
            f"or attempts to evade rate-based detection mechanisms."
        )
    
    else:
        # Generic explanation when feature doesn't match known patterns
        summary += (
            f"The primary detection indicator was **{top_feature['readable_name']}** "
            f"(detected in {occurrence}/{packet_count} packets). "
            f"This feature showed abnormal patterns contributing significantly to threat classification."
        )
    
    # Add classification confidence
    summary += f" Overall classification confidence: {avg_confidence:.1%}."
    
    # Mention secondary features if multiple important features exist
    if len(scored_features) > 1:
        # Get next most relevant features (skip the top one we already mentioned)
        secondary_features = [f['readable_name'] for f in scored_features[1:min(3, len(scored_features))]]
        if secondary_features:
            summary += f" Additional contributing factors: {', '.join(secondary_features)}."
    
    return summary

def _detect_patterns_from_features(top_features, attack_type):
    """
    Detect patterns based on actual features, not attack type
    """
    
    patterns = []
    
    if not top_features:
        return patterns
    
    # Map features to patterns (based on what was actually found)
    for feature in top_features[:3]:  # Check top 3
        feature_name = feature['feature'].lower()
        readable_name = feature['readable_name']
        occurrence = feature['occurrence_count']
        
        # Pattern detection based on ACTUAL features
        if 'frag' in feature_name:
            patterns.append({
                'pattern': 'excessive_fragmentation',
                'description': 'Excessive packet fragmentation detected',
                'severity': 'high',
                'value': f'{readable_name} appeared in {occurrence} packets'
            })
        
        elif 'signal' in feature_name or 'dbm' in feature_name:
            patterns.append({
                'pattern': 'abnormal_signal',
                'description': 'Unusual signal strength pattern',
                'severity': 'medium',
                'value': f'{readable_name} showed anomalies in {occurrence} packets'
            })
        
        elif 'seq' in feature_name:
            patterns.append({
                'pattern': 'rapid_sequence',
                'description': 'Irregular sequence numbers (injection indicator)',
                'severity': 'high',
                'value': f'{readable_name} indicated injection in {occurrence} packets'
            })
        
        elif any(x in feature_name for x in ['mac', 'bssid', 'address']):
            patterns.append({
                'pattern': 'impersonation_mac',
                'description': 'MAC address spoofing indicators',
                'severity': 'high',
                'value': f'{readable_name} showed spoofing in {occurrence} packets'
            })
        
        elif 'time' in feature_name or 'delta' in feature_name:
            patterns.append({
                'pattern': 'timing_anomaly',
                'description': 'Abnormal packet timing detected',
                'severity': 'medium',
                'value': f'{readable_name} indicated flooding in {occurrence} packets'
            })
        
        elif 'reason' in feature_name or 'deauth' in feature_name:
            patterns.append({
                'pattern': 'deauth_flood',
                'description': 'Deauthentication attack pattern',
                'severity': 'critical',
                'value': f'{readable_name} detected in {occurrence} packets'
            })
        
        elif 'beacon' in feature_name:
            patterns.append({
                'pattern': 'beacon_flood',
                'description': 'Beacon flooding detected',
                'severity': 'medium',
                'value': f'{readable_name} showed flooding in {occurrence} packets'
            })
        
        elif 'fcs' in feature_name or 'badfcs' in feature_name:
            patterns.append({
                'pattern': 'malformed_frame',
                'description': 'Frame corruption detected',
                'severity': 'high',
                'value': f'{readable_name} detected in {occurrence} packets'
            })
        
        elif 'qos' in feature_name or 'priority' in feature_name:
            patterns.append({
                'pattern': 'qos_manipulation',
                'description': 'QoS priority manipulation',
                'severity': 'medium',
                'value': f'{readable_name} showed manipulation in {occurrence} packets'
            })
    
    return patterns


def _generate_template_explanation(packets, attack_type, bssid, avg_confidence):
    """
    Fallback explanation (only used when feature analysis fails)
    """
    
    packet_count = len(packets)
    
    summary = (
        f"Analysis of {packet_count} packet{'s' if packet_count > 1 else ''} from BSSID {bssid}. "
        f"Classified as {attack_type}. "
        f"Classification confidence: {avg_confidence:.1%}."
    )
    
    return {
        'summary': summary,
        'top_features': [],
        'patterns_detected': [],
        'method': 'template_fallback',
        'confidence_factors': {
            'avg_confidence': float(avg_confidence),
            'packet_count': packet_count,
            'attack_type': attack_type
        }
    }

def format_mac_address_for_display(mac):
    """Format MAC address consistently for display"""
    # Handle None, empty, or invalid values
    if not mac or str(mac).lower() in ['n/a', 'null', 'none', 'unknown bssid', 'nan']:
        return 'Unknown BSSID'
    
    # If it's already a formatted MAC address, validate and uppercase
    if isinstance(mac, str) and ':' in mac:
        # Basic validation: should have 5 colons
        if mac.count(':') == 5:
            return mac.upper()
        else:
            return 'Unknown BSSID'
    
    # If it's a numeric value, convert to MAC format
    if isinstance(mac, (int, float)):
        try:
            # Convert to absolute value to handle negatives, then to int
            num = abs(int(mac))
            # Convert to hex string with 12 characters (6 bytes)
            hex_str = format(num, '012x')
            # Truncate if too long (should be max 12 hex digits)
            hex_str = hex_str[-12:]
            # Split into pairs and join with colons
            return ':'.join(hex_str[i:i+2] for i in range(0, 12, 2)).upper()
        except (ValueError, OverflowError):
            return 'Unknown BSSID'
    
    # Try to parse as string number
    if isinstance(mac, str):
        try:
            num = abs(int(float(mac)))
            hex_str = format(num, '012x')
            hex_str = hex_str[-12:]
            return ':'.join(hex_str[i:i+2] for i in range(0, 12, 2)).upper()
        except (ValueError, OverflowError):
            # If all else fails, try to uppercase and return
            return mac.upper() if len(mac) < 50 else 'Unknown BSSID'
    
    return 'Unknown BSSID'

def process_awid_dataset(filepath, original_filename, user_id):
    """Process uploaded AWID-2 dataset with batch tracking - ENHANCED DEBUG VERSION"""
    
    # ✅ CRITICAL: Add function call tracking
    call_id = str(uuid.uuid4())[:8]
    print(f"\n{'='*80}")
    print(f"🎯 FUNCTION CALLED: process_awid_dataset")
    print(f"   Call ID: {call_id}")
    print(f"   Filepath: {filepath}")
    print(f"   Filename: {original_filename}")
    print(f"   User ID: {user_id}")
    print(f"   Timestamp: {datetime.now().isoformat()}")
    
    # ✅ Add to global call tracker
    if not hasattr(app, '_process_calls'):
        app._process_calls = []
    
    call_info = {
        'call_id': call_id,
        'filename': original_filename,
        'user_id': user_id,
        'timestamp': datetime.now().isoformat(),
        'status': 'started'
    }
    app._process_calls.append(call_info)
    
    # Check for recent duplicate calls
    recent_calls = [c for c in app._process_calls 
                   if c['filename'] == original_filename 
                   and c['user_id'] == user_id
                   and c['status'] == 'started']
    
    if len(recent_calls) > 1:
        print(f"⚠️⚠️⚠️ DUPLICATE CALL DETECTED! ⚠️⚠️⚠️")
        print(f"   Found {len(recent_calls)} active calls for this file:")
        for call in recent_calls:
            print(f"   - Call ID: {call['call_id']}, Started: {call['timestamp']}")
        print(f"{'='*80}\n")
    
    try:
        print(f"📊 Processing AWID-2 dataset: {original_filename}")
        
        # ✅ Use UUID for guaranteed uniqueness
        upload_batch_id = str(uuid.uuid4())
        print(f"📦 Upload batch ID: {upload_batch_id}")
        print(f"🔑 Call ID: {call_id}")
        
        # ✅ Check if this batch_id already exists (shouldn't happen with UUID)
        conn = db.get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM detections WHERE upload_batch_id = ?", (upload_batch_id,))
        existing_batch = cursor.fetchone()[0]
        
        if existing_batch > 0:
            print(f"❌❌❌ CRITICAL: Batch ID collision! {upload_batch_id} already has {existing_batch} records!")
            cursor.close()
            conn.close()
            return {
                'success': False,
                'error': 'Batch ID collision detected',
                'details': f'UUID collision: {upload_batch_id}'
            }
        
        # Get current state
        cursor.execute("SELECT COUNT(*) FROM detections")
        before_count = cursor.fetchone()[0]
        cursor.execute("SELECT total_scanned, rogue_detected, legitimate_aps FROM system_stats WHERE id = 1")
        before_stats = dict(cursor.fetchone())
        conn.close()
        
        print(f"📊 BEFORE processing (Call {call_id}):")
        print(f"   Total detections in DB: {before_count}")
        print(f"   System stats: {before_stats}")
        
        # Read dataset
        file_extension = filepath.rsplit('.', 1)[1].lower()
        
        if file_extension == 'csv':
            df = pd.read_csv(filepath)
        elif file_extension == 'json':
            df = pd.read_json(filepath)
        elif file_extension in ['xlsx', 'xls']:
            df = pd.read_excel(filepath)
        else:
            call_info['status'] = 'error'
            return {'success': False, 'error': 'Unsupported file format'}
        
        print(f"📁 Loaded dataset: {len(df)} records with {len(df.columns)} features")
        
        if ml_model is None:
            call_info['status'] = 'error'
            return {'success': False, 'error': 'Model not loaded'}
        
        # Prepare features
        has_class_column = 'class' in df.columns
        X_dataset = df.drop('class', axis=1) if has_class_column else df.copy()
        true_labels = df['class'].copy() if has_class_column else None
        
        # Preprocess and predict
        print("🔄 Applying preprocessing...")
        X_processed = preprocess_awid_data(X_dataset)
        
        print("🔄 Running predictions...")
        predictions, prediction_probabilities = predict_awid_packets(X_processed)
        print(f"✅ Predictions complete for {len(predictions)} packets")
        
        # Ensure column exists
        db.add_upload_batch_column()
        
        # Process ALL results and store in database
        prediction_counts = Counter(predictions)
        total_packets = len(predictions)
        alerts_created = 0
        display_results = []
        successful_inserts = 0

        if explainer and not explainer.explainer:
            explainer.initialize_explainer(X_processed.head(100))

        print(f"🔄 Starting database insertions (Call {call_id})...")
        insert_start_time = datetime.now()

        for index, (_, row) in enumerate(df.iterrows()):
            try:
                prediction = predictions[index]
                confidence_scores = prediction_probabilities[index] if prediction_probabilities is not None else [0.5, 0.5]
                max_confidence = float(np.max(confidence_scores))
                
                if np.isnan(max_confidence):
                    max_confidence = 0.0
                
                prediction_int = 0 if prediction == 'normal' else 1
                
                class_mapping = {
                    'normal': 'Normal Traffic',
                    'injection': 'Injection Attack', 
                    'flooding': 'Flooding Attack',
                    'impersonation': 'Impersonation Attack'
                }
                
                is_attack = prediction != 'normal'
                prediction_label = class_mapping.get(prediction, prediction)
                prediction_class = prediction
                risk_level = 'high' if is_attack and max_confidence > 0.8 else 'medium' if is_attack else 'low'

                explanation = None
                if explainer and index < 200:
                    try:
                        feature_series = X_processed.iloc[index]
                        explanation = explainer.explain_prediction(
                            feature_series, 
                            actual_prediction=is_attack
                        )
                    except Exception as e:
                        print(f"⚠️ Explanation error for record {index}: {e}")
                        explanation = {
                            'summary': 'Classification based on Random Forest model',
                            'method': 'no_explanation',
                            'top_features': []
                        }
                
                packet_data_json = json.dumps({
                    'frame_length': row.get('frame.len', 'N/A'),
                    'signal_strength': row.get('radiotap.dbm_antsignal', 'N/A'),
                    'source_mac': row.get('wlan.sa', 'N/A'),
                    'dest_mac': row.get('wlan.da', 'N/A'),
                    'bssid': row.get('wlan.bssid', 'N/A')
                })
                
                explanation_json = json.dumps(explanation) if explanation else None
                
                # ✅ Insert WITHOUT auto-updating stats
                detection_id = db.insert_detection_with_batch(
                    prediction_int, 
                    max_confidence, 
                    upload_batch_id=upload_batch_id,
                    user_id=user_id,
                    packet_data=packet_data_json,
                    explanation=explanation_json,
                    prediction_label=prediction_label,
                    prediction_class=prediction_class,
                    risk_level=risk_level,
                    record_index=index + 1,
                    update_stats=False
                )
                
                successful_inserts += 1
                
                if prediction_int == 1:
                    attack_type = prediction
                    alert_message = f"{attack_type.title()} attack detected (Confidence: {max_confidence:.1%})"
                    
                    try:
                        alert_id = db.insert_alert(
                            detection_id, 
                            alert_message, 
                            'high', 
                            user_id=user_id, 
                            packet_data=packet_data_json
                        )
                        alerts_created += 1
                        
                    except Exception as alert_error:
                        print(f"❌ Alert creation failed: {alert_error}")
                
                if index < 200:
                    result = {
                        'record_index': index + 1,
                        'packet_data': {
                            'frame_length': row.get('frame.len', 'N/A'),
                            'signal_strength': row.get('radiotap.dbm_antsignal', 'N/A'),
                            'source_mac': row.get('wlan.sa', 'N/A'),
                            'dest_mac': row.get('wlan.da', 'N/A'),
                            'bssid': row.get('wlan.bssid', 'N/A')
                        },
                        'prediction': prediction_label,
                        'prediction_class': prediction_class,
                        'confidence': max_confidence,
                        'is_attack': is_attack,
                        'explanation': explanation,
                        'risk_level': risk_level
                    }
                    
                    if true_labels is not None:
                        true_label = true_labels.iloc[index]
                        result['true_label'] = true_label
                        result['correct_prediction'] = prediction == true_label
                    
                    display_results.append(result)
                
            except Exception as e:
                print(f"❌ Error processing record {index + 1}: {e}")
                import traceback
                traceback.print_exc()
                continue
        
        insert_duration = (datetime.now() - insert_start_time).total_seconds()
        print(f"✅ Database insertions complete in {insert_duration:.2f}s")
        
        # ✅ UPDATE SYSTEM STATS ONCE
        normal_count = prediction_counts.get('normal', 0)
        attack_count = total_packets - normal_count
        
        print(f"\n{'='*80}")
        print(f"📊 Batch Processing Summary (Call {call_id}):")
        print(f"   Total packets processed: {total_packets}")
        print(f"   Successful inserts: {successful_inserts}")
        print(f"   Normal traffic: {normal_count}")
        print(f"   Attack traffic: {attack_count}")
        print(f"   Alerts created: {alerts_created}")
        
        # ✅ Single batch stats update
        conn = db.get_connection()
        cursor = conn.cursor()
        cursor.execute('''
            UPDATE system_stats SET 
                total_scanned = total_scanned + ?,
                rogue_detected = rogue_detected + ?,
                legitimate_aps = legitimate_aps + ?,
                last_updated = CURRENT_TIMESTAMP
            WHERE id = 1
        ''', (successful_inserts, attack_count, normal_count))
        conn.commit()
        conn.close()
        
        print(f"✅ System stats updated: +{successful_inserts} scanned, +{attack_count} attacks, +{normal_count} normal")
        
        # ✅ VERIFY
        conn = db.get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM detections")
        after_count = cursor.fetchone()[0]
        cursor.execute("SELECT COUNT(*) FROM detections WHERE upload_batch_id = ?", (upload_batch_id,))
        batch_count = cursor.fetchone()[0]
        cursor.execute("SELECT total_scanned, rogue_detected, legitimate_aps FROM system_stats WHERE id = 1")
        after_stats = dict(cursor.fetchone())
        conn.close()
        
        print(f"\n📊 AFTER processing (Call {call_id}):")
        print(f"   Total detections in DB: {after_count}")
        print(f"   This batch in DB: {batch_count}")
        print(f"   System stats: {after_stats}")
        print(f"   Delta: +{after_count - before_count} detections")
        
        # ✅ Validation
        if batch_count != successful_inserts:
            print(f"⚠️ WARNING: Batch count mismatch! Expected {successful_inserts}, found {batch_count}")
        
        if (after_count - before_count) != successful_inserts:
            print(f"⚠️⚠️⚠️ WARNING: Total count mismatch! Added {after_count - before_count}, expected {successful_inserts}")
            print(f"   This suggests process_awid_dataset was called {(after_count - before_count) / successful_inserts:.1f}x")
        
        stats_delta = after_stats['total_scanned'] - before_stats['total_scanned']
        if stats_delta != successful_inserts:
            print(f"⚠️⚠️⚠️ WARNING: Stats mismatch! Stats increased by {stats_delta}, expected {successful_inserts}")
        else:
            print(f"✅ VERIFIED: All counts match! No double-counting detected.")
        
        print(f"{'='*80}\n")
        
        # Aggregate results
        print("📊 Aggregating results by detection type and BSSID...")
        aggregated_results = aggregate_results_by_detection_and_bssid(display_results)
        
        print(f"{'='*80}")
        print(f"✅ Aggregated results structure:")
        for attack_type, bssid_groups in aggregated_results.items():
            bssid_count = len(bssid_groups)
            packet_count = sum(group['count'] for group in bssid_groups.values())
            print(f"   {attack_type}: {packet_count} packets across {bssid_count} BSSIDs")
        
        attack_percentage = (attack_count / total_packets) * 100 if total_packets > 0 else 0
        
        summary = {
            'total_records': len(df),
            'processed_successfully': total_packets,
            'total_packets': total_packets,
            'normal_traffic': normal_count,
            'attack_traffic': attack_count,
            'attack_percentage': f"{attack_percentage:.1f}%",
            'alerts_created': alerts_created,
            'dataset_type': 'AWID-2 Dataset',
            'has_ground_truth': has_class_column,
            'prediction_breakdown': dict(prediction_counts),
            'security_status': 'THREATS DETECTED' if attack_count > 0 else 'SECURE',
            'batch_id': upload_batch_id,
            'call_id': call_id,  # ✅ Add call_id for tracking
            'model_info': {
                'model_type': type(ml_model).__name__,
                'features_used': X_processed.shape[1],
                'preprocessing': 'Enhanced column dropping + balanced sampling'
            }
        }
        
        if has_class_column and true_labels is not None and len(display_results) > 0:
            correct_predictions = sum(1 for r in display_results if r.get('correct_prediction', False))
            accuracy = (correct_predictions / len(display_results)) * 100
            summary['accuracy'] = f"{accuracy:.2f}%"
            summary['validation_available'] = True
        
        if alerts_created > 0:
            socketio.emit('threat_summary', {
                'batch_id': upload_batch_id,
                'filename': original_filename,
                'total_threats': alerts_created,
                'total_packets': total_packets,
                'threat_breakdown': dict(prediction_counts),
                'timestamp': datetime.now(timezone.utc).isoformat()
            })
            print(f"✅ Threat summary emitted: {alerts_created} threats detected in {total_packets} packets")
        
        total_pages = (total_packets + 100 - 1) // 100
        pagination = {
            'page': 1,
            'per_page': 100,
            'total_results': total_packets, 
            'total_pages': total_pages,
            'has_prev': False,
            'has_next': total_packets > 100,
            'start_index': 1,
            'end_index': min(100, total_packets)
        }
        
        print(f"📊 Processing complete (Call {call_id}):")
        print(f"   Total packets stored in DB: {total_packets}")
        print(f"   Display results prepared: {len(display_results)}")
        print(f"   Attack traffic: {attack_count} ({attack_percentage:.1f}%)")
        print(f"   Batch ID: {upload_batch_id}")
        print(f"   Total pages: {total_pages}")
        print(f"   Aggregated results: {len(aggregated_results)} attack types")
        print(f"{'='*80}\n")
        
        # Mark call as completed
        call_info['status'] = 'completed'
        
        return {
            'success': True,
            'results': sanitize_for_json(display_results),
            'aggregated_results': sanitize_for_json(aggregated_results),
            'summary': sanitize_for_json(summary),
            'pagination': pagination,
            'batch_id': upload_batch_id,
            'filename': original_filename
        }
        
    except Exception as e:
        print(f"❌ Dataset processing error (Call {call_id}): {e}")
        import traceback
        traceback.print_exc()
        call_info['status'] = 'error'
        return {
            'success': False,
            'error': str(e),
            'details': f'Error processing AWID-2 dataset: {original_filename}'
        }
    
@app.route('/api/dataset-results/<batch_id>')
@require_auth
def get_dataset_results(batch_id):
    """Get paginated dataset results - FIXED for consistent display"""
    try:
        page = request.args.get('page', 1, type=int)
        per_page = 100
        
        print(f"📄 [API] Pagination request: batch_id={batch_id}, page={page}")
        
        if db is None:
            return jsonify({'error': 'Database not available'}), 500
        
        # ✅ FIXED: Validate batch_id before querying
        if not batch_id or batch_id == 'null' or batch_id == 'undefined':
            print(f"❌ [API] Invalid batch_id: {batch_id}")
            return jsonify({
                'error': 'Invalid batch_id',
                'batch_id': batch_id,
                'results': [],
                'pagination': create_empty_pagination(page, per_page)
            }), 400
        
        # ✅ FIXED: Verify batch exists before pagination
        conn = db.get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM detections WHERE upload_batch_id = ?", (batch_id,))
        batch_count = cursor.fetchone()[0]
        conn.close()
        
        if batch_count == 0:
            print(f"⚠️ [API] No records found for batch_id: {batch_id}")
            return jsonify({
                'error': 'No results found for this batch',
                'batch_id': batch_id,
                'results': [],
                'pagination': create_empty_pagination(page, per_page)
            }), 404
        
        print(f"✅ [API] Found {batch_count} total records for batch {batch_id}")
        
        # Fetch paginated data with batch_id filter
        result = db.get_paginated_detections(page, per_page, upload_batch_id=batch_id)
        
        if not result['results']:
            print(f"⚠️ [API] No results on page {page} for batch {batch_id}")
            return jsonify({
                'error': f'No results on page {page}',
                'batch_id': batch_id,
                'results': [],
                'pagination': result['pagination']
            }), 404
        
        # ✅ FIXED: Sanitize for JSON while preserving structure
        sanitized_results = []
        for result_item in result['results']:
            sanitized_item = sanitize_for_json(result_item)
            
            # ✅ CRITICAL: Ensure packet_data and explanation are dicts (not strings)
            if isinstance(sanitized_item.get('packet_data'), str):
                try:
                    sanitized_item['packet_data'] = json.loads(sanitized_item['packet_data'])
                except:
                    sanitized_item['packet_data'] = None
            
            if isinstance(sanitized_item.get('explanation'), str):
                try:
                    sanitized_item['explanation'] = json.loads(sanitized_item['explanation'])
                except:
                    sanitized_item['explanation'] = None
            
            sanitized_results.append(sanitized_item)
        
        print(f"✅ [API] Returning {len(sanitized_results)} sanitized results for page {page}")
        
        # Log first result structure for debugging
        if sanitized_results:
            first = sanitized_results[0]
            print(f"📦 [API] First result structure:")
            print(f"   - Has packet_data: {first.get('packet_data') is not None}")
            print(f"   - Has explanation: {first.get('explanation') is not None}")
            print(f"   - Is attack: {first.get('is_attack')}")
        
        return jsonify({
            'results': sanitized_results,
            'pagination': result['pagination'],
            'batch_id': batch_id,
            'debug_info': {
                'page': page,
                'total_records_in_batch': batch_count,
                'returned_records': len(sanitized_results)
            }
        })
        
    except Exception as e:
        print(f"❌ [API] Pagination error: {e}")
        import traceback
        traceback.print_exc()
        
        return jsonify({
            'error': str(e),
            'results': [],
            'pagination': create_empty_pagination(page, per_page)
        }), 500

def create_empty_pagination(page, per_page):
    """Create empty pagination object"""
    return {
        'page': page,
        'per_page': per_page,
        'total_results': 0,
        'total_pages': 0,
        'has_next': False,
        'has_prev': False,
        'start_index': 0,
        'end_index': 0
    }

# explanation endpoint
@app.route('/api/explain/<int:detection_id>', methods=['GET'])
@require_auth
def explain_detection(detection_id):
    """Get explanation for a specific detection"""
    try:
        if db is None or explainer is None:
            return jsonify({'error': 'Service not available'}), 500
        
        # Get detection from database
        conn = db.get_connection()
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM detections WHERE id = ?', (detection_id,))
        detection = cursor.fetchone()
        conn.close()
        
        if not detection:
            return jsonify({'error': 'Detection not found'}), 404
        
        # Get global feature importance as fallback
        feature_importance = explainer.get_global_feature_importance()
        
        return jsonify({
            'detection_id': detection_id,
            'prediction': detection['prediction'],
            'confidence': detection['confidence'],
            'feature_importance': feature_importance,
            'summary': 'Classification based on Random Forest analysis of packet features'
        })
        
    except Exception as e:
        print(f"Explanation error: {e}")
        return jsonify({'error': str(e)}), 500
# Other API endpoints
@app.route('/api/attack-type-stats')
@require_auth
def get_attack_type_stats():
    """Get attack type distribution statistics"""
    try:
        if db is None:
            return jsonify({'error': 'Database not available'}), 500
        
        conn = db.get_connection()
        cursor = conn.cursor()
        
        # Get current user info
        user_id = request.current_user['id']
        user_role = request.current_user['role']
        
        # Build query based on user role
        if user_role == 'admin':
            # Admin sees all data
            query = '''
                SELECT 
                    prediction_class,
                    COUNT(*) as count
                FROM detections
                WHERE prediction_class IS NOT NULL
                GROUP BY prediction_class
            '''
            cursor.execute(query)
        else:
            # Regular users see only their data
            query = '''
                SELECT 
                    prediction_class,
                    COUNT(*) as count
                FROM detections
                WHERE prediction_class IS NOT NULL
                AND user_id = ?
                GROUP BY prediction_class
            '''
            cursor.execute(query, (user_id,))
        
        results = cursor.fetchall()
        conn.close()
        
        # Initialize counts
        stats = {
            'normal': 0,
            'flooding': 0,
            'injection': 0,
            'impersonation': 0
        }
        
        # Process results
        for row in results:
            prediction_class = row['prediction_class'].lower() if row['prediction_class'] else 'unknown'
            count = row['count']
            
            # Map to standardized attack types
            if prediction_class in ['normal', 'normal traffic']:
                stats['normal'] = count
            elif prediction_class in ['flooding', 'flooding attack']:
                stats['flooding'] = count
            elif prediction_class in ['injection', 'injection attack']:
                stats['injection'] = count
            elif prediction_class in ['impersonation', 'impersonation attack']:
                stats['impersonation'] = count
        
        # Add percentage calculations
        total = sum(stats.values())
        stats['total'] = total
        
        if total > 0:
            stats['percentages'] = {
                'normal': round((stats['normal'] / total) * 100, 1),
                'flooding': round((stats['flooding'] / total) * 100, 1),
                'injection': round((stats['injection'] / total) * 100, 1),
                'impersonation': round((stats['impersonation'] / total) * 100, 1)
            }
        else:
            stats['percentages'] = {
                'normal': 0, 'flooding': 0, 'injection': 0, 'impersonation': 0
            }
        
        print(f"📊 Attack type stats for user {user_role}: {stats}")
        
        return jsonify(stats)
        
    except Exception as e:
        print(f"❌ Error getting attack type stats: {e}")
        import traceback
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500


@app.route('/api/user-activity-stats')
@require_admin  # Admin only endpoint
def get_user_activity_stats():
    """Get user activity statistics (Admin only)"""
    try:
        if db is None:
            return jsonify({'error': 'Database not available'}), 500
        
        conn = db.get_connection()
        cursor = conn.cursor()
        
        # Get user upload statistics
        cursor.execute('''
            SELECT 
                u.id,
                u.username,
                u.email,
                u.role,
                COUNT(d.id) as total_uploads,
                SUM(CASE WHEN d.prediction = 1 THEN 1 ELSE 0 END) as threats_detected,
                SUM(CASE WHEN d.prediction = 0 THEN 1 ELSE 0 END) as normal_packets,
                MAX(d.timestamp) as last_upload,
                u.created_at
            FROM users u
            LEFT JOIN detections d ON u.id = d.user_id
            GROUP BY u.id, u.username, u.email, u.role, u.created_at
            ORDER BY total_uploads DESC
        ''')
        
        users = []
        for row in cursor.fetchall():
            users.append({
                'id': row['id'],
                'username': row['username'],
                'email': row['email'],
                'role': row['role'],
                'total_uploads': row['total_uploads'] or 0,
                'threats_detected': row['threats_detected'] or 0,
                'normal_packets': row['normal_packets'] or 0,
                'last_upload': row['last_upload'],
                'created_at': row['created_at'],
                'threat_percentage': round((row['threats_detected'] or 0) / max(row['total_uploads'] or 1, 1) * 100, 1)
            })
        
        conn.close()
        
        # Calculate summary statistics
        total_users = len(users)
        total_uploads = sum(u['total_uploads'] for u in users)
        total_threats = sum(u['threats_detected'] for u in users)
        active_users = len([u for u in users if u['total_uploads'] > 0])
        
        print(f"📊 User activity stats: {total_users} users, {total_uploads} total uploads")
        
        return jsonify({
            'users': users,
            'summary': {
                'total_users': total_users,
                'active_users': active_users,
                'total_uploads': total_uploads,
                'total_threats': total_threats,
                'avg_uploads_per_user': round(total_uploads / max(active_users, 1), 1)
            }
        })
        
    except Exception as e:
        print(f"❌ Error getting user activity stats: {e}")
        import traceback
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500


@app.route('/api/attack-type-timeline')
@require_auth
def get_attack_type_timeline():
    """Get attack type distribution over time (Optional: for advanced visualization)"""
    try:
        if db is None:
            return jsonify({'error': 'Database not available'}), 500
        
        conn = db.get_connection()
        cursor = conn.cursor()
        
        user_id = request.current_user['id']
        user_role = request.current_user['role']
        
        # Get attack types grouped by hour
        if user_role == 'admin':
            query = '''
                SELECT 
                    strftime('%Y-%m-%d %H:00:00', timestamp) as hour,
                    prediction_class,
                    COUNT(*) as count
                FROM detections
                WHERE prediction_class IS NOT NULL
                AND timestamp >= datetime('now', '-24 hours')
                GROUP BY hour, prediction_class
                ORDER BY hour ASC
            '''
            cursor.execute(query)
        else:
            query = '''
                SELECT 
                    strftime('%Y-%m-%d %H:00:00', timestamp) as hour,
                    prediction_class,
                    COUNT(*) as count
                FROM detections
                WHERE prediction_class IS NOT NULL
                AND user_id = ?
                AND timestamp >= datetime('now', '-24 hours')
                GROUP BY hour, prediction_class
                ORDER BY hour ASC
            '''
            cursor.execute(query, (user_id,))
        
        results = cursor.fetchall()
        conn.close()
        
        # Process into timeline format
        timeline = {}
        for row in results:
            hour = row['hour']
            attack_type = row['prediction_class'].lower()
            count = row['count']
            
            if hour not in timeline:
                timeline[hour] = {
                    'normal': 0,
                    'flooding': 0,
                    'injection': 0,
                    'impersonation': 0
                }
            
            if attack_type in ['normal', 'normal traffic']:
                timeline[hour]['normal'] = count
            elif attack_type in ['flooding', 'flooding attack']:
                timeline[hour]['flooding'] = count
            elif attack_type in ['injection', 'injection attack']:
                timeline[hour]['injection'] = count
            elif attack_type in ['impersonation', 'impersonation attack']:
                timeline[hour]['impersonation'] = count
        
        # Convert to array format
        timeline_array = []
        for hour, counts in sorted(timeline.items()):
            timeline_array.append({
                'timestamp': hour,
                'normal': counts['normal'],
                'flooding': counts['flooding'],
                'injection': counts['injection'],
                'impersonation': counts['impersonation']
            })
        
        return jsonify({
            'timeline': timeline_array,
            'period': '24 hours'
        })
        
    except Exception as e:
        print(f"❌ Error getting attack type timeline: {e}")
        return jsonify({'error': str(e)}), 500
@app.route('/api/health')
def health_check():
    """Health check endpoint"""
    models_loaded = ml_model is not None
    return jsonify({
        'status': 'healthy',
        'timestamp': datetime.now(timezone.utc).isoformat(),
        'database_connected': db is not None,
        'awid2_model_loaded': models_loaded,
        'network_scanner_available': network_scanner is not None,
        'upload_folder': app.config['UPLOAD_FOLDER'],
        'supported_formats': list(ALLOWED_EXTENSIONS),
        'model_info': {
            'model_path': MODEL_PATH,
            'model_type': type(ml_model).__name__ if ml_model else 'Not loaded',
            'is_pipeline': hasattr(ml_model, 'named_steps') if ml_model else False
        }
    })

@app.route('/api/performance')
@require_auth
def get_performance_metrics():
    """Get Random Forest model performance metrics"""
    try:
        performance_data = {
            'database_metrics': None,
            'latest_training': None,
            'models_info': {
                'random_forest_loaded': ml_model is not None,
                'model_path': MODEL_PATH,
                'training_metrics_exists': os.path.exists('data/models/training_metrics.json')
            }
        }
        
        # Load from your training metrics file
        training_metrics_path = 'data/models/training_metrics.json'
        
        if os.path.exists(training_metrics_path):
            try:
                with open(training_metrics_path, 'r') as f:
                    training_data = json.load(f)
                
                print(f"Loading performance metrics from: {training_metrics_path}")
                
                # Extract metrics based on your training script structure
                if isinstance(training_data, dict):
                    # Look for common metric keys
                    accuracy = training_data.get('accuracy', 0.0)
                    precision = training_data.get('precision', 0.0) 
                    recall = training_data.get('recall', 0.0)
                    f1_score = training_data.get('f1_score', 0.0)
                    
                    # Convert to float if they're numpy types
                    accuracy = float(accuracy) if accuracy else 0.0
                    precision = float(precision) if precision else 0.0
                    recall = float(recall) if recall else 0.0
                    f1_score = float(f1_score) if f1_score else 0.0
                    
                    performance_data['latest_training'] = {
                        'timestamp': training_data.get('timestamp', datetime.now().isoformat()),
                        'dataset_info': {
                            'total_samples': training_data.get('total_samples', 'N/A'),
                            'features': training_data.get('feature_count', 'N/A'),
                            'classes': training_data.get('classes', 'N/A')
                        },
                        'models': {
                            'random_forest': {
                                'accuracy': accuracy,
                                'precision': precision,
                                'recall': recall,
                                'f1_score': f1_score
                            }
                        },
                        'training_info': {
                            'training_time': training_data.get('training_time', 'N/A'),
                            'model_type': 'Random Forest',
                            'preprocessing': 'Column dropping + balanced sampling',
                            'validation': 'Cross-validation' if training_data.get('cv_used') else 'Train-test split'
                        }
                    }
                    
                    print(f"✅ Performance metrics loaded:")
                    print(f"   Accuracy: {accuracy:.4f}")
                    print(f"   Precision: {precision:.4f}")
                    print(f"   Recall: {recall:.4f}")
                    print(f"   F1-Score: {f1_score:.4f}")
                    
            except Exception as e:
                print(f"Error reading training metrics: {e}")
                performance_data['latest_training'] = {
                    'error': f'Failed to parse training metrics: {str(e)}',
                    'models': {
                        'random_forest': {'accuracy': 0.0, 'precision': 0.0, 'recall': 0.0, 'f1_score': 0.0}
                    }
                }
        else:
            performance_data['latest_training'] = {
                'error': f'Training metrics file not found: {training_metrics_path}',
                'models': {
                    'random_forest': {'accuracy': 0.0, 'precision': 0.0, 'recall': 0.0, 'f1_score': 0.0}
                }
            }
        
        # Database metrics
        if db is not None:
            try:
                db_metrics = db.get_performance_metrics()
                performance_data['database_metrics'] = db_metrics
            except Exception as e:
                performance_data['database_error'] = str(e)
        
        # Model file status
        performance_data['model_files_status'] = {
            'model_exists': os.path.exists(MODEL_PATH),
            'model_size_mb': round(os.path.getsize(MODEL_PATH) / (1024*1024), 2) if os.path.exists(MODEL_PATH) else 0,
            'last_modified': datetime.fromtimestamp(os.path.getmtime(MODEL_PATH)).isoformat() if os.path.exists(MODEL_PATH) else None,
            'model_type': type(ml_model).__name__ if ml_model else 'Not loaded'
        }
        
        return jsonify(performance_data)
        
    except Exception as e:
        print(f"Performance metrics error: {e}")
        return jsonify({
            'error': f'Performance metrics failed: {str(e)}',
            'latest_training': {
                'models': {
                    'random_forest': {'accuracy': 0.0, 'precision': 0.0, 'recall': 0.0, 'f1_score': 0.0}
                }
            }
        }), 200

@app.route('/api/chart-data')
@require_auth
def get_chart_data():
    """Get chart data with BATCH-BASED grouping (primary) and time-based fallback"""
    try:
        if db is None:
            return jsonify({'error': 'Database not available'}), 500
        
        # Get user-filtered detections
        if request.current_user['role'] == 'admin':
            all_detections = db.get_recent_detections(limit=10000)  # Increased limit for batch analysis
        else:
            conn = db.get_connection()
            cursor = conn.cursor()
            cursor.execute('''
                SELECT * FROM detections 
                WHERE user_id = ?
                ORDER BY timestamp DESC 
                LIMIT 10000
            ''', (request.current_user['id'],))
            all_detections = [dict(row) for row in cursor.fetchall()]
            conn.close()
        
        if not all_detections:
            return jsonify({
                'by_batch': {'labels': [], 'legitimate': [], 'rogue': []},
                'hourly': {'labels': [], 'legitimate': [], 'rogue': []},
                'summary': {'total_detections': 0, 'data_source': 'empty_database'}
            })
        
        # ============================================================
        # PRIMARY: GROUP BY UPLOAD BATCH (Better for upload-based view)
        # ============================================================
        batch_counts = {}
        
        for detection in all_detections:
            batch_id = detection.get('upload_batch_id')
            
            # Skip detections without batch_id (old data)
            if not batch_id:
                continue
            
            if batch_id not in batch_counts:
                batch_counts[batch_id] = {
                    'legitimate': 0, 
                    'rogue': 0,
                    'timestamp': detection['timestamp']  # For sorting
                }
            
            if detection['prediction'] == 0:
                batch_counts[batch_id]['legitimate'] += 1
            elif detection['prediction'] == 1:
                batch_counts[batch_id]['rogue'] += 1
        
        # Sort batches by timestamp (oldest to newest)
        sorted_batches = sorted(
            batch_counts.items(), 
            key=lambda x: x[1]['timestamp']
        )
        
        # Format labels (show upload number or truncated batch ID)
        batch_labels = []
        batch_legitimate = []
        batch_rogue = []
        
        for idx, (batch_id, counts) in enumerate(sorted_batches, start=1):
            # Show "Upload #1", "Upload #2", etc. for cleaner labels
            batch_labels.append(f'Upload #{idx}')
            batch_legitimate.append(counts['legitimate'])
            batch_rogue.append(counts['rogue'])
        
        # ============================================================
        # FALLBACK: TIME-BASED GROUPING (for backwards compatibility)
        # ============================================================
        hourly_counts = {}
        
        for detection in all_detections:
            try:
                timestamp_str = detection['timestamp']
                if isinstance(timestamp_str, str):
                    timestamp = datetime.strptime(timestamp_str, '%Y-%m-%d %H:%M:%S')
                else:
                    timestamp = timestamp_str
                
                hour_key = timestamp.strftime('%H:00')
                
                if hour_key not in hourly_counts:
                    hourly_counts[hour_key] = {'legitimate': 0, 'rogue': 0}
                
                if detection['prediction'] == 0:
                    hourly_counts[hour_key]['legitimate'] += 1
                elif detection['prediction'] == 1:
                    hourly_counts[hour_key]['rogue'] += 1
                    
            except Exception as e:
                continue
        
        hourly_labels = sorted(hourly_counts.keys())
        hourly_legitimate = [hourly_counts[label]['legitimate'] for label in hourly_labels]
        hourly_rogue = [hourly_counts[label]['rogue'] for label in hourly_labels]
        
        # Get stats based on user role
        if request.current_user['role'] == 'admin':
            stats = db.get_system_stats()
        else:
            stats = db.get_user_stats(request.current_user['id'])
        
        chart_data = {
            # ✅ PRIMARY: Batch-based data (shown by default)
            'by_batch': {
                'labels': batch_labels,
                'legitimate': batch_legitimate,
                'rogue': batch_rogue
            },
            # ✅ FALLBACK: Time-based data (for backward compatibility)
            'hourly': {
                'labels': hourly_labels,
                'legitimate': hourly_legitimate,
                'rogue': hourly_rogue
            },
            'summary': {
                'total_detections': len(all_detections),
                'total_legitimate': stats.get('legitimate_aps', 0),
                'total_rogue': stats.get('rogue_detected', 0),
                'total_batches': len(batch_counts),
                'hourly_periods': len(hourly_labels),
                'data_source': 'batch_based' if len(batch_counts) > 0 else 'time_based'
            }
        }
        
        print(f"📊 Chart data prepared:")
        print(f"   Batch-based: {len(batch_labels)} uploads")
        print(f"   Time-based: {len(hourly_labels)} hours")
        print(f"   Total detections: {len(all_detections)}")
        
        return jsonify(chart_data)
        
    except Exception as e:
        print(f"Chart data error: {e}")
        import traceback
        traceback.print_exc()
        
        return jsonify({
            'error': str(e),
            'by_batch': {'labels': [], 'legitimate': [], 'rogue': []},
            'hourly': {'labels': [], 'legitimate': [], 'rogue': []}
        }), 500
    
#password reset endpoints
@app.route('/reset-password')
def reset_password_page():
    """Serve password reset page"""
    return render_template('reset-password.html')

@app.route('/api/auth/request-reset', methods=['POST'])
def request_password_reset():
    """Request password reset"""
    try:
        data = request.get_json()
        email = data.get('email', '').strip()
        
        if not email:
            return jsonify({'error': 'Email is required'}), 400
        
        if db is None:
            return jsonify({'error': 'Database not available'}), 500
        
        result = db.request_password_reset(email)
        
        if result['success']:
            # Store reset info in session temporarily
            session['reset_user_id'] = result['user_id']
            session['reset_username'] = result['username']
            session['reset_email'] = result['email']
            
            return jsonify({
                'success': True,
                'message': 'Account found. You can now reset your password.',
                'username': result['username']
            })
        else:
            return jsonify({'error': result['message']}), 404
            
    except Exception as e:
        print(f"Password reset request error: {e}")
        return jsonify({'error': 'Password reset request failed'}), 500

@app.route('/api/auth/reset-password', methods=['POST'])
def reset_password():
    """Reset password"""
    try:
        data = request.get_json()
        new_password = data.get('new_password', '')
        confirm_password = data.get('confirm_password', '')
        
        # Get user_id from session
        user_id = session.get('reset_user_id')
        
        if not user_id:
            return jsonify({'error': 'Invalid reset session. Please request reset again.'}), 400
        
        if not new_password or not confirm_password:
            return jsonify({'error': 'Please enter both password fields'}), 400
        
        if len(new_password) < 6:
            return jsonify({'error': 'Password must be at least 6 characters long'}), 400
        
        if not any(c.isupper() for c in new_password):
            return jsonify({'error': 'Password must contain at least one uppercase letter'}), 400
        
        if not any(c.isdigit() for c in new_password):
            return jsonify({'error': 'Password must contain at least one number'}), 400
        
        if new_password != confirm_password:
            return jsonify({'error': 'Passwords do not match'}), 400
        
        if db is None:
            return jsonify({'error': 'Database not available'}), 500
        
        result = db.reset_password(user_id, new_password)
        
        if result['success']:
            # Clear reset session
            session.pop('reset_user_id', None)
            session.pop('reset_username', None)
            session.pop('reset_email', None)
            
            return jsonify({
                'success': True,
                'message': 'Password reset successfully! You can now login with your new password.'
            })
        else:
            return jsonify({'error': result['message']}), 500
            
    except Exception as e:
        print(f"Password reset error: {e}")
        return jsonify({'error': 'Password reset failed'}), 500
    
def parse_log_timestamp(timestamp_str):
    """Parse various timestamp formats"""
    try:
        # Try common formats
        formats = [
            '%Y-%m-%d %H:%M:%S,%f',
            '%Y-%m-%d %H:%M:%S',
            '%Y-%m-%dT%H:%M:%S',
            '%Y-%m-%d_%H%M%S',
            '%m/%d/%Y %H:%M:%S'
        ]
        
        for fmt in formats:
            try:
                return datetime.strptime(timestamp_str, fmt).isoformat()
            except ValueError:
                continue
        
        # If all else fails, return current time
        return datetime.now().isoformat()
    
    except Exception as e:
        return datetime.now().isoformat()

def parse_log_file(log_file_path):
    """Parse log file and return structured log entries"""
    log_entries = []
    try:
        with open(log_file_path, 'r', encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()
            
        # Parse recent logs (last 100 lines)
        recent_lines = lines[-100:] if len(lines) > 100 else lines
        
        for line_num, line in enumerate(recent_lines):
            line = line.strip()
            if not line:
                continue
                
            # Try different log formats
            log_entry = None
            
            # Format 1: timestamp | level | message
            if ' | ' in line:
                parts = line.split(' | ', 2)
                if len(parts) >= 3:
                    timestamp_str, level, message = parts
                    log_entry = {
                        'timestamp': parse_log_timestamp(timestamp_str),
                        'level': level.strip(),
                        'message': message.strip(),
                        'source_file': os.path.basename(log_file_path),
                        'line_number': len(lines) - len(recent_lines) + line_num + 1
                    }
            
            # Format 2: [timestamp] level: message
            elif line.startswith('[') and ']' in line:
                bracket_end = line.find(']')
                if bracket_end > 0:
                    timestamp_str = line[1:bracket_end]
                    rest = line[bracket_end+1:].strip()
                    if ':' in rest:
                        level, message = rest.split(':', 1)
                        log_entry = {
                            'timestamp': parse_log_timestamp(timestamp_str),
                            'level': level.strip(),
                            'message': message.strip(),
                            'source_file': os.path.basename(log_file_path),
                            'line_number': len(lines) - len(recent_lines) + line_num + 1
                        }
            
            # Format 3: Simple timestamped message
            elif any(keyword in line.lower() for keyword in ['training', 'model', 'accuracy', 'error', 'complete']):
                log_entry = {
                    'timestamp': datetime.now(timezone.utc).isoformat(),
                    'level': 'INFO' if 'error' not in line.lower() else 'ERROR',
                    'message': line,
                    'source_file': os.path.basename(log_file_path),
                    'line_number': len(lines) - len(recent_lines) + line_num + 1
                }
            
            if log_entry:
                # Categorize log entry
                message = log_entry['message'].lower()
                if 'model' in message and 'performance' in message:
                    log_entry['category'] = 'model_performance'
                elif 'training' in message and ('start' in message or 'begin' in message):
                    log_entry['category'] = 'training_session'
                elif 'training' in message and ('complete' in message or 'finished' in message):
                    log_entry['category'] = 'training_completion'
                elif 'dataset' in message or 'data' in message:
                    log_entry['category'] = 'dataset_info'
                elif 'feature' in message:
                    log_entry['category'] = 'feature_analysis'
                elif 'error' in message or log_entry['level'] == 'ERROR':
                    log_entry['category'] = 'error'
                else:
                    log_entry['category'] = 'general'
                
                log_entries.append(log_entry)
    
    except Exception as e:
        print(f"Error parsing log file {log_file_path}: {e}")
    
    return log_entries

@app.route('/api/training-logs')
@require_auth
def get_training_logs():
    """Get training logs and system health information with pagination"""
    try:
        # Get pagination parameters
        page = request.args.get('page', 1, type=int)
        per_page = request.args.get('per_page', 50, type=int)
        max_per_page = 100
        per_page = min(per_page, max_per_page)
        
        logs_data = {
            'training_logs': [],
            'system_health': {},
            'log_files': [],
            'performance': {},
            'pagination': {
                'page': page,
                'per_page': per_page,
                'total_logs': 0,
                'has_more': False
            }
        }
        
        # 1. Read training logs from various sources
        log_sources = [
            'data/logs/model_training.log',
            'data/logs/app.log'
        ]
        
        # Add AWID-2 training logs
        import glob
        awid_logs = glob.glob('awid2_training_*.log')
        log_sources.extend(awid_logs)
        
        all_logs = []
        for log_source in log_sources:
            if os.path.exists(log_source):
                try:
                    parsed_logs = parse_log_file(log_source)
                    all_logs.extend(parsed_logs)
                except Exception as e:
                    print(f"Error parsing log file {log_source}: {e}")
                    continue
        
        # Sort by timestamp (newest first)
        try:
            all_logs.sort(
                key=lambda x: datetime.fromisoformat(x['timestamp']), 
                reverse=True
            )
        except Exception as e:
            print(f"Error sorting logs: {e}")
        
        # Apply pagination
        total_logs = len(all_logs)
        start_idx = (page - 1) * per_page
        end_idx = start_idx + per_page
        paginated_logs = all_logs[start_idx:end_idx]
        
        logs_data['training_logs'] = paginated_logs
        logs_data['pagination']['total_logs'] = total_logs
        logs_data['pagination']['has_more'] = end_idx < total_logs
        
        # 2. Get performance metrics from training_metrics.json
        training_metrics_path = 'data/models/training_metrics.json'
        if os.path.exists(training_metrics_path):
            try:
                with open(training_metrics_path, 'r') as f:
                    metrics_data = json.load(f)
                    logs_data['performance'] = metrics_data
            except Exception as e:
                print(f"Error reading training metrics for logs: {e}")
                logs_data['performance'] = {'error': f'Could not read metrics: {str(e)}'}
        else:
            logs_data['performance'] = {'error': 'No training metrics file found'}
        
        # 3. Get system health information (simplified to avoid blocking)
        try:
            # Basic system information
            system_info = {
                'platform': platform.system(),
                'python_version': platform.python_version(),
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
            
            # Quick performance check (non-blocking)
            try:
                cpu_percent = psutil.cpu_percent(interval=0.1)  # Quick check
                memory = psutil.virtual_memory()
                
                performance_info = {
                    'cpu_usage_percent': cpu_percent,
                    'memory_usage_percent': memory.percent,
                    'memory_total_gb': round(memory.total / (1024**3), 2)
                }
            except Exception as perf_error:
                performance_info = {'error': f'Performance data unavailable: {str(perf_error)}'}
            
            # ML Models status
            ml_status = {
                'models_loaded': ml_model is not None and imputer is not None,
                'random_forest_available': ml_model is not None,
                'model_path_exists': os.path.exists(MODEL_PATH)
            }
            
            # Database status (quick check)
            db_status = {
                'database_connected': db is not None,
                'database_file_exists': os.path.exists('database/rogue_ap.db')
            }
            
            if db is not None:
                try:
                    # Quick database check without heavy queries
                    db_status['tables_accessible'] = True
                except Exception as e:
                    db_status['tables_accessible'] = False
                    db_status['error'] = str(e)
            
            logs_data['system_health'] = {
                'timestamp': datetime.now(timezone.utc).isoformat(),
                'system_info': system_info,
                'performance': performance_info,
                'ml_models': ml_status,
                'database': db_status,
                'overall_status': 'healthy' if all([
                    performance_info.get('cpu_usage_percent', 100) < 80,
                    performance_info.get('memory_usage_percent', 100) < 85,
                    ml_status['models_loaded'],
                    db_status['database_connected']
                ]) else 'warning'
            }
            
        except Exception as e:
            print(f"Error getting system health: {e}")
            logs_data['system_health'] = {
                'timestamp': datetime.now(timezone.utc).isoformat(),
                'error': f'System health check failed: {str(e)}',
                'overall_status': 'error'
            }
        
        # 4. List available log files (limit to avoid blocking)
        try:
            logs_dir = Path('data/logs')
            if logs_dir.exists():
                log_files = list(logs_dir.glob('*.log'))[:20]  # Limit to 20 files
                for log_file in log_files:
                    try:
                        file_stat = log_file.stat()
                        logs_data['log_files'].append({
                            'filename': log_file.name,
                            'size_mb': round(file_stat.st_size / (1024*1024), 3),
                            'modified': datetime.fromtimestamp(file_stat.st_mtime).isoformat(),
                            'path': str(log_file)
                        })
                    except Exception as e:
                        continue
            
            # Also check for AWID-2 training logs in root directory (limited)
            awid_logs = glob.glob('awid2_*.log')[:10]  # Limit to 10 files
            for log_file in awid_logs:
                try:
                    file_stat = os.stat(log_file)
                    logs_data['log_files'].append({
                        'filename': os.path.basename(log_file),
                        'size_mb': round(file_stat.st_size / (1024*1024), 3),
                        'modified': datetime.fromtimestamp(file_stat.st_mtime).isoformat(),
                        'path': log_file
                    })
                except Exception as e:
                    continue
        except Exception as e:
            print(f"Error listing log files: {e}")
        
        return jsonify(logs_data)
        
    except Exception as e:
        print(f"Training logs error: {e}")
        return jsonify({
            'error': str(e),
            'training_logs': [],
            'system_health': {'overall_status': 'error', 'error': str(e)},
            'log_files': [],
            'performance': {'error': str(e)},
            'pagination': {'page': 1, 'per_page': 50, 'total_logs': 0, 'has_more': False}
        }), 200
    
@app.route('/api/stats')
@require_auth 
def get_system_stats():
    """Get system statistics - filtered by user role"""
    try:
        if db is None:
            return jsonify({'error': 'Database not available'}), 500
        
        # ✅ Add debug logging
        user_id = request.current_user['id']
        username = request.current_user['username']
        role = request.current_user['role']
        
        print(f"📊 Stats request from user: {username} (ID: {user_id}, Role: {role})")
        
        # Access the user from request.current_user (set by @require_auth)
        if role == 'admin':
            print(f"📊 Loading ALL stats for admin: {username}")
            stats = db.get_system_stats()
        else:
            print(f"📊 Loading user-specific stats for: {username} (ID: {user_id})")
            # Get user-specific stats using the user_id
            stats = db.get_user_stats(user_id)
        
        # Add detection rates
        total = stats.get('total_scanned', 0)
        rogue = stats.get('rogue_detected', 0)
        
        if total > 0:
            stats['rogue_rate'] = round((rogue / total) * 100, 2)
            stats['legitimate_rate'] = round((stats.get('legitimate_aps', 0) / total) * 100, 2)
        else:
            stats['rogue_rate'] = 0
            stats['legitimate_rate'] = 0
        
        stats['awid2_models_loaded'] = ml_model is not None
        stats['network_scanner_available'] = network_scanner is not None
        
        print(f"✅ Stats returned for {username}: {stats}")
        
        return jsonify(stats)
        
    except Exception as e:
        print(f"❌ Stats error: {e}")
        return jsonify({'error': str(e)}), 500
    
@app.route('/api/alerts')
@require_auth
def get_alerts():
    """Get paginated alerts with filters"""
    try:
        if db is None:
            return jsonify({'error': 'Database not available'}), 500
        
        page = request.args.get('page', 1, type=int)
        per_page = request.args.get('per_page', 25, type=int)
        per_page = min(per_page, 100)
        
        # Get filter parameters
        unresolved_only = request.args.get('unresolved_only', 'false').lower() == 'true'
        read_only = request.args.get('read_only', 'false').lower() == 'true'
        severity_filter = request.args.get('severity', None)
        
        user_id = request.current_user['id']
        user_role = request.current_user['role']
        
        print(f"🚨 /api/alerts filters: unresolved={unresolved_only}, read={read_only}, severity={severity_filter}")
        
        result = db.get_paginated_alerts(
            page=page,
            per_page=per_page,
            unresolved_only=unresolved_only,
            read_only=read_only,
            severity_filter=severity_filter,
            user_id=user_id if user_role != 'admin' else None,
            user_role=user_role
        )
        
        print(f"   → Returned {len(result['alerts'])} alerts")
        
        return jsonify(result)
        
    except Exception as e:
        print(f"Alerts error: {e}")
        return jsonify({
            'error': str(e),
            'alerts': [],
            'pagination': {
                'page': 1, 'per_page': 25, 'total_results': 0,
                'total_pages': 0, 'has_prev': False, 'has_next': False
            }
        }), 500
    
@app.route('/api/alerts/<int:alert_id>/resolve', methods=['POST'])
@require_auth
def resolve_alert(alert_id):
    """Mark a specific alert as resolved"""
    try:
        if db is None:
            return jsonify({'error': 'Database not available'}), 500
        
        success = db.mark_alert_resolved(alert_id)
        
        if success:
            from datetime import datetime, timezone, timedelta
            PH_TIMEZONE = timezone(timedelta(hours=8))
            timestamp = datetime.now(PH_TIMEZONE).isoformat()
            
            socketio.emit('alert_resolved', {
                'alert_id': alert_id,
                'timestamp': timestamp
            })
            
            return jsonify({
                'success': True,
                'message': 'Alert marked as read',
                'timestamp': timestamp
            })
        else:
            return jsonify({
                'success': False,
                'error': 'Alert not found'
            }), 404
            
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500

@app.route('/api/alerts/<int:alert_id>', methods=['DELETE'])
@require_auth
def delete_alert(alert_id):
    """Delete a specific alert"""
    try:
        if db is None:
            return jsonify({'error': 'Database not available'}), 500
        
        success = db.delete_alert(alert_id)
        
        if success:
            # Broadcast to all clients
            socketio.emit('alert_deleted', {
                'alert_id': alert_id,
                'timestamp': datetime.now(timezone.utc).isoformat()
            })
            
            return jsonify({
                'success': True,
                'message': 'Alert deleted'
            })
        else:
            return jsonify({
                'success': False,
                'error': 'Alert not found'
            }), 404
            
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500

@app.route('/api/alerts/bulk-resolve', methods=['POST'])
@require_auth
def bulk_resolve_alerts():
    """Mark multiple alerts as resolved"""
    try:
        if db is None:
            return jsonify({'error': 'Database not available'}), 500
        
        data = request.get_json()
        alert_ids = data.get('alert_ids', [])
        
        if not alert_ids:
            return jsonify({
                'success': False,
                'error': 'No alert IDs provided'
            }), 400
        
        affected = db.bulk_mark_alerts_resolved(alert_ids)
        
        # Broadcast to all clients
        socketio.emit('alerts_bulk_resolved', {
            'alert_ids': alert_ids,
            'count': affected,
            'timestamp': datetime.now(timezone.utc).isoformat()
        })
        
        return jsonify({
            'success': True,
            'affected': affected,
            'message': f'{affected} alerts marked as resolved'
        })
        
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500

@app.route('/api/alerts/unread-count', methods=['GET'])
@require_auth
def get_unread_alerts_count():
    """Get count of unread alerts for current user"""
    try:
        if db is None:
            return jsonify({'success': False, 'unread_count': 0, 'has_high_severity': False}), 500
        
        user_id = request.current_user['id']
        result = db.get_unread_alerts_count(user_id)
        
        return jsonify({
            'success': True,
            'unread_count': result['count'],
            'has_high_severity': result['has_high']
        })
        
    except Exception as e:
        print(f"Unread count error: {e}")
        return jsonify({'success': False, 'unread_count': 0, 'has_high_severity': False}), 500

@app.route('/api/alerts/mark-read', methods=['POST'])
@require_auth
def mark_alerts_as_read():
    """Mark all alerts as read for current user"""
    try:
        if db is None:
            return jsonify({'success': False, 'error': 'Database not available'}), 500
        
        user_id = request.current_user['id']
        count = db.mark_all_alerts_read(user_id)
        
        # Broadcast to clients
        socketio.emit('alerts_marked_read', {
            'user_id': user_id,
            'count': count,
            'timestamp': datetime.now(timezone.utc).isoformat()
        })
        
        return jsonify({'success': True, 'marked_read': count})
        
    except Exception as e:
        print(f"Mark read error: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/alerts/mark-read/<int:alert_id>', methods=['POST'])
@require_auth
def mark_single_alert_read(alert_id):
    """Mark a single alert as read"""
    try:
        if db is None:
            return jsonify({'success': False, 'error': 'Database not available'}), 500
        
        user_id = request.current_user['id']
        success = db.mark_single_alert_read(alert_id, user_id)
        
        if success:
            return jsonify({'success': True, 'message': 'Alert marked as read'})
        else:
            return jsonify({'success': False, 'error': 'Alert not found'}), 404
            
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500
    
@app.route('/api/detections')
@require_auth
def get_recent_detections():
    """Get recent detections"""
    try:
        if db is None:
            return jsonify({'error': 'Database not available'}), 500
        
        limit = request.args.get('limit', 50, type=int)
        detections = db.get_recent_detections(limit=limit)
        
        return jsonify({
            'detections': detections,
            'count': len(detections)
        })
        
    except Exception as e:
        print(f"Detections error: {e}")
        return jsonify({'error': str(e)}), 500
# ADMIN ROUTES
@app.route('/api/admin/users', methods=['GET'])
@require_admin
def get_all_users():
    """Get all users (admin only)"""
    try:
        if db is None:
            return jsonify({'error': 'Database not available'}), 500
        
        users = db.get_all_users()
        
        # Remove password hashes from response
        for user in users:
            user.pop('password_hash', None)
        
        return jsonify({
            'users': users,
            'total': len(users)
        })
        
    except Exception as e:
        print(f"Get users error: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/admin/users/<int:user_id>', methods=['DELETE'])
@require_admin
def delete_user_endpoint(user_id):
    """Delete a user permanently (admin only)"""
    try:
        if db is None:
            return jsonify({'error': 'Database not available'}), 500
        
        # Prevent admin from deleting themselves
        if user_id == request.current_user['id']:
            return jsonify({'error': 'Cannot delete your own account'}), 400
        
        # Get username before deletion for logging
        conn = db.get_connection()
        cursor = conn.cursor()
        cursor.execute('SELECT username FROM users WHERE id = ?', (user_id,))
        user = cursor.fetchone()
        conn.close()
        
        if not user:
            return jsonify({'error': 'User not found'}), 404
        
        username = user['username']
        
        # Perform hard delete
        success = db.delete_user(user_id)
        
        if success:
            # Log admin activity
            db.log_user_activity(
                request.current_user['id'],
                'user_deletion',
                f'Permanently deleted user: {username} (ID: {user_id})',
                request.environ.get('HTTP_X_FORWARDED_FOR', request.remote_addr)
            )
            
            return jsonify({
                'success': True,
                'message': f'User {username} permanently deleted'
            })
        else:
            return jsonify({
                'success': False,
                'error': 'Failed to delete user'
            }), 500
            
    except Exception as e:
        print(f"Delete user error: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/admin/audit-logs', methods=['GET'])
@require_admin
def get_audit_logs():
    """Get system audit logs (admin only)"""
    try:
        if db is None:
            return jsonify({'error': 'Database not available'}), 500
        
        limit = request.args.get('limit', 100, type=int)
        
        # Get all user activity (audit log)
        conn = db.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT ua.*, u.username, u.email, u.role
            FROM user_activity ua
            JOIN users u ON ua.user_id = u.id
            ORDER BY ua.timestamp DESC
            LIMIT ?
        ''', (limit,))
        
        logs = [dict(row) for row in cursor.fetchall()]
        conn.close()
        
        return jsonify({
            'logs': logs,
            'total': len(logs)
        })
        
    except Exception as e:
        print(f"Get audit logs error: {e}")
        return jsonify({'error': str(e)}), 500
    
# USER ROUTES
@app.route('/api/user/activity', methods=['GET'])
@require_auth
def get_user_activity():
    """Get current user's activity logs with login timestamp"""
    try:
        if db is None:
            return jsonify({'error': 'Database not available'}), 500
        
        limit = request.args.get('limit', 50, type=int)
        
        # Get user activities
        activities = db.get_user_activity(request.current_user['id'], limit)
        
        # Get user's last login timestamp
        conn = db.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT last_login, created_at
            FROM users
            WHERE id = ?
        ''', (request.current_user['id'],))
        
        user_info = cursor.fetchone()
        conn.close()
        
        # Convert to PH time (UTC+8)
        from datetime import datetime, timezone, timedelta
        ph_timezone = timezone(timedelta(hours=8))
        
        last_login_ph = None
        account_created_ph = None
        
        if user_info and user_info['last_login']:
            # Parse the UTC timestamp
            last_login_utc = datetime.fromisoformat(user_info['last_login'].replace('Z', '+00:00'))
            # Convert to PH time
            last_login_ph = last_login_utc.astimezone(ph_timezone).strftime('%Y-%m-%d %I:%M:%S %p')
        
        if user_info and user_info['created_at']:
            created_utc = datetime.fromisoformat(user_info['created_at'].replace('Z', '+00:00'))
            account_created_ph = created_utc.astimezone(ph_timezone).strftime('%Y-%m-%d %I:%M:%S %p')
        
        return jsonify({
            'activities': activities,
            'total': len(activities),
            'username': request.current_user['username'],
            'user_info': {
                'last_login': last_login_ph,
                'last_login_utc': user_info['last_login'] if user_info else None,
                'account_created': account_created_ph,
                'account_created_utc': user_info['created_at'] if user_info else None,
                'timezone': 'Asia/Manila (UTC+8)'
            }
        })
        
    except Exception as e:
        print(f"Get user activity error: {e}")
        import traceback
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500

@app.route('/api/user/profile', methods=['GET'])
@require_auth
def get_user_profile():
    """Get current user's profile"""
    try:
        if db is None:
            return jsonify({'error': 'Database not available'}), 500
        
        conn = db.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT id, username, email, role, created_at, last_login,
                   (SELECT COUNT(*) FROM detections WHERE user_id = users.id) as total_uploads,
                   (SELECT COUNT(*) FROM user_activity WHERE user_id = users.id) as total_activities
            FROM users
            WHERE id = ?
        ''', (request.current_user['id'],))
        
        profile = dict(cursor.fetchone())
        conn.close()
        
        return jsonify(profile)
        
    except Exception as e:
        print(f"Get profile error: {e}")
        return jsonify({'error': str(e)}), 500

# WebSocket events
@socketio.on('connect')
def handle_connect():
    """Handle client connection"""
    print('Client connected')
    emit('connected', {
        'status': 'Connected to AWID-2 Rogue AP Detection System',
        'features': ['awid2_dataset_processing', 'packet_level_analysis', 'real_time_alerts'],
        'timestamp': datetime.now(timezone.utc).isoformat()
    })

@socketio.on('disconnect') 
def handle_disconnect():
    """Handle client disconnection"""
    print('Client disconnected')

# Error handlers
@app.errorhandler(404)
def not_found(error):
    return jsonify({'error': 'Endpoint not found'}), 404

@app.errorhandler(500)
def internal_error(error):
    return jsonify({'error': 'Internal server error'}), 500

@app.errorhandler(413)
def too_large(error):
    return jsonify({'error': 'File too large. Maximum size is 100MB.'}), 413

if __name__ == '__main__':
    print("🚀 Starting AWID-2 Rogue AP Detection System...")
    print("📊 Dashboard available at: http://localhost:5000")
    print("🔍 API endpoints available at: http://localhost:5000/api/")
    print("📁 Upload folder: data/uploads/")
    print("📋 Features: AWID-2 Dataset Processing, Packet-Level Analysis, Real-time Alerts")
    print("=" * 80)
    
    # Load models on startup
    load_ml_models()
    
    # Run with SocketIO
    socketio.run(app, 
                host='0.0.0.0', 
                port=5000, 
                debug=True,
                allow_unsafe_werkzeug=True)
    if db is not None:
        try:
            print("📊 Initializing database schema...")
            db.init_database()  # This will create new tables if they don't exist
            print("✅ Database schema initialized")
        except Exception as e:
            print(f"⚠️ Database initialization warning: {e}")
