import sqlite3
import os
from datetime import datetime, timezone
from flask import json
from werkzeug.security import generate_password_hash, check_password_hash
import secrets
from datetime import timedelta

class DatabaseModels:
    def __init__(self, db_path='database/rogue_ap.db'):
        self.db_path = db_path
        self.ensure_db_directory()
        self.init_database()
    
    def ensure_db_directory(self):
        """Ensure database directory exists"""
        db_dir = os.path.dirname(self.db_path)
        if db_dir and not os.path.exists(db_dir):
            os.makedirs(db_dir)
    
    def get_connection(self):
        """Get database connection"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row  # Enable dict-like access
        return conn
    
    def init_database(self):
        """Initialize database tables - REPLACE your existing method with this enhanced version"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        # Your existing tables (keep exactly as they are)
        cursor.execute('''
        CREATE TABLE IF NOT EXISTS detections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            prediction INTEGER NOT NULL,  -- 0: legitimate/normal, 1: rogue/threat  
            confidence REAL DEFAULT 0.0,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                detection_id INTEGER NOT NULL,
                alert_type TEXT DEFAULT 'rogue_ap',
                severity TEXT DEFAULT 'high',
                message TEXT NOT NULL,
                resolved BOOLEAN DEFAULT FALSE,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (detection_id) REFERENCES detections (id)
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS performance (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                model_name TEXT NOT NULL,
                accuracy REAL NOT NULL,
                precision_score REAL NOT NULL,
                recall REAL NOT NULL,
                f1_score REAL NOT NULL,
                training_samples INTEGER NOT NULL,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS system_stats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                total_scanned INTEGER DEFAULT 0,
                rogue_detected INTEGER DEFAULT 0,
                legitimate_aps INTEGER DEFAULT 0,
                last_updated DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        # NEW AUTH TABLES - Add these to your existing init_database method
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username VARCHAR(50) UNIQUE NOT NULL,
                email VARCHAR(100) UNIQUE NOT NULL,
                password_hash VARCHAR(255) NOT NULL,
                role VARCHAR(20) DEFAULT 'user',
                is_active BOOLEAN DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_login TIMESTAMP NULL,
                failed_login_attempts INTEGER DEFAULT 0,
                locked_until TIMESTAMP NULL
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS user_sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                session_token VARCHAR(255) UNIQUE NOT NULL,
                expires_at TIMESTAMP NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                ip_address VARCHAR(45),
                user_agent TEXT,
                is_active BOOLEAN DEFAULT 1,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        ''')
        
        conn.commit()
        conn.close()
        
        # Initialize system stats if empty (your existing code)
        self.init_system_stats()
        
        # NEW: Create default users
        self.create_default_users()

    def create_default_users(self):
        """Create default users for demo"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        # Check if admin exists
        cursor.execute("SELECT id FROM users WHERE username = ?", ('admin',))
        if not cursor.fetchone():
            admin_password = generate_password_hash('admin123')
            cursor.execute('''
                INSERT INTO users (username, email, password_hash, role)
                VALUES (?, ?, ?, ?)
            ''', ('admin', 'admin@rogueap.local', admin_password, 'admin'))
        
        # Check if demo user exists
        cursor.execute("SELECT id FROM users WHERE username = ?", ('demo',))
        if not cursor.fetchone():
            demo_password = generate_password_hash('demo123')
            cursor.execute('''
                INSERT INTO users (username, email, password_hash, role)
                VALUES (?, ?, ?, ?)
            ''', ('demo', 'demo@rogueap.local', demo_password, 'user'))
        
        conn.commit()
        conn.close()
    def authenticate_user(self, username, password):
        """Authenticate user credentials"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT id, username, password_hash, role, is_active, 
                   failed_login_attempts, locked_until
            FROM users 
            WHERE username = ? OR email = ?
        ''', (username, username))
        
        user = cursor.fetchone()
        
        if not user:
            conn.close()
            return None
        
        # Check if account is locked
        if user['locked_until'] and datetime.now() < datetime.fromisoformat(user['locked_until']):
            conn.close()
            return {'error': 'Account is temporarily locked due to failed login attempts'}
        
        # Check if account is active
        if not user['is_active']:
            conn.close()
            return {'error': 'Account is inactive'}
        
        # Verify password
        if check_password_hash(user['password_hash'], password):
            # Reset failed attempts on successful login
            cursor.execute('''
                UPDATE users 
                SET failed_login_attempts = 0, locked_until = NULL, last_login = ?
                WHERE id = ?
            ''', (datetime.now().isoformat(), user['id']))
            conn.commit()
            conn.close()
            
            return {
                'id': user['id'],
                'username': user['username'],
                'role': user['role']
            }
        else:
            # Increment failed attempts
            failed_attempts = user['failed_login_attempts'] + 1
            locked_until = None
            
            # Lock account after 5 failed attempts for 15 minutes
            if failed_attempts >= 5:
                locked_until = (datetime.now() + timedelta(minutes=15)).isoformat()
            
            cursor.execute('''
                UPDATE users 
                SET failed_login_attempts = ?, locked_until = ?
                WHERE id = ?
            ''', (failed_attempts, locked_until, user['id']))
            conn.commit()
            conn.close()
            
            return None
    #registration module
    def register_user(self, username, email, password, role='user'):
        """Register a new user"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        # Check if username already exists
        cursor.execute('SELECT id FROM users WHERE username = ?', (username,))
        if cursor.fetchone():
            conn.close()
            return {'success': False, 'message': 'Username already exists'}
        
        # Check if email already exists
        cursor.execute('SELECT id FROM users WHERE email = ?', (email,))
        if cursor.fetchone():
            conn.close()
            return {'success': False, 'message': 'Email already exists'}
        
        # Hash password and create user
        password_hash = generate_password_hash(password)
        
        try:
            cursor.execute('''
                INSERT INTO users (username, email, password_hash, role, is_active, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (username, email, password_hash, role, 1, datetime.now().isoformat()))
            
            user_id = cursor.lastrowid
            conn.commit()
            conn.close()
            
            return {
                'success': True,
                'message': 'Account created successfully',
                'user_id': user_id,
                'username': username,
                'email': email,
                'role': role
            }
            
        except Exception as e:
            conn.close()
            return {'success': False, 'message': f'Registration failed: {str(e)}'}
    
    def recreate_detections_table(self):
        """Drop and recreate detections table with simplified structure"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        try:
            # Drop existing table
            cursor.execute('DROP TABLE IF EXISTS detections')
            
            # Create new simplified table
            cursor.execute('''
                CREATE TABLE detections (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    prediction INTEGER NOT NULL,  -- 0: legitimate/normal, 1: rogue/threat
                    confidence REAL DEFAULT 0.0,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            conn.commit()
            print("✅ Recreated detections table with simplified structure")
            
        except Exception as e:
            print(f"❌ Error recreating table: {e}")
            conn.rollback()
            raise e
        finally:
            conn.close()
            
    def check_username_availability(self, username):
        """Check if username is available"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('SELECT id FROM users WHERE username = ?', (username,))
        exists = cursor.fetchone() is not None
        conn.close()
        
        return not exists
    
    def check_email_availability(self, email):
        """Check if email is available"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('SELECT id FROM users WHERE email = ?', (email,))
        exists = cursor.fetchone() is not None
        conn.close()
        
        return not exists

    def create_session(self, user_id, ip_address=None, user_agent=None):
        """Create a new user session"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        # Generate secure session token
        session_token = secrets.token_urlsafe(32)
        expires_at = (datetime.now() + timedelta(hours=24)).isoformat()
        
        cursor.execute('''
            INSERT INTO user_sessions 
            (user_id, session_token, expires_at, ip_address, user_agent)
            VALUES (?, ?, ?, ?, ?)
        ''', (user_id, session_token, expires_at, ip_address, user_agent))
        
        conn.commit()
        conn.close()
        
        return session_token

    def validate_session(self, session_token):
        """Validate session token"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT s.user_id, s.expires_at, u.username, u.role, u.is_active
            FROM user_sessions s
            JOIN users u ON s.user_id = u.id
            WHERE s.session_token = ? AND s.is_active = 1
        ''', (session_token,))
        
        session = cursor.fetchone()
        
        if not session:
            conn.close()
            return None
        
        # Check if session expired
        if datetime.now() > datetime.fromisoformat(session['expires_at']):
            # Deactivate expired session
            cursor.execute('''
                UPDATE user_sessions 
                SET is_active = 0 
                WHERE session_token = ?
            ''', (session_token,))
            conn.commit()
            conn.close()
            return None
        
        conn.close()
        
        return {
            'user_id': session['user_id'],
            'username': session['username'],
            'role': session['role']
        }

    def logout_session(self, session_token):
        """Logout and deactivate session"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            UPDATE user_sessions 
            SET is_active = 0 
            WHERE session_token = ?
        ''', (session_token,))
        
        conn.commit()
        conn.close()
        
        return True
    
    def init_system_stats(self):
        """Initialize system stats with default values"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('SELECT COUNT(*) as count FROM system_stats')
        if cursor.fetchone()['count'] == 0:
            cursor.execute('''
                INSERT INTO system_stats (total_scanned, rogue_detected, legitimate_aps)
                VALUES (0, 0, 0)
            ''')
            conn.commit()
        conn.close()
    
    def insert_detection_with_batch(self, prediction, confidence=0.0, upload_batch_id=None, 
                                timestamp=None, user_id=None, packet_data=None, 
                                explanation=None, prediction_label=None, 
                                prediction_class=None, risk_level=None, record_index=None,
                                update_stats=True):  # Add parameter
        """Insert detection with ALL fields"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        if timestamp is None:
            timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        
        cursor.execute('''
            INSERT INTO detections (prediction, confidence, timestamp, upload_batch_id, user_id,
                                packet_data, explanation, prediction_label, prediction_class, 
                                risk_level, record_index)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (prediction, confidence, timestamp, upload_batch_id, user_id, 
            packet_data, explanation, prediction_label, prediction_class, 
            risk_level, record_index))
        
        detection_id = cursor.lastrowid
        conn.commit()
        conn.close()
        
        if update_stats:
            self.update_system_stats(prediction)
        
        return detection_id


    def get_paginated_detections(self, page=1, per_page=100, upload_batch_id=None):
        """Get paginated detection results with ALL necessary fields and proper filtering"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            # Calculate offset
            offset = (page - 1) * per_page
            
            base_query = '''
                SELECT d.id, d.prediction, d.confidence, d.timestamp, d.upload_batch_id,
                    d.packet_data, d.explanation, d.prediction_label, 
                    d.prediction_class, d.risk_level, d.record_index,
                    a.message as alert_message, a.severity, a.id as alert_id
                FROM detections d
                LEFT JOIN alerts a ON d.id = a.detection_id
            '''
            
            where_clause = ""
            params = []
            
            if upload_batch_id:
                where_clause = " WHERE d.upload_batch_id = ?"
                params.append(upload_batch_id)
                print(f"🔍 [PAGINATION] Filtering by batch_id: {upload_batch_id}")
            else:
                print("⚠️ [PAGINATION] WARNING: No batch_id provided - this may return mixed results!")
                # Optional: Return empty results if no batch_id
                # return {'results': [], 'pagination': {...}}
            
            # Get total count with batch filter
            count_query = f"SELECT COUNT(*) FROM detections d{where_clause}"
            cursor.execute(count_query, params)
            total_count = cursor.fetchone()[0]
            
            print(f"📊 [PAGINATION] Total records for batch {upload_batch_id}: {total_count}")
            
            if total_count == 0:
                conn.close()
                return {
                    'results': [],
                    'pagination': {
                        'page': 1, 'per_page': per_page, 'total_results': 0,
                        'total_pages': 0, 'has_prev': False, 'has_next': False,
                        'start_index': 0, 'end_index': 0
                    }
                }
            
            # Calculate pagination
            total_pages = (total_count + per_page - 1) // per_page
            if page < 1:
                page = 1
            elif page > total_pages:
                page = total_pages
            
            offset = (page - 1) * per_page
            
            # Get paginated results with ORDER BY for consistency
            paginated_query = f"{base_query}{where_clause} ORDER BY d.id ASC LIMIT ? OFFSET ?"
            cursor.execute(paginated_query, params + [per_page, offset])
            
            results = []
            for row in cursor.fetchall():
                # ✅ FIXED: Robust JSON parsing with fallbacks
                packet_data = self._safe_json_parse(row[5], 'packet_data')
                explanation = self._safe_json_parse(row[6], 'explanation')
                
                # ✅ FIXED: Consistent data structure for ALL records
                result = {
                    'detection_id': row[0],
                    'prediction': row[1],
                    'confidence': float(row[2]) if row[2] else 0.0,
                    'timestamp': row[3],
                    'upload_batch_id': row[4],
                    'packet_data': packet_data,  # Will be dict or None
                    'explanation': explanation,   # Will be dict or None
                    'prediction_label': row[7] or ('Threat Detected' if row[1] == 1 else 'Normal Traffic'),
                    'prediction_class': row[8] or ('threat' if row[1] == 1 else 'normal'),
                    'risk_level': row[9] or ('high' if row[1] == 1 else 'low'),
                    'record_index': row[10],
                    'alert_message': row[11],
                    'severity': row[12],
                    'alert_id': row[13],
                    'is_attack': row[1] == 1
                }
                results.append(result)
            
            conn.close()
            
            print(f"✅ [PAGINATION] Returned {len(results)} records for page {page}/{total_pages}")
            
            # Build pagination info
            pagination = {
                'page': page,
                'per_page': per_page,
                'total_results': total_count,
                'total_pages': total_pages,
                'has_prev': page > 1,
                'has_next': page < total_pages,
                'start_index': offset + 1,
                'end_index': min(offset + per_page, total_count)
            }
            
            return {
                'results': results,
                'pagination': pagination
            }
            
        except Exception as e:
            print(f"❌ [PAGINATION] Database error: {e}")
            import traceback
            traceback.print_exc()
            
            return {
                'results': [],
                'pagination': {
                    'page': page, 'per_page': per_page, 'total_results': 0,
                    'total_pages': 0, 'has_prev': False, 'has_next': False,
                    'start_index': 0, 'end_index': 0
                },
                'error': str(e)
            }

    def _safe_json_parse(self, json_str, field_name='data'):
        """
        Safely parse JSON string with robust error handling
        
        Args:
            json_str: String or dict to parse
            field_name: Name of field (for logging)
        
        Returns:
            Parsed dict or None
        """
        if not json_str:
            return None
        
        try:
            if isinstance(json_str, dict):
                # Already a dict
                return json_str
            
            if isinstance(json_str, str):
                # Parse JSON string
                parsed = json.loads(json_str)
                return parsed
            
            # Unknown type
            print(f"⚠️ [JSON] Unexpected type for {field_name}: {type(json_str)}")
            return None
            
        except json.JSONDecodeError as e:
            print(f"❌ [JSON] Parse error for {field_name}: {e}")
            print(f"   Raw data: {json_str[:100]}...")  # First 100 chars
            return None
        except Exception as e:
            print(f"❌ [JSON] Unexpected error parsing {field_name}: {e}")
            return None
        
    def insert_alert(self, detection_id, message, severity='high', user_id=None, packet_data=None):
        conn = self.get_connection()
        cursor = conn.cursor()
        
        from datetime import datetime, timezone, timedelta
        PH_TIMEZONE = timezone(timedelta(hours=8))
        timestamp = datetime.now(PH_TIMEZONE).isoformat()
        
        # Check if columns exist
        cursor.execute("PRAGMA table_info(alerts)")
        columns = [column[1] for column in cursor.fetchall()]
        
        if 'packet_data' not in columns:
            print("Adding packet_data column to alerts table...")
            cursor.execute('ALTER TABLE alerts ADD COLUMN packet_data TEXT')
            conn.commit()
            print("packet_data column added to alerts")
        
        # Build INSERT query based on available columns
        if 'user_id' in columns and 'packet_data' in columns:
            cursor.execute('''
                INSERT INTO alerts (detection_id, message, severity, user_id, packet_data, is_read, resolved, timestamp)
                VALUES (?, ?, ?, ?, ?, 0, 0, ?)
            ''', (detection_id, message, severity, user_id, packet_data, timestamp))
        elif 'user_id' in columns:
            cursor.execute('''
                INSERT INTO alerts (detection_id, message, severity, user_id, is_read, resolved, timestamp)
                VALUES (?, ?, ?, ?, 0, 0, ?)
            ''', (detection_id, message, severity, user_id, timestamp))
        else:
            cursor.execute('''
                INSERT INTO alerts (detection_id, message, severity, timestamp)
                VALUES (?, ?, ?, ?)
            ''', (detection_id, message, severity, timestamp))
        
        alert_id = cursor.lastrowid
        conn.commit()
        conn.close()
        
        return alert_id

    
    def update_system_stats(self, prediction):
        """Update system statistics"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            UPDATE system_stats SET 
                total_scanned = total_scanned + 1,
                rogue_detected = rogue_detected + ?,
                legitimate_aps = legitimate_aps + ?,
                last_updated = CURRENT_TIMESTAMP
            WHERE id = 1
        ''', (1 if prediction == 1 else 0, 1 if prediction == 0 else 0))
        
        conn.commit()
        conn.close()
    
    def get_system_stats(self):
        """Get current system statistics"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('SELECT * FROM system_stats WHERE id = 1')
        stats = cursor.fetchone()
        conn.close()
        
        if stats:
            return dict(stats)
        return {
            'total_scanned': 0,
            'rogue_detected': 0, 
            'legitimate_aps': 0,
            'last_updated': datetime.now().isoformat()
        }
    
    def get_recent_detections(self, limit=50):
        """Get recent detections"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT * FROM detections 
            ORDER BY timestamp DESC 
            LIMIT ?
        ''', (limit,))
        
        detections = [dict(row) for row in cursor.fetchall()]
        conn.close()
        
        return detections
    
    def get_recent_alerts(self, limit=20, unresolved_only=False):
        """Get recent alerts"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        query = '''
            SELECT a.*, d.prediction, d.confidence 
            FROM alerts a
            JOIN detections d ON a.detection_id = d.id
        '''
        
        if unresolved_only:
            query += ' WHERE a.resolved = FALSE'
        
        query += ' ORDER BY a.timestamp DESC LIMIT ?'
        
        cursor.execute(query, (limit,))
        alerts = [dict(row) for row in cursor.fetchall()]
        conn.close()
        
        return alerts
    
    def insert_performance_metrics(self, model_name, metrics, training_samples):
        """Insert model performance metrics"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT INTO performance 
            (model_name, accuracy, precision_score, recall, f1_score, training_samples)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (
            model_name, metrics['accuracy'], metrics['precision'],
            metrics['recall'], metrics['f1'], training_samples
        ))
        
        conn.commit()
        conn.close()
    
    def get_performance_metrics(self):
        """Get latest performance metrics for both models"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT * FROM performance 
            ORDER BY timestamp DESC 
            LIMIT 10
        ''')
        
        metrics = [dict(row) for row in cursor.fetchall()]
        conn.close()
        
        return metrics
    def mark_alert_resolved(self, alert_id):
        """Mark an alert as resolved AND read"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            from datetime import datetime, timezone, timedelta
            PH_TIMEZONE = timezone(timedelta(hours=8))
            timestamp = datetime.now(PH_TIMEZONE).isoformat()
            
            cursor.execute("PRAGMA table_info(alerts)")
            columns = [column[1] for column in cursor.fetchall()]
            
            if 'is_read' in columns:
                cursor.execute('''
                    UPDATE alerts 
                    SET resolved = 1, is_read = 1, read_at = ?, timestamp = ?
                    WHERE id = ?
                ''', (timestamp, timestamp, alert_id))
            else:
                cursor.execute('''
                    UPDATE alerts 
                    SET resolved = 1, timestamp = ?
                    WHERE id = ?
                ''', (timestamp, alert_id))
            
            success = cursor.rowcount > 0
            conn.commit()
            conn.close()
            
            return success
            
        except Exception as e:
            print(f"Error marking alert as resolved: {e}")
            return False


    def get_total_detections_count(self):
        """Get total number of detections"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM detections")
            result = cursor.fetchone()
            conn.close()
            return result[0] if result else 0
        except Exception as e:
            print(f"Error getting detections count: {e}")
            return 0
        
    # def get_paginated_detections(self, page=1, per_page=100, upload_batch_id=None):
    #     """Get paginated detection results directly from database"""
    #     try:
    #         conn = self.get_connection()
    #         cursor = conn.cursor()
            
    #         # Calculate offset
    #         offset = (page - 1) * per_page
            
    #         # Base query
    #         base_query = '''
    #             SELECT d.id, d.prediction, d.confidence, d.timestamp,
    #                 a.message as alert_message, a.severity, a.id as alert_id
    #             FROM detections d
    #             LEFT JOIN alerts a ON d.id = a.detection_id
    #         '''
            
    #         # Add filter if upload_batch_id is provided
    #         where_clause = ""
    #         params = []
    #         if upload_batch_id:
    #             where_clause = " WHERE d.upload_batch_id = ?"
    #             params.append(upload_batch_id)
            
    #         # Get total count
    #         count_query = f"SELECT COUNT(*) FROM detections d{where_clause}"
    #         cursor.execute(count_query, params)
    #         total_count = cursor.fetchone()[0]
            
    #         # Get paginated results
    #         paginated_query = f"{base_query}{where_clause} ORDER BY d.timestamp DESC LIMIT ? OFFSET ?"
    #         cursor.execute(paginated_query, params + [per_page, offset])
            
    #         results = []
    #         for row in cursor.fetchall():
    #             results.append({
    #                 'detection_id': row[0],
    #                 'prediction': row[1],
    #                 'confidence': row[2],
    #                 'timestamp': row[3],
    #                 'alert_message': row[4],
    #                 'severity': row[5],
    #                 'alert_id': row[6],
    #                 'is_attack': row[1] == 1,
    #                 'prediction_label': 'Threat Detected' if row[1] == 1 else 'Normal Traffic'
    #             })
            
    #         # Calculate pagination info
    #         total_pages = (total_count + per_page - 1) // per_page
            
    #         conn.close()
            
    #         return {
    #             'results': results,
    #             'pagination': {
    #                 'page': page,
    #                 'per_page': per_page,
    #                 'total_results': total_count,
    #                 'total_pages': total_pages,
    #                 'has_prev': page > 1,
    #                 'has_next': page < total_pages,
    #                 'start_index': offset + 1,
    #                 'end_index': min(offset + per_page, total_count)
    #             }
    #         }
            
    #     except Exception as e:
    #         print(f"Error getting paginated detections: {e}")
    #         return {
    #             'results': [],
    #             'pagination': {
    #                 'page': 1, 'per_page': per_page, 'total_results': 0,
    #                 'total_pages': 0, 'has_prev': False, 'has_next': False,
    #                 'start_index': 0, 'end_index': 0
    #             }
    #         }

    def get_recent_upload_batch_id(self):
        """Get the most recent upload batch ID"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT upload_batch_id FROM detections 
                WHERE upload_batch_id IS NOT NULL 
                ORDER BY timestamp DESC LIMIT 1
            ''')
            
            result = cursor.fetchone()
            conn.close()
            
            return result[0] if result else None
            
        except Exception as e:
            print(f"Error getting recent upload batch: {e}")
            return None

    def get_total_alerts_count(self):
        """Get total number of alerts"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM alerts")
            result = cursor.fetchone()
            conn.close()
            return result[0] if result else 0
        except Exception as e:
            print(f"Error getting alerts count: {e}")
            return 0

    def get_recent_threats_count(self, hours=24):
        """Get number of threats in recent hours"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            cursor.execute("""
                SELECT COUNT(*) FROM alerts 
                WHERE timestamp >= datetime('now', '-{} hours')
            """.format(hours))
            result = cursor.fetchone()
            conn.close()
            return result[0] if result else 0
        except Exception as e:
            print(f"Error getting recent threats count: {e}")
            return 0
    def add_upload_batch_column(self):
        """Add upload_batch_id column to detections table"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            # Check if column exists
            cursor.execute("PRAGMA table_info(detections)")
            columns = [row[1] for row in cursor.fetchall()]
            
            if 'upload_batch_id' not in columns:
                cursor.execute('ALTER TABLE detections ADD COLUMN upload_batch_id TEXT')
                conn.commit()
                print("✅ Added upload_batch_id column to detections table")
            
            conn.close()
            
        except Exception as e:
            print(f"Error adding upload_batch_id column: {e}")

    def get_unresolved_alerts_count(self):
        """Get count of unresolved alerts"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM alerts WHERE resolved = FALSE")
            result = cursor.fetchone()
            conn.close()
            return result[0] if result else 0
        except Exception as e:
            print(f"Error getting unresolved alerts count: {e}")
            return 0
        
    def get_paginated_alerts(self, page=1, per_page=25, unresolved_only=False, 
                        read_only=False, severity_filter=None, user_id=None, user_role='user'):
        """Get paginated alerts - resolved = read, unresolved = unread"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            # Calculate offset
            offset = (page - 1) * per_page
            
            base_query = '''
                SELECT a.id, a.detection_id, a.alert_type, a.severity, 
                    a.message, a.resolved, a.timestamp, a.user_id, a.packet_data,
                    d.prediction, d.confidence
                FROM alerts a
                LEFT JOIN detections d ON a.detection_id = d.id
            '''
            
            # Build WHERE clause
            where_conditions = []
            params = []
            
            print(f"🔍 get_paginated_alerts: user_id={user_id}, user_role={user_role}")
            print(f"   Filters: unresolved_only={unresolved_only}, read_only={read_only}, severity={severity_filter}")
            
            # Filter by user (non-admin only)
            if user_role != 'admin' and user_id is not None:
                where_conditions.append("a.user_id = ?")
                params.append(user_id)
                print(f"✅ Filtering by a.user_id = {user_id}")
            
            # Status filters (mutually exclusive)
            # unresolved_only = show only unread (resolved = 0)
            # read_only = show only read (resolved = 1)
            if unresolved_only:
                where_conditions.append("a.resolved = 0")
                print("   Filter: Unread only (resolved = 0)")
            elif read_only:
                where_conditions.append("a.resolved = 1")
                print("   Filter: Read only (resolved = 1)")
            
            # Severity filter
            if severity_filter:
                where_conditions.append("a.severity = ?")
                params.append(severity_filter)
                print(f"   Filter: Severity = {severity_filter}")
            
            where_clause = ""
            if where_conditions:
                where_clause = " WHERE " + " AND ".join(where_conditions)
            
            # Get total count
            count_query = f"SELECT COUNT(*) FROM alerts a{where_clause}"
            cursor.execute(count_query, params)
            total_count = cursor.fetchone()[0]
            
            print(f"📊 Total count with filters: {total_count}")
            
            if total_count == 0:
                conn.close()
                return {
                    'alerts': [],
                    'pagination': {
                        'page': 1, 'per_page': per_page, 'total_results': 0,
                        'total_pages': 0, 'has_prev': False, 'has_next': False,
                        'start_index': 0, 'end_index': 0
                    }
                }
            
            # Calculate pagination
            total_pages = (total_count + per_page - 1) // per_page
            if page < 1:
                page = 1
            elif page > total_pages:
                page = total_pages
            
            offset = (page - 1) * per_page
            
            # Get paginated results
            paginated_query = f"{base_query}{where_clause} ORDER BY a.timestamp DESC LIMIT ? OFFSET ?"
            cursor.execute(paginated_query, params + [per_page, offset])
            
            alerts = []
            for row in cursor.fetchall():
                # Parse packet_data if it exists
                packet_data = None
                if row[8]:  # packet_data is at index 8
                    try:
                        packet_data = json.loads(row[8])
                    except:
                        packet_data = None
                
                alert = {
                    'id': row[0],
                    'detection_id': row[1],
                    'alert_type': row[2],
                    'severity': row[3],
                    'message': row[4],
                    'resolved': bool(row[5]),  # This is your "read" status
                    'timestamp': row[6],
                    'user_id': row[7],
                    'packet_data': packet_data,
                    'prediction': row[9],
                    'confidence': float(row[10]) if row[10] else 0.0,
                    'ssid': packet_data.get('bssid', 'Unknown') if packet_data else 'Unknown',
                    'rssi': packet_data.get('signal_strength', 'N/A') if packet_data else 'N/A',
                    'source': 'detection_system'
                }
                alerts.append(alert)
            
            conn.close()
            
            print(f"   → Returned {len(alerts)} alerts")
            
            pagination = {
                'page': page,
                'per_page': per_page,
                'total_results': total_count,
                'total_pages': total_pages,
                'has_prev': page > 1,
                'has_next': page < total_pages,
                'start_index': offset + 1,
                'end_index': min(offset + per_page, total_count)
            }
            
            return {
                'alerts': alerts,
                'pagination': pagination
            }
            
        except Exception as e:
            print(f"❌ Error getting paginated alerts: {e}")
            import traceback
            traceback.print_exc()
            
            return {
                'alerts': [],
                'pagination': {
                    'page': 1, 'per_page': per_page, 'total_results': 0,
                    'total_pages': 0, 'has_prev': False, 'has_next': False,
                    'start_index': 0, 'end_index': 0
                },
                'error': str(e)
            }

    def bulk_mark_alerts_resolved(self, alert_ids):
        """Mark multiple alerts as resolved with PH timezone"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            from datetime import datetime, timezone, timedelta
            PH_TIMEZONE = timezone(timedelta(hours=8))
            timestamp = datetime.now(PH_TIMEZONE).isoformat()
            
            cursor.execute("PRAGMA table_info(alerts)")
            columns = [column[1] for column in cursor.fetchall()]
            
            placeholders = ','.join(['?'] * len(alert_ids))
            
            if 'is_read' in columns:
                cursor.execute(f'''
                    UPDATE alerts 
                    SET resolved = 1, is_read = 1, read_at = ?
                    WHERE id IN ({placeholders})
                ''', [timestamp] + alert_ids)
            else:
                # Fallback for old schema
                cursor.execute(f'''
                    UPDATE alerts 
                    SET resolved = 1
                    WHERE id IN ({placeholders})
                ''', alert_ids)
            
            affected = cursor.rowcount
            conn.commit()
            conn.close()
            
            return affected
            
        except Exception as e:
            print(f"Error bulk marking alerts: {e}")
            return 0

    def delete_alert(self, alert_id):
        """Delete an alert"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            cursor.execute('DELETE FROM alerts WHERE id = ?', (alert_id,))
            
            success = cursor.rowcount > 0
            conn.commit()
            conn.close()
            
            return success
            
        except Exception as e:
            print(f"Error deleting alert: {e}")
            return False
    
    def create_user_activity_table(self):
        """Create user activity logging table"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS user_activity (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                activity_type TEXT NOT NULL,
                description TEXT,
                ip_address TEXT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        ''')
        
        conn.commit()
        conn.close()

    def add_user_id_to_detections(self):
        """Add user_id column to detections table"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        try:
            cursor.execute("PRAGMA table_info(detections)")
            columns = [row[1] for row in cursor.fetchall()]
            
            if 'user_id' not in columns:
                cursor.execute('ALTER TABLE detections ADD COLUMN user_id INTEGER')
                cursor.execute('CREATE INDEX idx_detections_user_id ON detections(user_id)')
                conn.commit()
                print("✅ Added user_id column to detections table")
        except Exception as e:
            print(f"Error adding user_id column: {e}")
        finally:
            conn.close()

    def add_user_id_columns(self):
        """Safely add user_id columns to existing tables"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        try:
            # Check and add user_id to detections
            cursor.execute("PRAGMA table_info(detections)")
            columns = [row[1] for row in cursor.fetchall()]
            
            if 'user_id' not in columns:
                cursor.execute('ALTER TABLE detections ADD COLUMN user_id INTEGER')
                print("✅ Added user_id to detections table")
            
            # Check and add upload_batch_id if not exists (backward compatibility)
            if 'upload_batch_id' not in columns:
                cursor.execute('ALTER TABLE detections ADD COLUMN upload_batch_id TEXT')
                print("✅ Added upload_batch_id to detections table")
            
            conn.commit()
        except Exception as e:
            print(f"Error adding columns: {e}")
            conn.rollback()
        finally:
            conn.close()

    def log_user_activity(self, user_id, activity_type, description, ip_address=None):
        """Log user activity with PH timezone"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            # ✅ Create PH timezone timestamp
            from datetime import datetime, timezone, timedelta
            PH_TIMEZONE = timezone(timedelta(hours=8))
            timestamp = datetime.now(PH_TIMEZONE).isoformat()
            
            cursor.execute('''
                INSERT INTO user_activity (user_id, activity_type, description, ip_address, timestamp)
                VALUES (?, ?, ?, ?, ?)
            ''', (user_id, activity_type, description, ip_address, timestamp))
            
            conn.commit()
            conn.close()
        except Exception as e:
            print(f"Error logging user activity: {e}")


    def get_user_activity(self, user_id, limit=100):
        """Get user's activity logs"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT ua.*, u.username
                FROM user_activity ua
                JOIN users u ON ua.user_id = u.id
                WHERE ua.user_id = ?
                ORDER BY ua.timestamp DESC
                LIMIT ?
            ''', (user_id, limit))
            
            activities = [dict(row) for row in cursor.fetchall()]
            conn.close()
            
            return activities
        except Exception as e:
            print(f"Error getting user activity: {e}")
            return []

    def get_all_users(self):
        """Get all users (admin only)"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT id, username, email, role, is_active, created_at, last_login,
                    (SELECT COUNT(*) FROM detections WHERE user_id = users.id) as upload_count
                FROM users
                ORDER BY created_at DESC
            ''')
            
            users = [dict(row) for row in cursor.fetchall()]
            conn.close()
            
            return users
        except Exception as e:
            print(f"Error getting users: {e}")
            return []

    def delete_user(self, user_id):
        """Hard delete a user and all their related data (admin only)"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            # Delete user's sessions first (foreign key constraint)
            cursor.execute('DELETE FROM user_sessions WHERE user_id = ?', (user_id,))
            
            # Delete user's activity logs
            cursor.execute('DELETE FROM user_activity WHERE user_id = ?', (user_id,))
            
            # Optional: Delete user's detections (or keep for audit trail)
            # delete user's detection records
            cursor.execute('DELETE FROM detections WHERE user_id = ?', (user_id,))
            
            # Optional: Delete user's alerts (or keep for audit trail)
            # delete user's alerts
            cursor.execute('DELETE FROM alerts WHERE user_id = ?', (user_id,))
            
            # Finally, delete the user
            cursor.execute('DELETE FROM users WHERE id = ?', (user_id,))
            
            success = cursor.rowcount > 0
            conn.commit()
            return success
        except Exception as e:
            print(f"Error deleting user: {e}")
            conn.rollback()
            return False
        finally:
            conn.close()

    def get_user_stats(self, user_id):
        """Get statistics for a specific user"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT 
                    COUNT(*) as total_scanned,
                    SUM(CASE WHEN prediction = 1 THEN 1 ELSE 0 END) as rogue_detected,
                    SUM(CASE WHEN prediction = 0 THEN 1 ELSE 0 END) as legitimate_aps
                FROM detections
                WHERE user_id = ?
            ''', (user_id,))
            
            result = cursor.fetchone()
            conn.close()
            
            if result:
                stats = dict(result)
                # Ensure values are not None
                stats['total_scanned'] = stats['total_scanned'] or 0
                stats['rogue_detected'] = stats['rogue_detected'] or 0
                stats['legitimate_aps'] = stats['legitimate_aps'] or 0
                stats['last_updated'] = datetime.now().isoformat()
                return stats
                
            return {
                'total_scanned': 0, 
                'rogue_detected': 0, 
                'legitimate_aps': 0,
                'last_updated': datetime.now().isoformat()
            }
        except Exception as e:
            print(f"Error getting user stats: {e}")
            return {
                'total_scanned': 0, 
                'rogue_detected': 0, 
                'legitimate_aps': 0,
                'last_updated': datetime.now().isoformat()
            }
        
    def add_alert_tracking_columns(self):
        """Add user_id and is_read columns to alerts table"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            # Check if columns exist
            cursor.execute("PRAGMA table_info(alerts)")
            columns = [column[1] for column in cursor.fetchall()]
            
            # Add user_id column if it doesn't exist
            if 'user_id' not in columns:
                print("Adding user_id column to alerts table...")
                cursor.execute('''
                    ALTER TABLE alerts 
                    ADD COLUMN user_id INTEGER REFERENCES users(id)
                ''')
                print("✅ user_id column added")
            
            # Add is_read column if it doesn't exist
            if 'is_read' not in columns:
                print("Adding is_read column to alerts table...")
                cursor.execute('''
                    ALTER TABLE alerts 
                    ADD COLUMN is_read INTEGER DEFAULT 0
                ''')
                print("✅ is_read column added")
            
            # Add read_at column if it doesn't exist
            if 'read_at' not in columns:
                print("Adding read_at column to alerts table...")
                cursor.execute('''
                    ALTER TABLE alerts 
                    ADD COLUMN read_at TEXT
                ''')
                print("✅ read_at column added")
            
            conn.commit()
            conn.close()
            print("✅ Alert tracking columns updated successfully")
            return True
            
        except Exception as e:
            print(f"❌ Error adding alert tracking columns: {e}")
            return False
        
    def get_unread_alerts_count(self, user_id):
        """Get count of unread alerts for specific user"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            # Check if required columns exist
            cursor.execute("PRAGMA table_info(alerts)")
            columns = [column[1] for column in cursor.fetchall()]
            
            if 'user_id' not in columns or 'is_read' not in columns:
                # Columns don't exist yet, return 0
                conn.close()
                return {'count': 0, 'has_high': False}
            
            cursor.execute('''
                SELECT COUNT(*) as count,
                    MAX(CASE WHEN severity = 'high' THEN 1 ELSE 0 END) as has_high
                FROM alerts 
                WHERE user_id = ? 
                AND is_read = 0 
                AND resolved = 0
            ''', (user_id,))
            
            result = cursor.fetchone()
            conn.close()
            
            return {
                'count': result['count'] if result else 0,
                'has_high': bool(result['has_high']) if result else False
            }
            
        except Exception as e:
            print(f"Error getting unread count: {e}")
            return {'count': 0, 'has_high': False}

    def mark_all_alerts_read(self, user_id):
        """Mark all alerts as read for a user with PH timezone"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            cursor.execute("PRAGMA table_info(alerts)")
            columns = [column[1] for column in cursor.fetchall()]
            
            if 'user_id' not in columns or 'is_read' not in columns:
                conn.close()
                return 0
            
            from datetime import datetime, timezone, timedelta
            PH_TIMEZONE = timezone(timedelta(hours=8))
            timestamp = datetime.now(PH_TIMEZONE).isoformat()
            
            cursor.execute('''
                UPDATE alerts 
                SET is_read = 1, read_at = ?
                WHERE user_id = ? AND is_read = 0
            ''', (timestamp, user_id))
            
            count = cursor.rowcount
            conn.commit()
            conn.close()
            
            return count
            
        except Exception as e:
            print(f"Error marking alerts read: {e}")
            return 0

    def mark_single_alert_read(self, alert_id, user_id):
        """Mark a single alert as read"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            # Check if columns exist
            cursor.execute("PRAGMA table_info(alerts)")
            columns = [column[1] for column in cursor.fetchall()]
            
            if 'is_read' not in columns:
                conn.close()
                return False
            
            cursor.execute('''
                UPDATE alerts 
                SET is_read = 1, read_at = ?
                WHERE id = ? AND user_id = ? AND is_read = 0
            ''', (datetime.now().isoformat(), alert_id, user_id))
            
            success = cursor.rowcount > 0
            conn.commit()
            conn.close()
            
            return success
            
        except Exception as e:
            print(f"Error marking alert read: {e}")
            return False
        
    def add_detection_details_columns(self):
        """Add packet_data and explanation JSON columns to detections table"""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            
            # Check existing columns
            cursor.execute("PRAGMA table_info(detections)")
            columns = [row[1] for row in cursor.fetchall()]
            
            if 'packet_data' not in columns:
                print("Adding packet_data column to detections table...")
                cursor.execute('ALTER TABLE detections ADD COLUMN packet_data TEXT')
                print("✅ packet_data column added")
            
            if 'explanation' not in columns:
                print("Adding explanation column to detections table...")
                cursor.execute('ALTER TABLE detections ADD COLUMN explanation TEXT')
                print("✅ explanation column added")
            
            if 'prediction_label' not in columns:
                print("Adding prediction_label column to detections table...")
                cursor.execute('ALTER TABLE detections ADD COLUMN prediction_label TEXT')
                print("✅ prediction_label column added")
            
            if 'prediction_class' not in columns:
                print("Adding prediction_class column to detections table...")
                cursor.execute('ALTER TABLE detections ADD COLUMN prediction_class TEXT')
                print("✅ prediction_class column added")
            
            if 'risk_level' not in columns:
                print("Adding risk_level column to detections table...")
                cursor.execute('ALTER TABLE detections ADD COLUMN risk_level TEXT')
                print("✅ risk_level column added")
            
            if 'record_index' not in columns:
                print("Adding record_index column to detections table...")
                cursor.execute('ALTER TABLE detections ADD COLUMN record_index INTEGER')
                print("✅ record_index column added")
            
            conn.commit()
            conn.close()
            print("✅ All detection detail columns added successfully")
            
        except Exception as e:
            print(f"Error adding detection detail columns: {e}")
            import traceback
            traceback.print_exc()
            
    #Password reset functions
    def request_password_reset(self, email):
        """Check if email exists and return user info for password reset"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('SELECT id, username, email FROM users WHERE email = ?', (email,))
        user = cursor.fetchone()
        conn.close()
        
        if user:
            return {
                'success': True,
                'user_id': user['id'],
                'username': user['username'],
                'email': user['email']
            }
        else:
            return {
                'success': False,
                'message': 'No account found with this email address'
            }

    def reset_password(self, user_id, new_password):
        """Reset user password"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        try:
            password_hash = generate_password_hash(new_password)
            
            cursor.execute('''
                UPDATE users 
                SET password_hash = ?, failed_login_attempts = 0, locked_until = NULL
                WHERE id = ?
            ''', (password_hash, user_id))
            
            conn.commit()
            conn.close()
            
            return {
                'success': True,
                'message': 'Password reset successfully'
            }
            
        except Exception as e:
            conn.close()
            return {
                'success': False,
                'message': f'Password reset failed: {str(e)}'
            }