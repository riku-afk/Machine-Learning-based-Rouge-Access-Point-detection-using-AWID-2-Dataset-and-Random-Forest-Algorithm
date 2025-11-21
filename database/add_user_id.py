import sqlite3
from datetime import datetime

# Connect to database
conn = sqlite3.connect('database/rogue_ap.db')
cursor = conn.cursor()

try:
    # Check current structure
    cursor.execute("PRAGMA table_info(detections)")
    columns = [row[1] for row in cursor.fetchall()]
    print("Current columns:", columns)
    
    # Add user_id if missing
    if 'user_id' not in columns:
        cursor.execute('ALTER TABLE detections ADD COLUMN user_id INTEGER')
        print("✅ Added user_id column to detections")
    else:
        print("✓ user_id column already exists")
    
    # Verify user_activity table exists
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS user_activity (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            activity_type TEXT NOT NULL,
            description TEXT,
            ip_address TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)
    print("✅ user_activity table verified")
    
    conn.commit()
    print("✅ Database updated successfully")
    
except Exception as e:
    print(f"❌ Error: {e}")
    conn.rollback()
finally:
    conn.close()