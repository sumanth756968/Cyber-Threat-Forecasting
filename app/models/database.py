import sqlite3
import os
from datetime import datetime
from werkzeug.security import generate_password_hash, check_password_hash

DB_PATH = os.path.join(os.path.dirname(__file__), '../../instance/cybersecurity.db')

def get_db_connection():
    """Get database connection"""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    """Initialize database with tables"""
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Users table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            full_name TEXT NOT NULL,
            organization TEXT,
            role TEXT DEFAULT 'user',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # Models table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS models (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            algorithm TEXT NOT NULL,
            accuracy REAL,
            precision REAL,
            recall REAL,
            f1_score REAL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            trained_by INTEGER,
            model_path TEXT,
            FOREIGN KEY(trained_by) REFERENCES users(id)
        )
    ''')
    
    # Performance Reports table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS performance_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            model_id INTEGER,
            true_positives INTEGER,
            true_negatives INTEGER,
            false_positives INTEGER,
            false_negatives INTEGER,
            accuracy REAL,
            precision REAL,
            recall REAL,
            f1_score REAL,
            auc_score REAL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(model_id) REFERENCES models(id)
        )
    ''')
    
    # Training Logs table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS training_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            model_id INTEGER,
            epoch INTEGER,
            loss REAL,
            accuracy REAL,
            status TEXT,
            message TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(model_id) REFERENCES models(id)
        )
    ''')
    
    # Predictions table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS predictions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            model_id INTEGER,
            user_id INTEGER,
            input_data TEXT,
            prediction REAL,
            confidence REAL,
            threat_level TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(model_id) REFERENCES models(id),
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    ''')
    
    # Dataset Info table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS dataset_info (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT,
            total_rows INTEGER,
            total_columns INTEGER,
            columns_info TEXT,
            upload_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            uploaded_by INTEGER,
            FOREIGN KEY(uploaded_by) REFERENCES users(id)
        )
    ''')
    
    conn.commit()
    conn.close()

# User functions
def create_user(username, email, password, full_name, organization, role='user'):
    """Create a new user"""
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        hashed_password = generate_password_hash(password)
        cursor.execute('''
            INSERT INTO users (username, email, password, full_name, organization, role)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (username, email, hashed_password, full_name, organization, role))
        conn.commit()
        return True, "User created successfully"
    except sqlite3.IntegrityError as e:
        return False, f"Error: {str(e)}"
    finally:
        conn.close()

def authenticate_user(username, password):
    """Authenticate user"""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM users WHERE username = ?', (username,))
    user = cursor.fetchone()
    conn.close()
    
    if user and check_password_hash(user['password'], password):
        return user
    return None

def get_user(user_id):
    """Get user by ID"""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))
    user = cursor.fetchone()
    conn.close()
    return user

def get_user_by_username(username):
    """Get user by username"""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM users WHERE username = ?', (username,))
    user = cursor.fetchone()
    conn.close()
    return user

# Model functions
def save_model_info(name, algorithm, accuracy, precision, recall, f1_score, trained_by, model_path):
    """Save model information"""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO models (name, algorithm, accuracy, precision, recall, f1_score, trained_by, model_path)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ''', (name, algorithm, accuracy, precision, recall, f1_score, trained_by, model_path))
    conn.commit()
    model_id = cursor.lastrowid
    conn.close()
    return model_id

def get_all_models():
    """Get all trained models"""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        SELECT m.*, u.username as trained_by_name 
        FROM models m 
        LEFT JOIN users u ON m.trained_by = u.id 
        ORDER BY m.created_at DESC
    ''')
    models = cursor.fetchall()
    conn.close()
    return models

def get_model(model_id):
    """Get specific model"""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM models WHERE id = ?', (model_id,))
    model = cursor.fetchone()
    conn.close()
    return model

# Performance functions
def save_performance_report(model_id, tp, tn, fp, fn, accuracy, precision, recall, f1, auc):
    """Save performance report"""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO performance_reports (model_id, true_positives, true_negatives, false_positives, false_negatives, accuracy, precision, recall, f1_score, auc_score)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (model_id, tp, tn, fp, fn, accuracy, precision, recall, f1, auc))
    conn.commit()
    report_id = cursor.lastrowid
    conn.close()
    return report_id

def get_performance_report(model_id):
    """Get performance report for model"""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM performance_reports WHERE model_id = ? ORDER BY created_at DESC LIMIT 1', (model_id,))
    report = cursor.fetchone()
    conn.close()
    return report

# Training logs functions
def add_training_log(model_id, epoch, loss, accuracy, status, message):
    """Add training log entry"""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO training_logs (model_id, epoch, loss, accuracy, status, message)
        VALUES (?, ?, ?, ?, ?, ?)
    ''', (model_id, epoch, loss, accuracy, status, message))
    conn.commit()
    conn.close()

def get_training_logs(model_id):
    """Get training logs for model"""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM training_logs WHERE model_id = ? ORDER BY epoch', (model_id,))
    logs = cursor.fetchall()
    conn.close()
    return logs

# Predictions functions
def save_prediction(model_id, user_id, input_data, prediction, confidence, threat_level):
    """Save prediction result"""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO predictions (model_id, user_id, input_data, prediction, confidence, threat_level)
        VALUES (?, ?, ?, ?, ?, ?)
    ''', (model_id, user_id, input_data, prediction, confidence, threat_level))
    conn.commit()
    prediction_id = cursor.lastrowid
    conn.close()
    return prediction_id

def get_user_predictions(user_id):
    """Get predictions by user"""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        SELECT * FROM predictions 
        WHERE user_id = ? 
        ORDER BY created_at DESC
    ''', (user_id,))
    predictions = cursor.fetchall()
    conn.close()
    return predictions

def get_all_predictions():
    """Get all predictions"""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        SELECT p.*, u.username, m.name as model_name
        FROM predictions p
        LEFT JOIN users u ON p.user_id = u.id
        LEFT JOIN models m ON p.model_id = m.id
        ORDER BY p.created_at DESC
    ''')
    predictions = cursor.fetchall()
    conn.close()
    return predictions

# Dataset functions
def save_dataset_info(filename, total_rows, total_columns, columns_info, uploaded_by):
    """Save dataset information"""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO dataset_info (filename, total_rows, total_columns, columns_info, uploaded_by)
        VALUES (?, ?, ?, ?, ?)
    ''', (filename, total_rows, total_columns, columns_info, uploaded_by))
    conn.commit()
    conn.close()

def get_dataset_info():
    """Get latest dataset info"""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        SELECT * FROM dataset_info 
        ORDER BY upload_date DESC 
        LIMIT 1
    ''')
    info = cursor.fetchone()
    conn.close()
    return info

# Initialize database
if __name__ == "__main__":
    init_db()
    print("Database initialized successfully!")
