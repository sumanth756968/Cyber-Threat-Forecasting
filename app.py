from flask import Flask, render_template, request, session, redirect, url_for, jsonify
from functools import wraps
import os
import csv
from datetime import datetime
from werkzeug.utils import secure_filename
from app.genai.threat_forecaster import forecast_future_attack


from app.models.database import (
    init_db, create_user, authenticate_user, get_user, get_user_by_username,
    save_model_info, get_all_models, get_model, save_performance_report,
    get_performance_report, get_training_logs, save_prediction, get_user_predictions,
    get_all_predictions, save_dataset_info, get_dataset_info, get_db_connection
)
from app.models.ml_trainer import CybersecurityMLTrainer, determine_threat_level
from sklearn.model_selection import train_test_split

app = Flask(__name__, 
            template_folder=os.path.join(os.path.dirname(__file__), 'app/templates'),
            static_folder=os.path.join(os.path.dirname(__file__), 'app/static'))
app.secret_key = 'cybersecurity-secret-key-2026'
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max file size

# Create upload folder if it doesn't exist
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# Initialize database
init_db()

# ======================== Template Filters & Helpers ========================
@app.template_filter('selectattr')
def selectattr_filter(seq, attr, value=None):
    """Filter sequence by attribute"""
    if value is None:
        return [item for item in seq if getattr(item, attr, None)]
    return [item for item in seq if getattr(item, attr, None) == value]

def getThreatBadge(threat_level):
    """Return HTML badge for threat level"""
    badge_classes = {
        'CRITICAL': 'threat-critical',
        'HIGH': 'threat-high',
        'MEDIUM': 'threat-medium',
        'LOW': 'threat-low',
        'SAFE': 'threat-safe'
    }
    badge_class = badge_classes.get(threat_level, 'threat-low')
    return f'<span class="badge {badge_class}">{threat_level}</span>'

def getThreatClass(threat_level):
    """Return CSS class for threat level row"""
    return {
        'CRITICAL': 'threat-critical',
        'HIGH': 'threat-high',
        'MEDIUM': 'threat-medium',
        'LOW': 'threat-low',
        'SAFE': 'threat-safe'
    }.get(threat_level, 'threat-low')

# Add to template context
@app.context_processor
def inject_helpers():
    return dict(
        getThreatBadge=getThreatBadge,
        getThreatClass=getThreatClass
    )

# ======================== Authentication Helpers ========================
def login_required(role=None):
    """Decorator to check if user is logged in"""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if 'user_id' not in session:
                return redirect(url_for('login'))
            
            if role:
                user = get_user(session['user_id'])
                if user['role'] != role:
                    return redirect(url_for('unauthorized'))
            
            return f(*args, **kwargs)
        return decorated_function
    return decorator

# ======================== Public Routes ========================
@app.route('/setup', methods=['GET', 'POST'])
def setup():
    """Setup - Create first admin account"""
    # Check if any users exist
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT COUNT(*) as count FROM users')
    user_count = cursor.fetchone()['count']
    conn.close()
    
    if user_count > 0:
        return redirect(url_for('login'))
    
    if request.method == 'POST':
        username = request.form.get('username', 'admin')
        email = request.form.get('email', 'admin@cybersecurity.com')
        password = request.form.get('password', 'admin123')
        
        success, message = create_user(username, email, password, 'Administrator', 'Cybersecurity Team', 'admin')
        
        if success:
            return redirect(url_for('login'))
        else:
            return render_template('setup.html', error=message)
    
    return render_template('setup.html')

@app.route('/')
def index():
    """Home page - Landing page with menu"""
    if 'user_id' in session:
        user = get_user(session['user_id'])
        if user['role'] == 'admin':
            return redirect(url_for('admin_dashboard'))
        else:
            return redirect(url_for('user_dashboard'))
    return render_template('home.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    """User registration"""
    if request.method == 'POST':
        data = request.form
        username = data.get('username')
        email = data.get('email')
        password = data.get('password')
        confirm_password = data.get('confirm_password')
        full_name = data.get('full_name')
        organization = data.get('organization')
        
        # Validation
        if not all([username, email, password, full_name]):
            return render_template('register.html', error='All fields are required')
        
        if password != confirm_password:
            return render_template('register.html', error='Passwords do not match')
        
        if len(password) < 6:
            return render_template('register.html', error='Password must be at least 6 characters')
        
        # Create user
        success, message = create_user(username, email, password, full_name, organization)
        
        if success:
            return redirect(url_for('login'))
        else:
            return render_template('register.html', error=message)
    
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    """User login"""
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        user = authenticate_user(username, password)
        
        if user:
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['role'] = user['role']
            session['full_name'] = user['full_name']
            
            if user['role'] == 'admin':
                return redirect(url_for('admin_dashboard'))
            else:
                return redirect(url_for('user_dashboard'))
        else:
            return render_template('login.html', error='Invalid username or password')
    
    return render_template('login.html')

@app.route('/logout')
def logout():
    """User logout"""
    session.clear()
    return redirect(url_for('login'))

@app.route('/unauthorized')
def unauthorized():
    """Unauthorized access"""
    return render_template('unauthorized.html'), 403

# ======================== Admin Routes ========================
@app.route('/admin/dashboard')
@login_required('admin')
def admin_dashboard():
    """Admin dashboard"""
    models = get_all_models()
    predictions = get_all_predictions()
    dataset_info = get_dataset_info()
    
    return render_template('admin/dashboard.html', 
                         models=models, 
                         predictions=predictions, 
                         dataset_info=dataset_info)

@app.route('/admin/dataset', methods=['GET', 'POST'])
@login_required('admin')
def admin_dataset():
    """View and manage dataset"""
    dataset_info = get_dataset_info()
    
    if request.method == 'POST':
        file = request.files.get('file')
        if file and file.filename.endswith('.csv'):
            filename = secure_filename(file.filename)
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
            file.save(filepath)
            
            # Parse CSV to get info
            try:
                df = __import__('pandas').read_csv(filepath)
                save_dataset_info(
                    filename,
                    len(df),
                    len(df.columns),
                    ','.join(df.columns.tolist()),
                    session['user_id']
                )
                dataset_info = get_dataset_info()
                message = 'Dataset uploaded successfully'
            except Exception as e:
                message = f'Error processing dataset: {str(e)}'
        else:
            message = 'Please upload a valid CSV file'
    else:
        message = None
    
    return render_template('admin/dataset.html', dataset_info=dataset_info, message=message)

@app.route('/admin/training', methods=['GET', 'POST'])
@login_required('admin')
def admin_training():
    """Model training"""
    if request.method == 'POST':
        algorithm = request.form.get('algorithm')
        model_name = request.form.get('model_name')
        dataset_file = request.form.get('dataset_file', 'Dataset.csv')
        target_column = request.form.get('target_column', 'Label')
        
        try:
            # Check if dataset exists
            dataset_path = f"Dataset/{dataset_file}" if os.path.exists(f"Dataset/{dataset_file}") else dataset_file
            
            if not os.path.exists(dataset_path):
                return jsonify({'success': False, 'message': 'Dataset file not found'})
            
            # Create temporary model record with initial info
            import uuid
            temp_model_id = uuid.uuid4().hex[:8]
            
            # Train model with temporary ID
            trainer = CybersecurityMLTrainer(temp_model_id)
            X, y, n_features, n_classes = trainer.load_and_preprocess_data(dataset_path, target_column)
            
            # Split data
            X_train, X_test, y_train, y_test = train_test_split(
                X, y, test_size=0.2, random_state=42
            )
            
            # Train based on algorithm
            if algorithm == 'random_forest':
                metrics = trainer.train_random_forest(X_train, y_train, X_test, y_test)
            elif algorithm == 'svm':
                metrics = trainer.train_svm(X_train, y_train, X_test, y_test)
            elif algorithm == 'gradient_boosting':
                metrics = trainer.train_gradient_boosting(X_train, y_train, X_test, y_test)
            else:
                return jsonify({'success': False, 'message': 'Invalid algorithm'})
            
            # Save model info to database (this creates the database record with real ID)
            model_path = trainer.save_model(model_name, algorithm)
            model_db_id = save_model_info(
                model_name,
                algorithm,
                metrics['accuracy'],
                metrics['precision'],
                metrics['recall'],
                metrics['f1_score'],
                session['user_id'],
                model_path
            )
            
            # Save performance report
            save_performance_report(
                model_db_id,
                metrics['tp'],
                metrics['tn'],
                metrics['fp'],
                metrics['fn'],
                metrics['accuracy'],
                metrics['precision'],
                metrics['recall'],
                metrics['f1_score'],
                metrics['auc_score']
            )
            
            return jsonify({
                'success': True,
                'message': 'Model trained successfully',
                'model_id': model_db_id,
                'metrics': metrics
            })
        
        except Exception as e:
            return jsonify({'success': False, 'message': str(e)})
    
    return render_template('admin/training.html')

@app.route('/admin/predictions')
@login_required('admin')
def admin_predictions():
    """View predictions"""
    predictions = get_all_predictions()
    return render_template('admin/predictions.html', predictions=predictions)

@app.route('/admin/performance/<int:model_id>')
@login_required('admin')
def admin_performance(model_id):
    """View performance report"""
    model = get_model(model_id)
    report = get_performance_report(model_id)
    logs = get_training_logs(model_id)
    
    return render_template('admin/performance.html', 
                         model=model, 
                         report=report, 
                         logs=logs)

@app.route('/admin/logs')
@login_required('admin')
def admin_logs():
    """View training logs"""
    models = get_all_models()
    return render_template('admin/logs.html', models=models)

@app.route('/api/admin/logs/<int:model_id>')
@login_required('admin')
def api_model_logs(model_id):
    """Get logs for specific model"""
    logs = get_training_logs(model_id)
    return jsonify([dict(log) for log in logs])

# ======================== User Routes ========================
@app.route('/user/dashboard')
@login_required('user')
def user_dashboard():
    """User dashboard"""
    user = get_user(session['user_id'])
    models = get_all_models()
    predictions = get_user_predictions(session['user_id'])
    
    return render_template('user/dashboard.html', 
                         user=user, 
                         models=models, 
                         predictions=predictions)

@app.route('/user/profile')
@login_required('user')
def user_profile():
    """View user profile"""
    user = get_user(session['user_id'])
    return render_template('user/profile.html', user=user)

@app.route('/user/predict', methods=['GET', 'POST'])
@login_required('user')
def user_predict():
    """Make predictions on data"""
    models = get_all_models()
    
    if request.method == 'POST':
        model_id = request.form.get('model_id')
        
        try:
            model = get_model(model_id)
            if not model:
                return jsonify({'success': False, 'message': 'Model not found'})
            
            # Load model
            trainer = CybersecurityMLTrainer()
            model_data = trainer.load_model(model['model_path'])
            trainer.model = model_data['model']
            trainer.scaler = model_data['scaler']
            trainer.label_encoders = model_data['label_encoders']
            trainer.feature_columns = model_data['feature_columns']
            trainer.target_column = model_data['target_column']
            
            # Get input data from form
            input_data = {}
            for col in trainer.feature_columns:
                value = request.form.get(col)
                if value:
                    try:
                        input_data[col] = float(value)
                    except:
                        input_data[col] = value
            
            # Make prediction
            result = trainer.predict(input_data)
            
            # Determine threat level
            threat_level = determine_threat_level(result['confidence'], result['prediction'])
            # 🔮 STEP-5 — Generate Future Forecast
            future_forecast = forecast_future_attack(result['prediction'],result['confidence'],
             input_data
)
            
            # Save prediction
            pred_id = save_prediction(
                model_id,
                session['user_id'],
                str(input_data),
                result['prediction'],
                result['confidence'],
                threat_level
            )
            return jsonify ({
                'success': True,
                'prediction_id': pred_id,
                'prediction': result['prediction'],
                'confidence': result['confidence'],
                'threat_level': threat_level,
                'future_forecast': future_forecast
            })
           
        
            
        
        except Exception as e:
            return jsonify({'success': False, 'message': str(e)})
    
    return render_template('user/predict.html', models=models)

@app.route('/user/results')
@login_required('user')
def user_results():
    """View prediction results"""
    predictions = get_user_predictions(session['user_id'])
    return render_template('user/results.html', predictions=predictions)

@app.route('/api/user/predictions')
@login_required('user')
def api_user_predictions():
    """Get user predictions as JSON"""
    predictions = get_user_predictions(session['user_id'])
    return jsonify([dict(p) for p in predictions])

@app.route('/api/model/features/<int:model_id>')
@login_required('user')
def api_model_features(model_id):
    """Get feature columns for a model"""
    try:
        model = get_model(model_id)
        if not model:
            return jsonify({'success': False, 'message': 'Model not found'}), 404
        
        # Load model to get feature columns
        trainer = CybersecurityMLTrainer()
        model_data = trainer.load_model(model['model_path'])
        
        return jsonify({
            'success': True,
            'features': model_data['feature_columns'],
            'target': model_data['target_column']
        })
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

# ======================== Error Handlers ========================
@app.errorhandler(404)
def not_found(error):
    return render_template('404.html'), 404

@app.errorhandler(500)
def internal_error(error):
    return render_template('500.html'), 500

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
