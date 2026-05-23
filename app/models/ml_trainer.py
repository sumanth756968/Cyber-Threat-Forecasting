import pandas as pd
import numpy as np
import pickle
import os
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.svm import SVC
from sklearn.metrics import (accuracy_score, precision_score, recall_score, 
                             f1_score, roc_auc_score, confusion_matrix, classification_report)
from .database import add_training_log, save_performance_report
import warnings
warnings.filterwarnings('ignore')

MODEL_SAVE_PATH = os.path.join(os.path.dirname(__file__), '../../instance/models')
os.makedirs(MODEL_SAVE_PATH, exist_ok=True)

class CybersecurityMLTrainer:
    """Machine Learning trainer for cybersecurity threat detection"""
    
    def __init__(self, model_id=None):
        self.model_id = model_id
        self.model = None
        self.scaler = StandardScaler()
        self.label_encoders = {}
        self.feature_columns = None
        self.target_column = None
        
    def load_and_preprocess_data(self, csv_path, target_column='Label'):
        """Load and preprocess data"""
        try:
            df = pd.read_csv(csv_path)
            
            # Store target column name
            self.target_column = target_column
            
            # Handle missing values
            df = df.fillna(df.mean(numeric_only=True))
            
            # Encode categorical variables
            categorical_cols = df.select_dtypes(include=['object']).columns
            for col in categorical_cols:
                if col != target_column:
                    le = LabelEncoder()
                    df[col] = le.fit_transform(df[col].astype(str))
                    self.label_encoders[col] = le
            
            # Encode target variable if categorical
            if target_column in categorical_cols or df[target_column].dtype == 'object':
                le = LabelEncoder()
                df[target_column] = le.fit_transform(df[target_column].astype(str))
                self.label_encoders[target_column] = le
            
            # Separate features and target
            X = df.drop(columns=[target_column])
            y = df[target_column]
            
            # Store feature columns
            self.feature_columns = X.columns.tolist()
            
            # Scale features
            X = self.scaler.fit_transform(X)
            
            return X, y, X.shape[1], len(set(y))
        except Exception as e:
            if self.model_id:
                add_training_log(self.model_id, 0, 0, 0, 'failed', f'Data preprocessing failed: {str(e)}')
            raise e
    
    def train_random_forest(self, X_train, y_train, X_test, y_test):
        """Train Random Forest model"""
        try:
            if self.model_id:
                add_training_log(self.model_id, 1, 0, 0, 'in_progress', 'Starting Random Forest training')
            
            self.model = RandomForestClassifier(
                n_estimators=100,
                max_depth=20,
                random_state=42,
                n_jobs=-1,
                verbose=1
            )
            
            self.model.fit(X_train, y_train)
            
            # Predictions
            y_pred = self.model.predict(X_test)
            y_pred_proba = self.model.predict_proba(X_test)[:, 1]
            
            # Metrics
            metrics = self._calculate_metrics(y_test, y_pred, y_pred_proba)
            
            if self.model_id:
                add_training_log(self.model_id, 100, 0, metrics['accuracy'], 'completed', 'Random Forest training completed')
            
            return metrics
        except Exception as e:
            if self.model_id:
                add_training_log(self.model_id, 0, 0, 0, 'failed', f'Random Forest training failed: {str(e)}')
            raise e
    
    def train_svm(self, X_train, y_train, X_test, y_test):
        """Train Support Vector Machine model"""
        try:
            if self.model_id:
                add_training_log(self.model_id, 1, 0, 0, 'in_progress', 'Starting SVM training')
            
            self.model = SVC(
                kernel='rbf',
                C=1.0,
                gamma='scale',
                probability=True,
                verbose=0
            )
            
            self.model.fit(X_train, y_train)
            
            # Predictions
            y_pred = self.model.predict(X_test)
            y_pred_proba = self.model.predict_proba(X_test)[:, 1]
            
            # Metrics
            metrics = self._calculate_metrics(y_test, y_pred, y_pred_proba)
            
            if self.model_id:
                add_training_log(self.model_id, 100, 0, metrics['accuracy'], 'completed', 'SVM training completed')
            
            return metrics
        except Exception as e:
            if self.model_id:
                add_training_log(self.model_id, 0, 0, 0, 'failed', f'SVM training failed: {str(e)}')
            raise e
    
    def train_gradient_boosting(self, X_train, y_train, X_test, y_test):
        """Train Gradient Boosting model"""
        try:
            if self.model_id:
                add_training_log(self.model_id, 1, 0, 0, 'in_progress', 'Starting Gradient Boosting training')
            
            self.model = GradientBoostingClassifier(
                n_estimators=100,
                learning_rate=0.1,
                max_depth=5,
                random_state=42,
                verbose=0
            )
            
            self.model.fit(X_train, y_train)
            
            # Predictions
            y_pred = self.model.predict(X_test)
            y_pred_proba = self.model.predict_proba(X_test)[:, 1]
            
            # Metrics
            metrics = self._calculate_metrics(y_test, y_pred, y_pred_proba)
            
            if self.model_id:
                add_training_log(self.model_id, 100, 0, metrics['accuracy'], 'completed', 'Gradient Boosting training completed')
            
            return metrics
        except Exception as e:
            if self.model_id:
                add_training_log(self.model_id, 0, 0, 0, 'failed', f'Gradient Boosting training failed: {str(e)}')
            raise e
    
    def _calculate_metrics(self, y_true, y_pred, y_pred_proba):
        """Calculate performance metrics"""
        tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
        
        accuracy = accuracy_score(y_true, y_pred)
        precision = precision_score(y_true, y_pred, zero_division=0)
        recall = recall_score(y_true, y_pred, zero_division=0)
        f1 = f1_score(y_true, y_pred, zero_division=0)
        auc = roc_auc_score(y_true, y_pred_proba)
        
        metrics = {
            'accuracy': round(accuracy * 100, 2),
            'precision': round(precision * 100, 2),
            'recall': round(recall * 100, 2),
            'f1_score': round(f1 * 100, 2),
            'auc_score': round(auc * 100, 2),
            'tp': int(tp),
            'tn': int(tn),
            'fp': int(fp),
            'fn': int(fn),
            'classification_report': classification_report(y_true, y_pred)
        }
        
        return metrics
    
    def save_model(self, model_name, algorithm_name):
        """Save trained model"""
        try:
            model_filename = f"{model_name}_{algorithm_name}_{self.model_id}.pkl"
            model_path = os.path.join(MODEL_SAVE_PATH, model_filename)
            
            model_data = {
                'model': self.model,
                'scaler': self.scaler,
                'label_encoders': self.label_encoders,
                'feature_columns': self.feature_columns,
                'target_column': self.target_column,
                'algorithm': algorithm_name
            }
            
            with open(model_path, 'wb') as f:
                pickle.dump(model_data, f)
            
            return model_path
        except Exception as e:
            raise e
    
    @staticmethod
    def load_model(model_path):
        """Load trained model"""
        try:
            with open(model_path, 'rb') as f:
                model_data = pickle.load(f)
            return model_data
        except Exception as e:
            raise e
    
    def predict(self, input_data):
        """Make prediction on new data"""
        try:
            # Ensure it's a DataFrame with proper columns
            if isinstance(input_data, dict):
                # Create DataFrame from dict and reorder columns to match training features
                input_df = pd.DataFrame([input_data])
                # Ensure all feature columns are present in the correct order
                input_df = input_df[self.feature_columns]
            else:
                input_df = input_data.copy()
                # Ensure correct column order
                input_df = input_df[self.feature_columns]
            
            # Encode categorical variables using stored encoders
            for col in input_df.columns:
                if col in self.label_encoders:
                    try:
                        input_df[col] = self.label_encoders[col].transform(input_df[col].astype(str))
                    except:
                        # If encoding fails, skip for numeric columns
                        pass
            
            # Scale features - ensure we have the right shape
            X = self.scaler.transform(input_df)
            
            # Prediction
            prediction = self.model.predict(X)[0]
            confidence = self.model.predict_proba(X)[0]
            
            return {
                'prediction': int(prediction),
                'confidence': float(max(confidence) * 100),
                'probabilities': [float(x) for x in confidence]
            }
        except Exception as e:
            raise e

def determine_threat_level(confidence, prediction):
    """Determine threat level based on prediction and confidence"""
    if prediction == 1:  # Assuming 1 = threat detected
        if confidence >= 90:
            return 'CRITICAL'
        elif confidence >= 75:
            return 'HIGH'
        elif confidence >= 60:
            return 'MEDIUM'
        else:
            return 'LOW'
    else:
        return 'SAFE'
