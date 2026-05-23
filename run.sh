#!/bin/bash
# Cognitive Cybersecurity - Quick Start Script for Linux/Mac
 
echo ""
echo "Starting Flask development server..."
echo ""

# Create virtual environment if not exists
if [ ! -d "venv" ]; then
    echo "Creating virtual environment..."
    python3 -m venv venv
    source venv/bin/activate
fi

# Activate virtual environment
source venv/bin/activate

# Install dependencies
echo "Installing dependencies..."
pip install -r requirements.txt -q

# Initialize database
echo "Initializing database..."
python -c "from app.models.database import init_db; init_db()" 2>/dev/null

echo ""
echo "================================================"
echo "Server starting on: http://localhost:5000"
echo "================================================"
echo ""
echo "Login with:"
echo "  Username: admin"
echo "  Password: admin123"
echo ""
echo "Press Ctrl+C to stop the server"
echo ""

# Run Flask app
python app.py
