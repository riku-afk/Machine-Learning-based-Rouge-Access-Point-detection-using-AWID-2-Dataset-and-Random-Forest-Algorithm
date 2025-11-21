# Rogue AP Detection System

A comprehensive WiFi intrusion detection system using Random Forest machine learning to detect and classify wireless network attacks in real-time using the AWID-2 dataset.

## 📋 Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Technology Stack](#technology-stack)
- [System Requirements](#system-requirements)
- [Installation](#installation)
- [Project Structure](#project-structure)
- [Usage](#usage)
- [API Documentation](#api-documentation)
- [Machine Learning Model](#machine-learning-model)
- [Database Schema](#database-schema)
- [Testing](#testing)
- [License](#license)

## 🎯 Overview

This system analyzes WiFi network traffic using the AWID-2 dataset to detect four types of network behavior:

- **Normal Traffic** - Legitimate network activity
- **Injection Attacks** - Malicious packet injection
- **Impersonation Attacks** - AP spoofing and evil twin attacks
- **Flooding Attacks** - Deauthentication and denial-of-service attacks

The system provides a web-based dashboard for real-time monitoring, dataset upload and analysis, explainable AI predictions, and user management with role-based access control.

## ✨ Features

### Core Functionality

#### User Authentication and Authorization
- Session-based authentication with secure cookies
- Role-based access control (Admin and Regular User roles)
- Password hashing with Werkzeug
- Session management and expiration
- Failed login attempt tracking and account locking

#### Dataset Upload and Analysis
- Supports CSV, JSON, Excel formats
- Maximum file size: 100 MB
- Automatic preprocessing and feature engineering
- Batch tracking for multi-user support
- Results aggregated by attack type and BSSID

#### Machine Learning Detection
- Random Forest classifier with 200 estimators
- 154 WiFi packet features
- Four-class classification
- Real-time predictions with confidence scores
- **Model Performance:**
  - Accuracy: 98.91%
  - Precision: 98.75%
  - Recall: 99.01%
  - F1-Score: 98.88%

#### Explainable AI
- SHAP-based explanations for each prediction
- Attack pattern detection
- Feature importance analysis
- Human-readable summaries per BSSID group

#### Real-Time Monitoring
- WebSocket-based live updates
- Dashboard statistics and charts
- Alert notifications for detected threats
- System health monitoring

#### Dataset Conversion Utility
- Convert Wireshark JSON captures to AWID-2 CSV format
- Supports 802.11 wireless packet captures
- Automatic feature extraction and mapping

### User Roles

**Admin Users:**
- View all system data
- Manage users (create, delete)
- Access audit logs
- System-wide statistics

**Regular Users:**
- Upload datasets
- View own detections only
- Receive alerts for own data
- Track personal activity

## 🛠 Technology Stack

### Backend
- **Python** 3.13.5
- **Flask** 2.3.3 - Web framework
- **Flask-SocketIO** 5.3.6 - Real-time communication
- **Flask-CORS** 4.0.0 - Cross-origin resource sharing
- **SQLite** - Database
- **Scikit-learn** 1.7.1 - Machine learning
- **SHAP** 0.48.0 - Explainable AI
- **Pandas** 2.3.1 - Data processing
- **NumPy** 2.3.2 - Numerical computing

### Frontend
- HTML5, CSS3, JavaScript
- Chart.js - Data visualization
- WebSocket Client - Real-time updates
- Responsive design

### Machine Learning
- Random Forest Classifier
- 200 estimators, max depth 20
- Balanced class weights
- Pipeline with imputation and scaling

## 💻 System Requirements

### Prerequisites
- Python 3.13.5 or higher
- pip package manager
- 8GB RAM minimum (16GB recommended)
- 16GB free disk space (for best performance)

## 📦 Installation

### Step 1: Download or Clone the Project

```bash
cd rogue-ap-detection-capstone
```
### Don't run this command if you are already inside the folder. Check your terminal first to verify

### Step 2: Create Virtual Environment

```bash
python -m venv venv
```

### Step 3: Activate Virtual Environment

**Windows:**
```bash
venv\Scripts\activate
```

**Linux/Mac:**
```bash
source venv/bin/activate
```

### Step 4: Install Dependencies

```bash
pip install -r requirements.txt
```

### Step 5: Initialize Database

The database will be automatically created on first run. Default users will be created:

- **Admin user:** username `admin`, password `admin123`
- **Demo user:** username `demo`, password `demo123`

### Step 6: Train the Model (Optional)

If you want to train a new model:

```bash
python backend/awid_2_train.py
```

If you want to test the model:

```bash
python backend/awid_2_test.py
```

The pre-trained model is already included in `data/models/random_forest_model.pkl`

### Step 7: Run the Application

```bash
python backend/app.py
```

The application will be available at: **http://localhost:5000**

## 📁 Project Structure

```
rogue-ap-detection-capstone/
│
├── README.md                     # Setup instructions
├── requirements.txt              # Python dependencies
├── .gitignore                   # Git ignore file
│
├── backend/                     # 🐍 Python Backend
│   ├── app.py                   # Main Flask application
│   ├── awid_2_train.py          # Model training script
│   ├── awid_2_test.py           # Model testing script
│   ├── converter-802.11.py      # Wireshark JSON to CSV converter
│   ├── config.py                # Configuration settings
│   ├── detection.py             # Detection utilities
│   ├── explainer.py             # SHAP explainability module
│   │
│   ├── api/                     # API Layer
│   │   ├── detection.py         # Detection endpoints
│   │   ├── dashboard.py         # Dashboard data endpoints
│   │   └── alerts.py            # Alert management endpoints
│   │
│   ├── ml/                      # Machine Learning Layer
│   │   ├── trainer.py           # Train models
│   │   ├── predictor.py         # Make predictions
│   │   ├── evaluator.py         # Performance metrics
│   │   └── preprocessor.py      # Feature engineering
│   │
│   ├── services/                # Business Logic
│   │   ├── detection_service.py # Core detection logic
│   │   ├── alert_service.py     # Alert handling
│   │   └── data_service.py      # Data management
│   │
│   └── utils/                   # Utilities
│       ├── logger.py            # Logging setup
│       └── helpers.py           # Helper functions
│
├── database/                    # 🗄️ SQLite Database Layer
│   ├── connection.py            # Database connection
│   ├── models.py                # Database schema
│   ├── rogue_ap.db             # SQLite database file
│   │
│   ├── repositories/            # Data Access Layer
│   │   ├── detection_repo.py    # Detection data operations
│   │   ├── alert_repo.py        # Alert data operations
│   │   └── network_repo.py      # Network data operations
│   │
│   └── migrations/              # Database setup scripts
│       ├── init_schema.sql      # Create tables
│       └── sample_data.sql      # Test data
│
├── frontend/                    # ⚡ JavaScript Frontend
│   ├── index.html               # Main dashboard page
│   ├── login.html               # Login page
│   │
│   └── assets/
│       ├── css/                 # Stylesheets
│       ├── js/                  # JavaScript modules
│       │   ├── main.js
│       │   ├── components/      # UI Components
│       │   ├── services/        # Frontend Services
│       │   └── utils/           # Frontend Utils
│       └── images/              # Icons and logos
│
├── data/                        # 📊 Data Management
│   ├── raw/                     # Raw datasets
│   ├── processed/               # Preprocessed data
│   ├── models/                  # Trained models
│   │   ├── random_forest_model.pkl
│   │   └── training_metrics.json
│   ├── logs/                    # Application logs
│   └── captured_packets/        # Wireshark captures
│       └── 802.11/
│
├── deployment/                  # 🚀 Deployment Scripts
│   ├── scripts/
│   │   ├── setup.py
│   │   ├── run.py
│   │   └── test.py
│   └── config/
│
├── tests/                       # 🧪 Testing
│   ├── backend/
│   ├── frontend/
│   └── integration/
│
└── docs/                        # 📚 Documentation
    ├── SETUP.md
    ├── API.md
    ├── ARCHITECTURE.md
    ├── DATASETS.md
    └── EVALUATION.md
```

## 🚀 Usage

### 1. Login

Navigate to http://localhost:5000/login and enter credentials:

- **Admin:** `admin` / `admin123`
- **Demo User:** `demo` / `demo123`

### 2. Dashboard

After login, you will see:
- System statistics (networks analyzed, threats detected)
- Detection trends chart
- Model performance metrics
- Recent alerts

### 3. Upload Dataset

Navigate to Dataset Upload page:

1. Click "Select Dataset File" or drag and drop
2. Supported formats: CSV, JSON, XLSX
3. System processes the file automatically
4. Results display grouped by attack type and BSSID
5. Each result includes explainable AI summary

### 4. View Results

Results are organized hierarchically:

**Attack Type Level:**
- Normal Traffic
- Injection Attack
- Impersonation Attack
- Flooding Attack

**BSSID Level (within each attack type):**
- Groups packets by Access Point identifier
- Shows BSSID-level explanation summarizing all packets
- Collapsible sections for detailed packet view

**Individual Packet Level:**
- Detailed packet parameters
- Classification confidence and risk level
- SHAP-based explanation for individual prediction

### 5. Convert Wireshark Captures

To convert Wireshark JSON captures to AWID-2 format:

1. Place your Wireshark JSON file in: `data/captured_packets/802.11/`
2. Run the converter:
   ```bash
   python backend/converter-802.11.py
   ```
3. Output file will be generated as: `pcap_capture.csv`
4. Upload this CSV file through the dashboard

### 6. Notifications

Real-time alerts appear for:
- Detected threats
- Processing completion
- System events

Click notification icon to view all alerts.

### 7. Admin Features

Admins can access:
- User Management: View and delete users
- Audit Logs: System-wide activity tracking
- All user data and statistics

### 8. Regular User Features

Regular users can access:
- My Activity: Personal activity log with timestamps
- Own uploaded datasets only
- Personal statistics

## 📡 API Documentation

### Authentication Endpoints

#### POST `/api/auth/register`
Register a new user account.

#### POST `/api/auth/login`
Authenticate user and create session.

#### POST `/api/auth/logout`
Terminate current session.

#### GET `/api/auth/verify`
Verify current session validity.

### Dataset Processing

#### POST `/api/upload-dataset`
Upload and process AWID-2 dataset.

### Statistics

#### GET `/api/stats`
Get system statistics (filtered by user role).

#### GET `/api/chart-data`
Get data for trend visualization.

#### GET `/api/performance`
Get model performance metrics.

### Alerts

#### GET `/api/alerts`
Get paginated alerts with filtering options.

#### POST `/api/alerts/{alert_id}/resolve`
Mark alert as resolved.

#### DELETE `/api/alerts/{alert_id}`
Delete an alert.

#### POST `/api/alerts/bulk-resolve`
Mark multiple alerts as resolved.

#### GET `/api/alerts/unread-count`
Get count of unread alerts for current user.

### Admin Endpoints

#### GET `/api/admin/users`
Get all users (admin only).

#### DELETE `/api/admin/users/{user_id}`
Delete a user permanently (admin only).

#### GET `/api/admin/audit-logs`
Get system audit logs (admin only).

### User Endpoints

#### GET `/api/user/activity`
Get current user's activity logs.

#### GET `/api/user/profile`
Get current user's profile information.

### Health Check

#### GET `/api/health`
Check system health and status.

## 🤖 Machine Learning Model

### Model Architecture

The system uses a Random Forest classifier within a scikit-learn pipeline:

```
Input Features (154) → SimpleImputer → StandardScaler → Random Forest (200 trees) → Prediction
```

### Model Configuration

- **Algorithm:** Random Forest Classifier
- **Number of estimators:** 200
- **Max depth:** 20
- **Min samples split:** 5
- **Min samples leaf:** 2
- **Class weight:** balanced
- **Random state:** 42

### Training Process

1. Load AWID-2 training and test datasets
2. Combine datasets for comprehensive training
3. Handle missing values and convert to numeric
4. Apply balanced sampling (10,000 samples per class)
5. Split into train/validation/test sets (80/10/10)
6. Train pipeline with cross-validation
7. Evaluate on balanced and imbalanced test sets
8. Save model and metrics

### Performance Metrics

Current model performance:

- **Accuracy:** 98.91%
- **Precision:** 98.75%
- **Recall:** 99.01%
- **F1-Score:** 98.88%

Per-class detection rates:

- Normal Traffic: 99.2%
- Injection Attack: 98.5%
- Impersonation Attack: 98.3%
- Flooding Attack: 99.1%

### Feature Engineering

The model uses 154 WiFi packet features including:

**Frame Characteristics:**
- Packet size and length
- Time between packets
- Frame control flags

**Radiotap (Physical Layer):**
- Signal strength (dBm)
- Data rate
- Channel frequency
- Antenna information

**WLAN Frame Control:**
- Frame type and subtype
- Retry and fragmentation flags
- Power management indicators

**WLAN Addressing:**
- Source and destination MAC
- BSSID (Access Point ID)
- Transmitter and receiver addresses

**Management Frames:**
- Authentication and association
- Beacon and probe frames
- Security capabilities (RSN, WPA)

**Quality of Service:**
- Traffic identifiers
- Priority levels
- Acknowledgment policies

### Explainable AI

The system uses SHAP (SHapley Additive exPlanations) to provide:

- Feature importance for each prediction
- Attack pattern detection
- Human-readable explanations
- Confidence factors

## 🗄️ Database Schema

### Users Table
```sql
users (
    id INTEGER PRIMARY KEY,
    username VARCHAR UNIQUE,
    email VARCHAR UNIQUE,
    password_hash VARCHAR,
    role VARCHAR,
    is_active BOOLEAN,
    created_at TIMESTAMP,
    last_login TIMESTAMP,
    failed_login_attempts INTEGER,
    locked_until TIMESTAMP
)
```

### Detections Table
```sql
detections (
    id INTEGER PRIMARY KEY,
    prediction INTEGER,
    confidence REAL,
    timestamp DATETIME,
    upload_batch_id TEXT,
    user_id INTEGER,
    packet_data TEXT,
    explanation TEXT,
    prediction_label TEXT,
    prediction_class TEXT,
    risk_level TEXT,
    record_index INTEGER
)
```

### Alerts Table
```sql
alerts (
    id INTEGER PRIMARY KEY,
    detection_id INTEGER,
    alert_type TEXT,
    severity TEXT,
    message TEXT,
    resolved BOOLEAN,
    timestamp DATETIME,
    user_id INTEGER,
    is_read INTEGER,
    read_at TEXT
)
```

## 🧪 Testing

### Test Model Performance

To evaluate the trained model:

```bash
python backend/awid_2_test.py
```

This will:
- Load the trained model
- Run predictions on test dataset
- Generate performance metrics
- Create confusion matrices
- Display per-class accuracy

### Manual Testing

1. **Test Dataset Conversion:**
   ```bash
   python backend/converter-802.11.py
   ```

2. **Test Model Training:**
   ```bash
   python backend/awid_2_train.py
   ```

3. **Test Application:**
   ```bash
   python backend/app.py
   ```

## 📄 License

This project is licensed under the MIT License. See LICENSE file for details.

## 🙏 Acknowledgments

- AWID-2 Dataset creators for providing the WiFi intrusion dataset
- Scikit-learn team for machine learning libraries
- SHAP library for explainable AI capabilities
- Flask community for web framework support

## 📊 Changelog

### Version 1.0.0 (Current)

- Initial release
- Random Forest classifier with 98.88% F1-score
- Multi-user support with role-based access
- Real-time WebSocket updates
- SHAP-based explainable AI
- Hierarchical result display (Attack Type → BSSID → Individual Packets)
- BSSID-level explanations summarizing multiple packets
- Complete authentication system
- Admin and user dashboards
- Wireshark JSON to AWID-2 CSV converter

---

**Built with Python 3.13.5 and Flask 2.3.3**

For more information, visit the documentation in the `docs/` directory.