"""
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
