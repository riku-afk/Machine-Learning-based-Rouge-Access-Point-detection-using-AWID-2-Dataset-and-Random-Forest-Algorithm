"""
Warning configuration to suppress non-critical sklearn warnings
"""
import warnings
import os

def suppress_sklearn_warnings():
    """Suppress common sklearn warnings that don't affect functionality"""
    
    # Suppress feature name warnings
    warnings.filterwarnings('ignore', 
                          message='X does not have valid feature names',
                          category=UserWarning)
    
    # Suppress other common sklearn warnings
    warnings.filterwarnings('ignore', 
                          message='.*was fitted with feature names.*',
                          category=UserWarning)
    
    # Set environment variable to reduce sklearn verbosity
    os.environ['PYTHONWARNINGS'] = 'ignore::UserWarning:sklearn.*'

def configure_clean_output():
    """Configure for clean, production-like output"""
    suppress_sklearn_warnings()
    
    # Also suppress pandas warnings if needed
    warnings.filterwarnings('ignore', category=FutureWarning)
    warnings.filterwarnings('ignore', category=DeprecationWarning)

# Auto-configure when imported
configure_clean_output()