"""
PhishShield Consolidated Model Training Pipeline
Consolidates training of the email phishing model and the comprehensive URL model
by importing and executing their modern, dedicated training pipelines.
"""

import os
import sys

# Add parent directory to path for absolute imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ml.train_email_model import main as train_email
from ml.train_comprehensive_url_model import main as train_url


def main():
    """Main execution entry point that runs both pipelines sequentially"""
    print("=" * 70)
    print("PHISHSHIELD CONSOLIDATED MODEL TRAINING PIPELINE")
    print("=" * 70)
    
    # 1. Train the Email Phishing Model
    try:
        train_email()
    except Exception as e:
        print(f"\n❌ Error during email model training: {e}")
        sys.exit(1)
        
    # 2. Train the URL Phishing Model
    try:
        train_url()
    except Exception as e:
        print(f"\n❌ Error during URL model training: {e}")
        sys.exit(1)
        
    print("\n" + "=" * 70)
    print("CONSOLIDATED TRAINING PIPELINE SUCCESSFUL!")
    print("All models have been trained, optimized, and saved to ml/models/")
    print("=" * 70)


if __name__ == "__main__":
    main()
