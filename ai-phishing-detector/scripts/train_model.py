#!/usr/bin/env python3
"""
Training script for the phishing detection model.

Run this script to train the baseline ML model:
    python scripts/train_model.py
"""

import sys
import os

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.ml.train import main

if __name__ == "__main__":
    main()
