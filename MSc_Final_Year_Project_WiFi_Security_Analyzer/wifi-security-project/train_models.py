"""
train_models.py
===============
Run this script to (re)train all AI models and generate the dataset.
Usage: python train_models.py

Models are saved to:  models/
Dataset is saved to:  dataset/wifi_security_dataset.csv
"""
import sys, os
sys.path.insert(0, os.path.dirname(__file__))

print("=" * 60)
print("WiFi Security Analyzer - Model Training")
print("=" * 60)
print()

from utils.ai_models import train_models
print("Training Random Forest, SVM and Isolation Forest...")
train_models(force=True)

from utils.ai_models import get_model_metadata
meta = get_model_metadata()
rf  = meta.get("rf_metrics",  {})
svm = meta.get("svm_metrics", {})

print()
print("=" * 60)
print("RESULTS")
print("=" * 60)
print(f"Random Forest  → Accuracy: {rf.get('accuracy',0)*100:.2f}%  F1: {rf.get('f1',0)*100:.2f}%  AUC: {rf.get('auc',0)*100:.2f}%")
print(f"SVM            → Accuracy: {svm.get('accuracy',0)*100:.2f}%  F1: {svm.get('f1',0)*100:.2f}%  AUC: {svm.get('auc',0)*100:.2f}%")
print()
print("Models saved to: models/")
print("Dataset saved to: dataset/wifi_security_dataset.csv")
print()
print("You can now run: python app.py")
