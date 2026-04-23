# WiFi Security Analyzer
### AI-Based Real-Time Wi-Fi Vulnerability Detection
MSc Cyber Security - University of the West of Scotland
Student: Rohit Krishna Munduparampil | B01768865

---

## How to Run (Step by Step - Windows PowerShell)

  cd "D:\project try fixed\wifi-security-analyzer"

  python -m venv venv

  venv\Scripts\Activate.ps1

  pip install -r requirements.txt

  python app.py

  Open browser: http://localhost:5000

---

## Key Features

  - Scans ONLY your connected WiFi (never nearby/pre-loaded networks)
  - Scapy live 802.11 packet capture: beacon interval, packet rate, inter-arrival time
  - - Random Forest (82% accuracy on test set) + SVM + Isolation Forest anomaly detection
  - LIME explainability for every prediction
  - Signal Quality always shown (Excellent/Good/Fair/Poor/Very Poor) - never blank
  - Loading animation with step-by-step progress during scanning
  - Full scan history with View button for all details, charts and recommendations
  - Model Analytics page with radar chart, feature importance, metric comparison
  - SQLite database (database/wifi_scans.db) - open with SQLite Viewer in VS Code
  - Training dataset included: dataset/wifi_security_dataset.csv

---

## Project Structure

  app.py                       Flask app entry point
  train_models.py              Standalone model training script
  requirements.txt             Python dependencies
  README.md

  utils/
    wifi_scanner.py            Scapy + OS WiFi scanner (connected only)
    ai_models.py               RF, SVM, Isolation Forest, LIME

  database/
    db.py                      SQLite database layer
    wifi_scans.db              Scan history (open in VS Code with SQLite Viewer)

  models/                      Pre-trained model .pkl files (shipped with project)
    random_forest.pkl
    svm_model.pkl
    isolation_forest.pkl
    scaler.pkl
    model_meta.pkl

  dataset/
    WiFi_Security_Dataset (2) 60000-sample training dataset

  templates/                   HTML pages
  static/css/ static/js/       Styles and scripts

---

## View Database in VS Code

  1. Install extension: "SQLite Viewer" by Florian Klampfer (Ctrl+Shift+X)
  2. Click database/wifi_scans.db in the file tree
  3. Browse scans and alerts tables with full data

---

## Permissions (Important)

  Windows: Run PowerShell as Administrator for Scapy + WiFi access
           Install Npcap from https://npcap.com/ for Scapy packet capture
  Linux:   sudo python app.py
  macOS:   No special permissions needed

---

## If Models Are Missing

  python train_models.py

  This re-generates the dataset and retrains all models.
  Or click "Re-train Models" in the Model Analytics page.
