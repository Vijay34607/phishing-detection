import pandas as pd
import numpy as np
import pickle
from urllib.parse import urlparse
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score
import os

# --- 1. Feature Extraction Logic ---
# (Must match the logic in app.py exactly)
def extract_features(url):
    try:
        parsed_url = urlparse(url)
        
        # 1. Length of URL
        length = len(url)
        
        # 2. Count of dots
        dots = url.count('.')
        
        # 3. Presence of HTTPS (0 for no, 1 for yes)
        is_https = 1 if parsed_url.scheme == 'https' else 0
        
        # 4. Count of Subdomains
        subdomains = max(0, len(parsed_url.netloc.split('.')) - 2)
        
        # 5. Presence of IP address in URL
        has_ip = 1 if any(char.isdigit() for char in parsed_url.netloc) else 0

        return [length, dots, is_https, subdomains, has_ip]
        
    except Exception as e:
        print(f"Error parsing {url}: {e}")
        return None

# --- 2. Load and Prepare Data ---
def train():
    # Ensure model directory exists
    if not os.path.exists('model'):
        os.makedirs('model')

    print("Loading dataset...")
    try:
        df = pd.read_csv('phishing_dataset.csv')
    except FileNotFoundError:
        print("❌ Error: 'phishing_dataset.csv' not found.")
        return

    print("Extracting features...")
    # Apply feature extraction to every URL in the CSV
    features = []
    labels = []
    
    for index, row in df.iterrows():
        f = extract_features(row['url'])
        if f:
            features.append(f)
            labels.append(row['label'])

    X = np.array(features)
    y = np.array(labels)

    # --- 3. Train Model ---
    print(f"Training on {len(X)} samples...")
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

    # Random Forest is robust for this type of classification
    clf = RandomForestClassifier(n_estimators=100, max_depth=10, random_state=42)
    clf.fit(X_train, y_train)

    # --- 4. Evaluate ---
    y_pred = clf.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    print(f"✅ Model trained! Accuracy: {accuracy * 100:.2f}%")

    # --- 5. Save Model ---
    pickle.dump(clf, open('model/phishing_model.pkl', 'wb'))
    print("💾 Model saved to 'model/phishing_model.pkl'")

if __name__ == "__main__":
    train()