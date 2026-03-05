# --- COMPATIBILITY PATCH ---
# Fix for "ImportError: cannot import name 'url_quote' from 'werkzeug.urls'"
# This happens when using an older Flask version with a newer Werkzeug version (3.0+)
import werkzeug.urls
from urllib.parse import quote
werkzeug.urls.url_quote = quote
# ---------------------------

from flask import Flask, render_template, request, redirect, url_for, session, flash
import pickle
import numpy as np
import whois
from urllib.parse import urlparse
import sqlite3
import os
import datetime

app = Flask(__name__)
app.secret_key = 'your_secret_key_here'  # Change this for production security

# --- CONFIGURATION ---
MODEL_PATH = 'model/phishing_model.pkl'

# Load Model
model = None
try:
    if os.path.exists(MODEL_PATH):
        model = pickle.load(open(MODEL_PATH, 'rb'))
        print("✅ Model loaded successfully!")
    else:
        print("⚠️ Model file not found. Please run 'python train_model.py' first.")
except Exception as e:
    print(f"❌ Error loading model: {e}")

# --- DATABASE SETUP (SQLite) ---
def init_db():
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    # Users Table
    c.execute('''CREATE TABLE IF NOT EXISTS users 
                 (id INTEGER PRIMARY KEY, username TEXT, email TEXT, password TEXT)''')
    # Complaints Table
    c.execute('''CREATE TABLE IF NOT EXISTS complaints 
                 (id INTEGER PRIMARY KEY, user_id INTEGER, url TEXT, description TEXT, status TEXT)''')
    conn.commit()
    conn.close()

# Initialize DB on start
init_db()

# --- HELPER: FEATURE EXTRACTION ---
def extract_features(url):
    """
    Extracts numerical features from the URL to feed into the ML model.
    Must match the training data format exactly (5 features).
    """
    try:
        parsed_url = urlparse(url)
        
        # 1. Length of URL
        length = len(url)
        
        # 2. Count of dots
        dots = url.count('.')
        
        # 3. Presence of HTTPS (0 for no, 1 for yes)
        is_https = 1 if parsed_url.scheme == 'https' else 0
        
        # 4. Count of Subdomains (Approximation by splitting dots)
        # e.g., www.google.com -> ['www', 'google', 'com'] -> 3 parts -> 1 subdomain roughly
        subdomains = max(0, len(parsed_url.netloc.split('.')) - 2)
        
        # 5. Presence of IP address in URL
        has_ip = 1 if any(char.isdigit() for char in parsed_url.netloc) else 0

        # Return as 2D array for the model: [[length, dots, is_https, subdomains, has_ip]]
        return np.array([[length, dots, is_https, subdomains, has_ip]])
        
    except Exception as e:
        print(f"Error extracting features: {e}")
        return None

# --- ROUTES ---

@app.route('/')
def home():
    return render_template('home.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form['email']
        password = request.form['password']
        
        conn = sqlite3.connect('database.db')
        c = conn.cursor()
        c.execute("SELECT * FROM users WHERE email=? AND password=?", (email, password))
        user = c.fetchone()
        conn.close()
        
        if user:
            session['user_id'] = user[0]
            session['username'] = user[1]
            return redirect(url_for('dashboard'))
        else:
            flash("Invalid Credentials")
            
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        password = request.form['password']
        
        conn = sqlite3.connect('database.db')
        c = conn.cursor()
        c.execute("INSERT INTO users (username, email, password) VALUES (?, ?, ?)", 
                  (username, email, password))
        conn.commit()
        conn.close()
        flash("Registration Successful! Please Login.")
        return redirect(url_for('login'))
        
    return render_template('register.html')

@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    return render_template('dashboard.html', user=session['username'])

@app.route('/detect', methods=['GET', 'POST'])
def detect():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    result = None
    whois_data = None

    if request.method == 'POST':
        url = request.form['url']
        features = extract_features(url)

        if model and features is not None:
            prediction = model.predict(features)[0]
            proba = model.predict_proba(features)[0]
            confidence = round(max(proba) * 100, 2)

            result = {
                'is_phishing': int(prediction) == 1,
                'confidence': confidence
            }

            try:
                parsed = urlparse(url)
                domain = parsed.netloc

                if domain.startswith("www."):
                    domain = domain.replace("www.", "")

                w = whois.whois(domain)

                # Handle creation date (can be list or None)
                creation = w.creation_date
                if isinstance(creation, list):
                    creation = creation[0]

                whois_data = {
                    'registrar': w.registrar if w.registrar else "Registrar info hidden",
                    'creation_date': str(creation) if creation else "Not disclosed",
                    'country': w.country if w.country else "Not available"
                }

            except Exception as e:
                print("WHOIS Error:", e)
                whois_data = {
                    'registrar': "Registrar info hidden",
                    'creation_date': "Not disclosed",
                    'country': "Not available"
                }

        else:
            flash("Model not loaded or URL invalid")

    # 🔥 VERY IMPORTANT — THIS MUST BE OUTSIDE ALL IF BLOCKS
    return render_template('detect.html', result=result, whois=whois_data)

@app.route('/complaint', methods=['GET', 'POST'])
def complaint():
    if 'user_id' not in session:
        return redirect(url_for('login'))
        
    if request.method == 'POST':
        url = request.form['url']
        desc = request.form['description']
        
        conn = sqlite3.connect('database.db')
        c = conn.cursor()
        c.execute("INSERT INTO complaints (user_id, url, description, status) VALUES (?, ?, ?, ?)",
                  (session['user_id'], url, desc, 'Pending'))
        conn.commit()
        conn.close()
        flash("Complaint Submitted Successfully")
        
    return render_template('complaint.html')

@app.route('/news')
def news():
    # Sample data for the news feed with REAL links added!
    news_items = [
        {
            'type': 'Alert',
            'title': 'New Phishing Campaign Targeting Banking Apps',
            'date': datetime.datetime.now().strftime("%b %d, %Y"),
            'summary': 'Security researchers have identified a massive SMS phishing wave impersonating major banks. Do not click links in unsolicited texts.',
            'link': 'https://thehackernews.com/search/label/Phishing'
        },
        {
            'type': 'Update',
            'title': 'Google Mandates New Spam Protections',
            'date': 'Oct 24, 2025',
            'summary': 'Major email providers are now enforcing stricter authentication rules (DMARC) to block spoofed scam emails from reaching inboxes.',
            'link': 'https://blog.google/products/gmail/yahoo-mail-authentication-requirements/'
        },
        {
            'type': 'Tip',
            'title': 'How to Spot Deepfake Audio Calls',
            'date': 'Oct 20, 2025',
            'summary': 'Scammers are using AI to clone voices. If a family member asks for money urgently via phone, verify their identity using a code word.',
            'link': 'https://consumer.ftc.gov/articles/scams-use-ai-generated-deepfakes'
        },
        {
            'type': 'News',
            'title': 'Global Cybercrime Costs Reach All-Time High',
            'date': 'Oct 15, 2025',
            'summary': 'A new report suggests that phishing and ransomware attacks cost the global economy over $1 trillion this year.',
            'link': 'https://cybersecurityventures.com/cybercrime-damage-costs-10-trillion-by-2025/'
        }
    ]
    
    return render_template('news.html', news=news_items)

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('home'))

if __name__ == '__main__':
    app.run(debug=True, port=5000)