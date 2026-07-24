# 🔐 SecureAuth — Flask Authentication System

A **production-grade**, fully-secured login and authentication system built with Flask, SQLite, and a stunning cyberpunk UI.

---

## ✨ Features

### 🛡️ Security
- **Bcrypt** password hashing (work factor 12)
- **CSRF protection** on all forms (Flask-WTF)
- **Rate limiting** — 20 login attempts/hour, 10 registrations/hour
- **Account lockout** — 5 failed logins → 15-min lockout
- **TOTP 2FA** — Google Authenticator / Authy compatible
- **Secure session cookies** — HTTPOnly, SameSite=Lax
- **Security headers** — CSP, X-Frame-Options, X-XSS-Protection, etc.
- **Audit logging** — every action is timestamped and stored
- **Password strength** enforcement via regex + client-side indicator
- **Role-based access control** — Admin vs User with protected routes

### 👥 Roles
| Role  | Capabilities |
|-------|-------------|
| Admin | Manage users, view all logs, toggle roles/status |
| User  | View own profile, enable/disable 2FA, view own activity |

### 🎨 UI
- Animated cyberpunk dark theme
- Glowing grid background, scan line effect
- Responsive sidebar navigation
- Animated stat cards with count-up effect
- Real-time clock in topbar
- Password strength meter
- Ripple button effects

---

## 🚀 Setup & Run

### 1. Install dependencies
```bash
cd secure_auth_fixed
pip install -r requirements.txt
```

### 2. Run the app
```bash
python app.py
```

### 3. Open in browser
```
http://localhost:5002
```

### 4.Admin Acess setup
python -c "import sqlite3; 
conn = sqlite3.connect('instance/secure_auth.db');
 c = conn.cursor(); 
 c.execute(\"UPDATE users SET role='admin' WHERE username='Ruchi'\"); 
 conn.commit();
 conn.close();
 print('Admin role granted!')"

---

## 📁 Project Structure
```
secure_auth/
├── app.py                  # Main Flask application
├── requirements.txt        # Python dependencies
├── security.log            # Security audit log (created on run)
├── instance/
│   └── secure_auth.db      # SQLite database (auto-created)
├── static/
│   ├── css/main.css        # Cyberpunk theme + animations
│   └── js/main.js          # Client-side interactions
└── templates/
    ├── base.html           # Layout with sidebar & topbar
    ├── login.html
    ├── register.html
    ├── dashboard.html      # Role-aware dashboard
    ├── profile.html        # Profile & 2FA management
    ├── setup_2fa.html      # QR code setup
    ├── verify_2fa.html     # 2FA verification
    ├── admin_users.html    # User management table
    ├── admin_edit_user.html
    ├── admin_logs.html     # Audit log viewer
    └── error.html          # 403 / 404 / 429 pages
```

---

## ⚙️ Configuration

Set environment variables for production:

```bash
export SECRET_KEY="your-very-long-random-secret-key"
```

For production deployment, also:
- Use **SQLlite** instead of PostgreSQL
- Enable **HTTPS** (set `SESSION_COOKIE_SECURE=True`)
- Use a proper WSGI server (gunicorn, uWSGI)
- Configure a real email service for verification

---

## 🔒 Security Architecture

```
Browser → HTTPS → Flask
              ├── CSRF Check (every POST)
              ├── Rate Limiter (per IP)
              ├── Auth Check (Flask-Login)
              ├── Role Check (admin_required decorator)
              └── Audit Logger (every action)
```

---

## 📝 License
MIT — Free to use and modify for academic and professional application .
---

## Step 2: Ensure `.gitignore` is Correct

Make sure your file on the left panel is named **`.gitignore`** (with the starting dot) and contains:

```text
__pycache__/
*.pyc
venv/
instance/
*.db
.env

 Step 3: Generate (requirements.txt)
In your VS Code Terminal, run:
pip freeze > requirements.txt

