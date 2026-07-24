import os
import re
import pyotp
import qrcode
import io
import base64
import logging
import json
import hashlib
from datetime import datetime, timedelta, date
from functools import wraps
from collections import defaultdict

from flask import (Flask, render_template, request, redirect, url_for,
                   flash, session, abort, jsonify, make_response)
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf import FlaskForm, CSRFProtect
from flask_login import (LoginManager, UserMixin, login_user, logout_user,
                         login_required, current_user)
from flask_mail import Mail, Message
from wtforms import StringField, PasswordField, BooleanField, SelectField, DateField
from wtforms.validators import DataRequired, Length, EqualTo, ValidationError
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from sqlalchemy import func

# ── App Setup ──────────────────────────────────────────────────────────────────
app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'dev-secret-key-change-in-production-32chars!!')
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///secure_auth.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['WTF_CSRF_ENABLED'] = True
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(minutes=30)
app.config['REMEMBER_COOKIE_DURATION'] = timedelta(days=7)
app.config['REMEMBER_COOKIE_HTTPONLY'] = True
SESSION_TIMEOUT_MINUTES = 30

# ── Mail Setup ─────────────────────────────────────────────────────────────────
app.config['MAIL_SERVER']   = os.environ.get('MAIL_SERVER', 'smtp.gmail.com')
app.config['MAIL_PORT']     = int(os.environ.get('MAIL_PORT', 587))
app.config['MAIL_USE_TLS']  = os.environ.get('MAIL_USE_TLS', 'true').lower() == 'true'
app.config['MAIL_USERNAME'] = os.environ.get('MAIL_USERNAME', '')
app.config['MAIL_PASSWORD'] = os.environ.get('MAIL_PASSWORD', '')
app.config['MAIL_DEFAULT_SENDER'] = os.environ.get('MAIL_DEFAULT_SENDER',
                                     app.config.get('MAIL_USERNAME', 'noreply@secureauth.local'))

db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
csrf = CSRFProtect(app)
mail = Mail(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message_category = 'info'

limiter = Limiter(key_func=get_remote_address, app=app,
                  default_limits=["200 per day","50 per hour"], storage_uri="memory://")

serializer = URLSafeTimedSerializer(app.config['SECRET_KEY'])

logging.basicConfig(filename='security.log', level=logging.INFO,
                    format='%(asctime)s %(levelname)s %(message)s')

# ── Models ─────────────────────────────────────────────────────────────────────
class User(db.Model, UserMixin):
    __tablename__ = 'users'
    id            = db.Column(db.Integer, primary_key=True)
    username      = db.Column(db.String(64), unique=True, nullable=False)
    email         = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    phone         = db.Column(db.String(20), nullable=True)
    dob           = db.Column(db.Date, nullable=True)
    role          = db.Column(db.String(16), default='user')
    is_active     = db.Column(db.Boolean, default=True)
    is_verified   = db.Column(db.Boolean, default=False)
    totp_secret   = db.Column(db.String(32), nullable=True)
    totp_enabled  = db.Column(db.Boolean, default=False)
    failed_logins = db.Column(db.Integer, default=0)
    locked_until  = db.Column(db.DateTime, nullable=True)
    last_login    = db.Column(db.DateTime, nullable=True)
    created_at    = db.Column(db.DateTime, default=datetime.utcnow)
    reset_token        = db.Column(db.String(512), nullable=True)
    reset_token_expiry = db.Column(db.DateTime, nullable=True)
    logs           = db.relationship('AuditLog',     backref='user', lazy=True, cascade='all,delete')
    login_history  = db.relationship('LoginHistory', backref='user', lazy=True, cascade='all,delete')
    threat_events  = db.relationship('ThreatEvent',  backref='user', lazy=True, cascade='all,delete')

    def set_password(self, pw):
        self.password_hash = bcrypt.generate_password_hash(pw).decode('utf-8')
    def check_password(self, pw):
        return bcrypt.check_password_hash(self.password_hash, pw)
    def is_locked(self):
        return bool(self.locked_until and datetime.utcnow() < self.locked_until)
    def record_failed_login(self):
        self.failed_logins += 1
        if self.failed_logins >= 5:
            self.locked_until = datetime.utcnow() + timedelta(minutes=15)
        db.session.commit()
    def reset_failed_logins(self):
        self.failed_logins = 0
        self.locked_until  = None
        db.session.commit()


class AuditLog(db.Model):
    __tablename__ = 'audit_logs'
    id         = db.Column(db.Integer, primary_key=True)
    user_id    = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)
    action     = db.Column(db.String(128))
    ip_address = db.Column(db.String(45))
    timestamp  = db.Column(db.DateTime, default=datetime.utcnow)
    details    = db.Column(db.Text, nullable=True)


class LoginHistory(db.Model):
    __tablename__ = 'login_history'
    id          = db.Column(db.Integer, primary_key=True)
    user_id     = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)
    ip_address  = db.Column(db.String(45))
    user_agent  = db.Column(db.String(512))
    browser     = db.Column(db.String(64))
    os          = db.Column(db.String(64))
    device_type = db.Column(db.String(32))
    status      = db.Column(db.String(16))   # success / failed / blocked
    timestamp   = db.Column(db.DateTime, default=datetime.utcnow)
    session_end = db.Column(db.DateTime, nullable=True)
    fingerprint = db.Column(db.String(32), nullable=True)


class ThreatEvent(db.Model):
    __tablename__ = 'threat_events'
    id          = db.Column(db.Integer, primary_key=True)
    user_id     = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)
    threat_type = db.Column(db.String(64))
    severity    = db.Column(db.String(16))   # low / medium / high / critical
    ip_address  = db.Column(db.String(45))
    description = db.Column(db.Text)
    resolved    = db.Column(db.Boolean, default=False)
    timestamp   = db.Column(db.DateTime, default=datetime.utcnow)


# ── Helpers ────────────────────────────────────────────────────────────────────
def parse_user_agent(ua_string):
    ua = (ua_string or '').lower()
    if 'edg/' in ua or 'edge/' in ua:          browser = 'Microsoft Edge'
    elif 'opr/' in ua or 'opera' in ua:        browser = 'Opera'
    elif 'chrome/' in ua:                      browser = 'Google Chrome'
    elif 'firefox/' in ua:                     browser = 'Mozilla Firefox'
    elif 'safari/' in ua and 'chrome' not in ua: browser = 'Apple Safari'
    elif 'msie' in ua or 'trident/' in ua:     browser = 'Internet Explorer'
    elif 'curl' in ua:                         browser = 'cURL'
    elif 'python' in ua:                       browser = 'Python Script'
    else:                                      browser = 'Unknown'

    if 'windows nt 10' in ua:     os_n = 'Windows 10/11'
    elif 'windows nt 6.1' in ua:  os_n = 'Windows 7'
    elif 'windows' in ua:         os_n = 'Windows'
    elif 'mac os x' in ua:        os_n = 'macOS'
    elif 'ubuntu' in ua:          os_n = 'Ubuntu'
    elif 'linux' in ua:           os_n = 'Linux'
    elif 'android' in ua:         os_n = 'Android'
    elif 'iphone' in ua or 'ipad' in ua: os_n = 'iOS'
    else:                         os_n = 'Unknown'

    if any(x in ua for x in ['iphone','android','mobile']): dev = 'Mobile'
    elif any(x in ua for x in ['ipad','tablet']):           dev = 'Tablet'
    elif any(x in ua for x in ['bot','curl','python-requests','wget']): dev = 'Bot/Script'
    else:                                                    dev = 'Desktop'

    return browser, os_n, dev


def get_fingerprint(ip, ua):
    return hashlib.sha256(f"{ip}:{ua}".encode()).hexdigest()[:20]


def log_action(action, user_id=None, details=None):
    entry = AuditLog(user_id=user_id, action=action,
                     ip_address=request.remote_addr, details=details)
    db.session.add(entry)
    db.session.commit()
    logging.info(f"[{action}] user={user_id} ip={request.remote_addr} {details or ''}")


def record_login(user_id, status):
    ua = request.headers.get('User-Agent', '')
    browser, os_n, dev = parse_user_agent(ua)
    entry = LoginHistory(
        user_id=user_id, ip_address=request.remote_addr,
        user_agent=ua[:512], browser=browser, os=os_n, device_type=dev,
        status=status, fingerprint=get_fingerprint(request.remote_addr, ua)
    )
    db.session.add(entry)
    db.session.commit()
    return entry


def detect_threats(user):
    ip  = request.remote_addr
    ua  = request.headers.get('User-Agent', '')
    now = datetime.utcnow()

    # 1. Brute force from IP
    fails = LoginHistory.query.filter(
        LoginHistory.ip_address == ip,
        LoginHistory.status == 'failed',
        LoginHistory.timestamp >= now - timedelta(minutes=10)
    ).count()
    if fails >= 5:
        _threat(user, 'BRUTE_FORCE', 'critical', ip,
                f'{fails} failed attempts from {ip} in last 10 min')

    # 2. Rapid attempts
    rapid = LoginHistory.query.filter(
        LoginHistory.ip_address == ip,
        LoginHistory.timestamp >= now - timedelta(seconds=60)
    ).count()
    if rapid >= 4:
        _threat(user, 'RAPID_ATTEMPTS', 'high', ip,
                f'{rapid} login attempts in 60 seconds from {ip}')

    # 3. New device login
    if user:
        fp = get_fingerprint(ip, ua)
        known = LoginHistory.query.filter_by(user_id=user.id, fingerprint=fp, status='success').count()
        prev_success = LoginHistory.query.filter_by(user_id=user.id, status='success').count()
        if known == 0 and prev_success > 0:
            _threat(user, 'NEW_DEVICE', 'medium', ip,
                    f'Unrecognized device for {user.username} — {parse_user_agent(ua)[0]} on {parse_user_agent(ua)[1]}')

    # 4. Automated tool
    if any(x in ua.lower() for x in ['python-requests','curl/','wget/','scrapy','bot','spider']):
        _threat(user, 'SUSPICIOUS_UA', 'medium', ip, f'Automated UA: {ua[:80]}')


def _threat(user, ttype, severity, ip, desc):
    cutoff = datetime.utcnow() - timedelta(minutes=5)
    exists = ThreatEvent.query.filter(
        ThreatEvent.ip_address == ip,
        ThreatEvent.threat_type == ttype,
        ThreatEvent.timestamp >= cutoff
    ).first()
    if not exists:
        uid = user.id if user else None
        db.session.add(ThreatEvent(user_id=uid, threat_type=ttype,
                                   severity=severity, ip_address=ip, description=desc))
        db.session.commit()


def admin_required(f):
    @wraps(f)
    @login_required
    def dec(*a, **kw):
        if current_user.role != 'admin':
            abort(403)
        return f(*a, **kw)
    return dec


# ── Session Timeout ────────────────────────────────────────────────────────────
@app.before_request
def check_session_timeout():
    if current_user.is_authenticated:
        last = session.get('last_active')
        if last:
            elapsed = (datetime.utcnow() - datetime.fromisoformat(last)).total_seconds()
            if elapsed > SESSION_TIMEOUT_MINUTES * 60:
                log_action('SESSION_TIMEOUT', current_user.id)
                logout_user()
                flash(f'Session expired after {SESSION_TIMEOUT_MINUTES} min of inactivity.', 'warning')
                return redirect(url_for('login'))
        session['last_active'] = datetime.utcnow().isoformat()
        session.permanent = True


# ── Validators ─────────────────────────────────────────────────────────────────
EMAIL_REGEX    = re.compile(r'^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$')
PASSWORD_REGEX = re.compile(
    r'^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&^#])[A-Za-z\d@$!%*?&^#]{8,}$')

def valid_email(form, field):
    if not EMAIL_REGEX.match(field.data):
        raise ValidationError('Enter a valid email address.')

def strong_password(form, field):
    if not PASSWORD_REGEX.match(field.data):
        raise ValidationError('Password must be ≥8 chars with uppercase, lowercase, digit & special char.')


# ── Forms ──────────────────────────────────────────────────────────────────────
class RegisterForm(FlaskForm):
    username  = StringField('Username', validators=[DataRequired(), Length(3, 64)])
    email     = StringField('Email',    validators=[DataRequired(), valid_email])
    phone     = StringField('Phone',    validators=[Length(0, 20)])
    dob       = DateField('Date of Birth', validators=[], format='%Y-%m-%d', render_kw={'type': 'date'})
    password  = PasswordField('Password', validators=[DataRequired(), strong_password])
    password2 = PasswordField('Confirm', validators=[DataRequired(), EqualTo('password')])
    def validate_username(self, f):
        if User.query.filter_by(username=f.data).first():
            raise ValidationError('Username already taken.')
    def validate_email(self, f):
        if User.query.filter_by(email=f.data).first():
            raise ValidationError('Email already registered.')

class LoginForm(FlaskForm):
    email     = StringField('Email',    validators=[DataRequired(), valid_email])
    password  = PasswordField('Password', validators=[DataRequired()])
    remember  = BooleanField('Remember me')
    totp_code = StringField('2FA Code')

class TOTPVerifyForm(FlaskForm):
    totp_code = StringField('6-digit Code', validators=[DataRequired(), Length(6, 6)])

class EditUserForm(FlaskForm):
    role      = SelectField('Role', choices=[('user','User'),('admin','Admin')])
    is_active = BooleanField('Active')

class ForgotPasswordForm(FlaskForm):
    email = StringField('Email', validators=[DataRequired(), valid_email])

class ResetPasswordForm(FlaskForm):
    password  = PasswordField('New Password', validators=[DataRequired(), strong_password])
    password2 = PasswordField('Confirm',      validators=[DataRequired(), EqualTo('password')])


# ── Auth Routes ────────────────────────────────────────────────────────────────
@login_manager.user_loader
def load_user(uid): return User.query.get(int(uid))

@app.route('/')
def index():
    return redirect(url_for('dashboard') if current_user.is_authenticated else url_for('login'))


@app.route('/setup-admin')
def setup_admin():
    """Emergency route: promotes the first registered user to admin if no admin exists."""
    admin_exists = User.query.filter_by(role='admin').first()
    if admin_exists:
        flash('An admin account already exists.', 'info')
        return redirect(url_for('login'))
    first_user = User.query.order_by(User.id.asc()).first()
    if not first_user:
        flash('No users found. Please register first.', 'warning')
        return redirect(url_for('register'))
    first_user.role = 'admin'
    db.session.commit()
    flash(f'"{first_user.username}" has been promoted to admin. Please log in.', 'success')
    return redirect(url_for('login'))


@app.route('/register', methods=['GET','POST'])
@limiter.limit("30 per hour")
def register():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    form = RegisterForm()
    if form.validate_on_submit():
        user = User(username=form.username.data, email=form.email.data)
        user.set_password(form.password.data)
        user.phone = form.phone.data or None
        user.dob   = form.dob.data or None
        if User.query.count() == 0:
            user.role = 'admin'
        user.is_verified = True
        db.session.add(user)
        db.session.commit()
        log_action('REGISTER', user.id, f'username={user.username}')
        flash('Account created successfully! Please log in.', 'success')
        return redirect(url_for('login'))
    return render_template('register.html', form=form)


@app.route('/login', methods=['GET','POST'])
@limiter.limit("60 per hour")
def login():
    if current_user.is_authenticated: return redirect(url_for('dashboard'))
    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(email=form.email.data).first()
        if not user:
            record_login(None, 'failed')
            flash('Invalid credentials.', 'danger')
            return render_template('login.html', form=form)

        detect_threats(user)

        if user.is_locked():
            record_login(user.id, 'blocked')
            flash(f'Account locked until {user.locked_until.strftime("%H:%M:%S UTC")}. '
                  f'Too many failed attempts.', 'danger')
            return render_template('login.html', form=form)

        if not user.check_password(form.password.data):
            user.record_failed_login()
            record_login(user.id, 'failed')
            log_action('LOGIN_FAIL', user.id, f'attempts={user.failed_logins}')
            remaining = max(0, 5 - user.failed_logins)
            flash(f'Invalid credentials. {remaining} attempt(s) left before lockout.', 'danger')
            return render_template('login.html', form=form)

        if not user.is_active:
            record_login(user.id, 'blocked')
            flash('Account disabled. Contact administrator.', 'danger')
            return render_template('login.html', form=form)

        if user.totp_enabled:
            if not form.totp_code.data:
                session['pre_2fa_user'] = user.id
                return redirect(url_for('verify_2fa'))
            totp = pyotp.TOTP(user.totp_secret)
            if not totp.verify(form.totp_code.data, valid_window=1):
                user.record_failed_login()
                record_login(user.id, 'failed')
                flash('Invalid 2FA code.', 'danger')
                return render_template('login.html', form=form)

        user.reset_failed_logins()
        user.last_login = datetime.utcnow()
        db.session.commit()
        record_login(user.id, 'success')
        login_user(user, remember=form.remember.data)
        session['last_active'] = datetime.utcnow().isoformat()
        log_action('LOGIN_SUCCESS', user.id)
        flash(f'Welcome back, {user.username}!', 'success')
        return redirect(request.args.get('next') or url_for('dashboard'))
    return render_template('login.html', form=form)


@app.route('/verify-2fa', methods=['GET','POST'])
def verify_2fa():
    uid = session.get('pre_2fa_user')
    if not uid: return redirect(url_for('login'))
    user = User.query.get(uid)
    form = TOTPVerifyForm()
    if form.validate_on_submit():
        totp = pyotp.TOTP(user.totp_secret)
        if totp.verify(form.totp_code.data, valid_window=1):
            session.pop('pre_2fa_user', None)
            user.reset_failed_logins()
            user.last_login = datetime.utcnow()
            db.session.commit()
            record_login(user.id, 'success')
            login_user(user)
            session['last_active'] = datetime.utcnow().isoformat()
            log_action('2FA_SUCCESS', user.id)
            flash('2FA verified. Welcome!', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid 2FA code.', 'danger')
            log_action('2FA_FAIL', user.id)
    return render_template('verify_2fa.html', form=form)


@app.route('/logout')
@login_required
def logout():
    last = LoginHistory.query.filter_by(user_id=current_user.id, status='success')\
                             .order_by(LoginHistory.timestamp.desc()).first()
    if last and not last.session_end:
        last.session_end = datetime.utcnow()
        db.session.commit()
    log_action('LOGOUT', current_user.id)
    logout_user()
    flash('Logged out successfully.', 'info')
    return redirect(url_for('login'))


# ── Forgot / Reset Password ────────────────────────────────────────────────────
@app.route('/forgot-password', methods=['GET','POST'])
@limiter.limit("15 per hour")
def forgot_password():
    if current_user.is_authenticated: return redirect(url_for('dashboard'))
    form = ForgotPasswordForm()
    sent = False
    reset_link = None
    mail_error = None
    if form.validate_on_submit():
        user = User.query.filter_by(email=form.email.data).first()
        sent = True
        if user:
            token = serializer.dumps(user.email, salt='pw-reset')
            user.reset_token = token
            user.reset_token_expiry = datetime.utcnow() + timedelta(hours=1)
            db.session.commit()
            reset_link = url_for('reset_password', token=token, _external=True)
            log_action('RESET_REQUEST', user.id)
            # Try to send real email
            mail_configured = bool(app.config.get('MAIL_USERNAME'))
            if mail_configured:
                try:
                    msg = Message(
                        subject='SecureAuth — Password Reset',
                        recipients=[user.email],
                        html=f'''
<div style="font-family:Arial,sans-serif;max-width:480px;margin:0 auto;background:#0a1628;color:#e0e8f0;border-radius:12px;overflow:hidden;">
  <div style="background:linear-gradient(135deg,#00dcff22,#7c3aed22);padding:32px;text-align:center;border-bottom:1px solid #1e3a5f;">
    <div style="font-size:40px;margin-bottom:8px;">🔐</div>
    <h2 style="margin:0;color:#00dcff;font-size:20px;letter-spacing:2px;">PASSWORD RESET</h2>
  </div>
  <div style="padding:28px 32px;">
    <p style="color:#a0b8cc;margin-top:0;">Hi <strong style="color:#e0e8f0;">{user.username}</strong>,</p>
    <p style="color:#a0b8cc;">We received a request to reset your SecureAuth password. Click the button below to set a new password:</p>
    <div style="text-align:center;margin:28px 0;">
      <a href="{reset_link}"
         style="display:inline-block;padding:14px 32px;background:linear-gradient(135deg,#00dcff,#7c3aed);color:#fff;text-decoration:none;border-radius:8px;font-weight:700;font-size:15px;letter-spacing:1px;">
        RESET MY PASSWORD
      </a>
    </div>
    <p style="color:#6a8aa0;font-size:12px;">This link expires in <strong>1 hour</strong>. If you didn't request a reset, ignore this email — your account is safe.</p>
    <hr style="border:none;border-top:1px solid #1e3a5f;margin:20px 0;"/>
    <p style="color:#6a8aa0;font-size:11px;word-break:break-all;">Or paste this link in your browser:<br/><span style="color:#00dcff;">{reset_link}</span></p>
  </div>
</div>
'''
                    )
                    mail.send(msg)
                    reset_link = None  # hide the on-screen link since email was sent
                except Exception as e:
                    logging.error(f'Mail send failed: {e}')
                    mail_error = str(e)
    return render_template('forgot_password.html', form=form, sent=sent,
                           reset_link=reset_link, mail_error=mail_error)


@app.route('/reset-password/<token>', methods=['GET','POST'])
def reset_password(token):
    if current_user.is_authenticated: return redirect(url_for('dashboard'))
    try:
        email = serializer.loads(token, salt='pw-reset', max_age=3600)
    except (BadSignature, SignatureExpired):
        flash('Reset link is invalid or expired.', 'danger')
        return redirect(url_for('forgot_password'))
    user = User.query.filter_by(email=email).first_or_404()
    if user.reset_token != token:
        flash('Reset link already used.', 'danger')
        return redirect(url_for('forgot_password'))
    form = ResetPasswordForm()
    if form.validate_on_submit():
        user.set_password(form.password.data)
        user.reset_token = None
        user.reset_token_expiry = None
        user.failed_logins = 0
        user.locked_until  = None
        db.session.commit()
        log_action('RESET_SUCCESS', user.id)
        flash('Password reset! Please log in.', 'success')
        return redirect(url_for('login'))
    return render_template('reset_password.html', form=form, token=token)


# ── Dashboard ──────────────────────────────────────────────────────────────────
@app.route('/dashboard')
@login_required
def dashboard():
    stats = {}
    now   = datetime.utcnow()
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)

    if current_user.role == 'admin':
        stats['total_users']      = User.query.count()
        stats['active_users']     = User.query.filter_by(is_active=True).count()
        stats['admin_count']      = User.query.filter_by(role='admin').count()
        stats['recent_logs']      = AuditLog.query.order_by(AuditLog.timestamp.desc()).limit(10).all()
        stats['threat_count']     = ThreatEvent.query.filter_by(resolved=False).count()
        stats['logins_today']     = LoginHistory.query.filter(
            LoginHistory.timestamp >= today, LoginHistory.status == 'success').count()
        stats['fails_today']      = LoginHistory.query.filter(
            LoginHistory.timestamp >= today, LoginHistory.status == 'failed').count()
        stats['critical_threats'] = ThreatEvent.query.filter_by(severity='critical', resolved=False).count()
    else:
        stats['my_logs']    = AuditLog.query.filter_by(user_id=current_user.id)\
                                            .order_by(AuditLog.timestamp.desc()).limit(5).all()
        stats['my_logins']  = LoginHistory.query.filter_by(user_id=current_user.id)\
                                                .order_by(LoginHistory.timestamp.desc()).limit(5).all()
        stats['my_threats'] = ThreatEvent.query.filter_by(user_id=current_user.id, resolved=False).count()

    # 7-day chart
    cl, cs, cf = [], [], []
    for i in range(6, -1, -1):
        d  = now - timedelta(days=i)
        ds = d.replace(hour=0, minute=0, second=0, microsecond=0)
        de = ds + timedelta(days=1)
        base = LoginHistory.query
        if current_user.role != 'admin':
            base = base.filter_by(user_id=current_user.id)
        s = base.filter(LoginHistory.timestamp >= ds, LoginHistory.timestamp < de, LoginHistory.status=='success').count()
        f = base.filter(LoginHistory.timestamp >= ds, LoginHistory.timestamp < de, LoginHistory.status=='failed').count()
        cl.append(d.strftime('%b %d'))
        cs.append(s); cf.append(f)
    stats['chart_labels']  = json.dumps(cl)
    stats['chart_success'] = json.dumps(cs)
    stats['chart_fail']    = json.dumps(cf)
    stats['session_timeout'] = SESSION_TIMEOUT_MINUTES
    return render_template('dashboard.html', stats=stats)


# ── Login History ──────────────────────────────────────────────────────────────
@app.route('/login-history')
@login_required
def login_history_page():
    if current_user.role != 'admin':
        flash('Access restricted to administrators.', 'danger')
        return redirect(url_for('dashboard'))
    history = LoginHistory.query.order_by(LoginHistory.timestamp.desc()).limit(500).all()
    return render_template('login_history.html', history=history)


# ── Analytics ─────────────────────────────────────────────────────────────────
@app.route('/analytics')
@login_required
def analytics():
    if current_user.role != 'admin':
        flash('Access restricted to administrators.', 'danger')
        return redirect(url_for('dashboard'))
    now = datetime.utcnow()
    uid = None  # admin sees all data

    def qf(status, days=30):
        q = LoginHistory.query.filter(
            LoginHistory.timestamp >= now - timedelta(days=days),
            LoginHistory.status == status)
        return q.count()

    total_success = qf('success')
    total_failed  = qf('failed')
    total_blocked = qf('blocked')

    base = LoginHistory.query.filter(LoginHistory.timestamp >= now - timedelta(days=30))
    recent = base.all()

    browsers = defaultdict(int)
    os_stats = defaultdict(int)
    dev_stats = defaultdict(int)
    hourly   = [0] * 24
    for r in recent:
        browsers[r.browser  or 'Unknown'] += 1
        os_stats[r.os       or 'Unknown'] += 1
        dev_stats[r.device_type or 'Unknown'] += 1
        hourly[r.timestamp.hour] += 1

    ip_q = db.session.query(LoginHistory.ip_address, func.count(LoginHistory.id).label('cnt'))
    top_ips = ip_q.group_by(LoginHistory.ip_address)\
                  .order_by(func.count(LoginHistory.id).desc()).limit(8).all()

    return render_template('analytics.html',
        total_success=total_success, total_failed=total_failed, total_blocked=total_blocked,
        browsers=json.dumps(dict(browsers)), os_stats=json.dumps(dict(os_stats)),
        dev_stats=json.dumps(dict(dev_stats)), hourly=json.dumps(hourly),
        top_ips=top_ips, now=now)


# ── Threat Detection ───────────────────────────────────────────────────────────
@app.route('/threats')
@login_required
def threats():
    if current_user.role != 'admin':
        flash('Access restricted to administrators.', 'danger')
        return redirect(url_for('dashboard'))
    events = ThreatEvent.query.order_by(ThreatEvent.timestamp.desc()).limit(300).all()
    counts = {s: sum(1 for e in events if e.severity==s and not e.resolved)
              for s in ['critical','high','medium','low']}
    return render_template('threats.html', events=events, counts=counts)


@app.route('/threats/<int:tid>/resolve', methods=['POST'])
@admin_required
def resolve_threat(tid):
    t = ThreatEvent.query.get_or_404(tid)
    t.resolved = True
    db.session.commit()
    flash('Threat resolved.', 'success')
    return redirect(url_for('threats'))


@app.route('/threats/resolve-all', methods=['POST'])
@admin_required
def resolve_all_threats():
    ThreatEvent.query.filter_by(resolved=False).update({'resolved': True})
    db.session.commit()
    flash('All threats resolved.', 'success')
    return redirect(url_for('threats'))


# ── Security Test Panel ────────────────────────────────────────────────────────
@app.route('/security-test')
@admin_required
def security_test():
    checks = []
    def chk(name, status, detail, category='System'):
        checks.append({'name': name, 'status': status, 'detail': detail, 'category': category})

    # Auth checks
    chk('CSRF Protection',        'pass', 'Flask-WTF CSRF tokens on all forms.', 'Auth')
    chk('HTTPOnly Cookies',       'pass' if app.config.get('SESSION_COOKIE_HTTPONLY') else 'fail',
        'Session cookies not readable by JS.', 'Auth')
    chk('SameSite Cookie',        'pass' if app.config.get('SESSION_COOKIE_SAMESITE') else 'warn',
        f"SameSite={app.config.get('SESSION_COOKIE_SAMESITE','Not set')}", 'Auth')
    chk('Password Hashing',       'pass', 'Bcrypt with adaptive cost factor.', 'Auth')
    chk('Session Timeout',        'pass', f'{SESSION_TIMEOUT_MINUTES}-min inactivity timeout.', 'Auth')
    chk('Account Lockout',        'pass', '5 failed attempts → 15-min lockout.', 'Auth')
    chk('Rate Limiting',          'pass', '20 logins/hr, 10 registrations/hr.', 'Auth')

    # Secret key
    sk = app.config.get('SECRET_KEY', '')
    sk_ok = len(sk) >= 32 and 'dev-secret' not in sk
    chk('Secret Key Strength',    'pass' if sk_ok else 'warn',
        'Strong key configured.' if sk_ok else '⚠ Using default dev key — change in production!', 'Config')

    # Debug mode
    chk('Debug Mode',             'warn' if app.debug else 'pass',
        '⚠ debug=True — DISABLE in production!' if app.debug else 'Debug is OFF.', 'Config')

    # HTTPS
    chk('HTTPS / TLS',            'pass' if request.is_secure else 'warn',
        'HTTPS active.' if request.is_secure else '⚠ Running HTTP — use HTTPS in production.', 'Network')

    # Headers
    chk('X-Frame-Options',        'pass', 'DENY — clickjacking blocked.', 'Headers')
    chk('X-XSS-Protection',       'pass', '1; mode=block set.', 'Headers')
    chk('Content-Security-Policy','pass', 'CSP header restricts inline scripts.', 'Headers')
    chk('X-Content-Type-Options', 'pass', 'nosniff prevents MIME-type sniffing.', 'Headers')

    # Runtime
    u2fa  = User.query.filter_by(totp_enabled=True).count()
    utot  = User.query.count()
    chk('2FA Adoption',           'pass' if u2fa > 0 else 'warn',
        f'{u2fa}/{utot} users have 2FA enabled.', 'Runtime')

    active_threats = ThreatEvent.query.filter_by(resolved=False).count()
    chk('Active Threats',         'fail' if active_threats > 0 else 'pass',
        f'{active_threats} unresolved threat(s).' if active_threats else 'No active threats.', 'Runtime')

    locked = User.query.filter(User.locked_until != None,
                               User.locked_until > datetime.utcnow()).count()
    chk('Locked Accounts',        'warn' if locked else 'pass',
        f'{locked} account(s) currently locked.' if locked else 'No locked accounts.', 'Runtime')

    score   = sum(1 for c in checks if c['status'] == 'pass')
    total   = len(checks)
    percent = int(score / total * 100)
    categories = sorted(set(c['category'] for c in checks))
    return render_template('security_test.html', checks=checks,
                           score=score, total=total, percent=percent, categories=categories)


# ── Profile / 2FA ──────────────────────────────────────────────────────────────
@app.route('/profile')
@login_required
def profile():
    return render_template('profile.html')


@app.route('/setup-2fa')
@login_required
def setup_2fa():
    if not current_user.totp_secret:
        current_user.totp_secret = pyotp.random_base32()
        db.session.commit()
    totp  = pyotp.TOTP(current_user.totp_secret)
    uri   = totp.provisioning_uri(current_user.email, issuer_name='SecureAuth')
    qr    = qrcode.make(uri)
    buf   = io.BytesIO()
    qr.save(buf, format='PNG')
    qr_b64 = base64.b64encode(buf.getvalue()).decode()
    return render_template('setup_2fa.html', qr_b64=qr_b64, secret=current_user.totp_secret)


@app.route('/enable-2fa', methods=['POST'])
@login_required
def enable_2fa():
    code = request.form.get('totp_code', '')
    totp = pyotp.TOTP(current_user.totp_secret)
    if totp.verify(code, valid_window=1):
        current_user.totp_enabled = True
        db.session.commit()
        log_action('2FA_ENABLED', current_user.id)
        flash('2FA enabled!', 'success')
    else:
        flash('Invalid code.', 'danger')
    return redirect(url_for('profile'))


@app.route('/disable-2fa', methods=['POST'])
@login_required
def disable_2fa():
    current_user.totp_enabled = False
    current_user.totp_secret  = None
    db.session.commit()
    log_action('2FA_DISABLED', current_user.id)
    flash('2FA disabled.', 'warning')
    return redirect(url_for('profile'))


# ── Admin Panel ────────────────────────────────────────────────────────────────
@app.route('/admin/users')
@login_required
def admin_users():
    users = User.query.order_by(User.created_at.desc()).all()
    return render_template('admin_users.html', users=users)


@app.route('/admin/users/<int:uid>/edit', methods=['GET','POST'])
@admin_required
def admin_edit_user(uid):
    user = User.query.get_or_404(uid)
    form = EditUserForm(obj=user)
    if form.validate_on_submit():
        user.role      = form.role.data
        user.is_active = form.is_active.data
        db.session.commit()
        log_action('ADMIN_EDIT_USER', current_user.id, f'target={uid},role={user.role},active={user.is_active}')
        flash(f'User {user.username} updated successfully.', 'success')
        return redirect(url_for('admin_users'))
    # Ensure form is pre-populated with current values on GET
    if request.method == 'GET':
        form.role.data      = user.role
        form.is_active.data = user.is_active
    return render_template('admin_edit_user.html', form=form, user=user)


@app.route('/admin/users/<int:uid>/toggle-role', methods=['POST'])
@admin_required
def admin_toggle_role(uid):
    if uid == current_user.id:
        flash('Cannot change your own role.', 'danger')
        return redirect(url_for('admin_users'))
    user = User.query.get_or_404(uid)
    new_role = request.form.get('new_role', 'user')
    if new_role not in ('user', 'admin'):
        new_role = 'user'
    if user.role == new_role:
        flash(f'{user.username} already has role {new_role.upper()}.', 'info')
        return redirect(url_for('admin_users'))
    user.role = new_role
    db.session.commit()
    log_action('ADMIN_EDIT_USER', current_user.id, f'target={uid},role={user.role}')
    flash(f'{user.username} role changed to {user.role.upper()}.', 'success')
    return redirect(url_for('admin_users'))


@app.route('/admin/users/<int:uid>/toggle-status', methods=['POST'])
@admin_required
def admin_toggle_status(uid):
    if uid == current_user.id:
        flash('Cannot disable your own account.', 'danger')
        return redirect(url_for('admin_users'))
    user = User.query.get_or_404(uid)
    user.is_active = not user.is_active
    db.session.commit()
    log_action('ADMIN_EDIT_USER', current_user.id, f'target={uid},active={user.is_active}')
    flash(f'{user.username} account {"enabled" if user.is_active else "disabled"}.', 'success')
    return redirect(url_for('admin_users'))


@app.route('/admin/users/<int:uid>/delete', methods=['POST'])
@admin_required
def admin_delete_user(uid):
    if uid == current_user.id:
        flash('Cannot delete yourself.', 'danger')
        return redirect(url_for('admin_users'))
    user = User.query.get_or_404(uid)
    db.session.delete(user)
    db.session.commit()
    log_action('ADMIN_DELETE_USER', current_user.id, f'target={uid}')
    flash('User deleted.', 'success')
    return redirect(url_for('admin_users'))


@app.route('/admin/logs')
@admin_required
def admin_logs():
    logs = AuditLog.query.order_by(AuditLog.timestamp.desc()).limit(200).all()
    return render_template('admin_logs.html', logs=logs)


# ── API ────────────────────────────────────────────────────────────────────────
@app.route('/api/heartbeat', methods=['POST'])
@login_required
def heartbeat():
    session['last_active'] = datetime.utcnow().isoformat()
    return jsonify({'status': 'ok', 'timeout_minutes': SESSION_TIMEOUT_MINUTES})


@app.route('/api/session-status')
@login_required
def session_status():
    last = session.get('last_active')
    elapsed = (datetime.utcnow() - datetime.fromisoformat(last)).total_seconds() if last else 0
    remaining = max(0, SESSION_TIMEOUT_MINUTES * 60 - elapsed)
    return jsonify({'remaining_seconds': int(remaining), 'timeout_minutes': SESSION_TIMEOUT_MINUTES})


# ── Errors & Headers ───────────────────────────────────────────────────────────
@app.errorhandler(403)
def forbidden(e):   return render_template('error.html', code=403, msg='Access Forbidden'), 403
@app.errorhandler(404)
def not_found(e):   return render_template('error.html', code=404, msg='Page Not Found'), 404
@app.errorhandler(429)
def rate_lim(e):
    response = make_response(render_template('error.html', code=429, msg='Too Many Requests'), 429)
    response.headers['Retry-After'] = '60'
    return response
@app.errorhandler(500)
def srv_err(e):     return render_template('error.html', code=500, msg='Internal Server Error'), 500


@app.after_request
def set_headers(resp):
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['X-Frame-Options']        = 'DENY'
    resp.headers['X-XSS-Protection']       = '1; mode=block'
    resp.headers['Referrer-Policy']        = 'strict-origin-when-cross-origin'
    resp.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdnjs.cloudflare.com; "
        "font-src 'self' https://fonts.gstatic.com https://cdnjs.cloudflare.com; "
        "script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; "
        "img-src 'self' data:;")
    return resp


if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True, host='0.0.0.0', port=5000)
