import re
import sqlite3
from datetime import datetime
from functools import wraps

from flask import (Flask, render_template, request, redirect,
                   url_for, flash, g)
from flask_login import (LoginManager, UserMixin, login_user,
                         logout_user, login_required, current_user)
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
application = app
app.secret_key = 'lab4-secret-key-2024'

DATABASE = 'db.sqlite3'

# ── Flask-Login ──────────────────────────────────────────────────────────────
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message = 'Для доступа необходимо пройти аутентификацию.'
login_manager.login_message_category = 'warning'


class User(UserMixin):
    def __init__(self, row):
        self.id       = row['id']
        self.login    = row['login']
        self.password = row['password']
        self.last_name  = row['last_name']
        self.first_name = row['first_name']
        self.middle_name = row['middle_name']
        self.role_id  = row['role_id']


@login_manager.user_loader
def load_user(user_id):
    row = db_query('SELECT * FROM users WHERE id=?', (user_id,), one=True)
    return User(row) if row else None


# ── DB helpers ───────────────────────────────────────────────────────────────
def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(e=None):
    db = g.pop('db', None)
    if db:
        db.close()


def db_query(sql, args=(), one=False, commit=False):
    db = get_db()
    cur = db.execute(sql, args)
    if commit:
        db.commit()
        return cur.lastrowid
    rv = cur.fetchone() if one else cur.fetchall()
    return rv


# ── Validation ───────────────────────────────────────────────────────────────
def validate_login(login_val):
    if not login_val:
        return 'Поле не может быть пустым.'
    if len(login_val) < 5:
        return 'Логин должен содержать не менее 5 символов.'
    if not re.fullmatch(r'[A-Za-z0-9]+', login_val):
        return 'Логин должен состоять только из латинских букв и цифр.'
    return None


def validate_password(pwd):
    if not pwd:
        return 'Поле не может быть пустым.'
    if len(pwd) < 8:
        return 'Пароль должен содержать не менее 8 символов.'
    if len(pwd) > 128:
        return 'Пароль не может быть длиннее 128 символов.'
    if ' ' in pwd:
        return 'Пароль не должен содержать пробелы.'
    if not re.search(r'[A-ZА-ЯЁ]', pwd):
        return 'Пароль должен содержать хотя бы одну заглавную букву.'
    if not re.search(r'[a-zа-яё]', pwd):
        return 'Пароль должен содержать хотя бы одну строчную букву.'
    if not re.search(r'[0-9]', pwd):
        return 'Пароль должен содержать хотя бы одну цифру.'
    allowed = r"[A-Za-zА-ЯЁа-яё0-9~!?@#$%^&*_\-+()\[\]{}<>/\\|\"'.,;:]*"
    if not re.fullmatch(allowed, pwd):
        return 'Пароль содержит недопустимые символы.'
    return None


# ── Init DB ──────────────────────────────────────────────────────────────────
def init_db():
    with app.app_context():
        db = get_db()
        db.executescript('''
            CREATE TABLE IF NOT EXISTS roles (
                id   INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                description TEXT
            );
            CREATE TABLE IF NOT EXISTS users (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                login       TEXT NOT NULL UNIQUE,
                password    TEXT NOT NULL,
                last_name   TEXT,
                first_name  TEXT NOT NULL,
                middle_name TEXT,
                role_id     INTEGER REFERENCES roles(id),
                created_at  TEXT NOT NULL
            );
        ''')
        # Seed roles
        if not db.execute('SELECT 1 FROM roles').fetchone():
            db.executemany('INSERT INTO roles(name,description) VALUES(?,?)', [
                ('Администратор', 'Полный доступ к системе'),
                ('Пользователь',  'Обычный пользователь'),
                ('Модератор',     'Проверка контента'),
            ])
        # Seed admin user
        if not db.execute('SELECT 1 FROM users').fetchone():
            db.execute(
                'INSERT INTO users(login,password,first_name,last_name,role_id,created_at) VALUES(?,?,?,?,?,?)',
                ('admin',
                 generate_password_hash('Admin123'),
                 'Анастасия', 'Антипова', 1,
                 datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
            )
        db.commit()


init_db()


# ── Auth ─────────────────────────────────────────────────────────────────────
@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    if request.method == 'POST':
        login_val = request.form.get('login', '').strip()
        password  = request.form.get('password', '')
        remember  = request.form.get('remember') == 'on'
        row = db_query('SELECT * FROM users WHERE login=?', (login_val,), one=True)
        if row and check_password_hash(row['password'], password):
            login_user(User(row), remember=remember)
            flash('Вы успешно вошли в систему!', 'success')
            return redirect(request.args.get('next') or url_for('index'))
        flash('Неверный логин или пароль.', 'danger')
    return render_template('login.html')


@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('Вы вышли из системы.', 'info')
    return redirect(url_for('index'))


# ── Users CRUD ───────────────────────────────────────────────────────────────
@app.route('/')
def index():
    users = db_query('''
        SELECT u.*, r.name AS role_name
        FROM users u LEFT JOIN roles r ON u.role_id = r.id
        ORDER BY u.id
    ''')
    return render_template('index.html', users=users)


@app.route('/users/<int:uid>')
def user_view(uid):
    user = db_query('''
        SELECT u.*, r.name AS role_name
        FROM users u LEFT JOIN roles r ON u.role_id = r.id
        WHERE u.id=?
    ''', (uid,), one=True)
    if not user:
        flash('Пользователь не найден.', 'danger')
        return redirect(url_for('index'))
    return render_template('user_view.html', user=user)


@app.route('/users/new', methods=['GET', 'POST'])
@login_required
def user_create():
    roles = db_query('SELECT * FROM roles')
    errors = {}
    form = {}

    if request.method == 'POST':
        form = request.form.to_dict()
        errors['login']      = validate_login(form.get('login', '').strip())
        errors['password']   = validate_password(form.get('password', ''))
        errors['first_name'] = None if form.get('first_name', '').strip() else 'Поле не может быть пустым.'
        errors['last_name']  = None if form.get('last_name', '').strip() else 'Поле не может быть пустым.'
        errors = {k: v for k, v in errors.items() if v}

        if not errors:
            try:
                db_query(
                    '''INSERT INTO users(login,password,first_name,last_name,middle_name,role_id,created_at)
                       VALUES(?,?,?,?,?,?,?)''',
                    (form['login'].strip(),
                     generate_password_hash(form['password']),
                     form['first_name'].strip(),
                     form.get('last_name', '').strip() or None,
                     form.get('middle_name', '').strip() or None,
                     form.get('role_id') or None,
                     datetime.now().strftime('%Y-%m-%d %H:%M:%S')),
                    commit=True
                )
                flash('Пользователь успешно создан.', 'success')
                return redirect(url_for('index'))
            except Exception as e:
                flash(f'Ошибка при сохранении: {e}', 'danger')

    return render_template('user_form.html', roles=roles, errors=errors,
                           form=form, is_create=True)


@app.route('/users/<int:uid>/edit', methods=['GET', 'POST'])
@login_required
def user_edit(uid):
    user = db_query('SELECT * FROM users WHERE id=?', (uid,), one=True)
    if not user:
        flash('Пользователь не найден.', 'danger')
        return redirect(url_for('index'))
    roles  = db_query('SELECT * FROM roles')
    errors = {}
    form   = dict(user) if request.method == 'GET' else request.form.to_dict()

    if request.method == 'POST':
        errors['first_name'] = None if form.get('first_name', '').strip() else 'Поле не может быть пустым.'
        errors['last_name']  = None if form.get('last_name', '').strip() else 'Поле не может быть пустым.'
        errors = {k: v for k, v in errors.items() if v}

        if not errors:
            try:
                db_query(
                    '''UPDATE users SET first_name=?,last_name=?,middle_name=?,role_id=?
                       WHERE id=?''',
                    (form['first_name'].strip(),
                     form.get('last_name', '').strip() or None,
                     form.get('middle_name', '').strip() or None,
                     form.get('role_id') or None,
                     uid),
                    commit=True
                )
                flash('Данные пользователя обновлены.', 'success')
                return redirect(url_for('index'))
            except Exception as e:
                flash(f'Ошибка при сохранении: {e}', 'danger')

    return render_template('user_form.html', roles=roles, errors=errors,
                           form=form, is_create=False, uid=uid)


@app.route('/users/<int:uid>/delete', methods=['POST'])
@login_required
def user_delete(uid):
    try:
        db_query('DELETE FROM users WHERE id=?', (uid,), commit=True)
        flash('Пользователь удалён.', 'success')
    except Exception as e:
        flash(f'Ошибка при удалении: {e}', 'danger')
    return redirect(url_for('index'))


# ── Change password ──────────────────────────────────────────────────────────
@app.route('/change-password', methods=['GET', 'POST'])
@login_required
def change_password():
    errors = {}
    if request.method == 'POST':
        old_pwd  = request.form.get('old_password', '')
        new_pwd  = request.form.get('new_password', '')
        new_pwd2 = request.form.get('new_password2', '')

        row = db_query('SELECT password FROM users WHERE id=?',
                       (current_user.id,), one=True)

        if not check_password_hash(row['password'], old_pwd):
            errors['old_password'] = 'Неверный старый пароль.'
        err = validate_password(new_pwd)
        if err:
            errors['new_password'] = err
        if new_pwd != new_pwd2:
            errors['new_password2'] = 'Пароли не совпадают.'

        if not errors:
            db_query('UPDATE users SET password=? WHERE id=?',
                     (generate_password_hash(new_pwd), current_user.id),
                     commit=True)
            flash('Пароль успешно изменён.', 'success')
            return redirect(url_for('index'))
        else:
            flash('Исправьте ошибки в форме.', 'danger')

    return render_template('change_password.html', errors=errors)
