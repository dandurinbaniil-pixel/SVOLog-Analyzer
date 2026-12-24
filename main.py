import sys
import re
import gzip
import hashlib
import math
import sqlite3
import traceback
import secrets
from contextlib import contextmanager
from pathlib import Path
from datetime import datetime
from collections import Counter, defaultdict

from PySide6.QtCore import Qt, QSettings, QThread, Signal, QTimer, QRectF
from PySide6.QtGui import (
    QFont, QIcon, QColor, QTextCursor, QTextCharFormat,
    QPainter, QPen, QLinearGradient
)
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QPushButton, QLabel, QFileDialog, QTableWidget, QTableWidgetItem,
    QMessageBox, QStackedWidget, QFrame, QLineEdit, QHeaderView,
    QDialog, QTextEdit, QComboBox, QCheckBox, QSpinBox, QGridLayout,
    QAbstractItemView, QProgressBar, QInputDialog
)

try:
    from svolog_ai import SVOAIPage
except Exception:
    SVOAIPage = None


APP_NAME = "SVOLog Analyzer"
APP_VERSION = "1.3.5"

DB_PATH = Path(__file__).with_name("svolog.db")
ICON_PATH = Path(__file__).with_name("assets") / "svolog_logo.svg"
BACKGROUND_PATH = Path(__file__).with_name("assets") / "airport_background.svg"

MACHINES = [
    "XCT",
    "EDTS",
    "EDX",
    "XCT100100Т",
    "ASVL C",
    "ASVL B",
]

MACHINE_ICONS = {
    "XCT": "🖥️",
    "EDTS": "🔎",
    "EDX": "📡",
    "XCT100100Т": "🧳",
    "ASVL C": "📷",
    "ASVL B": "📷",
}


# ============================================================
# AUTHENTICATION / USERS
# ============================================================

def hash_password(password, salt=None):

    if salt is None:
        salt = secrets.token_hex(16)

    result = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        200000
    ).hex()

    return salt, result


def verify_password(password, salt, password_hash):

    _, calculated = hash_password(password, salt)

    return secrets.compare_digest(
        calculated,
        password_hash
    )


def parse_expiration(value):

    if not value:
        return None

    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def user_is_expired(user):

    if user.get("is_admin"):
        return False

    expiration = parse_expiration(
        user.get("expires_at")
    )

    return bool(
        expiration and datetime.now() >= expiration
    )


@contextmanager
def db_connection():

    connection = sqlite3.connect(DB_PATH, timeout=30)

    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def init_database():

    with db_connection() as db:

        db.execute("""
            CREATE TABLE IF NOT EXISTS files (
                hash TEXT PRIMARY KEY,
                filename TEXT,
                loaded_at TEXT
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                started_at TEXT,
                period_from TEXT,
                period_to TEXT,
                file_count INTEGER,
                baggage_count INTEGER,
                good_count INTEGER,
                bad_count INTEGER,
                error_count INTEGER
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                is_admin INTEGER DEFAULT 0,
                active INTEGER DEFAULT 1,
                expires_at TEXT,
                created_at TEXT
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS user_machines (
                user_id INTEGER NOT NULL,
                machine TEXT NOT NULL,
                PRIMARY KEY (user_id, machine),
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                login_at TEXT NOT NULL,
                logout_at TEXT,
                duration_seconds INTEGER DEFAULT 0,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        """)

        # Первый администратор создаётся через мастер первоначальной
        # настройки. В исходниках больше нет общего пароля по умолчанию.


def database_has_users():

    with db_connection() as db:
        return db.execute(
            "SELECT 1 FROM users LIMIT 1"
        ).fetchone() is not None


def create_initial_admin(username, password):

    username = username.strip()

    if len(username) < 3:
        raise ValueError("Логин должен содержать минимум 3 символа.")

    if len(password) < 12:
        raise ValueError("Пароль должен содержать минимум 12 символов.")

    salt, password_hash = hash_password(password)

    with db_connection() as db:
        db.execute("""
            INSERT INTO users (
                username, password_hash, salt,
                is_admin, active, expires_at, created_at
            )
            VALUES (?, ?, ?, 1, 1, NULL, ?)
        """, (
            username,
            password_hash,
            salt,
            datetime.now().isoformat()
        ))


def get_user_by_id(user_id):

    with db_connection() as db:

        db.row_factory = sqlite3.Row

        row = db.execute(
            "SELECT * FROM users WHERE id = ?",
            (user_id,)
        ).fetchone()

        return dict(row) if row else None


def get_user_machines(user_id):

    with db_connection() as db:

        rows = db.execute("""
            SELECT machine
            FROM user_machines
            WHERE user_id = ?
        """, (user_id,)).fetchall()

    return {row[0] for row in rows}


def user_has_machine(user, machine):

    if user.get("is_admin"):
        return True

    return machine in get_user_machines(user["id"])


def authenticate_user(username, password):

    username = username.strip()

    with db_connection() as db:

        db.row_factory = sqlite3.Row

        row = db.execute("""
            SELECT *
            FROM users
            WHERE username = ?
        """, (username,)).fetchone()

    if not row:
        return None, "Неверный логин или пароль."

    user = dict(row)

    if not user["active"]:
        return None, "Учётная запись отключена администратором."

    if not verify_password(
        password,
        user["salt"],
        user["password_hash"]
    ):
        return None, "Неверный логин или пароль."

    if user_is_expired(user):
        return None, "Срок действия демо-доступа истёк."

    return user, None


def start_session(user_id):

    with db_connection() as db:

        cursor = db.execute("""
            INSERT INTO sessions (
                user_id,
                login_at,
                logout_at,
                duration_seconds
            )
            VALUES (?, ?, NULL, 0)
        """, (
            user_id,
            datetime.now().isoformat()
        ))

        return cursor.lastrowid


def finish_session(session_id):

    if not session_id:
        return

    with db_connection() as db:

        row = db.execute("""
            SELECT login_at
            FROM sessions
            WHERE id = ?
        """, (session_id,)).fetchone()

        if not row or not row[0]:
            return

        try:
            started = datetime.fromisoformat(row[0])
            duration = int(
                (datetime.now() - started).total_seconds()
            )
        except ValueError:
            duration = 0

        db.execute("""
            UPDATE sessions
            SET logout_at = ?,
                duration_seconds = ?
            WHERE id = ?
        """, (
            datetime.now().isoformat(),
            max(0, duration),
            session_id
        ))


class AirportBackgroundWidget(QWidget):

    def __init__(self, parent=None):
        super().__init__(parent)
        self.background_renderer = (
            QSvgRenderer(str(BACKGROUND_PATH), self)
            if BACKGROUND_PATH.exists()
            else None
        )

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        if self.background_renderer and self.background_renderer.isValid():
            self.background_renderer.render(painter, QRectF(self.rect()))
        else:
            painter.fillRect(self.rect(), QColor("#08172e"))
        painter.fillRect(self.rect(), QColor(4, 15, 32, 150))
        painter.end()

class MachineIconWidget(QWidget):

    def __init__(self, machine, parent=None):
        super().__init__(parent)
        self.machine = machine
        self.setFixedSize(76, 68)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)

    def paintEvent(self, event):

        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setPen(QPen(
            QColor("#EAF5FF"),
            2.8,
            Qt.PenStyle.SolidLine,
            Qt.PenCapStyle.RoundCap,
            Qt.PenJoinStyle.RoundJoin
        ))
        painter.setBrush(Qt.BrushStyle.NoBrush)

        if self.machine == "XCT":
            painter.drawRoundedRect(QRectF(13, 13, 48, 34), 5, 5)
            painter.drawLine(18, 20, 56, 20)
            painter.drawLine(20, 47, 20, 54)
            painter.drawLine(54, 47, 54, 54)
            painter.drawLine(13, 54, 61, 54)
            painter.drawLine(24, 28, 24, 38)
            painter.drawLine(32, 28, 32, 38)
            painter.drawLine(40, 28, 40, 38)

        elif self.machine == "EDTS":
            painter.drawRoundedRect(QRectF(11, 10, 54, 38), 5, 5)
            painter.drawLine(38, 48, 38, 57)
            painter.drawLine(26, 58, 50, 58)
            painter.drawEllipse(QRectF(29, 21, 18, 18))

        elif self.machine == "EDX":
            painter.drawEllipse(QRectF(23, 18, 30, 30))
            painter.drawEllipse(QRectF(32, 27, 12, 12))
            for angle in range(0, 360, 45):
                rad = math.radians(angle)
                x1 = 38 + 17 * math.cos(rad)
                y1 = 33 + 17 * math.sin(rad)
                x2 = 38 + 24 * math.cos(rad)
                y2 = 33 + 24 * math.sin(rad)
                painter.drawLine(int(x1), int(y1), int(x2), int(y2))

        elif self.machine == "XCT100100Т":
            x = 14
            widths = [2, 4, 2, 1, 4, 2, 3, 1, 4, 2, 1, 3, 2, 4, 1]
            for width in widths:
                painter.drawLine(x, 13, x, 55)
                x += width + 2

        else:
            painter.drawRoundedRect(QRectF(12, 17, 52, 34), 8, 8)
            painter.drawRoundedRect(QRectF(19, 11, 19, 8), 3, 3)
            painter.drawEllipse(QRectF(29, 22, 20, 20))
            painter.drawEllipse(QRectF(35, 28, 8, 8))
            painter.drawLine(54, 24, 61, 19)
            painter.drawLine(54, 43, 61, 48)

        painter.end()


# ============================================================
# LOGIN DIALOG
# ============================================================

class LoginDialog(QDialog):

    def __init__(self, parent=None):

        super().__init__(parent)

        self.background_renderer = (
            QSvgRenderer(str(BACKGROUND_PATH), self)
            if BACKGROUND_PATH.exists()
            else None
        )

        self.user = None

        self.setWindowTitle("Вход — SVOLog Analyzer")
        screen = QApplication.primaryScreen()
        if screen is not None:
            available = screen.availableGeometry()
            width = min(1440, max(980, available.width()))
            height = min(900, max(640, available.height()))
            self.resize(width, height)
            self.move(
                available.center().x() - width // 2,
                available.center().y() - height // 2
            )
        else:
            self.resize(1280, 800)

        self.setMinimumSize(980, 640)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)

        if ICON_PATH.exists():
            self.setWindowIcon(QIcon(str(ICON_PATH)))

        self.setStyleSheet("""
            QDialog { background: transparent; }
            QFrame#loginPanel {
                background: rgba(7, 22, 43, 232);
                border: 1px solid rgba(126, 181, 235, 155);
                border-radius: 18px;
            }
            QLineEdit {
                background: rgba(8, 31, 62, 220);
                border: 1px solid #315b88;
                border-radius: 9px;
                color: #f4f8ff;
                padding: 12px;
            }
            QPushButton#primary {
                background: #0878e8; border: 1px solid #2695ff;
                border-radius: 9px; color: white; font-weight: 800;
            }
            QPushButton#passwordToggle {
                background: rgba(8, 31, 62, 220);
                border: 1px solid #315b88;
                border-radius: 9px;
                color: #dcecff;
                font-size: 18px;
                padding: 0;
            }
            QPushButton#passwordToggle:hover {
                border-color: #2695ff;
                background: rgba(20, 57, 98, 235);
            }
        """)
        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.addStretch(1)

        panel = QFrame()
        panel.setObjectName("loginPanel")
        panel.setFixedWidth(470)
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(46, 42, 46, 38)
        layout.setSpacing(13)

        root_layout.addWidget(panel, 0, Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        root_layout.setContentsMargins(104, 0, 0, 0)
        root_layout.addStretch(1)

        logo = QLabel("SVO")
        logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        logo.setStyleSheet("""
            QLabel {
                background: #2677D4;
                color: white;
                border-radius: 24px;
                font-size: 36px;
                font-weight: 800;
                padding: 19px;
                border: 1px solid #5aa4f0;
            }
        """)

        layout.addWidget(logo, 0, Qt.AlignmentFlag.AlignHCenter)

        title = QLabel("SVOLog Analyzer")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title.setStyleSheet(
            "font-size: 24px; font-weight: 700;"
        )

        layout.addWidget(title)

        subtitle = QLabel("Система анализа и контроля оборудования")
        subtitle.setAlignment(Qt.AlignmentFlag.AlignCenter)
        subtitle.setStyleSheet("color: #8995A8;")

        layout.addWidget(subtitle)

        layout.addSpacing(8)

        self.login_input = QLineEdit()
        self.login_input.setPlaceholderText("Логин")
        self.login_input.setMinimumHeight(48)

        layout.addWidget(self.login_input)

        self.password_input = QLineEdit()
        self.password_input.setPlaceholderText("Пароль")
        self.password_input.setEchoMode(
            QLineEdit.EchoMode.Password
        )
        self.password_input.setMinimumHeight(48)

        self.password_input.returnPressed.connect(
            self.try_login
        )

        password_row = QHBoxLayout()
        password_row.setSpacing(8)
        password_row.addWidget(self.password_input, 1)

        self.password_toggle = QPushButton("◎")
        self.password_toggle.setObjectName("passwordToggle")
        self.password_toggle.setFixedSize(48, 48)
        self.password_toggle.setToolTip("Показать пароль")
        self.password_toggle.clicked.connect(
            self.toggle_password_visibility
        )
        password_row.addWidget(self.password_toggle)

        layout.addLayout(password_row)

        self.error_label = QLabel("")
        self.error_label.setWordWrap(True)
        self.error_label.setStyleSheet("color: #EF4444;")

        layout.addWidget(self.error_label)

        login_button = QPushButton("ВОЙТИ")
        login_button.setObjectName("primary")
        login_button.setMinimumHeight(48)
        login_button.clicked.connect(self.try_login)

        layout.addWidget(login_button)

        layout.addStretch()

        footer = QLabel(
            f"Версия {APP_VERSION}"
        )

        footer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        footer.setStyleSheet("color: #8995A8;")

        layout.addWidget(footer)

    def paintEvent(self, event):

        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        if self.background_renderer and self.background_renderer.isValid():
            self.background_renderer.render(painter, QRectF(self.rect()))
        else:
            painter.fillRect(self.rect(), QColor("#08172b"))

        painter.fillRect(self.rect(), QColor(3, 13, 27, 105))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(34, 150, 231, 24))
        painter.drawEllipse(-180, 400, 650, 420)
        painter.drawEllipse(760, -220, 650, 420)
        painter.end()

    def toggle_password_visibility(self):

        visible = (
            self.password_input.echoMode()
            == QLineEdit.EchoMode.Password
        )

        self.password_input.setEchoMode(
            QLineEdit.EchoMode.Normal
            if visible
            else QLineEdit.EchoMode.Password
        )

        self.password_toggle.setText("◉" if visible else "◎")
        self.password_toggle.setToolTip(
            "Скрыть пароль" if visible else "Показать пароль"
        )

    def try_login(self):

        username = self.login_input.text()
        password = self.password_input.text()

        if not username or not password:

            self.error_label.setText(
                "Введите логин и пароль."
            )

            return

        user, error = authenticate_user(
            username,
            password
        )

        if error:

            self.error_label.setText(error)
            self.password_input.clear()

            return

        self.user = user
        self.accept()


# ============================================================
# FIRST-RUN ADMIN SETUP
# ============================================================

class FirstRunSetupDialog(QDialog):

    def __init__(self, parent=None):

        super().__init__(parent)
        self.setWindowTitle("Первоначальная настройка — SVOLog Analyzer")
        self.setMinimumWidth(460)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 26, 28, 24)
        layout.setSpacing(12)

        title = QLabel("Создание администратора")
        title.setObjectName("heading")
        layout.addWidget(title)

        description = QLabel(
            "Это первый запуск приложения. Создайте личную "
            "учётную запись администратора. Пароль не задаётся "
            "заранее и не хранится в исходном коде."
        )
        description.setWordWrap(True)
        description.setObjectName("muted")
        layout.addWidget(description)

        layout.addWidget(QLabel("Имя пользователя"))
        self.username = QLineEdit()
        self.username.setPlaceholderText("Например, Administrator")
        layout.addWidget(self.username)

        layout.addWidget(QLabel("Пароль"))
        self.password = QLineEdit()
        self.password.setEchoMode(QLineEdit.EchoMode.Password)
        self.password.setPlaceholderText("Не менее 12 символов")
        layout.addWidget(self.password)

        layout.addWidget(QLabel("Повторите пароль"))
        self.confirm = QLineEdit()
        self.confirm.setEchoMode(QLineEdit.EchoMode.Password)
        self.confirm.setPlaceholderText("Повторите пароль")
        self.confirm.returnPressed.connect(self.create_account)
        layout.addWidget(self.confirm)

        buttons = QHBoxLayout()
        buttons.addStretch()

        create = QPushButton("Создать администратора")
        create.setObjectName("primary")
        create.clicked.connect(self.create_account)
        buttons.addWidget(create)
        layout.addLayout(buttons)

    def create_account(self):

        username = self.username.text().strip()
        password = self.password.text()

        if len(username) < 3:
            QMessageBox.warning(
                self, "Проверка", "Логин должен содержать минимум 3 символа."
            )
            return

        if len(password) < 12:
            QMessageBox.warning(
                self, "Проверка", "Пароль должен содержать минимум 12 символов."
            )
            return

        if password != self.confirm.text():
            QMessageBox.warning(
                self, "Проверка", "Пароли не совпадают."
            )
            return

        try:
            create_initial_admin(username, password)
        except sqlite3.IntegrityError:
            QMessageBox.warning(
                self, "Проверка", "Такой логин уже существует."
            )
            return
        except Exception as exc:
            QMessageBox.critical(
                self, APP_NAME, f"Не удалось создать администратора: {exc}"
            )
            return

        self.accept()


# ============================================================
# USER EDITOR
# ============================================================

class UserEditorDialog(QDialog):

    def __init__(self, user=None, parent=None):

        super().__init__(parent)

        self.user_data = user

        self.setWindowTitle(
            "Редактирование пользователя"
            if user else "Добавление пользователя"
        )

        self.resize(500, 570)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 20, 22, 20)
        layout.setSpacing(12)

        layout.addWidget(QLabel("Логин"))

        self.username = QLineEdit()
        self.username.setPlaceholderText("Например: Operator01")

        if user:
            self.username.setText(user["username"])

        layout.addWidget(self.username)

        layout.addWidget(QLabel("Пароль"))

        self.password = QLineEdit()
        self.password.setEchoMode(
            QLineEdit.EchoMode.Password
        )

        self.password.setPlaceholderText(
            "Новый пароль"
            if user else "Придумайте пароль"
        )

        layout.addWidget(self.password)

        layout.addWidget(QLabel(
            "Дата окончания доступа"
        ))

        self.expiration = QLineEdit()

        self.expiration.setPlaceholderText(
            "ГГГГ-ММ-ДД ЧЧ:ММ — пусто означает без срока"
        )

        if user and user.get("expires_at"):
            self.expiration.setText(user["expires_at"][:16].replace("T", " "))

        layout.addWidget(self.expiration)

        hint = QLabel(
            "Например: 2027-01-15 18:00. "
            "После указанного времени пользователь не сможет войти."
        )

        hint.setWordWrap(True)
        hint.setStyleSheet("color: #8995A8;")

        layout.addWidget(hint)

        layout.addWidget(QLabel("Доступные машины"))

        self.machine_checks = {}

        machine_grid = QGridLayout()

        current_machines = (
            get_user_machines(user["id"])
            if user else set()
        )

        for index, machine in enumerate(MACHINES):

            checkbox = QCheckBox(machine)
            checkbox.setChecked(
                machine in current_machines
            )

            self.machine_checks[machine] = checkbox

            machine_grid.addWidget(
                checkbox,
                index // 2,
                index % 2
            )

        layout.addLayout(machine_grid)

        self.active_checkbox = QCheckBox(
            "Учётная запись активна"
        )

        self.active_checkbox.setChecked(
            bool(user["active"]) if user else True
        )

        layout.addWidget(self.active_checkbox)

        layout.addStretch()

        buttons = QHBoxLayout()

        save = QPushButton("Сохранить")
        save.setObjectName("primary")
        save.clicked.connect(self.validate_and_accept)

        cancel = QPushButton("Отмена")
        cancel.clicked.connect(self.reject)

        buttons.addWidget(save)
        buttons.addWidget(cancel)

        layout.addLayout(buttons)

    def validate_and_accept(self):

        username = self.username.text().strip()
        password = self.password.text()
        expiration_text = self.expiration.text().strip()

        if not username:

            QMessageBox.warning(
                self,
                "Проверка",
                "Укажите логин."
            )

            return

        if not self.user_data and not password:

            QMessageBox.warning(
                self,
                "Проверка",
                "Укажите пароль."
            )

            return

        if expiration_text:

            try:
                expiration = datetime.strptime(
                    expiration_text,
                    "%Y-%m-%d %H:%M"
                )

                expiration_text = expiration.isoformat()

            except ValueError:

                QMessageBox.warning(
                    self,
                    "Неверная дата",
                    "Введите дату в формате ГГГГ-ММ-ДД ЧЧ:ММ."
                )

                return

        self.result_data = {

            "username": username,
            "password": password,
            "expires_at": expiration_text or None,

            "active": self.active_checkbox.isChecked(),

            "machines": {
                machine
                for machine, checkbox in self.machine_checks.items()
                if checkbox.isChecked()
            }

        }

        self.accept()


# ============================================================
# ADMIN PANEL
# ============================================================

class UserManagementDialog(QDialog):

    def __init__(self, parent=None):

        super().__init__(parent)

        self.setWindowTitle("Управление пользователями")
        self.resize(1150, 750)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        title = QLabel("Пользователи и доступ")
        title.setObjectName("heading")

        layout.addWidget(title)

        buttons = QHBoxLayout()

        add_button = QPushButton("＋ Добавить пользователя")
        add_button.setObjectName("primary")
        add_button.clicked.connect(self.add_user)

        edit_button = QPushButton("Изменить")
        edit_button.clicked.connect(self.edit_user)

        delete_button = QPushButton("Удалить")
        delete_button.clicked.connect(self.delete_user)

        refresh_button = QPushButton("Обновить")
        refresh_button.clicked.connect(self.refresh)

        buttons.addWidget(add_button)
        buttons.addWidget(edit_button)
        buttons.addWidget(delete_button)
        buttons.addWidget(refresh_button)
        buttons.addStretch()

        layout.addLayout(buttons)

        self.users_table = QTableWidget(0, 6)

        self.users_table.setHorizontalHeaderLabels([
            "Логин",
            "Тип",
            "Статус",
            "Доступ до",
            "Машины",
            "Создан"
        ])

        configure_table(self.users_table)

        self.users_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.ResizeToContents
        )

        self.users_table.horizontalHeader().setStretchLastSection(True)

        self.users_table.cellDoubleClicked.connect(
            lambda *_: self.edit_user()
        )

        layout.addWidget(self.users_table, 1)

        layout.addWidget(QLabel("История входов и времени работы"))

        self.sessions_table = QTableWidget(0, 5)

        self.sessions_table.setHorizontalHeaderLabels([
            "Пользователь",
            "Вход",
            "Выход",
            "Время работы",
            "Состояние"
        ])

        configure_table(self.sessions_table)

        self.sessions_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.ResizeToContents
        )

        self.sessions_table.horizontalHeader().setStretchLastSection(True)

        layout.addWidget(self.sessions_table, 1)

        self.refresh()

    def selected_user_id(self):

        row = self.users_table.currentRow()

        if row < 0:
            return None

        item = self.users_table.item(row, 0)

        return item.data(Qt.ItemDataRole.UserRole) if item else None

    def refresh(self):

        with db_connection() as db:

            db.row_factory = sqlite3.Row

            users = db.execute("""
                SELECT *
                FROM users
                ORDER BY is_admin DESC, username
            """).fetchall()

            self.users_table.setRowCount(0)

            for user_row in users:

                user = dict(user_row)
                machines = (
                    ["Все"]
                    if user["is_admin"]
                    else sorted(get_user_machines(user["id"]))
                )

                row = self.users_table.rowCount()
                self.users_table.insertRow(row)

                values = [
                    user["username"],
                    "Администратор" if user["is_admin"] else "Пользователь",
                    "Активен" if user["active"] else "Отключён",
                    user["expires_at"] or "Без ограничения",
                    ", ".join(machines) or "Нет доступа",
                    user["created_at"] or "—"
                ]

                for col, value in enumerate(values):

                    item = QTableWidgetItem(str(value))

                    if col == 0:
                        item.setData(
                            Qt.ItemDataRole.UserRole,
                            user["id"]
                        )

                    self.users_table.setItem(row, col, item)

            sessions = db.execute("""
                SELECT
                    sessions.*,
                    users.username
                FROM sessions
                JOIN users ON users.id = sessions.user_id
                ORDER BY sessions.id DESC
                LIMIT 300
            """).fetchall()

            self.sessions_table.setRowCount(0)

            for session in sessions:

                row = self.sessions_table.rowCount()
                self.sessions_table.insertRow(row)

                duration = int(session["duration_seconds"] or 0)

                if not session["logout_at"]:

                    try:
                        started = datetime.fromisoformat(
                            session["login_at"]
                        )

                        duration = int(
                            (datetime.now() - started).total_seconds()
                        )

                    except ValueError:
                        pass

                hours = duration // 3600
                minutes = (duration % 3600) // 60
                seconds = duration % 60

                values = [
                    session["username"],
                    session["login_at"],
                    session["logout_at"] or "В системе",
                    f"{hours:02}:{minutes:02}:{seconds:02}",
                    "Завершён" if session["logout_at"] else "Активен"
                ]

                for col, value in enumerate(values):

                    self.sessions_table.setItem(
                        row,
                        col,
                        QTableWidgetItem(str(value))
                    )

    def add_user(self):

        dialog = UserEditorDialog(parent=self)

        if dialog.exec() != QDialog.DialogCode.Accepted:
            return

        data = dialog.result_data

        salt, password_hash = hash_password(
            data["password"]
        )

        try:

            with db_connection() as db:

                cursor = db.execute("""
                    INSERT INTO users (
                        username,
                        password_hash,
                        salt,
                        is_admin,
                        active,
                        expires_at,
                        created_at
                    )
                    VALUES (?, ?, ?, 0, ?, ?, ?)
                """, (
                    data["username"],
                    password_hash,
                    salt,
                    int(data["active"]),
                    data["expires_at"],
                    datetime.now().isoformat()
                ))

                user_id = cursor.lastrowid

                for machine in data["machines"]:

                    db.execute("""
                        INSERT INTO user_machines (
                            user_id,
                            machine
                        )
                        VALUES (?, ?)
                    """, (user_id, machine))

        except sqlite3.IntegrityError:

            QMessageBox.warning(
                self,
                "Ошибка",
                "Пользователь с таким логином уже существует."
            )

            return

        self.refresh()

    def edit_user(self):

        user_id = self.selected_user_id()

        if not user_id:
            return

        user = get_user_by_id(user_id)

        if not user:
            return

        if user["is_admin"]:

            QMessageBox.information(
                self,
                "Защита администратора",
                "Учётную запись администратора нельзя изменять здесь."
            )

            return

        dialog = UserEditorDialog(user, self)

        if dialog.exec() != QDialog.DialogCode.Accepted:
            return

        data = dialog.result_data

        try:

            with db_connection() as db:

                if data["password"]:

                    salt, password_hash = hash_password(
                        data["password"]
                    )

                    db.execute("""
                        UPDATE users
                        SET username = ?,
                            password_hash = ?,
                            salt = ?,
                            active = ?,
                            expires_at = ?
                        WHERE id = ?
                    """, (
                        data["username"],
                        password_hash,
                        salt,
                        int(data["active"]),
                        data["expires_at"],
                        user_id
                    ))

                else:

                    db.execute("""
                        UPDATE users
                        SET username = ?,
                            active = ?,
                            expires_at = ?
                        WHERE id = ?
                    """, (
                        data["username"],
                        int(data["active"]),
                        data["expires_at"],
                        user_id
                    ))

                db.execute(
                    "DELETE FROM user_machines WHERE user_id = ?",
                    (user_id,)
                )

                for machine in data["machines"]:

                    db.execute("""
                        INSERT INTO user_machines (
                            user_id,
                            machine
                        )
                        VALUES (?, ?)
                    """, (user_id, machine))

        except sqlite3.IntegrityError:

            QMessageBox.warning(
                self,
                "Ошибка",
                "Такой логин уже занят."
            )

            return

        self.refresh()

    def delete_user(self):

        user_id = self.selected_user_id()

        if not user_id:
            return

        user = get_user_by_id(user_id)

        if not user:
            return

        if user["is_admin"]:
            return

        answer = QMessageBox.question(
            self,
            "Удаление пользователя",
            f"Удалить пользователя {user['username']}?"
        )

        if answer != QMessageBox.StandardButton.Yes:
            return

        with db_connection() as db:

            db.execute(
                "DELETE FROM user_machines WHERE user_id = ?",
                (user_id,)
            )

            db.execute(
                "DELETE FROM sessions WHERE user_id = ?",
                (user_id,)
            )

            db.execute(
                "DELETE FROM users WHERE id = ?",
                (user_id,)
            )

        self.refresh()


# ============================================================
# REGEX
# ============================================================

TIMESTAMP_RE = re.compile(
    r"\d{4}[-/]\d{2}[-/]\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?"
)

OID_RE = re.compile(r"\boid\s*=\s*(0x[0-9a-fA-F]+)\b", re.I)

OBJECT_PATTERNS = [
    re.compile(r"\bobjectNumber\s*=\s*(\d+)\b", re.I),
    re.compile(r"\bobject_nr\s*=\s*(\d+)\b", re.I),
    re.compile(r"\bobject\s*=\s*(\d+)\b", re.I),
    re.compile(r"\bkey\s*=\s*O_(\d+)\b", re.I),
]

BAG_ID_RE = re.compile(
    r'\b(?:bag_?id|bagID|bid|ms_bagid)\s*[:=]\s*["\']?'
    r'([A-Z]?\d{6,}_[A-Z0-9_]+)',
    re.I
)

ALIAS_PATTERNS = [
    re.compile(
        r"\b(?:bagIDAlias|bagIdAlias|alias|sid|ms_alias)"
        r"\s*[:=]\s*['\"]?([0-9]{8,14})",
        re.I
    ),
    re.compile(
        r"\bprojectInfo\s*=\s*['\"]?([0-9]{8,14})",
        re.I
    ),
]

# В длинном BER-коде первый ноль является префиксом.
# Идентификатор багажа — следующие за ним ровно 10 цифр.
# Например: 0555837092100000010000I000001N2N -> 5558370921.
BARCODE_RE = re.compile(
    r"\b0(\d{10})[A-Z0-9]{5,40}\b",
    re.I
)

HEX_BYTES_RE = re.compile(
    r"(?<![0-9A-Fa-f])"
    r"(?:[0-9A-Fa-f]{2}[ \t]+){7,}"
    r"[0-9A-Fa-f]{2}"
    r"(?![0-9A-Fa-f])"
)

ERROR_WORDS = re.compile(
    r"\b(ERROR|ERR|FATAL|CRITICAL)\b",
    re.I
)

IMPORTANT_ERRORS = (
    "CIL_ERROR_VIEW_NOT_CONSISTENT",
    "bad image quality",
    "NOPIC",
    "NOT_SCANNED",
)

SEND_BER_RE = re.compile(
    r"\bSend\s+ber\b.*?\bber_str\s*=\s*['\"]?([A-Z0-9]+)",
    re.I
)

STATUS_RE = re.compile(
    r"(1A2A|1N2N|1T2T|1T2N|1A2T|1A2R)\b",
    re.I
)

BAG_STATUS_RE = re.compile(
    r"\b0\d{10}[A-Z0-9]{5,40}?"
    r"(1A2A|1N2N|1T2T|1T2N|1A2T|1A2R)\b",
    re.I
)

SET_BER_RE = re.compile(
    r"\bSet\s+ber\s*:\s*.*?\bber\s*=\s*([A-Z0-9_]+)",
    re.I
)

LEVEL_RE = re.compile(
    r"\blevel\s*=\s*([A-Z0-9_-]+)",
    re.I
)


STATUS_COLORS = {
    "1A2A": QColor("#22C55E"),
    "1N2N": QColor("#EF4444"),
    "1T2T": QColor("#F97316"),
    "1T2N": QColor("#A855F7"),
    "1A2T": QColor("#A855F7"),
    "1A2R": QColor("#F97316"),
}


STATUS_NAMES = {
    "1A2A": "Успешный",
    "1N2N": "Проблемный",
    "1T2T": "Таймаут T/T",
    "1T2N": "Таймаут T/N",
    "1A2T": "Таймаут оператора",
    "1A2R": "Оператор отклонил",
}


# ============================================================
# PARSING
# ============================================================

def parse_timestamp(line):

    match = TIMESTAMP_RE.search(line)

    if not match:
        return None

    value = match.group(0)
    value = value.replace(",", ".").replace("/", "-")

    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def normalize_error(line):

    for phrase in IMPORTANT_ERRORS:
        if phrase.lower() in line.lower():
            return phrase

    value = re.sub(
        r"\d{4}[-/]\d{2}[-/]\d{2}",
        "<DATE>",
        line
    )

    value = re.sub(
        r"\d{2}:\d{2}:\d{2}(?:[.,]\d+)?",
        "<TIME>",
        value
    )

    value = re.sub(
        r"\b0x[0-9a-fA-F]+\b",
        "<HEX>",
        value
    )

    value = re.sub(r"\s+", " ", value).strip()

    return value[:220]


def read_log(path):

    path = Path(path)

    if path.suffix.lower() == ".gz":

        with gzip.open(
            path,
            "rt",
            encoding="utf-8",
            errors="replace"
        ) as file:

            return file.read()

    return path.read_bytes().decode(
        "utf-8-sig",
        errors="replace"
    )


def printable_ascii_from_hex(line):

    decoded = []

    for match in HEX_BYTES_RE.finditer(line):

        try:
            raw = bytes.fromhex(match.group(0))
            text = raw.decode("ascii")

        except (ValueError, UnicodeDecodeError):
            continue

        if (
            len(text) >= 8
            and sum(ch.isprintable() for ch in text) / len(text) > 0.9
        ):

            decoded.append(text)

    return decoded


def extract_identifiers(line):

    identifiers = set()

    for match in OID_RE.finditer(line):

        try:
            decimal = str(int(match.group(1).lower(), 16))

            identifiers.add("oid:" + decimal)
            identifiers.add("object:" + decimal)

        except ValueError:
            pass

    for pattern in OBJECT_PATTERNS:

        for match in pattern.finditer(line):

            identifiers.add(
                "object:" + str(int(match.group(1)))
            )

    for match in BAG_ID_RE.finditer(line):

        identifiers.add(
            "bagid:" + match.group(1).upper()
        )

    for pattern in ALIAS_PATTERNS:

        for match in pattern.finditer(line):

            identifiers.add(
                "alias:" + match.group(1)
            )

    for match in BARCODE_RE.finditer(line):

        barcode = match.group(1).upper()

        identifiers.add("barcode:" + barcode)
        identifiers.add("alias:" + barcode[:10])

    for decoded in printable_ascii_from_hex(line):

        for match in BARCODE_RE.finditer(decoded):

            barcode = match.group(1).upper()

            identifiers.add("barcode:" + barcode)
            identifiers.add("alias:" + barcode[:10])

    return identifiers


def extract_status(line):

    match = SEND_BER_RE.search(line)

    if match:
        ber_string = match.group(1).upper()
        status_match = STATUS_RE.search(ber_string)

        if status_match:
            return status_match.group(1).upper()

    # Some logs carry the final status inside the full BER payload itself.
    # Example: 0555837092100000010000I000001N2N.
    embedded_status = BAG_STATUS_RE.search(line)

    if embedded_status:
        return embedded_status.group(1).upper()

    return None


def extract_ber_reason(line):

    match = SET_BER_RE.search(line)

    if not match:
        return None

    reason = match.group(1).upper()

    level_match = LEVEL_RE.search(line)

    if level_match:
        return f"{reason} ({level_match.group(1)})"

    return reason


def is_evaluation_error(event):

    text = event["text"]

    if not re.search(r"\bSet\s+ber\s*:", text, re.I):
        return False

    reason = extract_ber_reason(text)

    if not reason:
        return False

    return (
        "NOPICTURE" in reason.upper()
        or "EVALUATION" in reason.upper()
    )


def is_error_line(line):

    return (
        bool(ERROR_WORDS.search(line))
        or any(
            phrase.lower() in line.lower()
            for phrase in IMPORTANT_ERRORS
        )
    )


# ============================================================
# UNION FIND
# ============================================================

class UnionFind:

    def __init__(self):
        self.parent = {}

    def add(self, value):

        if value not in self.parent:
            self.parent[value] = value

    def find(self, value):

        self.add(value)

        if self.parent[value] != value:

            self.parent[value] = self.find(
                self.parent[value]
            )

        return self.parent[value]

    def union(self, a, b):

        root_a = self.find(a)
        root_b = self.find(b)

        if root_a != root_b:
            self.parent[root_b] = root_a


# ============================================================
# ANALYZER
# ============================================================

class Analyzer:

    def __init__(self):
        self.reset()

    def reset(self):

        self.files = []
        self.bags = {}

        self.errors = Counter()
        self.error_count = 0

        self.file_count = 0
        self.duplicate_count = 0

        self.timestamps = []

        self.unmatched_errors = []
        self.conflicts = []

        self.records = []

        self.calibrations = 0

    def analyze(self, paths, progress_callback=None):

        self.reset()

        paths = list(paths)
        total_paths = len(paths)
        seen_hashes = set()

        for path_index, path in enumerate(paths, 1):

            path = Path(path)

            if callable(progress_callback):
                progress_callback(
                    f"Чтение файла {path_index}/{total_paths}: {path.name}"
                )

            try:
                content = read_log(path)

            except Exception as exc:

                self.conflicts.append(
                    f"Не удалось прочитать {path.name}: {exc}"
                )

                continue

            digest = hashlib.sha256(
                content.encode("utf-8", errors="replace")
            ).hexdigest()

            if digest in seen_hashes:

                self.duplicate_count += 1
                continue

            seen_hashes.add(digest)

            self.files.append(str(path))
            self.file_count += 1

            if callable(progress_callback):
                progress_callback(
                    f"Разбор строк {path_index}/{total_paths}: {path.name}"
                )

            for line_no, line in enumerate(
                content.splitlines(),
                1
            ):

                timestamp = parse_timestamp(line)

                if timestamp:
                    self.timestamps.append(timestamp)

                self.calibrations += line.upper().count(
                    "AUTO_CALIBRATION"
                )

                self.records.append({

                    "file": path.name,
                    "path": str(path),
                    "line": line_no,
                    "timestamp": timestamp,
                    "text": line.rstrip(),
                    "ids": extract_identifiers(line),

                })

        if callable(progress_callback):
            progress_callback(
                f"Связывание событий и идентификаторов: {len(self.records):,} строк"
            )

        uf = UnionFind()

        for record in self.records:

            ids = sorted(record["ids"])

            for identifier in ids:
                uf.add(identifier)

            if len(ids) > 1:

                for identifier in ids[1:]:
                    uf.union(ids[0], identifier)

        components = defaultdict(set)

        for identifier in list(uf.parent):

            components[
                uf.find(identifier)
            ].add(identifier)

        root_to_bag = {}

        alias_owners = defaultdict(set)
        object_owners = defaultdict(set)

        for root, identifiers in components.items():

            bagids = sorted(
                x[6:] for x in identifiers
                if x.startswith("bagid:")
            )

            aliases = sorted(
                x[6:] for x in identifiers
                if x.startswith("alias:")
            )

            barcodes = sorted(
                x[8:] for x in identifiers
                if x.startswith("barcode:")
            )

            objects = sorted(
                x[7:] for x in identifiers
                if x.startswith("object:")
            )

            oids = sorted(
                x[4:] for x in identifiers
                if x.startswith("oid:")
            )

            if not (bagids or aliases or barcodes):
                continue

            if barcodes:
                display_id = barcodes[0]
            elif aliases:
                display_id = aliases[0]
            else:
                display_id = bagids[0]

            key = display_id

            root_to_bag[root] = key

            self.bags.setdefault(key, {

                "bag_id": key,
                "status": "Не определён",
                "final_error": "—",
                "final_error_source": "Не найдено",

                "attempts": 0,

                "first_file": "",
                "first_timestamp": None,
                "last_timestamp": None,

                "aliases": set(),
                "barcodes": set(),
                "bagids": set(),
                "objects": set(),
                "oids": set(),

                "events": [],
                "errors": [],

                "evaluation_error": False,
                "identity_conflict": False,

            })

            bag = self.bags[key]

            bag["aliases"].update(aliases)
            bag["barcodes"].update(barcodes)
            bag["bagids"].update(bagids)
            bag["objects"].update(objects)
            bag["oids"].update(oids)

            for alias in aliases:
                alias_owners[alias].add(key)

            for obj in objects:
                object_owners[obj].add(key)

        ambiguous_keys = set()

        for alias, owners in alias_owners.items():

            if len(owners) > 1:

                ambiguous_keys.update(owners)

                self.conflicts.append(
                    f"Alias {alias} встречается у нескольких сумок: "
                    + ", ".join(sorted(owners))
                )

        for obj, owners in object_owners.items():

            if len(owners) > 1:

                ambiguous_keys.update(owners)

                self.conflicts.append(
                    f"objectNumber {obj} связан с несколькими сумками: "
                    + ", ".join(sorted(owners))
                )

        for key in ambiguous_keys:

            if key in self.bags:
                self.bags[key]["identity_conflict"] = True

        for record in self.records:

            roots = {
                uf.find(identifier)
                for identifier in record["ids"]
            }

            candidate_keys = {
                root_to_bag[root]
                for root in roots
                if root in root_to_bag
            }

            if len(candidate_keys) == 1:

                key = next(iter(candidate_keys))
                bag = self.bags[key]

                confidence = (
                    "Предположительная"
                    if bag["identity_conflict"]
                    else "Подтверждённая цепочка"
                )

                barcode_ids = {
                    "barcode:" + value
                    for value in bag["barcodes"]
                }

                if record["ids"] & barcode_ids:
                    confidence = "Точное совпадение"

                self.append_event(
                    bag,
                    record,
                    confidence
                )

            elif len(candidate_keys) > 1:

                self.conflicts.append(
                    f"{record['file']}:{record['line']}: "
                    "строка содержит идентификаторы нескольких сумок"
                )

            line = record["text"]

            if is_error_line(line):

                self.error_count += 1
                self.errors[normalize_error(line)] += 1

                if len(candidate_keys) != 1:

                    self.unmatched_errors.append({

                        "file": record["file"],
                        "line": record["line"],
                        "timestamp": record["timestamp"],
                        "text": line,

                    })

        if callable(progress_callback):
            progress_callback(
                f"Формирование хронологии для {len(self.bags):,} единиц багажа"
            )

        for bag in self.bags.values():

            bag["events"].sort(
                key=lambda event: (
                    event["timestamp"] is None,
                    event["timestamp"] or datetime.min,
                    event["file"],
                    event["line"]
                )
            )

            status_events = []

            for index, event in enumerate(bag["events"]):

                status = extract_status(event["text"])

                if status:
                    status_events.append((index, status))

            if status_events:

                last_status_index, last_status = status_events[-1]
                bag["status"] = last_status

            else:
                last_status_index = None

            if bag["status"] == "1N2N":

                candidates = []

                for index, event in enumerate(bag["events"]):

                    reason = extract_ber_reason(event["text"])

                    if reason is None:
                        continue

                    if (
                        last_status_index is None
                        or index <= last_status_index
                    ):

                        candidates.append((index, reason))

                if candidates:
                    bag["final_error"] = candidates[-1][1]
                    bag["final_error_source"] = "Set ber"
                else:
                    linked_errors = [
                        event
                        for index, event in enumerate(bag["events"])
                        if event["is_error"]
                        and (
                            last_status_index is None
                            or index <= last_status_index
                        )
                    ]

                    if linked_errors:
                        bag["final_error"] = normalize_error(
                            linked_errors[-1]["text"]
                        )
                        bag["final_error_source"] = "Связанная ERROR-строка"

            bag["evaluation_error"] = (
                bag["status"] == "1N2N"
                and any(
                    is_evaluation_error(event)
                    for event in bag["events"]
                )
            )

            bag["attempts"] = len(bag["events"])

            if bag["events"]:

                bag["first_file"] = bag["events"][0]["file"]

                bag["first_timestamp"] = (
                    bag["events"][0]["timestamp"]
                )

                bag["last_timestamp"] = (
                    bag["events"][-1]["timestamp"]
                )

        return self.get_statistics()

    @staticmethod
    def append_event(bag, record, confidence):

        is_error = is_error_line(record["text"])

        event = {

            "timestamp": record["timestamp"],
            "file": record["file"],
            "path": record["path"],
            "line": record["line"],
            "text": record["text"],

            "confidence": confidence,
            "is_error": is_error,

        }

        bag["events"].append(event)

        if is_error:
            bag["errors"].append(event)

    def get_statistics(self):

        status_counts = Counter(
            bag["status"]
            for bag in self.bags.values()
        )

        good = status_counts["1A2A"]
        bad = status_counts["1N2N"]

        t2t = status_counts["1T2T"]
        t2n = status_counts["1T2N"]
        a2t = status_counts["1A2T"]
        a2r = status_counts["1A2R"]

        known_statuses = (
            good + bad + t2t + t2n + a2t + a2r
        )

        unknown = len(self.bags) - known_statuses

        evaluation = sum(
            bag["evaluation_error"]
            for bag in self.bags.values()
        )

        start = min(self.timestamps) if self.timestamps else None
        end = max(self.timestamps) if self.timestamps else None

        return {

            "files": self.file_count,
            "duplicates": self.duplicate_count,

            "bags": len(self.bags),

            "good": good,
            "bad": bad,

            "t2t": t2t,
            "t2n": t2n,
            "a2t": a2t,
            "a2r": a2r,

            "unknown": unknown,

            "status_sum": known_statuses + unknown,

            "errors": self.error_count,

            "calibrations": self.calibrations,

            "evaluation": evaluation,

            "rcc": 0,

            "start": start,
            "end": end,

            "unmatched": len(self.unmatched_errors),
            "conflicts": len(self.conflicts),

        }


# ============================================================
# BACKGROUND WORKER
# ============================================================

class AnalysisWorker(QThread):

    finished_analysis = Signal(object, object)
    failed = Signal(str)
    progress = Signal(str)

    def __init__(self, paths):
        super().__init__()
        self.paths = list(paths)

    def run(self):

        try:

            analyzer = Analyzer()

            self.progress.emit("Подготовка анализа…")

            stats = analyzer.analyze(
                self.paths,
                progress_callback=self.progress.emit
            )

            self.finished_analysis.emit(analyzer, stats)

        except Exception:

            self.failed.emit(traceback.format_exc())


# ============================================================
# THEMES
# ============================================================

DARK_STYLE = """
* { font-family: "Segoe UI"; font-size: 13px; }
QMainWindow, QWidget { background: #08172e; color: #eef5ff; }
QWidget#machinePage, QWidget#dashboardPage { background: #091a34; }
QWidget#machineContent { background: transparent; }
QLabel { background: transparent; border: 0; }
QToolTip { background: #142b4c; color: #fff; border: 1px solid #3b75b3; padding: 7px; }
QFrame#sidebar, QFrame#machineSidebar { background: #0b1c38; border-right: 1px solid #24518a; }
QFrame#profileCard { background: rgba(68,119,180,0.20); border: 1px solid #315987; border-radius: 12px; }
QLabel#brand { font-size: 15px; font-weight: 850; color: white; }
QLabel#heading { font-size: 25px; font-weight: 850; color: #f5f8ff; }
QLabel#muted { color: #a7bddb; }
QLabel#metric { font-size: 24px; font-weight: 850; color: #fff; }
QLabel#sectionTitle { font-size: 15px; font-weight: 850; color: #f4f8ff; }
QLabel#cardIcon { background: #123b68; border: 1px solid #28659c; border-radius: 12px; color: #53b9ff; font-size: 22px; font-weight: 800; min-width: 42px; max-width: 42px; min-height: 42px; max-height: 42px; }
QFrame#card, QFrame#machineCard { background: #142b4d; border: 1px solid #254b79; border-radius: 12px; }
QFrame#card:hover { border-color: #319cff; }
QFrame#topbar { background: #102747; border: 1px solid #285384; border-radius: 12px; }
QPushButton { background: #19385e; border: 1px solid #315d8c; border-radius: 9px; padding: 9px 14px; color: #edf5ff; font-weight: 700; }
QPushButton:hover { background: #245184; border-color: #49aaff; }
QPushButton:pressed { background: #124a80; }
QPushButton:disabled { color: #7389a6; background: #142944; border-color: #263f5e; }
QPushButton#primary { background: #0878e8; border: 1px solid #279bff; border-radius: 9px; color: white; font-weight: 850; padding: 10px 18px; }
QPushButton#primary:hover { background: #168df8; }
QPushButton#machineCard { background: qlineargradient(x1:0,y1:0,x2:1,y2:1, stop:0 #1b4778, stop:1 #11294b); border: 1px solid #32639a; border-radius: 14px; color: #f7fbff; font-size: 20px; font-weight: 850; padding: 20px; }
QPushButton#machineCard:hover { background: #20558e; border: 2px solid #24baff; }
QLabel#machineCardLabel { background: transparent; color: #f7fbff; font-size: 19px; font-weight: 850; }
QPushButton#nav { text-align: left; padding: 11px 12px; min-height: 22px; background: transparent; border: 1px solid transparent; border-radius: 8px; color: #c1d2e8; font-weight: 650; }
QPushButton#nav[child="true"] { margin-left: 14px; padding-left: 18px; color: #9fb9d8; border-left: 2px solid #315a7d; }
QPushButton#nav:hover { background: #173a64; color: white; }
QPushButton#nav[active="true"] { background: #10549a; border: 1px solid #258de0; color: white; font-weight: 850; }
QLineEdit, QComboBox, QSpinBox, QTextEdit { background: #0d2240; border: 1px solid #2a507b; border-radius: 9px; padding: 9px 12px; color: #edf6ff; selection-background-color: #176eaa; min-height: 21px; }
QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QTextEdit:focus { border: 1px solid #43b2ff; }
QTableWidget { background: #0c203b; alternate-background-color: #142d4d; gridline-color: #254362; border: 1px solid #294d73; border-radius: 9px; selection-background-color: #1c5685; selection-color: white; padding: 3px; }
QHeaderView::section { background: #1a385e; color: #e8f2ff; padding: 10px 9px; border: 0; border-right: 1px solid #315273; border-bottom: 1px solid #315273; font-weight: 750; }
QProgressBar { background: #142b43; border: 1px solid #2a4b69; border-radius: 7px; text-align: center; color: white; min-height: 15px; }
QProgressBar::chunk { background: #269eea; border-radius: 6px; }
QStatusBar { background: #091a2e; color: #93acc8; border-top: 1px solid #1f3b57; }
QCheckBox { spacing: 9px; }
QDialog { background: #0b1c31; }
"""

LIGHT_STYLE = """
* { font-family: "Segoe UI"; font-size: 13px; }
QMainWindow, QWidget { background: #edf4fc; color: #203650; }
QWidget#machinePage, QWidget#dashboardPage { background: #eaf2fb; }
QWidget#machineContent { background: transparent; }
QLabel { background: transparent; border: 0; }
QToolTip { background: white; color: #1c2c42; border: 1px solid #b9cde2; padding: 7px; }
QFrame#sidebar, QFrame#machineSidebar { background: #102e4d; border-right: 1px solid #315779; }
QFrame#profileCard { background: rgba(255,255,255,0.10); border: 1px solid rgba(255,255,255,0.20); border-radius: 12px; }
QLabel#brand { font-size: 15px; font-weight: 850; color: white; }
QLabel#heading { font-size: 25px; font-weight: 850; color: #18334f; }
QLabel#muted { color: #7188a2; }
QLabel#metric { font-size: 24px; font-weight: 850; color: #18334f; }
QLabel#sectionTitle { font-size: 15px; font-weight: 850; color: #18334f; }
QLabel#cardIcon { background: #e2f1ff; border: 1px solid #c5dff5; border-radius: 12px; color: #1879c4; font-size: 22px; font-weight: 800; min-width: 42px; max-width: 42px; min-height: 42px; max-height: 42px; }
QFrame#card, QFrame#machineCard { background: white; border: 1px solid #cbdced; border-radius: 12px; }
QFrame#card:hover { border-color: #82b8e4; }
QFrame#topbar { background: #fff; border: 1px solid #cbdced; border-radius: 12px; }
QPushButton { background: #edf4fa; border: 1px solid #cfdeeb; border-radius: 9px; padding: 9px 14px; color: #263d58; font-weight: 700; }
QPushButton:hover { background: #e0effb; border-color: #83b8e2; }
QPushButton#primary { background: #147ed0; border: 1px solid #147ed0; border-radius: 9px; color: white; font-weight: 850; padding: 10px 18px; }
QPushButton#machineCard { background: qlineargradient(x1:0,y1:0,x2:1,y2:1, stop:0 #ffffff, stop:1 #e4f1fc); border: 1px solid #c6dced; border-radius: 14px; color: #1b3552; font-size: 20px; font-weight: 850; padding: 20px; }
QPushButton#machineCard:hover { background: #e7f4ff; border: 2px solid #4297d6; }
QLabel#machineCardLabel { background: transparent; color: #1b3552; font-size: 19px; font-weight: 850; }
QPushButton#nav { text-align: left; padding: 11px 12px; min-height: 22px; background: transparent; border: 1px solid transparent; border-radius: 8px; color: #d4e4f5; font-weight: 650; }
QPushButton#nav[child="true"] { margin-left: 14px; padding-left: 18px; color: #a9c2dc; border-left: 2px solid #6688aa; }
QPushButton#nav:hover { background: #1a3b5f; color: white; }
QPushButton#nav[active="true"] { background: #1d5b8d; border: 1px solid #3a85ba; color: white; font-weight: 850; }
QLineEdit, QComboBox, QSpinBox, QTextEdit { background: white; border: 1px solid #ccd9e7; border-radius: 9px; padding: 9px 12px; color: #1c2c42; min-height: 21px; }
QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QTextEdit:focus { border: 1px solid #328bd0; }
QTableWidget { background: white; alternate-background-color: #f1f6fb; gridline-color: #dce7f1; border: 1px solid #cbdced; border-radius: 9px; selection-background-color: #d8ebfb; selection-color: #1c2c42; padding: 3px; }
QHeaderView::section { background: #e4eef8; color: #263d58; padding: 10px 9px; border: 0; border-right: 1px solid #d5e0eb; border-bottom: 1px solid #d5e0eb; font-weight: 750; }
QProgressBar { background: #e7eef6; border: 1px solid #ccd9e7; border-radius: 7px; text-align: center; min-height: 15px; }
QProgressBar::chunk { background: #238bd4; border-radius: 6px; }
QStatusBar { background: white; color: #6e829b; border-top: 1px solid #dbe5ef; }
QCheckBox { spacing: 9px; }
QDialog { background: #f3f6fb; }
"""

# ============================================================
# TABLE HELPERS
# ============================================================

def configure_table(table):

    table.setAlternatingRowColors(True)
    table.setWordWrap(True)

    table.setTextElideMode(
        Qt.TextElideMode.ElideNone
    )

    table.setSelectionBehavior(
        QAbstractItemView.SelectionBehavior.SelectRows
    )

    table.setSelectionMode(
        QAbstractItemView.SelectionMode.SingleSelection
    )

    table.setEditTriggers(
        QAbstractItemView.EditTrigger.NoEditTriggers
    )

    table.verticalHeader().setVisible(False)

    table.verticalHeader().setSectionResizeMode(
        QHeaderView.ResizeMode.ResizeToContents
    )

    table.horizontalHeader().setMinimumSectionSize(55)


# ============================================================
# ORIGINAL LOG VIEWER
# ============================================================

class RawLogDialog(QDialog):

    def __init__(self, bag, parent=None):

        super().__init__(parent)

        self.bag = bag

        self.setWindowTitle(
            f"Исходные логи — {bag['bag_id']}"
        )

        self.resize(1450, 850)
        self.setMinimumSize(900, 550)

        self.file_lines = defaultdict(set)

        for event in bag["events"]:

            path = event.get("path")

            if path:
                self.file_lines[path].add(event["line"])

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(12)

        heading = QLabel(
            f"Багаж: {bag['bag_id']}    "
            f"Статус: {bag['status']}"
        )

        heading.setObjectName("heading")
        layout.addWidget(heading)

        description = QLabel(
            "Полный исходный текст. Красным выделены строки, "
            "которые анализатор связал с выбранным багажом."
        )

        description.setObjectName("muted")
        description.setWordWrap(True)

        layout.addWidget(description)

        controls = QHBoxLayout()

        controls.addWidget(QLabel("Исходный файл:"))

        self.file_combo = QComboBox()

        for path in sorted(self.file_lines):

            self.file_combo.addItem(
                Path(path).name,
                path
            )

        controls.addWidget(self.file_combo, 1)

        layout.addLayout(controls)

        self.editor = QTextEdit()
        self.editor.setReadOnly(True)

        self.editor.setFont(
            QFont("Consolas", 10)
        )

        self.editor.setLineWrapMode(
            QTextEdit.LineWrapMode.NoWrap
        )

        layout.addWidget(self.editor, 1)

        self.info_label = QLabel()
        self.info_label.setObjectName("muted")

        layout.addWidget(self.info_label)

        self.file_combo.currentIndexChanged.connect(
            self.load_selected_file
        )

        if self.file_combo.count():
            self.load_selected_file(0)

        else:

            self.editor.setPlainText(
                "Для выбранного багажа не найдены связанные строки."
            )

            self.info_label.setText(
                "Связанные строки отсутствуют."
            )

    def load_selected_file(self, index):

        if index < 0:
            return

        path = self.file_combo.itemData(index)

        if not path:
            return

        try:

            content = read_log(path)

        except Exception as exc:

            QMessageBox.warning(
                self,
                "Ошибка чтения",
                f"Не удалось открыть файл:\n{path}\n\n{exc}"
            )

            return

        self.editor.setPlainText(content)

        matching_lines = sorted(
            self.file_lines[path]
        )

        document = self.editor.document()

        text_format = QTextCharFormat()

        text_format.setForeground(
            QColor("#D00000")
        )

        text_format.setBackground(
            QColor("#FFE1E1")
        )

        first_cursor = None

        for line_number in matching_lines:

            block = document.findBlockByNumber(
                line_number - 1
            )

            if not block.isValid():
                continue

            cursor = QTextCursor(block)

            cursor.select(
                QTextCursor.SelectionType.BlockUnderCursor
            )

            cursor.mergeCharFormat(text_format)

            if first_cursor is None:
                first_cursor = QTextCursor(block)

        if first_cursor is not None:

            self.editor.setTextCursor(first_cursor)
            self.editor.ensureCursorVisible()

        self.info_label.setText(
            f"Связанных строк: {len(matching_lines)} "
            f"из {document.blockCount()} | "
            f"Красным выделены события выбранного багажа"
        )


# ============================================================
# BAG HISTORY
# ============================================================

class BagHistoryDialog(QDialog):

    def __init__(self, bag, parent=None):

        super().__init__(parent)

        self.setWindowTitle(
            f"История багажа — {bag['bag_id']}"
        )

        self.resize(1350, 800)
        self.setMinimumSize(900, 550)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        heading = QLabel(
            f"Багаж: {bag['bag_id']}    •    "
            f"Статус: {bag['status']}"
        )

        heading.setObjectName("heading")
        layout.addWidget(heading)

        info = QFrame()
        info.setObjectName("card")

        info_layout = QVBoxLayout(info)

        identity = QTextEdit()
        identity.setReadOnly(True)
        identity.setMaximumHeight(125)
        identity.setMinimumHeight(90)

        oid_values = [
            "0x" + format(int(value), "x")
            for value in sorted(bag["oids"], key=int)
        ]

        identity.setPlainText(
            "Bag ID: "
            + (", ".join(sorted(bag["bagids"])) or "—")
            + "\nAlias: "
            + (", ".join(sorted(bag["aliases"])) or "—")
            + "\nШтрихкод: "
            + (", ".join(sorted(bag["barcodes"])) or "—")
            + "\nobjectNumber: "
            + (", ".join(sorted(bag["objects"])) or "—")
            + "\noid (HEX): "
            + (", ".join(oid_values) or "—")
            + "\nНайденная причина / ошибка: "
            + bag.get("final_error", "—")
            + "\nИсточник причины: "
            + bag.get("final_error_source", "Не найдено")
        )

        info_layout.addWidget(identity)
        layout.addWidget(info)

        source_button = QPushButton(
            "Открыть исходные логи выбранного багажа"
        )

        source_button.setObjectName("primary")

        source_button.clicked.connect(
            lambda: RawLogDialog(bag, self).exec()
        )

        layout.addWidget(source_button)

        self.table = QTableWidget(0, 5)

        self.table.setHorizontalHeaderLabels([
            "Время",
            "Файл",
            "Строка",
            "Основание связи",
            "Событие / сообщение"
        ])

        configure_table(self.table)

        header = self.table.horizontalHeader()

        header.setSectionResizeMode(
            QHeaderView.ResizeMode.Interactive
        )

        header.setStretchLastSection(True)

        for col, width in enumerate([190, 210, 75, 190, 600]):
            self.table.setColumnWidth(col, width)

        for event in bag["events"]:

            row = self.table.rowCount()
            self.table.insertRow(row)

            values = [
                str(event["timestamp"] or "—"),
                event["file"],
                str(event["line"]),
                event["confidence"],
                event["text"]
            ]

            for col, value in enumerate(values):

                item = QTableWidgetItem(value)
                item.setToolTip(value)

                item.setTextAlignment(
                    Qt.AlignmentFlag.AlignLeft |
                    Qt.AlignmentFlag.AlignVCenter
                )

                if event["is_error"]:
                    item.setForeground(QColor("#EF4444"))

                self.table.setItem(row, col, item)

        layout.addWidget(self.table, 1)

        header.sectionResized.connect(
            self.schedule_row_resize
        )

        QTimer.singleShot(0, self.resize_rows)

    def schedule_row_resize(self, *_):
        QTimer.singleShot(80, self.resize_rows)

    def resize_rows(self):

        if self.table.rowCount():
            self.table.resizeRowsToContents()


# ============================================================
# MAIN WINDOW
# ============================================================

class MainWindow(QMainWindow):

    def __init__(self, user, session_id):

        super().__init__()

        self.user = user
        self.session_id = session_id

        if ICON_PATH.exists():
            self.setWindowIcon(QIcon(str(ICON_PATH)))

        self.settings = QSettings(
            "SVOLog",
            "Analyzer"
        )

        self.dark_theme = self.settings.value(
            "dark_theme_v120",
            self.settings.value("dark_theme_v111", True, type=bool),
            type=bool
        )

        self.analyzer = Analyzer()
        self.current_paths = []
        self.worker = None

        self.setWindowTitle(
            f"{APP_NAME} {APP_VERSION}"
        )

        self.resize(1600, 980)
        self.setMinimumSize(1180, 740)

        self.build_ui()
        self.apply_theme()

        self.statusBar().showMessage(
            f"Пользователь: {self.user['username']}"
        )

        self.expiration_timer = QTimer(self)
        self.expiration_timer.timeout.connect(
            self.check_expiration
        )
        self.expiration_timer.start(60000)

    # --------------------------------------------------------
    # ROOT UI
    # --------------------------------------------------------

    def build_ui(self):

        self.root_stack = QStackedWidget()
        self.setCentralWidget(self.root_stack)

        self.machine_menu = self.create_machine_menu()
        self.xct_workspace = self.create_xct_workspace()

        self.root_stack.addWidget(self.machine_menu)
        self.root_stack.addWidget(self.xct_workspace)

        self.root_stack.setCurrentWidget(
            self.machine_menu
        )

    def create_logo(self, large=False):

        logo = QLabel("SVO")

        logo.setAlignment(Qt.AlignmentFlag.AlignCenter)

        logo.setStyleSheet("""
            QLabel {
                background: #2677D4;
                color: white;
                border-radius: 18px;
                font-size: 30px;
                font-weight: 800;
                padding: 14px;
            }
        """)

        logo.setFixedSize(
            100 if large else 62,
            75 if large else 58
        )

        return logo

    # --------------------------------------------------------
    # MAIN MACHINE MENU
    # --------------------------------------------------------

    def create_machine_menu(self):

        # Main equipment menu follows design_reference6: a clean,
        # light workspace. The airport artwork is reserved for login
        # and the XCT dashboard (design_reference8 / design_reference7).
        page = AirportBackgroundWidget()
        page.setObjectName("machinePage")
        root = QHBoxLayout(page)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        sidebar = QFrame()
        sidebar.setObjectName("machineSidebar")
        sidebar.setFixedWidth(190)
        side = QVBoxLayout(sidebar)
        side.setContentsMargins(18, 24, 16, 20)
        side.setSpacing(12)

        side.addWidget(self.create_logo(False), 0, Qt.AlignmentFlag.AlignLeft)
        brand = QLabel("SVOLog Analyzer")
        brand.setObjectName("brand")
        side.addWidget(brand)

        profile = QFrame()
        profile.setObjectName("profileCard")
        profile_layout = QVBoxLayout(profile)
        profile_layout.setContentsMargins(11, 10, 11, 10)
        user_name = QLabel("●  " + self.user["username"])
        user_name.setStyleSheet("font-weight: 750; color: white;")
        role = QLabel("Администратор" if self.user["is_admin"] else "Пользователь")
        role.setObjectName("muted")
        profile_layout.addWidget(user_name)
        profile_layout.addWidget(role)
        side.addSpacing(8)
        side.addWidget(profile)

        home_button = QPushButton("⌂   Главное меню")
        home_button.setObjectName("nav")
        home_button.setProperty("active", True)
        home_button.setMinimumHeight(42)
        side.addWidget(home_button)

        settings_button = QPushButton("⚙   Настройки")
        settings_button.setObjectName("nav")
        settings_button.setMinimumHeight(42)
        settings_button.clicked.connect(self.open_settings)
        side.addWidget(settings_button)

        if self.user["is_admin"]:
            admin_button = QPushButton("♙   Пользователи")
            admin_button.setObjectName("nav")
            admin_button.setMinimumHeight(42)
            admin_button.clicked.connect(self.open_user_management)
            side.addWidget(admin_button)

        side.addStretch()
        online = QLabel("●  Онлайн")
        online.setStyleSheet("color: #42d88d; font-weight: 750;")
        side.addWidget(online)
        version = QLabel("Версия " + APP_VERSION)
        version.setObjectName("muted")
        side.addWidget(version)

        content = QWidget()
        content.setObjectName("machineContent")
        layout = QVBoxLayout(content)
        layout.setContentsMargins(34, 26, 34, 24)
        layout.setSpacing(17)

        top = QHBoxLayout()
        title_box = QVBoxLayout()
        title = QLabel("⌂  Главное меню")
        title.setObjectName("heading")
        subtitle = QLabel("Выберите оборудование для анализа логов")
        subtitle.setObjectName("muted")
        title_box.addWidget(title)
        title_box.addWidget(subtitle)
        top.addLayout(title_box)
        top.addStretch()
        status = QLabel("●  Онлайн")
        status.setStyleSheet("color: #42d88d; font-weight: 750; padding-right: 12px;")
        top.addWidget(status)
        layout.addLayout(top)

        self.machine_search = QLineEdit()
        self.machine_search.setPlaceholderText("⌕   Поиск оборудования...")
        self.machine_search.setMinimumHeight(46)
        self.machine_search.textChanged.connect(self.filter_machine_cards)
        layout.addWidget(self.machine_search)

        self.machine_grid = QGridLayout()
        self.machine_grid.setHorizontalSpacing(18)
        self.machine_grid.setVerticalSpacing(18)
        self.machine_buttons = {}

        visible_index = 0
        for machine in MACHINES:
            if not user_has_machine(self.user, machine):
                continue
            icon = MACHINE_ICONS.get(machine, "▣")
            button = QPushButton()
            button.setObjectName("machineCard")
            button.setToolTip(machine)
            button.setAccessibleName(machine)
            button.setMinimumHeight(174)
            button.setMinimumWidth(190)
            button.setCursor(Qt.CursorShape.PointingHandCursor)

            button_layout = QVBoxLayout(button)
            button_layout.setContentsMargins(12, 12, 12, 12)
            button_layout.setSpacing(10)

            icon_widget = MachineIconWidget(machine, button)
            button_layout.addWidget(
                icon_widget,
                0,
                Qt.AlignmentFlag.AlignHCenter
            )

            machine_label = QLabel(machine)
            machine_label.setObjectName("machineCardLabel")
            machine_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
            button_layout.addWidget(
                machine_label,
                0,
                Qt.AlignmentFlag.AlignHCenter
            )

            button.clicked.connect(
                lambda checked=False, name=machine: self.open_machine(name)
            )
            self.machine_buttons[machine] = button
            row = visible_index // 3
            column = visible_index % 3
            self.machine_grid.addWidget(button, row, column)
            self.machine_grid.setColumnStretch(column, 1)
            visible_index += 1

        layout.addLayout(self.machine_grid)
        layout.addStretch()

        footer = QHBoxLayout()
        footer_label = QLabel("SVOLog Analyzer  •  Система анализа и контроля оборудования")
        footer_label.setObjectName("muted")
        footer.addWidget(footer_label)
        footer.addStretch()
        footer.addWidget(QLabel("Локальная рабочая станция"))
        layout.addLayout(footer)

        root.addWidget(sidebar)
        root.addWidget(content, 1)
        return page

    def make_heading(self, text):

        label = QLabel(text)
        label.setObjectName("heading")

        return label

    def filter_machine_cards(self, text):

        query = text.strip().lower()

        for machine, button in self.machine_buttons.items():

            button.setVisible(
                query in machine.lower()
            )

    def open_machine(self, machine):

        if not user_has_machine(self.user, machine):

            QMessageBox.warning(
                self,
                APP_NAME,
                "У вас нет доступа к этому оборудованию."
            )

            return

        if machine == "XCT":

            self.root_stack.setCurrentWidget(
                self.xct_workspace
            )

            self.navigate(0)

            return

        QMessageBox.information(
            self,
            machine,
            f"Раздел {machine} подготовлен.\n\n"
            "Функциональность этого оборудования будет добавлена отдельно."
        )

    def return_to_machine_menu(self):

        self.root_stack.setCurrentWidget(
            self.machine_menu
        )

    # --------------------------------------------------------
    # XCT WORKSPACE
    # --------------------------------------------------------

    def create_xct_workspace(self):

        page = QWidget()

        main = QHBoxLayout(page)
        main.setContentsMargins(0, 0, 0, 0)
        main.setSpacing(0)

        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(180)

        side = QVBoxLayout(sidebar)
        side.setContentsMargins(14, 22, 12, 18)
        side.setSpacing(13)

        side.addWidget(self.create_logo(False), 0, Qt.AlignmentFlag.AlignLeft)
        brand = QLabel("SVOLog Analyzer")
        brand.setObjectName("brand")
        brand.setStyleSheet("font-size: 14px;")
        side.addWidget(brand)

        profile = QFrame()
        profile.setStyleSheet(
            "QFrame { background: rgba(72, 123, 184, 0.18); "
            "border: 1px solid rgba(135, 178, 225, 0.22); border-radius: 9px; }"
        )
        profile_layout = QVBoxLayout(profile)
        profile_layout.setContentsMargins(12, 12, 12, 12)
        profile_name = QLabel("●  " + self.user["username"])
        profile_name.setStyleSheet("font-weight: 700; color: white;")
        profile_role = QLabel("Администратор" if self.user["is_admin"] else "Пользователь")
        profile_role.setObjectName("muted")
        profile_layout.addWidget(profile_name)
        profile_layout.addWidget(profile_role)
        side.addWidget(profile)
        side.addSpacing(8)

        self.pages = QStackedWidget()
        self.nav_buttons = []

        menu_items = [
            ("⌂   Главная статистика", 0, False),
            ("▤   Вся информация", 1, False),
            ("◈   RCC", 2, False),
            ("◎   EVALUATION", 3, False),
            ("   └  СТ", 4, True),
            ("AI   SVO AI", 5, False),
            ("⚙   Настройки", 6, False),
        ]

        for title, index, is_child in menu_items:

            button = QPushButton(title)
            button.setObjectName("nav")
            button.setProperty("child", is_child)

            button.clicked.connect(
                lambda checked=False, i=index:
                self.navigate(i)
            )

            button.setMinimumHeight(44)
            side.addWidget(button)
            self.nav_buttons.append(button)

        side.addStretch()

        if self.user["is_admin"]:

            admin_button = QPushButton(
                "Пользователи"
            )

            admin_button.clicked.connect(
                self.open_user_management
            )

            side.addWidget(admin_button)

        username = QLabel(
            f"Вход: {self.user['username']}"
        )

        username.setObjectName("muted")
        side.addWidget(username)

        back_button = QPushButton("←  Назад в меню")
        back_button.setObjectName("nav")
        back_button.clicked.connect(self.return_to_machine_menu)
        side.addWidget(back_button)

        version = QLabel(f"Версия {APP_VERSION}")
        version.setObjectName("muted")
        side.addWidget(version)

        main.addWidget(sidebar)
        main.addWidget(self.pages, 1)

        self.pages.addWidget(self.create_home())
        self.pages.addWidget(self.create_baggage())
        self.pages.addWidget(self.create_rcc())
        self.pages.addWidget(self.create_evaluation())
        self.pages.addWidget(self.create_st())
        self.pages.addWidget(self.create_ai())
        self.pages.addWidget(self.create_settings())

        self.navigate(0)

        return page

    def navigate(self, index):

        self.pages.setCurrentIndex(index)

        for i, button in enumerate(self.nav_buttons):

            button.setProperty("active", i == index)

            button.style().unpolish(button)
            button.style().polish(button)

    def toggle_theme(self):
        self.dark_theme = not self.dark_theme
        self.settings.setValue("dark_theme_v120", self.dark_theme)
        self.apply_theme()

    def load_recent_runs(self):
        if not hasattr(self, "recent_runs_table"):
            return
        self.recent_runs_table.setRowCount(0)
        try:
            with db_connection() as db:
                rows = db.execute("""
                    SELECT started_at, file_count, baggage_count, error_count
                    FROM runs
                    ORDER BY id DESC
                    LIMIT 8
                """).fetchall()
        except sqlite3.Error:
            rows = []

        for record in rows:
            row = self.recent_runs_table.rowCount()
            self.recent_runs_table.insertRow(row)
            values = [str(record[0] or "—").replace("T", " ")[:16],
                      str(record[1] or 0), str(record[2] or 0), str(record[3] or 0)]
            for col, value in enumerate(values):
                self.recent_runs_table.setItem(row, col, QTableWidgetItem(value))

    def apply_theme(self):

        app = QApplication.instance()

        if app:
            app.setStyleSheet(
                DARK_STYLE if self.dark_theme else LIGHT_STYLE
            )

    def page_layout(self, page):

        layout = QVBoxLayout(page)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(15)

        return layout

    def heading(self, text):

        label = QLabel(text)
        label.setObjectName("heading")

        return label

    # --------------------------------------------------------
    # HOME / STATISTICS
    # --------------------------------------------------------

    def create_home(self):

        page = AirportBackgroundWidget()
        page.setObjectName("dashboardPage")
        layout = self.page_layout(page)
        layout.setContentsMargins(24, 18, 24, 20)
        layout.setSpacing(12)

        toolbar = QFrame()
        toolbar.setObjectName("topbar")
        toolbar_layout = QHBoxLayout(toolbar)
        toolbar_layout.setContentsMargins(16, 9, 16, 9)
        toolbar_layout.setSpacing(10)
        toolbar.setMinimumHeight(58)

        section = QLabel("▰  XCT — Главная статистика")
        section.setObjectName("sectionTitle")
        toolbar_layout.addWidget(section)
        toolbar_layout.addStretch()

        self.period_label = QLabel("Период: —")
        self.period_label.setObjectName("muted")
        toolbar_layout.addWidget(self.period_label)

        choose = QPushButton("▣  Выбрать файлы")
        choose.clicked.connect(self.choose_files)
        toolbar_layout.addWidget(choose)

        self.analyze_button = QPushButton("▶  Анализировать")
        self.analyze_button.setObjectName("primary")
        self.analyze_button.clicked.connect(self.run_analysis)
        toolbar_layout.addWidget(self.analyze_button)

        theme_button = QPushButton("◐")
        theme_button.setToolTip("Переключить тему")
        theme_button.setFixedSize(40, 40)
        theme_button.clicked.connect(self.toggle_theme)
        toolbar_layout.addWidget(theme_button)
        layout.addWidget(toolbar)

        self.files_label = QLabel("Файлы не выбраны")
        self.files_label.setObjectName("muted")
        layout.addWidget(self.files_label)

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setVisible(False)
        layout.addWidget(self.progress)

        self.cards = {}
        grid = QGridLayout()
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(10)

        card_items = [
            ("bags", "Всего багажа"), ("good", "Успешные 1A2A"),
            ("bad", "Проблемные 1N2N"), ("unknown", "Без статуса"),
            ("t2t", "1T2T"), ("t2n", "1T2N"),
            ("a2t", "1A2T"), ("a2r", "1A2R"),
            ("calibrations", "Калибровки"), ("errors", "Сообщения ERROR"),
            ("unmatched", "Непривязанные ошибки"), ("conflicts", "Конфликты связей"),
            ("files", "Обработано файлов"),
        ]
        icon_map = {
            "bags": "▰", "good": "✓", "bad": "⚠", "unknown": "?",
            "t2t": "◷", "t2n": "◷", "a2t": "◷", "a2r": "♟",
            "calibrations": "⚒", "errors": "‼", "unmatched": "ⓘ",
            "conflicts": "↔", "files": "▤"
        }

        for index, (key, caption) in enumerate(card_items):
            card = QFrame()
            card.setObjectName("card")
            card.setMinimumHeight(76)
            card.setMaximumHeight(88)
            card_layout = QHBoxLayout(card)
            card_layout.setContentsMargins(13, 9, 13, 9)
            card_layout.setSpacing(11)

            icon = QLabel(icon_map.get(key, "•"))
            icon.setObjectName("cardIcon")
            icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
            card_layout.addWidget(icon, 0, Qt.AlignmentFlag.AlignVCenter)

            text_box = QVBoxLayout()
            text_box.setSpacing(1)
            name = QLabel(caption)
            name.setObjectName("muted")
            name.setWordWrap(True)
            value = QLabel("0")
            value.setObjectName("metric")
            text_box.addWidget(name)
            text_box.addWidget(value)
            card_layout.addLayout(text_box, 1)

            row = 0 if index < 4 else (1 if index < 8 else 2)
            col = index if index < 4 else (index - 4 if index < 8 else index - 8)
            grid.addWidget(card, row, col)
            grid.setColumnStretch(col, 1)
            self.cards[key] = value

        layout.addLayout(grid)

        self.status_check_label = QLabel("●  Проверка суммы категорий: —")
        self.status_check_label.setObjectName("muted")
        self.status_check_label.setStyleSheet("font-weight: 750; padding: 1px 3px;")
        layout.addWidget(self.status_check_label)

        lower = QHBoxLayout()
        lower.setSpacing(12)

        errors_panel = QFrame()
        errors_panel.setObjectName("card")
        errors_layout = QVBoxLayout(errors_panel)
        errors_layout.setContentsMargins(14, 12, 14, 12)
        errors_layout.setSpacing(8)
        errors_title = QLabel("⚠  Наиболее частые ошибки")
        errors_title.setObjectName("sectionTitle")
        errors_layout.addWidget(errors_title)

        self.error_table = QTableWidget(0, 2)
        self.error_table.setHorizontalHeaderLabels(["Ошибка", "Количество"])
        configure_table(self.error_table)
        self.error_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.error_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        errors_layout.addWidget(self.error_table, 1)

        runs_panel = QFrame()
        runs_panel.setObjectName("card")
        runs_layout = QVBoxLayout(runs_panel)
        runs_layout.setContentsMargins(14, 12, 14, 12)
        runs_layout.setSpacing(8)
        runs_title = QLabel("◷  Последние запуски")
        runs_title.setObjectName("sectionTitle")
        runs_layout.addWidget(runs_title)

        self.recent_runs_table = QTableWidget(0, 4)
        self.recent_runs_table.setHorizontalHeaderLabels(["Дата и время", "Файлов", "Багажа", "Ошибок"])
        configure_table(self.recent_runs_table)
        self.recent_runs_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        runs_layout.addWidget(self.recent_runs_table, 1)

        lower.addWidget(errors_panel, 6)
        lower.addWidget(runs_panel, 5)
        layout.addLayout(lower, 1)

        self.load_recent_runs()
        return page

    # --------------------------------------------------------
    # BAGGAGE
    # --------------------------------------------------------

    def create_baggage(self):

        page = QWidget()
        layout = self.page_layout(page)

        layout.addWidget(
            self.heading("Вся информация")
        )

        filters = QHBoxLayout()

        self.bag_search = QLineEdit()

        self.bag_search.setPlaceholderText(
            "Поиск по номеру, alias, штрихкоду или причине ошибки…"
        )

        self.bag_search.textChanged.connect(
            self.refresh_bags
        )

        filters.addWidget(self.bag_search, 3)

        self.status_filter = QComboBox()

        self.status_filter.addItems([
            "Все статусы",
            "1A2A",
            "1N2N",
            "1T2T",
            "1T2N",
            "1A2T",
            "1A2R",
            "Не определён"
        ])

        self.status_filter.currentTextChanged.connect(
            self.refresh_bags
        )

        filters.addWidget(self.status_filter, 1)

        self.mentions_filter = QSpinBox()
        self.mentions_filter.setRange(0, 1000000)

        self.mentions_filter.setSpecialValueText(
            "Любое число упоминаний"
        )

        self.mentions_filter.valueChanged.connect(
            self.refresh_bags
        )

        filters.addWidget(self.mentions_filter, 1)

        self.first_file_filter = QLineEdit()

        self.first_file_filter.setPlaceholderText(
            "Первый файл…"
        )

        self.first_file_filter.textChanged.connect(
            self.refresh_bags
        )

        filters.addWidget(self.first_file_filter, 2)

        layout.addLayout(filters)

        self.bag_table = QTableWidget(0, 7)

        self.bag_table.setHorizontalHeaderLabels([
            "Номер / alias",
            "Статус",
            "Ошибка / причина",
            "Упоминаний",
            "Ошибок",
            "Первый файл",
            "objectNumber"
        ])

        configure_table(self.bag_table)

        header = self.bag_table.horizontalHeader()

        header.setSectionResizeMode(
            QHeaderView.ResizeMode.Interactive
        )

        header.setStretchLastSection(False)

        for col, width in enumerate([
            230, 105, 230, 110, 85, 230, 160
        ]):
            self.bag_table.setColumnWidth(col, width)

        self.bag_table.cellDoubleClicked.connect(
            self.show_bag_details
        )

        layout.addWidget(self.bag_table, 1)

        hint = QLabel(
            "Дважды щёлкните по строке, чтобы открыть хронологию багажа."
        )

        hint.setObjectName("muted")
        layout.addWidget(hint)

        return page

    # --------------------------------------------------------
    # RCC
    # --------------------------------------------------------

    def create_rcc(self):

        page = QWidget()
        layout = self.page_layout(page)

        layout.addWidget(self.heading("RCC"))

        self.rcc_counter = QLabel("1N2N: 0")
        self.rcc_counter.setObjectName("metric")

        layout.addWidget(self.rcc_counter)

        message = QLabel(
            "Раздел подготовлен. Точный анализ RCC пока не реализован: "
            "для него требуется определить события формирования проекций A/B."
        )

        message.setWordWrap(True)
        message.setObjectName("muted")

        layout.addWidget(message)
        layout.addStretch()

        return page

    # --------------------------------------------------------
    # EVALUATION
    # --------------------------------------------------------

    def create_evaluation(self):

        page = QWidget()
        layout = self.page_layout(page)

        top = QHBoxLayout()

        top.addWidget(self.heading("EVALUATION"))
        top.addStretch()

        self.evaluation_counter = QLabel("1N2N: 0")
        self.evaluation_counter.setObjectName("metric")

        top.addWidget(self.evaluation_counter)

        layout.addLayout(top)

        self.evaluation_table = QTableWidget(0, 4)

        self.evaluation_table.setHorizontalHeaderLabels([
            "Номер / alias",
            "Статус",
            "Конечная ошибка",
            "Первый файл"
        ])

        configure_table(self.evaluation_table)

        self.evaluation_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Interactive
        )

        self.evaluation_table.horizontalHeader().setStretchLastSection(True)

        for col, width in enumerate([260, 100, 300, 240]):
            self.evaluation_table.setColumnWidth(col, width)

        self.evaluation_table.cellDoubleClicked.connect(
            self.show_evaluation_details
        )

        layout.addWidget(self.evaluation_table, 1)

        return page

    # --------------------------------------------------------
    # ST — XCT SUBSECTION
    # --------------------------------------------------------

    def create_st(self):

        page = QWidget()
        layout = self.page_layout(page)

        layout.addWidget(self.heading("СТ — специальный раздел XCT"))

        info = QLabel(
            "Подменю СТ создано внутри рабочего пространства XCT.\n\n"
            "Здесь будет отдельный анализ журналов СТ, собственные правила "
            "обработки, таблицы и статистика. Для реализации парсера нужны "
            "примеры файлов логов СТ. Пока этот раздел не изменяет и не "
            "затрагивает существующий анализ XCT."
        )
        info.setObjectName("muted")
        info.setWordWrap(True)
        layout.addWidget(info)
        layout.addStretch()

        return page

    # --------------------------------------------------------
    # SVO AI
    # --------------------------------------------------------

    def create_ai(self):

        if SVOAIPage is not None:
            try:
                self.ai_page = SVOAIPage(analyzer=self.analyzer)
                return self.ai_page
            except Exception as exc:
                error_text = str(exc)
        else:
            error_text = "Файл svolog_ai.py не найден или содержит ошибку импорта."

        page = QWidget()
        layout = self.page_layout(page)
        layout.addWidget(self.heading("SVO AI — интеллектуальный анализ"))

        info = QLabel(
            "Пункт SVO AI добавлен в меню, но модуль ИИ пока не подключён.\n\n"
            + error_text
            + "\n\nПоложите svolog_ai.py рядом с main.py, установите и запустите "
            "Ollama, затем перезапустите SVOLog Analyzer."
        )
        info.setObjectName("muted")
        info.setWordWrap(True)
        layout.addWidget(info)
        layout.addStretch()
        self.ai_page = None
        return page

    # --------------------------------------------------------
    # SETTINGS
    # --------------------------------------------------------

    def create_settings(self):

        page = QWidget()
        layout = self.page_layout(page)

        layout.addWidget(self.heading("Настройки"))

        card = QFrame()
        card.setObjectName("card")

        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(18, 16, 18, 16)

        card_layout.addWidget(QLabel("Оформление"))

        self.theme_checkbox = QCheckBox(
            "Использовать тёмную тему"
        )

        self.theme_checkbox.setChecked(self.dark_theme)

        self.theme_checkbox.toggled.connect(
            self.change_theme
        )

        card_layout.addWidget(self.theme_checkbox)

        note = QLabel(
            "Если флажок снят, используется светлая тема. "
            "Выбор сохраняется автоматически."
        )

        note.setObjectName("muted")
        note.setWordWrap(True)

        card_layout.addWidget(note)

        layout.addWidget(card)

        if self.user["is_admin"]:

            admin_card = QFrame()
            admin_card.setObjectName("card")

            admin_layout = QVBoxLayout(admin_card)
            admin_layout.setContentsMargins(18, 16, 18, 16)

            admin_layout.addWidget(
                QLabel("Администрирование")
            )

            admin_button = QPushButton(
                "Управление пользователями и доступом"
            )

            admin_button.setObjectName("primary")
            admin_button.clicked.connect(
                self.open_user_management
            )

            admin_layout.addWidget(admin_button)
            layout.addWidget(admin_card)

        layout.addStretch()

        return page

    def change_theme(self, enabled):

        self.dark_theme = enabled

        self.settings.setValue(
            "dark_theme_v120",
            enabled
        )

        self.apply_theme()

    def open_settings(self):

        self.root_stack.setCurrentWidget(
            self.xct_workspace
        )

        self.navigate(6)

    def open_user_management(self):

        if not self.user["is_admin"]:
            return

        dialog = UserManagementDialog(self)
        dialog.exec()

    # --------------------------------------------------------
    # FILE SELECTION
    # --------------------------------------------------------

    def choose_files(self):

        paths, _ = QFileDialog.getOpenFileNames(
            self,
            "Выберите лог-файлы",
            "",
            "Лог-файлы (*.log *.txt *.out *.gz);;Все файлы (*)"
        )

        if paths:

            self.current_paths = paths

            self.files_label.setText(
                f"Выбрано файлов: {len(paths)}"
            )

            self.statusBar().showMessage(
                f"Выбрано файлов: {len(paths)}"
            )

    # --------------------------------------------------------
    # ANALYSIS
    # --------------------------------------------------------

    def run_analysis(self):

        if self.worker and self.worker.isRunning():
            return

        if not self.current_paths:

            QMessageBox.warning(
                self,
                APP_NAME,
                "Сначала выберите файлы логов."
            )

            return

        self.analyze_button.setEnabled(False)
        self.progress.setVisible(True)

        self.statusBar().showMessage(
            "Выполняется анализ…"
        )

        self.worker = AnalysisWorker(self.current_paths)

        self.worker.progress.connect(
            self.statusBar().showMessage
        )

        self.worker.finished_analysis.connect(
            self.analysis_finished
        )

        self.worker.failed.connect(
            self.analysis_failed
        )

        self.worker.start()

    def analysis_finished(self, analyzer, stats):

        self.analyzer = analyzer

        if getattr(self, "ai_page", None) is not None:
            setter = getattr(self.ai_page, "set_analyzer", None)
            if callable(setter):
                setter(self.analyzer)

        self.progress.setVisible(False)
        self.analyze_button.setEnabled(True)

        self.update_dashboard(stats)
        self.refresh_bags()
        self.refresh_evaluation()

        self.rcc_counter.setText(
            f"1N2N: {stats['rcc']}"
        )

        self.evaluation_counter.setText(
            f"1N2N: {stats['evaluation']}"
        )

        self.save_run(stats)
        self.load_recent_runs()

        self.statusBar().showMessage(
            "Анализ завершён"
        )

        self.navigate(0)

        QMessageBox.information(
            self,
            APP_NAME,

            "Анализ завершён.\n\n"

            f"Обработано файлов: {stats['files']}\n"
            f"Дубликатов пропущено: {stats['duplicates']}\n"
            f"Найдено багажа: {stats['bags']}\n\n"

            f"Успешных 1A2A: {stats['good']}\n"
            f"Проблемных 1N2N: {stats['bad']}\n"

            f"1T2T: {stats['t2t']}\n"
            f"1T2N: {stats['t2n']}\n"
            f"1A2T: {stats['a2t']}\n"
            f"1A2R: {stats['a2r']}\n"

            f"Без статуса: {stats['unknown']}\n\n"

            f"Проверка суммы категорий: "
            f"{stats['status_sum']} из {stats['bags']}\n"

            f"Калибровок: {stats['calibrations']}\n"
            f"EVALUATION: {stats['evaluation']}\n"
            f"Непривязанных ошибок: {stats['unmatched']}\n"
            f"Конфликтов идентификаторов: {stats['conflicts']}"
        )

    def analysis_failed(self, details):

        self.progress.setVisible(False)
        self.analyze_button.setEnabled(True)

        self.statusBar().showMessage(
            "Ошибка анализа"
        )

        QMessageBox.critical(
            self,
            APP_NAME,
            "Во время анализа произошла ошибка:\n\n"
            + details[-5000:]
        )

    # --------------------------------------------------------
    # DASHBOARD
    # --------------------------------------------------------

    def update_dashboard(self, stats):

        for key, label in self.cards.items():

            label.setText(
                str(stats.get(key, 0))
            )

        if stats["start"] and stats["end"]:

            self.period_label.setText(
                f"Период: {stats['start']} — {stats['end']}"
            )

        else:

            self.period_label.setText(
                "Период: временные метки не обнаружены"
            )

        self.status_check_label.setText(
            f"Проверка суммы категорий: "
            f"{stats['status_sum']} из {stats['bags']}"
        )

        self.error_table.setRowCount(0)

        for error, count in self.analyzer.errors.most_common(30):

            row = self.error_table.rowCount()
            self.error_table.insertRow(row)

            self.error_table.setItem(
                row, 0, QTableWidgetItem(error)
            )

            self.error_table.setItem(
                row, 1, QTableWidgetItem(str(count))
            )

    # --------------------------------------------------------
    # BAGGAGE TABLE
    # --------------------------------------------------------

    def refresh_bags(self, *_):

        if not hasattr(self, "bag_table"):
            return

        query = self.bag_search.text().strip().lower()
        status = self.status_filter.currentText()
        min_mentions = self.mentions_filter.value()

        first_file = (
            self.first_file_filter.text().strip().lower()
        )

        self.bag_table.setRowCount(0)

        for key, bag in sorted(self.analyzer.bags.items()):

            searchable = " ".join(
                [key]
                + list(bag["aliases"])
                + list(bag["barcodes"])
                + list(bag["bagids"])
                + list(bag["objects"])
                + list(bag["oids"])
                + [
                    bag.get("final_error", ""),
                    bag.get("final_error_source", ""),
                ]
            ).lower()

            if query and query not in searchable:
                continue

            if (
                status != "Все статусы"
                and bag["status"] != status
            ):
                continue

            if (
                min_mentions
                and bag["attempts"] < min_mentions
            ):
                continue

            if (
                first_file
                and first_file not in bag["first_file"].lower()
            ):
                continue

            row = self.bag_table.rowCount()
            self.bag_table.insertRow(row)

            values = [
                key,
                bag["status"],
                bag["final_error"],
                str(bag["attempts"]),
                str(len(bag["errors"])),
                bag["first_file"] or "—",
                ", ".join(sorted(bag["objects"])) or "—"
            ]

            for col, value in enumerate(values):

                item = QTableWidgetItem(value)
                if col == 2:
                    item.setToolTip(
                        value + "\nИсточник: "
                        + bag.get("final_error_source", "Не найдено")
                    )
                else:
                    item.setToolTip(value)

                item.setTextAlignment(
                    Qt.AlignmentFlag.AlignLeft |
                    Qt.AlignmentFlag.AlignVCenter
                )

                if col in (1, 2):

                    color = STATUS_COLORS.get(
                        bag["status"]
                    )

                    if color:
                        item.setForeground(color)

                self.bag_table.setItem(
                    row,
                    col,
                    item
                )

    # --------------------------------------------------------
    # EVALUATION TABLE
    # --------------------------------------------------------

    def refresh_evaluation(self):

        if not hasattr(self, "evaluation_table"):
            return

        self.evaluation_table.setRowCount(0)

        for key, bag in sorted(self.analyzer.bags.items()):

            if not bag["evaluation_error"]:
                continue

            row = self.evaluation_table.rowCount()
            self.evaluation_table.insertRow(row)

            values = [
                key,
                bag["status"],
                bag["final_error"],
                bag["first_file"] or "—"
            ]

            for col, value in enumerate(values):

                item = QTableWidgetItem(value)
                item.setToolTip(value)

                if col == 1:
                    item.setForeground(QColor("#EF4444"))

                self.evaluation_table.setItem(row, col, item)

    # --------------------------------------------------------
    # DETAILS
    # --------------------------------------------------------

    def show_bag_details(self, row, column):

        item = self.bag_table.item(row, 0)

        if not item:
            return

        bag = self.analyzer.bags.get(
            item.text()
        )

        if bag:
            BagHistoryDialog(bag, self).exec()

    def show_evaluation_details(self, row, column):

        item = self.evaluation_table.item(row, 0)

        if not item:
            return

        bag = self.analyzer.bags.get(
            item.text()
        )

        if bag:
            BagHistoryDialog(bag, self).exec()

    # --------------------------------------------------------
    # SAVE RUN
    # --------------------------------------------------------

    def save_run(self, stats):

        try:

            with db_connection() as db:

                db.execute("""
                    INSERT INTO runs (
                        started_at,
                        period_from,
                        period_to,
                        file_count,
                        baggage_count,
                        good_count,
                        bad_count,
                        error_count
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (

                    datetime.now().isoformat(),

                    str(stats["start"])
                    if stats["start"] else None,

                    str(stats["end"])
                    if stats["end"] else None,

                    stats["files"],
                    stats["bags"],
                    stats["good"],
                    stats["bad"],
                    stats["errors"]

                ))

        except sqlite3.Error as exc:

            self.statusBar().showMessage(
                f"Не удалось сохранить историю запуска: {exc}"
            )

    # --------------------------------------------------------
    # EXPIRATION
    # --------------------------------------------------------

    def check_expiration(self):

        if self.user["is_admin"]:
            return

        fresh_user = get_user_by_id(
            self.user["id"]
        )

        if not fresh_user or not fresh_user["active"]:

            QMessageBox.warning(
                self,
                APP_NAME,
                "Учётная запись отключена администратором."
            )

            self.close()
            return

        if user_is_expired(fresh_user):

            QMessageBox.warning(
                self,
                APP_NAME,
                "Срок действия демо-доступа истёк."
            )

            self.close()

    # --------------------------------------------------------
    # CLOSE
    # --------------------------------------------------------

    def closeEvent(self, event):

        if self.worker and self.worker.isRunning():

            QMessageBox.information(
                self,
                APP_NAME,
                "Дождитесь завершения анализа перед закрытием программы."
            )

            event.ignore()
            return

        finish_session(self.session_id)

        event.accept()


# ============================================================
# START
# ============================================================

def main():

    init_database()

    app = QApplication(sys.argv)

    app.setApplicationName(APP_NAME)
    app.setStyleSheet(DARK_STYLE)

    if not database_has_users():
        setup_dialog = FirstRunSetupDialog()
        if setup_dialog.exec() != QDialog.DialogCode.Accepted:
            sys.exit(0)

    login_dialog = LoginDialog()

    if login_dialog.exec() != QDialog.DialogCode.Accepted:
        sys.exit(0)

    user = login_dialog.user

    session_id = start_session(
        user["id"]
    )

    window = MainWindow(
        user,
        session_id
    )

    window.show()

    sys.exit(app.exec())


if __name__ == "__main__":
    main()