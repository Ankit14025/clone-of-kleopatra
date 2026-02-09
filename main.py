import sys
import os
import sqlite3
import hashlib
from PyQt6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, 
                             QHBoxLayout, QTableWidget, QTableWidgetItem, QHeaderView, 
                             QPushButton, QLabel, QMessageBox, QFileDialog, 
                             QStackedWidget, QLineEdit, QInputDialog, QFrame, QDialog, 
                             QComboBox, QToolBar, QMenu, QStatusBar, QStyle)
from PyQt6.QtCore import Qt, QSize
from PyQt6.QtGui import QFont, QColor, QAction, QIcon

import backend

# --- 0. DATABASE MANAGER (Same as before) ---
class DatabaseManager:
    DB_NAME = "cyber_users.db"
    @staticmethod
    def init_db():
        conn = sqlite3.connect(DatabaseManager.DB_NAME)
        cursor = conn.cursor()
        cursor.execute('''CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, password_hash TEXT, role TEXT)''')
        cursor.execute('SELECT count(*) FROM users')
        if cursor.fetchone()[0] == 0:
            admin_pass = hashlib.sha256("admin123".encode()).hexdigest()
            cursor.execute('INSERT INTO users VALUES (?, ?, ?)', ("admin", admin_pass, "ADMIN"))
        conn.commit()
        conn.close()
    @staticmethod
    def verify_user(username, password):
        conn = sqlite3.connect(DatabaseManager.DB_NAME)
        cursor = conn.cursor()
        pass_hash = hashlib.sha256(password.encode()).hexdigest()
        cursor.execute('SELECT role FROM users WHERE username=? AND password_hash=?', (username, pass_hash))
        result = cursor.fetchone()
        conn.close()
        return result[0] if result else None
    @staticmethod
    def create_user(username, password):
        try:
            conn = sqlite3.connect(DatabaseManager.DB_NAME)
            cursor = conn.cursor()
            pass_hash = hashlib.sha256(password.encode()).hexdigest()
            cursor.execute('INSERT INTO users VALUES (?, ?, ?)', (username, pass_hash, "USER"))
            conn.commit()
            conn.close()
            return True
        except sqlite3.IntegrityError:
            return False

# --- CUSTOM DIALOGS ---
class LookupDialog(QDialog):
    """Dialog to search keys on a public server."""
    def __init__(self, engine, parent=None):
        super().__init__(parent)
        self.engine = engine
        self.setWindowTitle("Lookup on Server")
        self.resize(600, 400)
        self.setStyleSheet("background-color: #1e1e1e; color: #f0f0f0;")
        
        layout = QVBoxLayout(self)
        
        # Search Bar
        search_layout = QHBoxLayout()
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Search by Name or Email (e.g. edward@snowden.com)")
        self.search_input.setStyleSheet("background-color: #2d2d30; color: white; padding: 8px; border: 1px solid #3e3e42;")
        
        btn_search = QPushButton("Search")
        btn_search.clicked.connect(self.do_search)
        btn_search.setStyleSheet("background-color: #007acc; color: white; padding: 8px;")
        
        search_layout.addWidget(self.search_input)
        search_layout.addWidget(btn_search)
        layout.addLayout(search_layout)
        
        # Results Table
        self.table = QTableWidget()
        self.table.setColumnCount(3)
        self.table.setHorizontalHeaderLabels(["Key ID", "Date", "User ID"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setStyleSheet("QTableWidget { background-color: #252526; border: none; } QHeaderView::section { background-color: #333; color: white; }")
        layout.addWidget(self.table)
        
        # Import Button
        btn_import = QPushButton("Import Selected Key")
        btn_import.clicked.connect(self.do_import)
        btn_import.setStyleSheet("background-color: #2d2d30; color: #007acc; border: 1px solid #007acc; padding: 10px;")
        layout.addWidget(btn_import)

    def do_search(self):
        query = self.search_input.text()
        if not query: return
        self.table.setRowCount(0)
        results = self.engine.search_keys(query)
        
        for key in results:
            row = self.table.rowCount()
            self.table.insertRow(row)
            self.table.setItem(row, 0, QTableWidgetItem(key['keyid']))
            self.table.setItem(row, 1, QTableWidgetItem(key['date']))
            # Handle potential list or string for uids
            uid = key['uids'][0] if isinstance(key['uids'], list) and key['uids'] else str(key['uids'])
            self.table.setItem(row, 2, QTableWidgetItem(uid))

    def do_import(self):
        row = self.table.currentRow()
        if row < 0: return QMessageBox.warning(self, "Error", "Select a key to import.")
        key_id = self.table.item(row, 0).text()
        
        if self.engine.recv_key(key_id):
            QMessageBox.information(self, "Success", "Key Imported Successfully!")
            self.accept()
        else:
            QMessageBox.warning(self, "Error", "Failed to import key.")

class EncryptSelectionDialog(QDialog):
    def __init__(self, keys, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Select Recipient")
        self.setFixedSize(400, 150)
        self.setStyleSheet("background-color: #2d2d30; color: #f0f0f0;")
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("Select Recipient:"))
        self.combo = QComboBox()
        self.combo.setStyleSheet("background: #1e1e1e; color: #007acc; padding: 5px; border: 1px solid #3e3e42;")
        self.fingerprints = []
        for key in keys:
            uid = key['uids'][0] if key['uids'] else "Unknown"
            fid = key['fingerprint']
            self.combo.addItem(f"{uid} (ID: {fid[-8:]})")
            self.fingerprints.append(fid)
        layout.addWidget(self.combo)
        btn = QPushButton("Encrypt")
        btn.setStyleSheet("background-color: #007acc; color: white; border: none; padding: 8px;")
        btn.clicked.connect(self.accept)
        layout.addWidget(btn)
    def get_selected_fingerprint(self):
        if not self.fingerprints: return None
        return self.fingerprints[self.combo.currentIndex()]

class DecryptSelectionDialog(QDialog):
    def __init__(self, keys, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Decrypt File")
        self.setFixedSize(400, 220)
        self.setStyleSheet("background-color: #2d2d30; color: #f0f0f0;")
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("1. Select Your Identity:"))
        self.combo = QComboBox()
        self.combo.setStyleSheet("background: #1e1e1e; color: #007acc; padding: 5px; border: 1px solid #3e3e42;")
        for key in keys:
            uid = key['uids'][0] if key['uids'] else "Unknown"
            self.combo.addItem(f"{uid}")
        layout.addWidget(self.combo)
        layout.addWidget(QLabel("2. Enter Passphrase:"))
        self.pass_input = QLineEdit()
        self.pass_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.pass_input.setPlaceholderText("Password (Default: cyber)")
        self.pass_input.setStyleSheet("background: #1e1e1e; color: #007acc; padding: 5px; border: 1px solid #3e3e42;")
        layout.addWidget(self.pass_input)
        btn = QPushButton("Decrypt")
        btn.setStyleSheet("background-color: #007acc; color: white; border: none; padding: 8px;")
        btn.clicked.connect(self.accept)
        layout.addWidget(btn)
    def get_password(self):
        return self.pass_input.text()

# --- LOGIN SCREEN ---
class LoginScreen(QDialog):
    def __init__(self):
        super().__init__()
        DatabaseManager.init_db()
        self.user_role = None 
        self.setFixedSize(400, 520)
        self.setWindowFlags(Qt.WindowType.FramelessWindowHint)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        layout = QVBoxLayout(self)
        self.container = QFrame()
        self.container.setObjectName("LoginCard")
        self.container.setStyleSheet("#LoginCard { background-color: #1e1e1e; border: 1px solid #3e3e42; border-radius: 5px; } QLabel { color: #f0f0f0; } QLineEdit { background-color: #2d2d30; color: white; border: 1px solid #3e3e42; padding: 10px; font-size: 14px; } QPushButton { padding: 12px; font-weight: bold; font-size: 14px; }")
        inner = QVBoxLayout(self.container)
        inner.setSpacing(15)
        inner.setContentsMargins(40, 40, 40, 40)
        title = QLabel("CYBER OPS\nAuthentication")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title.setStyleSheet("font-size: 26px; font-weight: bold; margin-bottom: 20px;")
        inner.addWidget(title)
        self.user_input = QLineEdit(); self.user_input.setPlaceholderText("Username"); inner.addWidget(self.user_input)
        self.pass_input = QLineEdit(); self.pass_input.setPlaceholderText("Password"); self.pass_input.setEchoMode(QLineEdit.EchoMode.Password); inner.addWidget(self.pass_input)
        btn_login = QPushButton("Login"); btn_login.clicked.connect(self.handle_login); btn_login.setStyleSheet("background-color: #007acc; color: white; border: none;"); inner.addWidget(btn_login)
        btn_signup = QPushButton("Create Account"); btn_signup.clicked.connect(self.handle_signup); btn_signup.setStyleSheet("background-color: transparent; color: #007acc; border: 1px solid #007acc;"); inner.addWidget(btn_signup)
        btn_demo = QPushButton("Start Demo Mode"); btn_demo.clicked.connect(self.handle_demo); btn_demo.setStyleSheet("background-color: transparent; color: #aaa; border: none; font-style: italic;"); inner.addWidget(btn_demo)
        btn_exit = QPushButton("Exit"); btn_exit.clicked.connect(sys.exit); btn_exit.setStyleSheet("background-color: transparent; color: #888; border: none;"); inner.addWidget(btn_exit)
        layout.addWidget(self.container)
    def handle_login(self):
        role = DatabaseManager.verify_user(self.user_input.text(), self.pass_input.text())
        if role: self.user_role = role; self.accept()
        else: QMessageBox.warning(self, "Error", "Invalid Credentials")
    def handle_signup(self):
        u, o1 = QInputDialog.getText(self, "Sign Up", "Username:")
        if o1 and u:
            p, o2 = QInputDialog.getText(self, "Sign Up", "Password:", QLineEdit.EchoMode.Password)
            if o2 and p:
                if DatabaseManager.create_user(u, p): QMessageBox.information(self, "Success", "Account Created!")
                else: QMessageBox.warning(self, "Error", "User exists.")
    def handle_demo(self):
        self.user_role = "DEMO"; self.accept()

# --- MAIN DASHBOARD ---
class CyberDashboard(QMainWindow):
    def __init__(self, role):
        super().__init__()
        self.role = role 
        self.engine = backend.KeyEngine()
        self.setWindowTitle("Kleopatra - Cyber Ops Edition")
        self.resize(1100, 700)
        self.setStyleSheet("background-color: #1e1e1e; color: #f0f0f0; font-family: 'Segoe UI';")
        self.setup_menu_bar()
        self.setup_toolbar()
        self.content_area = QStackedWidget()
        self.setCentralWidget(self.content_area)
        self.page_welcome = self.create_welcome_page()
        self.page_keys = self.create_key_page() 
        self.page_crypto = self.create_crypto_page() 
        self.page_stego = self.create_stego_page() 
        self.content_area.addWidget(self.page_welcome); self.content_area.addWidget(self.page_keys); self.content_area.addWidget(self.page_crypto); self.content_area.addWidget(self.page_stego)
        self.status_bar = QStatusBar(); self.status_bar.showMessage(f"Connected as: {self.role}"); self.setStatusBar(self.status_bar)

    def setup_menu_bar(self):
        menubar = self.menuBar()
        menubar.setStyleSheet("QMenuBar { background-color: #1e1e1e; color: #f0f0f0; border-bottom: 1px solid #3e3e42; } QMenuBar::item { background: transparent; padding: 5px 10px; } QMenuBar::item:selected { background-color: #3e3e42; } QMenu { background-color: #1e1e1e; border: 1px solid #3e3e42; } QMenu::item:selected { background-color: #007acc; }")
        file = menubar.addMenu("File"); file.addAction("New Key Pair", self.generate_key_dialog); file.addSeparator(); file.addAction("Exit", self.close)
        view = menubar.addMenu("View"); view.addAction("Refresh", self.refresh_keys)
        certs = menubar.addMenu("Certificates"); certs.addAction("Delete Selected", self.delete_key_action)

    def setup_toolbar(self):
        toolbar = QToolBar("Main")
        toolbar.setMovable(False); toolbar.setIconSize(QSize(32, 32)); toolbar.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextUnderIcon)
        toolbar.setStyleSheet("QToolBar { background-color: #1e1e1e; border-bottom: 1px solid #3e3e42; padding: 5px; spacing: 10px; } QToolButton { color: #f0f0f0; background: transparent; padding: 5px; font-size: 11px; } QToolButton:hover { background-color: #3e3e42; border-radius: 4px; }")
        self.addToolBar(toolbar)
        style = self.style()
        act_enc = QAction(style.standardIcon(QStyle.StandardPixmap.SP_DialogApplyButton), "Sign/Encrypt", self); act_enc.triggered.connect(lambda: self.switch_to_page(2)); toolbar.addAction(act_enc)
        act_dec = QAction(style.standardIcon(QStyle.StandardPixmap.SP_DialogYesButton), "Decrypt/Verify", self); act_dec.triggered.connect(lambda: self.switch_to_page(2)); toolbar.addAction(act_dec)
        toolbar.addSeparator()
        
        # IMPORT
        act_imp = QAction(style.standardIcon(QStyle.StandardPixmap.SP_ArrowDown), "Import", self)
        act_imp.triggered.connect(self.import_key_action)
        toolbar.addAction(act_imp)

        # EXPORT
        act_exp = QAction(style.standardIcon(QStyle.StandardPixmap.SP_ArrowUp), "Export", self)
        act_exp.triggered.connect(self.export_key_action)
        toolbar.addAction(act_exp)

        act_cert = QAction(style.standardIcon(QStyle.StandardPixmap.SP_FileDialogDetailedView), "Certificates", self); act_cert.triggered.connect(lambda: self.switch_to_page(1)); toolbar.addAction(act_cert)
        toolbar.addSeparator()
        
        # LOOKUP
        act_look = QAction(style.standardIcon(QStyle.StandardPixmap.SP_FileDialogContentsView), "Lookup on Server", self)
        act_look.triggered.connect(self.lookup_key_action)
        toolbar.addAction(act_look)

        toolbar.addSeparator()
        act_note = QAction(style.standardIcon(QStyle.StandardPixmap.SP_FileIcon), "Steganography", self); act_note.triggered.connect(lambda: self.switch_to_page(3)); toolbar.addAction(act_note)

    def switch_to_page(self, index):
        self.content_area.setCurrentIndex(index)
        if index == 1: self.refresh_keys()

    # --- PAGES & ACTIONS ---
    def create_welcome_page(self):
        page = QWidget()
        page.setStyleSheet("background-color: #1e1e1e; color: #f0f0f0;")
        layout = QVBoxLayout(page); layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title = QLabel("Welcome to Cyber Ops"); title.setStyleSheet("font-size: 24px; font-weight: bold; color: #f0f0f0; margin-bottom: 10px;"); title.setAlignment(Qt.AlignmentFlag.AlignCenter); layout.addWidget(title)
        desc = QLabel("Cyber Ops is a front-end for GnuPG."); desc.setStyleSheet("font-size: 14px; color: #aaaaaa; margin-bottom: 40px;"); desc.setAlignment(Qt.AlignmentFlag.AlignCenter); layout.addWidget(desc)
        btn_box = QHBoxLayout(); btn_box.setSpacing(20); btn_box.setAlignment(Qt.AlignmentFlag.AlignCenter)
        btn_new = QPushButton("\n+ New Key Pair"); btn_new.setFixedSize(140, 100); btn_new.clicked.connect(self.generate_key_dialog); btn_new.setStyleSheet("QPushButton { background-color: #2d2d30; border: 1px solid #3e3e42; color: #007acc; font-weight: bold; font-size: 14px; } QPushButton:hover { background-color: #3e3e42; border: 1px solid #007acc; }"); btn_box.addWidget(btn_new)
        btn_imp = QPushButton("\nImport..."); btn_imp.setFixedSize(140, 100); btn_imp.clicked.connect(self.import_key_action); btn_imp.setStyleSheet("QPushButton { background-color: #2d2d30; border: 1px solid #3e3e42; color: #f0f0f0; font-weight: bold; font-size: 14px; } QPushButton:hover { background-color: #3e3e42; border: 1px solid #f0f0f0; }"); btn_box.addWidget(btn_imp)
        layout.addLayout(btn_box)
        return page

    def create_key_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        lbl = QLabel("My Certificates"); lbl.setStyleSheet("font-size: 18px; font-weight: bold; color: #007acc; margin-bottom: 10px;"); layout.addWidget(lbl)
        self.table = QTableWidget(); self.table.setColumnCount(3); self.table.setHorizontalHeaderLabels(["Name / ID", "Fingerprint", "Validity"]); self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch); self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows); self.table.setStyleSheet("QTableWidget { background-color: #1e1e1e; border: 1px solid #3e3e42; gridline-color: #2d2d30; color: #f0f0f0; } QHeaderView::section { background-color: #2d2d30; padding: 5px; border: none; color: #f0f0f0; font-weight: bold; } QTableWidget::item:selected { background-color: #007acc; color: white; }"); layout.addWidget(self.table)
        return page

    def create_crypto_page(self):
        page = QWidget(); layout = QVBoxLayout(page)
        lbl = QLabel("Encryption & Decryption Lab"); lbl.setStyleSheet("font-size: 18px; font-weight: bold; color: #007acc; margin-bottom: 10px;"); layout.addWidget(lbl)
        box_enc = QFrame(); box_enc.setStyleSheet("background-color: #2d2d30; border-radius: 5px; padding: 15px;"); l_enc = QVBoxLayout(box_enc); l_enc.addWidget(QLabel("ENCRYPT FILE")); btn_enc = QPushButton("Choose File..."); btn_enc.clicked.connect(self.encrypt_file_action); btn_enc.setStyleSheet("background-color: #007acc; color: white; border: none; padding: 8px; font-weight: bold;"); l_enc.addWidget(btn_enc); layout.addWidget(box_enc)
        box_dec = QFrame(); box_dec.setStyleSheet("background-color: #2d2d30; border-radius: 5px; padding: 15px; margin-top: 20px;"); l_dec = QVBoxLayout(box_dec); l_dec.addWidget(QLabel("DECRYPT FILE")); btn_dec = QPushButton("Choose File..."); btn_dec.clicked.connect(self.decrypt_file_action); btn_dec.setStyleSheet("background-color: #2d2d30; border: 1px solid #007acc; color: #007acc; padding: 8px; font-weight: bold;"); l_dec.addWidget(btn_dec); layout.addWidget(box_dec)
        layout.addStretch()
        return page

    def create_stego_page(self):
        page = QWidget(); layout = QVBoxLayout(page)
        lbl = QLabel("Steganography (Bonus Tool)"); lbl.setStyleSheet("font-size: 18px; font-weight: bold; color: #ea80fc; margin-bottom: 10px;"); layout.addWidget(lbl)
        self.stego_input = QLineEdit(); self.stego_input.setPlaceholderText("Enter secret message..."); self.stego_input.setStyleSheet("padding: 10px; background-color: #2d2d30; border: 1px solid #3e3e42; color: white;"); layout.addWidget(self.stego_input)
        btn_hide = QPushButton("Hide"); btn_hide.clicked.connect(self.stego_hide_action); btn_hide.setStyleSheet("background-color: #ea80fc; color: black; border: none; padding: 10px; font-weight: bold; margin-top: 10px;"); layout.addWidget(btn_hide)
        btn_rev = QPushButton("Reveal"); btn_rev.clicked.connect(self.stego_reveal_action); btn_rev.setStyleSheet("background-color: transparent; border: 1px solid #ea80fc; color: #ea80fc; padding: 10px; margin-top: 10px;"); layout.addWidget(btn_rev)
        self.stego_result = QLabel(""); self.stego_result.setStyleSheet("color: #ea80fc; margin-top: 20px; font-size: 14px;"); layout.addWidget(self.stego_result); layout.addStretch()
        return page

    # --- FUNCTIONALITY ---
    def refresh_keys(self):
        keys = self.engine.get_all_keys()
        self.table.setRowCount(0)
        for key in keys:
            row = self.table.rowCount(); self.table.insertRow(row)
            uid = key['uids'][0] if key['uids'] else "Unknown"
            self.table.setItem(row, 0, QTableWidgetItem(uid))
            self.table.setItem(row, 1, QTableWidgetItem(key['fingerprint']))
            self.table.setItem(row, 2, QTableWidgetItem("Certified" if key['trust'] else "Unknown"))

    def generate_key_dialog(self):
        name, ok1 = QInputDialog.getText(self, "New Certificate", "Enter Name:")
        if ok1 and name:
            email, ok2 = QInputDialog.getText(self, "New Certificate", "Enter Email:")
            if ok2 and email:
                self.engine.generate_key(name, email)
                self.refresh_keys()
                self.switch_to_page(1)

    def delete_key_action(self):
        try:
            current_row = self.table.currentRow()
            if current_row < 0: return QMessageBox.warning(self, "Error", "Select a certificate to delete.")
            fingerprint = self.table.item(current_row, 1).text()
            confirm = QMessageBox.question(self, "Delete", "Delete this certificate?", QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
            if confirm == QMessageBox.StandardButton.Yes:
                self.engine.delete_key(fingerprint); self.refresh_keys()
        except Exception as e: QMessageBox.critical(self, "Error", str(e))

    def import_key_action(self):
        fname, _ = QFileDialog.getOpenFileName(self, "Import Key", "", "Key Files (*.asc *.gpg)")
        if fname:
            if self.engine.import_key(fname): QMessageBox.information(self, "Success", "Key Imported!")
            else: QMessageBox.warning(self, "Error", "Import Failed.")
            self.refresh_keys()

    def export_key_action(self):
        current_row = self.table.currentRow()
        if current_row < 0: return QMessageBox.warning(self, "Error", "Select a key to export.")
        fingerprint = self.table.item(current_row, 1).text()
        fname, _ = QFileDialog.getSaveFileName(self, "Export Key", "public_key.asc")
        if fname:
            if self.engine.export_key(fingerprint, fname): QMessageBox.information(self, "Success", "Key Exported!")
            else: QMessageBox.warning(self, "Error", "Export Failed.")

    def lookup_key_action(self):
        dlg = LookupDialog(self.engine, self)
        if dlg.exec() == QDialog.DialogCode.Accepted: self.refresh_keys()

    def encrypt_file_action(self):
        keys = self.engine.get_all_keys()
        if not keys: return QMessageBox.warning(self, "Error", "No certificates found.")
        fname, _ = QFileDialog.getOpenFileName(self, "Select File")
        if fname:
            dlg = EncryptSelectionDialog(keys, self)
            if dlg.exec() == QDialog.DialogCode.Accepted:
                fpr = dlg.get_selected_fingerprint()
                if self.engine.encrypt_file(fname, fpr): QMessageBox.information(self, "Success", "File Encrypted.")
                else: QMessageBox.critical(self, "Error", "Encryption Failed.")

    def decrypt_file_action(self):
        keys = self.engine.get_all_keys()
        fname, _ = QFileDialog.getOpenFileName(self, "Select Encrypted File")
        if fname:
            dlg = DecryptSelectionDialog(keys, self)
            if dlg.exec() == QDialog.DialogCode.Accepted:
                pw = dlg.get_password()
                if self.engine.decrypt_file(fname, pw): QMessageBox.information(self, "Success", "File Decrypted.")
                else: QMessageBox.critical(self, "Error", "Decryption Failed (Wrong Password?)")

    def stego_hide_action(self):
        msg = self.stego_input.text(); img, _ = QFileDialog.getOpenFileName(self, "Select Image"); 
        if img:
            save, _ = QFileDialog.getSaveFileName(self, "Save Image", "hidden.png")
            if save and self.engine.hide_message_in_image(img, msg, save): QMessageBox.information(self, "Success", "Message Hidden.")

    def stego_reveal_action(self):
        img, _ = QFileDialog.getOpenFileName(self, "Select Image")
        if img: self.stego_result.setText(f"Decoded: {self.engine.reveal_message_from_image(img)}")

if __name__ == "__main__":
    app = QApplication(sys.argv)
    login = LoginScreen()
    if login.exec() == QDialog.DialogCode.Accepted:
        window = CyberDashboard(login.user_role)
        window.show()
        sys.exit(app.exec())