import gnupg
import os
from stegano import lsb 

class KeyEngine:
    def __init__(self):
        # 1. Try to find GPG automatically
        if os.path.exists("GnuPG/bin/gpg.exe"):
            self.gpg = gnupg.GPG(gpgbinary="GnuPG/bin/gpg.exe", gnupghome="GnuPG/home")
        else:
            potential_paths = [
                'C:\\Program Files (x86)\\GnuPG\\bin\\gpg.exe',
                'C:\\Program Files\\GnuPG\\bin\\gpg.exe'
            ]
            self.gpg = None
            for path in potential_paths:
                if os.path.exists(path):
                    self.gpg = gnupg.GPG(gpgbinary=path)
                    break
            
            if not self.gpg:
                try:
                    self.gpg = gnupg.GPG()
                except:
                    print("CRITICAL ERROR: GPG not found.")

    # --- KEY MANAGEMENT ---
    def get_all_keys(self):
        if self.gpg: return self.gpg.list_keys()
        return []

    def generate_key(self, name, email):
        if not self.gpg: return None
        input_data = self.gpg.gen_key_input(
            name_real=name, name_email=email, key_type='RSA', key_length=2048, passphrase='cyber'
        )
        return self.gpg.gen_key(input_data)
    
    def delete_key(self, fingerprint):
        if not self.gpg: return False
        try:
            self.gpg.delete_keys([fingerprint], True) # Secret
        except: pass
        try:
            self.gpg.delete_keys([fingerprint]) # Public
            return True
        except Exception as e:
            print(f"Delete Error: {e}")
            return False

    # --- NEW: IMPORT & EXPORT & LOOKUP ---
    def export_key(self, fingerprint, output_path):
        """Exports the public key to a file."""
        if not self.gpg: return False
        try:
            ascii_armored = self.gpg.export_keys(fingerprint)
            with open(output_path, 'w') as f:
                f.write(ascii_armored)
            return True
        except Exception as e:
            print(f"Export Error: {e}")
            return False

    def import_key(self, file_path):
        """Imports a key from a file."""
        if not self.gpg: return False
        try:
            with open(file_path, 'r') as f:
                key_data = f.read()
            result = self.gpg.import_keys(key_data)
            return result.count > 0
        except Exception as e:
            print(f"Import Error: {e}")
            return False

    def search_keys(self, query, server='keys.openpgp.org'):
        """Searches a public keyserver."""
        if not self.gpg: return []
        try:
            return self.gpg.search_keys(query, server)
        except:
            return []

    def recv_key(self, key_id, server='keys.openpgp.org'):
        """Downloads a key from the server."""
        if not self.gpg: return False
        try:
            result = self.gpg.recv_keys(server, key_id)
            return result.count > 0
        except:
            return False

    # --- ENCRYPTION & DECRYPTION ---
    def encrypt_file(self, file_path, recipient_id):
        if not self.gpg: return False
        try:
            with open(file_path, 'rb') as f:
                status = self.gpg.encrypt_file(
                    f, recipients=[recipient_id], output=file_path + ".gpg", always_trust=True
                )
            return status.ok
        except: return False

    def decrypt_file(self, file_path, passphrase):
        if not self.gpg: return False
        output_path = file_path.replace(".gpg", "")
        if output_path == file_path: output_path += ".decrypted"
        try:
            with open(file_path, 'rb') as f:
                status = self.gpg.decrypt_file(f, passphrase=passphrase, output=output_path)
            return status.ok
        except: return False

    # --- STEGANOGRAPHY ---
    def hide_message_in_image(self, image_path, secret_message, output_path):
        try:
            secret = lsb.hide(image_path, secret_message)
            secret.save(output_path)
            return True
        except: return False

    def reveal_message_from_image(self, image_path):
        try: return lsb.reveal(image_path)
        except: return "No hidden message found."