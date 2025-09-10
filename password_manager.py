import os
import json
import base64
import getpass
import secrets
import re
from argon2 import PasswordHasher
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.hashes import SHA512, SHA256
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes

# Constants
SALT_FILE = "salt.bin"  # File to store the cryptographic salt
DATA_FILE = "vault.json"  # File to store the encrypted password vault
MIN_MASTER_PASSWORD_LENGTH = 8  # Minimum length requirement for master password
MAX_PASSWORD_ATTEMPTS = 3  # Maximum allowed password attempt before lockout

def derive_key(password, salt):
    """
    Derive a cryptographic key from the master password using PBKDF2.
    
    This function uses a key derivation function to generate a cryptographic key
    from the user's master password and a salt value. PBKDF2 with SHA-256 is used
    with 100,000 iterations to protect against brute force attacks.
    
    Args:
        password (str): Master password
        salt (bytes): Salt for key derivation
    
    Returns:
        bytes: 32-byte cryptographic key suitable for AES-256
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),  # Now using the imported hashes module
        length=32,  # 256 bit key
        salt=salt,
        iterations=100000,  # High iteration count for security
        backend=default_backend()
    )
    return kdf.derive(password.encode())

class PasswordManager:
    def __init__(self):
        """
        Initialize the password manager.
        
        Generates a salt if it doesn't exist, and initializes class attributes
        to track the state of the password vault.
        """
        self.generate_salt()
        self.master_key = None  # Will store password hash
        self.vault_initialized = False  # Tracks if the vault has been set up
        self.encryption_key = None  # Will store derived encryption key for vault operations
        self.vault_data = {}  # In-memory vault data

    def verify_master_password(self, provided_password):
        """
        Verify the master password against the stored hash using Argon2.
        
        Uses Argon2 password hashing algorithm to verify the provided password
        against the stored hash. If verification succeeds, also derives the 
        encryption key for accessing the vault.
        
        Args:
            provided_password (str): The password to verify
            
        Returns:
            bool: True if password is correct, False otherwise
        """
        try:
            # Load the stored hash
            with open("master_key.txt", "r") as f:
                stored_hash = f.read().strip()

            # Verify password using Argon2
            ph = PasswordHasher()
            if ph.verify(stored_hash, provided_password):
                # Derive encryption key if password is correct
                salt = self.load_salt()
                self.encryption_key = derive_key(provided_password, salt)
                return True

            return False

        except Exception as e:
            print(f"Error verifying password: {e}")
            return False

    def verify_existing_vault(self):
        """
        Verify the existing vault by attempting to decrypt the entire vault.
        
        Checks if a vault exists and prompts for the master password to
        verify access. Enforces the maximum attempt limit for security.
        Loads the entire vault into memory if successful.
        
        Returns:
            bool: True if vault exists and master password is correct, False otherwise
        """
        try:
            # Check if vault file exists
            if not os.path.exists(DATA_FILE):
                return False
                
            # If vault exists but is empty, return False
            if os.path.getsize(DATA_FILE) == 0:
                return False
                
            # Prompt for master key
            attempts = MAX_PASSWORD_ATTEMPTS
            while attempts > 0:
                master_password = getpass.getpass(f"Enter master key to access vault (Attempts left: {attempts}): ")
                
                # Use the verification method
                if self.verify_master_password(master_password):
                    # Try to decrypt and load the vault
                    try:
                        self.load_vault()
                        print("Vault access successful!")
                        self.vault_initialized = True
                        return True
                    except Exception as e:
                        print(f"Error decrypting vault: {e}")
                        return False
                
                attempts -= 1
                print("Incorrect master key.")
            
            print("Max attempts reached. Access denied.")
            return False
        except Exception as e:
            print(f"Error accessing vault: {e}")
            return False

    def reset_vault(self):
        """
        Reset the entire password vault and salt.
        
        Removes all existing vault files (salt, data, and master key),
        regenerates a new salt, and resets internal state to create a fresh vault.
        
        Returns:
            bool: True if reset is successful, False otherwise
        """
        try:
            # Remove existing files
            if os.path.exists(SALT_FILE):
                os.remove(SALT_FILE)
            if os.path.exists(DATA_FILE):
                os.remove(DATA_FILE)
            if os.path.exists("master_key.txt"):
                os.remove("master_key.txt")
            
            # Regenerate salt
            self.generate_salt()
            
            # Reset master key and initialization
            self.master_key = None
            self.encryption_key = None
            self.vault_initialized = False
            self.vault_data = {}
            
            print("Vault has been reset. Creating a new vault...")
            return True
        except Exception as e:
            print(f"Error resetting vault: {e}")
            return False

    def initialize_master_key(self):
        """
        Initialize and store the master key securely using Argon2 hashing.
        
        Prompts the user to create a new master password, verifies that it meets
        strength requirements, and stores it securely using Argon2 hashing.
        Also derives the encryption key used for vault operations.
        """
        ph = PasswordHasher()
        self.display_password_requirements()

        while True:
            master_password = getpass.getpass("Create Master Password: ")
            confirm_password = getpass.getpass("Confirm Master Password: ")

            # Ensure passwords match
            if master_password != confirm_password:
                print("Passwords do not match. Try again.")
                continue

            # Check password strength
            is_strong, feedback = self.check_password_strength(master_password)
            if not is_strong:
                print(f"Weak password. {feedback}")
                continue

            # Load salt for key derivation
            salt = self.load_salt()

            # Hash master password for storage
            hashed_password = ph.hash(master_password)
            with open("master_key.txt", "w") as f:
                f.write(hashed_password)

            # Derive encryption key
            self.encryption_key = derive_key(master_password, salt)
            
            # Store reference to the hashed password
            self.master_key = hashed_password
            
            # Initialize empty vault
            self.vault_data = {}
            
            # Save the empty vault
            self.save_vault()
            
            print("Master key initialized successfully!")
            break

    def encrypt_data(self, data):
        """
        Encrypt data using the derived encryption key.
        
        Uses AES-GCM for authenticated encryption with a secure random IV.
        Provides confidentiality, integrity, and authenticity protection.
        
        Args:
            data (str or bytes): The data to encrypt
            
        Returns:
            str: Base64-encoded encrypted data (IV + tag + ciphertext)
            
        Raises:
            ValueError: If encryption key is not initialized
        """
        if not isinstance(data, bytes):
            data = data.encode('utf-8')
        
        if not self.encryption_key:
            raise ValueError("Encryption key not initialized")

        # Generate random IV (nonce)
        iv = os.urandom(12)
        
        # Create AES-GCM cipher with the key and IV
        cipher = Cipher(algorithms.AES(self.encryption_key), modes.GCM(iv), backend=default_backend())
        encryptor = cipher.encryptor()
        
        # Encrypt the data
        ciphertext = encryptor.update(data) + encryptor.finalize()
        
        # Return IV + authentication tag + ciphertext as base64 string
        return base64.b64encode(iv + encryptor.tag + ciphertext).decode()

    def decrypt_data(self, encrypted_data):
        """
        Decrypt data using the derived encryption key.
        
        Reverses the AES-GCM encryption process, extracting the IV and
        authentication tag to verify integrity before decryption.
        
        Args:
            encrypted_data (str): Base64-encoded encrypted data
            
        Returns:
            str: Decrypted data as string
            
        Raises:
            ValueError: If encryption key is not initialized
            cryptography.exceptions.InvalidTag: If data integrity is compromised
        """
        if not self.encryption_key:
            raise ValueError("Encryption key not initialized")

        # Decode from base64
        raw = base64.b64decode(encrypted_data)
        
        # Extract components: IV (12 bytes), authentication tag (16 bytes), and ciphertext
        iv, tag, ciphertext = raw[:12], raw[12:28], raw[28:]
        
        # Create AES-GCM cipher with the key, IV, and tag
        cipher = Cipher(algorithms.AES(self.encryption_key), modes.GCM(iv, tag), backend=default_backend())
        decryptor = cipher.decryptor()
        
        # Decrypt and return as string
        return (decryptor.update(ciphertext) + decryptor.finalize()).decode()

    def save_vault(self):
        """
        Save the entire vault data encrypted to disk.
        
        Serializes the vault data to JSON and encrypts the entire content
        before saving to the vault file.
        """
        if not self.encryption_key:
            raise ValueError("Encryption key not initialized")
            
        # Convert vault data to JSON string
        vault_json = json.dumps(self.vault_data)
        
        # Encrypt the entire vault
        encrypted_vault = self.encrypt_data(vault_json)
        
        # Save to file
        with open(DATA_FILE, 'w') as f:
            f.write(encrypted_vault)

    def load_vault(self):
        """
        Load and decrypt the entire vault from disk.
        
        Reads the encrypted vault file, decrypts it, and loads the
        decrypted JSON data into memory.
        """
        if not self.encryption_key:
            raise ValueError("Encryption key not initialized")
            
        try:
            # Read encrypted vault
            with open(DATA_FILE, 'r') as f:
                encrypted_vault = f.read()
                
            # Decrypt the vault
            decrypted_vault = self.decrypt_data(encrypted_vault)
            
            # Parse JSON
            self.vault_data = json.loads(decrypted_vault)
        except FileNotFoundError:
            # Initialize empty vault if file doesn't exist
            self.vault_data = {}
        except json.JSONDecodeError:
            # Handle corrupted JSON
            print("Warning: Vault file appears to be corrupted. Initializing empty vault.")
            self.vault_data = {}
        except Exception as e:
            print(f"Error loading vault: {e}")
            raise

    def generate_salt(self):
        """
        Generate a unique salt for the password manager if it doesn't exist.
        
        Creates a cryptographically random 16-byte salt value and stores it
        in the salt file. This salt is used in key derivation to protect
        against rainbow table attacks.
        """
        if not os.path.exists(SALT_FILE):
            with open(SALT_FILE, "wb") as f:
                f.write(os.urandom(16))  # 16 bytes (128 bits) of randomness

    def display_password_requirements(self):
        """
        Display clear password requirements to the user.
        
        Shows the minimum complexity requirements for passwords to ensure
        users create sufficiently strong passwords.
        """
        print("\nPassword Requirements:")
        print("1. Minimum length: 8 characters")
        print("2. Must include:")
        print("   - At least one uppercase letter")
        print("   - At least one lowercase letter")
        print("   - At least one number")
        print("   - At least one special character (!@#$%^&*(),.?\":{}|<>)")
        print("\nExample of a strong password: 'SecurePass123!'")

    def check_password_strength(self, password):
        """
        Evaluate password strength based on multiple criteria.
        
        Checks if the password meets minimum length and complexity requirements
        including uppercase, lowercase, numbers, and special characters.
        
        Args:
            password (str): The password to evaluate
            
        Returns:
            tuple: (bool, str) indicating if password is strong and feedback message
        """
        # Initialize feedback list
        feedback = []

        # Check length
        if len(password) < MIN_MASTER_PASSWORD_LENGTH:
            feedback.append(f"Password too short. Minimum {MIN_MASTER_PASSWORD_LENGTH} characters required.")
        
        # Check for complexity using regular expressions
        checks = [
            (r'[A-Z]', "No uppercase letters"),
            (r'[a-z]', "No lowercase letters"),
            (r'\d', "No numbers"),
            (r'[!@#$%^&*(),.?":{}|<>]', "No special characters")
        ]
        
        for pattern, message in checks:
            if not re.search(pattern, password):
                feedback.append(message)
        
        # If no feedback, password is strong
        return len(feedback) == 0, ". ".join(feedback) if feedback else "Strong password!"

    def load_salt(self):
        """
        Load the existing salt.
        
        Reads the salt value from the salt file for use in key derivation.
        
        Returns:
            bytes: The salt value
        """
        with open(SALT_FILE, "rb") as f:
            return f.read()

    def vault_initialization_menu(self):
        """
        Initial menu to choose between creating a new vault or accessing existing vault.
        
        Presents options to the user and handles their selection, including creating
        a new vault or verifying access to an existing vault.
        """
        while True:
            print("\n--- Password Vault Initialization ---")
            print("1. Create New Password Vault")
            print("2. Access Existing Password Vault")
            print("3. Exit")
            
            choice = input("Choose an option (1-3): ")
            
            if choice == '1':
                # Reset existing vault and create new
                self.reset_vault()
                self.initialize_master_key()
                break
            elif choice == '2':
                # Check if existing vault can be accessed
                if self.verify_existing_vault():
                    break
                else:
                    print("Could not access existing vault. Please create a new vault.")
            elif choice == '3':
                print("Exiting Password Manager.")
                exit()
            else:
                print("Invalid option. Please try again.")

    def generate_password(self, length=16):
        """
        Generate a cryptographically secure password.
        
        Creates a random password using secure random number generation,
        ensuring it meets all complexity requirements.
        
        Args:
            length (int): Desired password length, defaults to 16
            
        Returns:
            str: A secure, randomly generated password
        """
        # Generate a base random password
        base_password = secrets.token_urlsafe(length)[:length]
        
        # Ensure we have at least one of each required character type
        while True:
            uppercase = re.search(r'[A-Z]', base_password)
            lowercase = re.search(r'[a-z]', base_password)
            number = re.search(r'\d', base_password)
            special_char = re.search(r'[!@#$%^&*(),.?":{}|<>]', base_password)
            
            # If any type is missing, regenerate
            if not (uppercase and lowercase and number and special_char):
                # Inject missing character types
                if not uppercase:
                    base_password = base_password[:len(base_password)//2] + 'A' + base_password[len(base_password)//2:]
                if not lowercase:
                    base_password = base_password[:len(base_password)//2] + 'a' + base_password[len(base_password)//2:]
                if not number:
                    base_password = base_password[:len(base_password)//2] + '1' + base_password[len(base_password)//2:]
                if not special_char:
                    base_password = base_password[:len(base_password)//2] + '!' + base_password[len(base_password)//2:]
            
            # Check final strength
            is_strong, _ = self.check_password_strength(base_password)
            if is_strong:
                return base_password

    def add_password(self, domain, username):
        """
        Add a password for a specific domain.
        
        Allows the user to either generate a secure password or enter their own.
        Validates password strength before storing in the vault.
        
        Args:
            domain (str): The website or service name
            username (str): The username for this account
        """
        if not self.encryption_key:
            print("Master key not initialized. Please initialize first.")
            return

        print("\nPassword Entry Options:")
        print("1. Generate Secure Password")
        print("2. Enter Your Own Password")
        choice = input("Choose an option (1/2): ")

        if choice == '1':
            # Generate a secure password
            password = self.generate_password()
            print(f"Generated Password: {password}")
        else:
            # Manual password entry with strength checking
            self.display_password_requirements()
            while True:
                password = getpass.getpass("Enter your password: ")
                is_strong, feedback = self.check_password_strength(password)
                if is_strong:
                    break
                print(f"Weak password. {feedback}")

        # Store credentials in the vault data
        self.vault_data[domain] = {
            'username': username,
            'password': password
        }
        
        # Save the updated vault
        self.save_vault()

        print(f"Password for {domain} added successfully!")

    def retrieve_password(self, domain=None):
        """
        Retrieve a password for a specific domain.
        
        Requires master key authentication and provides domain selection.
        Lists all available domains and allows user to select one to retrieve.
        
        Args:
            domain (str, optional): Specific domain to retrieve. If None, prompts for selection.
        """
        if not self.encryption_key:
            print("Master key not initialized.")
            return

        # Check if vault is empty
        if not self.vault_data:
            print("No passwords stored.")
            return

        # List domains
        domains = list(self.vault_data.keys())
        if not domains:
            print("No passwords stored.")
            return

        # Display domains with numbers
        print("\n--- Stored Domains ---")
        for index, domain in enumerate(domains, 1):
            print(f"{index}. {domain}")

        # Prompt for domain selection
        try:
            domain_index = int(input("Enter the number of the domain to retrieve: ")) - 1
            if domain_index < 0 or domain_index >= len(domains):
                print("Invalid selection.")
                return
            
            selected_domain = domains[domain_index]
        except ValueError:
            print("Please enter a valid number.")
            return

        # Master password verification
        attempts = MAX_PASSWORD_ATTEMPTS
        while attempts > 0:
            master_password = getpass.getpass(f"Enter master password to retrieve {selected_domain} credentials (Attempts left: {attempts}): ")
            
            if self.verify_master_password(master_password):
                try:
                    username = self.vault_data[selected_domain]['username']
                    password = self.vault_data[selected_domain]['password']
                    
                    print(f"\nDomain: {selected_domain}")
                    print(f"Username: {username}")
                    print(f"Password: {password}")
                    return
                except Exception as e:
                    print(f"Error retrieving credentials: {e}")
                    return
            else:
                attempts -= 1
                print("Incorrect master password.")
        
        print("Max attempts reached. Access denied.")

    def list_passwords(self):
        """
        List all stored domains/services.
        
        Displays all domains stored in the vault with numbered indices.
        
        Returns:
            list: List of domain names for further use
        """
        if not self.encryption_key:
            print("Master key not initialized.")
            return []

        if not self.vault_data:
            print("Password vault is empty.")
            return []

        print("\n--- Stored Domains ---")
        for index, domain in enumerate(self.vault_data.keys(), 1):
            print(f"{index}. {domain}")

        return list(self.vault_data.keys())

    def update_password(self, domain):
        """
        Update an existing password entry.
        
        Allows the user to update either the username or password
        for an existing domain entry.
        
        Args:
            domain (str): The domain name to update
        """
        if not self.encryption_key:
            print("Master key not initialized.")
            return

        if domain not in self.vault_data:
            print(f"No entry found for {domain}")
            return

        print(f"\nUpdating password for {domain}")
        print("1. Update Username")
        print("2. Update Password")
        print("3. Cancel")
        
        choice = input("Choose an option (1-3): ")

        if choice == '1':
            new_username = input("Enter new username: ")
            self.vault_data[domain]['username'] = new_username
            print("Username updated successfully!")
        elif choice == '2':
            # Reuse password strength checking logic
            self.display_password_requirements()
            while True:
                new_password = getpass.getpass("Enter new password: ")
                is_strong, feedback = self.check_password_strength(new_password)
                if is_strong:
                    self.vault_data[domain]['password'] = new_password
                    print("Password updated successfully!")
                    break
                print(f"Weak password. {feedback}")
        else:
            return

        # Save updated vault
        self.save_vault()

    def delete_password(self, domain):
        """
        Delete a specific password entry.
        
        Removes a domain entry from the vault after confirmation.
        
        Args:
            domain (str): The domain name to delete
        """
        if not self.encryption_key:
            print("Master key not initialized.")
            return

        if domain not in self.vault_data:
            print(f"No entry found for {domain}")
            return

        # Confirm deletion
        confirm = input(f"Are you sure you want to delete the entry for {domain}? (y/n): ")
        if confirm.lower() == 'y':
            del self.vault_data[domain]
            self.save_vault()
            print(f"Entry for {domain} deleted successfully!")
        else:
            print("Deletion cancelled.")

    def main_menu(self):
        """
        Main menu for the password manager.
        
        Provides the main interface for interacting with the password manager,
        including options to add, retrieve, list, update, and delete passwords.
        """
        # Initial vault initialization
        self.vault_initialization_menu()

        # Only initialize master key if it hasn't been set during vault initialization
        if not self.master_key and self.encryption_key:
            self.master_key = self.encryption_key

        while True:
            print("\n--- Password Manager ---")
            print("1. Add New Password")
            print("2. Retrieve Password")
            print("3. List domains")
            print("4. Update Password")
            print("5. Delete Password")
            print("6. Generate Password")
            print("7. Exit")

            choice = input("Choose an option (1-7): ")

            if choice == '1':
                domain = input("Enter domain/service name: ")
                username = input("Enter username: ")
                self.add_password(domain, username)
            elif choice == '2':
                self.retrieve_password()
            elif choice == '3':
                self.list_passwords()
            elif choice == '4':
                domains = self.list_passwords()
                if domains:
                    try:
                        index = int(input("Enter the number of the domain to update: ")) - 1
                        if 0 <= index < len(domains):
                            self.update_password(domains[index])
                        else:
                            print("Invalid selection.")
                    except ValueError:
                        print("Please enter a valid number.")
            elif choice == '5':
                domains = self.list_passwords()
                if domains:
                    try:
                        index = int(input("Enter the number of the domain to delete: ")) - 1
                        if 0 <= index < len(domains):
                            self.delete_password(domains[index])
                        else:
                            print("Invalid selection.")
                    except ValueError:
                        print("Please enter a valid number.")
            elif choice == '6':
                print("Generated Secure Password:", self.generate_password())
            elif choice == '7':
                print("Exiting Password Manager. Stay secure!")
                break
            else:
                print("Invalid option. Please try again.")

def main():
    """
    Main function to initialize and run the password manager application.
    
    Creates a new PasswordManager instance and starts the main menu.
    """
    password_manager = PasswordManager()
    password_manager.main_menu()

if __name__ == "__main__":
    main()
