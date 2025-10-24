# THIS IS JUST FOR THE TESTING PURPOSE USE THIS WHEN U ARE WORKING WITH THE CLI FOR THE PROJECT 

import hashlib
import os
import random

def hash_file_content(filepath):
    """Calculates the SHA-256 hash of a file's content."""
    if not os.path.exists(filepath):
        print(f"Error: File not found at '{filepath}'")
        return None

    sha256 = hashlib.sha256()
    try:
        with open(filepath, 'rb') as f:
            # Read and update hash string in blocks of 4K
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256.update(byte_block)
        return sha256.hexdigest()
    except Exception as e:
        print(f"Error reading file: {e}")
        return None

def generate_strong_password(length=16):
    """Generates a secure password using letters, numbers, and symbols."""
    chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()_+-=[]{}|;:,.<>?/"
    if length < 8:
        length = 8
        print("Warning: Minimum length of 8 enforced for security.")
    
    password = ''.join(random.choice(chars) for _ in range(length))
    return password
