"""
Task 1: AES Symmetric Encryption Analysis
==========================================
This script demonstrates:
1. How AES works (SubBytes, ShiftRows, MixColumns, KeySchedule)
2. Comparison of AES-128 vs AES-256
3. Encryption using AES-CBC and AES-GCM modes
"""

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad
import time
import os

# ============================================================
# PART 1: AES THEORY EXPLANATION
# ============================================================
def explain_aes():
    print("=" * 70)
    print("PART 1: HOW AES WORKS")
    print("=" * 70)
    print("""
AES (Advanced Encryption Standard) is a symmetric block cipher that operates
on 128-bit blocks. It uses the following transformations in each round:

1. SubBytes (Substitution):
   - Each byte is replaced using an S-box (substitution box)
   - Provides non-linearity to resist cryptanalysis
   - Based on multiplicative inverse in GF(2^8) + affine transformation

2. ShiftRows (Permutation):
   - Row 0: No shift
   - Row 1: Shift left by 1 byte
   - Row 2: Shift left by 2 bytes
   - Row 3: Shift left by 3 bytes
   - Provides diffusion across columns

3. MixColumns (Mixing):
   - Each column is multiplied by a fixed polynomial matrix
   - Provides diffusion within columns
   - Skipped in the final round

4. AddRoundKey (Key Addition):
   - XOR the state with a round key derived from KeySchedule
   - Only step that introduces the key

KeySchedule:
   - Expands the cipher key into round keys
   - AES-128: 10 rounds, 11 round keys
   - AES-192: 12 rounds, 13 round keys  
   - AES-256: 14 rounds, 15 round keys
   - Uses RotWord, SubWord, and Rcon operations
""")

# ============================================================
# PART 2: AES-128 vs AES-256 COMPARISON
# ============================================================
def compare_aes_versions():
    print("\n" + "=" * 70)
    print("PART 2: AES-128 vs AES-256 COMPARISON")
    print("=" * 70)
    
    message = b"This is a test message for AES encryption comparison!"
    iterations = 1000
    
    results = {}
    
    for key_size, key_bits in [(16, 128), (32, 256)]:
        key = get_random_bytes(key_size)
        
        # Measure encryption time
        start_time = time.time()
        for _ in range(iterations):
            cipher = AES.new(key, AES.MODE_GCM)
            ciphertext, tag = cipher.encrypt_and_digest(pad(message, AES.block_size))
        encrypt_time = (time.time() - start_time) / iterations * 1000
        
        # Measure decryption time
        cipher = AES.new(key, AES.MODE_GCM)
        nonce = cipher.nonce
        ciphertext, tag = cipher.encrypt_and_digest(pad(message, AES.block_size))
        
        start_time = time.time()
        for _ in range(iterations):
            decipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
            plaintext = unpad(decipher.decrypt_and_verify(ciphertext, tag), AES.block_size)
        decrypt_time = (time.time() - start_time) / iterations * 1000
        
        results[key_bits] = {
            'encrypt_time': encrypt_time,
            'decrypt_time': decrypt_time,
            'rounds': 10 if key_bits == 128 else 14,
            'key_size': key_size
        }
    
    print("\n┌─────────────────┬─────────────────┬─────────────────┐")
    print("│ Property        │ AES-128         │ AES-256         │")
    print("├─────────────────┼─────────────────┼─────────────────┤")
    print(f"│ Key Size        │ 128 bits        │ 256 bits        │")
    print(f"│ Rounds          │ 10              │ 14              │")
    print(f"│ Encrypt (ms)    │ {results[128]['encrypt_time']:.4f}          │ {results[256]['encrypt_time']:.4f}          │")
    print(f"│ Decrypt (ms)    │ {results[128]['decrypt_time']:.4f}          │ {results[256]['decrypt_time']:.4f}          │")
    print("└─────────────────┴─────────────────┴─────────────────┘")
    
    print("""
SECURITY COMPARISON:
--------------------
• AES-128: 2^128 possible keys = ~3.4 × 10^38 combinations
  - Would take billions of years to brute-force with current technology
  - Considered secure for most applications

• AES-256: 2^256 possible keys = ~1.1 × 10^77 combinations
  - Quantum-resistant (Grover's algorithm reduces to 2^128 operations)
  - Required for TOP SECRET classification (NSA Suite B)
  - Slightly slower due to 4 additional rounds

BRUTE-FORCE FEASIBILITY:
------------------------
• Assuming 10^18 keys/second (theoretical supercomputer):
  - AES-128: ~10^13 years to exhaust keyspace
  - AES-256: ~10^51 years to exhaust keyspace
  - Age of universe: ~1.4 × 10^10 years

RECOMMENDATION: AES-256 for long-term security and quantum resistance.
""")

# ============================================================
# PART 3: AES-CBC ENCRYPTION
# ============================================================
def aes_cbc_demo():
    print("\n" + "=" * 70)
    print("PART 3: AES-CBC ENCRYPTION")
    print("=" * 70)
    
    # Sample message
    message = b"Hello, CryptoSafe Ltd! This is a secure message."
    
    # Generate key and IV
    key = get_random_bytes(32)  # AES-256
    iv = get_random_bytes(16)   # 128-bit IV
    
    # Encrypt
    cipher = AES.new(key, AES.MODE_CBC, iv)
    padded_message = pad(message, AES.block_size)
    ciphertext = cipher.encrypt(padded_message)
    
    # Decrypt to verify
    decipher = AES.new(key, AES.MODE_CBC, iv)
    decrypted = unpad(decipher.decrypt(ciphertext), AES.block_size)
    
    print(f"\nOriginal Message: {message.decode()}")
    print(f"\n┌─{'─' * 68}┐")
    print(f"│ {'AES-CBC Encryption Results':^66} │")
    print(f"├─{'─' * 68}┤")
    print(f"│ Key (hex):                                                         │")
    print(f"│ {key.hex()[:64]} │")
    print(f"│ {key.hex()[64:]:64} │")
    print(f"├─{'─' * 68}┤")
    print(f"│ IV (hex):                                                          │")
    print(f"│ {iv.hex():64} │")
    print(f"├─{'─' * 68}┤")
    print(f"│ Ciphertext (hex):                                                  │")
    for i in range(0, len(ciphertext.hex()), 64):
        print(f"│ {ciphertext.hex()[i:i+64]:64} │")
    print(f"├─{'─' * 68}┤")
    print(f"│ Decrypted: {decrypted.decode():53} │")
    print(f"└─{'─' * 68}┘")
    
    return key, iv, ciphertext

# ============================================================
# PART 4: AES-GCM ENCRYPTION
# ============================================================
def aes_gcm_demo():
    print("\n" + "=" * 70)
    print("PART 4: AES-GCM ENCRYPTION (Authenticated Encryption)")
    print("=" * 70)
    
    # Sample message
    message = b"Hello, CryptoSafe Ltd! This is a secure message."
    
    # Generate key (nonce is auto-generated in GCM mode)
    key = get_random_bytes(32)  # AES-256
    
    # Encrypt with authentication
    cipher = AES.new(key, AES.MODE_GCM)
    nonce = cipher.nonce
    ciphertext, tag = cipher.encrypt_and_digest(message)
    
    # Decrypt and verify
    decipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    decrypted = decipher.decrypt_and_verify(ciphertext, tag)
    
    print(f"\nOriginal Message: {message.decode()}")
    print(f"\n┌─{'─' * 68}┐")
    print(f"│ {'AES-GCM Encryption Results':^66} │")
    print(f"├─{'─' * 68}┤")
    print(f"│ Key (hex):                                                         │")
    print(f"│ {key.hex()[:64]} │")
    print(f"│ {key.hex()[64:]:64} │")
    print(f"├─{'─' * 68}┤")
    print(f"│ Nonce (hex):                                                       │")
    print(f"│ {nonce.hex():64} │")
    print(f"├─{'─' * 68}┤")
    print(f"│ Ciphertext (hex):                                                  │")
    for i in range(0, len(ciphertext.hex()), 64):
        print(f"│ {ciphertext.hex()[i:i+64]:64} │")
    print(f"├─{'─' * 68}┤")
    print(f"│ Authentication Tag (hex):                                          │")
    print(f"│ {tag.hex():64} │")
    print(f"├─{'─' * 68}┤")
    print(f"│ Decrypted: {decrypted.decode():53} │")
    print(f"└─{'─' * 68}┘")
    
    return key, nonce, ciphertext, tag

# ============================================================
# PART 5: CBC vs GCM MODE COMPARISON
# ============================================================
def compare_modes():
    print("\n" + "=" * 70)
    print("PART 5: CBC vs GCM MODE COMPARISON")
    print("=" * 70)
    print("""
┌──────────────────────┬─────────────────────────┬─────────────────────────┐
│ Feature              │ AES-CBC                 │ AES-GCM                 │
├──────────────────────┼─────────────────────────┼─────────────────────────┤
│ Type                 │ Block cipher mode       │ AEAD (Auth. Encryption) │
│ Confidentiality      │ ✓ Yes                   │ ✓ Yes                   │
│ Integrity            │ ✗ No (needs HMAC)       │ ✓ Yes (built-in)        │
│ Authenticity         │ ✗ No (needs HMAC)       │ ✓ Yes (built-in)        │
│ Padding Required     │ ✓ Yes (PKCS7)           │ ✗ No                    │
│ Parallelizable       │ Decrypt only            │ Both encrypt/decrypt    │
│ IV/Nonce             │ 128-bit IV              │ 96-bit nonce (typical)  │
│ Auth Tag             │ N/A                     │ 128-bit tag             │
│ Use Case             │ Legacy systems          │ Modern applications     │
│ Vulnerability        │ Padding oracle attacks  │ Nonce reuse is fatal    │
└──────────────────────┴─────────────────────────┴─────────────────────────┘

RECOMMENDATION: Use AES-GCM for new applications as it provides both
confidentiality and authenticity in a single operation.
""")

# ============================================================
# MAIN EXECUTION
# ============================================================
if __name__ == "__main__":
    print("\n" + "█" * 70)
    print("█" + " " * 68 + "█")
    print("█" + "  TASK 1: AES SYMMETRIC ENCRYPTION ANALYSIS  ".center(68) + "█")
    print("█" + "  CryptoSafe Ltd. Security Audit  ".center(68) + "█")
    print("█" + " " * 68 + "█")
    print("█" * 70 + "\n")
    
    explain_aes()
    compare_aes_versions()
    aes_cbc_demo()
    aes_gcm_demo()
    compare_modes()
    
    print("\n" + "=" * 70)
    print("TASK 1 COMPLETE")
    print("=" * 70)
