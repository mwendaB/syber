"""
Task 2: RSA Key Generation and Usage
=====================================
This script demonstrates:
1. RSA key pair generation (1024, 2048, 4096 bits)
2. Performance measurements (generation, encryption, decryption)
3. RSA-1024 vulnerabilities
4. OAEP padding explanation
"""

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend
import time
import sys

# ============================================================
# PART 1: RSA KEY GENERATION AND BENCHMARKING
# ============================================================
def generate_and_benchmark_rsa():
    print("=" * 70)
    print("PART 1: RSA KEY GENERATION BENCHMARKING")
    print("=" * 70)
    
    key_sizes = [1024, 2048, 4096]
    results = {}
    
    test_message = b"CryptoSafe Ltd. confidential message for RSA testing!"
    
    for bits in key_sizes:
        print(f"\nGenerating RSA-{bits} key pair...")
        
        # Measure key generation time
        start_time = time.time()
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=bits,
            backend=default_backend()
        )
        gen_time = time.time() - start_time
        
        public_key = private_key.public_key()
        
        # Get key sizes in bytes
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        # Calculate max message size for OAEP with SHA-256
        # Formula: key_size_bytes - 2 * hash_size - 2 = max_message_size
        max_msg_size = (bits // 8) - 2 * 32 - 2
        
        # Truncate message if too long for key size
        msg_to_encrypt = test_message[:max_msg_size] if len(test_message) > max_msg_size else test_message
        
        # Measure encryption time (average of 100 iterations)
        iterations = 100
        start_time = time.time()
        for _ in range(iterations):
            ciphertext = public_key.encrypt(
                msg_to_encrypt,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
        encrypt_time = (time.time() - start_time) / iterations * 1000
        
        # Measure decryption time
        start_time = time.time()
        for _ in range(iterations):
            plaintext = private_key.decrypt(
                ciphertext,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
        decrypt_time = (time.time() - start_time) / iterations * 1000
        
        results[bits] = {
            'gen_time': gen_time,
            'encrypt_time': encrypt_time,
            'decrypt_time': decrypt_time,
            'private_size': len(private_pem),
            'public_size': len(public_pem),
            'ciphertext_size': len(ciphertext),
            'max_msg_size': max_msg_size
        }
        
        print(f"  ✓ Generated in {gen_time:.3f} seconds")
    
    # Display results table
    print("\n" + "=" * 70)
    print("PERFORMANCE COMPARISON TABLE")
    print("=" * 70)
    print("""
┌──────────────────────┬──────────────┬──────────────┬──────────────┐
│ Metric               │ RSA-1024     │ RSA-2048     │ RSA-4096     │
├──────────────────────┼──────────────┼──────────────┼──────────────┤""")
    print(f"│ Key Gen Time (s)     │ {results[1024]['gen_time']:>10.4f}  │ {results[2048]['gen_time']:>10.4f}  │ {results[4096]['gen_time']:>10.4f}  │")
    print(f"│ Encrypt Time (ms)    │ {results[1024]['encrypt_time']:>10.4f}  │ {results[2048]['encrypt_time']:>10.4f}  │ {results[4096]['encrypt_time']:>10.4f}  │")
    print(f"│ Decrypt Time (ms)    │ {results[1024]['decrypt_time']:>10.4f}  │ {results[2048]['decrypt_time']:>10.4f}  │ {results[4096]['decrypt_time']:>10.4f}  │")
    print(f"│ Private Key (bytes)  │ {results[1024]['private_size']:>10}  │ {results[2048]['private_size']:>10}  │ {results[4096]['private_size']:>10}  │")
    print(f"│ Public Key (bytes)   │ {results[1024]['public_size']:>10}  │ {results[2048]['public_size']:>10}  │ {results[4096]['public_size']:>10}  │")
    print(f"│ Ciphertext (bytes)   │ {results[1024]['ciphertext_size']:>10}  │ {results[2048]['ciphertext_size']:>10}  │ {results[4096]['ciphertext_size']:>10}  │")
    print(f"│ Max Message (bytes)  │ {results[1024]['max_msg_size']:>10}  │ {results[2048]['max_msg_size']:>10}  │ {results[4096]['max_msg_size']:>10}  │")
    print("└──────────────────────┴──────────────┴──────────────┴──────────────┘")
    
    return results

# ============================================================
# PART 2: RSA-1024 VULNERABILITIES
# ============================================================
def rsa_1024_vulnerabilities():
    print("\n" + "=" * 70)
    print("PART 2: RSA-1024 VULNERABILITIES")
    print("=" * 70)
    print("""
RSA-1024 is considered INSECURE for the following reasons:

┌─────────────────────────────────────────────────────────────────────┐
│                    RSA-1024 VULNERABILITY ANALYSIS                  │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│ 1. FACTORING ATTACKS                                                │
│    • RSA-768 (768-bit) was factored in 2009                         │
│    • RSA-1024 is estimated to be factored with ~$1M cloud compute   │
│    • Academic estimate: Within reach of nation-state actors         │
│                                                                     │
│ 2. GNFS (General Number Field Sieve)                                │
│    • Most efficient known algorithm for factoring large integers    │
│    • Complexity: exp((1.923 + o(1)) * (ln n)^(1/3) * (ln ln n)^(2/3))│
│    • Makes RSA-1024 vulnerable with sufficient computing power      │
│                                                                     │
│ 3. QUANTUM COMPUTING THREAT                                         │
│    • Shor's algorithm can factor RSA keys in polynomial time        │
│    • RSA-1024 would be trivially broken with ~2048 logical qubits   │
│    • Even RSA-2048 offers limited quantum resistance                │
│                                                                     │
│ 4. DEPRECATION STATUS                                               │
│    • NIST deprecated RSA-1024 in 2013                               │
│    • CA/Browser Forum prohibited RSA-1024 certificates in 2013      │
│    • Most compliance frameworks require RSA-2048 minimum            │
│                                                                     │
│ 5. SECURITY EQUIVALENCE                                             │
│    • RSA-1024 ≈ 80-bit symmetric security (below AES-128)           │
│    • RSA-2048 ≈ 112-bit symmetric security                          │
│    • RSA-4096 ≈ 140-bit symmetric security                          │
│                                                                     │
├─────────────────────────────────────────────────────────────────────┤
│ RECOMMENDATION: Use RSA-2048 minimum, RSA-3072+ for long-term       │
│ security, or migrate to ECC (P-256/Curve25519) for better           │
│ performance with equivalent security.                               │
└─────────────────────────────────────────────────────────────────────┘
""")

# ============================================================
# PART 3: WHY OAEP PADDING IS NECESSARY
# ============================================================
def explain_oaep_padding():
    print("\n" + "=" * 70)
    print("PART 3: WHY OAEP PADDING IS NECESSARY")
    print("=" * 70)
    print("""
OAEP (Optimal Asymmetric Encryption Padding) is ESSENTIAL for secure RSA.

┌─────────────────────────────────────────────────────────────────────┐
│                    PROBLEMS WITH RAW RSA                            │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│ 1. DETERMINISTIC ENCRYPTION                                         │
│    • Same plaintext → Same ciphertext (reveals patterns)            │
│    • Vulnerable to chosen-plaintext attacks                         │
│    • Attacker can build a dictionary of encrypted values            │
│                                                                     │
│ 2. MALLEABILITY                                                     │
│    • Ciphertext can be modified to produce related plaintext        │
│    • Example: c' = c * 2^e mod n → decrypts to 2m                   │
│                                                                     │
│ 3. SMALL MESSAGE ATTACKS                                            │
│    • If m^e < n, ciphertext can be decrypted by taking e-th root    │
│    • Short messages are vulnerable without padding                  │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────┐
│                    HOW OAEP SOLVES THESE ISSUES                     │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│ OAEP STRUCTURE:                                                     │
│ ┌─────────────────────────────────────────────────────────────────┐ │
│ │  lHash  │    PS (zeros)    │ 0x01 │       Message M            │ │
│ └─────────────────────────────────────────────────────────────────┘ │
│      ↓              Mask Generation Function (MGF)                  │
│ ┌─────────────────────────────────────────────────────────────────┐ │
│ │           maskedDB                │         maskedSeed          │ │
│ └─────────────────────────────────────────────────────────────────┘ │
│      ↓                                                              │
│ ┌─────────────────────────────────────────────────────────────────┐ │
│ │ 0x00 │              Encoded Message (EM)                        │ │
│ └─────────────────────────────────────────────────────────────────┘ │
│                                                                     │
│ SECURITY PROPERTIES:                                                │
│ ✓ Randomness: Each encryption produces different ciphertext         │
│ ✓ All-or-nothing: Cannot recover partial plaintext                  │
│ ✓ IND-CCA2 secure: Provably secure against adaptive attacks         │
│ ✓ Integrity: Invalid padding detected during decryption             │
│                                                                     │
├─────────────────────────────────────────────────────────────────────┤
│ PADDING COMPARISON:                                                 │
│                                                                     │
│ • PKCS#1 v1.5: Legacy, vulnerable to Bleichenbacher attack          │
│ • OAEP (PKCS#1 v2.x): Secure, recommended for encryption            │
│ • PSS: Recommended padding for RSA signatures                       │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘

RECOMMENDATION: Always use RSA-OAEP for encryption and RSA-PSS for 
signatures. Never use raw/textbook RSA or PKCS#1 v1.5 in new systems.
""")

# ============================================================
# PART 4: RSA ENCRYPTION/DECRYPTION DEMO
# ============================================================
def rsa_demo():
    print("\n" + "=" * 70)
    print("PART 4: RSA-2048 ENCRYPTION/DECRYPTION DEMO")
    print("=" * 70)
    
    # Generate RSA-2048 key pair
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    public_key = private_key.public_key()
    
    # Message to encrypt
    message = b"CryptoSafe Ltd: Secure communication test!"
    
    # Encrypt with OAEP
    ciphertext = public_key.encrypt(
        message,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    
    # Decrypt
    plaintext = private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    
    # Get key in PEM format for display
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    
    print(f"\nOriginal Message: {message.decode()}")
    print(f"\n{'─' * 70}")
    print("PUBLIC KEY (RSA-2048):")
    print(public_pem[:200] + "...")
    print(f"\n{'─' * 70}")
    print("CIPHERTEXT (hex, first 128 chars):")
    print(ciphertext.hex()[:128] + "...")
    print(f"\nCiphertext length: {len(ciphertext)} bytes")
    print(f"\n{'─' * 70}")
    print(f"DECRYPTED MESSAGE: {plaintext.decode()}")
    print(f"{'─' * 70}")
    print("\n✓ Encryption/Decryption successful with RSA-OAEP!")

# ============================================================
# MAIN EXECUTION
# ============================================================
if __name__ == "__main__":
    print("\n" + "█" * 70)
    print("█" + " " * 68 + "█")
    print("█" + "  TASK 2: RSA KEY GENERATION AND USAGE  ".center(68) + "█")
    print("█" + "  CryptoSafe Ltd. Security Audit  ".center(68) + "█")
    print("█" + " " * 68 + "█")
    print("█" * 70 + "\n")
    
    generate_and_benchmark_rsa()
    rsa_1024_vulnerabilities()
    explain_oaep_padding()
    rsa_demo()
    
    print("\n" + "=" * 70)
    print("TASK 2 COMPLETE")
    print("=" * 70)
