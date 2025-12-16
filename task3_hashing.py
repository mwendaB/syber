"""
Task 3: Hashing & Integrity
============================
This script demonstrates:
1. Computing MD5, SHA-1, SHA-256, and SHA-3 hashes
2. Hash collision examples (MD5/SHA-1)
3. Why hash functions alone cannot provide authenticity
"""

import hashlib
import os

# ============================================================
# PART 1: HASH COMPUTATION FOR "cybersecurity2025"
# ============================================================
def compute_string_hashes():
    print("=" * 70)
    print("PART 1: HASH COMPUTATION FOR STRING")
    print("=" * 70)
    
    message = "cybersecurity2025"
    message_bytes = message.encode('utf-8')
    
    # Compute all hashes
    hashes = {
        'MD5': hashlib.md5(message_bytes).hexdigest(),
        'SHA-1': hashlib.sha1(message_bytes).hexdigest(),
        'SHA-256': hashlib.sha256(message_bytes).hexdigest(),
        'SHA-3-256': hashlib.sha3_256(message_bytes).hexdigest()
    }
    
    print(f"\nInput String: \"{message}\"")
    print(f"Input Bytes (hex): {message_bytes.hex()}")
    print(f"\n{'─' * 70}")
    print("HASH COMPARISON TABLE")
    print(f"{'─' * 70}")
    print("""
┌─────────────┬────────────────────────────────────────────────────────────────────┐
│ Algorithm   │ Hash Value                                                         │
├─────────────┼────────────────────────────────────────────────────────────────────┤""")
    print(f"│ MD5         │ {hashes['MD5']:64} │")
    print(f"│ (128-bit)   │ {'⚠️  BROKEN - Do not use for security':64} │")
    print(f"├─────────────┼────────────────────────────────────────────────────────────────────┤")
    print(f"│ SHA-1       │ {hashes['SHA-1']:64} │")
    print(f"│ (160-bit)   │ {'⚠️  BROKEN - Deprecated for security use':64} │")
    print(f"├─────────────┼────────────────────────────────────────────────────────────────────┤")
    print(f"│ SHA-256     │ {hashes['SHA-256']:64} │")
    print(f"│ (256-bit)   │ {'✓ SECURE - Recommended for current use':64} │")
    print(f"├─────────────┼────────────────────────────────────────────────────────────────────┤")
    print(f"│ SHA-3-256   │ {hashes['SHA-3-256']:64} │")
    print(f"│ (256-bit)   │ {'✓ SECURE - Keccak-based, quantum-ready':64} │")
    print(f"└─────────────┴────────────────────────────────────────────────────────────────────┘")
    
    return hashes

# ============================================================
# PART 2: HASH COMPUTATION FOR A FILE
# ============================================================
def compute_file_hashes():
    print("\n" + "=" * 70)
    print("PART 2: HASH COMPUTATION FOR FILE")
    print("=" * 70)
    
    # Create a sample file for demonstration
    sample_file = "/Users/brianmwenda/Movies/cyb/sample_file.txt"
    sample_content = """CryptoSafe Ltd.
Security Audit Report
Confidential Document
Date: 2025-12-16

This is a sample document for demonstrating file hashing.
Hash functions provide data integrity verification.
"""
    
    with open(sample_file, 'w') as f:
        f.write(sample_content)
    
    # Read file and compute hashes
    with open(sample_file, 'rb') as f:
        file_content = f.read()
    
    file_size = len(file_content)
    
    hashes = {
        'MD5': hashlib.md5(file_content).hexdigest(),
        'SHA-1': hashlib.sha1(file_content).hexdigest(),
        'SHA-256': hashlib.sha256(file_content).hexdigest(),
        'SHA-3-256': hashlib.sha3_256(file_content).hexdigest()
    }
    
    print(f"\nFile: {sample_file}")
    print(f"File Size: {file_size} bytes")
    print(f"\n{'─' * 70}")
    print("FILE HASH RESULTS")
    print(f"{'─' * 70}")
    print(f"\nMD5:      {hashes['MD5']}")
    print(f"SHA-1:    {hashes['SHA-1']}")
    print(f"SHA-256:  {hashes['SHA-256']}")
    print(f"SHA-3:    {hashes['SHA-3-256']}")
    
    return sample_file, hashes

# ============================================================
# PART 3: MD5/SHA-1 COLLISION DEMONSTRATION
# ============================================================
def demonstrate_collisions():
    print("\n" + "=" * 70)
    print("PART 3: MD5/SHA-1 COLLISION EXAMPLES")
    print("=" * 70)
    print("""
┌─────────────────────────────────────────────────────────────────────┐
│                    MD5 COLLISION EXAMPLE                            │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│ In 2004, Wang et al. demonstrated practical MD5 collisions.         │
│ Two different files can have the SAME MD5 hash!                     │
│                                                                     │
│ FAMOUS EXAMPLE (Flame malware, 2012):                               │
│ Attackers exploited MD5 collisions in Microsoft's certificate       │
│ signing to create a fake Windows Update certificate.                │
│                                                                     │
│ COLLISION PAIR (hex bytes that produce same MD5):                   │
│                                                                     │
│ Message 1 (first 128 bytes of block):                               │
│ d131dd02c5e6eec4693d9a0698aff95c2fcab58712467eab4004583eb8fb7f89   │
│ 55ad340609f4b30283e488832571415a085125e8f7cdc99fd91dbdf280373c5b   │
│                                                                     │
│ Message 2 (same MD5, different content):                            │
│ d131dd02c5e6eec4693d9a0698aff95c2fcab50712467eab4004583eb8fb7f89   │
│ 55ad340609f4b30283e4888325f1415a085125e8f7cdc99fd91dbd7280373c5b   │
│                                                                     │
│ Both produce: 79054025255fb1a26e4bc422aef54eb4                       │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘
""")

    # Demonstrate the actual collision pair
    print("Verifying MD5 collision (famous Wang et al. collision pair):")
    
    # These are the actual collision bytes from Wang's paper
    msg1 = bytes.fromhex(
        "d131dd02c5e6eec4693d9a0698aff95c2fcab58712467eab4004583eb8fb7f89"
        "55ad340609f4b30283e488832571415a085125e8f7cdc99fd91dbdf280373c5b"
        "d8823e3156348f5bae6dacd436c919c6dd53e2b487da03fd02396306d248cda0"
        "e99f33420f577ee8ce54b67080a80d1ec69821bcb6a8839396f9652b6ff72a70"
    )
    
    msg2 = bytes.fromhex(
        "d131dd02c5e6eec4693d9a0698aff95c2fcab50712467eab4004583eb8fb7f89"
        "55ad340609f4b30283e4888325f1415a085125e8f7cdc99fd91dbd7280373c5b"
        "d8823e3156348f5bae6dacd436c919c6dd53e23487da03fd02396306d248cda0"
        "e99f33420f577ee8ce54b67080280d1ec69821bcb6a8839396f965ab6ff72a70"
    )
    
    hash1 = hashlib.md5(msg1).hexdigest()
    hash2 = hashlib.md5(msg2).hexdigest()
    
    print(f"\n  Message 1 MD5: {hash1}")
    print(f"  Message 2 MD5: {hash2}")
    print(f"  Messages identical: {msg1 == msg2}")
    print(f"  Hashes match: {hash1 == hash2}")
    
    if hash1 == hash2 and msg1 != msg2:
        print("\n  ✓ COLLISION VERIFIED: Different messages, same hash!")
    
    print("""
┌─────────────────────────────────────────────────────────────────────┐
│                    SHA-1 COLLISION (SHAttered)                      │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│ In 2017, Google and CWI Amsterdam produced the first SHA-1          │
│ collision (SHAttered attack).                                       │
│                                                                     │
│ • Two different PDF files with the same SHA-1 hash                  │
│ • Required 9,223,372,036,854,775,808 SHA-1 computations             │
│ • Cost: ~$110,000 in cloud computing                                │
│ • Time: ~6,500 CPU-years (parallelized)                             │
│                                                                     │
│ Collision hashes:                                                   │
│ Both PDFs: 38762cf7f55934b34d179ae6a4c80cadccbb7f0a                  │
│                                                                     │
│ Impact:                                                             │
│ • Git (uses SHA-1) is theoretically vulnerable                      │
│ • Certificate authorities deprecated SHA-1 in 2016                  │
│ • Modern systems should use SHA-256 or SHA-3                        │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘
""")

# ============================================================
# PART 4: WHY HASHES ALONE CANNOT PROVIDE AUTHENTICITY
# ============================================================
def explain_hash_limitations():
    print("\n" + "=" * 70)
    print("PART 4: WHY HASH FUNCTIONS CANNOT PROVIDE AUTHENTICITY")
    print("=" * 70)
    print("""
┌─────────────────────────────────────────────────────────────────────┐
│           HASH FUNCTIONS: INTEGRITY vs AUTHENTICITY                 │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│ WHAT HASH FUNCTIONS PROVIDE:                                        │
│ ✓ INTEGRITY: Detect if data has been modified                       │
│   - Any change to input produces completely different hash          │
│   - Useful for checksums and file verification                      │
│                                                                     │
│ WHAT HASH FUNCTIONS DO NOT PROVIDE:                                 │
│ ✗ AUTHENTICITY: Cannot verify WHO created the hash                  │
│ ✗ NON-REPUDIATION: Sender cannot prove they didn't send it          │
│                                                                     │
├─────────────────────────────────────────────────────────────────────┤
│                        ATTACK SCENARIO                              │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│  Alice ──────── Message + Hash ────────> Bob                        │
│                       │                                             │
│                       ▼                                             │
│                   [Attacker]                                        │
│                       │                                             │
│                       ▼                                             │
│  Attacker can:                                                      │
│  1. Intercept message and hash                                      │
│  2. Modify message to evil_message                                  │
│  3. Compute new hash: hash(evil_message)                            │
│  4. Send evil_message + new_hash to Bob                             │
│                                                                     │
│  Bob receives: evil_message + hash(evil_message)                    │
│  Bob verifies: hash matches! ✓ (but message was modified!)          │
│                                                                     │
├─────────────────────────────────────────────────────────────────────┤
│                        THE PROBLEM                                  │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│ Hash functions are PUBLIC algorithms with NO SECRET KEY.            │
│ Anyone can compute the hash of any message!                         │
│                                                                     │
│ Therefore, hashes alone CANNOT prove:                               │
│ • The message came from a specific sender                           │
│ • The message wasn't modified by an attacker                        │
│ • The sender is who they claim to be                                │
│                                                                     │
├─────────────────────────────────────────────────────────────────────┤
│                        SOLUTIONS                                    │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│ 1. HMAC (Hash-based Message Authentication Code)                    │
│    • Uses a SECRET KEY with the hash function                       │
│    • Only parties with the key can create/verify                    │
│    • Provides: Integrity + Authenticity                             │
│                                                                     │
│ 2. Digital Signatures (RSA, ECDSA, EdDSA)                           │
│    • Uses asymmetric cryptography                                   │
│    • Private key signs, public key verifies                         │
│    • Provides: Integrity + Authenticity + Non-repudiation           │
│                                                                     │
│ 3. Authenticated Encryption (AES-GCM, ChaCha20-Poly1305)            │
│    • Combines encryption with authentication tag                    │
│    • Provides: Confidentiality + Integrity + Authenticity           │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘

SUMMARY:
--------
• Hash functions provide INTEGRITY (detect modifications)
• Hash functions do NOT provide AUTHENTICITY (verify source)
• Use HMAC or Digital Signatures when authenticity is required
""")

# ============================================================
# PART 5: HASH FUNCTION COMPARISON TABLE
# ============================================================
def hash_comparison_table():
    print("\n" + "=" * 70)
    print("PART 5: HASH ALGORITHM SECURITY STATUS")
    print("=" * 70)
    print("""
┌───────────────┬────────────┬───────────────┬────────────────────────┐
│ Algorithm     │ Output     │ Security      │ Status                 │
│               │ (bits)     │ (bits)        │                        │
├───────────────┼────────────┼───────────────┼────────────────────────┤
│ MD5           │ 128        │ <64 (broken)  │ ❌ BROKEN              │
│               │            │               │ Collisions trivial     │
├───────────────┼────────────┼───────────────┼────────────────────────┤
│ SHA-1         │ 160        │ <80 (broken)  │ ❌ DEPRECATED          │
│               │            │               │ Collisions feasible    │
├───────────────┼────────────┼───────────────┼────────────────────────┤
│ SHA-256       │ 256        │ 128           │ ✅ SECURE              │
│               │            │               │ Industry standard      │
├───────────────┼────────────┼───────────────┼────────────────────────┤
│ SHA-384       │ 384        │ 192           │ ✅ SECURE              │
│               │            │               │ Higher security margin │
├───────────────┼────────────┼───────────────┼────────────────────────┤
│ SHA-512       │ 512        │ 256           │ ✅ SECURE              │
│               │            │               │ Faster on 64-bit CPUs  │
├───────────────┼────────────┼───────────────┼────────────────────────┤
│ SHA-3-256     │ 256        │ 128           │ ✅ SECURE              │
│               │            │               │ Keccak sponge, backup  │
├───────────────┼────────────┼───────────────┼────────────────────────┤
│ BLAKE2        │ 256/512    │ 128/256       │ ✅ SECURE              │
│               │            │               │ Fastest secure hash    │
├───────────────┼────────────┼───────────────┼────────────────────────┤
│ BLAKE3        │ 256        │ 128           │ ✅ SECURE              │
│               │            │               │ Parallel, very fast    │
└───────────────┴────────────┴───────────────┴────────────────────────┘

RECOMMENDATION: Use SHA-256 or SHA-3-256 for new applications.
                Consider BLAKE3 for performance-critical applications.
""")

# ============================================================
# MAIN EXECUTION
# ============================================================
if __name__ == "__main__":
    print("\n" + "█" * 70)
    print("█" + " " * 68 + "█")
    print("█" + "  TASK 3: HASHING & INTEGRITY  ".center(68) + "█")
    print("█" + "  CryptoSafe Ltd. Security Audit  ".center(68) + "█")
    print("█" + " " * 68 + "█")
    print("█" * 70 + "\n")
    
    compute_string_hashes()
    compute_file_hashes()
    demonstrate_collisions()
    explain_hash_limitations()
    hash_comparison_table()
    
    print("\n" + "=" * 70)
    print("TASK 3 COMPLETE")
    print("=" * 70)
