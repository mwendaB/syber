"""
Task 6: Cryptanalysis Component
================================
This script demonstrates:
1. Breaking Caesar cipher
2. Breaking Vigenère cipher
3. DES-56 weakness analysis
4. Why these algorithms are obsolete
"""

import string
from collections import Counter
import itertools

# English letter frequency (approximate)
ENGLISH_FREQ = {
    'E': 12.7, 'T': 9.1, 'A': 8.2, 'O': 7.5, 'I': 7.0, 'N': 6.7,
    'S': 6.3, 'H': 6.1, 'R': 6.0, 'D': 4.3, 'L': 4.0, 'C': 2.8,
    'U': 2.8, 'M': 2.4, 'W': 2.4, 'F': 2.2, 'G': 2.0, 'Y': 2.0,
    'P': 1.9, 'B': 1.5, 'V': 1.0, 'K': 0.8, 'J': 0.15, 'X': 0.15,
    'Q': 0.10, 'Z': 0.07
}

# Common English words for validation
COMMON_WORDS = ['THE', 'AND', 'FOR', 'ARE', 'BUT', 'NOT', 'YOU', 'ALL', 
                'CAN', 'HAD', 'HER', 'WAS', 'ONE', 'OUR', 'OUT', 'DAY',
                'GET', 'HAS', 'HIM', 'HIS', 'HOW', 'ITS', 'MAY', 'NEW',
                'NOW', 'OLD', 'SEE', 'TWO', 'WAY', 'WHO', 'BOY', 'DID',
                'SECURITY', 'CRYPTO', 'SECRET', 'MESSAGE', 'KEY', 'DATA']

# ============================================================
# PART 1: CAESAR CIPHER CRYPTANALYSIS
# ============================================================
def caesar_encrypt(plaintext, shift):
    """Encrypt using Caesar cipher"""
    result = []
    for char in plaintext.upper():
        if char in string.ascii_uppercase:
            result.append(chr((ord(char) - ord('A') + shift) % 26 + ord('A')))
        else:
            result.append(char)
    return ''.join(result)

def caesar_decrypt(ciphertext, shift):
    """Decrypt using Caesar cipher"""
    return caesar_encrypt(ciphertext, -shift)

def score_text(text):
    """Score text based on English letter frequency"""
    text = text.upper()
    letter_count = Counter(c for c in text if c in string.ascii_uppercase)
    total = sum(letter_count.values())
    if total == 0:
        return 0
    
    score = 0
    for letter, count in letter_count.items():
        observed_freq = (count / total) * 100
        expected_freq = ENGLISH_FREQ.get(letter, 0)
        score -= abs(observed_freq - expected_freq)
    
    # Bonus for common words
    for word in COMMON_WORDS:
        if word in text:
            score += 10
    
    return score

def break_caesar_cipher(ciphertext):
    """Break Caesar cipher using frequency analysis"""
    print("=" * 70)
    print("PART 1: BREAKING CAESAR CIPHER")
    print("=" * 70)
    print(f"\nCiphertext: {ciphertext[:60]}...")
    print(f"\nTrying all 26 possible shifts...")
    
    results = []
    for shift in range(26):
        decrypted = caesar_decrypt(ciphertext, shift)
        score = score_text(decrypted)
        results.append((shift, decrypted, score))
    
    # Sort by score (highest first)
    results.sort(key=lambda x: x[2], reverse=True)
    
    print(f"\n{'─' * 70}")
    print("TOP 5 CANDIDATES (by frequency analysis score):")
    print(f"{'─' * 70}")
    print(f"{'Shift':<8}{'Score':<10}{'Decrypted Text (first 50 chars)'}")
    print(f"{'─' * 70}")
    
    for shift, text, score in results[:5]:
        print(f"{shift:<8}{score:<10.2f}{text[:50]}...")
    
    best_shift, best_text, best_score = results[0]
    
    print(f"\n{'─' * 70}")
    print(f"BEST MATCH: Shift = {best_shift}")
    print(f"{'─' * 70}")
    print(f"Decrypted message:\n{best_text}")
    
    return best_shift, best_text

def caesar_demo():
    """Demonstrate Caesar cipher breaking"""
    # Challenge ciphertext (encrypted with shift=13, ROT13)
    original = "CRYPTOGRAPHY IS THE PRACTICE AND STUDY OF TECHNIQUES FOR SECURE COMMUNICATION IN THE PRESENCE OF ADVERSARIES. THIS MESSAGE WAS ENCRYPTED USING THE CAESAR CIPHER."
    shift = 13
    ciphertext = caesar_encrypt(original, shift)
    
    print("""
┌─────────────────────────────────────────────────────────────────────┐
│                    CAESAR CIPHER OVERVIEW                           │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│ The Caesar cipher is a substitution cipher where each letter is     │
│ shifted by a fixed number of positions in the alphabet.             │
│                                                                     │
│ Example (shift=3):                                                  │
│   Plaintext:  A B C D E F G H I J K L M N O P Q R S T U V W X Y Z   │
│   Ciphertext: D E F G H I J K L M N O P Q R S T U V W X Y Z A B C   │
│                                                                     │
│ ATTACK: Brute-force (only 26 possible keys!)                        │
│         + Frequency analysis to identify correct decryption         │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘
""")
    
    found_shift, decrypted = break_caesar_cipher(ciphertext)
    
    print(f"\n✓ Original shift was: {shift}")
    print(f"✓ Found shift: {found_shift}")
    print(f"✓ Successfully broken: {found_shift == shift}")
    
    return decrypted

# ============================================================
# PART 2: VIGENÈRE CIPHER CRYPTANALYSIS
# ============================================================
def vigenere_encrypt(plaintext, key):
    """Encrypt using Vigenère cipher"""
    result = []
    key = key.upper()
    key_index = 0
    
    for char in plaintext.upper():
        if char in string.ascii_uppercase:
            shift = ord(key[key_index % len(key)]) - ord('A')
            result.append(chr((ord(char) - ord('A') + shift) % 26 + ord('A')))
            key_index += 1
        else:
            result.append(char)
    
    return ''.join(result)

def vigenere_decrypt(ciphertext, key):
    """Decrypt using Vigenère cipher"""
    result = []
    key = key.upper()
    key_index = 0
    
    for char in ciphertext.upper():
        if char in string.ascii_uppercase:
            shift = ord(key[key_index % len(key)]) - ord('A')
            result.append(chr((ord(char) - ord('A') - shift) % 26 + ord('A')))
            key_index += 1
        else:
            result.append(char)
    
    return ''.join(result)

def find_key_length_kasiski(ciphertext):
    """Use Kasiski examination to find likely key lengths"""
    # Remove non-alphabetic characters
    clean = ''.join(c for c in ciphertext.upper() if c in string.ascii_uppercase)
    
    # Find repeated sequences (trigrams and longer)
    distances = []
    for length in range(3, 6):
        sequences = {}
        for i in range(len(clean) - length + 1):
            seq = clean[i:i+length]
            if seq in sequences:
                distances.append(i - sequences[seq])
            else:
                sequences[seq] = i
    
    if not distances:
        return [3, 4, 5, 6]  # Default guesses
    
    # Find common factors
    from math import gcd
    from functools import reduce
    
    factor_counts = Counter()
    for d in distances:
        for f in range(2, min(d + 1, 20)):
            if d % f == 0:
                factor_counts[f] += 1
    
    # Return most common factors
    return [f for f, _ in factor_counts.most_common(5)]

def break_vigenere_single_column(column):
    """Break a single column (Caesar cipher)"""
    best_shift = 0
    best_score = float('-inf')
    
    for shift in range(26):
        decrypted = ''.join(
            chr((ord(c) - ord('A') - shift) % 26 + ord('A'))
            for c in column
        )
        score = score_text(decrypted)
        if score > best_score:
            best_score = score
            best_shift = shift
    
    return chr(best_shift + ord('A'))

def break_vigenere_cipher(ciphertext, known_key_length=None):
    """Break Vigenère cipher using Kasiski + frequency analysis"""
    print("\n" + "=" * 70)
    print("PART 2: BREAKING VIGENÈRE CIPHER")
    print("=" * 70)
    print(f"\nCiphertext: {ciphertext[:60]}...")
    
    clean = ''.join(c for c in ciphertext.upper() if c in string.ascii_uppercase)
    
    if known_key_length:
        key_lengths = [known_key_length]
    else:
        print("\nStep 1: Finding key length using Kasiski examination...")
        key_lengths = find_key_length_kasiski(ciphertext)
        print(f"Likely key lengths: {key_lengths}")
    
    best_key = None
    best_decrypted = None
    best_score = float('-inf')
    
    for key_length in key_lengths[:3]:  # Try top 3
        print(f"\nStep 2: Trying key length = {key_length}")
        
        # Split into columns
        columns = ['' for _ in range(key_length)]
        for i, char in enumerate(clean):
            columns[i % key_length] += char
        
        # Break each column
        key = ''
        for col in columns:
            key += break_vigenere_single_column(col)
        
        # Decrypt and score
        decrypted = vigenere_decrypt(ciphertext, key)
        score = score_text(decrypted)
        
        print(f"  Found key: {key}")
        print(f"  Score: {score:.2f}")
        print(f"  Preview: {decrypted[:40]}...")
        
        if score > best_score:
            best_score = score
            best_key = key
            best_decrypted = decrypted
    
    print(f"\n{'─' * 70}")
    print(f"BEST RESULT: Key = '{best_key}'")
    print(f"{'─' * 70}")
    print(f"Decrypted message:\n{best_decrypted}")
    
    return best_key, best_decrypted

def vigenere_demo():
    """Demonstrate Vigenère cipher breaking"""
    print("""
┌─────────────────────────────────────────────────────────────────────┐
│                    VIGENÈRE CIPHER OVERVIEW                         │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│ The Vigenère cipher uses a keyword to determine shifts:             │
│                                                                     │
│ Plaintext:  ATTACKATDAWN                                            │
│ Key:        LEMONLEMONLE (repeated)                                 │
│ Ciphertext: LXFOPVEFRNHR                                            │
│                                                                     │
│ Each letter is shifted by the corresponding key letter's position.  │
│ A=0, B=1, C=2, ..., Z=25                                            │
│                                                                     │
│ ATTACK: Kasiski Examination (find key length)                       │
│         + Frequency analysis on each column                         │
│         + Known-plaintext attacks                                   │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘
""")
    
    # Challenge ciphertext
    original = "THE VIGENERE CIPHER WAS ONCE CONSIDERED UNBREAKABLE AND WAS CALLED LE CHIFFRE INDECHIFFRABLE. HOWEVER KASISKI EXAMINATION AND FREQUENCY ANALYSIS CAN BREAK IT."
    key = "SECRET"
    ciphertext = vigenere_encrypt(original, key)
    
    found_key, decrypted = break_vigenere_cipher(ciphertext, known_key_length=len(key))
    
    print(f"\n✓ Original key was: {key}")
    print(f"✓ Found key: {found_key}")
    print(f"✓ Successfully broken: {found_key == key}")
    
    return found_key, decrypted

# ============================================================
# PART 3: DES-56 WEAKNESS ANALYSIS
# ============================================================
def des_analysis():
    print("\n" + "=" * 70)
    print("PART 3: DES-56 VULNERABILITY ANALYSIS")
    print("=" * 70)
    print("""
┌─────────────────────────────────────────────────────────────────────┐
│                    DES (DATA ENCRYPTION STANDARD)                   │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│ Adopted: 1977 by NIST (then NBS)                                    │
│ Block Size: 64 bits                                                 │
│ Key Size: 56 bits (64 bits with 8 parity bits)                      │
│ Rounds: 16 (Feistel network)                                        │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────┐
│                    DES VULNERABILITIES                              │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│ 1. KEY SIZE TOO SMALL (56 bits)                                     │
│    ────────────────────────────                                     │
│    • Total keyspace: 2^56 = 72,057,594,037,927,936 keys             │
│    • Modern GPUs: ~10^12 keys/second                                │
│    • Time to exhaust: ~72,000 seconds = 20 hours                    │
│    • EFF's "Deep Crack" (1998): Broke DES in 56 hours for $250,000  │
│    • distributed.net (1999): Broke DES in 22 hours                  │
│                                                                     │
│ 2. BRUTE-FORCE ATTACKS                                              │
│    ───────────────────────                                          │
│    Year  │ Attack                    │ Time      │ Cost             │
│    ──────┼───────────────────────────┼───────────┼─────────────     │
│    1998  │ EFF Deep Crack            │ 56 hours  │ $250,000         │
│    1999  │ Deep Crack + distributed  │ 22 hours  │ minimal          │
│    2006  │ COPACOBANA (FPGAs)        │ 6.4 days  │ $10,000          │
│    2008  │ COPACOBANA improved       │ <1 day    │ $10,000          │
│    2017  │ AWS cloud                 │ hours     │ ~$100            │
│    Today │ Modern GPUs/ASICs         │ minutes   │ ~$50             │
│                                                                     │
│ 3. WEAK KEYS                                                        │
│    ─────────                                                        │
│    • 4 weak keys where E_K(E_K(P)) = P                              │
│    • 12 semi-weak key pairs                                         │
│    • 48 possibly-weak keys                                          │
│                                                                     │
│ 4. CRYPTANALYTIC ATTACKS                                            │
│    ────────────────────────                                         │
│    • Differential cryptanalysis: 2^47 chosen plaintexts             │
│    • Linear cryptanalysis: 2^43 known plaintexts                    │
│    • Both faster than brute-force but require many plaintexts       │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘
""")
    
    # Calculate brute-force time
    keyspace = 2**56
    
    # Different attack speeds
    attacks = [
        ("1998 Deep Crack", 9e10),
        ("2008 COPACOBANA", 6.5e10),
        ("Modern GPU cluster", 1e12),
        ("Theoretical ASIC farm", 1e15),
    ]
    
    print("BRUTE-FORCE TIME ESTIMATES:")
    print(f"{'─' * 70}")
    print(f"{'Attack Platform':<25}{'Keys/sec':<20}{'Time to break'}")
    print(f"{'─' * 70}")
    
    for name, speed in attacks:
        seconds = keyspace / speed
        if seconds > 86400:
            time_str = f"{seconds/86400:.1f} days"
        elif seconds > 3600:
            time_str = f"{seconds/3600:.1f} hours"
        elif seconds > 60:
            time_str = f"{seconds/60:.1f} minutes"
        else:
            time_str = f"{seconds:.1f} seconds"
        
        print(f"{name:<25}{speed:>15,.0f}     {time_str}")
    
    print(f"""
┌─────────────────────────────────────────────────────────────────────┐
│                    DES DEPRECATION TIMELINE                         │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│ 1998: EFF breaks DES in 56 hours                                    │
│ 1999: NIST recommends Triple-DES (3DES)                             │
│ 2001: AES selected as replacement                                   │
│ 2005: NIST officially deprecates DES                                │
│ 2017: NIST deprecates 3DES for new applications                     │
│ 2023: NIST disallows 3DES for encryption                            │
│                                                                     │
│ RECOMMENDATION: Use AES-128 or AES-256 for all new applications.    │
│                 Migrate legacy DES/3DES systems immediately.        │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘
""")

# ============================================================
# PART 4: WHY THESE ALGORITHMS ARE OBSOLETE
# ============================================================
def explain_obsolescence():
    print("\n" + "=" * 70)
    print("PART 4: WHY THESE ALGORITHMS ARE OBSOLETE")
    print("=" * 70)
    print("""
┌─────────────────────────────────────────────────────────────────────┐
│              ALGORITHM OBSOLESCENCE SUMMARY                         │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│ CAESAR CIPHER                                                       │
│ ──────────────                                                      │
│ • Key space: 26 (trivially small)                                   │
│ • Attack: Brute-force in milliseconds                               │
│ • Attack: Frequency analysis in seconds                             │
│ • Status: Educational only, never for security                      │
│ • Modern equivalent security: 0 bits                                │
│                                                                     │
│ VIGENÈRE CIPHER                                                     │
│ ────────────────                                                    │
│ • Key space: Depends on key length                                  │
│ • Attack: Kasiski examination + frequency analysis                  │
│ • Attack: Known-plaintext attack                                    │
│ • Broken: First published attack in 1863                            │
│ • Status: Educational only, never for security                      │
│ • Modern equivalent security: ~0 bits                               │
│                                                                     │
│ DES-56                                                              │
│ ──────                                                              │
│ • Key space: 2^56 ≈ 7.2 × 10^16 (insufficient)                      │
│ • Attack: Brute-force in hours/days                                 │
│ • Attack: Differential/linear cryptanalysis                         │
│ • Broken: Practical attacks since 1998                              │
│ • Status: Deprecated, never use                                     │
│ • Modern equivalent security: ~40-50 bits (broken)                  │
│                                                                     │
├─────────────────────────────────────────────────────────────────────┤
│              FUNDAMENTAL WEAKNESSES                                 │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│ 1. INSUFFICIENT KEY SIZE                                            │
│    • Moore's Law doubles computing power every ~18 months           │
│    • Attacks only get better, never worse                           │
│    • 56 bits → broken; 128 bits → secure today                      │
│    • 256 bits → quantum-resistant                                   │
│                                                                     │
│ 2. STATISTICAL VULNERABILITIES                                      │
│    • Classic ciphers preserve letter frequencies                    │
│    • Patterns in plaintext visible in ciphertext                    │
│    • Modern ciphers designed to destroy all patterns                │
│                                                                     │
│ 3. LACK OF DIFFUSION                                                │
│    • Small changes in input → small changes in output               │
│    • Modern ciphers: 1 bit change → ~50% output change              │
│                                                                     │
│ 4. NO AUTHENTICATION                                                │
│    • Cannot detect tampering                                        │
│    • Modern: Use AEAD (AES-GCM, ChaCha20-Poly1305)                   │
│                                                                     │
├─────────────────────────────────────────────────────────────────────┤
│              MODERN RECOMMENDATIONS                                 │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│ ✓ Use AES-256-GCM for symmetric encryption                          │
│ ✓ Use ChaCha20-Poly1305 for software-only implementations           │
│ ✓ Minimum 128-bit security level                                    │
│ ✓ 256-bit keys for post-quantum safety margins                      │
│ ✓ Always use authenticated encryption (AEAD)                        │
│ ✗ Never use DES, 3DES, RC4, or any classical cipher                 │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘
""")

# ============================================================
# MAIN EXECUTION
# ============================================================
if __name__ == "__main__":
    print("\n" + "█" * 70)
    print("█" + " " * 68 + "█")
    print("█" + "  TASK 6: CRYPTANALYSIS COMPONENT  ".center(68) + "█")
    print("█" + "  CryptoSafe Ltd. Security Audit  ".center(68) + "█")
    print("█" + " " * 68 + "█")
    print("█" * 70 + "\n")
    
    caesar_demo()
    vigenere_demo()
    des_analysis()
    explain_obsolescence()
    
    print("\n" + "=" * 70)
    print("TASK 6 COMPLETE")
    print("=" * 70)
