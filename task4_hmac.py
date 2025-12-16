"""
Task 4: HMAC and Message Authenticity
======================================
This script demonstrates:
1. Creating an HMAC-SHA256 for a message
2. How a single character change affects the HMAC
3. The roles of secret key, hash function, and MAC verification
"""

import hmac
import hashlib
import os

# ============================================================
# PART 1: CREATING HMAC-SHA256
# ============================================================
def create_hmac_demo():
    print("=" * 70)
    print("PART 1: CREATING HMAC-SHA256")
    print("=" * 70)
    
    # Secret key (in practice, this should be securely generated and stored)
    secret_key = b"CryptoSafe_Secret_Key_2025!"
    
    # Message to authenticate
    message = "CryptoSafe Ltd: Transfer $1,000,000 to Account #12345"
    message_bytes = message.encode('utf-8')
    
    # Create HMAC-SHA256
    hmac_obj = hmac.new(secret_key, message_bytes, hashlib.sha256)
    mac = hmac_obj.hexdigest()
    
    print(f"\n{'─' * 70}")
    print("HMAC-SHA256 GENERATION")
    print(f"{'─' * 70}")
    print(f"\nSecret Key: {secret_key.decode()}")
    print(f"Key (hex):  {secret_key.hex()}")
    print(f"\nMessage: \"{message}\"")
    print(f"\n┌─{'─' * 68}┐")
    print(f"│ {'HMAC-SHA256 Result':^66} │")
    print(f"├─{'─' * 68}┤")
    print(f"│ {mac:^66} │")
    print(f"└─{'─' * 68}┘")
    
    return secret_key, message, mac

# ============================================================
# PART 2: SINGLE CHARACTER CHANGE DEMO
# ============================================================
def demonstrate_avalanche_effect(secret_key, original_message, original_mac):
    print("\n" + "=" * 70)
    print("PART 2: AVALANCHE EFFECT - SINGLE CHARACTER CHANGE")
    print("=" * 70)
    
    # Create variations of the message with single character changes
    variations = [
        ("Original", original_message),
        ("Change '$' to '#'", original_message.replace("$", "#")),
        ("Change '1' to '2'", original_message.replace("1,000,000", "2,000,000")),
        ("Lowercase 'C'", original_message.replace("CryptoSafe", "cryptoSafe")),
        ("Add space", original_message + " "),
        ("Remove period", original_message.replace(".", "")),
    ]
    
    print("\n┌─────────────────────┬────────────────────────────────────────────────────────────────────┐")
    print("│ Modification        │ HMAC-SHA256                                                        │")
    print("├─────────────────────┼────────────────────────────────────────────────────────────────────┤")
    
    for name, msg in variations:
        msg_bytes = msg.encode('utf-8')
        hmac_obj = hmac.new(secret_key, msg_bytes, hashlib.sha256)
        mac = hmac_obj.hexdigest()
        print(f"│ {name:19} │ {mac:66} │")
    
    print("└─────────────────────┴────────────────────────────────────────────────────────────────────┘")
    
    # Count bit differences
    print("\n" + "─" * 70)
    print("BIT DIFFERENCE ANALYSIS")
    print("─" * 70)
    
    original_bytes = bytes.fromhex(original_mac)
    
    for name, msg in variations[1:]:  # Skip original
        msg_bytes = msg.encode('utf-8')
        hmac_obj = hmac.new(secret_key, msg_bytes, hashlib.sha256)
        new_mac = hmac_obj.hexdigest()
        new_bytes = bytes.fromhex(new_mac)
        
        # Count differing bits
        bit_diff = sum(bin(a ^ b).count('1') for a, b in zip(original_bytes, new_bytes))
        percent_diff = (bit_diff / 256) * 100
        
        print(f"\n{name}:")
        print(f"  Original: {original_mac}")
        print(f"  Modified: {new_mac}")
        print(f"  Bits changed: {bit_diff}/256 ({percent_diff:.1f}%)")
    
    print("""
┌─────────────────────────────────────────────────────────────────────┐
│                     AVALANCHE EFFECT EXPLAINED                      │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│ The avalanche effect is a desirable property of cryptographic       │
│ functions where:                                                    │
│                                                                     │
│ • A single bit change in input → ~50% bit change in output          │
│ • Makes it impossible to predict output from input changes          │
│ • Prevents attackers from finding patterns in the MAC               │
│ • Even tiny modifications completely change the authentication tag  │
│                                                                     │
│ This ensures that an attacker cannot:                               │
│ 1. Predict what the MAC would be for a modified message             │
│ 2. Forge a valid MAC without knowing the secret key                 │
│ 3. Determine the key by analyzing input/output pairs                │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘
""")

# ============================================================
# PART 3: ROLES IN HMAC
# ============================================================
def explain_hmac_components():
    print("\n" + "=" * 70)
    print("PART 3: ROLES OF HMAC COMPONENTS")
    print("=" * 70)
    print("""
┌─────────────────────────────────────────────────────────────────────┐
│                    HMAC CONSTRUCTION                                │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│  HMAC(K, M) = H((K' ⊕ opad) || H((K' ⊕ ipad) || M))                 │
│                                                                     │
│  Where:                                                             │
│  • K = Secret Key                                                   │
│  • M = Message                                                      │
│  • H = Hash function (e.g., SHA-256)                                │
│  • K' = Key padded/derived to block size                            │
│  • ipad = 0x36 repeated (inner padding)                             │
│  • opad = 0x5C repeated (outer padding)                             │
│  • || = concatenation                                               │
│  • ⊕ = XOR operation                                                │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────┐
│                 1. SECRET KEY (K)                                   │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│ PURPOSE: Provides AUTHENTICITY - only holders of the key can        │
│          create or verify the MAC.                                  │
│                                                                     │
│ REQUIREMENTS:                                                       │
│ • Must be cryptographically random                                  │
│ • Minimum 128 bits (256 bits recommended)                           │
│ • Must be kept secret between communicating parties                 │
│ • Should be unique per application/context                          │
│                                                                     │
│ KEY MANAGEMENT:                                                     │
│ • Generate using CSPRNG (Cryptographically Secure PRNG)             │
│ • Store in secure key management system (HSM, Vault)                │
│ • Rotate periodically (based on policy)                             │
│ • Never hardcode in source code                                     │
│                                                                     │
│ SECURITY:                                                           │
│ Without the secret key, an attacker cannot:                         │
│ ✗ Forge a valid MAC for any message                                 │
│ ✗ Modify a message without detection                                │
│ ✗ Replay old messages (if combined with nonce/timestamp)            │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────┐
│                 2. HASH FUNCTION (H)                                │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│ PURPOSE: Provides INTEGRITY through compression and mixing.         │
│                                                                     │
│ PROPERTIES REQUIRED:                                                │
│ • Preimage resistance: Given H(x), cannot find x                    │
│ • Second preimage resistance: Given x, cannot find x' where         │
│   H(x) = H(x')                                                      │
│ • Collision resistance: Cannot find any x, x' where H(x) = H(x')    │
│                                                                     │
│ RECOMMENDED HASH FUNCTIONS:                                         │
│ ✓ SHA-256 (HMAC-SHA256) - Most widely used                          │
│ ✓ SHA-384/512 (HMAC-SHA384/512) - Higher security margin            │
│ ✓ SHA-3 (HMAC-SHA3) - Alternative construction                      │
│ ✗ MD5 (HMAC-MD5) - Deprecated, avoid                                │
│ ✗ SHA-1 (HMAC-SHA1) - Deprecated for new applications               │
│                                                                     │
│ NOTE: HMAC provides security even if hash has collision weakness    │
│       (unlike raw hash), but SHA-256+ is still recommended.         │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────┐
│                 3. MAC VERIFICATION                                 │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│ PURPOSE: Confirms message INTEGRITY and AUTHENTICITY.               │
│                                                                     │
│ VERIFICATION PROCESS:                                               │
│ 1. Receiver gets: (Message, MAC_received)                           │
│ 2. Receiver computes: MAC_computed = HMAC(K, Message)               │
│ 3. Receiver compares: MAC_received vs MAC_computed                  │
│ 4. If match: Accept message (authentic and unmodified)              │
│    If no match: Reject message (tampered or forged)                 │
│                                                                     │
│ CRITICAL: CONSTANT-TIME COMPARISON                                  │
│ ┌─────────────────────────────────────────────────────────────────┐ │
│ │ WRONG (timing attack vulnerable):                               │ │
│ │   if mac_received == mac_computed:  # Short-circuit comparison  │ │
│ │                                                                 │ │
│ │ CORRECT (constant-time):                                        │ │
│ │   if hmac.compare_digest(mac_received, mac_computed):           │ │
│ └─────────────────────────────────────────────────────────────────┘ │
│                                                                     │
│ Why constant-time matters:                                          │
│ • Regular comparison returns False at first mismatch                │
│ • Attacker can measure response time to guess correct bytes         │
│ • hmac.compare_digest() always compares all bytes                   │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘
""")

# ============================================================
# PART 4: PRACTICAL HMAC VERIFICATION DEMO
# ============================================================
def verification_demo():
    print("\n" + "=" * 70)
    print("PART 4: HMAC VERIFICATION DEMONSTRATION")
    print("=" * 70)
    
    secret_key = b"SharedSecretKey2025"
    
    # Sender creates message and MAC
    original_message = "Transfer $5000 to account 98765"
    original_mac = hmac.new(secret_key, original_message.encode(), hashlib.sha256).hexdigest()
    
    print("\n>>> SENDER SIDE:")
    print(f"    Message: {original_message}")
    print(f"    MAC: {original_mac}")
    print(f"    Sends: (Message, MAC)")
    
    # Scenario 1: Legitimate receiver
    print("\n" + "─" * 70)
    print("SCENARIO 1: LEGITIMATE RECEIVER (has correct key)")
    print("─" * 70)
    received_message = original_message
    received_mac = original_mac
    
    computed_mac = hmac.new(secret_key, received_message.encode(), hashlib.sha256).hexdigest()
    is_valid = hmac.compare_digest(received_mac, computed_mac)
    
    print(f"    Received Message: {received_message}")
    print(f"    Received MAC: {received_mac}")
    print(f"    Computed MAC: {computed_mac}")
    print(f"    MACs Match: {is_valid}")
    print(f"    ✓ Result: MESSAGE ACCEPTED" if is_valid else "    ✗ Result: MESSAGE REJECTED")
    
    # Scenario 2: Attacker modifies message
    print("\n" + "─" * 70)
    print("SCENARIO 2: ATTACKER MODIFIES MESSAGE")
    print("─" * 70)
    tampered_message = "Transfer $50000 to account 98765"  # Added a zero
    tampered_mac = original_mac  # Attacker doesn't know the key, uses original MAC
    
    computed_mac = hmac.new(secret_key, tampered_message.encode(), hashlib.sha256).hexdigest()
    is_valid = hmac.compare_digest(tampered_mac, computed_mac)
    
    print(f"    Tampered Message: {tampered_message}")
    print(f"    Attacker's MAC: {tampered_mac}")
    print(f"    Computed MAC: {computed_mac}")
    print(f"    MACs Match: {is_valid}")
    print(f"    ✓ Result: MESSAGE ACCEPTED" if is_valid else "    ✗ Result: MESSAGE REJECTED - TAMPERING DETECTED!")
    
    # Scenario 3: Attacker tries to forge MAC
    print("\n" + "─" * 70)
    print("SCENARIO 3: ATTACKER FORGES MAC (wrong key)")
    print("─" * 70)
    wrong_key = b"AttackerGuessedKey"
    forged_message = "Transfer $50000 to account 98765"
    forged_mac = hmac.new(wrong_key, forged_message.encode(), hashlib.sha256).hexdigest()
    
    computed_mac = hmac.new(secret_key, forged_message.encode(), hashlib.sha256).hexdigest()
    is_valid = hmac.compare_digest(forged_mac, computed_mac)
    
    print(f"    Forged Message: {forged_message}")
    print(f"    Forged MAC (wrong key): {forged_mac}")
    print(f"    Computed MAC (correct key): {computed_mac}")
    print(f"    MACs Match: {is_valid}")
    print(f"    ✓ Result: MESSAGE ACCEPTED" if is_valid else "    ✗ Result: MESSAGE REJECTED - FORGERY DETECTED!")

# ============================================================
# MAIN EXECUTION
# ============================================================
if __name__ == "__main__":
    print("\n" + "█" * 70)
    print("█" + " " * 68 + "█")
    print("█" + "  TASK 4: HMAC AND MESSAGE AUTHENTICITY  ".center(68) + "█")
    print("█" + "  CryptoSafe Ltd. Security Audit  ".center(68) + "█")
    print("█" + " " * 68 + "█")
    print("█" * 70 + "\n")
    
    secret_key, message, mac = create_hmac_demo()
    demonstrate_avalanche_effect(secret_key, message, mac)
    explain_hmac_components()
    verification_demo()
    
    print("\n" + "=" * 70)
    print("TASK 4 COMPLETE")
    print("=" * 70)
