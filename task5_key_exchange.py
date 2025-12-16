"""
Task 5: Key Exchange (DH/ECDH)
===============================
This script demonstrates:
1. Diffie-Hellman key exchange
2. Two parties deriving the same shared secret
3. Man-in-the-Middle (MitM) attack simulation
4. DH-2048 vs ECDH (Curve25519) comparison
"""

from cryptography.hazmat.primitives.asymmetric import dh, x25519, ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.backends import default_backend
import time
import os

# ============================================================
# PART 1: DIFFIE-HELLMAN KEY EXCHANGE DEMO
# ============================================================
def diffie_hellman_demo():
    print("=" * 70)
    print("PART 1: DIFFIE-HELLMAN KEY EXCHANGE DEMONSTRATION")
    print("=" * 70)
    print("""
┌─────────────────────────────────────────────────────────────────────┐
│                    DIFFIE-HELLMAN PROTOCOL                          │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│  Public Parameters: Prime p, Generator g                            │
│                                                                     │
│  ALICE                               BOB                            │
│  ─────                               ───                            │
│  Choose secret a                     Choose secret b                │
│  Compute A = g^a mod p               Compute B = g^b mod p          │
│                                                                     │
│              ─────────── A ───────────>                             │
│              <────────── B ────────────                             │
│                                                                     │
│  Compute: s = B^a mod p              Compute: s = A^b mod p         │
│         = g^(ab) mod p                      = g^(ab) mod p          │
│                                                                     │
│  Both derive the SAME shared secret s = g^(ab) mod p                │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘
""")
    
    print("Generating DH parameters (2048-bit)...")
    start_time = time.time()
    
    # Generate DH parameters (this is slow, so we use smaller for demo)
    parameters = dh.generate_parameters(generator=2, key_size=2048, backend=default_backend())
    param_time = time.time() - start_time
    
    print(f"Parameters generated in {param_time:.2f} seconds")
    
    # Alice generates her key pair
    print("\n>>> ALICE generates her private key...")
    start_time = time.time()
    alice_private_key = parameters.generate_private_key()
    alice_public_key = alice_private_key.public_key()
    alice_keygen_time = time.time() - start_time
    
    # Bob generates his key pair
    print(">>> BOB generates his private key...")
    start_time = time.time()
    bob_private_key = parameters.generate_private_key()
    bob_public_key = bob_private_key.public_key()
    bob_keygen_time = time.time() - start_time
    
    # Exchange public keys and compute shared secrets
    print("\n>>> Exchanging public keys...")
    print(">>> ALICE sends her public key to BOB")
    print(">>> BOB sends his public key to ALICE")
    
    # Alice computes shared secret
    print("\n>>> ALICE computes shared secret using BOB's public key...")
    start_time = time.time()
    alice_shared_key = alice_private_key.exchange(bob_public_key)
    alice_exchange_time = time.time() - start_time
    
    # Bob computes shared secret
    print(">>> BOB computes shared secret using ALICE's public key...")
    start_time = time.time()
    bob_shared_key = bob_private_key.exchange(alice_public_key)
    bob_exchange_time = time.time() - start_time
    
    # Derive actual encryption keys using HKDF
    alice_derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b'handshake data',
    ).derive(alice_shared_key)
    
    bob_derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b'handshake data',
    ).derive(bob_shared_key)
    
    print(f"\n{'─' * 70}")
    print("DH-2048 KEY EXCHANGE RESULTS")
    print(f"{'─' * 70}")
    print(f"\nAlice's shared secret (first 64 hex chars):")
    print(f"  {alice_shared_key.hex()[:64]}...")
    print(f"\nBob's shared secret (first 64 hex chars):")
    print(f"  {bob_shared_key.hex()[:64]}...")
    print(f"\nSecrets match: {alice_shared_key == bob_shared_key}")
    print(f"\nDerived key (AES-256 ready):")
    print(f"  {alice_derived_key.hex()}")
    print(f"\nTiming:")
    print(f"  Parameter generation: {param_time:.4f}s")
    print(f"  Alice keygen: {alice_keygen_time:.4f}s")
    print(f"  Bob keygen: {bob_keygen_time:.4f}s")
    print(f"  Key exchange: {alice_exchange_time:.4f}s")
    
    if alice_shared_key == bob_shared_key:
        print("\n✓ SUCCESS: Alice and Bob derived the SAME shared secret!")
    
    return param_time, alice_keygen_time, alice_exchange_time

# ============================================================
# PART 2: MAN-IN-THE-MIDDLE ATTACK SIMULATION
# ============================================================
def mitm_attack_demo():
    print("\n" + "=" * 70)
    print("PART 2: MAN-IN-THE-MIDDLE (MitM) ATTACK SIMULATION")
    print("=" * 70)
    print("""
┌─────────────────────────────────────────────────────────────────────┐
│                    MitM ATTACK ON DIFFIE-HELLMAN                    │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│  ALICE              MALLORY (Attacker)              BOB             │
│  ─────              ──────────────────              ───             │
│  Choose a           Choose m1, m2                   Choose b        │
│  A = g^a            M1 = g^m1, M2 = g^m2            B = g^b         │
│                                                                     │
│        ───── A ────> [Intercept]                                    │
│                      Replace with M1 ─────>                         │
│                                                                     │
│                      <───── B ───── [Intercept]                     │
│        <──── M2 ────                                                │
│                                                                     │
│  s1 = M2^a          s1 = A^m2        s2 = M1^b                      │
│     = g^(am2)          = g^(am2)        = g^(m1·b)                  │
│                                                                     │
│  Alice ←──s1──→ Mallory ←──s2──→ Bob                                │
│                                                                     │
│  Mallory can:                                                       │
│  • Decrypt Alice's messages (using s1)                              │
│  • Decrypt Bob's messages (using s2)                                │
│  • Re-encrypt and forward (or modify!)                              │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘
""")
    
    print("Simulating MitM attack...")
    
    # Generate parameters
    parameters = dh.generate_parameters(generator=2, key_size=1024, backend=default_backend())
    
    # Alice generates her keys
    alice_private = parameters.generate_private_key()
    alice_public = alice_private.public_key()
    
    # Bob generates his keys
    bob_private = parameters.generate_private_key()
    bob_public = bob_private.public_key()
    
    # Mallory (attacker) generates her keys
    mallory_private_for_alice = parameters.generate_private_key()
    mallory_public_for_alice = mallory_private_for_alice.public_key()
    mallory_private_for_bob = parameters.generate_private_key()
    mallory_public_for_bob = mallory_private_for_bob.public_key()
    
    # Without MitM: Alice and Bob would share a secret
    legit_secret_alice = alice_private.exchange(bob_public)
    legit_secret_bob = bob_private.exchange(alice_public)
    
    # With MitM: Mallory intercepts and establishes two separate secrets
    # Alice thinks she's talking to Bob, but exchanges with Mallory
    alice_mallory_secret = alice_private.exchange(mallory_public_for_alice)
    mallory_alice_secret = mallory_private_for_alice.exchange(alice_public)
    
    # Bob thinks he's talking to Alice, but exchanges with Mallory
    bob_mallory_secret = bob_private.exchange(mallory_public_for_bob)
    mallory_bob_secret = mallory_private_for_bob.exchange(bob_public)
    
    print(f"\n{'─' * 70}")
    print("WITHOUT ATTACK (Direct Connection)")
    print(f"{'─' * 70}")
    print(f"Alice's secret: {legit_secret_alice.hex()[:32]}...")
    print(f"Bob's secret:   {legit_secret_bob.hex()[:32]}...")
    print(f"Secrets match:  {legit_secret_alice == legit_secret_bob} ✓")
    
    print(f"\n{'─' * 70}")
    print("WITH MitM ATTACK")
    print(f"{'─' * 70}")
    print(f"\nAlice ↔ Mallory channel:")
    print(f"  Alice's view:   {alice_mallory_secret.hex()[:32]}...")
    print(f"  Mallory's copy: {mallory_alice_secret.hex()[:32]}...")
    print(f"  Secrets match:  {alice_mallory_secret == mallory_alice_secret} ✓")
    
    print(f"\nMallory ↔ Bob channel:")
    print(f"  Mallory's copy: {mallory_bob_secret.hex()[:32]}...")
    print(f"  Bob's view:     {bob_mallory_secret.hex()[:32]}...")
    print(f"  Secrets match:  {mallory_bob_secret == bob_mallory_secret} ✓")
    
    print(f"\nAlice ↔ Bob (through Mallory):")
    print(f"  Alice's secret: {alice_mallory_secret.hex()[:32]}...")
    print(f"  Bob's secret:   {bob_mallory_secret.hex()[:32]}...")
    print(f"  Secrets match:  {alice_mallory_secret == bob_mallory_secret} ✗")
    
    print("""
┌─────────────────────────────────────────────────────────────────────┐
│                    MitM ATTACK CONSEQUENCES                         │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│ ✗ Alice and Bob have DIFFERENT secrets                              │
│ ✓ Mallory has BOTH secrets                                          │
│ ✓ Mallory can decrypt, read, modify, and re-encrypt ALL messages    │
│ ✗ Neither Alice nor Bob can detect the attack!                      │
│                                                                     │
├─────────────────────────────────────────────────────────────────────┤
│                    MITIGATIONS                                      │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│ 1. AUTHENTICATED KEY EXCHANGE                                       │
│    • Sign DH public keys with RSA/ECDSA                             │
│    • Verify signatures before computing shared secret               │
│                                                                     │
│ 2. CERTIFICATES (TLS/SSL)                                           │
│    • Use PKI to verify party identities                             │
│    • Certificate Authority vouches for public keys                  │
│                                                                     │
│ 3. PRE-SHARED KEYS                                                  │
│    • Use previously exchanged secrets for authentication            │
│    • Common in VPN and enterprise settings                          │
│                                                                     │
│ 4. OUT-OF-BAND VERIFICATION                                         │
│    • Compare key fingerprints via phone/in-person                   │
│    • Used by Signal, WhatsApp (safety numbers)                      │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘
""")

# ============================================================
# PART 3: ECDH (CURVE25519) DEMONSTRATION
# ============================================================
def ecdh_demo():
    print("\n" + "=" * 70)
    print("PART 3: ECDH (CURVE25519) KEY EXCHANGE")
    print("=" * 70)
    
    print("\n>>> ALICE generates X25519 private key...")
    start_time = time.time()
    alice_private = x25519.X25519PrivateKey.generate()
    alice_public = alice_private.public_key()
    alice_keygen_time = time.time() - start_time
    
    print(">>> BOB generates X25519 private key...")
    start_time = time.time()
    bob_private = x25519.X25519PrivateKey.generate()
    bob_public = bob_private.public_key()
    bob_keygen_time = time.time() - start_time
    
    print("\n>>> Exchanging public keys...")
    
    # Key exchange
    start_time = time.time()
    alice_shared = alice_private.exchange(bob_public)
    alice_exchange_time = time.time() - start_time
    
    start_time = time.time()
    bob_shared = bob_private.exchange(alice_public)
    bob_exchange_time = time.time() - start_time
    
    # Get public key bytes for display
    alice_pub_bytes = alice_public.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    bob_pub_bytes = bob_public.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    
    print(f"\n{'─' * 70}")
    print("ECDH (X25519) KEY EXCHANGE RESULTS")
    print(f"{'─' * 70}")
    print(f"\nAlice's public key: {alice_pub_bytes.hex()}")
    print(f"Bob's public key:   {bob_pub_bytes.hex()}")
    print(f"\nAlice's shared secret: {alice_shared.hex()}")
    print(f"Bob's shared secret:   {bob_shared.hex()}")
    print(f"\nSecrets match: {alice_shared == bob_shared}")
    print(f"\nTiming:")
    print(f"  Alice keygen: {alice_keygen_time*1000:.4f}ms")
    print(f"  Bob keygen: {bob_keygen_time*1000:.4f}ms")
    print(f"  Key exchange: {alice_exchange_time*1000:.4f}ms")
    
    if alice_shared == bob_shared:
        print("\n✓ SUCCESS: ECDH key exchange completed!")
    
    return alice_keygen_time, alice_exchange_time

# ============================================================
# PART 4: DH-2048 vs ECDH COMPARISON
# ============================================================
def compare_dh_ecdh():
    print("\n" + "=" * 70)
    print("PART 4: DH-2048 vs ECDH (CURVE25519) COMPARISON")
    print("=" * 70)
    
    # Benchmark DH-2048
    print("\nBenchmarking DH-2048...")
    parameters = dh.generate_parameters(generator=2, key_size=2048, backend=default_backend())
    
    dh_keygen_times = []
    dh_exchange_times = []
    
    for i in range(5):
        start = time.time()
        alice_dh = parameters.generate_private_key()
        bob_dh = parameters.generate_private_key()
        dh_keygen_times.append(time.time() - start)
        
        start = time.time()
        alice_dh.exchange(bob_dh.public_key())
        dh_exchange_times.append(time.time() - start)
    
    dh_keygen_avg = sum(dh_keygen_times) / len(dh_keygen_times) * 1000
    dh_exchange_avg = sum(dh_exchange_times) / len(dh_exchange_times) * 1000
    
    # Benchmark ECDH (X25519)
    print("Benchmarking ECDH (X25519)...")
    
    ecdh_keygen_times = []
    ecdh_exchange_times = []
    
    for i in range(100):
        start = time.time()
        alice_ecdh = x25519.X25519PrivateKey.generate()
        bob_ecdh = x25519.X25519PrivateKey.generate()
        ecdh_keygen_times.append(time.time() - start)
        
        start = time.time()
        alice_ecdh.exchange(bob_ecdh.public_key())
        ecdh_exchange_times.append(time.time() - start)
    
    ecdh_keygen_avg = sum(ecdh_keygen_times) / len(ecdh_keygen_times) * 1000
    ecdh_exchange_avg = sum(ecdh_exchange_times) / len(ecdh_exchange_times) * 1000
    
    print("""
┌────────────────────────┬──────────────────────┬──────────────────────┐
│ Property               │ DH-2048              │ ECDH (X25519)        │
├────────────────────────┼──────────────────────┼──────────────────────┤""")
    print(f"│ Key Size (bits)        │ 2048                 │ 256                  │")
    print(f"│ Security Level (bits)  │ ~112                 │ ~128                 │")
    print(f"│ Public Key Size        │ 256 bytes            │ 32 bytes             │")
    print(f"│ Key Gen Time (avg)     │ {dh_keygen_avg:>8.3f} ms         │ {ecdh_keygen_avg:>8.3f} ms         │")
    print(f"│ Exchange Time (avg)    │ {dh_exchange_avg:>8.3f} ms         │ {ecdh_exchange_avg:>8.3f} ms         │")
    print("""├────────────────────────┼──────────────────────┼──────────────────────┤
│ Forward Secrecy        │ ✓ Yes (ephemeral)    │ ✓ Yes (ephemeral)    │
│ Quantum Resistant      │ ✗ No                 │ ✗ No                 │
│ Patent-Free            │ ✓ Yes                │ ✓ Yes                │
│ Side-Channel Resistant │ Requires care        │ ✓ Built-in           │
└────────────────────────┴──────────────────────┴──────────────────────┘
""")
    
    speedup = dh_keygen_avg / ecdh_keygen_avg
    print(f"ECDH is approximately {speedup:.0f}x faster than DH-2048!")
    
    print("""
┌─────────────────────────────────────────────────────────────────────┐
│                    WHY ECDH IS PREFERRED TODAY                      │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│ 1. SMALLER KEYS, SAME SECURITY                                      │
│    • 256-bit ECC ≈ 3072-bit RSA/DH in security                      │
│    • Less bandwidth for key exchange                                │
│    • Faster operations on constrained devices                       │
│                                                                     │
│ 2. FASTER PERFORMANCE                                               │
│    • 10-100x faster key generation                                  │
│    • 10-100x faster key exchange                                    │
│    • Better for mobile/IoT devices                                  │
│                                                                     │
│ 3. BETTER SECURITY PROPERTIES                                       │
│    • X25519: Constant-time by design                                │
│    • Resistant to timing/cache attacks                              │
│    • Simple, auditable implementation                               │
│                                                                     │
│ 4. MODERN PROTOCOL ADOPTION                                         │
│    • TLS 1.3: Prefers X25519                                        │
│    • Signal Protocol: Uses X25519                                   │
│    • WireGuard VPN: Uses X25519                                     │
│    • SSH: Supports X25519                                           │
│                                                                     │
│ RECOMMENDATION: Use X25519 (Curve25519) for new implementations.    │
│                 Consider P-384 for NIST compliance requirements.    │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘
""")

# ============================================================
# MAIN EXECUTION
# ============================================================
if __name__ == "__main__":
    print("\n" + "█" * 70)
    print("█" + " " * 68 + "█")
    print("█" + "  TASK 5: KEY EXCHANGE (DH/ECDH)  ".center(68) + "█")
    print("█" + "  CryptoSafe Ltd. Security Audit  ".center(68) + "█")
    print("█" + " " * 68 + "█")
    print("█" * 70 + "\n")
    
    diffie_hellman_demo()
    mitm_attack_demo()
    ecdh_demo()
    compare_dh_ecdh()
    
    print("\n" + "=" * 70)
    print("TASK 5 COMPLETE")
    print("=" * 70)
