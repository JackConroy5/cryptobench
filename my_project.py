"""CryptoBench: measure the running times of classical and post-quantum
algorithms in pyca/cryptography.

Usage: python my_project.py results/run-1

Writes raw.csv to the directory given on the command line, with one row for
every timed run, warm-ups (run 0) included.
"""

import os
import sys
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, mlkem, padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESGCMSIV, ChaCha20Poly1305

# Each operation runs 101 times; run 0 is the warm-up.
RUNS = 101
# RSA key generation is slow, so it runs 21 times instead.
RSA_KEYGEN_RUNS = 21

# OAEP padding for RSA key encapsulation, with SHA-256 as the hash and inside MGF1.
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)

# PSS padding for RSA signatures, with SHA-256 inside MGF1 and a salt the length of the hash.
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)


# ---------------------------------------------------------------------------
# Key generation. Each function generates one key pair and returns the
# private key; the public key is private_key.public_key().
# ---------------------------------------------------------------------------

def keygen_rsa_3072():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def keygen_rsa_7680():
    return rsa.generate_private_key(public_exponent=65537, key_size=7680)


def keygen_p256():
    return ec.generate_private_key(ec.SECP256R1())


def keygen_p384():
    return ec.generate_private_key(ec.SECP384R1())


def keygen_p521():
    return ec.generate_private_key(ec.SECP521R1())


def keygen_x25519():
    return x25519.X25519PrivateKey.generate()


def keygen_ml_kem_768():
    return mlkem.MLKEM768PrivateKey.generate()


def keygen_ml_kem_1024():
    return mlkem.MLKEM1024PrivateKey.generate()


def keygen_ed25519():
    return ed25519.Ed25519PrivateKey.generate()


def keygen_ml_dsa_44():
    return mldsa.MLDSA44PrivateKey.generate()


def keygen_ml_dsa_65():
    return mldsa.MLDSA65PrivateKey.generate()


def keygen_ml_dsa_87():
    return mldsa.MLDSA87PrivateKey.generate()


# ---------------------------------------------------------------------------
# Key establishment. As in the RSA, DSA, and ECC practical, encapsulate()
# returns (secret, encapsulation) and decapsulate() returns the secret.
# ---------------------------------------------------------------------------

def rsa_oaep_encapsulate(public_key):
    # 32 B of random data, encrypted under the receiver's public key with OAEP.
    secret = os.urandom(32)
    return secret, public_key.encrypt(secret, OAEP)


def rsa_oaep_decapsulate(private_key, encapsulation):
    return private_key.decrypt(encapsulation, OAEP)


def ecdh_encapsulate(public_key):
    # A fresh (ephemeral) key pair on the same curve as the receiver's key.
    ephemeral = ec.generate_private_key(public_key.curve)
    secret = ephemeral.exchange(ec.ECDH(), public_key)
    encapsulation = ephemeral.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint
    )
    return secret, encapsulation


def ecdh_decapsulate(private_key, encapsulation):
    ephemeral_public_key = ec.EllipticCurvePublicKey.from_encoded_point(private_key.curve, encapsulation)
    return private_key.exchange(ec.ECDH(), ephemeral_public_key)


def x25519_encapsulate(public_key):
    ephemeral = x25519.X25519PrivateKey.generate()
    secret = ephemeral.exchange(public_key)
    encapsulation = ephemeral.public_key().public_bytes_raw()
    return secret, encapsulation


def x25519_decapsulate(private_key, encapsulation):
    ephemeral_public_key = x25519.X25519PublicKey.from_public_bytes(encapsulation)
    return private_key.exchange(ephemeral_public_key)


def ml_kem_encapsulate(public_key):
    # ML-KEM's own encapsulate() already returns (secret, ciphertext).
    return public_key.encapsulate()


def ml_kem_decapsulate(private_key, encapsulation):
    return private_key.decapsulate(encapsulation)


# Table 1: name, key generation, encapsulate, decapsulate.
KEM_ALGORITHMS = [
    ("RSA-OAEP-3072", keygen_rsa_3072, rsa_oaep_encapsulate, rsa_oaep_decapsulate),
    ("RSA-OAEP-7680", keygen_rsa_7680, rsa_oaep_encapsulate, rsa_oaep_decapsulate),
    ("ECDH-P-256", keygen_p256, ecdh_encapsulate, ecdh_decapsulate),
    ("ECDH-P-384", keygen_p384, ecdh_encapsulate, ecdh_decapsulate),
    ("ECDH-P-521", keygen_p521, ecdh_encapsulate, ecdh_decapsulate),
    ("X25519", keygen_x25519, x25519_encapsulate, x25519_decapsulate),
    ("ML-KEM-768", keygen_ml_kem_768, ml_kem_encapsulate, ml_kem_decapsulate),
    ("ML-KEM-1024", keygen_ml_kem_1024, ml_kem_encapsulate, ml_kem_decapsulate),
]


# ---------------------------------------------------------------------------
# Digital signatures. verify() raises InvalidSignature if a signature is bad.
# ---------------------------------------------------------------------------

def rsa_pss_sign(private_key, message):
    return private_key.sign(message, PSS, hashes.SHA256())


def rsa_pss_verify(public_key, signature, message):
    public_key.verify(signature, message, PSS, hashes.SHA256())


def ecdsa_p256_sign(private_key, message):
    return private_key.sign(message, ec.ECDSA(hashes.SHA256()))


def ecdsa_p256_verify(public_key, signature, message):
    public_key.verify(signature, message, ec.ECDSA(hashes.SHA256()))


def ecdsa_p384_sign(private_key, message):
    return private_key.sign(message, ec.ECDSA(hashes.SHA384()))


def ecdsa_p384_verify(public_key, signature, message):
    public_key.verify(signature, message, ec.ECDSA(hashes.SHA384()))


def ecdsa_p521_sign(private_key, message):
    return private_key.sign(message, ec.ECDSA(hashes.SHA512()))


def ecdsa_p521_verify(public_key, signature, message):
    public_key.verify(signature, message, ec.ECDSA(hashes.SHA512()))


def direct_sign(private_key, message):
    # Ed25519 and ML-DSA take the message directly; there is no hash to choose.
    return private_key.sign(message)


def direct_verify(public_key, signature, message):
    public_key.verify(signature, message)


# Table 2: name, key generation, sign, verify.
SIGNATURE_ALGORITHMS = [
    ("RSA-PSS-3072", keygen_rsa_3072, rsa_pss_sign, rsa_pss_verify),
    ("RSA-PSS-7680", keygen_rsa_7680, rsa_pss_sign, rsa_pss_verify),
    ("ECDSA-P-256", keygen_p256, ecdsa_p256_sign, ecdsa_p256_verify),
    ("ECDSA-P-384", keygen_p384, ecdsa_p384_sign, ecdsa_p384_verify),
    ("ECDSA-P-521", keygen_p521, ecdsa_p521_sign, ecdsa_p521_verify),
    ("Ed25519", keygen_ed25519, direct_sign, direct_verify),
    ("ML-DSA-44", keygen_ml_dsa_44, direct_sign, direct_verify),
    ("ML-DSA-65", keygen_ml_dsa_65, direct_sign, direct_verify),
    ("ML-DSA-87", keygen_ml_dsa_87, direct_sign, direct_verify),
]


# ---------------------------------------------------------------------------
# Authenticated encryption.
# ---------------------------------------------------------------------------

# Table 3.
AEAD_ALGORITHMS = ["AES-128-GCM", "AES-256-GCM", "ChaCha20-Poly1305", "AES-256-GCM-SIV"]

# 64 B, 1024 B, 16,384 B, and 1,048,576 B.
MESSAGE_LENGTHS = [64, 1024, 16384, 1048576]


def make_cipher(name):
    # A fresh random key: 16 B for AES-128-GCM, 32 B for the others.
    if name == "AES-128-GCM":
        return AESGCM(AESGCM.generate_key(bit_length=128))
    if name == "AES-256-GCM":
        return AESGCM(AESGCM.generate_key(bit_length=256))
    if name == "ChaCha20-Poly1305":
        return ChaCha20Poly1305(ChaCha20Poly1305.generate_key())
    if name == "AES-256-GCM-SIV":
        return AESGCMSIV(AESGCMSIV.generate_key(bit_length=256))
    raise ValueError("Unknown algorithm: " + name)


# ---------------------------------------------------------------------------
# Benchmarks. In every timing loop the clock is read immediately before and
# immediately after the one call being measured, and the row is written to
# raw.csv afterwards, outside the timing.
# ---------------------------------------------------------------------------

def write_row(file, part, algorithm, operation, message_bytes, run, nanoseconds):
    file.write(f"{part},{algorithm},{operation},{message_bytes},{run},{nanoseconds}\n")


def benchmark_key_establishment(file):
    for name, keygen, encapsulate, decapsulate in KEM_ALGORITHMS:
        print("Key establishment: " + name)

        # Set-up, outside the timing: one key pair, and one encapsulation
        # that every decapsulate run will use.
        private_key = keygen()
        public_key = private_key.public_key()
        secret, encapsulation = encapsulate(public_key)
        assert decapsulate(private_key, encapsulation) == secret

        if name.startswith("RSA"):
            keygen_runs = RSA_KEYGEN_RUNS
        else:
            keygen_runs = RUNS

        for run in range(keygen_runs):
            start = time.perf_counter_ns()
            keygen()
            end = time.perf_counter_ns()
            write_row(file, "kem", name, "keygen", 0, run, end - start)

        for run in range(RUNS):
            start = time.perf_counter_ns()
            encapsulate(public_key)
            end = time.perf_counter_ns()
            write_row(file, "kem", name, "encapsulate", 0, run, end - start)

        for run in range(RUNS):
            start = time.perf_counter_ns()
            decapsulate(private_key, encapsulation)
            end = time.perf_counter_ns()
            write_row(file, "kem", name, "decapsulate", 0, run, end - start)


def benchmark_digital_signatures(file):
    # One random 1 KiB message, signed in every run of every algorithm.
    message = os.urandom(1024)

    for name, keygen, sign, verify in SIGNATURE_ALGORITHMS:
        print("Digital signatures: " + name)

        # Set-up, outside the timing: one key pair, and one signature that
        # every verify run will use.
        private_key = keygen()
        public_key = private_key.public_key()
        signature = sign(private_key, message)
        verify(public_key, signature, message)

        if name.startswith("RSA"):
            keygen_runs = RSA_KEYGEN_RUNS
        else:
            keygen_runs = RUNS

        for run in range(keygen_runs):
            start = time.perf_counter_ns()
            keygen()
            end = time.perf_counter_ns()
            write_row(file, "signature", name, "keygen", 0, run, end - start)

        for run in range(RUNS):
            start = time.perf_counter_ns()
            sign(private_key, message)
            end = time.perf_counter_ns()
            write_row(file, "signature", name, "sign", 0, run, end - start)

        for run in range(RUNS):
            start = time.perf_counter_ns()
            verify(public_key, signature, message)
            end = time.perf_counter_ns()
            write_row(file, "signature", name, "verify", 0, run, end - start)


def benchmark_authenticated_encryption(file):
    for name in AEAD_ALGORITHMS:
        for length in MESSAGE_LENGTHS:
            print("Authenticated encryption: " + name + ", " + str(length) + " B")

            # Set-up, outside the timing: a random key and message, and one
            # ciphertext that every decrypt run will use.
            cipher = make_cipher(name)
            message = os.urandom(length)
            nonce = os.urandom(12)
            ciphertext = cipher.encrypt(nonce, message, None)
            assert cipher.decrypt(nonce, ciphertext, None) == message

            for run in range(RUNS):
                # A fresh 12 B nonce for every run, generated before the clock starts.
                fresh_nonce = os.urandom(12)
                start = time.perf_counter_ns()
                cipher.encrypt(fresh_nonce, message, None)
                end = time.perf_counter_ns()
                write_row(file, "aead", name, "encrypt", length, run, end - start)

            for run in range(RUNS):
                start = time.perf_counter_ns()
                cipher.decrypt(nonce, ciphertext, None)
                end = time.perf_counter_ns()
                write_row(file, "aead", name, "decrypt", length, run, end - start)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python " + sys.argv[0] + " <output directory>")
        sys.exit(1)

    output_directory = sys.argv[1]
    os.makedirs(output_directory, exist_ok=True)
    output_path = os.path.join(output_directory, "raw.csv")

    with open(output_path, "w") as file:
        file.write("part,algorithm,operation,message_bytes,run,nanoseconds\n")
        benchmark_key_establishment(file)
        benchmark_digital_signatures(file)
        benchmark_authenticated_encryption(file)

    print("Wrote " + output_path)
