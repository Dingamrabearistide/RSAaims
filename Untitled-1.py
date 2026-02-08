#!/usr/bin/env python3
# -- coding: utf-8 --

import secrets
from math import gcd


# ----------------------------
# Outils arithmétiques
# ----------------------------

def egcd(a: int, b: int):
    """Extended GCD: retourne (g, x, y) tel que ax + by = g = gcd(a,b)."""
    if b == 0:
        return (a, 1, 0)
    g, x1, y1 = egcd(b, a % b)
    return (g, y1, x1 - (a // b) * y1)

def modinv(a: int, m: int) -> int:
    """Inverse modulaire: retourne x tel que (a*x) % m == 1, si existant."""
    g, x, _ = egcd(a, m)
    if g != 1:
        raise ValueError("Inverse modulaire inexistant (a et m ne sont pas copremiers).")
    return x % m

def is_probable_prime(n: int, k: int = 40) -> bool:
    """
    Test de primalité probabiliste (Miller–Rabin).
    k=40 => très faible probabilité d'erreur.
    """
    if n < 2:
        return False
    small_primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
    for p in small_primes:
        if n == p:
            return True
        if n % p == 0:
            return False

    # n-1 = d * 2^s avec d impair
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1

    # rounds
    for _ in range(k):
        a = secrets.randbelow(n - 3) + 2  # a in [2, n-2]
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        composite = True
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                composite = False
                break
        if composite:
            return False
    return True

def generate_prime(bits: int) -> int:
    """Génère un nombre premier probable de 'bits' bits."""
    if bits < 2:
        raise ValueError("bits doit être >= 2")
    while True:
        # forcer MSB=1 et nombre impair
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(candidate):
            return candidate


# ----------------------------
# RSA: génération de clés
# ----------------------------

def generate_rsa_keypair(bits: int = 2048, e: int = 65537):
    """
    Génère une paire de clés RSA.
    Retourne:
      public_key  = (n, e)
      private_key = (n, d)
    """
    if bits < 512:
        raise ValueError("Choisissez au moins 512 bits (2048 recommandé).")

    half = bits // 2
    while True:
        p = generate_prime(half)
        q = generate_prime(bits - half)
        if p == q:
            continue

        n = p * q
        phi = (p - 1) * (q - 1)

        if gcd(e, phi) == 1:
            d = modinv(e, phi)
            return (n, e), (n, d)


# ----------------------------
# Encodage / Décodage message
# ----------------------------

def bytes_to_int(b: bytes) -> int:
    return int.from_bytes(b, byteorder="big", signed=False)

def int_to_bytes(x: int) -> bytes:
    if x == 0:
        return b"\x00"
    length = (x.bit_length() + 7) // 8
    return x.to_bytes(length, byteorder="big", signed=False)

def chunk_bytes(data: bytes, chunk_size: int):
    for i in range(0, len(data), chunk_size):
        yield data[i:i + chunk_size]


# ----------------------------
# RSA: chiffrement / déchiffrement
# (version "texte" par blocs, sans padding OAEP)
# ----------------------------

def rsa_encrypt(plaintext: str, public_key):
    """
    Chiffre une chaîne UTF-8 avec la clé publique (n,e).
    Retourne une liste d'entiers (blocs chiffrés).
    """
    n, e = public_key
    data = plaintext.encode("utf-8")

    # Taille max bloc (en octets) pour que m < n
    # On prend k-1 pour être sûr (k = taille de n en octets)
    k = (n.bit_length() + 7) // 8
    max_block = k - 1
    if max_block <= 0:
        raise ValueError("n trop petit.")

    ciphertext_blocks = []
    for block in chunk_bytes(data, max_block):
        m = bytes_to_int(block)
        if m >= n:
            raise ValueError("Bloc trop grand (m >= n).")
        c = pow(m, e, n)
        ciphertext_blocks.append(c)
    return ciphertext_blocks

def rsa_decrypt(ciphertext_blocks, private_key):
    """
    Déchiffre une liste d'entiers avec la clé privée (n,d).
    Retourne la chaîne UTF-8 originale.
    """
    n, d = private_key
    plaintext_bytes = b""
    for c in ciphertext_blocks:
        m = pow(c, d, n)
        block = int_to_bytes(m)
        plaintext_bytes += block
    return plaintext_bytes.decode("utf-8", errors="strict")


# ----------------------------
# Démo / Test
# ----------------------------

def main():
    print("Génération des clés RSA (ex: 2048 bits)...")
    public_key, private_key = generate_rsa_keypair(bits=2048, e=65537)

    n, e = public_key
    _, d = private_key

    print("Clé publique (n, e) :")
    print("  n bits =", n.bit_length())
    print("  e =", e)
    print("Clé privée (n, d) :")
    print("  d (taille) =", d.bit_length(), "bits")

    message = "Bonjour Aristide Dingamrabé. Je suis RSA 👋 — chiffrement et déchiffrement en Python."
    print("\nMessage clair :", message)

    ct = rsa_encrypt(message, public_key)
    print("\nChiffrement (blocs entiers) :", ct[:3], "..." if len(ct) > 3 else "")

    pt = rsa_decrypt(ct, private_key)
    print("\nMessage déchiffré :", pt)

    print("\nOK ✅" if pt == message else "\nERREUR ❌")


if __name__ == "__main__":
    main()

    #CODE DE DINGAMRABE ARISTIDE