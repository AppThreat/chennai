from cryptography.hazmat.primitives.ciphers import algorithms


def legacy(key):
    return algorithms.TripleDES(key)  # scan: weak-cipher


def current(key):
    return algorithms.AES(key)
