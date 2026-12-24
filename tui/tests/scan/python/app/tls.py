import ssl

from cryptography.hazmat.primitives.asymmetric import rsa


def old_context():
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1  # scan: old-tls-version
    context.set_ciphers("RC4-SHA:AES128-SHA")  # scan: weak-tls-cipher
    return context


def context():
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_ciphers("HIGH:!aNULL:!RC4:!MD5")
    return context


def unchecked_context():
    context = ssl.create_default_context()
    context.check_hostname = False  # scan: certificate-check-off
    return context


def keys():
    short = rsa.generate_private_key(public_exponent=65537, key_size=1024)  # scan: short-key
    return short, rsa.generate_private_key(public_exponent=65537, key_size=3072)
