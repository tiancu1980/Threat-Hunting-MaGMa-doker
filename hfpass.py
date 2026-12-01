"""Password storage: PBKDF2-SHA256 over the client's sha256(pw), per-user salt.
The raw password and the bare sha256 never rest in the DB (the stored value is
'pbkdf2$iter$salt$digest'). Used by the core (login/chkpass) and the users
module (re-wrap on push)."""
import hashlib
import secrets

PBKDF2_ITER = 200000


def wrap_pw(sha_hex, salt_hex=None):
    salt_hex = salt_hex or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac('sha256', bytes.fromhex(sha_hex), bytes.fromhex(salt_hex), PBKDF2_ITER)
    return 'pbkdf2$%d$%s$%s' % (PBKDF2_ITER, salt_hex, dk.hex())


def verify_pw(stored, sha_hex):
    try:
        _, it, salt, digest = stored.split('$')
        dk = hashlib.pbkdf2_hmac('sha256', bytes.fromhex(sha_hex), bytes.fromhex(salt), int(it))
        return secrets.compare_digest(dk.hex(), digest)
    except (ValueError, TypeError):
        return False
