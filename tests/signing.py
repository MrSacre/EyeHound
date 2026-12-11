import base64
import hashlib
import hmac

TOKEN_ID, TOKEN_KEY = "test-id", "dGVzdGtleQ=="


def expected_signature(method, uri, date, body):
    digest = hmac.new(TOKEN_KEY.encode(), (method + uri).encode(), hashlib.sha256)
    digest = hmac.new(digest.digest(), date[:13].encode(), hashlib.sha256)
    digest = hmac.new(digest.digest(), body or b"", hashlib.sha256)
    return base64.b64encode(digest.digest()).decode()
