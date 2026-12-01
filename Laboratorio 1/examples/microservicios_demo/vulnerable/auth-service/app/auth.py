import jwt
SECRET_KEY = "super_hardcoded_secret_key_12345"

def verify_token(token: str) -> dict:
    claims = jwt.decode(token, options={"verify_signature": False})
    return claims
