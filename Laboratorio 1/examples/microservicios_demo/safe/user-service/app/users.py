import os
import secrets

def generate_csrf_token() -> str:
    return secrets.token_urlsafe(32)

def get_db_url() -> str:
    return os.environ["DATABASE_URL"]
