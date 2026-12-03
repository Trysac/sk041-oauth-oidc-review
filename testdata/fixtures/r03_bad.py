import jwt

def parse_token_unsafe(raw_token: str):
    # Accepts alg: none and disables signature check
    return jwt.decode(raw_token, options={"verify_signature": False})
