import jwt

def verify_without_aud(raw_token: str, public_key: str):
    return jwt.decode(
        raw_token,
        public_key,
        algorithms=["RS256"],
        issuer="https://idp.example.com",
        options={"verify_aud": False, "verify_exp": True},
    )
