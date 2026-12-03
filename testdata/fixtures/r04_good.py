import jwt

def verify_with_all_claims(raw_token: str, public_key: str):
    return jwt.decode(
        raw_token,
        public_key,
        algorithms=["RS256"],
        audience="https://api.example.com",
        issuer="https://idp.example.com",
        options={"verify_exp": True},
    )
