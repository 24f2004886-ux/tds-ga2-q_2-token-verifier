from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel
import jwt

app = FastAPI()

# --- Your Explicit Assigned Values ---
ASSIGNED_ISSUER = "https://idp.exam.local"
ASSIGNED_AUDIENCE = "tds-5gwqhnn1.apps.exam.local"

PUBLIC_KEY = """-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2okOHspNjgA+2rTLbeuY
cxiP/hG8C6Sb9iwg3yiLAA4HCnpITcbWCSelbvbYGuc3EbNy4xFyf5Cbj5DHJMID
EkryOgyd2giIIIBOUBj8S63uGcnRpOBh9NFatfNwheKuzsPuVNldu6A9cNteNpXc
WyJjG2axVfmq7i6SuKr1JoWYG7xTTAvKPujSl4OtsQfO3h5NepzdfXpr28oNnzfW
ed+zclR6BcmNNo/WVfJ4xyCLSf0BCOgdTgW6PdaChd1l9VDetJZVEgC5tkyvXsfI
SI6iyrYbKR0NEBSqq4XkadEjsCs4F1RncsS4LlgniT7GlkL9Mce3b0wGLs9/7ZIX
dQIDAQAB
-----END PUBLIC KEY-----"""

# Define what the incoming request format should look like
class TokenRequest(BaseModel):
    token: str

@app.post("/verify")
async def verify_token(payload: TokenRequest):
    try:
        # Decode automatically checks the Signature and Expiry date (exp)
        decoded_claims = jwt.decode(
            payload.token,
            PUBLIC_KEY,
            algorithms=["RS256"],
            audience=ASSIGNED_AUDIENCE,
            issuer=ASSIGNED_ISSUER
        )

        # If no error was thrown, the token is 100% valid!
        return {
            "valid": True,
            "email": decoded_claims.get("email"),
            "sub": decoded_claims.get("sub"),
            "aud": decoded_claims.get("aud")
        }

    except jwt.ExpiredSignatureError:
        # Thrown if 'exp' is in the past
        raise HTTPException(status_code=401, detail={"valid": False})
    except jwt.InvalidTokenError:
        # Thrown if signature is tampered, or 'iss'/'aud' don't match
        raise HTTPException(status_code=401, detail={"valid": False})
    except Exception:
        # Catch-all safety net for empty or weird text structures
        raise HTTPException(status_code=401, detail={"valid": False})
