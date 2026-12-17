import os
from functools import lru_cache
import jwt
import requests
from fastapi import APIRouter, HTTPException, Request
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

clerk_router = APIRouter()
PROXY_PATH = "/api/__clerk"
FRONTEND_API = "https://frontend-api.clerk.dev"
BACKEND_API = "https://api.clerk.com/v1"
_http = requests.Session()
_http.mount("https://", HTTPAdapter(max_retries=Retry(total=2, connect=2, read=2, status=0, allowed_methods=frozenset({"GET", "HEAD", "OPTIONS"}))))


def _key(name: str) -> str: return os.environ.get(name, "")


@clerk_router.get("/clerk/config")
def config():
    return {"enabled": bool(_key("CLERK_PUBLISHABLE_KEY") and _key("CLERK_SECRET_KEY")), "publishable_key": _key("CLERK_PUBLISHABLE_KEY"), "proxy_url": PROXY_PATH if _key("CLERK_PUBLISHABLE_KEY").startswith("pk_live_") else ""}


@clerk_router.api_route("/__clerk/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
async def proxy(path: str, request: Request):
    if not _key("CLERK_PUBLISHABLE_KEY").startswith("pk_live_"): raise HTTPException(404)
    headers = {k: v for k, v in request.headers.items() if k.lower() not in {"host", "content-length", "connection"}}
    headers.update({"Clerk-Secret-Key": _key("CLERK_SECRET_KEY"), "Clerk-Proxy-Url": PROXY_PATH})
    try:
        upstream = _http.request(request.method, f"{FRONTEND_API}/{path}", params=request.query_params, headers=headers, data=await request.body(), timeout=30)
    except requests.RequestException as exc:
        raise HTTPException(502, "Clerk relay unavailable") from exc
    return upstream.content


@lru_cache(maxsize=1)
def _jwks(secret: str): return jwt.PyJWKClient(f"{BACKEND_API}/jwks", headers={"Authorization": f"Bearer {secret}"})


def require_user(request: Request) -> dict:
    token = request.headers.get("authorization", "")[7:] or request.cookies.get("__session", "")
    if not token: raise HTTPException(401, "Not signed in")
    try: claims = jwt.decode(token, _jwks(_key("CLERK_SECRET_KEY")).get_signing_key_from_jwt(token).key, algorithms=["RS256"])
    except jwt.PyJWTError as exc: raise HTTPException(401, "Invalid or expired session") from exc
    return {"user_id": claims["sub"], "claims": claims}
