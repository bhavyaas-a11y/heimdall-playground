import base64
import hashlib
import html
import os
import secrets
from urllib.parse import urlencode

import httpx
import jwt
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.middleware.sessions import SessionMiddleware

app = FastAPI(title="Heimdall Playground")

app.add_middleware(
    SessionMiddleware,
    secret_key=os.getenv("APP_SESSION_SECRET", "local-development-secret-change-me"),
    max_age=3600,
    same_site="lax",
    https_only=os.getenv("COOKIE_SECURE", "false").lower() == "true",
)

@app.middleware("http")
async def prevent_cached_auth_pages(request: Request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    return response

ISSUER = os.getenv("HEIMDALL_ISSUER", "").rstrip("/")
CLIENT_ID = "heimdall-playground"
CLIENT_SECRET = "heimdall-playground-demo-client-secret-v1"

STYLE = """
<style>
*{box-sizing:border-box}
body{margin:0;background:#0b1020;color:#e8ecf8;font-family:Inter,system-ui,Arial,sans-serif}
main{max-width:850px;margin:100px auto;padding:30px}
.panel{background:#151d32;border:1px solid #293550;border-radius:22px;padding:42px}
.tag{color:#83aaff;font-size:13px;letter-spacing:2px;font-weight:700}
h1{font-size:42px;margin:18px 0 12px}
p{color:#aab6ce;line-height:1.7}
button,.button{display:inline-block;background:#7298ff;color:#081126;padding:14px 23px;
border:0;border-radius:10px;font-weight:700;text-decoration:none;cursor:pointer;margin-top:18px}
button:hover,.button:hover{background:#91adff}
.muted{font-size:13px;color:#8290aa;margin-top:30px}
.info{background:#10182a;border-radius:12px;padding:18px;margin-top:20px;overflow-wrap:anywhere}
a{color:#9bb7ff}
</style>
"""

def page(content: str) -> HTMLResponse:
    return HTMLResponse(
        f"<!doctype html><html><head><meta charset='utf-8'>"
        f"<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>Heimdall Playground</title>{STYLE}</head>"
        f"<body><main><section class='panel'>{content}</section></main></body></html>"
    )


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    identity = request.session.get("identity")

    if identity:
        subject = html.escape(str(identity.get("sub", "Unknown")))
        issuer = html.escape(str(identity.get("issuer", "")))
        return page(f"""
            <div class="tag">HEIMDALL PLAYGROUND / DASHBOARD</div>
            <h1>You're authenticated.</h1>
            <p>Your identity token was successfully verified using Heimdall's public signing keys.</p>
            <div class="info">
                <p><strong>Subject ID</strong><br>{subject}</p>
                <p><strong>Identity Provider</strong><br>{issuer}</p>
                <p><strong>Authentication</strong><br>OpenID Connect · Authorization Code + PKCE</p>
            </div>
            <a class="button" href="/logout">Sign out of Playground</a>
        """)

    return page("""
        <div class="tag">IDENTITY DEMONSTRATION / 2026</div>
        <h1>One identity.<br>Seamless access.</h1>
        <p>
            Welcome to Heimdall Playground — a sample application demonstrating
            OAuth 2.0 and OpenID Connect authentication using Heimdall.
        </p>
        <a class="button" href="/login">Connect with Heimdall →</a>
        <div class="muted">
            Authorization Code Flow · PKCE S256 · RS256 ID Token Verification
        </div>
    """)


@app.get("/login")
def login(request: Request):
    if not ISSUER:
        return page("""
            <h1>Configuration required</h1>
            <p>The Heimdall provider and client credentials haven't been configured yet.</p>
            <a href="/">Back to home</a>
        """)

    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()
    ).rstrip(b"=").decode()

    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    redirect_uri = os.getenv(
        "APP_BASE_URL", str(request.base_url).rstrip("/")
    ) + "/callback"

    request.session["oauth"] = {
        "verifier": verifier,
        "state": state,
        "nonce": nonce,
        "redirect_uri": redirect_uri,
    }

    params = {
        "response_type": "code",
        "client_id": CLIENT_ID,
        "redirect_uri": redirect_uri,
        "scope": "openid",
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "prompt": "login",
    }

    return RedirectResponse(
        f"{ISSUER}/oauth/authorize?{urlencode(params)}"
    )


@app.get("/callback")
def callback(request: Request, code: str = "", state: str = ""):
    oauth = request.session.get("oauth")

    if not oauth or not secrets.compare_digest(state, oauth["state"]):
        request.session.clear()
        return page("<h1>Sign-in could not be verified</h1><p>Please start again.</p><a href='/'>Home</a>")

    if not code:
        request.session.clear()
        return page("<h1>Authorization failed</h1><p>No authorization code was received.</p><a href='/'>Home</a>")

    try:
        response = httpx.post(
            f"{ISSUER}/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": oauth["redirect_uri"],
                "code_verifier": oauth["verifier"],
            },
            auth=(CLIENT_ID, CLIENT_SECRET),
            timeout=20,
        )
        response.raise_for_status()
        tokens = response.json()

        id_token = tokens["id_token"]
        jwks = jwt.PyJWKClient(f"{ISSUER}/.well-known/jwks.json")
        signing_key = jwks.get_signing_key_from_jwt(id_token)

        claims = jwt.decode(
            id_token,
            signing_key.key,
            algorithms=["RS256"],
            audience=CLIENT_ID,
            issuer=ISSUER,
            options={"require": ["exp", "iat", "sub", "nonce"]},
        )

        if not secrets.compare_digest(claims["nonce"], oauth["nonce"]):
            raise ValueError("Nonce validation failed.")

        request.session.clear()
        request.session["identity"] = {
            "sub": claims["sub"],
            "issuer": claims["iss"],
        }

        return RedirectResponse("/", status_code=303)

    except Exception as exc:
        request.session.clear()
        message = html.escape(str(exc))
        return page(f"""
            <h1>Authentication error</h1>
            <p>{message}</p>
            <a href="/">Try again</a>
        """)


@app.get("/logout")
def logout(request: Request):
    # Clear the signed-in identity and any in-progress OAuth state.
    request.session.clear()
    destination = (
        f"{ISSUER}/auth/browser-logout"
        if ISSUER
        else "/"
    )
    response = RedirectResponse(destination, status_code=303)
    # Explicitly expire the Playground's host-only session cookie.
    response.delete_cookie(
        key="session",
        path="/",
        httponly=True,
        secure=os.getenv("COOKIE_SECURE", "false").lower() == "true",
        samesite="lax",
    )
    return response


@app.get("/health")
def health():
    return {"status": "healthy", "app": "heimdall-playground"}
