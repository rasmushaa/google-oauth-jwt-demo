import os
import urllib.parse as up
import requests
import streamlit as st

# --- Config ---
# GOOGLE_CLIENT_ID:
# Public OAuth client id used to build Google's authorize URL.
GOOGLE_CLIENT_ID = os.environ["GOOGLE_CLIENT_ID"]  # OK to be in frontend
# REDIRECT_URI:
# Must match "Authorized redirect URI" in Google Cloud Console exactly.
# Local demo example: http://localhost:8080/
REDIRECT_URI = os.environ["REDIRECT_URI"]          # must match Google console
# API_BASE:
# Backend origin where /auth/google/code and protected routes live.
API_BASE = os.environ["API_BASE"]                  # Cloud Run API base URL, e.g. https://api-xyz.a.run.app

# Google OAuth2 authorization endpoint (start of OAuth login flow).
AUTH_URI = "https://accounts.google.com/o/oauth2/v2/auth"


st.title("Google Login (Streamlit) → API issues app JWT")


# 1) Start login
if "app_jwt" not in st.session_state:
    col1, col2 = st.columns(2)
    with col1:
        if st.button("Sign in with Google"):
            # Build OAuth2 authorize request.
            # response_type=code means we use Authorization Code flow.
            params = {
                "client_id": GOOGLE_CLIENT_ID,
                "redirect_uri": REDIRECT_URI,
                "response_type": "code",
                # "openid" enables OpenID Connect and id_token issuance.
                # "email profile" asks identity claims used by the app.
                "scope": "openid email profile",
                # optional:
                # Forces account picker each login attempt (nice for demos).
                "prompt": "select_account",
            }
            url = AUTH_URI + "?" + up.urlencode(params)
            # Streamlit button can't directly redirect, so we render a link.
            st.link_button("Continue to Google", url)
            st.stop()
    with col2:
        st.markdown("**Or use demo login:**")
        with st.form("dev_login_form"):
            demo_email = st.text_input("Email", value="demo@example.com")
            demo_role = st.selectbox("Role", ["user", "admin"])
            submitted = st.form_submit_button("Dev login")
            if submitted:
                # Dev shortcut: ask API to mint app JWT directly without Google flow.
                r = requests.post(f"{API_BASE}/dev-login", params={"email": demo_email, "role": demo_role}, timeout=10)
                if r.status_code != 200:
                    st.error(f"Dev login failed: {r.status_code} {r.text}")
                    st.stop()
                auth_data = r.json()
                st.session_state["app_jwt"] = auth_data["access_token"]
                st.session_state["user_name"] = demo_email
                st.session_state["user_picture"] = None
                st.rerun()

# 2) Handle redirect back from Google (code+state in URL)
# After user consents, Google redirects to REDIRECT_URI with query params.
query = st.query_params
code = query.get("code")
error = query.get("error")

if error:
    st.error(f"Google auth error: {error}")
    st.stop()

if "app_jwt" not in st.session_state and code:
    # 3) Send the authorization code to your API (API has client_secret)
    # Why this step exists:
    # - Frontend must not hold Google client_secret.
    # - Backend performs secure code->token exchange with Google.
    payload = {
        "code": code,
        "redirect_uri": REDIRECT_URI,
    }

    r = requests.post(f"{API_BASE}/auth/google/code", json=payload, timeout=15)
    if r.status_code != 200:
        st.error(f"Login failed: {r.status_code} {r.text}")
        st.stop()

    auth_data = r.json()
    # Save app JWT in session. This is the token your API trusts.
    # Expiration is configured in API via APP_JWT_TTL_MIN.
    st.session_state["app_jwt"] = auth_data["access_token"]
    st.session_state["user_name"] = auth_data.get("name")
    st.session_state["user_picture"] = auth_data.get("picture")

    # Clear query params so refresh doesn't re-process the code
    st.query_params.clear()

# 4) Use app JWT to call API
# Every protected API call includes Authorization: Bearer <app_jwt>.
if "app_jwt" in st.session_state:
    st.success("Logged in (app JWT acquired).")

    if st.button("Logout"):
        # Drop local session token; user would need to login again.
        for key in ["app_jwt", "user_name", "user_picture"]:
            st.session_state.pop(key, None)
        st.rerun()

    # Backend validates this JWT (signature, exp, audience, issuer, role checks).
    headers = {"Authorization": f"Bearer {st.session_state['app_jwt']}"}
    me = requests.get(f"{API_BASE}/me", headers=headers, timeout=10).json()
    st.json(me)

    if st.button("Call admin endpoint"):
        res = requests.get(f"{API_BASE}/admin", headers=headers, timeout=10)
        st.write(res.status_code, res.text)
else:
    st.info("Click Sign in with Google to begin.")
