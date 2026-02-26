# Google OAuth2 Learning Demo (FastAPI + Streamlit + App JWT)

## Purpose

This repository is a learning demo for a common production-style authentication flow:

1. Frontend starts Google OAuth2 login.
2. Google redirects back with an authorization code.
3. Backend exchanges that code with Google (using `client_secret`).
4. Backend verifies Google `id_token`.
5. Backend issues its own app JWT.
6. Frontend uses that app JWT to call protected API endpoints.

Why this pattern matters:
- Google handles identity (who the user is).
- Your API handles authorization (what user can do in your app).
- Your app JWT lets you control roles, expiration, audience, issuer, and revocation strategy.

## OAuth2 and JWT basics

## OAuth2 (in this repo)

- OAuth2 is used to get delegated authentication from Google.
- This demo uses the **Authorization Code flow**:
1. Browser requests Google authorization endpoint.
2. User signs in and consents.
3. Google redirects to your `REDIRECT_URI` with `?code=...`.
4. Backend sends that `code` to Google token endpoint.
5. Google returns tokens, including `id_token` when `openid` scope is present.

Important:
- `client_secret` must stay in backend only.
- Frontend should never directly exchange code with Google.

## JWT (in this repo)

- A JWT is a signed token containing claims.
- After Google identity is verified, backend mints an app JWT with:
  - `sub` (user email),
  - `role` (e.g. `user` or `admin`),
  - `iat` / `exp` (issued/expiration times),
  - `iss` / `aud` (issuer/audience checks).
- Protected endpoints (`/me`, `/admin`) verify this JWT.

Expiration:
- Example: `APP_JWT_TTL_MIN=1` means token expires in 1 minute.  
After the expiration, the API stops working, but frontend stays where it happens to be.

## Create your own Google OAuth client

In Google Cloud Console:

1. Create/select a project.
2. Go to `APIs & Services` -> `OAuth consent screen`, configure app details.
3. Go to `APIs & Services` -> `Credentials` -> `Create Credentials` -> `OAuth client ID`.
4. Choose `Web application`.
5. Add Authorized redirect URI:
   - `http://localhost:8080/`
6. Copy:
   - Client ID -> `GOOGLE_CLIENT_ID`
   - Client Secret -> `GOOGLE_CLIENT_SECRET`

Notes:
- Redirect URI must match exactly in both Google Console and `.env.app`.
- If mismatch, code exchange/login will fail.

## Local setup (hidden env files + users file)

From project root create:

### 1) API env file (`.env.api`)

```bash
GOOGLE_CLIENT_ID=your-google-client-id.apps.googleusercontent.com
GOOGLE_CLIENT_SECRET=your-google-client-secret
APP_JWT_SECRET=replace-with-a-long-random-string
```

### 2) App env file (`.env.app`)

```bash
GOOGLE_CLIENT_ID=your-google-client-id.apps.googleusercontent.com
REDIRECT_URI=http://localhost:8080/
API_BASE=http://localhost:8081
```

### 3) Users file (`users.yaml`)

```bash
admin@example.com:
  role: admin
  is_active: true

your-google-email@example.com:
  role: user
  is_active: true
```

Use the exact Google account email you plan to log in with.

## Install dependencies

```bash
uv sync
```

## Run the demo

Terminal 1:

```bash
./run_api.sh
```

Terminal 2:

```bash
./run_app.sh
```

Open:
- Streamlit app: [http://localhost:8080](http://localhost:8080)
- FastAPI Swagger UI: [http://localhost:8081/docs](http://localhost:8081/docs)
- OpenAPI JSON: [http://localhost:8081/openapi.json](http://localhost:8081/openapi.json)

## Quick test flow

1. Open the app at `http://localhost:8080`.
2. Click `Sign in with Google`.
3. Complete Google login.
4. App calls backend `/auth/google/code` and stores app JWT in session.
5. App calls `/me` with `Authorization: Bearer <token>`.
6. Try `/admin` button to verify role checks.

Optional dev shortcut:
- Use `Dev login` form in app to skip Google login and mint app JWT directly.
