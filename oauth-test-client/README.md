# OAuth Test Client

A minimal Express application that demonstrates the [OAuth 2.0 Authorization Server](../) in action. It plays the role of a third-party app (think "PhotoPrint") requesting access to a user's data, and walks through the complete Authorization Code flow across two servers.

This exists to prove the OAuth server works as a real integration — not just as isolated endpoints tested with curl.

---

## What It Does

1. **`GET /oauth`** — redirects the user to the OAuth server's `/authorize` endpoint with the client's `client_id`, `redirect_uri`, and requested `scope`.
2. **`GET /callback`** — the registered `redirect_uri`. After the user approves on the consent screen, the OAuth server redirects here with an authorization code. This handler then:
   - Exchanges the code (plus the `client_secret`) for an access token via a server-to-server call to `/token`
   - Uses the access token to fetch protected user data from `/userinfo`
   - Renders the result in the browser

The `client_secret` only ever lives in this server's backend and is sent over the secure back-channel — never exposed to the browser.

---

## Prerequisites

- The OAuth server must be running on `http://localhost:3000`
- A client must be registered on the OAuth server, and its `client_id` / `client_secret` placed in this app's `.env`
- The registered `redirect_uri` must be `http://localhost:4000/callback`

---

## Setup

```bash
npm install
cp .env.example .env   # add CLIENT_ID, CLIENT_SECRET, CALLBACK_URL
npm run dev
```

### Environment Variables

```
CLIENT_ID=your_registered_client_id
CLIENT_SECRET=your_registered_client_secret
CALLBACK_URL=http://localhost:4000/callback
```

---

## Running the Demo

With both servers running, open:

```
http://localhost:4000/oauth
```

You'll be redirected to the consent screen, approve access, and get bounced back to the callback — which completes the token exchange and displays the authenticated user's data. That full round trip is the entire OAuth Authorization Code flow working end to end.

---

## Tech Stack

- Node.js + TypeScript
- Express
- axios (for the server-to-server token exchange and userinfo calls)