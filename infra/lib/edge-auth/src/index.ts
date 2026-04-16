// lib/edge-auth/src/index.ts
//
// Lambda@Edge Viewer-Request auth handler.
//
// This function runs on EVERY CloudFront request before any content is served.
// Its job: verify the user has a valid login session. If yes, pass the request
// through. If no, redirect them to the Cognito login page.
//
// ── Flow overview ──────────────────────────────────────────────────────────
//
//  Normal request (authenticated):
//    Browser → CloudFront → [this function]
//      → reads 'auth_token' cookie
//      → verifies JWT signature + expiry using Cognito's public keys (JWKS)
//      → returns the original request → CloudFront fetches from S3 → done
//
//  Unauthenticated request:
//    Browser → CloudFront → [this function]
//      → no cookie (or expired JWT)
//      → generates PKCE code_verifier + code_challenge
//      → stores code_verifier in a short-lived cookie
//      → returns HTTP 302 → Cognito Hosted UI login page
//
//  Post-login callback (/auth/callback?code=xxx&state=/original-path):
//    Browser → CloudFront → [this function, path = /auth/callback]
//      → reads code_verifier from PKCE cookie
//      → POST to Cognito token endpoint: exchanges code for JWT tokens
//      → sets auth_token cookie (the id_token JWT)
//      → returns HTTP 302 → original path (from state param)
//
// ── PKCE explained ─────────────────────────────────────────────────────────
//
//  PKCE (Proof Key for Code Exchange) is a security extension to OAuth2 that
//  prevents an attacker who intercepts the authorization code from being able
//  to exchange it for tokens.
//
//  Without PKCE: if someone intercepts the ?code=xxx in the URL, they could
//  POST it to Cognito and get your tokens.
//
//  With PKCE:
//    1. We generate a random 32-byte secret (code_verifier).
//    2. We hash it: code_challenge = base64url(sha256(code_verifier)).
//    3. We send code_challenge to Cognito with the login redirect.
//    4. When exchanging the code for tokens, we send code_verifier.
//    5. Cognito hashes it and checks it matches the challenge it received.
//    An intercepted code is useless without the verifier, which never leaves
//    the server (Lambda@Edge).
//
// ── JWT verification ────────────────────────────────────────────────────────
//
//  Cognito issues JWTs (JSON Web Tokens) signed with RS256 (RSA + SHA-256).
//  The public keys are published at the JWKS (JSON Web Key Set) endpoint:
//    https://cognito-idp.<region>.amazonaws.com/<userPoolId>/.well-known/jwks.json
//
//  The 'jose' library fetches these keys and caches them in module scope.
//  The cache persists across warm Lambda invocations, so only the first request
//  after a cold start incurs the JWKS fetch (~50ms).
//
//  We verify: signature (proves it came from Cognito), expiry (iat + exp),
//  issuer (the correct User Pool), and audience (our specific app client).

import { createHash, randomBytes }    from 'crypto';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import type {
  CloudFrontRequestEvent,
  CloudFrontRequestResult,
  CloudFrontRequest,
} from 'aws-lambda';

// ── Configuration (injected via Lambda env vars by CDK) ────────────────────
const COGNITO_DOMAIN = process.env.COGNITO_DOMAIN!; // e.g. https://bifrost-123.auth.us-east-1.amazoncognito.com
const CLIENT_ID      = process.env.CLIENT_ID!;
const USER_POOL_ID   = process.env.USER_POOL_ID!;
const REDIRECT_URI   = process.env.REDIRECT_URI!;   // https://webbastelbruchbude.de/auth/callback
const REGION         = process.env.REGION!;

// ── JWKS cache (module-level, persists in warm containers) ─────────────────
//
// createRemoteJWKSet returns a key-fetching function that automatically caches
// the keys it downloads. On first call it fetches from Cognito's endpoint;
// on subsequent calls it uses the in-memory cache and only refreshes when it
// encounters a key ID it hasn't seen before.
const JWKS = createRemoteJWKSet(
  new URL(`https://cognito-idp.${REGION}.amazonaws.com/${USER_POOL_ID}/.well-known/jwks.json`)
);

// ── Helpers ─────────────────────────────────────────────────────────────────

function parseCookies(header: string): Record<string, string> {
  return header.split(';').reduce<Record<string, string>>((acc, pair) => {
    const idx = pair.indexOf('=');
    if (idx < 0) return acc;
    const key = pair.slice(0, idx).trim();
    const val = pair.slice(idx + 1).trim();
    acc[key]  = val;
    return acc;
  }, {});
}

function redirect(location: string, setCookieHeaders?: string[]): CloudFrontRequestResult {
  const headers: CloudFrontRequestResult['headers'] = {
    location: [{ key: 'Location', value: location }],
  };
  if (setCookieHeaders?.length) {
    headers['set-cookie'] = setCookieHeaders.map(v => ({ key: 'Set-Cookie', value: v }));
  }
  return { status: '302', statusDescription: 'Found', headers, body: '' };
}

function pkceVerifier(): string {
  // 32 random bytes → 43-character base64url string (no padding characters that
  // could confuse URL encoding). This is the code_verifier.
  return randomBytes(32).toString('base64url');
}

function pkceChallenge(verifier: string): string {
  return createHash('sha256').update(verifier).digest('base64url');
}

function buildLoginRedirect(originalPath: string): CloudFrontRequestResult {
  const verifier   = pkceVerifier();
  const challenge  = pkceChallenge(verifier);

  const loginUrl = new URL(`${COGNITO_DOMAIN}/oauth2/authorize`);
  loginUrl.searchParams.set('response_type',          'code');
  loginUrl.searchParams.set('client_id',              CLIENT_ID);
  loginUrl.searchParams.set('redirect_uri',           REDIRECT_URI);
  loginUrl.searchParams.set('scope',                  'openid email profile');
  loginUrl.searchParams.set('code_challenge',         challenge);
  loginUrl.searchParams.set('code_challenge_method',  'S256');
  loginUrl.searchParams.set('state',                  originalPath);  // restored after login

  // Store the verifier in a short-lived (10 min) HttpOnly cookie.
  // It's read back in handleCallback when Cognito redirects to /auth/callback.
  const pkceCooki = `pkce_verifier=${verifier}; Path=/auth/callback; HttpOnly; Secure; SameSite=Lax; Max-Age=600`;

  return redirect(loginUrl.toString(), [pkceCooki]);
}

// ── Callback handler ─────────────────────────────────────────────────────────
//
// Called when Cognito redirects back to /auth/callback?code=xxx&state=/path.
// We exchange the code for tokens and set the auth cookie.
async function handleCallback(request: CloudFrontRequest): Promise<CloudFrontRequestResult> {
  const params  = new URLSearchParams(request.querystring ?? '');
  const code    = params.get('code');
  const rawState = params.get('state') ?? '/';

  // Prevent open-redirect: only allow relative paths as the post-login destination.
  const destination = rawState.startsWith('/') ? rawState : '/';

  if (!code) {
    // No code means something went wrong — restart the login flow.
    return buildLoginRedirect(destination);
  }

  // Read the PKCE verifier from the cookie we set in buildLoginRedirect.
  const cookieHeader = request.headers['cookie']?.[0]?.value ?? '';
  const cookies      = parseCookies(cookieHeader);
  const verifier     = cookies['pkce_verifier'];

  if (!verifier) {
    // Verifier cookie missing (expired or CSRF attempt) — restart.
    return buildLoginRedirect(destination);
  }

  // Exchange the authorization code for tokens.
  // We POST to Cognito's token endpoint with:
  //   grant_type=authorization_code  — tells Cognito we're doing the code flow
  //   code                           — the one-time code Cognito just issued
  //   redirect_uri                   — must match what was sent in the initial request
  //   client_id                      — identifies our application
  //   code_verifier                  — proves we initiated this flow (PKCE)
  const body = new URLSearchParams({
    grant_type:    'authorization_code',
    code,
    redirect_uri:  REDIRECT_URI,
    client_id:     CLIENT_ID,
    code_verifier: verifier,
  });

  let idToken: string;
  let expiresIn: number;

  try {
    const res = await fetch(`${COGNITO_DOMAIN}/oauth2/token`, {
      method:  'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body:    body.toString(),
    });

    if (!res.ok) {
      const errText = await res.text();
      console.error('Cognito token exchange failed:', res.status, errText);
      return buildLoginRedirect('/');
    }

    const json = await res.json() as {
      id_token:      string;
      access_token:  string;
      refresh_token: string;
      expires_in:    number;
    };

    idToken   = json.id_token;
    expiresIn = json.expires_in;
  } catch (err) {
    console.error('Token exchange network error:', err);
    return buildLoginRedirect('/');
  }

  // Set the id_token as a secure, HttpOnly cookie.
  // HttpOnly: JavaScript in the page CANNOT read this cookie, preventing XSS theft.
  // Secure:   Browser only sends the cookie over HTTPS.
  // SameSite=Lax: protects against most CSRF attacks while allowing top-level navigations.
  const authCookie = [
    `auth_token=${idToken}`,
    'Path=/',
    'HttpOnly',
    'Secure',
    'SameSite=Lax',
    `Max-Age=${expiresIn}`,
  ].join('; ');

  // Clear the PKCE verifier cookie — it served its purpose.
  const clearPkce = 'pkce_verifier=; Path=/auth/callback; HttpOnly; Secure; Max-Age=0';

  return redirect(destination, [authCookie, clearPkce]);
}

// ── Main handler ──────────────────────────────────────────────────────────────

export async function handler(
  event: CloudFrontRequestEvent
): Promise<CloudFrontRequestResult> {
  const request = event.Records[0].cf.request;

  // Intercept the OAuth callback before any auth check — there is no session
  // yet at this point; we're in the middle of establishing one.
  if (request.uri === '/auth/callback') {
    return handleCallback(request);
  }

  // For all other paths: check for a valid session cookie.
  const cookieHeader = request.headers['cookie']?.[0]?.value ?? '';
  const cookies      = parseCookies(cookieHeader);
  const token        = cookies['auth_token'];

  if (!token) {
    return buildLoginRedirect(request.uri);
  }

  try {
    // jwtVerify:
    //   1. Decodes the JWT header to find the key ID (kid).
    //   2. Fetches the matching public key from JWKS (cached after first call).
    //   3. Verifies the RS256 signature — proves Cognito signed this token.
    //   4. Checks exp (expiry), iss (issuer), and aud (audience).
    await jwtVerify(token, JWKS, {
      issuer:   `https://cognito-idp.${REGION}.amazonaws.com/${USER_POOL_ID}`,
      audience: CLIENT_ID,
    });

    // Token is valid — pass the request through to S3 unchanged.
    return request;
  } catch {
    // Token invalid or expired. Clear the stale cookie and send to login.
    const clearCookie = 'auth_token=; Path=/; HttpOnly; Secure; Max-Age=0';
    return {
      ...buildLoginRedirect(request.uri),
      headers: {
        ...(buildLoginRedirect(request.uri) as { headers: Record<string, unknown> }).headers,
        'set-cookie': [{ key: 'Set-Cookie', value: clearCookie }],
      },
    };
  }
}
