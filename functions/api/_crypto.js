// Utilidades criptográficas nativas de Web Crypto API para Cloudflare Pages Functions

export function normalizeUsername(u) {
  return String(u || '').trim().toUpperCase().replace(/[^A-Z0-9_-]/g, '');
}

export async function generateSaltHex(bytes = 16) {
  const arr = new Uint8Array(bytes);
  crypto.getRandomValues(arr);
  return Array.from(arr).map(b => b.toString(16).padStart(2, '0')).join('');
}

export async function hashPasswordPBKDF2(password, saltHex) {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    enc.encode(String(password)),
    { name: 'PBKDF2' },
    false,
    ['deriveBits']
  );
  const derivedBits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: enc.encode(String(saltHex)),
      iterations: 100000,
      hash: 'SHA-256'
    },
    keyMaterial,
    256
  );
  return Array.from(new Uint8Array(derivedBits))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

function base64UrlEncode(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlDecode(b64url) {
  let b64 = b64url.replace(/-/g, '+').replace(/_/g, '/');
  while (b64.length % 4) b64 += '=';
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

async function signHmac(dataStr, secret) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(dataStr));
  return Array.from(new Uint8Array(sig))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function createSessionToken(payloadObj, secret) {
  const body = base64UrlEncode(JSON.stringify(payloadObj));
  const sig = await signHmac(body, secret);
  return `${body}.${sig}`;
}

export async function verifySessionToken(token, secret) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return null;
  const [body, sig] = token.split('.');
  const expectedSig = await signHmac(body, secret);
  if (sig !== expectedSig) return null;
  try {
    return JSON.parse(base64UrlDecode(body));
  } catch {
    return null;
  }
}

export function getTokenSecret(env) {
  return env.AUTH_SECRET || 'OMR_PRO_CLOUDFLARE_D1_DEFAULT_SECRET_CHANGE_ME_2026';
}

export async function authenticateRequest(request, env) {
  const authHeader = request.headers.get('Authorization') || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  if (!token) {
    return { ok: false, status: 401, error: 'No autenticado. Inicia sesión.' };
  }

  const secret = getTokenSecret(env);
  const payload = await verifySessionToken(token, secret);
  if (!payload || !payload.username) {
    return { ok: false, status: 401, error: 'Token de sesión inválido.' };
  }

  const now = Date.now();
  // Validar tiempo máximo de sesión abierta (re-login obligatorio cada X horas/días)
  if (payload.sessionExpiresAt && now >= payload.sessionExpiresAt) {
    return {
      ok: false,
      status: 401,
      error: 'Tu sesión periódica ha expirado. Ingresa nuevamente tu usuario y contraseña.'
    };
  }

  // Consultar usuario en D1 en tiempo real (por si el Admin lo dio de baja o modificó su caducidad)
  const userRow = await env.DB.prepare(
    'SELECT username, role, display_name, is_active, expires_at, reauth_hours FROM users WHERE username = ?'
  )
    .bind(payload.username)
    .first();

  if (!userRow) {
    return { ok: false, status: 403, error: 'El usuario fue dado de baja por el administrador.' };
  }
  if (Number(userRow.is_active) !== 1) {
    return { ok: false, status: 403, error: 'Tu usuario se encuentra suspendido. Contacta al administrador.' };
  }
  if (userRow.expires_at && now >= Number(userRow.expires_at)) {
    return { ok: false, status: 403, error: 'Tu licencia de usuario ha caducado. Solicita renovación al administrador.' };
  }

  return {
    ok: true,
    user: userRow,
    session: payload
  };
}
