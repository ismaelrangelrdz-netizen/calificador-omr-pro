import {
  normalizeUsername,
  generateSaltHex,
  hashPasswordPBKDF2,
  createSessionToken,
  getTokenSecret
} from './_crypto.js';

export async function onRequestPost(context) {
  const { request, env } = context;

  if (!env.DB) {
    return jsonResponse({ ok: false, error: 'Base de datos D1 (binding DB) no configurada en Cloudflare Pages.' }, 500);
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ ok: false, error: 'Cuerpo JSON inválido.' }, 400);
  }

  const action = body.action || 'login';
  const username = normalizeUsername(body.username);
  const password = String(body.password || '');
  const operatorName = String(body.operatorName || '').trim().slice(0, 60);

  if (!username || !password) {
    return jsonResponse({ ok: false, error: 'Debes ingresar usuario y contraseña.' }, 400);
  }

  // Bootstrap automático: si no existe ningún administrador en D1 y se usan credenciales de entorno ADMIN_USER / ADMIN_PASS
  // (o el usuario ADMIN inicial), lo crea automáticamente la primera vez.
  const adminCountRow = await env.DB.prepare("SELECT COUNT(*) AS cnt FROM users WHERE role = 'admin'").first();
  if (!adminCountRow || Number(adminCountRow.cnt) === 0) {
    const bootAdminUser = normalizeUsername(env.ADMIN_USER || 'ADMIN');
    const bootAdminPass = String(env.ADMIN_PASS || 'AdminOMR2026!');
    if (username === bootAdminUser && password === bootAdminPass) {
      const salt = await generateSaltHex();
      const hash = await hashPasswordPBKDF2(bootAdminPass, salt);
      const now = Date.now();
      await env.DB.prepare(
        `INSERT INTO users (username, password_hash, password_salt, role, display_name, is_active, expires_at, reauth_hours, created_at, updated_at)
         VALUES (?, ?, ?, 'admin', 'Administrador General', 1, NULL, 168, ?, ?)`
      )
        .bind(bootAdminUser, hash, salt, now, now)
        .run();
    }
  }

  if (action === 'login') {
    const user = await env.DB.prepare(
      'SELECT username, password_hash, password_salt, role, display_name, is_active, expires_at, reauth_hours FROM users WHERE username = ?'
    )
      .bind(username)
      .first();

    if (!user) {
      return jsonResponse({ ok: false, error: 'Usuario o contraseña incorrectos.' }, 401);
    }

    const computedHash = await hashPasswordPBKDF2(password, user.password_salt);
    if (computedHash !== user.password_hash) {
      return jsonResponse({ ok: false, error: 'Usuario o contraseña incorrectos.' }, 401);
    }

    const now = Date.now();
    if (Number(user.is_active) !== 1) {
      return jsonResponse({ ok: false, error: 'Esta cuenta está suspendida por el administrador.' }, 403);
    }
    if (user.expires_at && now >= Number(user.expires_at)) {
      return jsonResponse({ ok: false, error: 'Tu usuario/room ha caducado. Pide al administrador que extienda tu vigencia.' }, 403);
    }

    // Calcular expiración de sesión periódica (aunque dejen navegador abierto)
    const reauthMs = Math.max(1, Number(user.reauth_hours || 168)) * 3600 * 1000;
    let sessionExpiresAt = now + reauthMs;
    if (user.expires_at && Number(user.expires_at) < sessionExpiresAt) {
      sessionExpiresAt = Number(user.expires_at);
    }

    const sessionPayload = {
      username: user.username,
      role: user.role,
      displayName: user.display_name || '',
      operatorName,
      accountExpiresAt: user.expires_at ? Number(user.expires_at) : null,
      sessionExpiresAt,
      issuedAt: now
    };

    const token = await createSessionToken(sessionPayload, getTokenSecret(env));

    return jsonResponse({
      ok: true,
      session: {
        token,
        ...sessionPayload
      }
    });
  }

  return jsonResponse({ ok: false, error: 'Acción no soportada.' }, 400);
}

function jsonResponse(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8' }
  });
}
