import {
  authenticateRequest,
  normalizeUsername,
  generateSaltHex,
  hashPasswordPBKDF2
} from './_crypto.js';

export async function onRequestGet(context) {
  const { request, env } = context;
  const auth = await authenticateRequest(request, env);
  if (!auth.ok) {
    return jsonResponse({ ok: false, error: auth.error }, auth.status);
  }
  if (auth.user.role !== 'admin') {
    return jsonResponse({ ok: false, error: 'Acceso denegado. Se requiere rol de administrador.' }, 403);
  }

  const { results } = await env.DB.prepare(
    'SELECT username, role, display_name, is_active, expires_at, reauth_hours, created_at, updated_at FROM users ORDER BY role ASC, username ASC'
  ).all();

  return jsonResponse({ ok: true, users: results || [] });
}

export async function onRequestPost(context) {
  const { request, env } = context;
  const auth = await authenticateRequest(request, env);
  if (!auth.ok) {
    return jsonResponse({ ok: false, error: auth.error }, auth.status);
  }
  if (auth.user.role !== 'admin') {
    return jsonResponse({ ok: false, error: 'Acceso denegado. Se requiere rol de administrador.' }, 403);
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ ok: false, error: 'Cuerpo JSON inválido.' }, 400);
  }

  const action = body.action;
  const targetUser = normalizeUsername(body.username);
  if (!targetUser) {
    return jsonResponse({ ok: false, error: 'Usuario objetivo inválido.' }, 400);
  }

  const now = Date.now();

  if (action === 'upsert_user') {
    const password = String(body.password || '').trim();
    const displayName = String(body.displayName || '').trim().slice(0, 80);
    const validDays = Math.max(1, parseInt(body.validDays || '30', 10));
    const reauthHours = Math.max(1, parseInt(body.reauthHours || '168', 10));

    if (!password || password.length < 4) {
      return jsonResponse({ ok: false, error: 'La contraseña debe tener al menos 4 caracteres.' }, 400);
    }

    const salt = await generateSaltHex();
    const hash = await hashPasswordPBKDF2(password, salt);
    const expiresAt = now + validDays * 24 * 3600 * 1000;

    // Si actualiza su propio admin, mantener role = 'admin' y expires_at = NULL
    const existing = await env.DB.prepare('SELECT role FROM users WHERE username = ?').bind(targetUser).first();
    const isAdminTarget = existing && existing.role === 'admin';

    await env.DB.prepare(
      `INSERT INTO users (username, password_hash, password_salt, role, display_name, is_active, expires_at, reauth_hours, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
       ON CONFLICT(username) DO UPDATE SET
         password_hash = excluded.password_hash,
         password_salt = excluded.password_salt,
         display_name = excluded.display_name,
         is_active = 1,
         expires_at = excluded.expires_at,
         reauth_hours = excluded.reauth_hours,
         updated_at = excluded.updated_at`
    )
      .bind(
        targetUser,
        hash,
        salt,
        isAdminTarget ? 'admin' : 'user',
        displayName,
        isAdminTarget ? null : expiresAt,
        reauthHours,
        now,
        now
      )
      .run();

    return jsonResponse({ ok: true });
  }

  if (action === 'extend_days') {
    const addDays = Math.max(1, parseInt(body.addDays || '7', 10));
    const user = await env.DB.prepare('SELECT expires_at FROM users WHERE username = ?').bind(targetUser).first();
    if (!user) return jsonResponse({ ok: false, error: 'Usuario no encontrado.' }, 404);

    const baseTime = (user.expires_at && Number(user.expires_at) > now) ? Number(user.expires_at) : now;
    const newExpiresAt = baseTime + addDays * 24 * 3600 * 1000;

    await env.DB.prepare('UPDATE users SET expires_at = ?, is_active = 1, updated_at = ? WHERE username = ?')
      .bind(newExpiresAt, now, targetUser)
      .run();

    return jsonResponse({ ok: true });
  }

  if (action === 'toggle_active') {
    const isActive = Number(body.isActive) === 1 ? 1 : 0;
    await env.DB.prepare('UPDATE users SET is_active = ?, updated_at = ? WHERE username = ? AND role != ?')
      .bind(isActive, now, targetUser, 'admin')
      .run();
    return jsonResponse({ ok: true });
  }

  if (action === 'delete_user') {
    await env.DB.prepare('DELETE FROM users WHERE username = ? AND role != ?')
      .bind(targetUser, 'admin')
      .run();
    return jsonResponse({ ok: true });
  }

  return jsonResponse({ ok: false, error: 'Acción de administrador desconocida.' }, 400);
}

function jsonResponse(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8' }
  });
}
