-- ============================================================================
-- ESQUEMA DE BASE DE DATOS CLOUDFLARE D1 — CALIFICADOR OMR PRO 2.0
-- ============================================================================

-- 1. Tabla de Usuarios / Rooms de Trabajo y Administradores
CREATE TABLE IF NOT EXISTS users (
  username TEXT PRIMARY KEY,
  password_hash TEXT NOT NULL,
  password_salt TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user',         -- 'admin' o 'user'
  display_name TEXT DEFAULT '',
  is_active INTEGER NOT NULL DEFAULT 1,      -- 1 = Activo, 0 = Suspendido
  expires_at INTEGER,                        -- Timestamp (ms) de caducidad de la licencia (NULL = sin caducidad)
  reauth_hours INTEGER NOT NULL DEFAULT 168, -- Cada cuántas horas pide contraseña aunque dejen el navegador abierto (168h = 1 semana)
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

-- 2. Tabla de Datos Compartidos por Room (Exámenes, Alumnos, Calificaciones, Borrados y Bitácora)
CREATE TABLE IF NOT EXISTS room_data (
  room TEXT PRIMARY KEY,
  exams_json TEXT NOT NULL DEFAULT '[]',
  students_json TEXT NOT NULL DEFAULT '[]',
  results_json TEXT NOT NULL DEFAULT '[]',
  deleted_json TEXT NOT NULL DEFAULT '{"exams":{},"students":{},"results":{}}',
  activity_json TEXT NOT NULL DEFAULT '[]',
  updated_at INTEGER NOT NULL
);

-- Índices de consulta rápida
CREATE INDEX IF NOT EXISTS idx_users_role ON users(role);
CREATE INDEX IF NOT EXISTS idx_users_active ON users(is_active);
