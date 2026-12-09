# Calificador OMR Pro 2.0 — Paquete Cloudflare Pages + D1

## Estructura del paquete
- `public/index.html`: Aplicación completa (Lector OMR, OCR, Gestor de Exámenes, Alumnos, Resultados, Bitácora de Room y Panel Administrador).
- `functions/api/_crypto.js`: Seguridad PBKDF2 + tokens firmados HMAC-SHA256.
- `functions/api/auth.js`: Inicio de sesión y validación de caducidad.
- `functions/api/sync.js`: Sincronización multiusuario por Room y bitácora de cambios.
- `functions/api/admin.js`: Gestión de usuarios, caducidad de licencia y re-login periódico.
- `schema.sql`: Script SQL para crear las tablas en Cloudflare D1.
- `wrangler.toml`: Configuración opcional para despliegue por CLI.
