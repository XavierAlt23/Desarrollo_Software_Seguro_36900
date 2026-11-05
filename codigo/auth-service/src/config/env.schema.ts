import { z } from 'zod';

export const envSchema = z.object({
  NODE_ENV: z
    .enum(['development', 'test', 'production'])
    .default('development'),

  PORT: z.coerce.number().int().min(1).max(65535).default(3001),

  CORS_ORIGINS: z.string().default('http://localhost:3000'),

  TRUST_PROXY: z.string().optional(),

  DB_HOST: z.string().min(1),

  DB_PORT: z.coerce.number().int().min(1).max(65535).default(5432),

  DB_USERNAME: z.string().min(1),

  DB_PASSWORD: z.string().min(12),

  DB_DATABASE: z.string().min(1),

  DB_SSL: z.enum(['true', 'false']).default('false'),

  /*
   * Esquema de PostgreSQL (permite aislar las pruebas).
   */
  DB_SCHEMA: z
    .string()
    .regex(/^[a-z_][a-z0-9_]*$/)
    .default('public'),

  /*
   * Ejecuta las migraciones pendientes al iniciar.
   * El esquema NUNCA se sincroniza automáticamente.
   */
  DB_MIGRATIONS_RUN: z.enum(['true', 'false']).default('true'),

  RATE_LIMIT_TTL_MS: z.coerce.number().int().positive().default(60000),

  RATE_LIMIT_MAX: z.coerce.number().int().positive().default(100),

  RATE_LIMIT_BLOCK_MS: z.coerce.number().int().positive().default(60000),

  /*
   * JWT con firma asimétrica (RS256).
   *
   * La clave PRIVADA existe solo en AUTH. Los demás servicios
   * verifican con la clave pública o preguntan a AUTH.
   * Se leen desde archivos para poder montarlos como secretos.
   */
  JWT_PRIVATE_KEY_PATH: z.string().min(1),

  JWT_PUBLIC_KEY_PATH: z.string().min(1),

  JWT_EXPIRES_IN_SECONDS: z.coerce
    .number()
    .int()
    .min(60)
    .max(3600)
    .default(900),

  JWT_ISSUER: z.string().min(1).default('auth-service'),

  JWT_AUDIENCE: z.string().min(1).default('kuntur-chat-api'),

  /*
   * Autenticación entre servicios: clave que STEGO presenta en
   * X-Service-Key al llamar a /internal/authorization/check.
   */
  SERVICE_API_KEY_STEGO: z
    .string()
    .min(32, 'SERVICE_API_KEY_STEGO debe tener al menos 32 caracteres'),

  /*
   * Canal interno AUTH <-> STEGO con TLS 1.3 y autenticación mutua (mTLS).
   *
   * Si se define INTERNAL_TLS_PORT, AUTH abre un segundo listener HTTPS que
   * exige certificado de cliente firmado por INTERNAL_TLS_CA_PATH, y el
   * endpoint /internal/authorization/check SOLO responde por ese puerto.
   * Sin esta variable (desarrollo local / pruebas) el endpoint responde
   * por el puerto HTTP y se protege únicamente con X-Service-Key.
   */
  INTERNAL_TLS_PORT: z.preprocess(
    (v) => (v === '' ? undefined : v),
    z.coerce.number().int().min(1).max(65535).optional(),
  ),
  INTERNAL_TLS_CERT_PATH: z.string().min(1).optional(),
  INTERNAL_TLS_KEY_PATH: z.string().min(1).optional(),
  INTERNAL_TLS_CA_PATH: z.string().min(1).optional(),
  /*
   * CN que debe tener el certificado de cliente aceptado.
   */
  INTERNAL_TLS_CLIENT_CN: z.string().min(1).default('stego-service'),

  /*
   * Contraseña de las cuentas de demostración (solo el seed).
   */
  SEED_PASSWORD: z.string().min(12).optional(),
});
