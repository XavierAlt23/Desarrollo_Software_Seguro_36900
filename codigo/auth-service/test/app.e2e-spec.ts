/*
 * Pruebas e2e de AUTH contra PostgreSQL real.
 *
 * Aislamiento: todo ocurre en un ESQUEMA temporal (e2e_xxxxxxxx) que se
 * crea al iniciar y se elimina al terminar. El esquema `public` de la
 * base de datos configurada en .env no se toca.
 *
 * Escenarios del Anexo D que cubre: T02, T03, T04, T05, T06, T07 y
 * partes de T12. Además valida que la migración coincide con las entidades.
 */
import 'dotenv/config';

import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { NestExpressApplication } from '@nestjs/platform-express';
import { Test } from '@nestjs/testing';
import * as argon2 from 'argon2';
import request from 'supertest';
import { DataSource } from 'typeorm';

const schema = `e2e_${randomBytes(4).toString('hex')}`;
const serviceKey = randomBytes(36).toString('base64url');
const PASSWORD = 'ClaveDePrueba-2026!';

let app: NestExpressApplication;
let dataSource: DataSource;
let fakeIp = 10;

const API = '/api/v1';
const INTERNAL = '/internal/authorization/check';

/* Cada llamada de login usa una IP distinta (TRUST_PROXY=loopback) para no
 * agotar el límite de 5 intentos por minuto, salvo en la prueba de límite. */
const nextIp = () => `10.20.${Math.floor(fakeIp / 250)}.${(fakeIp++ % 250) + 1}`;

async function login(identifier: string, password = PASSWORD, ip = nextIp()) {
  return request(app.getHttpServer())
    .post(`${API}/auth/login`)
    .set('X-Forwarded-For', ip)
    .send({ identifier, password });
}

async function tokenOf(identifier: string): Promise<string> {
  const res = await login(identifier);
  expect(res.status).toBe(200);
  return res.body.accessToken as string;
}

const bearer = (token: string) => ({ Authorization: `Bearer ${token}` });

function check(token: string, action = 'steganography.analyze', key = serviceKey) {
  return request(app.getHttpServer())
    .post(INTERNAL)
    .set('X-Service-Key', key)
    .send({ subject_token: token, action, resource_id: null });
}

/* Conexión mínima solo para crear/eliminar el esquema temporal. */
async function withAdminConnection(sql: string) {
  const connection = new DataSource({
    type: 'postgres',
    host: process.env.DB_HOST,
    port: Number(process.env.DB_PORT ?? 5432),
    username: process.env.DB_USERNAME,
    password: process.env.DB_PASSWORD,
    database: process.env.DB_DATABASE,
  });
  await connection.initialize();
  try {
    await connection.query(sql);
  } finally {
    await connection.destroy();
  }
}

let adminId: string;
let analystRoleId: string;
let userRoleId: string;
let adminRoleId: string;

async function createUserViaApi(admin: string, username: string, n: number) {
  const res = await request(app.getHttpServer())
    .post(`${API}/users`)
    .set(bearer(admin))
    .send({
      cedula: `17000000${String(n).padStart(2, '0')}`,
      nombres: 'Prueba',
      apellidos: `E2E ${username}`,
      fechaNacimiento: '1995-01-01',
      username,
      email: `${username}@example.com`,
      telefono: `09900000${String(n).padStart(2, '0')}`,
      password: PASSWORD,
    });
  return res;
}

beforeAll(async () => {
  // --- claves JWT temporales (RS256) ---
  const dir = mkdtempSync(join(tmpdir(), 'auth-e2e-'));
  const { privateKey, publicKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  writeFileSync(join(dir, 'private.pem'), privateKey);
  writeFileSync(join(dir, 'public.pem'), publicKey);

  Object.assign(process.env, {
    NODE_ENV: 'test',
    DB_SCHEMA: schema,
    DB_MIGRATIONS_RUN: 'true',
    JWT_PRIVATE_KEY_PATH: join(dir, 'private.pem'),
    JWT_PUBLIC_KEY_PATH: join(dir, 'public.pem'),
    JWT_ISSUER: 'auth-service',
    JWT_AUDIENCE: 'kuntur-chat-api',
    SERVICE_API_KEY_STEGO: serviceKey,
    TRUST_PROXY: 'loopback',
    RATE_LIMIT_MAX: '100000',
  });

  await withAdminConnection(`CREATE SCHEMA "${schema}"`);

  // AppModule se importa DESPUÉS de fijar el entorno
  const { AppModule } = await import('../src/app.module.js');
  const { configureApp, setupSwagger } = await import('../src/app.setup.js');

  const moduleRef = await Test.createTestingModule({
    imports: [AppModule],
  }).compile();

  app = moduleRef.createNestApplication<NestExpressApplication>();
  configureApp(app);
  const document = setupSwagger(app);
  await app.init();

  if (process.env.WRITE_OPENAPI) {
    const { mkdirSync } = await import('node:fs');
    mkdirSync('docs', { recursive: true });
    writeFileSync('docs/openapi.json', JSON.stringify(document, null, 2));
  }

  dataSource = app.get(DataSource);

  // --- datos base: roles y un ADMIN inicial (el resto se crea por API) ---
  const roles = await dataSource.query(
    `INSERT INTO "${schema}".roles (rol, descripcion, version) VALUES
       ('ADMIN','Administrador',1),('ANALYST','Analista',1),('USER','Usuario',1)
     RETURNING id, rol`,
  );
  const idOf = (name: string) => roles.find((r: { rol: string }) => r.rol === name).id;
  adminRoleId = idOf('ADMIN');
  analystRoleId = idOf('ANALYST');
  userRoleId = idOf('USER');

  const hash = await argon2.hash(PASSWORD, { type: argon2.argon2id });
  const admin = await dataSource.query(
    `INSERT INTO "${schema}".users
       (cedula,nombres,apellidos,fecha_nacimiento,username,email,telefono,password,version)
     VALUES ('1700000001','Ada','Admin','1990-01-01','admin','admin@example.com','0990000001',$1,1)
     RETURNING id`,
    [hash],
  );
  adminId = admin[0].id;
  await dataSource.query(
    `INSERT INTO "${schema}".user_roles (user_id, role_id, version) VALUES ($1,$2,1)`,
    [adminId, adminRoleId],
  );
}, 120_000);

afterAll(async () => {
  await app?.close();
  await withAdminConnection(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`);
});

describe('migración', () => {
  it('el esquema creado por la migración coincide con las entidades', async () => {
    const pending = await dataSource.driver.createSchemaBuilder().log();
    expect(pending.upQueries.map((q) => q.query)).toEqual([]);
  });

  it('user_roles tiene id, claves foráneas y UNIQUE(user_id, role_id)', async () => {
    const rows = await dataSource.query(
      `SELECT conname, contype FROM pg_constraint
        WHERE conrelid = '"${schema}".user_roles'::regclass ORDER BY conname`,
    );
    const names = rows.map((r: { conname: string }) => r.conname);
    expect(names).toEqual(
      expect.arrayContaining([
        'PK_user_roles',
        'UQ_user_roles_user_role',
        'FK_user_roles_user',
        'FK_user_roles_role',
      ]),
    );
  });
});

describe('T02 autenticación', () => {
  it('login correcto entrega un JWT RS256 sin roles ni datos sensibles', async () => {
    const res = await login('admin');
    expect(res.status).toBe(200);
    expect(res.body.tokenType).toBe('Bearer');

    const [h, p] = res.body.accessToken.split('.');
    const header = JSON.parse(Buffer.from(h, 'base64url').toString());
    const payload = JSON.parse(Buffer.from(p, 'base64url').toString());

    expect(header.alg).toBe('RS256');
    expect(payload.sub).toBe(adminId);
    expect(payload.iss).toBe('auth-service');
    expect(payload.aud).toBe('kuntur-chat-api');
    expect(payload.exp - payload.iat).toBeLessThanOrEqual(3600);
    expect(payload).not.toHaveProperty('roles');
    expect(JSON.stringify(res.body)).not.toMatch(/password|argon2/i);
    expect(res.body.user.roles).toEqual(['ADMIN']);
  });

  it('contraseña incorrecta y usuario inexistente dan la misma respuesta', async () => {
    const wrong = await login('admin', 'incorrecta-123456');
    const missing = await login('no-existe', 'incorrecta-123456');
    expect(wrong.status).toBe(401);
    expect(missing.status).toBe(401);
    expect(wrong.body.message).toBe(missing.body.message);
  });

  it('un intento de inyección SQL en el identificador no rompe nada', async () => {
    const res = await login("admin' OR '1'='1", 'x');
    expect(res.status).toBe(401);
  });

  it('limita los intentos de login (5 por minuto)', async () => {
    const ip = '10.99.99.99';
    const statuses: number[] = [];
    for (let i = 0; i < 7; i++) {
      statuses.push((await login('admin', 'incorrecta-123456', ip)).status);
    }
    expect(statuses.slice(0, 5)).toEqual([401, 401, 401, 401, 401]);
    expect(statuses.slice(5)).toEqual([429, 429]);
  });
});

describe('T03 token ausente, manipulado o falsificado -> 401', () => {
  it('sin token', async () => {
    const res = await request(app.getHttpServer()).get(`${API}/auth/profile`);
    expect(res.status).toBe(401);
  });

  it('token basura', async () => {
    const res = await request(app.getHttpServer())
      .get(`${API}/auth/profile`)
      .set(bearer('a.b.c'));
    expect(res.status).toBe(401);
  });

  it('JWT con el payload alterado', async () => {
    const token = await tokenOf('admin');
    const [h, , s] = token.split('.');
    const evil = Buffer.from(
      JSON.stringify({ sub: adminId, typ: 'access', tokenVersion: 0 }),
    ).toString('base64url');
    const res = await request(app.getHttpServer())
      .get(`${API}/auth/profile`)
      .set(bearer(`${h}.${evil}.${s}`));
    expect(res.status).toBe(401);
  });

  it('profile devuelve el usuario y sus roles vigentes; /me es un alias', async () => {
    const token = await tokenOf('admin');
    const a = await request(app.getHttpServer()).get(`${API}/auth/profile`).set(bearer(token));
    const b = await request(app.getHttpServer()).get(`${API}/auth/me`).set(bearer(token));
    expect(a.status).toBe(200);
    expect(a.body).toEqual(b.body);
    expect(a.body.roles).toEqual(['ADMIN']);
  });
});

describe('T04 / T05 / T06 administración y relación N:M', () => {
  let admin: string;
  const created: Record<string, string> = {};

  beforeAll(async () => {
    admin = await tokenOf('admin');
  });

  it('el ADMIN crea usuarios; la respuesta no incluye la contraseña', async () => {
    const res = await createUserViaApi(admin, 'analista1', 11);
    expect(res.status).toBe(201);
    expect(JSON.stringify(res.body)).not.toMatch(/password|argon2/i);
    created.analista1 = res.body.id;

    for (const [i, name] of ['analista2', 'multirol', 'soloUser'].entries()) {
      const r = await createUserViaApi(admin, name.toLowerCase(), 12 + i);
      expect(r.status).toBe(201);
      created[name.toLowerCase()] = r.body.id;
    }
  });

  it('username duplicado -> 409', async () => {
    const res = await createUserViaApi(admin, 'analista1', 19);
    expect(res.status).toBe(409);
  });

  it('mass assignment: enviar roles/estado de más al crear usuario -> 400', async () => {
    const res = await request(app.getHttpServer())
      .post(`${API}/users`)
      .set(bearer(admin))
      .send({
        cedula: '1700000030',
        nombres: 'Mala',
        apellidos: 'Intención',
        fechaNacimiento: '1995-01-01',
        username: 'malicioso',
        email: 'mal@example.com',
        telefono: '0990000030',
        password: PASSWORD,
        roles: ['ADMIN'],
        role: 'ADMIN',
      });
    expect(res.status).toBe(400);
  });

  it('contraseña corta -> 400', async () => {
    const res = await request(app.getHttpServer())
      .post(`${API}/users`)
      .set(bearer(admin))
      .send({
        cedula: '1700000031',
        nombres: 'Corta',
        apellidos: 'Clave',
        fechaNacimiento: '1995-01-01',
        username: 'cortaclave',
        email: 'corta@example.com',
        telefono: '0990000031',
        password: 'corta',
      });
    expect(res.status).toBe(400);
  });

  it('un usuario recibe DOS roles', async () => {
    for (const roleId of [analystRoleId, userRoleId]) {
      const res = await request(app.getHttpServer())
        .post(`${API}/user-roles`)
        .set(bearer(admin))
        .send({ userId: created.multirol, roleId });
      expect(res.status).toBe(201);
    }
    const list = await request(app.getHttpServer())
      .get(`${API}/user-roles/user/${created.multirol}`)
      .set(bearer(admin));
    expect(list.status).toBe(200);
    expect(list.body.map((r: { role: { rol: string } }) => r.role.rol).sort()).toEqual([
      'ANALYST',
      'USER',
    ]);
  });

  it('un rol se asigna a DOS usuarios', async () => {
    for (const userId of [created.analista1, created.analista2]) {
      const res = await request(app.getHttpServer())
        .post(`${API}/user-roles`)
        .set(bearer(admin))
        .send({ userId, roleId: analystRoleId });
      expect(res.status).toBe(201);
    }
    const count = await dataSource.query(
      `SELECT count(*)::int AS n FROM "${schema}".user_roles WHERE role_id = $1`,
      [analystRoleId],
    );
    expect(count[0].n).toBe(3); // multirol, analista1, analista2
  });

  it('T06: repetir una asignación -> 409 y no se duplica', async () => {
    const res = await request(app.getHttpServer())
      .post(`${API}/user-roles`)
      .set(bearer(admin))
      .send({ userId: created.analista1, roleId: analystRoleId });
    expect(res.status).toBe(409);

    const rows = await dataSource.query(
      `SELECT count(*)::int AS n FROM "${schema}".user_roles WHERE user_id=$1 AND role_id=$2`,
      [created.analista1, analystRoleId],
    );
    expect(rows[0].n).toBe(1);
  });

  it('la base de datos también impide el duplicado (restricción UNIQUE)', async () => {
    await expect(
      dataSource.query(
        `INSERT INTO "${schema}".user_roles (user_id, role_id, version) VALUES ($1,$2,1)`,
        [created.analista1, analystRoleId],
      ),
    ).rejects.toThrow(/UQ_user_roles_user_role|duplicate key/i);
  });

  it('asignar a un usuario o rol inexistente -> 404', async () => {
    const res = await request(app.getHttpServer())
      .post(`${API}/user-roles`)
      .set(bearer(admin))
      .send({ userId: '99999999-9999-4999-8999-999999999999', roleId: analystRoleId });
    expect(res.status).toBe(404);
  });

  it('T04: ni ANALYST ni USER pueden usar las operaciones administrativas (403)', async () => {
    const analyst = await tokenOf('analista1');
    const user = await tokenOf('solouser'); // sin roles asignados todavía
    for (const token of [analyst, user]) {
      for (const [method, path] of [
        ['get', '/users'],
        ['get', '/roles'],
        ['post', '/roles'],
        ['post', '/user-roles'],
        ['patch', `/users/${adminId}`],
      ] as const) {
        const res = await request(app.getHttpServer())
          [method](`${API}${path}`)
          .set(bearer(token))
          .send({});
        expect(res.status, `${method} ${path}`).toBe(403);
      }
    }
  });

  it('un ADMIN lista usuarios y roles con paginación', async () => {
    const users = await request(app.getHttpServer())
      .get(`${API}/users?page=1&limit=2`)
      .set(bearer(admin));
    expect(users.status).toBe(200);
    expect(users.body.data).toHaveLength(2);
    expect(users.body.meta.total).toBeGreaterThanOrEqual(5);
    expect(JSON.stringify(users.body)).not.toMatch(/argon2/i);

    const roles = await request(app.getHttpServer()).get(`${API}/roles`).set(bearer(admin));
    expect(roles.status).toBe(200);
    expect(roles.body.data.map((r: { rol: string }) => r.rol)).toEqual(
      expect.arrayContaining(['ADMIN', 'ANALYST', 'USER']),
    );
  });

  it('crear y actualizar roles', async () => {
    const created = await request(app.getHttpServer())
      .post(`${API}/roles`)
      .set(bearer(admin))
      .send({ rol: 'auditor', descripcion: 'Solo lectura' });
    expect(created.status).toBe(201);
    expect(created.body.rol).toBe('AUDITOR');

    const dup = await request(app.getHttpServer())
      .post(`${API}/roles`)
      .set(bearer(admin))
      .send({ rol: 'AUDITOR' });
    expect(dup.status).toBe(409);

    const patched = await request(app.getHttpServer())
      .patch(`${API}/roles/${created.body.id}`)
      .set(bearer(admin))
      .send({ descripcion: 'Actualizado' });
    expect(patched.status).toBe(200);
    expect(patched.body.descripcion).toBe('Actualizado');
  });
});

describe('endpoint interno /internal/authorization/check', () => {
  let analystToken: string;
  let adminToken: string;
  let userOnlyToken: string;

  beforeAll(async () => {
    adminToken = await tokenOf('admin');
    analystToken = await tokenOf('analista2');

    const admin = adminToken;
    const created = await createUserViaApi(admin, 'soloroluser', 40);
    expect(created.status).toBe(201);
    const assigned = await request(app.getHttpServer())
      .post(`${API}/user-roles`)
      .set(bearer(admin))
      .send({ userId: created.body.id, roleId: userRoleId });
    expect(assigned.status).toBe(201);
    userOnlyToken = await tokenOf('soloroluser');
  });

  it('sin X-Service-Key -> 401', async () => {
    const res = await request(app.getHttpServer())
      .post(INTERNAL)
      .send({ subject_token: analystToken, action: 'steganography.analyze' });
    expect(res.status).toBe(401);
  });

  it('con una clave de servicio incorrecta -> 401', async () => {
    const res = await check(analystToken, 'steganography.analyze', 'x'.repeat(48));
    expect(res.status).toBe(401);
  });

  it('el JWT de un usuario NO sirve para llamar al endpoint interno', async () => {
    const res = await request(app.getHttpServer())
      .post(INTERNAL)
      .set(bearer(adminToken))
      .send({ subject_token: adminToken, action: 'steganography.analyze' });
    expect(res.status).toBe(401);
  });

  it('ANALYST y ADMIN -> allowed=true con los roles vigentes', async () => {
    const analyst = await check(analystToken);
    expect(analyst.status).toBe(200);
    expect(analyst.body).toMatchObject({
      action: 'steganography.analyze',
      allowed: true,
      reason: 'active_role_grants_permission',
      roles: ['ANALYST'],
    });
    expect(analyst.body.subject_id).toMatch(/^[0-9a-f-]{36}$/);

    const admin = await check(adminToken, 'steganography.results.read');
    expect(admin.body.allowed).toBe(true);
  });

  it('USER -> allowed=false', async () => {
    const res = await check(userOnlyToken);
    expect(res.status).toBe(200);
    expect(res.body.allowed).toBe(false);
    expect(res.body.reason).toBe('no_active_role_grants_permission');
  });

  it('acción desconocida o petición con campos de más -> 400', async () => {
    expect((await check(analystToken, 'users.delete_all')).status).toBe(400);

    const extra = await request(app.getHttpServer())
      .post(INTERNAL)
      .set('X-Service-Key', serviceKey)
      .send({ subject_token: analystToken, action: 'steganography.analyze', roles: ['ADMIN'] });
    expect(extra.status).toBe(400);
  });

  it('token manipulado -> 401', async () => {
    const [h, p] = analystToken.split('.');
    const res = await check(`${h}.${p}.firmafalsa`);
    expect(res.status).toBe(401);
  });

  it('la ruta interna no cuelga de /api/v1 y solo acepta POST', async () => {
    const under = await request(app.getHttpServer())
      .post(`${API}${INTERNAL}`)
      .set('X-Service-Key', serviceKey)
      .send({ subject_token: analystToken, action: 'steganography.analyze' });
    expect(under.status).toBe(404);

    const get = await request(app.getHttpServer())
      .get(INTERNAL)
      .set('X-Service-Key', serviceKey);
    expect(get.status).toBe(404);
  });
});

describe('T07 retirar un rol invalida de inmediato el permiso (el JWT sigue vigente)', () => {
  it('antes allowed=true, después de DELETE /user-roles/:id allowed=false', async () => {
    const admin = await tokenOf('admin');

    const created = await createUserViaApi(admin, 'revocable', 50);
    expect(created.status).toBe(201);
    const assignment = await request(app.getHttpServer())
      .post(`${API}/user-roles`)
      .set(bearer(admin))
      .send({ userId: created.body.id, roleId: analystRoleId });
    expect(assignment.status).toBe(201);

    const token = await tokenOf('revocable');
    expect((await check(token)).body.allowed).toBe(true);

    const removed = await request(app.getHttpServer())
      .delete(`${API}/user-roles/${assignment.body.id}`)
      .set(bearer(admin));
    expect(removed.status).toBe(204);

    // el MISMO token, todavía sin vencer
    const after = await check(token);
    expect(after.status).toBe(200);
    expect(after.body.allowed).toBe(false);
    expect(after.body.roles).toEqual([]);

    // y sigue autenticado, pero sin roles
    const profile = await request(app.getHttpServer())
      .get(`${API}/auth/profile`)
      .set(bearer(token));
    expect(profile.status).toBe(200);
    expect(profile.body.roles).toEqual([]);
  });

  it('volver a asignar el rol restablece el permiso con el mismo token', async () => {
    const admin = await tokenOf('admin');
    const user = await dataSource.query(
      `SELECT id FROM "${schema}".users WHERE username = 'revocable'`,
    );
    const token = await tokenOf('revocable');

    expect((await check(token)).body.allowed).toBe(false);
    await request(app.getHttpServer())
      .post(`${API}/user-roles`)
      .set(bearer(admin))
      .send({ userId: user[0].id, roleId: analystRoleId });
    expect((await check(token)).body.allowed).toBe(true);
  });

  it('desactivar el rol (estado=false) también revoca el permiso', async () => {
    const admin = await tokenOf('admin');
    const token = await tokenOf('revocable');
    expect((await check(token)).body.allowed).toBe(true);

    const off = await request(app.getHttpServer())
      .patch(`${API}/roles/${analystRoleId}`)
      .set(bearer(admin))
      .send({ estado: false });
    expect(off.status).toBe(200);
    expect((await check(token)).body.allowed).toBe(false);

    await request(app.getHttpServer())
      .patch(`${API}/roles/${analystRoleId}`)
      .set(bearer(admin))
      .send({ estado: true });
    expect((await check(token)).body.allowed).toBe(true);
  });
});

describe('sesiones y usuarios desactivados', () => {
  it('logout invalida los JWT anteriores (profile y endpoint interno)', async () => {
    const token = await tokenOf('analista1');
    expect((await check(token)).body.allowed).toBe(true);

    const out = await request(app.getHttpServer())
      .post(`${API}/auth/logout`)
      .set(bearer(token));
    expect(out.status).toBe(204);

    const profile = await request(app.getHttpServer())
      .get(`${API}/auth/profile`)
      .set(bearer(token));
    expect(profile.status).toBe(401);
    expect((await check(token)).status).toBe(401);

    // un login nuevo funciona
    expect((await check(await tokenOf('analista1'))).body.allowed).toBe(true);
  });

  it('desactivar un usuario revoca su acceso con el mismo token', async () => {
    const admin = await tokenOf('admin');
    const token = await tokenOf('analista2');
    expect((await check(token)).body.allowed).toBe(true);

    const row = await dataSource.query(
      `SELECT id FROM "${schema}".users WHERE username = 'analista2'`,
    );
    const off = await request(app.getHttpServer())
      .patch(`${API}/users/${row[0].id}`)
      .set(bearer(admin))
      .send({ estado: false });
    expect(off.status).toBe(200);

    expect((await check(token)).status).toBe(401);
    expect((await login('analista2')).status).toBe(401);
  });
});

describe('T12 salud, cabeceras y OpenAPI', () => {
  it('health es público', async () => {
    const res = await request(app.getHttpServer()).get(`${API}/health`);
    expect(res.status).toBe(200);
    expect(res.body.service).toBe('auth-service');
  });

  it('las respuestas llevan X-Request-Id y cabeceras de seguridad', async () => {
    const res = await request(app.getHttpServer()).get(`${API}/health`);
    expect(res.headers['x-request-id']).toBeTruthy();
    expect(res.headers['x-content-type-options']).toBe('nosniff');
  });

  it('el OpenAPI documenta login, internal y user-roles', async () => {
    const res = await request(app.getHttpServer()).get('/docs-json');
    expect(res.status).toBe(200);
    const paths = Object.keys(res.body.paths);
    expect(paths).toEqual(
      expect.arrayContaining([
        '/api/v1/auth/login',
        '/api/v1/auth/profile',
        '/api/v1/auth/logout',
        '/api/v1/user-roles/{id}',
        '/internal/authorization/check',
      ]),
    );
  });
});
