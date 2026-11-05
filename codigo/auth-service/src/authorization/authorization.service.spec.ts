import { UnauthorizedException } from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import { createHmac, generateKeyPairSync } from 'node:crypto';
import { AuthorizationService } from './authorization.service.js';

const ISSUER = 'auth-service';
const AUDIENCE = 'kuntur-chat-api';
const USER_ID = '11111111-1111-4111-8111-111111111111';

function rsaPair() {
  return generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}

const mainPair = rsaPair();
const otherPair = rsaPair();

const jwt = new JwtService({
  privateKey: mainPair.privateKey,
  publicKey: mainPair.publicKey,
  signOptions: {
    algorithm: 'RS256',
    expiresIn: 900,
    issuer: ISSUER,
    audience: AUDIENCE,
  },
  verifyOptions: { algorithms: ['RS256'], issuer: ISSUER, audience: AUDIENCE },
});

const config = {
  getOrThrow: (key: string) =>
    ({ JWT_ISSUER: ISSUER, JWT_AUDIENCE: AUDIENCE })[key],
};

type Assignment = { estado: boolean; role: { rol: string; estado: boolean } };

function userWith(assignments: Assignment[], tokenVersion = 0) {
  return { id: USER_ID, tokenVersion, userRoles: assignments };
}

const role = (rol: string, estado = true, assigned = true): Assignment => ({
  estado: assigned,
  role: { rol, estado },
});

function build(user: unknown) {
  const users = { findActiveWithRoles: vi.fn().mockResolvedValue(user) };
  const service = new AuthorizationService(jwt, users as never, config as never);
  return { service, users };
}

const accessToken = (extra: Record<string, unknown> = {}) =>
  jwt.signAsync({
    sub: USER_ID,
    username: 'tester',
    tokenVersion: 0,
    typ: 'access',
    ...extra,
  });

const dto = (token: string, action = 'steganography.analyze') => ({
  subject_token: token,
  action,
  resource_id: null,
});

const b64url = (value: object | Buffer) =>
  Buffer.from(value instanceof Buffer ? value : JSON.stringify(value)).toString(
    'base64url',
  );

describe('AuthorizationService.check', () => {
  describe('decisión según los roles vigentes en la base de datos', () => {
    it('ANALYST puede analizar', async () => {
      const { service } = build(userWith([role('ANALYST')]));
      const result = await service.check(dto(await accessToken()));

      expect(result).toMatchObject({
        subject_id: USER_ID,
        action: 'steganography.analyze',
        allowed: true,
        reason: 'active_role_grants_permission',
        roles: ['ANALYST'],
      });
    });

    it('ADMIN puede consultar resultados', async () => {
      const { service } = build(userWith([role('ADMIN')]));
      const result = await service.check(
        dto(await accessToken(), 'steganography.results.read'),
      );
      expect(result.allowed).toBe(true);
    });

    it('USER no puede analizar (403 lógico: allowed=false)', async () => {
      const { service } = build(userWith([role('USER')]));
      const result = await service.check(dto(await accessToken()));

      expect(result.allowed).toBe(false);
      expect(result.reason).toBe('no_active_role_grants_permission');
    });

    it('un usuario con dos roles obtiene el permiso del que lo concede', async () => {
      const { service } = build(userWith([role('USER'), role('ANALYST')]));
      const result = await service.check(dto(await accessToken()));

      expect(result.allowed).toBe(true);
      expect(result.roles.sort()).toEqual(['ANALYST', 'USER']);
    });

    it('sin asignaciones (rol retirado) se deniega aunque el JWT siga vigente', async () => {
      const token = await accessToken();

      const before = build(userWith([role('ANALYST')]));
      expect((await before.service.check(dto(token))).allowed).toBe(true);

      // mismo JWT, el rol ya fue retirado en la base de datos
      const after = build(userWith([]));
      expect((await after.service.check(dto(token))).allowed).toBe(false);
    });

    it('una asignación desactivada no cuenta', async () => {
      const { service } = build(userWith([role('ANALYST', true, false)]));
      expect((await service.check(dto(await accessToken()))).allowed).toBe(false);
    });

    it('un rol desactivado no cuenta', async () => {
      const { service } = build(userWith([role('ANALYST', false, true)]));
      expect((await service.check(dto(await accessToken()))).allowed).toBe(false);
    });

    it('los roles incluidos en el JWT se ignoran', async () => {
      const { service } = build(userWith([role('USER')]));
      const token = await accessToken({ roles: ['ADMIN'], role: 'ADMIN' });

      const result = await service.check(dto(token));
      expect(result.allowed).toBe(false);
      expect(result.roles).toEqual(['USER']);
    });

    it('una acción fuera de la matriz se deniega', async () => {
      const { service } = build(userWith([role('ADMIN')]));
      const result = await service.check(dto(await accessToken(), 'users.delete_all'));
      expect(result.allowed).toBe(false);
    });

    it('consulta a la base de datos en cada decisión', async () => {
      const { service, users } = build(userWith([role('ANALYST')]));
      const token = await accessToken();
      await service.check(dto(token));
      await service.check(dto(token));
      expect(users.findActiveWithRoles).toHaveBeenCalledTimes(2);
    });
  });

  describe('token inválido -> 401', () => {
    const expectRejected = async (token: string, user: unknown = userWith([role('ADMIN')])) => {
      const { service } = build(user);
      await expect(service.check(dto(token))).rejects.toBeInstanceOf(
        UnauthorizedException,
      );
    };

    it('basura', async () => expectRejected('esto-no-es-un-jwt-valido-para-nada'));

    it('firmado con otra clave RSA', async () => {
      const forged = await new JwtService({}).signAsync(
        { sub: USER_ID, tokenVersion: 0, typ: 'access' },
        {
          privateKey: otherPair.privateKey,
          algorithm: 'RS256',
          expiresIn: 900,
          issuer: ISSUER,
          audience: AUDIENCE,
        },
      );
      await expectRejected(forged);
    });

    it('vencido', async () => {
      const expired = await new JwtService({}).signAsync(
        { sub: USER_ID, tokenVersion: 0, typ: 'access', exp: Math.floor(Date.now() / 1000) - 60 },
        { privateKey: mainPair.privateKey, algorithm: 'RS256', issuer: ISSUER, audience: AUDIENCE },
      );
      await expectRejected(expired);
    });

    it('emisor incorrecto', async () => {
      const token = await new JwtService({}).signAsync(
        { sub: USER_ID, tokenVersion: 0, typ: 'access' },
        { privateKey: mainPair.privateKey, algorithm: 'RS256', expiresIn: 900, issuer: 'otro', audience: AUDIENCE },
      );
      await expectRejected(token);
    });

    it('audiencia incorrecta', async () => {
      const token = await new JwtService({}).signAsync(
        { sub: USER_ID, tokenVersion: 0, typ: 'access' },
        { privateKey: mainPair.privateKey, algorithm: 'RS256', expiresIn: 900, issuer: ISSUER, audience: 'otra' },
      );
      await expectRejected(token);
    });

    it('ataque de confusión de algoritmo: HS256 firmado con la clave pública', async () => {
      const header = b64url({ alg: 'HS256', typ: 'JWT' });
      const body = b64url({
        sub: USER_ID,
        tokenVersion: 0,
        typ: 'access',
        iss: ISSUER,
        aud: AUDIENCE,
        exp: Math.floor(Date.now() / 1000) + 900,
      });
      const signature = createHmac('sha256', mainPair.publicKey)
        .update(`${header}.${body}`)
        .digest('base64url');

      await expectRejected(`${header}.${body}.${signature}`);
    });

    it('alg "none" sin firma', async () => {
      const header = b64url({ alg: 'none', typ: 'JWT' });
      const body = b64url({
        sub: USER_ID,
        tokenVersion: 0,
        typ: 'access',
        iss: ISSUER,
        aud: AUDIENCE,
        exp: Math.floor(Date.now() / 1000) + 900,
      });
      await expectRejected(`${header}.${body}.`);
    });

    it('manipulado después de firmar (se cambia el sub)', async () => {
      const token = await accessToken();
      const [h, , s] = token.split('.');
      const evil = b64url({
        sub: '99999999-9999-4999-8999-999999999999',
        tokenVersion: 0,
        typ: 'access',
        iss: ISSUER,
        aud: AUDIENCE,
        exp: Math.floor(Date.now() / 1000) + 900,
      });
      await expectRejected(`${h}.${evil}.${s}`);
    });

    it('typ distinto de "access"', async () => {
      await expectRejected(await accessToken({ typ: 'refresh' }));
    });
  });

  describe('sesión revocada o usuario no vigente -> 401', () => {
    it('usuario inexistente, desactivado o eliminado', async () => {
      const { service } = build(null);
      await expect(service.check(dto(await accessToken()))).rejects.toBeInstanceOf(
        UnauthorizedException,
      );
    });

    it('tokenVersion distinto (cerró sesión)', async () => {
      const { service } = build(userWith([role('ADMIN')], 1));
      await expect(service.check(dto(await accessToken()))).rejects.toBeInstanceOf(
        UnauthorizedException,
      );
    });
  });
});
