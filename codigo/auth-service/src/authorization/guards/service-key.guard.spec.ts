import { UnauthorizedException } from '@nestjs/common';
import { ServiceKeyGuard } from './service-key.guard.js';

const KEY = 'k'.repeat(48);
const TLS_PORT = 3443;

type Socket = {
  encrypted?: boolean;
  authorized?: boolean;
  localPort?: number;
  getPeerCertificate?: () => { subject?: { CN?: string } };
};

function contextWith(headers: Record<string, unknown>, socket?: Socket) {
  return {
    switchToHttp: () => ({
      getRequest: () => ({ headers, ip: '10.0.0.5', socket }),
    }),
  } as never;
}

function guard(settings: Record<string, unknown> = {}) {
  const values: Record<string, unknown> = {
    SERVICE_API_KEY_STEGO: KEY,
    INTERNAL_TLS_CLIENT_CN: 'stego-service',
    ...settings,
  };
  return new ServiceKeyGuard({ get: (k: string) => values[k] } as never);
}

const validSocket = (overrides: Socket = {}): Socket => ({
  encrypted: true,
  authorized: true,
  localPort: TLS_PORT,
  getPeerCertificate: () => ({ subject: { CN: 'stego-service' } }),
  ...overrides,
});

describe('ServiceKeyGuard – clave de servicio', () => {
  it('acepta la clave correcta', () => {
    expect(guard().canActivate(contextWith({ 'x-service-key': KEY }))).toBe(true);
  });

  it('rechaza si falta la cabecera', () => {
    expect(() => guard().canActivate(contextWith({}))).toThrow(UnauthorizedException);
  });

  it('rechaza una clave distinta de igual longitud', () => {
    expect(() =>
      guard().canActivate(contextWith({ 'x-service-key': 'x'.repeat(48) })),
    ).toThrow(UnauthorizedException);
  });

  it('rechaza una clave de otra longitud', () => {
    expect(() =>
      guard().canActivate(contextWith({ 'x-service-key': 'corta' })),
    ).toThrow(UnauthorizedException);
  });

  it('rechaza la cabecera repetida (arreglo)', () => {
    expect(() =>
      guard().canActivate(contextWith({ 'x-service-key': [KEY, KEY] })),
    ).toThrow(UnauthorizedException);
  });

  it('rechaza todo si el servidor no tiene clave configurada', () => {
    expect(() =>
      guard({ SERVICE_API_KEY_STEGO: undefined }).canActivate(
        contextWith({ 'x-service-key': '' }),
      ),
    ).toThrow(UnauthorizedException);
  });
});

describe('ServiceKeyGuard – canal TLS con certificado de cliente (mTLS)', () => {
  const tls = { INTERNAL_TLS_PORT: TLS_PORT };
  const headers = { 'x-service-key': KEY };

  it('acepta clave + canal TLS autenticado con el CN esperado', () => {
    expect(guard(tls).canActivate(contextWith(headers, validSocket()))).toBe(true);
  });

  it('rechaza la clave correcta si llega por el puerto HTTP sin TLS', () => {
    expect(() =>
      guard(tls).canActivate(
        contextWith(headers, { encrypted: false, localPort: 3001 }),
      ),
    ).toThrow(UnauthorizedException);
  });

  it('rechaza la clave correcta si no hay socket', () => {
    expect(() => guard(tls).canActivate(contextWith(headers))).toThrow(
      UnauthorizedException,
    );
  });

  it('rechaza un certificado de cliente no autorizado por la CA', () => {
    expect(() =>
      guard(tls).canActivate(
        contextWith(headers, validSocket({ authorized: false })),
      ),
    ).toThrow(UnauthorizedException);
  });

  it('rechaza un certificado válido pero de otro servicio (CN distinto)', () => {
    expect(() =>
      guard(tls).canActivate(
        contextWith(
          headers,
          validSocket({
            getPeerCertificate: () => ({ subject: { CN: 'otro-servicio' } }),
          }),
        ),
      ),
    ).toThrow(UnauthorizedException);
  });

  it('rechaza si llega por otro puerto TLS distinto del interno', () => {
    expect(() =>
      guard(tls).canActivate(
        contextWith(headers, validSocket({ localPort: 8443 })),
      ),
    ).toThrow(UnauthorizedException);
  });

  it('con el canal correcto pero sin clave de servicio, igual rechaza', () => {
    expect(() =>
      guard(tls).canActivate(contextWith({}, validSocket())),
    ).toThrow(UnauthorizedException);
  });
});
