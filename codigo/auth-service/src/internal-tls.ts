import { Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { NestExpressApplication } from '@nestjs/platform-express';
import { readFileSync } from 'node:fs';
import { createServer, type Server } from 'node:https';

/*
 * Listener HTTPS interno (TLS 1.3 + mTLS) para otros microservicios.
 *
 * - Exige certificado de cliente firmado por la CA interna
 *   (rejectUnauthorized: un cliente sin certificado válido ni siquiera
 *   completa el handshake).
 * - Reutiliza la misma aplicación Express: el endpoint interno solo
 *   acepta peticiones que lleguen por este puerto (ver ServiceKeyGuard).
 * - No se publica fuera de la red interna de contenedores.
 */
export async function startInternalTlsServer(
  app: NestExpressApplication,
  config: ConfigService,
): Promise<Server | null> {
  const port = config.get<number>('INTERNAL_TLS_PORT');

  if (!port) {
    return null;
  }

  const certPath = config.get<string>('INTERNAL_TLS_CERT_PATH');
  const keyPath = config.get<string>('INTERNAL_TLS_KEY_PATH');
  const caPath = config.get<string>('INTERNAL_TLS_CA_PATH');

  if (!certPath || !keyPath || !caPath) {
    throw new Error(
      'INTERNAL_TLS_PORT requiere INTERNAL_TLS_CERT_PATH, INTERNAL_TLS_KEY_PATH e INTERNAL_TLS_CA_PATH',
    );
  }

  const server = createServer(
    {
      cert: readFileSync(certPath),
      key: readFileSync(keyPath),
      ca: readFileSync(caPath),
      requestCert: true,
      rejectUnauthorized: true,
      minVersion: 'TLSv1.3',
    },
    app.getHttpAdapter().getInstance(),
  );

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, resolve);
  });

  new Logger('InternalTLS').log(
    `Canal interno HTTPS (TLS 1.3 + mTLS) escuchando en el puerto ${port}`,
  );

  app.getHttpServer().once('close', () => server.close());

  return server;
}
