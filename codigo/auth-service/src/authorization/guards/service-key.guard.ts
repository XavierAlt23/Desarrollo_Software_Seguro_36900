import {
  CanActivate,
  ExecutionContext,
  Injectable,
  Logger,
  UnauthorizedException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { createHash, timingSafeEqual } from 'node:crypto';

export const SERVICE_KEY_HEADER = 'x-service-key';

type PeerSocket = {
  encrypted?: boolean;
  authorized?: boolean;
  localPort?: number;
  getPeerCertificate?: () => { subject?: { CN?: string } } | null;
};

type InternalRequest = {
  headers: Record<string, string | string[] | undefined>;
  ip?: string;
  socket?: PeerSocket;
};

/*
 * Autenticación entre servicios en DOS capas:
 *
 *  1. Canal (si INTERNAL_TLS_PORT está definido): la petición debe llegar
 *     por el listener HTTPS interno, con TLS y un certificado de cliente
 *     válido (firmado por la CA interna) cuyo CN sea el del servicio.
 *     Por el puerto público HTTP este endpoint no responde.
 *  2. Aplicación: X-Service-Key. Se compara el SHA-256 de ambas claves en
 *     tiempo constante (sin filtrar longitud ni contenido).
 */
@Injectable()
export class ServiceKeyGuard implements CanActivate {
  private readonly logger = new Logger(ServiceKeyGuard.name);

  constructor(private readonly config: ConfigService) {}

  canActivate(context: ExecutionContext): boolean {
    const request = context.switchToHttp().getRequest<InternalRequest>();

    this.assertSecureChannel(request);
    this.assertServiceKey(request);

    return true;
  }

  private assertSecureChannel(request: InternalRequest): void {
    const tlsPort = this.config.get<number>('INTERNAL_TLS_PORT');

    if (!tlsPort) {
      return;
    }

    const socket = request.socket;
    const expectedCn = this.config.get<string>('INTERNAL_TLS_CLIENT_CN');
    const peerCn = socket?.getPeerCertificate?.()?.subject?.CN;

    const secure =
      socket?.encrypted === true &&
      socket.authorized === true &&
      Number(socket.localPort) === Number(tlsPort) &&
      !!expectedCn &&
      peerCn === expectedCn;

    if (!secure) {
      this.logger.warn(
        `event=service_auth_failed reason=insecure_channel ip=${request.ip}`,
      );
      throw new UnauthorizedException('Servicio no autenticado');
    }
  }

  private assertServiceKey(request: InternalRequest): void {
    const received = request.headers[SERVICE_KEY_HEADER];
    const expected = this.config.get<string>('SERVICE_API_KEY_STEGO');

    if (typeof received !== 'string' || !expected) {
      this.logger.warn(`event=service_auth_failed reason=missing ip=${request.ip}`);
      throw new UnauthorizedException('Servicio no autenticado');
    }

    const a = createHash('sha256').update(received).digest();
    const b = createHash('sha256').update(expected).digest();

    if (!timingSafeEqual(a, b)) {
      this.logger.warn(`event=service_auth_failed reason=invalid ip=${request.ip}`);
      throw new UnauthorizedException('Servicio no autenticado');
    }
  }
}
