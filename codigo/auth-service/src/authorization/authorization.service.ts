import { Injectable, Logger, UnauthorizedException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import type { JwtPayload } from '../auth/interfaces/jwt-payload/jwt-payload.interface.js';
import { activeRoleNames } from '../auth/utils/active-roles.js';
import { UsersService } from '../users/users.service.js';
import {
  ACTION_POLICY,
  type AuthorizationAction,
} from './authorization.policy.js';
import type {
  AuthorizationCheckDto,
  AuthorizationDecisionDto,
} from './dto/authorization-check.dto.js';

const GENERIC_INVALID = 'Token inválido o sesión expirada';

@Injectable()
export class AuthorizationService {
  private readonly logger = new Logger(AuthorizationService.name);

  constructor(
    private readonly jwtService: JwtService,
    private readonly usersService: UsersService,
    private readonly config: ConfigService,
  ) {}

  /*
   * Decisión de autorización VIGENTE.
   *
   * 1. Verifica firma (RS256), emisor, audiencia y vigencia del JWT.
   * 2. Verifica que sea un access token y que su tokenVersion siga
   *    vigente (logout invalida los anteriores).
   * 3. Consulta en PostgreSQL el usuario y sus roles de AHORA. El token
   *    no concede nada: retirar un rol surte efecto de inmediato.
   * 4. Aplica la matriz acción -> roles. Todo lo desconocido se deniega.
   */
  async check(
    dto: AuthorizationCheckDto,
    requestId?: string,
  ): Promise<AuthorizationDecisionDto> {
    const payload = await this.verifyToken(dto.subject_token);

    const user = await this.usersService.findActiveWithRoles(payload.sub);

    if (!user || payload.tokenVersion !== user.tokenVersion) {
      this.logger.warn(
        `event=authz_check outcome=invalid_subject action=${dto.action} requestId=${requestId ?? '-'}`,
      );
      throw new UnauthorizedException(GENERIC_INVALID);
    }

    const roles = activeRoleNames(user);
    const grantingRoles: readonly string[] =
      ACTION_POLICY[dto.action as AuthorizationAction] ?? [];

    const allowed = roles.some((role) =>
      grantingRoles.some((granted) => granted === role.toUpperCase()),
    );

    // Nunca se registra el token: solo identificadores y resultado.
    this.logger.log(
      `event=authz_check subject=${user.id} action=${dto.action} ` +
        `resource=${dto.resource_id ?? '-'} allowed=${allowed} ` +
        `requestId=${requestId ?? '-'}`,
    );

    return {
      subject_id: user.id,
      action: dto.action,
      allowed,
      reason: allowed
        ? 'active_role_grants_permission'
        : 'no_active_role_grants_permission',
      roles,
    };
  }

  private async verifyToken(token: string): Promise<JwtPayload> {
    let payload: JwtPayload;

    try {
      payload = await this.jwtService.verifyAsync<JwtPayload>(token, {
        algorithms: ['RS256'],
        issuer: this.config.getOrThrow<string>('JWT_ISSUER'),
        audience: this.config.getOrThrow<string>('JWT_AUDIENCE'),
      });
    } catch {
      this.logger.warn('event=authz_check outcome=invalid_token');
      throw new UnauthorizedException(GENERIC_INVALID);
    }

    if (payload.typ !== 'access' || typeof payload.sub !== 'string') {
      throw new UnauthorizedException(GENERIC_INVALID);
    }

    return payload;
  }
}
