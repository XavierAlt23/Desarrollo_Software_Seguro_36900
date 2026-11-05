import { Injectable, UnauthorizedException } from '@nestjs/common';

import { ConfigService } from '@nestjs/config';

import { PassportStrategy } from '@nestjs/passport';

import { ExtractJwt, Strategy } from 'passport-jwt';
import { JwtPayload } from '../../interfaces/jwt-payload/jwt-payload.interface.js';
import { AuthenticatedUser } from '../../interfaces/authenticated-user/authenticated-user.interface.js';
import { UsersService } from '../../../users/users.service.js';
import { readPemKey } from '../../../config/keys.js';
import { activeRoleNames } from '../../utils/active-roles.js';

@Injectable()
export class JwtStrategy extends PassportStrategy(Strategy, 'jwt') {
  constructor(
    configService: ConfigService,

    private readonly usersService: UsersService,
  ) {
    super({
      /*
       * Authorization:
       * Bearer eyJ...
       */
      jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(),

      ignoreExpiration: false,

      /*
       * Verificación con la clave PÚBLICA. Aunque alguien enviara un
       * token HS256 firmado con la clave pública como "secreto",
       * `algorithms` lo rechaza.
       */
      secretOrKey: readPemKey(
        configService.getOrThrow<string>('JWT_PUBLIC_KEY_PATH'),
        'public',
      ),

      issuer: configService.getOrThrow<string>('JWT_ISSUER'),

      audience: configService.getOrThrow<string>('JWT_AUDIENCE'),

      algorithms: ['RS256'],
    });
  }

  async validate(payload: JwtPayload): Promise<AuthenticatedUser> {
    /*
     * Solamente aceptamos
     * access tokens.
     */
    if (payload.typ !== 'access') {
      throw new UnauthorizedException('Token inválido');
    }

    /*
     * Consultamos PostgreSQL.
     *
     * Aquí obtenemos:
     *
     * users
     *   ↓
     * user_roles
     *   ↓
     * roles
     */
    const user = await this.usersService.findActiveWithRoles(payload.sub);

    if (!user) {
      throw new UnauthorizedException('Usuario no autorizado');
    }

    /*
     * Verificación de cierre de sesión.
     *
     * JWT viejo:
     * tokenVersion = 0
     *
     * PostgreSQL después del logout:
     * tokenVersion = 1
     */
    if (payload.tokenVersion !== user.tokenVersion) {
      throw new UnauthorizedException('La sesión ha expirado');
    }

    /*
     * Los roles NO salen del JWT.
     *
     * Salen de:
     *
     * user_roles
     *     ↓
     * roles
     */
    return {
      userId: user.id,

      username: user.username,

      email: user.email,

      roles: activeRoleNames(user),
    };
  }
}
