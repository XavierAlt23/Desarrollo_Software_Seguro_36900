import {
  Body,
  Controller,
  Get,
  HttpCode,
  HttpStatus,
  Post,
} from '@nestjs/common';

import {
  ApiBearerAuth,
  ApiOkResponse,
  ApiOperation,
  ApiTags,
  ApiTooManyRequestsResponse,
  ApiUnauthorizedResponse,
} from '@nestjs/swagger';
import { Throttle } from '@nestjs/throttler';
import { AuthService } from './auth.service.js';
import { Public } from './decorators/public/public.decorator.js';
import { LoginDto } from './dto/login.dto/login.dto.js';
import { CurrentUser } from './decorators/current-user/current-user.decorator.js';
import type { AuthenticatedUser } from './interfaces/authenticated-user/authenticated-user.interface.js';

@ApiTags('Auth')
@Controller('auth')
export class AuthController {
  constructor(private readonly authService: AuthService) {}

  /*
   * Ruta pública.
   */
  @ApiOperation({
    summary: 'Inicia sesión y entrega un JWT (RS256)',
    description:
      'Respuesta: { accessToken, tokenType, expiresIn, user }. El token no contiene roles.',
  })
  @ApiOkResponse({ description: 'Autenticado' })
  @ApiUnauthorizedResponse({ description: 'Credenciales inválidas' })
  @ApiTooManyRequestsResponse({ description: 'Más de 5 intentos por minuto' })
  @Public()
  @Post('login')
  @HttpCode(HttpStatus.OK)
  @Throttle({
    default: {
      limit: 5,
      ttl: 60_000,
    },
  })
  login(
    @Body()
    dto: LoginDto,
  ) {
    return this.authService.login(dto);
  }

  /*
   * Requiere JWT.
   *
   * No requiere rol particular.
   */
  @ApiBearerAuth()
  @ApiOperation({
    summary: 'Perfil del usuario autenticado con sus roles vigentes',
  })
  @ApiUnauthorizedResponse({ description: 'Token ausente, inválido o revocado' })
  @Get(['profile', 'me'])
  profile(
    @CurrentUser()
    user: AuthenticatedUser,
  ) {
    return user;
  }

  @ApiBearerAuth()
  @ApiOperation({
    summary: 'Cierra la sesión e invalida todos los JWT anteriores del usuario',
  })
  @Post('logout')
  @HttpCode(HttpStatus.NO_CONTENT)
  async logout(
    @CurrentUser()
    user: AuthenticatedUser,
  ): Promise<void> {
    await this.authService.logout(user.userId);
  }
}
