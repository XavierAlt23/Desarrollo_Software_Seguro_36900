import {
  Body,
  Controller,
  Headers,
  HttpCode,
  HttpStatus,
  Post,
  UseGuards,
  VERSION_NEUTRAL,
} from '@nestjs/common';
import {
  ApiHeader,
  ApiOkResponse,
  ApiOperation,
  ApiTags,
  ApiUnauthorizedResponse,
} from '@nestjs/swagger';
import { Throttle } from '@nestjs/throttler';
import { Public } from '../auth/decorators/public/public.decorator.js';
import { AuthorizationService } from './authorization.service.js';
import {
  AuthorizationCheckDto,
  AuthorizationDecisionDto,
} from './dto/authorization-check.dto.js';
import {
  SERVICE_KEY_HEADER,
  ServiceKeyGuard,
} from './guards/service-key.guard.js';

/*
 * Endpoint INTERNO para otros microservicios (STEGO).
 *
 * - Sin prefijo /api ni versión: /internal/authorization/check
 * - No usa JWT de usuario (@Public): se autentica el SERVICIO con
 *   X-Service-Key y se valida el JWT del usuario que viaja en el cuerpo.
 * - Debe publicarse solo en la red interna; nunca en el proxy público.
 */
@ApiTags('Internal')
@Controller({
  path: 'internal/authorization',
  version: VERSION_NEUTRAL,
})
export class AuthorizationController {
  constructor(private readonly authorizationService: AuthorizationService) {}

  @Public()
  @UseGuards(ServiceKeyGuard)
  @Post('check')
  @HttpCode(HttpStatus.OK)
  // STEGO consulta una vez por operación; el límite global (100/min)
  // lo ahogaría. Los intentos fallidos siguen limitados por la clave.
  @Throttle({ default: { limit: 1000, ttl: 60_000 } })
  @ApiOperation({
    summary: 'Decisión de autorización vigente (solo servicios internos)',
  })
  @ApiHeader({ name: SERVICE_KEY_HEADER, required: true })
  @ApiOkResponse({ type: AuthorizationDecisionDto })
  @ApiUnauthorizedResponse({
    description: 'Servicio no autenticado, o JWT inválido, vencido o revocado',
  })
  check(
    @Body() dto: AuthorizationCheckDto,
    @Headers('x-request-id') requestId?: string,
  ): Promise<AuthorizationDecisionDto> {
    return this.authorizationService.check(dto, requestId);
  }
}
