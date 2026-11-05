import {
  ClassSerializerInterceptor,
  RequestMethod,
  ValidationPipe,
  VersioningType,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Reflector } from '@nestjs/core';
import { NestExpressApplication } from '@nestjs/platform-express';
import { DocumentBuilder, SwaggerModule } from '@nestjs/swagger';
import { AllExceptionsFilter } from './common/filters/all-exceptions/all-exceptions.filter.js';

/*
 * Configuración común de la aplicación.
 * La usan main.ts y las pruebas e2e, para probar lo mismo que se despliega.
 */
export function configureApp(app: NestExpressApplication): void {
  const config = app.get(ConfigService);
  const nodeEnv = config.get<string>('NODE_ENV');

  /*
   * Encabezados HTTP de seguridad.
   */
  app.useSecurityHeaders();

  /*
   * Solamente confiar en un proxy
   * expresamente configurado.
   */
  const trustProxy = config.get<string>('TRUST_PROXY');

  if (trustProxy) {
    app.set('trust proxy', trustProxy);
  }

  /*
   * CORS restrictivo.
   */
  const origins = config
    .getOrThrow<string>('CORS_ORIGINS')
    .split(',')
    .map((origin) => origin.trim());

  app.enableCors({
    origin: origins,
    methods: ['GET', 'POST', 'PATCH', 'DELETE'],
    allowedHeaders: ['Content-Type', 'Accept', 'Authorization', 'X-Request-Id'],
    credentials: false,
    maxAge: 86400,
  });

  /*
   * Rechazar propiedades no declaradas.
   */
  app.useGlobalPipes(
    new ValidationPipe({
      whitelist: true,
      forbidNonWhitelisted: true,
      forbidUnknownValues: true,
      transform: true,
      validationError: {
        target: false,
        value: false,
      },
      disableErrorMessages: nodeEnv === 'production',
    }),
  );

  /*
   * Defensa adicional para campos
   * @Exclude().
   */
  app.useGlobalInterceptors(new ClassSerializerInterceptor(app.get(Reflector)));
  app.useGlobalFilters(new AllExceptionsFilter());

  /*
   * API pública:      /api/v1/...
   * Endpoint interno: /internal/authorization/check (sin /api ni versión)
   */
  app.setGlobalPrefix('api', {
    exclude: [
      {
        path: 'internal/authorization/check',
        method: RequestMethod.POST,
      },
    ],
  });

  app.enableVersioning({
    type: VersioningType.URI,

    defaultVersion: '1',
  });
}

/*
 * OpenAPI. Solo fuera de producción.
 */
export function setupSwagger(app: NestExpressApplication) {
  const swaggerConfig = new DocumentBuilder()
    .setTitle('AUTH Service')
    .setDescription(
      'Autenticación (JWT RS256) y autorización (RBAC) de KunturChat',
    )
    .setVersion('1.0')
    .addBearerAuth()
    .build();

  const document = SwaggerModule.createDocument(app, swaggerConfig);
  SwaggerModule.setup('docs', app, document);

  return document;
}
