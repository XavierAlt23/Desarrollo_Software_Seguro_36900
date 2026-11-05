import { ConfigService } from '@nestjs/config';
import { NestFactory } from '@nestjs/core';
import { NestExpressApplication } from '@nestjs/platform-express';
import { AppModule } from './app.module.js';
import { configureApp, setupSwagger } from './app.setup.js';
import { startInternalTlsServer } from './internal-tls.js';

async function bootstrap() {
  const app = await NestFactory.create<NestExpressApplication>(AppModule);
  const config = app.get(ConfigService);
  const nodeEnv = config.get<string>('NODE_ENV');

  configureApp(app);

  /*
   * Swagger solo en desarrollo.
   */
  if (nodeEnv !== 'production') {
    setupSwagger(app);
  }

  app.enableShutdownHooks();
  const port = config.get<number>('PORT') ?? 3001;
  await app.listen(port);
  const internalTls = await startInternalTlsServer(app, config);
  console.log(`AUTH Service: http://localhost:${port}/api/v1`);
  console.log(
    internalTls
      ? `Internal:     POST https://auth:${config.get<number>('INTERNAL_TLS_PORT')}/internal/authorization/check (TLS 1.3 + mTLS)`
      : `Internal:     POST http://localhost:${port}/internal/authorization/check (sin TLS: solo desarrollo)`,
  );
  if (nodeEnv !== 'production') {
    console.log(`Swagger: http://localhost:${port}/docs`);
    console.log(`Login: http://localhost:${port}/api/v1/auth/login`);
    console.log(`Health: http://localhost:${port}/api/v1/health`);
  }
}

await bootstrap();
