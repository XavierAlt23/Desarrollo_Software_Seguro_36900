import { Module } from '@nestjs/common';
import { ConfigModule, ConfigService } from '@nestjs/config';
import { JwtModule } from '@nestjs/jwt';
import { PassportModule } from '@nestjs/passport';
import { readPemKey } from '../config/keys.js';
import { UsersModule } from '../users/users.module.js';
import { AuthController } from './auth.controller.js';
import { AuthService } from './auth.service.js';
import { JwtStrategy } from './strategies/jwt.strategy/jwt.strategy.js';

@Module({
  imports: [
    ConfigModule,
    UsersModule,
    PassportModule.register({
      defaultStrategy: 'jwt',
      session: false,
    }),

    JwtModule.registerAsync({
      imports: [ConfigModule],
      inject: [ConfigService],
      useFactory: (config: ConfigService) => {
        const issuer = config.getOrThrow<string>('JWT_ISSUER');
        const audience = config.getOrThrow<string>('JWT_AUDIENCE');

        return {
          /*
           * Firma asimétrica: la clave privada solo vive en AUTH.
           */
          privateKey: readPemKey(
            config.getOrThrow<string>('JWT_PRIVATE_KEY_PATH'),
            'private',
          ),
          publicKey: readPemKey(
            config.getOrThrow<string>('JWT_PUBLIC_KEY_PATH'),
            'public',
          ),

          signOptions: {
            algorithm: 'RS256' as const,
            expiresIn: config.get<number>('JWT_EXPIRES_IN_SECONDS') ?? 900,
            issuer,
            audience,
          },

          verifyOptions: {
            algorithms: ['RS256' as const],
            issuer,
            audience,
          },
        };
      },
    }),
  ],

  controllers: [AuthController],
  providers: [AuthService, JwtStrategy],
  exports: [AuthService, JwtModule],
})
export class AuthModule {}
