import { Module } from '@nestjs/common';
import { AuthModule } from '../auth/auth.module.js';
import { UsersModule } from '../users/users.module.js';
import { AuthorizationController } from './authorization.controller.js';
import { AuthorizationService } from './authorization.service.js';
import { ServiceKeyGuard } from './guards/service-key.guard.js';

@Module({
  imports: [AuthModule, UsersModule],
  controllers: [AuthorizationController],
  providers: [AuthorizationService, ServiceKeyGuard],
})
export class AuthorizationModule {}
