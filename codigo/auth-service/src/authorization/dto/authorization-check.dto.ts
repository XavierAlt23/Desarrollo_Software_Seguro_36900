import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import {
  IsIn,
  IsOptional,
  IsString,
  Matches,
  MaxLength,
  MinLength,
} from 'class-validator';
import { KNOWN_ACTIONS } from '../authorization.policy.js';

export class AuthorizationCheckDto {
  @ApiProperty({ description: 'JWT del usuario que realiza la operación' })
  @IsString()
  @MinLength(20)
  @MaxLength(4096)
  subject_token!: string;

  @ApiProperty({ enum: KNOWN_ACTIONS })
  @IsIn(KNOWN_ACTIONS)
  action!: string;

  @ApiPropertyOptional({
    nullable: true,
    description: 'Identificador del recurso, cuando aplique',
  })
  @IsOptional()
  @IsString()
  @MaxLength(64)
  @Matches(/^[A-Za-z0-9._-]+$/)
  resource_id?: string | null;
}

export class AuthorizationDecisionDto {
  @ApiProperty({ format: 'uuid' })
  subject_id!: string;

  @ApiProperty({ enum: KNOWN_ACTIONS })
  action!: string;

  @ApiProperty()
  allowed!: boolean;

  @ApiProperty({
    example: 'active_role_grants_permission',
    description:
      'active_role_grants_permission | no_active_role_grants_permission',
  })
  reason!: string;

  @ApiProperty({
    type: [String],
    description: 'Roles vigentes del usuario según PostgreSQL',
  })
  roles!: string[];
}
