import { ApiProperty } from '@nestjs/swagger';

import {
  Transform,
} from 'class-transformer';

import {
  IsString,
  MaxLength,
  MinLength,
} from 'class-validator';

export class LoginDto {

  @ApiProperty({
    description: 'Nombre de usuario o correo electrónico',
    example: 'jperez',
    minLength: 4,
    maxLength: 150,
  })
  @Transform(
    ({ value }) =>
      typeof value === 'string'
        ? value.trim().toLowerCase()
        : value,
  )
  @IsString()
  @MinLength(4)
  @MaxLength(150)
  identifier!: string;

  @ApiProperty({
    format: 'password',
    example: 'ClaveSegura2026!',
    maxLength: 128,
  })
  @IsString()
  @MinLength(1)
  @MaxLength(128)
  password!: string;
}
