import { ApiProperty } from '@nestjs/swagger';
import { IsUUID } from 'class-validator';

export class CreateUserRoleDto {
  @ApiProperty({ format: 'uuid', description: 'Usuario que recibe el rol' })
  @IsUUID('4')
  userId!: string;

  @ApiProperty({ format: 'uuid', description: 'Rol que se asigna' })
  @IsUUID('4')
  roleId!: string;
}
