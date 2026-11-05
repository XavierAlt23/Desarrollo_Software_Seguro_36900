import type { User } from '../../users/entities/user.entity.js';

/*
 * Roles VIGENTES de un usuario, tal como están hoy en PostgreSQL.
 *
 * Cuenta solo las asignaciones activas cuyo rol también está activo.
 * Es la única fuente de roles: jamás se leen del JWT.
 */
export function activeRoleNames(user: User | null | undefined): string[] {
  const names =
    user?.userRoles
      ?.filter(
        (userRole) =>
          userRole.estado &&
          userRole.role !== undefined &&
          userRole.role !== null &&
          userRole.role.estado,
      )
      .map((userRole) => userRole.role.rol) ?? [];

  return [...new Set(names)];
}
