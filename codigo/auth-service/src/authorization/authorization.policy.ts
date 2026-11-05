/*
 * Matriz de roles y permisos (mínimo privilegio, denegar por defecto).
 *
 * Qué ROL tiene cada USUARIO nunca está aquí: eso sale de PostgreSQL
 * (users, roles, user_roles) en cada decisión. Aquí solo se declara
 * qué ACCIONES concede cada rol, y es la única definición del sistema.
 *
 * Una acción que no figure en la matriz se rechaza.
 */
export const ACTION_POLICY = {
  'steganography.analyze': ['ADMIN', 'ANALYST'],
  'steganography.results.read': ['ADMIN', 'ANALYST'],
} as const satisfies Record<string, readonly string[]>;

export type AuthorizationAction = keyof typeof ACTION_POLICY;

export const KNOWN_ACTIONS = Object.keys(ACTION_POLICY) as AuthorizationAction[];

export function rolesGranting(action: AuthorizationAction): readonly string[] {
  return ACTION_POLICY[action];
}
