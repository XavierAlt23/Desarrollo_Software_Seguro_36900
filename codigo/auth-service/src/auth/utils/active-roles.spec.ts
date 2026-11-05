import { activeRoleNames } from './active-roles.js';

const user = (userRoles: unknown) => ({ userRoles }) as never;

describe('activeRoleNames', () => {
  it('devuelve los roles activos sin repetir', () => {
    expect(
      activeRoleNames(
        user([
          { estado: true, role: { rol: 'ADMIN', estado: true } },
          { estado: true, role: { rol: 'ADMIN', estado: true } },
          { estado: true, role: { rol: 'USER', estado: true } },
        ]),
      ).sort(),
    ).toEqual(['ADMIN', 'USER']);
  });

  it('ignora asignaciones o roles desactivados', () => {
    expect(
      activeRoleNames(
        user([
          { estado: false, role: { rol: 'ADMIN', estado: true } },
          { estado: true, role: { rol: 'ANALYST', estado: false } },
        ]),
      ),
    ).toEqual([]);
  });

  it('tolera relaciones nulas y usuarios inexistentes', () => {
    expect(activeRoleNames(user([{ estado: true, role: null }]))).toEqual([]);
    expect(activeRoleNames(user(undefined))).toEqual([]);
    expect(activeRoleNames(null)).toEqual([]);
  });
});
