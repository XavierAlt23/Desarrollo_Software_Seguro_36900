import 'reflect-metadata';
import { plainToInstance } from 'class-transformer';
import { validate } from 'class-validator';
import { AuthorizationCheckDto } from './authorization-check.dto.js';

const TOKEN = 'a'.repeat(40);

async function errorsFor(payload: unknown) {
  const instance = plainToInstance(AuthorizationCheckDto, payload);
  return validate(instance, {
    whitelist: true,
    forbidNonWhitelisted: true,
    forbidUnknownValues: true,
  });
}

describe('AuthorizationCheckDto', () => {
  it('acepta una petición válida', async () => {
    expect(
      await errorsFor({
        subject_token: TOKEN,
        action: 'steganography.analyze',
        resource_id: null,
      }),
    ).toHaveLength(0);
  });

  it('acepta resource_id con un UUID', async () => {
    expect(
      await errorsFor({
        subject_token: TOKEN,
        action: 'steganography.results.read',
        resource_id: '5c0e1b2a-1111-4222-8333-444455556666',
      }),
    ).toHaveLength(0);
  });

  it('rechaza una acción desconocida', async () => {
    expect(
      await errorsFor({ subject_token: TOKEN, action: 'users.delete_all' }),
    ).not.toHaveLength(0);
  });

  it('rechaza propiedades no declaradas (p. ej. roles enviados por el cliente)', async () => {
    expect(
      await errorsFor({
        subject_token: TOKEN,
        action: 'steganography.analyze',
        roles: ['ADMIN'],
      }),
    ).not.toHaveLength(0);
  });

  it('rechaza un token ausente o demasiado largo', async () => {
    expect(await errorsFor({ action: 'steganography.analyze' })).not.toHaveLength(0);
    expect(
      await errorsFor({
        subject_token: 'a'.repeat(5000),
        action: 'steganography.analyze',
      }),
    ).not.toHaveLength(0);
  });

  it('rechaza resource_id con caracteres peligrosos', async () => {
    expect(
      await errorsFor({
        subject_token: TOKEN,
        action: 'steganography.results.read',
        resource_id: "1'; DROP TABLE users;--",
      }),
    ).not.toHaveLength(0);
  });
});
