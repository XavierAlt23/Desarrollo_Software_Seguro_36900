import { AppController } from './app.controller.js';

describe('AppController', () => {
  it('health informa el estado del servicio', () => {
    const result = new AppController().health();

    expect(result.status).toBe('ok');
    expect(result.service).toBe('auth-service');
    expect(Number.isNaN(Date.parse(result.timestamp))).toBe(false);
  });
});
