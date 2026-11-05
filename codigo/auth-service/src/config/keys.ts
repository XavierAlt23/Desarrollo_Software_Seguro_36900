import { readFileSync } from 'node:fs';

/*
 * Lee una clave PEM desde un archivo.
 * Falla al iniciar (fail fast) si no existe o no parece una clave PEM.
 */
export function readPemKey(path: string, kind: 'private' | 'public'): string {
  let content: string;

  try {
    content = readFileSync(path, 'utf8');
  } catch {
    throw new Error(
      `No se pudo leer la clave ${kind} JWT en "${path}". ` +
        'Genérelas con: npm run keys:generate',
    );
  }

  if (!/-----BEGIN [A-Z ]*KEY-----/.test(content)) {
    throw new Error(`El archivo "${path}" no contiene una clave PEM válida`);
  }

  return content;
}
