/*
 * Genera el par de claves RSA para firmar los JWT (RS256).
 *
 *   npm run keys:generate            -> ./keys/jwt-private.pem y jwt-public.pem
 *   npm run keys:generate -- ./otra  -> en otra carpeta
 *
 * Nunca sobrescribe claves existentes.
 */
import { generateKeyPairSync } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

const directory = resolve(process.argv[2] ?? 'keys');
const privatePath = join(directory, 'jwt-private.pem');
const publicPath = join(directory, 'jwt-public.pem');

if (existsSync(privatePath) || existsSync(publicPath)) {
  console.error(`Ya existen claves en ${directory}. No se sobrescriben.`);
  process.exit(1);
}

mkdirSync(directory, { recursive: true });

const { privateKey, publicKey } = generateKeyPairSync('rsa', {
  modulusLength: 3072,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});

writeFileSync(privatePath, privateKey, { mode: 0o600 });
writeFileSync(publicPath, publicKey, { mode: 0o644 });

try {
  chmodSync(privatePath, 0o600);
} catch {
  // En Windows chmod tiene efecto limitado.
}

console.log(`Clave privada: ${privatePath}  (solo AUTH, no versionar)`);
console.log(`Clave pública: ${publicPath}  (puede compartirse con otros servicios)`);
