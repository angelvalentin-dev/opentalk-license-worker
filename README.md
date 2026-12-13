# OpenTalk License Worker (`OTPL2`)

Servidor serverless en **Cloudflare Workers + D1** para gestionar cuentas de desarrolladores, licencias por módulo o pase general (`"*"`), derivación de claves `HKDF-SHA256`, envoltura `RSA-2048 OAEP (SHA-256 / MGF1-SHA1)` para `AndroidKeyStore` y verificación real de **Android Key Attestation**.

## Cómo funciona la seguridad

1. **Sin claves en el APK de OpenTalk**: la app solo conoce la URL del Worker y su clave **pública** ECDSA P-256 (para comprobar que los pases los firmó el servidor oficial).
2. **Cuenta única de desarrollador (`@handle` + contraseña robusta)**:
   - OpenTalk exige contraseñas de mínimo 12 caracteres (mayúscula, minúscula, número y símbolo) y aplica `PBKDF2-HMAC-SHA256` en el dispositivo antes de enviar el verificador; el Worker aplica una segunda capa `PBKDF2-SHA256` (100,000 iteraciones) con salt aleatorio y `PASSWORD_PEPPER`.
   - El respaldo cifrado de la clave de firma y del secreto maestro (`enc_author_backup` y `enc_recovery_backup`) permite cambiar de teléfono o recuperar la cuenta con el código de emergencia sin perder el nombre de desarrollador ni sus complementos.
3. **Un solo archivo cifrado para todos los usuarios (`OTPL2`)**:
   - Cada complemento o herramienta (o cada módulo dentro de un paquete conjunto) se cifra offline en OpenTalk con `DEK = HKDF-SHA256(dev_secret, salt_archivo, "OTPL2-DEK:" + dev_id + ":" + module_id)`.
   - El Worker solo guarda `dev_secret` cifrado en reposo con `KEK_HEX` (1 fila por desarrollador en D1).
4. **Licencias por módulo o pase general (`"*"`)**:
   - El desarrollador decide al crear cada token si autoriza **un módulo concreto**, **varios módulos** o **todos (`"*"`)**, además de la caducidad, límite de dispositivos y política de atestación estricta.
   - El usuario con token **nunca recibe `dev_secret` ni la `DEK` en texto plano**: el Worker envuelve solo la `DEK` de ese módulo para la clave pública del `AndroidKeyStore` de ese teléfono y firma un pase temporal renovable (72 h por defecto).
5. **Android Key Attestation**:
   - Verifica la cadena X.509 contra las raíces oficiales de Google (`https://android.googleapis.com/attestation/root`) y la lista de revocación (`https://android.googleapis.com/attestation/status`).
   - Comprueba `TEE`/`StrongBox`, bootloader bloqueado (`Verified`), paquete `com.opentalk.screenreader` y huella SHA-256 del certificado de firma del APK (`ALLOWED_APK_DIGESTS`).

## Despliegue en Cloudflare Workers (Plan Gratuito)

```bash
# 1. Instalar dependencias
npm install

# 2. Iniciar sesión en Cloudflare
npx wrangler login

# 3. Crear la base de datos D1 (copia el database_id resultante en wrangler.toml)
npx wrangler d1 create opentalk-licenses

# 4. Aplicar migraciones
npm run db:migrate:remote

# 5. Generar secretos y clave pública para OpenTalk
npm run secrets:generate

# 6. Guardar secretos en Cloudflare (pega cada valor que imprimió el paso 5)
npx wrangler secret put KEK_HEX
npx wrangler secret put PASSWORD_PEPPER
npx wrangler secret put SERVER_SIGNING_PRIVATE_JWK

# 7. Configurar la huella SHA-256 (sin dos puntos) del certificado de firma release de tu APK de OpenTalk:
#    keytool -list -v -keystore tu-release.jks | grep SHA256
npx wrangler secret put ALLOWED_APK_DIGESTS

# 8. Desplegar el Worker
npm run deploy
```

Luego pega la URL desplegada (`https://opentalk-license-worker.<tu-subdominio>.workers.dev`) y `DEFAULT_SERVER_PUB_SPKI_B64` en `LicenseServerConfig.kt` dentro de OpenTalk (también se pueden configurar en tiempo de ejecución desde la pantalla de **Cuenta de desarrollador** en OpenTalk para pruebas).

## Endpoints API (`/v1`)

| Método | Ruta | Uso |
|---|---|---|
| `GET` | `/v1/health` | Estado del Worker y clave pública ECDSA P-256 de firma |
| `POST` | `/v1/dev/register` | Registrar `@handle` + contraseña + claves de desarrollador |
| `POST` | `/v1/dev/login` | Iniciar sesión y recuperar respaldo cifrado en un teléfono nuevo |
| `POST` | `/v1/dev/logout` | Cerrar sesión |
| `POST` | `/v1/dev/recover/start` | Iniciar recuperación con código de emergencia |
| `POST` | `/v1/dev/recover/complete` | Completar cambio de contraseña y re-cifrar respaldo |
| `GET` | `/v1/dev/profile` | Consultar perfil autenticado |
| `POST` | `/v1/dev/licenses` | Emitir token (por módulo o general `"*"`, caducidad, dispositivos, atestación) |
| `GET` | `/v1/dev/licenses` | Listar tokens emitidos y dispositivos activos |
| `PATCH` | `/v1/dev/licenses/:id` | Revocar, renovar o cambiar caducidad/alcance/límite |
| `DELETE` | `/v1/dev/licenses/:id/devices/:fp` | Desvincular un dispositivo de una licencia |
| `POST` | `/v1/challenge` | Solicitar `nonce` de un solo uso para `Android Key Attestation` |
| `POST` | `/v1/activate` | Canjear token y obtener pase firmado con `DEK` envuelta para el dispositivo |
| `POST` | `/v1/renew` | Renovar silenciosamente un pase vigente |

## Pruebas locales

Las pruebas corren directamente con Node 22 (`node:test`, `node:sqlite`, `node:crypto`) sin depender de servicios externos:

```bash
npm test
```
