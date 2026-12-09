# Defensa contra ataques de fuerza bruta

> Contexto: aplicación con frontend Angular y Web API ASP.NET Core. La idea general es que ningún control aislado alcanza: se combinan capas que frenan distintos tipos de ataque.

## 1. Límite de intentos fallidos

Sí, con **demora progresiva** en lugar de un corte duro, y con **dos contadores independientes** (por cuenta y por IP), porque frenan ataques diferentes.

| Contador | Umbral | Respuesta |
|---|---|---|
| Por cuenta | 3–5 fallos | Pedir CAPTCHA |
| Por cuenta | 5–10 fallos | Bloqueo temporal de la cuenta: 15 min, que se duplica en cada reincidencia (15 → 30 → 60), con un tope |
| Por IP | ~20 fallos en 10 min (contra cualquier cuenta) | Throttling, después bloqueo temporal de la IP |
| Global | Pico anómalo de fallos en todo el sistema | Alerta y CAPTCHA para todos |

- **Ventana deslizante:** se cuentan los fallos de los últimos N minutos. El contador por cuenta se reinicia con un login exitoso.
- **Almacenamiento compartido:** los contadores van en Redis o SQL Server. Si se guardan en memoria, con varias instancias detrás de un balanceador cada una cuenta por separado.

### Implementación en ASP.NET Core

```csharp
// Bloqueo por cuenta (ASP.NET Core Identity)
builder.Services.Configure<IdentityOptions>(o =>
{
    o.Lockout.MaxFailedAccessAttempts = 5;
    o.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(15);
    o.Lockout.AllowedForNewUsers = true;
});
// En el login: PasswordSignInAsync(user, pwd, isPersistent, lockoutOnFailure: true)

// Throttling por IP (.NET 7+)
builder.Services.AddRateLimiter(o =>
{
    o.AddPolicy("login", ctx => RateLimitPartition.GetSlidingWindowLimiter(
        ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new SlidingWindowRateLimiterOptions
        {
            PermitLimit = 20,
            Window = TimeSpan.FromMinutes(10),
            SegmentsPerWindow = 5
        }));
    o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
});

app.MapPost("/api/auth/login", Login).RequireRateLimiting("login");
```

> Detrás de un proxy o balanceador, la IP real hay que tomarla con `ForwardedHeaders` y configurar `KnownProxies`/`KnownNetworks`. Si no, cualquiera puede falsificar `X-Forwarded-For`.

## 2. ¿Bloquear la cuenta, la IP u otra estrategia?

Una combinación, con estas prioridades:

- **La IP se bloquea primero:** frena la fuerza bruta clásica desde un único origen.
- **La cuenta no se bloquea de forma dura.** Se usa bloqueo temporal o *soft lock*: en lugar de impedir el acceso, se pide un factor extra (CAPTCHA, código por mail, MFA). Así se evita el DoS que se describe en el punto 5.
- **MFA es la defensa de fondo:** con MFA, una contraseña adivinada no alcanza para entrar. Es el control que más reduce el riesgo.
- **Contraseñas filtradas:** al registrarse o cambiar la contraseña, se valida contra listas de contraseñas filtradas (por ejemplo, la API k-anonymity de Have I Been Pwned). Eso le quita al atacante su mejor diccionario.

## 3. Detección de ataques distribuidos desde muchas IP

Si el atacante rota IPs, el contador por IP no sirve. Hay que mirar otras dimensiones:

| Patrón | Cómo se detecta |
|---|---|
| Fuerza bruta distribuida | Muchas IPs distintas que fallan contra la misma cuenta. El contador por cuenta lo detecta. |
| *Password spraying* | Una misma contraseña probada contra muchas cuentas, un intento por cuenta. Se detecta con un contador por HMAC de la contraseña intentada (nunca en claro) o por la tasa global de fallos. |
| *Credential stuffing* | Alto porcentaje de usuarios inexistentes y pares usuario/contraseña de filtraciones. La señal es la proporción de "usuario no existe" frente a "contraseña incorrecta". |

Señales complementarias:

- **Agrupar por características comunes:** subred /24, ASN (los rangos de proveedores cloud, VPN y proxies son sospechosos para un login de usuario final), país, User-Agent y huella TLS (JA3/JA4) repetidos con IPs distintas.
- **Línea base y desvío:** si la tasa global de fallos supera, por ejemplo, 3 veces la media de esa franja horaria, se dispara una alerta y se activa CAPTCHA para todos.
- **Capa perimetral:** un WAF o protección contra bots (Azure Front Door/WAF, Cloudflare) absorbe gran parte del tráfico malicioso antes de que llegue a la API.

## 4. CAPTCHA: sí, pero adaptativo

No desde el primer intento, porque castiga a todos los usuarios legítimos. Se activa cuando:

- la cuenta acumula 3 o más fallos recientes;
- la IP o la subred tiene un comportamiento sospechoso;
- hay un ataque global detectado (punto 3); en ese caso se activa para todos;
- se piden endpoints sensibles: recuperación de contraseña y registro.

Criterios:

- Conviene usar una variante invisible o basada en riesgo (reCAPTCHA v3, Cloudflare Turnstile) y escalar a un desafío interactivo solo si el puntaje es malo.
- **La validación del token siempre es server-side:** el backend la verifica antes de comparar la contraseña, y si el CAPTCHA falla, el intento no cuenta.

## 5. Evitar el bloqueo malicioso de cuentas ajenas

Si 5 fallos bloquean la cuenta, cualquiera puede bloquear a un usuario a propósito. Las mitigaciones:

- **Bloqueo temporal, nunca permanente**, y sin intervención manual obligatoria.
- **Bloqueo contextual:** los fallos desde la IP del atacante bloquean esa combinación de IP y cuenta, no la cuenta en todos lados. Si el usuario entra desde un dispositivo reconocido (cookie de dispositivo confiable firmada, emitida en un login exitoso anterior), no se le aplica el bloqueo generado por los fallos de otros orígenes.
- ***Soft lock* en lugar de *hard lock*:** al superar el umbral, la cuenta no se cierra: se piden CAPTCHA y un código por mail o MFA. El usuario legítimo puede pasarlo, el atacante no.
- **Desbloqueo por el propio usuario** con un link enviado al mail registrado.
- **Mensajes genéricos:** siempre "usuario o contraseña incorrectos", sin informar si la cuenta existe ni si quedó bloqueada. Así el atacante no confirma objetivos.

## 6. Información a registrar

Por cada intento de autenticación:

| Campo | Para qué |
|---|---|
| Timestamp UTC | Correlación de eventos |
| Usuario intentado (normalizado) y si existe | Distinguir *credential stuffing* de fuerza bruta |
| Resultado: éxito / contraseña incorrecta / usuario inexistente / bloqueado / CAPTCHA fallido / MFA fallido | Métricas por tipo de fallo |
| IP real, ASN, país | Distribución geográfica y de red |
| User-Agent, huella TLS, device ID | Agrupar ataques con IP rotativa |
| HMAC de la contraseña intentada | Detectar *password spraying* sin guardar la contraseña |
| Endpoint, correlation ID | Trazabilidad |
| Acción tomada (throttle, bloqueo, CAPTCHA) | Auditar las propias defensas |

**Nunca se registran:** la contraseña (ni en claro ni con un hash reversible), los tokens de sesión ni los tokens de recuperación.

- Los logs se mandan a un SIEM o a Application Insights, con alertas sobre los patrones del punto 3.
- Como contienen datos personales (IP, usuario), entran en la Ley 25.326: necesitan acceso restringido y un plazo de retención definido.

## 7. Protección del proceso de recuperación de contraseña

Es la puerta trasera típica, así que lleva sus propias defensas.

### Solicitud

- **Respuesta idéntica siempre:** "Si el mail existe, te enviamos un link", con el mismo tiempo de respuesta. Así no se puede enumerar usuarios.
- **Rate limit propio** por cuenta, por IP y por destino de mail. También evita que se use el sistema para bombardear casillas ajenas.
- **CAPTCHA** en el formulario.

### Token

- Aleatorio criptográfico de 128 bits o más (`RandomNumberGenerator`).
- De un solo uso.
- Con expiración corta (15–30 min).
- Guardado como hash en la base, nunca en claro.
- Se invalida cuando se pide uno nuevo o se cambia la contraseña.
- En ASP.NET Core Identity, `GeneratePasswordResetTokenAsync` cubre buena parte, porque queda atado al `SecurityStamp`.
- El link apunta a un dominio fijo de la configuración, nunca armado con el header `Host` de la request (*host header poisoning*).

### Verificación

- **Sin preguntas de seguridad:** las respuestas se adivinan o se averiguan en redes sociales.
- **Si la cuenta tiene MFA, se pide también para resetear la contraseña.**

### Después del cambio

- Se invalidan todas las sesiones y refresh tokens activos (se rota el `SecurityStamp`).
- Se avisa por mail "tu contraseña fue cambiada", con un link para reportar si no fue el usuario.
- La nueva contraseña se valida contra la lista de contraseñas filtradas.
- **Cambiar el mail de la cuenta** exige confirmar en el mail anterior y en el nuevo. Si no, un atacante con una sesión robada se apropia de la recuperación.

