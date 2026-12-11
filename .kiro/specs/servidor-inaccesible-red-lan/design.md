# Servidor Inaccesible en Red LAN - Bugfix Design

## Overview

El servidor FastAPI/uvicorn del Agente IA es alcanzable por `ping` desde otra máquina de la LAN y carga correctamente en la propia máquina del servidor (`http://127.0.0.1:8000`), pero no carga desde un cliente de la misma red. El bug es operativo y de documentación, no de la lógica de la aplicación: ninguna petición HTTP del cliente llega a ser atendida por FastAPI.

Hay tres causas raíz candidatas que producen el mismo síntoma observable:

1. **Bind a loopback**: uvicorn se arrancó con `--host 127.0.0.1` (como indica `README.md` sección 1), por lo que el socket solo escucha en la interfaz loopback y descarta las conexiones TCP de otros hosts.
2. **Puerto cerrado en el Firewall de Windows**: no existe la regla de entrada TCP 8000 (`AgenteIA_Servidor_8000`) porque `abrir_puerto.ps1` no se ejecutó como Administrador. ICMP (ping) está permitido, pero el SYN entrante al puerto 8000 se descarta.
3. **URL/IP incorrecta en el cliente**: el cliente usa `http://127.0.0.1:8000` (su propio loopback) o una IP de interfaz equivocada del servidor en lugar de la IPv4 LAN real.

La estrategia de corrección es: (a) un procedimiento de diagnóstico ordenado que aísla cuál de las tres causas aplica; (b) la corrección operativa de cada causa confirmada; (c) un único cambio de código acotado a aclarar las instrucciones de arranque en `README.md`. No se modifica el agente de mitigación, la API, los ataques, el honeypot, las métricas ni la auditoría. El fix no redibuja la aplicación.

## Glossary

- **Bug_Condition (C)**: La condición que dispara el bug — un cliente de la LAN abre `http://<IP-LAN-del-servidor>:8000` y la página no carga, pese a que el `ping` al servidor responde y la página sí carga en el propio servidor por loopback.
- **Property (P)**: El comportamiento deseado — con el servidor enlazado a `0.0.0.0`, el puerto 8000 abierto en el firewall y la URL LAN correcta, el servidor atiende al cliente igual que a la máquina local.
- **Preservation**: El acceso local por `127.0.0.1`, el arranque loopback-only como opción válida, y todo el comportamiento funcional del agente (mitigación, whitelist, API, ataques, honeypot, métricas, auditoría) deben quedar sin cambios; `abrir_puerto.ps1 -Remove` debe seguir funcionando.
- **BindHost**: El host al que uvicorn enlaza su socket de escucha. `127.0.0.1` = solo loopback; `0.0.0.0` = todas las interfaces (incluida la LAN).
- **IP-LAN-del-servidor**: Una dirección IPv4 de red real del servidor (no `127.*`, no `169.254.*`), tal como las que imprime `run.ps1`.
- **Regla de firewall `AgenteIA_Servidor_8000`**: La regla de entrada que permite TCP sobre el puerto 8000, creada por `abrir_puerto.ps1` ejecutado como Administrador.

## Bug Details

### Bug Condition

El bug se manifiesta cuando un cliente de la misma LAN intenta abrir la interfaz web del servidor y la conexión falla, mientras el servidor es alcanzable por ICMP y sirve correctamente en su propio loopback. El servidor es inaccesible por una (o varias) de tres causas: uvicorn enlazado solo a loopback, ausencia de la regla de entrada del Firewall de Windows para TCP 8000, o una URL/IP equivocada en el cliente.

**Formal Specification:**
```
FUNCTION isBugCondition(input)
  INPUT: input of type ClientAccessAttempt
    (campos: boundHost, firewallRuleExists, clientUrlHost, serverPingsOk, serverLoopbackLoadsOk)
  OUTPUT: boolean

  // Precondiciones del síntoma observado: el servidor vive y responde a ICMP y a loopback
  IF NOT input.serverPingsOk OR NOT input.serverLoopbackLoadsOk THEN
    RETURN false   // escenario fuera del alcance de este bug
  END IF

  boundToLoopbackOnly := (input.boundHost == '127.0.0.1')
  portBlocked         := (NOT input.firewallRuleExists)
  wrongClientTarget   := (input.clientUrlHost == '127.0.0.1'
                          OR isWrongInterfaceIp(input.clientUrlHost))

  RETURN boundToLoopbackOnly OR portBlocked OR wrongClientTarget
END FUNCTION
```

### Examples

- **Causa 1 (bind loopback)**: El servidor se arranca con `python -m uvicorn backend.app:app --host 127.0.0.1 --port 8000` (README sección 1). `ping` del cliente responde; `http://<IP-LAN>:8000` desde el cliente → *rechazado/timeout*. Esperado: con `--host 0.0.0.0`, la página carga.
- **Causa 2 (firewall)**: uvicorn enlazado a `0.0.0.0`, pero `abrir_puerto.ps1` se corrió sin privilegios de Administrador, así que la regla `AgenteIA_Servidor_8000` no existe. `ping` responde (ICMP permitido); `http://<IP-LAN>:8000` → *connection timed out*. Esperado: con la regla creada, la página carga.
- **Causa 3 (URL del cliente)**: El cliente teclea `http://127.0.0.1:8000` (su propio loopback) o una IP de interfaz equivocada del servidor. Carga su propia nada o falla. Esperado: usando la IPv4 LAN real que imprime `run.ps1`, la página carga.
- **Caso borde (no es el bug)**: El servidor está apagado o no responde a `ping` → fuera del alcance de este bugfix; `isBugCondition` devuelve `false`.

## Expected Behavior

### Preservation Requirements

**Unchanged Behaviors:**
- El acceso local por `http://127.0.0.1:8000` desde la propia máquina servidor debe seguir sirviendo la página correctamente.
- El arranque restringido a loopback (`--host 127.0.0.1` o `run.ps1 -BindHost 127.0.0.1`) debe permanecer como opción válida y documentada.
- El agente de respuesta a incidentes, los endpoints de la API (`/api/status`, `/api/config`, control, ataques, auditoría, evaluación), los ataques simulados, el honeypot, las métricas y la auditoría deben funcionar sin cambios.
- La WHITELIST (`127.0.0.1,192.168.10.20,10.0.10.1`) y el comportamiento de no bloquear IPs legítimas deben permanecer intactos.
- `abrir_puerto.ps1 -Remove` ejecutado como Administrador debe seguir eliminando la regla `AgenteIA_Servidor_8000`.

**Scope:**
Todas las entradas donde `isBugCondition` es `false` deben quedar completamente inalteradas por este fix. Esto incluye:
- Acceso local por loopback en el servidor.
- El arranque loopback-only elegido deliberadamente por el usuario.
- Toda la lógica funcional del backend (mitigación, API, ataques, honeypot, métricas, auditoría).
- El comando de limpieza del firewall (`-Remove`).

**Note:** El comportamiento correcto esperado (que el cliente LAN cargue la página) está definido en la sección Correctness Properties (Property 1). Esta sección se centra en lo que NO debe cambiar.

## Hypothesized Root Cause

Según el análisis del bug y la revisión del repositorio, las causas más probables, en orden:

1. **Instrucciones de arranque en conflicto (bind loopback)**: `README.md` sección 1 instruye `--host 127.0.0.1`, que enlaza solo a loopback y es inalcanzable desde la LAN. En cambio, `run.ps1` por defecto usa `-BindHost 0.0.0.0` y además imprime las URLs LAN. El usuario que sigue el README queda sin acceso de red. Este es el conflicto documental central y la causa de mayor probabilidad.

2. **Regla de entrada del Firewall de Windows ausente**: `abrir_puerto.ps1` crea `AgenteIA_Servidor_8000` para TCP 8000, pero sale temprano si no se ejecuta como Administrador (`New-NetFirewallRule` requiere privilegios). Sin la regla, Windows descarta el SYN entrante al 8000 aunque ICMP (ping) esté permitido — por eso el ping engaña.

3. **URL/IP incorrecta en el cliente**: El cliente usa `127.0.0.1` (su propio loopback, no el servidor) o una IP de interfaz equivocada del servidor (p. ej. una `169.254.*` de autoconfiguración, o la IP de una interfaz distinta a la de la LAN activa).

4. **(Contexto, no causa primaria) Bloqueo del agente de mitigación**: En `FIREWALL_MODE=windows`, si la IP del cliente no está en la WHITELIST y el agente la bloquea, el acceso se cortaría. Pero el síntoma primario (inaccesible desde el inicio, antes de cualquier ataque) apunta a bind-host o firewall, no al agente.

## Correctness Properties

Property 1: Bug Condition - Acceso desde la LAN restaurado

_For any_ intento de acceso donde la condición del bug se cumple (`isBugCondition` devuelve true), tras aplicar la corrección operativa correspondiente — uvicorn enlazado a `0.0.0.0`, regla de firewall `AgenteIA_Servidor_8000` creada como Administrador, y el cliente usando la IPv4 LAN real del servidor — el sistema SHALL servir la página y responder a los endpoints de la API (`/api/status`, `/api/config`) al cliente de la LAN, igual que los sirve localmente en el servidor.

**Validates: Requirements 2.1, 2.2, 2.3, 2.4**

Property 2: Preservation - Acceso local y lógica del backend sin cambios

_For any_ entrada donde la condición del bug NO se cumple (`isBugCondition` devuelve false) — acceso local por `127.0.0.1`, arranque loopback-only elegido por el usuario, o cualquier operación funcional del backend — el sistema SHALL producir el mismo resultado que antes del fix, preservando el acceso local por loopback, el arranque loopback-only como opción válida, el agente de mitigación, la WHITELIST, la API, los ataques, el honeypot, las métricas, la auditoría, y el comando `abrir_puerto.ps1 -Remove`.

**Validates: Requirements 3.1, 3.2, 3.3, 3.4, 3.5**

## Fix Implementation

El fix es operativo y documental. Solo `README.md` recibe cambios de código (texto); el comportamiento en tiempo de ejecución se corrige con el modo de arranque y la regla de firewall, que ya existen en el repositorio (`run.ps1`, `abrir_puerto.ps1`).

### Diagnóstico (checklist ordenado para confirmar la causa raíz)

Ejecutar en orden; detenerse en el primer paso que revele la causa:

1. **Confirmar el bind de uvicorn.** Revisar cómo se arrancó uvicorn (¿`--host 127.0.0.1` o `--host 0.0.0.0`?). En el servidor:
   ```powershell
   netstat -ano | findstr :8000
   ```
   - `127.0.0.1:8000` en LISTENING → enlazado solo a loopback (Causa 1).
   - `0.0.0.0:8000` en LISTENING → enlazado a todas las interfaces; continuar al paso 2.

2. **Confirmar la regla de entrada del Firewall.** En el servidor:
   ```powershell
   Get-NetFirewallRule -DisplayName "AgenteIA_Servidor_8000"
   ```
   - No existe → puerto cerrado (Causa 2). Nota: que el `ping` funcione (ICMP) NO prueba que TCP 8000 esté abierto.
   - Existe → continuar al paso 3.

3. **Confirmar la URL/IP que usa el cliente.** El cliente debe usar `http://<IP-LAN-del-servidor>:8000`, siendo `<IP-LAN-del-servidor>` una IPv4 de red real del servidor (no `127.0.0.1`, no `169.254.*`), tal como las que imprime `run.ps1` al arrancar (Causa 3 si la URL es incorrecta).

4. **Probar el puerto TCP directamente desde el cliente** (aísla DNS/navegador de la conectividad TCP):
   ```powershell
   Test-NetConnection <IP-LAN-del-servidor> -Port 8000
   ```
   - `TcpTestSucceeded : True` → la ruta TCP está abierta; el problema está en la URL/navegador del cliente.
   - `TcpTestSucceeded : False` con `PingSucceeded : True` → bind loopback (Causa 1) o firewall (Causa 2); volver a pasos 1-2.

### Corrección por causa raíz confirmada

**Causa 1 — bind a loopback:**
- Arrancar uvicorn enlazado a `0.0.0.0`. Preferir `run.ps1`, que ya usa `-BindHost 0.0.0.0` por defecto e imprime las URLs LAN a usar:
  ```powershell
  powershell -ExecutionPolicy Bypass -File run.ps1
  ```
  (Equivalente manual: `python -m uvicorn backend.app:app --host 0.0.0.0 --port 8000`.)
- **Cambio de código (único):** `README.md` sección 1. El comando actual `--host 127.0.0.1` debe dejar de presentarse como la vía de acceso LAN. Documentar claramente ambos modos:
  - **Solo local (loopback):** `--host 127.0.0.1` (o `run.ps1 -BindHost 127.0.0.1`) → abrir `http://127.0.0.1:8000` en el propio PC.
  - **Acceso desde la red LAN:** `run.ps1` (por defecto `0.0.0.0`) → usar la `http://<IP-LAN>:8000` que imprime el script; requiere abrir el puerto (ver Causa 2).

**Causa 2 — puerto cerrado en el Firewall de Windows:**
- Ejecutar `abrir_puerto.ps1` **como Administrador** para crear la regla de entrada TCP 8000 `AgenteIA_Servidor_8000`:
  ```powershell
  # Terminal elevada (Ejecutar como administrador)
  powershell -ExecutionPolicy Bypass -File abrir_puerto.ps1
  ```
  El script sale con un error claro si no está elevado; no crea la regla en ese caso.
- Documentar la limpieza tras la demo:
  ```powershell
  powershell -ExecutionPolicy Bypass -File abrir_puerto.ps1 -Remove
  ```

**Causa 3 — URL/IP incorrecta en el cliente:**
- Indicar al cliente que use exactamente la URL LAN que imprime `run.ps1` (`http://<IP-LAN-del-servidor>:8000`), no `127.0.0.1` ni una IP `169.254.*` ni la IP de una interfaz equivocada.

### Resumen de archivos

**Archivo con cambio de código:** `README.md` (sección 1 "Arranque rápido") — aclarar modo local-only vs modo LAN y referenciar `run.ps1` + `abrir_puerto.ps1`.

**Archivos sin cambios (ya correctos, se usan tal cual):**
- `run.ps1` — ya enlaza a `0.0.0.0` por defecto e imprime las URLs LAN.
- `abrir_puerto.ps1` — ya crea/elimina la regla `AgenteIA_Servidor_8000` con verificación de Administrador.
- `backend/app.py`, `backend/core/config.py`, `.env.example` — sin cambios; el bind-host es un parámetro de arranque, no de la app.

## Testing Strategy

### Validation Approach

La estrategia es en dos fases: primero reproducir el bug en condiciones sin corregir para confirmar la causa raíz, y luego verificar que la corrección operativa restaura el acceso LAN sin alterar el acceso local ni la lógica del backend. Por ser un fix operativo/documental, la validación es principalmente manual (procedimientos reproducibles) complementada con comprobaciones automatizables de los endpoints.

### Exploratory Bug Condition Checking

**Goal**: Reproducir el bug ANTES de aplicar la corrección para confirmar o refutar cada causa raíz. Si se refuta, re-hipotetizar.

**Test Plan**: Reproducir cada causa en el entorno de dos máquinas (servidor + cliente en la misma LAN) y observar el fallo, usando `netstat`, `Get-NetFirewallRule` y `Test-NetConnection` como sondas.

**Test Cases**:
1. **Bind loopback**: Arrancar con `--host 127.0.0.1`; desde el cliente abrir `http://<IP-LAN>:8000` → falla (fallará en código sin corregir).
2. **Firewall cerrado**: Arrancar con `--host 0.0.0.0` sin crear la regla; desde el cliente, `Test-NetConnection <IP-LAN> -Port 8000` → `TcpTestSucceeded : False` mientras `PingSucceeded : True` (fallará en código sin corregir).
3. **URL incorrecta del cliente**: Desde el cliente abrir `http://127.0.0.1:8000` o una IP `169.254.*` → no alcanza el servidor (fallará en código sin corregir).
4. **Caso borde — ICMP engaña**: Con el firewall cerrado, confirmar que `ping` responde pero el puerto 8000 no, demostrando que el ping no prueba la apertura TCP.

**Expected Counterexamples**:
- La página no carga desde el cliente aunque el `ping` responda.
- Posibles causas: bind a `127.0.0.1`, regla `AgenteIA_Servidor_8000` ausente, URL/IP incorrecta en el cliente.

### Fix Checking

**Goal**: Verificar que para toda entrada donde la condición del bug se cumple, el sistema corregido produce el comportamiento esperado (acceso LAN restaurado).

**Pseudocode:**
```
FOR ALL input WHERE isBugCondition(input) DO
  applyOperationalFix(input)   // bind 0.0.0.0 + regla firewall + URL LAN correcta
  ASSERT pageLoadsFromClient(input.serverLanIp, 8000)
  ASSERT apiResponds(input.serverLanIp, 8000, '/api/status')
  ASSERT apiResponds(input.serverLanIp, 8000, '/api/config')
END FOR
```

### Preservation Checking

**Goal**: Verificar que para toda entrada donde la condición del bug NO se cumple, el sistema corregido produce el mismo resultado que antes del fix.

**Pseudocode:**
```
FOR ALL input WHERE NOT isBugCondition(input) DO
  ASSERT behaviorAfterFix(input) == behaviorBeforeFix(input)
END FOR
// Cubre: acceso local por 127.0.0.1, arranque loopback-only,
// agente/whitelist/API/ataques/honeypot/métricas/auditoría, y abrir_puerto.ps1 -Remove.
```

**Testing Approach**: Como el fix no toca la lógica de la aplicación, la preservación se verifica ejecutando los flujos existentes sin cambios y comparando el resultado con el comportamiento previo. Para los endpoints de la API, pruebas repetibles (manual o script) refuerzan que las respuestas no cambian al pasar de bind loopback a `0.0.0.0`.

**Test Plan**: Observar el comportamiento en el código sin corregir para el acceso local y los endpoints, luego confirmar que es idéntico tras el fix.

**Test Cases**:
1. **Acceso local preservado**: `http://127.0.0.1:8000` desde el servidor carga igual antes y después del fix.
2. **Arranque loopback-only válido**: `run.ps1 -BindHost 127.0.0.1` (o `--host 127.0.0.1`) sigue arrancando y sirviendo solo en loopback.
3. **Lógica del backend sin cambios**: Lanzar un ataque, verificar mitigación, whitelist, honeypot, métricas y auditoría; resultado idéntico al previo.
4. **Limpieza del firewall**: `abrir_puerto.ps1 -Remove` como Administrador elimina `AgenteIA_Servidor_8000`.

### Unit Tests

- No aplica cambio de código en el backend, por lo que no se añaden pruebas unitarias de aplicación. (Opcional) Verificar que `/api/config` devuelve la WHITELIST y el `firewall_mode` esperados, como comprobación de regresión de que la app no cambió.

### Property-Based Tests

- No procede PBT automatizado sobre un cambio documental/operativo. La "propiedad" se valida como invariante operativa: para cualquier IP LAN válida del servidor con bind `0.0.0.0` y regla de firewall presente, el cliente carga la página; para cualquier entrada no-bug, el comportamiento es idéntico al previo.

### Integration Tests

- **Flujo LAN completo**: Desde el navegador del cliente abrir `http://<IP-LAN-del-servidor>:8000`; confirmar que la página carga y que `/api/status` y `/api/config` responden.
- **Flujo local completo**: En el servidor, confirmar que `http://127.0.0.1:8000` sigue funcionando.
- **Ciclo de demo con firewall**: Crear la regla con `abrir_puerto.ps1` (Admin), validar acceso LAN, lanzar un ataque y verificar que el agente opera normalmente, y finalmente limpiar con `abrir_puerto.ps1 -Remove`.
