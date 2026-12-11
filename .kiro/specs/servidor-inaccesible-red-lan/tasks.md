# Implementation Plan

- [ ] 1. Diagnosticar la condición del bug (sondas de red, ANTES de aplicar el fix)
  - **Property 1: Bug Condition** - Acceso desde la LAN restaurado
  - **CRITICAL**: Esta comprobación DEBE reproducir/confirmar el fallo en el estado sin corregir — el fallo confirma que el bug existe
  - **DO NOT attempt to fix the test or the code when it fails**
  - **NOTE**: Este checklist encoda el comportamiento esperado — validará el fix cuando todo pase tras la corrección
  - **GOAL**: Aislar cuál(es) de las tres causas raíz aplica(n) con `isBugCondition(input)` del design (campos: boundHost, firewallRuleExists, clientUrlHost, serverPingsOk, serverLoopbackLoadsOk)
  - **Scoped Approach**: Al ser un bug operativo determinista, acotar a los casos concretos del design (Causa 1 bind loopback, Causa 2 firewall cerrado, Causa 3 URL/IP incorrecta)
  - Paso 1 — Confirmar el bind de uvicorn en el servidor: `netstat -ano | findstr :8000`. `127.0.0.1:8000` LISTENING → Causa 1 (bind loopback); `0.0.0.0:8000` LISTENING → continuar
  - Paso 2 — Confirmar la regla de entrada del Firewall en el servidor: `Get-NetFirewallRule -DisplayName "AgenteIA_Servidor_8000"`. No existe → Causa 2 (puerto cerrado). Nota: que el `ping` (ICMP) funcione NO prueba que TCP 8000 esté abierto
  - Paso 3 — Confirmar la IPv4 LAN del cliente y la URL usada: el cliente debe apuntar a `http://<IP-LAN-del-servidor>:8000` (no `127.0.0.1`, no `169.254.*`), tal como imprime `run.ps1` → Causa 3 si la URL/IP es incorrecta
  - Paso 4 — Probar el puerto TCP directamente desde el cliente: `Test-NetConnection <IP-LAN-del-servidor> -Port 8000`. `TcpTestSucceeded : False` con `PingSucceeded : True` → bind loopback (Causa 1) o firewall (Causa 2); `TcpTestSucceeded : True` → el problema está en la URL/navegador del cliente (Causa 3)
  - **EXPECTED OUTCOME**: Al menos una sonda confirma el fallo (p. ej. `Test-NetConnection` devuelve `TcpTestSucceeded : False` mientras `ping` responde) — esto prueba que el bug existe
  - Documentar los contraejemplos hallados (qué causa(s) aplica(n)) para orientar la corrección
  - Marcar la tarea completa cuando las sondas se ejecutaron y el fallo quedó documentado
  - _Requirements: 1.1, 1.2, 1.3, 1.4_

- [ ] 2. Observar el comportamiento a preservar (ANTES de aplicar el fix)
  - **Property 2: Preservation** - Acceso local y lógica del backend sin cambios
  - **IMPORTANT**: Seguir la metodología de observación primero (observation-first)
  - Observar en el estado sin corregir, para entradas donde `isBugCondition` es false:
    - Acceso local: en el servidor, `http://127.0.0.1:8000` carga la página correctamente
    - Endpoints: `http://127.0.0.1:8000/api/status` y `http://127.0.0.1:8000/api/config` responden (anotar que `/api/config` devuelve la WHITELIST `127.0.0.1,192.168.10.20,10.0.10.1` y el `firewall_mode`)
    - Arranque loopback-only: `run.ps1 -BindHost 127.0.0.1` (o `--host 127.0.0.1`) arranca y sirve solo en loopback
    - Limpieza del firewall: `abrir_puerto.ps1 -Remove` como Administrador elimina `AgenteIA_Servidor_8000`
  - Registrar estas salidas como baseline a preservar
  - **EXPECTED OUTCOME**: Todas las observaciones PASAN en el código sin corregir (confirma el comportamiento base a preservar)
  - Marcar la tarea completa cuando las observaciones se ejecutaron y pasan en el estado sin corregir
  - _Requirements: 3.1, 3.2, 3.3, 3.4, 3.5_

- [ ] 3. Corregir el acceso del servidor desde la LAN

  - [ ] 3.1 Aplicar la corrección operativa por causa raíz confirmada
    - Causa 1 (bind loopback): arrancar uvicorn enlazado a `0.0.0.0` vía `run.ps1` (por defecto `-BindHost 0.0.0.0`, imprime las URLs LAN): `powershell -ExecutionPolicy Bypass -File run.ps1`
    - Causa 2 (puerto cerrado): ejecutar `abrir_puerto.ps1` **como Administrador** para crear la regla de entrada TCP 8000 `AgenteIA_Servidor_8000`: `powershell -ExecutionPolicy Bypass -File abrir_puerto.ps1`
    - Causa 3 (URL/IP): indicar al cliente usar exactamente la `http://<IP-LAN-del-servidor>:8000` que imprime `run.ps1` (no `127.0.0.1`, no `169.254.*`)
    - _Bug_Condition: isBugCondition(input) del design (boundToLoopbackOnly OR portBlocked OR wrongClientTarget)_
    - _Expected_Behavior: expectedBehavior del design — bind 0.0.0.0 + regla firewall + URL LAN correcta → el servidor atiende al cliente igual que localmente_
    - _Preservation: Preservation Requirements del design (acceso local, loopback-only, backend, WHITELIST, -Remove)_
    - _Requirements: 2.1, 2.2, 2.3, 2.4_

  - [ ] 3.2 Realizar el único cambio de código/documentación en README.md
    - Editar `README.md` sección 1 ("Arranque rápido") para que deje de presentar `--host 127.0.0.1` como la vía de acceso LAN
    - Documentar claramente ambos modos de arranque:
      - Solo local (loopback): `--host 127.0.0.1` (o `run.ps1 -BindHost 127.0.0.1`) → abrir `http://127.0.0.1:8000` en el propio PC
      - Acceso desde la red LAN: `run.ps1` (por defecto `0.0.0.0`) → usar la `http://<IP-LAN>:8000` que imprime el script; requiere abrir el puerto con `abrir_puerto.ps1` como Administrador
    - No modificar `run.ps1`, `abrir_puerto.ps1`, `backend/app.py`, `backend/core/config.py` ni `.env.example` (ya correctos)
    - _Bug_Condition: isBugCondition(input) del design (boundToLoopbackOnly, Causa 1 documental)_
    - _Expected_Behavior: expectedBehavior del design — instrucciones de arranque que no dejan al usuario en loopback por defecto_
    - _Requirements: 2.1, 2.2, 2.3_

  - [ ] 3.3 Verificar que el acceso LAN queda restaurado (Fix Checking)
    - **Property 1: Expected Behavior** - Acceso desde la LAN restaurado
    - **IMPORTANT**: Re-ejecutar las MISMAS sondas y aperturas de página de la tarea 1 — no inventar nuevas pruebas
    - Desde el navegador del cliente abrir `http://<IP-LAN-del-servidor>:8000` → la página carga
    - Confirmar que `http://<IP-LAN-del-servidor>:8000/api/status` responde desde el cliente
    - Confirmar que `http://<IP-LAN-del-servidor>:8000/api/config` responde desde el cliente
    - **EXPECTED OUTCOME**: La página y los endpoints responden al cliente LAN (confirma que el bug está corregido)
    - _Requirements: 2.1, 2.2, 2.3, 2.4_

  - [ ] 3.4 Verificar que el comportamiento preservado sigue intacto (Preservation Checking)
    - **Property 2: Preservation** - Acceso local y lógica del backend sin cambios
    - **IMPORTANT**: Re-ejecutar las MISMAS observaciones de la tarea 2 — no inventar nuevas pruebas
    - En el servidor, `http://127.0.0.1:8000` sigue cargando igual que antes del fix
    - El arranque loopback-only (`run.ps1 -BindHost 127.0.0.1`) sigue sirviendo solo en loopback
    - Lanzar un ataque simulado y confirmar que la mitigación, la WHITELIST, el honeypot, las métricas y la auditoría operan sin cambios
    - `abrir_puerto.ps1 -Remove` como Administrador sigue eliminando la regla `AgenteIA_Servidor_8000`
    - **EXPECTED OUTCOME**: Todas las observaciones siguen pasando (sin regresiones)
    - _Requirements: 3.1, 3.2, 3.3, 3.4, 3.5_

- [ ] 4. Checkpoint - Confirmar que todas las comprobaciones pasan
  - Confirmar acceso LAN restaurado (tarea 3.3) y comportamiento preservado (tarea 3.4)
  - Asegurar que todas las comprobaciones pasan; preguntar al usuario si surgen dudas
