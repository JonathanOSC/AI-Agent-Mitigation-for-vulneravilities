# Bugfix Requirements Document

## Introduction

El servidor FastAPI (servido con uvicorn en el puerto 8000 sobre un host Windows) no es accesible desde otra máquina (el cliente) en la misma red LAN. El `ping` del cliente al servidor responde correctamente y la página carga bien en la propia máquina del servidor (`http://127.0.0.1:8000`), pero al abrir la página desde la otra máquina de la red la conexión falla.

El impacto es que la demo o el uso del agente queda limitado a la máquina local: ningún otro equipo de la red puede abrir la interfaz web ni consumir la API, pese a que el host es alcanzable por ICMP.

Hay tres causas raíz sospechadas, en orden de probabilidad:

1. **uvicorn enlazado a `127.0.0.1` (loopback)** en lugar de `0.0.0.0`, por seguir el arranque documentado en `README.md` (sección 1). Al escuchar solo en loopback, el servidor no acepta conexiones de otros hosts.
2. **Regla de entrada del Firewall de Windows para TCP 8000 no creada** porque `abrir_puerto.ps1` no se ejecutó como Administrador. El `ping` funciona porque ICMP está permitido, pero las conexiones TCP entrantes al puerto 8000 quedan bloqueadas.
3. **URL/IP incorrecta en el cliente** (por ejemplo, usar `127.0.0.1` en el cliente, o una IP de interfaz equivocada del servidor) en lugar de `http://<IP-LAN-del-servidor>:8000`.

Instrucciones de arranque en conflicto detectadas en el repositorio:
- `README.md` (sección 1) indica `python -m uvicorn backend.app:app --host 127.0.0.1 --port 8000` → enlaza SOLO a loopback → no alcanzable desde la LAN.
- `run.ps1` usa por defecto `-BindHost 0.0.0.0` → enlaza a todas las interfaces → SÍ alcanzable desde la LAN, y además imprime las URLs LAN a usar.

Nota adicional de contexto (no es la causa primaria): el agente de mitigación (`FIREWALL_MODE=sim|windows`) mantiene una WHITELIST (`127.0.0.1,192.168.10.20,10.0.10.1`). En modo `windows` el agente puede añadir reglas `netsh` reales de bloqueo por IP de origen. Si la IP del cliente no está en la whitelist y el agente la bloquea, eso también podría cortar el acceso; pero el síntoma primario (inaccesible desde el inicio) apunta a bind-host o al puerto de entrada del Firewall de Windows, no al agente de mitigación.

**Pasos de reproducción:**
1. En la máquina servidor (Windows), arrancar el servidor siguiendo el `README.md`: `python -m uvicorn backend.app:app --host 127.0.0.1 --port 8000`.
2. En la propia máquina servidor, abrir `http://127.0.0.1:8000` → la página carga correctamente.
3. Desde la máquina cliente en la misma LAN, hacer `ping <IP-LAN-del-servidor>` → responde correctamente.
4. Desde la máquina cliente, abrir `http://<IP-LAN-del-servidor>:8000` en el navegador → la conexión falla (no carga).

## Bug Analysis

### Current Behavior (Defect)

Qué ocurre actualmente cuando se dispara el bug.

1.1 WHEN el servidor se arranca siguiendo el README con `--host 127.0.0.1` THEN el servidor solo escucha en la interfaz loopback y rechaza/ignora las conexiones TCP provenientes de otras máquinas de la LAN
1.2 WHEN uvicorn enlaza a `0.0.0.0` pero no existe la regla de entrada del Firewall de Windows para TCP 8000 (porque `abrir_puerto.ps1` no se ejecutó como Administrador) THEN el sistema bloquea las conexiones TCP entrantes al puerto 8000 aunque el `ping` (ICMP) sí responda
1.3 WHEN el cliente abre una URL o IP incorrecta (por ejemplo `http://127.0.0.1:8000` en el propio cliente, o una IP de interfaz equivocada del servidor) THEN el navegador del cliente no alcanza el servidor y la página no carga
1.4 WHEN el cliente intenta abrir `http://<IP-LAN-del-servidor>:8000` mientras existe cualquiera de las condiciones anteriores THEN la página no carga en el cliente, pese a que el `ping` al servidor responde y la página sí carga localmente en el servidor

### Expected Behavior (Correct)

Qué debería ocurrir en su lugar.

2.1 WHEN el servidor se arranca para acceso en red THEN el servidor SHALL enlazar uvicorn a `0.0.0.0` (todas las interfaces) de modo que acepte conexiones de otras máquinas de la LAN
2.2 WHEN uvicorn enlaza a `0.0.0.0` en un host Windows THEN el sistema SHALL tener creada la regla de entrada del Firewall de Windows que permite TCP en el puerto 8000 (regla `AgenteIA_Servidor_8000`, creada ejecutando `abrir_puerto.ps1` como Administrador), de modo que se acepten las conexiones TCP entrantes
2.3 WHEN el cliente abre la página THEN el cliente SHALL usar la URL `http://<IP-LAN-del-servidor>:8000`, siendo `<IP-LAN-del-servidor>` una dirección IPv4 de red del servidor (no `127.0.0.1`, no `169.254.*`), tal como las que imprime `run.ps1`
2.4 WHEN el cliente abre `http://<IP-LAN-del-servidor>:8000` cumpliéndose las condiciones anteriores THEN el sistema SHALL servir la página correctamente al cliente, igual que se sirve localmente en el servidor

### Unchanged Behavior (Regression Prevention)

Comportamiento existente que debe preservarse.

3.1 WHEN se accede a `http://127.0.0.1:8000` desde la propia máquina servidor THEN el sistema SHALL CONTINUE TO servir la página correctamente
3.2 WHEN el usuario decide arrancar solo en local con `--host 127.0.0.1` (o `run.ps1 -BindHost 127.0.0.1`) THEN el sistema SHALL CONTINUE TO permitir ese arranque restringido a loopback como opción válida
3.3 WHEN el servidor opera (en local o en red) THEN el agente de respuesta a incidentes, los endpoints de la API, los ataques simulados, el honeypot, las métricas y la auditoría SHALL CONTINUE TO funcionar sin cambios
3.4 WHEN una IP legítima está en la WHITELIST (`127.0.0.1,192.168.10.20,10.0.10.1`) THEN el agente SHALL CONTINUE TO no bloquearla
3.5 WHEN `abrir_puerto.ps1 -Remove` se ejecuta como Administrador THEN el sistema SHALL CONTINUE TO eliminar la regla `AgenteIA_Servidor_8000` y dejar de exponer el puerto 8000
