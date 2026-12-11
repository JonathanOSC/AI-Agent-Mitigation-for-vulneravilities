# Agente Autónomo de IA para Respuesta a Incidentes de Ciberseguridad

Implementación funcional del proyecto *"Agente de inteligencia artificial para la
automatización del ciclo de respuesta ante incidentes de ciberseguridad"*
(Jonathan Felipe Ochoa Silva, Universidad Distrital Francisco José de Caldas).

El agente automatiza el ciclo completo **detectar → analizar → clasificar →
responder → verificar** para tres vectores de ataque:
**fuerza bruta SSH, denegación de servicio (DoS) y ransomware**.

Todo corre **localmente en tu PC**, sin VirtualBox, IPFire ni Snort obligatorios.
Las VMs del paper se sustituyen por un entorno controlado en Python que genera
los mismos eventos y aplica mitigación reversible.

---

## 1. Arranque rápido


La forma recomendada de arrancar es con **`run.ps1`**. Instala dependencias,
crea el `.env` si no existe, escucha en toda la red e **imprime las URLs LAN**
que debes abrir desde otros PCs.

```powershell
.\run.ps1
```

Si PowerShell bloquea el script por la politica de ejecucion:

```powershell
powershell -ExecutionPolicy Bypass -File run.ps1
```

- **En este PC**: abre **http://127.0.0.1:8000**.
- **Desde otro PC de la misma red**: abre una de las URLs que `run.ps1` imprime
  al arrancar (NO uses `127.0.0.1` desde el cliente).

> **Importante para el acceso desde otra maquina (LAN):** ademas de arrancar
> con `run.ps1`, debes **abrir el puerto 8000 en el Firewall de Windows**. Que
> el `ping` funcione NO significa que el puerto TCP 8000 este abierto. Ejecuta
> una vez, **como Administrador**:
>
> ```powershell
> powershell -ExecutionPolicy Bypass -File abrir_puerto.ps1
> ```
>
> Para quitar la regla al terminar: `.\abrir_puerto.ps1 -Remove`.

### Parametros y arranque manual

```powershell
.\run.ps1 -BindHost 127.0.0.1    # solo este PC (no accesible desde la red)
.\run.ps1 -Port 9000             # cambiar el puerto
```

Arranque manual (alternativa):

```powershell
pip install -r requirements.txt
copy .env.example .env
python -m uvicorn backend.app:app --host 0.0.0.0 --port 8000
```

---

## 2. Cómo probar los ataques

En la interfaz web hay cuatro botones:

| Botón | Qué hace | Clasificación esperada |
|---|---|---|
| ⚔️ Fuerza Bruta SSH | Genera ~150 intentos de login SSH fallidos | Fuerza Bruta → bloqueo DROP temporal |
| 🌊 DoS (SYN/ICMP) | Inunda con ~300 paquetes SYN/ICMP | DoS → rate-limiting |
| 🔒 Ransomware | Cifra 30 archivos señuelo del honeypot | Ransomware → aislamiento de subred |
| ✅ Tráfico legítimo | Peticiones HTTP de un cliente en la whitelist | Normal → sin acción (no se bloquea) |

El agente procesa en **ventanas de 5 segundos**, así que tras pulsar un botón
verás el incidente aparecer en 5-10 s. El panel muestra el ciclo completo,
la cadena de razonamiento, la acción aplicada, el MTTC y la verificación.

- **📊 Evaluar (30 episodios)**: ejecuta la campaña experimental del paper
  (10 episodios por ataque + 15 ventanas benignas = 45 instancias) y muestra
  matriz de confusión, exactitud, F1-score macro y MTTC.
- **♻️ Restaurar honeypot**: revierte el "cifrado" (borra los `.locked` y
  recrea los señuelos) para volver a probar ransomware.

---

## 3. Usar Gemini como LLM (opcional)

Por defecto el agente usa un **motor cognitivo local determinista** (no necesita
internet). Para activar el razonamiento con Gemini:

1. Consigue una API key en https://aistudio.google.com/apikey
2. Edita el archivo `.env`:
   ```
   GEMINI_API_KEY=tu_clave_aqui
   GEMINI_MODEL=gemini-1.5-flash
   ```
3. Reinicia el servidor.

El badge superior cambiará a `motor: gemini`. Si la key falta o Gemini falla,
el agente cae automáticamente al motor local (tolerancia a fallos).

---

## 4. Mapeo con el paper

| Componente del paper | Implementación aquí |
|---|---|
| VMs VirtualBox (atacante/víctima/firewall) | Entorno controlado en Python, un solo proceso |
| Hydra / hping3 / script ransomware | `backend/simulator/attacks.py` |
| Snort IDS + eventos de integridad | Eventos normalizados + `backend/simulator/honeypot.py` |
| Ingesta en ventanas de 5 s, dedup, JSON | `backend/agent/ingestion.py` |
| Motor cognitivo ReAct + LLM | `backend/agent/cognitive.py` + `backend/agent/llm.py` |
| Validación dual (Twin Minds) + whitelist | `PolicyGuard` en `cognitive.py` |
| Mitigación en IPFire (DROP/rate-limit/aislamiento) | `backend/agent/firewall.py` (sim o Windows real) |
| Verificación post-mitigación | `backend/agent/action.py` |
| Bitácora JSONL para auditoría | `data/audit.jsonl` |
| Métricas (exactitud, F1, MTTC, matriz) | `backend/agent/metrics.py` + `backend/evaluation.py` |

---

## 5. Firewall real (opcional, avanzado)

Por defecto `FIREWALL_MODE=sim`: las reglas viven en memoria, **no tocan tu
sistema**. Es lo recomendado y 100% seguro.

Si quieres que el agente aplique bloqueos **reales** en el Firewall de Windows:

1. En `.env`: `FIREWALL_MODE=windows`
2. Ejecuta el servidor **como Administrador** (netsh requiere privilegios).

Las reglas creadas (`AgenteIA_FW-xxxx`) son temporales y el agente las revierte
automáticamente al expirar su TTL. Úsalo solo si entiendes lo que hace.

> **Efecto real en los tres vectores (modo `windows`):** con `FIREWALL_MODE=windows`
> y el servidor como Administrador, el agente aplica una regla **real** de bloqueo
> (`netsh ... action=block`) de la IP atacante para los tres casos:
> **fuerza bruta** (DROP de la IP), **DoS** (contencion/DROP de la IP por saturacion)
> y **ransomware** (aislamiento de la IP real que origino el cifrado). La maquina
> atacante recibe el aviso de bloqueo via `/api/me` (banner en su navegador), igual
> que en fuerza bruta. Las IPs de la whitelist (incluida `127.0.0.1`) NUNCA se
> bloquean, para evitar autodenegacion de servicio en la demo local.

### TTL configurable por tipo de amenaza

El **TTL** (tiempo que una regla permanece activa antes de revertirse) se
puede ajustar desde `.env`, en segundos, por cada tipo de amenaza:

```
TTL_BRUTE_FORCE=300     # bloqueo de IP por fuerza bruta SSH
TTL_DOS=180             # rate-limiting por DoS
TTL_RANSOMWARE=600      # aislamiento de subred por ransomware
```

Si no defines estas variables se usan los valores por defecto del paper
(300 / 180 / 600 s). Un valor invalido o negativo tambien cae al valor por
defecto. Cambia los numeros y reinicia el servidor para aplicarlos.

### Notificaciones a Telegram

El agente puede avisarte por **Telegram** cada vez que aplica una mitigacion
(bloqueo de IP, rate-limiting o aislamiento). Se activa solo si defines las
dos variables en `.env`:

```
TELEGRAM_BOT_TOKEN=123456:tu_token_de_BotFather
TELEGRAM_CHAT_ID=987654321
```

Pasos:

1. En Telegram, habla con **@BotFather**, crea un bot y copia su **token**.
2. Escribe algo a tu bot (o anadelo a un grupo). Luego abre en el navegador
   `https://api.telegram.org/bot<TU_TOKEN>/getUpdates` y busca el valor de
   `"chat":{"id": ...}`: ese numero es tu **chat id**.
3. Pega ambos en `.env` y reinicia el servidor.

Para comprobar la conexion sin lanzar un ataque:

```powershell
curl.exe -X POST http://127.0.0.1:8000/api/telegram/test
```

Si Telegram falla o no esta configurado, **la mitigacion sigue funcionando
igual**: la notificacion es best-effort y nunca bloquea el agente. El token
nunca se escribe en logs.

### Detectar ataques de red REALES (sensor de red)

Por defecto los botones del panel generan ataques *simulados* en memoria.
Si quieres que el agente reaccione a **trafico real** desde otro PC (p. ej.
`ping -t IP -l 60000` o un SYN flood), activa el sensor de red en `.env`:

```
NETWORK_SENSOR=on
```

- Ejecuta el servidor **como Administrador** para captura precisa de la IP
  atacante (usa un socket RAW de Windows). Sin Administrador funciona en un
  modo por volumen, menos preciso.
- El sensor ignora el puerto del panel (8000) y el trafico propio, asi que
  no se auto-detecta ni corta el dashboard.
- Estado visible en `/api/config` bajo `network_sensor`.

---

## 6. Estructura del proyecto

```
backend/
  app.py                 API FastAPI + sirve el frontend
  core/
    config.py            configuración desde .env
    models.py            esquemas de eventos e incidentes
  agent/
    ingestion.py         ventanas de 5 s + normalización + dedup
    cognitive.py         ReAct (Gemini/local) + validación dual
    llm.py               cliente Gemini opcional
    firewall.py          mitigación reversible (sim / Windows)
    action.py            ejecución + verificación
    notifier.py          alertas a Telegram (opcional)
    metrics.py           exactitud, F1, MTTC, matriz de confusión
    orchestrator.py      ciclo continuo del agente
  simulator/
    attacks.py           generadores de ataque (fuerza bruta, DoS, ransomware)
    honeypot.py          directorio trampa monitoreado
  evaluation.py          campaña de 30 episodios
frontend/
  index.html, styles.css, app.js
data/
  audit.jsonl            bitácora de incidentes (se genera al correr)
  honeypot/              archivos señuelo (se generan al correr)
```

---

## 7. Endpoints de la API

| Método | Ruta | Descripción |
|---|---|---|
| GET | `/api/status` | Estado del agente, incidentes recientes, reglas activas, log en vivo |
| GET | `/api/config` | Configuración activa |
| POST | `/api/agent/start` · `/api/agent/stop` | Control del ciclo |
| POST | `/api/attack/brute_force` · `/dos` · `/ransomware` · `/benign` | Lanzar escenarios |
| POST | `/api/honeypot/restore` | Restaurar señuelos |
| GET | `/api/audit?limit=N` | Leer la bitácora JSONL |
| POST | `/api/evaluate` | Ejecutar la campaña de 30 episodios |

Todos aceptan `{"intensity": N}` opcional para ajustar la fuerza del ataque.
