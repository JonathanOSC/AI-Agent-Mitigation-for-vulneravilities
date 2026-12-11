# Guia: Honeypot, ataques (fuerza bruta / DoS) y como verificar el bloqueo TCP

Este documento responde cuatro preguntas sobre el proyecto:

1. Para que sirve el honeypot y que pasa si lo quito.
2. Como funcionan en el codigo los ataques de fuerza bruta y DoS.
3. Como lanzar esos ataques "de verdad" por consola o con otras apps.
4. Como ver si el bloqueo del trafico TCP realmente ocurrio (Wireshark y alternativas).

> **Idea clave que debes entender primero.** En su estado actual, el proyecto
> **NO genera trafico de red real** para los ataques. Los "ataques" del panel
> crean objetos `SecurityEvent` en memoria y se los pasan directamente al agente.
> No se abre ningun socket ni sale ningun paquete por la tarjeta de red. Esto
> explica por que, aunque el agente "bloquee" una IP, no veras nada en Wireshark
> si solo usas los botones del panel: no hubo paquetes que capturar.

---

## 1. El honeypot: para que sirve y que pasa si lo quitas

### Que es aqui
El honeypot (`backend/simulator/honeypot.py`) es un **directorio trampa**
(`data/honeypot/`) con 30 archivos senuelo (`documento_000.txt` ...). Un hilo
vigila ese directorio cada 0.15 s comparando fechas de modificacion (`mtime`) y
detectando archivos que cambian o desaparecen (renombrados a `.locked`).

### Para que sirve
Es el **sensor del escenario de ransomware**. El proyecto no tiene un ransomware
real; simula el "cifrado" reescribiendo y renombrando los senuelos. Cada cambio
que el honeypot detecta se convierte en un evento `file_modified` que se envia al
agente. Cuando hay muchos cambios en poco tiempo (umbral: 12 por ventana), el
agente clasifica "Ransomware" y responde con aislamiento.

En resumen: **el honeypot es lo que hace observable el ataque de ransomware.**
Fuerza bruta y DoS NO dependen del honeypot (esos eventos los crea directamente
`attacks.py`).

### Que pasa si lo quitas
- El escenario de **ransomware deja de funcionar**: sin honeypot no hay quien
  detecte los cambios de archivos, asi que no se generan eventos `file_modified`
  y el agente nunca clasificara "Ransomware".
- **Fuerza bruta y DoS siguen funcionando** igual, porque no usan el honeypot.
- Hay que quitar tambien el cableado en `backend/app.py`
  (`honeypot = Honeypot(...)`, `honeypot_restore`, y la atribucion de IP en
  `/api/attack/ransomware`) o el arranque fallara por referencias a un objeto
  que ya no existe.
- La campania de evaluacion (`/api/evaluate`) que incluye ransomware quedaria
  incompleta o habria que ajustarla.

Conclusion: puedes quitarlo si solo te interesan fuerza bruta y DoS, pero
perderias el tercer escenario del proyecto.

---

## 2. Como funcionan los ataques en el codigo

Archivo: `backend/simulator/attacks.py`. Los tres metodos corren en un hilo y
llaman a `self.emit(evento)`, que inyecta el evento en el buffer del agente.
**No tocan la red.**

### Fuerza bruta SSH  (`brute_force`)
```text
Genera `intensity` eventos (por defecto 150) de tipo ssh_login_fail,
repartidos en ~6 s, todos desde la IP atacante hacia el puerto 22.
```
- Cada evento: `event_type=ssh_login_fail`, `dst_port=22`, firma
  "SSH-BRUTE intento de login fallido".
- El agente cuenta los fallos por ventana; si superan el umbral (10), clasifica
  "Fuerza Bruta" y responde con **bloqueo de IP**.

### DoS  (`dos`)
```text
Genera `intensity` eventos (por defecto 300) repartidos en ~6 s. Cada evento es,
al azar, un SYN TCP (60%) o un ICMP (40%), desde la IP atacante.
```
- Cada evento: `event_type=tcp_syn` o `icmp`, firma "DOS rafaga volumetrica".
- El agente suma SYN+ICMP por ventana; si superan el umbral (40), clasifica
  "DoS" y responde con contencion de la IP.

### Que IP se usa como atacante
- Por defecto, la IP del paper (`192.168.10.10`).
- Si lanzas desde el panel con `use_real_ip=true` (valor por defecto en la app),
  se usa la **IP real** del PC que hace la peticion HTTP. Asi el agente puede
  bloquear al atacante real en modo `windows`.

---

## 3. Como lanzar los ataques "de verdad" (consola / otras apps)

Hay dos niveles. Elige segun lo que quieras demostrar.

### Nivel A — Disparar los escenarios del proyecto por API (sin trafico real)
Esto usa el simulador interno: es lo mismo que pulsar los botones, pero desde
consola u otra maquina. Util para la demo y para que el agente bloquee la IP de
quien llama. Sigue SIN generar paquetes de ataque reales.

Desde el PC cliente (ajusta la IP del servidor):

```powershell
# Fuerza bruta
curl.exe -X POST http://IP-DEL-SERVIDOR:8000/api/attack/brute_force -H "Content-Type: application/json" -d "{}"

# DoS
curl.exe -X POST http://IP-DEL-SERVIDOR:8000/api/attack/dos -H "Content-Type: application/json" -d "{}"

# Con intensidad personalizada
curl.exe -X POST http://IP-DEL-SERVIDOR:8000/api/attack/dos -H "Content-Type: application/json" -d "{\"intensity\": 500}"
```

Comprobar si tu IP quedo bloqueada:
```powershell
curl.exe http://IP-DEL-SERVIDOR:8000/api/me
```

### Nivel B — Generar trafico de ataque REAL (lo que si se ve en Wireshark)
El proyecto actual no lo hace solo. Si quieres paquetes reales para capturarlos,
usa herramientas externas desde el PC atacante contra la IP del servidor. Esto es
para un entorno de laboratorio tuyo; usalo solo contra equipos propios.

- **Fuerza bruta SSH real**: requiere un servicio SSH escuchando en el servidor
  (p. ej. OpenSSH). Herramientas tipicas del paper: Hydra, Ncrack, Medusa.
  Ejemplo conceptual con Hydra:
  ```bash
  hydra -l admin -P lista_passwords.txt ssh://IP-DEL-SERVIDOR
  ```
- **DoS / flood real**: hping3 (Linux) o herramientas equivalentes generan SYN
  o ICMP floods:
  ```bash
  # SYN flood al puerto 8000
  sudo hping3 -S -p 8000 --flood IP-DEL-SERVIDOR
  # ICMP flood (equivalente a muchos ping)
  sudo hping3 -1 --flood IP-DEL-SERVIDOR
  ```
- **Ping manual** (la prueba mas simple de conectividad ICMP):
  ```powershell
  ping IP-DEL-SERVIDOR
  ```

> Importante: hoy el agente **no "ve" este trafico real** (no hay un sniffer que
> convierta paquetes en `SecurityEvent`). El Nivel B sirve para dos cosas:
> (a) comprobar con Wireshark que una regla de bloqueo del Firewall de Windows
> realmente corta los paquetes; y (b) como base si mas adelante conectas una
> fuente de eventos real al agente. Para que el agente reaccione automaticamente
> hoy, usa el Nivel A.

---

## 4. Como ver si el bloqueo del trafico TCP (o ICMP) realmente ocurrio

Recuerda: el bloqueo real solo se aplica en **modo `windows`**
(`FIREWALL_MODE=windows` en `.env` y servidor ejecutado como Administrador). En
modo `sim` las reglas viven en memoria y no tocan la red, asi que Wireshark no
mostrara ninguna diferencia.

El agente crea dos reglas por bloqueo:
- Una **TCP** que corta todos los puertos MENOS el del panel (8000), para que la
  victima pueda seguir viendo la pantalla de bloqueo.
- Una **ICMPv4** que corta el ping.

### Opcion 1 — Wireshark (lo mas visual)
1. En el **PC atacante**, abre Wireshark y captura en la interfaz de red que usas
   para llegar al servidor.
2. Aplica un filtro para ver solo el trafico con el servidor, por ejemplo:
   ```text
   ip.addr == IP-DEL-SERVIDOR
   ```
   Para ver solo TCP del puerto bloqueado (p. ej. 80):  `tcp.port == 80 && ip.addr == IP-DEL-SERVIDOR`
   Para ver solo ICMP (ping):  `icmp && ip.addr == IP-DEL-SERVIDOR`
3. Genera trafico real (Nivel B): un `ping` o un `hping3` contra el servidor.
4. Lanza el ataque que provoque el bloqueo (Nivel A) y observa:
   - **Antes del bloqueo**: veras el ida y vuelta (p. ej. ICMP echo request +
     echo reply; o SYN -> SYN,ACK).
   - **Despues del bloqueo**: desde el atacante seguiras viendo tus **envios**
     (SYN que reenvias, echo request del ping), pero **dejaran de llegar las
     respuestas** del servidor, porque su Firewall las descarta (DROP). En el
     ping veras "Request timed out".
   > Nota: una regla `block` de Windows **descarta** el paquete en el servidor
   > (no manda RST ni "destination unreachable"), asi que el sintoma es
   > *ausencia de respuesta*, no un rechazo explicito.

### Opcion 2 — ping (la mas rapida, sin instalar nada)
Desde el PC atacante:
```powershell
ping -t IP-DEL-SERVIDOR
```
Cuando el agente aplique el bloqueo, el ping pasara de "Reply from ..." a
"Request timed out". Al expirar el TTL de la regla, el ping vuelve a responder.

### Opcion 3 — Test-NetConnection (TCP, en PowerShell, sin instalar nada)
Prueba un puerto TCP concreto desde el atacante:
```powershell
# Un puerto que SI se bloquea (p. ej. 80):
Test-NetConnection IP-DEL-SERVIDOR -Port 80
# El puerto del panel (8000) debe seguir OK aunque estes bloqueado:
Test-NetConnection IP-DEL-SERVIDOR -Port 8000
```
`TcpTestSucceeded: False` en el puerto bloqueado y `True` en el 8000 confirma que
el bloqueo es selectivo (corta el ataque pero deja ver la pantalla de bloqueo).

### Opcion 4 — Ver las reglas en el propio servidor
En el servidor (PowerShell como Administrador):
```powershell
netsh advfirewall firewall show rule name=all | findstr AgenteIA
```
Veras las reglas `AgenteIA_FW-XXXX-tcp` y `AgenteIA_FW-XXXX-icmp` mientras el
bloqueo esta activo; desaparecen al expirar el TTL.

### Opcion 5 — El propio panel
- La seccion "IPs bloqueadas" del dashboard muestra la IP, el tipo de accion, el
  estado del SO (`aplicado: bloqueo real ...`) y el tiempo restante.
- El navegador de la maquina atacante muestra la **pantalla roja** de bloqueo
  (via `/api/me`), porque el puerto 8000 se deja abierto a proposito.

---

## Resumen rapido

| Pregunta | Respuesta corta |
|---|---|
| Para que sirve el honeypot | Es el sensor del escenario de ransomware (detecta cifrado de senuelos). |
| Si lo quito | Pierdes ransomware; fuerza bruta y DoS siguen funcionando. |
| Como son los ataques en el codigo | Inyectan `SecurityEvent` en memoria; NO generan trafico de red real. |
| Lanzarlos por consola | Nivel A: `curl` a `/api/attack/...`. Nivel B: hping3/Hydra/ping para trafico real. |
| Ver el bloqueo TCP | Wireshark, `ping`, `Test-NetConnection`, `netsh ... findstr AgenteIA`, o el panel. Solo en modo `windows`. |


---

## Apendice: "hago ping y el servidor lo lee pero no lo detiene"

Esto tiene una explicacion de volumen, no de bug:

- `ping -t IP` envia **~1 paquete por segundo** por terminal. Con 5 terminales
  son ~5 ICMP/seg = ~25 por ventana de 5 s. No es un "flood" real.
- El umbral de DoS por defecto es alto (40 por ventana) porque esta pensado para
  un flood de verdad (miles de paquetes/seg con hping3 `--flood`).
- Por eso el sensor **capta** los ICMP (los ves en el log en vivo) pero el agente
  los clasifica como **Normal** y no bloquea.

### Como hacer que tus `ping` lo disparen
El umbral ahora es configurable en `.env`:

```
DOS_PACKETS=15        # baja la sensibilidad para la demo con ping
BRUTE_FORCE_FAILS=10
RANSOMWARE_MODS=12
```

Con `DOS_PACKETS=15`, varias terminales con `ping -t` superan el umbral y el
agente clasifica DoS y bloquea. Sube el numero si tienes falsos positivos.

Ademas, ahora el **volumen manda sobre Gemini**: si el numero de paquetes supera
el umbral, se clasifica DoS aunque el LLM lo considere trafico normal. Un flood es
un hecho de datos, no una interpretacion.

### Para una demo mas realista (flood de verdad)
Desde el PC atacante, en lugar de `ping -t`, usa un flood:

```bash
# SYN flood (miles de paquetes/seg) a un puerto que NO sea el panel
sudo hping3 -S -p 80 --flood IP-DEL-SERVIDOR
# ICMP flood
sudo hping3 -1 --flood IP-DEL-SERVIDOR
```
Un flood supera cualquier umbral razonable al instante.

### Requisito para bloqueo real
Recuerda arrancar el servidor **como Administrador**: solo asi el sensor usa el
modo `raw` (IP exacta del atacante) y el firewall aplica el bloqueo real. Tras
cambiar el `.env`, **reinicia el servidor** para que tome los nuevos umbrales.


---

## Apendice: fuerza bruta REAL (honeypot SSH)

El sensor de red capta ICMP y SYN, pero NO distingue intentos de login SSH. Para
detectar **fuerza bruta real** se anade un honeypot SSH: un listener en el puerto
22 que registra cada intento de conexion/login y lo convierte en eventos
`SSH_LOGIN_FAIL` reales.

### Activar
En `.env`:
```
SSH_HONEYPOT=on
SSH_HONEYPOT_PORT=22
```
Reinicia el servidor. Escuchar en el puerto 22 puede requerir **Administrador**
(y que no haya otro servicio SSH ocupando el puerto). Puedes usar otro puerto,
p. ej. `SSH_HONEYPOT_PORT=2222`, y apuntar el atacante ahi.

### Probar desde el otro PC
Cualquier herramienta que se conecte al puerto genera intentos:

```bash
# Con cliente ssh (cada reintento es un intento):
ssh admin@192.168.1.20

# Con Hydra (fuerza bruta de diccionario real):
hydra -l admin -P passwords.txt ssh://192.168.1.20

# Incluso un bucle de conexiones TCP lo dispara:
```
```powershell
1..15 | ForEach-Object { Test-NetConnection 192.168.1.20 -Port 22 -WarningAction SilentlyContinue | Out-Null }
```

Tras superar el umbral `BRUTE_FORCE_FAILS` por ventana, el agente clasifica
**Fuerza Bruta**, bloquea la IP del atacante (modo windows + Administrador) y
envia Telegram. Si pruebas desde el propio servidor (127.0.0.1) se VETA por la
whitelist; usa el otro PC para ver el bloqueo real.

### Nota de seguridad
El honeypot NO autentica ni ejecuta nada del cliente: solo cuenta intentos y
cierra. El contenido recibido se trata como datos opacos.
