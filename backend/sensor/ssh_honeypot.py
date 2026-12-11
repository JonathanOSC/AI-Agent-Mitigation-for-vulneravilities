"""Honeypot SSH: detector de fuerza bruta REAL.

Levanta un listener TCP en el puerto SSH (22 por defecto). No implementa el
protocolo SSH completo: su unico proposito es REGISTRAR intentos de conexion y
de login desde otras maquinas y convertirlos en eventos SSH_LOGIN_FAIL reales,
para que una herramienta de fuerza bruta real (ssh, Hydra, Ncrack...) desde otro
PC dispare la deteccion del agente.

Comportamiento:
  - Acepta la conexion entrante.
  - Envia un banner SSH falso ("SSH-2.0-...") para que el cliente intente
    continuar la negociacion/login, generando mas trafico (mas intentos).
  - Lee lo que el cliente envie (sin interpretarlo) y, por cada intento, emite
    un SecurityEvent SSH_LOGIN_FAIL con la IP de origen REAL.
  - Cierra la conexion. Cada reconexion del atacante = otro intento.

Seguridad: NO autentica a nadie ni ejecuta nada del cliente; solo cuenta. El
contenido recibido se trata como datos opacos. Se activa con SSH_HONEYPOT=on.
Escuchar en el puerto 22 puede requerir Administrador en algunos sistemas.
"""
from __future__ import annotations

import socket
import threading
import time

from backend.core.models import EventType, SecurityEvent

_BANNER = b"SSH-2.0-OpenSSH_8.9\r\n"


class SSHHoneypot:
    def __init__(self, emit, port: int = 22, bind_host: str = "0.0.0.0"):
        self.emit = emit
        self.port = int(port)
        self.bind_host = bind_host
        self._stop = False
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self.status = "inactivo"
        self.active = False

    # ---- ciclo de vida ---------------------------------------------------
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop = False
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop = True
        try:
            if self._sock:
                self._sock.close()
        except Exception:
            pass

    def snapshot(self) -> dict:
        return {"active": self.active, "port": self.port, "status": self.status}

    # ---- servidor --------------------------------------------------------
    def _serve(self) -> None:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((self.bind_host, self.port))
            s.listen(50)
            s.settimeout(1.0)
            self._sock = s
            self.active = True
            self.status = f"activo (escuchando intentos SSH en el puerto {self.port})"
        except Exception as exc:
            self.active = False
            self.status = (f"no se pudo abrir el puerto {self.port}: {exc}. "
                           "Puede requerir Administrador o estar ocupado.")
            return

        while not self._stop:
            try:
                conn, addr = s.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            except Exception:
                continue
            t = threading.Thread(target=self._handle, args=(conn, addr), daemon=True)
            t.start()

        try:
            s.close()
        except Exception:
            pass
        self.active = False
        self.status = "detenido"

    def _handle(self, conn: socket.socket, addr) -> None:
        src_ip = addr[0] if addr else "0.0.0.0"
        src_port = addr[1] if addr and len(addr) > 1 else 0
        try:
            conn.settimeout(3.0)
            # Banner SSH falso: invita al cliente a seguir (y a reintentar login)
            try:
                conn.sendall(_BANNER)
            except Exception:
                pass
            # Cada conexion es, como minimo, un intento de acceso no autorizado.
            self._emit_attempt(src_ip, src_port, note="conexion al servicio SSH")
            # Lee hasta 2 "lineas"/intentos de datos del cliente (p. ej. la
            # cadena de version y el inicio de negociacion/credenciales).
            for _ in range(2):
                try:
                    data = conn.recv(1024)
                except Exception:
                    break
                if not data:
                    break
                self._emit_attempt(src_ip, src_port,
                                   note="datos de autenticacion recibidos")
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def _emit_attempt(self, src_ip: str, src_port: int, note: str) -> None:
        if not self.emit:
            return
        try:
            self.emit(SecurityEvent(
                src_ip=src_ip, dst_ip="10.0.10.10",
                src_port=int(src_port) or 0, dst_port=self.port,
                protocol="TCP", event_type=EventType.SSH_LOGIN_FAIL,
                signature="SSH-HONEYPOT intento de acceso no autorizado",
                detail=f"{note} ({time.time():.3f})",
            ))
        except Exception:
            pass
