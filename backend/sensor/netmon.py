"""Sensor de trafico de red REAL.

A diferencia del simulador (que fabrica eventos en memoria), este modulo observa
el trafico que entra de verdad a la maquina y lo convierte en SecurityEvent, de
modo que ataques reales desde otro PC (p. ej. "ping -t IP -l 60000" o un SYN
flood) disparen la deteccion del agente.

Dos backends, se elige automaticamente:

  1) raw  -> socket RAW de Windows con SIO_RCVALL. Captura cada paquete IP
             entrante, parsea la cabecera y emite eventos ICMP y TCP-SYN con la
             IP de origen REAL. Es el modo preferido. Requiere ejecutar como
             Administrador (igual que el modo windows del firewall).

  2) counter -> si no hay privilegios para el socket RAW, se cae a un monitor de
             contadores: mide cuantos paquetes ICMP/TCP entran por segundo
             (via la familia de contadores del sistema) y, si superan un umbral,
             emite una rafaga de eventos atribuida a la IP remota mas activa.
             No requiere Administrador, pero es menos preciso.

Nunca rompe el servidor: si algo falla, el sensor se desactiva en silencio.
Solo tiene sentido en Windows. Se activa con NETWORK_SENSOR=on en .env.
"""
from __future__ import annotations

import ctypes
import os
import socket
import struct
import subprocess
import threading
import time
from collections import defaultdict

from backend.core.models import EventType, SecurityEvent

# Puertos/IP propios que NO deben tratarse como ataque entrante util.
_LOOPBACK = {"127.0.0.1", "0.0.0.0", "::1", "[::1]", "::", "[::]"}


def _is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _local_ipv4s() -> set[str]:
    ips = set()
    try:
        host = socket.gethostname()
        for info in socket.getaddrinfo(host, None, socket.AF_INET):
            ips.add(info[4][0])
    except Exception:
        pass
    ips.add("127.0.0.1")
    return ips


class NetworkSensor:
    """Observa el trafico real y emite SecurityEvent al agente."""

    def __init__(self, emit, server_port: int = 8000, bind_ip: str | None = None):
        self.emit = emit
        self.server_port = int(server_port)
        self.bind_ip = bind_ip
        self._stop = False
        self._thread: threading.Thread | None = None
        self.mode = "off"
        self.status = "inactivo"
        self._local_ips = _local_ipv4s()
        self._seq = 0  # secuencia para que cada paquete sea un evento unico

    # ---- ciclo de vida ---------------------------------------------------
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop = False
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop = True

    def snapshot(self) -> dict:
        return {"mode": self.mode, "status": self.status}

    # ---- seleccion de backend -------------------------------------------
    def _run(self) -> None:
        try:
            if _is_admin():
                self._run_raw()
            else:
                self.mode = "counter"
                self.status = ("activo (modo contador, sin Administrador: detecta "
                               "volumen pero no IP exacta de cada paquete)")
                self._run_counter()
        except Exception as exc:  # jamas tumbar el server
            self.mode = "off"
            self.status = f"desactivado por error: {exc}"

    # ---- backend 1: socket RAW (preferido, requiere admin) ---------------
    def _pick_bind_ip(self) -> str:
        if self.bind_ip:
            return self.bind_ip
        # elige la IP LAN no loopback
        for ip in sorted(self._local_ips):
            if not ip.startswith("127.") and not ip.startswith("169.254."):
                return ip
        return "0.0.0.0"

    def _run_raw(self) -> None:
        bind_ip = self._pick_bind_ip()
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        try:
            s.bind((bind_ip, 0))
            s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            # SIO_RCVALL = 0x98000001: recibir todos los paquetes IP de la interfaz
            s.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        except Exception as exc:
            self.mode = "off"
            self.status = f"no se pudo abrir socket RAW ({exc}); usa el modo contador o ejecuta como Administrador"
            # intenta el fallback de contadores
            self.mode = "counter"
            self.status = "activo (modo contador; socket RAW no disponible)"
            self._run_counter()
            return

        self.mode = "raw"
        self.status = f"activo (captura real en {bind_ip})"
        s.settimeout(1.0)
        try:
            while not self._stop:
                try:
                    data, _addr = s.recvfrom(65535)
                except socket.timeout:
                    continue
                except Exception:
                    continue
                self._handle_packet(data)
        finally:
            try:
                s.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            except Exception:
                pass
            try:
                s.close()
            except Exception:
                pass

    def _next_seq(self) -> int:
        self._seq += 1
        return self._seq

    def _handle_packet(self, data: bytes) -> None:
        if len(data) < 20:
            return
        ver_ihl = data[0]
        ihl = (ver_ihl & 0x0F) * 4
        if ihl < 20 or len(data) < ihl:
            return
        proto = data[9]
        src_ip = socket.inet_ntoa(data[12:16])
        if src_ip in self._local_ips or src_ip in _LOOPBACK:
            return  # ignora trafico propio

        if proto == 1:  # ICMP
            self.emit(SecurityEvent(
                src_ip=src_ip, dst_ip="10.0.10.10",
                protocol="ICMP", event_type=EventType.ICMP,
                signature="NET-SENSOR ICMP real entrante",
                detail=f"ping/flood real #{self._next_seq()}",
            ))
        elif proto == 6:  # TCP
            if len(data) < ihl + 14:
                return
            # flags TCP estan en el byte 13 del segmento TCP
            tcp = data[ihl:]
            if len(tcp) < 14:
                return
            dst_port = struct.unpack("!H", tcp[2:4])[0]
            flags = tcp[13]
            syn = bool(flags & 0x02)
            ack = bool(flags & 0x10)
            # SYN sin ACK = intento de nueva conexion (patron de SYN flood)
            if syn and not ack:
                # no contamos las conexiones legitimas al panel web
                if dst_port == self.server_port:
                    return
                self.emit(SecurityEvent(
                    src_ip=src_ip, dst_ip="10.0.10.10",
                    dst_port=dst_port, protocol="TCP",
                    event_type=EventType.TCP_SYN,
                    signature="NET-SENSOR SYN real entrante",
                    detail=f"SYN a puerto {dst_port} #{self._next_seq()}",
                ))

    # ---- backend 2: contadores (sin admin) -------------------------------
    def _run_counter(self) -> None:
        """Sin privilegios para RAW: detecta picos de volumen de paquetes.

        Usa 'netstat -e' para leer paquetes recibidos totales. Si el ritmo
        supera un umbral, emite una rafaga de eventos ICMP atribuida a la IP
        remota con mas conexiones/trafico (aproximacion)."""
        prev = self._read_recv_packets()
        prev_t = time.time()
        while not self._stop:
            time.sleep(1.0)
            cur = self._read_recv_packets()
            now = time.time()
            if cur is None or prev is None:
                prev, prev_t = cur, now
                continue
            dt = max(0.001, now - prev_t)
            rate = (cur - prev) / dt
            prev, prev_t = cur, now
            # umbral: mas de 200 paquetes/seg entrantes sugiere flood
            if rate >= 200:
                attacker = self._busiest_remote_ip()
                n = min(300, int(rate))
                for i in range(n):
                    if self._stop:
                        break
                    self.emit(SecurityEvent(
                        src_ip=attacker or "0.0.0.0", dst_ip="10.0.10.10",
                        protocol="ICMP", event_type=EventType.ICMP,
                        signature="NET-SENSOR pico de trafico (contador)",
                        detail=f"~{int(rate)} pkt/s #{self._next_seq()}",
                    ))

    def _read_recv_packets(self) -> int | None:
        try:
            out = subprocess.run(
                ["netstat", "-e"], capture_output=True, text=True, timeout=5,
            ).stdout
            # linea "Bytes" / "Unicast packets" etc. Buscamos la fila de paquetes.
            for line in out.splitlines():
                low = line.lower()
                if "packet" in low or "paquet" in low:
                    nums = [int(x) for x in line.split() if x.isdigit()]
                    if nums:
                        return nums[0]  # primera columna = recibidos
        except Exception:
            return None
        return None

    def _busiest_remote_ip(self) -> str | None:
        try:
            out = subprocess.run(
                ["netstat", "-n"], capture_output=True, text=True, timeout=5,
            ).stdout
            counts: dict[str, int] = defaultdict(int)
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 3 and ":" in parts[2]:
                    remote = parts[2].rsplit(":", 1)[0]
                    remote = remote.strip("[]")
                    if (remote and remote not in self._local_ips and remote not in _LOOPBACK
                            and not remote.startswith("127.") and not remote.startswith("fe80")
                            and not remote.startswith("169.254.") and remote != "::1"):
                        counts[remote] += 1
            if counts:
                return max(counts, key=counts.get)
        except Exception:
            return None
        return None
