"""Salas del chat: se entra con código y clave. Todo vive en memoria; al salir el último, la sala desaparece."""
import threading
import time

from argon2.exceptions import Argon2Error

MAX_FALLOS, ESPERA_FALLOS = 5, 15 * 60  # por usuario, sin importar la sala
MAX_ENTRADAS, VENTANA_ENTRADAS = 10, 60  # frena probar códigos uno tras otro


class NoEntra(Exception):
    """El mensaje se le muestra al usuario."""


class Salas:
    def __init__(self, hasher, reloj=time.monotonic):
        self.hasher, self.reloj = hasher, reloj
        self.salas = {}  # código -> {"clave": hash, "dentro": {conexión: usuario}}
        self.fallos, self.entradas = {}, {}
        self.candado = threading.Lock()

    def _recientes(self, registro, usuario, ventana):
        registro[usuario] = [t for t in registro.get(usuario, []) if t > self.reloj() - ventana]
        return registro[usuario]

    def entrar(self, codigo, clave, usuario, conexion):
        """Devuelve True si la sala es nueva. La primera persona le pone la clave."""
        if not codigo or not clave:
            raise NoEntra("El código de sala y la contraseña son obligatorios.")
        with self.candado:
            fallos = self._recientes(self.fallos, usuario, ESPERA_FALLOS)
            if len(fallos) >= MAX_FALLOS:
                raise NoEntra("Demasiadas contraseñas incorrectas. Espera 15 minutos.")
            entradas = self._recientes(self.entradas, usuario, VENTANA_ENTRADAS)
            if len(entradas) >= MAX_ENTRADAS:
                raise NoEntra("Demasiados intentos seguidos. Espera un minuto.")
            entradas.append(self.reloj())
            sala = self.salas.get(codigo)
            if sala:
                try:
                    self.hasher.verify(sala["clave"], clave)
                except Argon2Error:
                    fallos.append(self.reloj())
                    raise NoEntra("Contraseña incorrecta.") from None
            else:
                sala = self.salas[codigo] = {"clave": self.hasher.hash(clave), "dentro": {}}
            nueva = not sala["dentro"]
            sala["dentro"][conexion] = usuario
            return nueva

    def esta(self, codigo, conexion):
        with self.candado:
            return conexion in self.salas.get(codigo, {}).get("dentro", {})

    def salir(self, conexion, codigo=None):
        """Saca la conexión de una sala, o de todas si no se dice cuál. Devuelve los códigos de donde salió."""
        with self.candado:
            de = [c for c, s in self.salas.items() if conexion in s["dentro"] and codigo in (None, c)]
            for c in de:
                del self.salas[c]["dentro"][conexion]
                if not self.salas[c]["dentro"]:
                    del self.salas[c]
            return de
