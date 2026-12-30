"""Salas del chat: se entra con código y clave. Un código que no existe crea una sala nueva.

Todo vive en memoria y ningún mensaje se guarda. Al salir el último, la sala desaparece; si se le cayó
la conexión, se guarda el puesto dos minutos para que pueda volver."""
import re
import threading
import time

from argon2.exceptions import Argon2Error

MAX_FALLOS, ESPERA_FALLOS = 5, 15 * 60  # por usuario, sin importar la sala
MAX_ENTRADAS, VENTANA_ENTRADAS = 10, 60  # frena probar códigos uno tras otro
ESPERA_VUELTA = 120


def codigo_valido(codigo):
    return bool(re.fullmatch(r"[0-9A-F]{6}", codigo))


class NoEntra(Exception):
    """El mensaje se le muestra al usuario."""


class Salas:
    def __init__(self, hasher, reloj=time.monotonic):
        self.hasher, self.reloj = hasher, reloj
        self.salas = {}  # código -> {"clave": hash, "dentro": {conexión: usuario}, "vacia": desde cuándo}
        self.fallos, self.entradas = {}, {}
        self.candado = threading.Lock()

    def _recientes(self, registro, usuario, ventana):
        registro[usuario] = [t for t in registro.get(usuario, []) if t > self.reloj() - ventana]
        return registro[usuario]

    def entrar(self, codigo, clave, usuario, conexion):
        """Devuelve True si la sala es nueva. La primera persona le pone la clave."""
        if not codigo_valido(codigo):
            raise NoEntra("El código son 6 caracteres del 0 al 9 y de la A a la F.")
        if not clave:
            raise NoEntra("Falta la contraseña.")
        with self.candado:
            self._borrar_vacias()
            fallos = self._recientes(self.fallos, usuario, ESPERA_FALLOS)
            if len(fallos) >= MAX_FALLOS:
                raise NoEntra("Demasiadas contraseñas incorrectas. Espera 15 minutos.")
            entradas = self._recientes(self.entradas, usuario, VENTANA_ENTRADAS)
            if len(entradas) >= MAX_ENTRADAS:
                raise NoEntra("Demasiados intentos seguidos. Espera un minuto.")
            entradas.append(self.reloj())
            sala = self.salas.get(codigo)
            nueva = sala is None
            if sala:
                try:
                    self.hasher.verify(sala["clave"], clave)
                except Argon2Error:
                    fallos.append(self.reloj())
                    raise NoEntra("Contraseña incorrecta.") from None
            else:
                sala = self.salas[codigo] = {"clave": self.hasher.hash(clave), "dentro": {}, "vacia": None}
            sala["dentro"][conexion] = usuario
            sala["vacia"] = None
            return nueva

    def _borrar_vacias(self):
        for c in [c for c, s in self.salas.items() if s["vacia"] is not None and self.reloj() - s["vacia"] > ESPERA_VUELTA]:
            del self.salas[c]

    def esta(self, codigo, conexion):
        with self.candado:
            return conexion in self.salas.get(codigo, {}).get("dentro", {})

    def salir(self, conexion, menos=None, espera=False):
        """Saca la conexión de sus salas, menos una. Devuelve los códigos de donde salió."""
        with self.candado:
            de = [c for c, s in self.salas.items() if conexion in s["dentro"] and c != menos]
            for c in de:
                sala = self.salas[c]
                del sala["dentro"][conexion]
                if not sala["dentro"]:
                    if espera:
                        sala["vacia"] = self.reloj()
                    else:
                        del self.salas[c]
            return de
