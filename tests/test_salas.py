"""python -m unittest tests.test_salas  (desde la raíz; usa una carpeta temporal para logs y archivos)."""
import contextlib, io, os, sys, tempfile, unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ))
os.chdir(tempfile.mkdtemp(prefix="pychat-"))
os.environ.update(SECRET_KEY="solo-para-pruebas", USERS_JSON_LAST="[]")
with contextlib.redirect_stdout(io.StringIO()):
    import app as pychat
for n in ("ana", "beto", "carla"):
    pychat.users[n] = {"password": pychat.ph.hash("x"), "role": "usuario", "failed_attempts": 0, "last_attempt": None}
pychat.app.config["SESSION_COOKIE_SECURE"] = False  # el cliente de pruebas habla HTTP
pychat.limiter.enabled = False
pychat.login_manager.session_protection = None  # el cliente de WebSocket de pruebas no manda IP ni navegador


class Salas(unittest.TestCase):
    def setUp(self):
        self.reloj = [1000.0]
        if hasattr(pychat, "salas"):
            pychat.salas = pychat.Salas(pychat.ph, lambda: self.reloj[0])

    def cliente(self, nombre):
        http = pychat.app.test_client()
        http.post("/login", data={"usuario": nombre, "clave": "x"})
        c = pychat.socketio.test_client(pychat.app, flask_test_client=http)
        self.assertTrue(c.is_connected())
        return c

    def entrar(self, c, clave="buena-clave", sala="a1b2c3", **k):
        return c.emit("join", {"room": sala, "password": clave, **k}, callback=True) or {}

    def textos(self, c):
        return [m["args"]["msg"] for m in c.get_received() if m["name"] == "message"]

    def test_clave_correcta_errada_y_vacia(self):
        ana, beto = self.cliente("ana"), self.cliente("beto")
        self.assertTrue(self.entrar(ana)["ok"])
        ana.get_received()
        for mala in ("otra-clave", "", None, 5, "BUENA-CLAVE", "buena-clave" + "x" * 300):
            self.assertFalse(self.entrar(beto, mala).get("ok"), mala)
        ana.emit("message", {"room": "a1b2c3", "msg": "secreto"})
        self.assertEqual(self.textos(beto), [])
        self.textos(ana)
        self.assertTrue(self.entrar(beto)["ok"])
        self.assertEqual(self.textos(ana), ["👋 beto se ha unido."])

    def test_no_se_escribe_sin_haber_entrado(self):
        ana, beto = self.cliente("ana"), self.cliente("beto")
        self.entrar(ana); ana.get_received()
        beto.emit("message", {"room": "a1b2c3", "msg": "me colé"})
        self.assertEqual(self.textos(ana), [])

    def test_codigo_vacio_o_raro(self):
        ana = self.cliente("ana")
        for sala in ("", "  ", "!!!", None, ["a"]):
            self.assertFalse(self.entrar(ana, sala=sala).get("ok"), sala)
        self.assertFalse((ana.emit("join", "texto", callback=True) or {}).get("ok"))

    def test_cinco_fallos_y_espera(self):
        ana, beto, carla = map(self.cliente, ("ana", "beto", "carla"))
        self.entrar(ana)
        for _ in range(5): self.entrar(beto, "mala")
        self.assertIn("15 minutos", self.entrar(beto)["error"])  # ni con la correcta
        self.assertIn("15 minutos", self.entrar(self.cliente("beto"))["error"])  # ni reconectando
        self.assertTrue(self.entrar(carla)["ok"])  # los demás no se afectan
        self.reloj[0] += 15 * 60 + 1
        self.assertTrue(self.entrar(beto)["ok"])

    def test_no_se_barren_codigos(self):
        ana = self.cliente("ana")
        ok = [self.entrar(ana, sala=f"{i:06x}").get("ok") for i in range(12)]
        self.assertEqual(ok, [True] * 10 + [False] * 2)

    def test_salir_avisa_deja_de_recibir_y_la_sala_se_borra(self):
        ana, beto = self.cliente("ana"), self.cliente("beto")
        self.entrar(ana); self.entrar(beto); ana.get_received()
        beto.emit("leave", {"room": "a1b2c3"}); beto.get_received()
        self.assertEqual(self.textos(ana), ["👋 beto ha salido."])
        ana.emit("message", {"room": "a1b2c3", "msg": "hola"})
        self.assertEqual(self.textos(beto), [])
        ana.disconnect()
        self.assertTrue(self.entrar(beto, "clave-nueva")["ok"])  # chat nuevo, clave nueva


if __name__ == "__main__":
    unittest.main()
