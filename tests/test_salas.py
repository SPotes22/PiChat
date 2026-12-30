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

    def entrar(self, c, clave="buena-clave", sala="FFFFFF", **k):
        return c.emit("join", {"room": sala, "password": clave, **k}, callback=True) or {}

    def textos(self, c):
        return [m["args"].get("msg", m["args"].get("texto")) for m in c.get_received() if m["name"] == "message"]

    def test_clave_correcta_errada_y_vacia(self):
        ana, beto = self.cliente("ana"), self.cliente("beto")
        self.assertTrue(self.entrar(ana)["ok"])
        ana.get_received()
        for mala in ("otra-clave", "", None, 5, "BUENA-CLAVE", "buena-clave" + "x" * 300):
            self.assertFalse(self.entrar(beto, mala).get("ok"), mala)
        ana.emit("message", {"room": "FFFFFF", "msg": "secreto"})
        self.assertEqual(self.textos(beto), [])
        self.textos(ana)
        self.assertTrue(self.entrar(beto)["ok"])
        self.assertEqual(self.textos(ana), ["👋 beto se ha unido."])

    def test_no_se_escribe_sin_haber_entrado(self):
        ana, beto = self.cliente("ana"), self.cliente("beto")
        self.entrar(ana); ana.get_received()
        beto.emit("message", {"room": "FFFFFF", "msg": "me colé"})
        self.assertEqual(self.textos(ana), [])

    def test_codigo_vacio_o_raro(self):
        ana = self.cliente("ana")
        for sala in ("", "  ", "!!!", None, ["a"], "hola", "FFFFF", "FFFFFFF", "GGGGGG", "FFFFFF\n0", "١٢٣٤٥٦"):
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
        beto.emit("leave", {"room": "FFFFFF"}); beto.get_received()
        self.assertEqual(self.textos(ana), ["👋 beto ha salido."])
        ana.emit("message", {"room": "FFFFFF", "msg": "hola"})
        self.assertEqual(self.textos(beto), [])
        ana.emit("leave", {"room": "FFFFFF"})
        r = self.entrar(beto, "clave-nueva")  # chat nuevo, clave nueva
        self.assertEqual((r["ok"], r["nueva"]), (True, True))

    def test_un_codigo_que_no_existe_crea_una_sala_aparte(self):
        ana, beto = self.cliente("ana"), self.cliente("beto")
        self.entrar(ana); ana.get_received()
        r = self.entrar(beto, sala="FFFFFE")
        self.assertEqual((r["ok"], r["nueva"]), (True, True))
        ana.emit("message", {"room": "FFFFFF", "msg": "hola"})
        self.assertEqual((self.textos(ana), self.textos(beto)), (["hola"], ["👋 beto se ha unido."]))

    def test_mayusculas_y_una_sala_a_la_vez(self):
        ana, beto = self.cliente("ana"), self.cliente("beto")
        self.entrar(ana); r = self.entrar(beto, sala=" ffffff ")
        self.assertEqual((r["ok"], r["nueva"]), (True, False))
        self.entrar(beto, sala="00000A"); beto.get_received(); ana.get_received()
        ana.emit("message", {"room": "FFFFFF", "msg": "hola"})
        self.assertEqual(self.textos(beto), [])

    def test_si_se_cae_la_conexion_la_sala_espera_dos_minutos(self):
        ana, beto = self.cliente("ana"), self.cliente("beto")
        self.entrar(ana); ana.disconnect()
        self.assertFalse(self.entrar(beto, "otra-clave")["ok"])
        self.reloj[0] += 121
        self.assertTrue(self.entrar(beto, "otra-clave")["nueva"])

    def test_el_mensaje_llega_tal_cual(self):
        ana = self.cliente("ana"); self.entrar(ana); ana.get_received()
        malo = "<img src=x onerror=alert(1)> &lt; \"'"
        ana.emit("message", {"room": "FFFFFF", "msg": malo})
        self.assertEqual(self.textos(ana), [malo])


class Resto(unittest.TestCase):
    def sesion(self, rol):
        pychat.users["jefe"] = {"password": pychat.ph.hash("x"), "role": rol, "failed_attempts": 0, "last_attempt": None}
        c = pychat.app.test_client()
        c.post("/login", data={"usuario": "jefe", "clave": "x"})
        return c

    def test_eliminar_solo_por_post_y_solo_administrador(self):
        f = Path("cuarentena/mi nota.txt".replace(" ", "_")); f.write_text("x")
        self.assertEqual(self.sesion("cliente").post(f"/eliminar/{f.name}").status_code, 403)
        c = self.sesion("administrator")
        self.assertEqual(c.get(f"/eliminar/{f.name}").status_code, 405)
        self.assertTrue(f.exists())
        self.assertIn(f"/eliminar/{f.name}", c.get("/listar").text)
        self.assertEqual(c.post(f"/eliminar/{f.name}").status_code, 302)
        self.assertFalse(f.exists())

    def test_subir_descargar_y_salir_de_la_carpeta(self):
        c = self.sesion("cliente")
        self.assertEqual(c.get("/subir").status_code, 200)
        self.assertEqual(c.post("/subir", data={"archivo": (io.BytesIO(b"hola"), "../../ñandú (1).txt")}).status_code, 302)
        nombre, = [p.name for p in Path("cuarentena").iterdir()]
        with c.get(f"/descargar/{nombre}") as r:
            self.assertEqual(r.data, b"hola")
        Path("cuarentena", nombre).unlink()
        self.assertEqual(c.post("/subir", data={"archivo": (io.BytesIO(b"x"), "///")}).status_code, 400)

    def test_sin_puerta_de_emergencia_ni_claves_fijas(self):
        self.assertEqual(pychat.app.test_client().get("/emergency-setup").status_code, 404)
        os.environ["ADMIN_PASS"] = "puesta-por-mi"
        try:
            with contextlib.redirect_stdout(io.StringIO()) as visto:
                u = pychat.load_users_from_env()
        finally:
            del os.environ["ADMIN_PASS"]
        pychat.ph.verify(u["admin"]["password"], "puesta-por-mi")
        self.assertEqual(set(u), {"admin", "cliente", "usuario"})
        self.assertNotIn("puesta-por-mi", visto.getvalue())
        for n in ("cliente", "usuario"):
            with self.assertRaises(Exception):
                pychat.ph.verify(u[n]["password"], n + "123")


if __name__ == "__main__":
    unittest.main()
