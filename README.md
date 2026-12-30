# 🌱 PiChat - Chat Corporativo + Almacenamiento Básico en Red  

[![Status](https://img.shields.io/badge/status-MVP-green)]()  
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)]()  
[![Flask](https://img.shields.io/badge/flask-2.x-black?logo=flask)]()  
[![Socket.IO](https://img.shields.io/badge/socket.io-Enabled-lightgrey?logo=socketdotio)]()  
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)  

🇨🇴 Proyecto desarrollado por **Santiago Potes Giraldo** – 2025  

---

## 📌 Descripción  

**PiChat** es un sistema ligero de:  
- ✅ **Chat corporativo en red local** con salas privadas y grupales (sin historial).  
- ✅ **MicroNAS**: módulo de almacenamiento básico de archivos en cuarentena.  
- ✅ **Autenticación con roles** (`administrator`, `cliente`, `usuario`).  
- ✅ **Seguridad**: contraseñas hasheadas con **Argon2**.  
- ✅ **Comunicación en tiempo real** vía **Flask-SocketIO**.  

Este software está pensado como un **MVP (Producto Mínimo Viable)** para entornos LAN: oficinas, hogares y laboratorios.  

---

## 🚀 Instalación  

Clona el repo:  
```bash
git clone https://github.com/SPotes22/Pichat.git
cd Pichat
```
Crea un entorno virtual e instala dependencias:
```
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```
Ejecuta el servidor:

```
cp env.example .env   # y pon tus claves
python app.py
```
El sistema quedará disponible en:

```
http://127.0.0.1:8080
```
Para usarlo desde otros equipos hace falta HTTPS (por ejemplo, Nginx delante): la sesión solo viaja cifrada.

🔑 Roles y Accesos

| Usuario | Rol | Clave |
|---|---|---|
| admin | administrator | `ADMIN_PASS` en `.env` |
| cliente | cliente | `CLIENT_PASS` en `.env` |
| usuario | usuario | `USR_PASS` en `.env` |

La clave que falte se inventa y se muestra en la terminal al arrancar.

🗂️ Funcionalidad de Archivos

Subir archivos: disponible para admin y cliente.

Descargar archivos: disponible para todos los usuarios autenticados.

Eliminar archivos: restringido a administrator.

Archivos se almacenan en la carpeta ./cuarentena/.

💬 Funcionalidad de Chat

- El código son 6 caracteres hexadecimales, de `000000` a `FFFFFF`.
- Si el código no existe, se crea una sala nueva y quien entra le pone la contraseña.
- Si la sala existe, hay que saber también la contraseña. Sin ella no se entra, no se lee y no se escribe.
- Si olvidas la contraseña, no se recupera: crea otro chat.
- La sala avisa quién entra y quién sale.
- Ningún mensaje se guarda. La sala desaparece cuando sale el último; si se cayó la conexión, espera dos minutos.
- Límites por usuario: 10 entradas por minuto, y 15 minutos de espera después de 5 contraseñas erradas.

Basado en Flask-SocketIO con soporte WebSockets.

🛡️ Seguridad
🔒 Contraseñas con Argon2.

🔑 Sesiones manejadas con Flask-Login.

🚫 Archivos almacenados en "cuarentena" para control previo a ejecución.

⚖️ Código distribuido bajo GPL-3.0-or-later.

📜 Licencia

PiChat - Chat Corporativo Almacenamiento-Básico en Red
Copyright (C) 2025 Santiago Potes Giraldo

This program is free software: you can redistribute it and/or modify it 
under the terms of the GNU General Public License as published by the 
Free Software Foundation, either version 3 of the License, or (at your 
option) any later version.

This program is distributed in the hope that it will be useful, but 
WITHOUT ANY WARRANTY; without even the implied warranty of 
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

🔗 GPL-3.0 License

🧪 Pruebas

```
python -m unittest tests.test_salas
```

El código que ya no se usa está en la rama `archivo-version-anterior`.
