"""Apartado de humor en ciberseguridad (renovado por el agente dedicado agente-chistes-ciber)."""
from __future__ import annotations

import random
import sqlite3
from datetime import date, datetime, timezone

CHISTES_BASE: list[tuple[str, str]] = [
    ("Mi contraseña es tan segura que ni yo puedo entrar a mi propia cuenta. A eso llamo Zero Trust.", "contraseñas"),
    ("—¿Tenés copia de seguridad?\n—Sí, en el mismo disco duro.\n—Entonces tenés dos formas de perder lo mismo al mismo tiempo.", "backups"),
    ("Un atacante entra a un bar y pide: `admin' OR '1'='1' --`. El barman le entrega las llaves de la caja y la escritura del local.", "web"),
    ("¿Por qué el hacker cruzó la calle? Porque le llegó un SMS diciendo que su paquete estaba retenido en la vereda de enfrente.", "phishing"),
    ("La regla de oro de las contraseñas es como la ropa interior: no la compartas, cambiala seguido y no la dejes pegada en un post-it en el monitor.", "contraseñas"),
    ("—Activá el 2FA.\n—¿Para qué si mi clave es el nombre de mi perro?\n—Justamente porque tu perro ya tiene cuenta en tres filtraciones.", "2fa"),
    ("No existe la nube: es simplemente la computadora de otra persona… que ojalá tenga actualizado el sistema operativo.", "nube"),
    ("En ciberseguridad solo hay dos tipos de empresas: las que hacen pruebas de restauración de backups y las que rezan.", "backups"),
    ("Le puse 'incorrecta' a mi contraseña para que, cuando me la olvide, la computadora me diga: «Tu contraseña es incorrecta».", "contraseñas"),
    ("El router de casa sigue con `admin / admin` desde 2016: técnicamente ya cuenta como patrimonio histórico de la red.", "routers"),
    ("—¿Cómo sabés que un correo es phishing?\n—Porque dice «Estimado cliente» y mi banco solo me habla con cariño cuando me cobra comisiones.", "phishing"),
    ("Un certificado TLS caducado es como un cartel de «cerrado por reformas»… pero en la puerta de tu tienda a las 10 de la mañana.", "web"),
    ("Actualizar el navegador el lunes te lleva 15 segundos. Recuperar tus cuentas el martes te lleva toda la semana.", "actualizaciones"),
    ("—Subí el `.env` a GitHub por error, pero ya lo borré en el siguiente commit.\n—Los bots que escanean GitHub lo descargaron hace 0,4 segundos. Rotá esas claves ya.", "secretos"),
    ("El QR pegado con cinta transparente encima del parquímetro no te cobra el estacionamiento: te cobra un máster acelerado en ciberseguridad.", "phishing"),
    ("Mi abuela tiene mejor criterio anti-phishing que muchos ejecutivos: si un desconocido le pide plata con urgencia, le corta el teléfono.", "concientizacion"),
    ("¿Qué hace un firewall cuando tiene frío? Se abriga con reglas `DENY ALL`.", "redes"),
    ("Un buen gestor de contraseñas te ahorra memorizar 80 claves y te evita poner `Verano2026!` en todas.", "contraseñas"),
    ("Conectarse al Wi-Fi «Café_Gratis_SinClave» para revisar el homebanking es como gritar tu PIN por el megáfono del local.", "wifi"),
    ("—¿Por qué le diste «Recordarme mañana» al parche de seguridad hace cuatro meses?\n—Porque todavía no llegó el mañana correcto.", "actualizaciones"),
]


def asegurar_semilla(conn: sqlite3.Connection) -> int:
    """Inserta los chistes base si la tabla está vacía o faltan entradas."""
    ts = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    nuevos = 0
    for texto, tema in CHISTES_BASE:
        cur = conn.execute(
            "INSERT OR IGNORE INTO chistes (texto, tema, activo, creado_en) VALUES (?, ?, 1, ?)",
            (texto, tema, ts),
        )
        nuevos += cur.rowcount
    return nuevos


def chiste_del_dia(conn: sqlite3.Connection) -> dict:
    """Devuelve un chiste rotativo determinista por día (cambia automáticamente cada jornada)."""
    asegurar_semilla(conn)
    filas = [dict(r) for r in conn.execute("SELECT id, texto, tema, creado_en FROM chistes WHERE activo=1 ORDER BY id").fetchall()]
    if not filas:
        return {"id": 0, "texto": "Actualizá tus contraseñas hoy (y reíte mañana).", "tema": "general"}
    idx = date.today().toordinal() % len(filas)
    return filas[idx]


def chiste_aleatorio(conn: sqlite3.Connection, excluir_id: int | None = None) -> dict:
    asegurar_semilla(conn)
    filas = [dict(r) for r in conn.execute("SELECT id, texto, tema, creado_en FROM chistes WHERE activo=1 ORDER BY id").fetchall()]
    candidatos = [f for f in filas if f["id"] != excluir_id] or filas
    return random.choice(candidatos)


def listar_chistes(conn: sqlite3.Connection) -> list[dict]:
    asegurar_semilla(conn)
    return [dict(r) for r in conn.execute("SELECT id, texto, tema, creado_en FROM chistes WHERE activo=1 ORDER BY id DESC").fetchall()]
