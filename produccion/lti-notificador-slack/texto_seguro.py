"""Saneamiento y validacion de texto para Slack (compartido por las dos Lambdas del notificador).

Dos modos, a proposito distintos:
  * limpiar(): para datos que vienen de la base (nombres de activos, productos, explicacion del agente).
    QUITA lo peligroso y recorta; el mensaje se construye siempre.
  * es_seguro(): para la Lambda emisora. RECHAZA cualquier mensaje con caracteres peligrosos
    (defensa en profundidad: si el constructor fallara, el emisor no publica).

Amenazas cubiertas:
  * caracteres de control ASCII (manipulacion de terminales y logs);
  * Unicode bidireccional e invisible (Trojan Source, CVE-2021-42574): el texto se VE distinto de lo que dice;
  * separadores Unicode de linea/parrafo que rompen el formato de una sola linea.
"""
from __future__ import annotations

import re
import unicodedata

CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
CONTROL_CON_SALTOS = re.compile(r"[\x00-\x09\x0b\x0c\x0d-\x1f\x7f]")      # tambien \t y \r
ENGANOSO = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u2028\u2029]")

TITULO_MAX = 150        # limite de Slack para un bloque header (plain_text)
CUERPO_MAX = 3000       # limite de Slack para el texto de un bloque section


def limpiar(texto, maximo: int, *, una_linea: bool = False) -> str:
    """Normaliza (NFC), elimina caracteres peligrosos y recorta con elipsis."""
    if texto is None:
        return ""
    t = unicodedata.normalize("NFC", str(texto))
    t = ENGANOSO.sub("", t)
    t = t.replace("\r\n", "\n").replace("\r", "\n").replace("\t", " ")
    t = CONTROL.sub("", t)
    if una_linea:
        t = " ".join(t.split())
    t = t.strip()
    if len(t) > maximo:
        t = t[: max(0, maximo - 1)].rstrip() + "…"
    return t


def es_seguro(titulo, cuerpo) -> tuple[bool, str]:
    """Valida un mensaje listo para publicar. Devuelve (ok, motivo)."""
    if not isinstance(titulo, str) or not isinstance(cuerpo, str):
        return False, "tipos_invalidos"
    if not titulo.strip() or not cuerpo.strip():
        return False, "texto_vacio"
    if len(titulo) > TITULO_MAX or len(cuerpo) > CUERPO_MAX:
        return False, "longitud_excedida"
    if "\n" in titulo or CONTROL_CON_SALTOS.search(titulo):
        return False, "titulo_con_saltos_o_control"
    if CONTROL.search(cuerpo) or "\r" in cuerpo:
        return False, "cuerpo_con_control"
    if ENGANOSO.search(titulo) or ENGANOSO.search(cuerpo):
        return False, "unicode_enganoso"
    return True, "ok"
