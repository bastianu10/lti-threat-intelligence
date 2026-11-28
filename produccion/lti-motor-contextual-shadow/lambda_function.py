"""Punto de entrada de Lambda para la integración v1.3 segura, SOLO LECTURA RDS.

No importar el adaptador alternativo lambda_adapter.py del paquete del compañero.
"""
from integration.lambda_handler import lambda_handler

__all__ = ["lambda_handler"]
