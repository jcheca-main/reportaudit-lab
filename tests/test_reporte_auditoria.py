from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

APP_DIR = Path(__file__).resolve().parents[1] / "app"
sys.path.insert(0, str(APP_DIR))

import reporte_auditoria


class ReporteAuditoriaTests(unittest.TestCase):
    def test_cargar_configuracion_usa_yaml_seguro(self):
        with tempfile.TemporaryDirectory() as temporal:
            archivo = Path(temporal) / "config.yaml"
            archivo.write_text("servicio:\n  nombre: Prueba\n", encoding="utf-8")

            resultado = reporte_auditoria.cargar_configuracion(archivo)

        self.assertEqual(resultado, {"servicio": {"nombre": "Prueba"}})

    def test_buscar_reportes_acepta_apostrofo_como_dato(self):
        with tempfile.TemporaryDirectory() as temporal:
            base_datos = Path(temporal) / "prueba.db"
            with sqlite3.connect(base_datos) as conexion:
                conexion.execute(
                    "CREATE TABLE reportes (id INTEGER, cliente TEXT, monto REAL)"
                )
                conexion.execute(
                    "INSERT INTO reportes VALUES (?, ?, ?)",
                    (1, "o'brien_ltd", 1500.0),
                )

            resultado = reporte_auditoria.buscar_reportes_cliente(
                "o'brien_ltd", str(base_datos)
            )

        self.assertEqual(resultado, [(1, "o'brien_ltd", 1500.0)])

    def test_convertir_a_pdf_usa_nombre_validado(self):
        with patch.object(reporte_auditoria.subprocess, "run") as ejecutar:
            resultado = reporte_auditoria.convertir_a_pdf("informe.html")

        self.assertEqual(resultado, "informe.html.pdf")
        ejecutar.assert_called_once_with(
            ["wkhtmltopdf", "informe.html", "informe.html.pdf"],
            check=False,
        )

    def test_convertir_a_pdf_rechaza_nombres_no_validos(self):
        for nombre in ("../informe.html", "informe final.html", "-opcion.html", "ñ.html"):
            with self.subTest(nombre=nombre):
                with self.assertRaises(ValueError):
                    reporte_auditoria.convertir_a_pdf(nombre)

    def test_convertir_a_pdf_avisa_si_falta_wkhtmltopdf(self):
        with patch.object(
            reporte_auditoria.subprocess,
            "run",
            side_effect=FileNotFoundError,
        ):
            with patch("builtins.print") as imprimir:
                resultado = reporte_auditoria.convertir_a_pdf("informe.html")

        self.assertEqual(resultado, "informe.html.pdf")
        imprimir.assert_called_once()

    def test_hash_password_usa_sal_y_hash_distintos(self):
        primero = reporte_auditoria.hash_password_legacy("prueba")
        segundo = reporte_auditoria.hash_password_legacy("prueba")

        sal, derivado = primero.split(":")
        self.assertEqual(len(sal), 32)
        self.assertEqual(len(derivado), 64)
        self.assertNotEqual(primero, segundo)

    def test_notificar_no_imprime_la_clave(self):
        with patch.object(
            reporte_auditoria, "NOTIFICATION_API_KEY", "valor-de-prueba"
        ):
            with patch("builtins.print") as imprimir:
                resultado = reporte_auditoria.notificar_cliente(
                    "cliente@example.test", "mensaje de prueba"
                )

        self.assertTrue(resultado)
        texto = imprimir.call_args.args[0]
        self.assertNotIn("valor-de-prueba", texto)
        self.assertIn("configured=True", texto)


if __name__ == "__main__":
    unittest.main()