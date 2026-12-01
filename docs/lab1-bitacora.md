# Laboratorio 1 — Bitácora de auditoría de la cadena de suministro

- **Autor/a:** Julio Checa
- **Repositorio:** https://github.com/jcheca-main/reportaudit-lab.
- **Sistema operativo y versión de Python usados:**

> Completa cada sección en el momento en que la guía te lo pide, no al final.
> Una bitácora escrita "de memoria" al terminar no sirve como evidencia.

---

## Parte B — Auditoría manual (antes de usar ninguna herramienta)

| # | Función | Línea | Qué sospechas | Dato de entrada (*source*) | Destino peligroso (*sink*) |
|---|---|---|---|---|---|
| 1 | buscar_reportes_cliente | 42 | posible inyección SQL; el dato del cliente se concatena con la consulta | cliente | cursor.execute(query) |
| 2 | convertir_a_pdf | 51 | posible inyección de comandos; el nombre del archivo se incorpora a un comando del sistema | archivo | os.system(comando) |
| 3 | cargar_configuracion | 33 | carga YAML con un Loader que puede construir objetos, no solo leer datos | config.yaml | yaml.load(f, Loader=yaml.Loader) |
| 4 | hash_password_legacy | 57 | MD5 es demasiado débil para proteger contraseñas | password | hashlib.md5(...) |
| 5 | notificar_cliente | 14,15,16,18 | credenciales expuestas en el repositorio | valores escritos directamente en el código | notificar_cliente |

**Impacto en el negocio:** para cada sospecha, explica en una frase qué
consecuencia tendría para ReportAudit y sus clientes si fuera real (qué datos,
qué sistema o qué credencial quedarían expuestos).

### Síntoma reproducido (Parte C.2)

- URL: `/reportes?cliente=o'brien_ltd`
- Navegador: `Internal Server Error`
- Terminal: `sqlite3.OperationalError: near "brien_ltd": syntax error`

---

## Matriz de detección (se completa a lo largo del laboratorio)

Marca ✓ (lo detectó, anota la regla) o ✗ (no lo detectó) en cada columna cuando
llegues a la parte correspondiente.

| Hallazgo | Manual (B) | SonarQube for IDE sin conexión (D) | SonarQube for IDE en Connected Mode (E) | SonarQube Cloud (F) | CodeQL (F) | Semgrep (G) | Trivy (K) |
|---|---|---|---|---|---|---|---|
| H1 Inyección SQL en `buscar_reportes_cliente` | ✓ | ✓ SQL Injection via unsanitized user input | ✓ SQL Injection via unsanitized user input | ✗ | n/a |  | n/a |
| H2 Inyección de comandos en `convertir_a_pdf` | ✓ | ✓ Command Injection via unsanitized user input | ✓ Command Injection via unsanitized user input | ✗ | n/a |  | n/a |
| H3 Deserialización YAML insegura en `cargar_configuracion` | ✓ | ✗ | ✗ | ✓ python.lang.security.deserialization.avoid-pyyaml-load.avoid-pyyaml-load | n/a |  | n/a |
| H4 Hash MD5 en `hash_password_legacy` | ✓ | ✓ S4790 | ✓ S4790 | ✓ python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5; también python.lang.security.audit.md5-used-as-password.md5-used-as-password | n/a |  | n/a |
| H5 Clave de API escrita en el código | ✓ | ✗ | ✗ | ✗ | ✗ |  |  |
| H6 Contraseña SMTP escrita en el código | ✓ | ✓ S2068 | ✓ S2068; aviso específico de secreto SMTP | ✗ | ✗ |  |  |

**Conclusión de la matriz** (Parte K): ¿alguna herramienta lo detectó todo? ¿Qué
te dice eso sobre depender de una sola herramienta?

---

## Parte I

Paquete: Werkzeug, en requirements.txt
Severidad: High, 7.5
Afectadas: versiones anteriores a 3.0.3
Corregida desde: 3.0.3
Dependabot está preparando una actualización para corregir 7 alertas relacionadas.

- Dependencia transitiva: `werkzeug==3.0.1`, incorporada por Flask (`flask==3.0.0` es directa en `requirements.in`).
- Actualización de seguridad propuesta en el PR #20; los cuatro checks pasaron. Se deja sin fusionar hasta la Parte M.

## Parte J — SBOM: el iceberg medido

En requirements.in hay 2 dependencias directas: Flask y PyYAML. En el SBOM aparecen 9 paquetes Python; por tanto, hay 7 transitivos. También aparecen 4 GitHub Actions, que proceden del workflow. Anota ese recuento en la tabla del SBOM de la bitácora.

---

## Parte J — Triage de vulnerabilidades de dependencias (Grype)

| Paquete | Versión | ¿Directa o transitiva? (usa `# via`) | CVE / GHSA | Severidad | Corregida en | ¿Explotable en ReportAudit? ¿Por qué? | Decisión |
|---|---|---|---|---|---|---|---|
|  |  |  |  |  |  |  |  |
| werkzeug | 3.0.1 | Transitiva (via flask) | CVE-2024-34069 / GHSA-2g68-c3qc-8985 | High | 3.0.3 | El servicio usa `debug=False`, por lo que el debugger vulnerable no está activado en su configuración actual. | Actualizar igualmente con Dependabot; documentar esta evaluación en el VEX. |
| werkzeug | 3.0.1 | Transitiva (via flask) | CVE-2024-49767 / GHSA-q34m-jh98-gwm2 | Medium | 3.0.6 | No parece explotable: no se usa `request.form` ni se procesan formularios multipart. | Actualizar con Dependabot. |
| werkzeug | 3.0.1 | Transitiva (via flask) | CVE-2024-49766 / GHSA-f9vj-2wh5-fj8j | Medium | 3.0.6 | No parece explotable aquí: requiere Windows con Python < 3.11 y `safe_join`, que la aplicación no usa. | Actualizar con Dependabot. |
| werkzeug | 3.0.1 | Transitiva (via flask) | CVE-2025-66221 / GHSA-hgf8-39gv-g3f2 | Medium | 3.1.4 | No parece explotable aquí: requiere rutas seguras de Windows (`safe_join`/`send_from_directory`), que no se usan. | Actualizar con Dependabot. |
| werkzeug | 3.0.1 | Transitiva (via flask) | CVE-2026-21860 / GHSA-87hc-h4r5-73f7 | Medium | 3.1.5 | No parece explotable aquí: requiere Windows y el uso de `safe_join`, que no aparece en `app/`. | Actualizar con Dependabot. |
| werkzeug | 3.0.1 | Transitiva (via flask) | CVE-2026-27199 / GHSA-29vq-49wr-vm6x | Medium | 3.1.6 | No parece explotable aquí: requiere Windows y el uso de `safe_join`, que no aparece en `app/`. | Actualizar con Dependabot. |
| werkzeug | 3.0.1 | Transitiva (via flask) | CVE-2026-102598 / GHSA-g6x2-hccm-hh4m | Medium | 3.1.9 | No parece explotable aquí: requiere Windows/NTFS y el uso de `safe_join`, que no aparece en `app/`. | Actualizar con Dependabot. |
| jinja2 | 3.1.2 | Transitiva (via flask) | CVE-2024-22195 / GHSA-h5c8-rqwp-cp95 | Medium | 3.1.3 | No parece explotable: no se renderizan plantillas ni se usa el filtro `xmlattr` en `app/`. | Actualizar con Dependabot. |
| jinja2 | 3.1.2 | Transitiva (via flask) | CVE-2024-34064 / GHSA-h75v-3vvj-5mfj | Medium | 3.1.4 | No parece explotable: no se renderizan plantillas ni se usa el filtro `xmlattr` en `app/`. | Actualizar con Dependabot. |
| jinja2 | 3.1.2 | Transitiva (via flask) | CVE-2024-56326 / GHSA-q2x7-8rv6-6q7h | Medium | 3.1.5 | No parece explotable: ReportAudit no ejecuta plantillas controladas por usuarios. | Actualizar con Dependabot. |
| jinja2 | 3.1.2 | Transitiva (via flask) | CVE-2025-27516 / GHSA-cpwx-vrp4-4pq7 | Medium | 3.1.6 | No parece explotable: ReportAudit no ejecuta plantillas controladas por usuarios. | Actualizar con Dependabot. |
| jinja2 | 3.1.2 | Transitiva (via flask) | CVE-2024-56201 / GHSA-gmj6-6f8f-6699 | Medium | 3.1.5 | No parece explotable: ReportAudit no ejecuta plantillas controladas por usuarios. | Actualizar con Dependabot. |
| flask | 3.0.0 | Directa (`requirements.in`) | CVE-2026-27205 / GHSA-68rp-wp8r-4726 | Low | 3.1.3 | No parece explotable: la aplicación no accede a `session`; el aviso depende del uso de sesiones y de cómo la caché maneja cookies. | Actualizar con Dependabot. |




---

## Parte L y M — Antes y después

| Medida | Antes | Después |
|---|---|---|
| Hallazgos de Semgrep en `app/` |  |  |
| Alertas abiertas de CodeQL (Security → Code scanning) |  |  |
| Vulnerabilidades en SonarQube Cloud (rama main) |  |  |
| Security Hotspots por revisar en SonarQube Cloud |  |  |
| Vulnerabilidades de Grype sobre el SBOM |  |  |
| Alertas abiertas de Dependabot |  |  |

Code scanning tras la corrección: 0 alertas abiertas y 4 cerradas en la rama main.

Tras fusionar el PR #20, se actualizaron Flask a 3.1.3, Jinja2 a 3.1.6 y Werkzeug a 3.1.9. El SBOM posterior incluye 14 componentes. Grype encontró 0 vulnerabilidades y Trivy encontró 0 vulnerabilidades y 0 secretos.

Evidencias: `docs/evidencias/sbom-despues.cyclonedx.json`, `docs/evidencias/grype-despues.txt` y `docs/evidencias/trivy-despues.txt`.

---

### Q.3 — Simulacro de divulgación privada

Un colaborador probó el formulario privado de GitHub con un informe sintético. El informe se recibió de forma privada y se cerró como simulacro, sin publicar un advisory ni abrir un issue público. No se incluyeron secretos ni detalles de una vulnerabilidad real.

## Parte R — Publicación y verificación de v1.0.0

La release [ReportAudit v1.0.0](https://github.com/jcheca-main/reportaudit-lab/releases/tag/v1.0.0) se generó desde la etiqueta anotada `v1.0.0` con el workflow `.github/workflows/publicar-version.yml`.

Incluye el archivo fuente, el SBOM CycloneDX, `SHA256SUMS` y las attestations de procedencia y del SBOM.

- `sha256sum -c SHA256SUMS`: comprobación correcta para el paquete y el SBOM.
- Procedencia: `Verification succeeded!`; repositorio `jcheca-main/reportaudit-lab`, workflow `.github/workflows/publicar-version.yml` y etiqueta `v1.0.0`.
- Attestation del SBOM CycloneDX: `Verification succeeded!`.
- Prueba de manipulación: al añadir `puerta trasera` a una copia del paquete, cambió su SHA-256 y GitHub no encontró una attestation para ese digest. La verificación falló, como se esperaba.

Evidencias: `docs/evidencias/release-v1.0.0-verificacion.png` y `docs/evidencias/release-v1.0.0-manipulacion.png`.

## Preguntas de comprobación (Sección 7 de la guía)

1.
2.
3.
4.
5.
6.
7.
8.
9.
10.
11.
12.

## Backlog del laboratorio (Issues)

| Issue | Título | PR o evidencia de cierre |
|---|---|---|
| #1 | Adopt an international pull request template | #14 |
| #2 | Run SAST (SonarQube Cloud and CodeQL) on every pull request | #15 |
| #3 | Block insecure commits with a Semgrep pre-commit hook | #16 |
| #4 | Enable Dependabot alerts and security updates | #17 |
| #5 | Remediate the findings of the security audit | #21 |
| #6 | Upgrade the vulnerable dependencies | #20 |
| #7 | Publish the audit log and the before/after evidence | #22 |
| #8 | Detect ReportAudit credentials in the whole Git history | #23 |
| #9 | Make SCA and secret scanning required checks on main | #24 |
| #10 | Publish a security policy and a private vulnerability reporting channel | #25 y #26 |
| #11 | Release v1.0.0 with an SBOM and signed provenance | #27, release v1.0.0 |
| #12 | Measure supply-chain maturity with OpenSSF Scorecard | |
