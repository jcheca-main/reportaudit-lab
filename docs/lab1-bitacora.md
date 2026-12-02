# Laboratorio 1 — Bitácora de auditoría de la cadena de suministro

- **Autor/a:** Julio Checa
- **Repositorio:** https://github.com/jcheca-main/reportaudit-lab
- **Sistema operativo y versión de Python usados:** Ubuntu 24.04 en WSL2; Python 3.12.3

> Completa cada sección en el momento en que la guía te lo pide, no al final.
> Una bitácora escrita «de memoria» al terminar no sirve como evidencia.

---

## Parte B — Auditoría manual

| Hallazgo | Función o elemento | Línea inicial | Qué sospecho | Dato de entrada (*source*) | Destino peligroso (*sink*) |
|---|---|---:|---|---|---|
| H1 | `buscar_reportes_cliente` | 42 | El dato del cliente se concatena con la consulta SQL. | `nombre_cliente` | `cursor.execute(query)` |
| H2 | `convertir_a_pdf` | 51 | El nombre del archivo se incorpora a un comando del sistema. | `nombre_archivo` | `os.system(comando)` |
| H3 | `cargar_configuracion` | 33 | El Loader de YAML puede construir objetos, no solo leer datos. | `config.yaml` | `yaml.load(f, Loader=yaml.Loader)` |
| H4 | `hash_password_legacy` | 57 | MD5 no es adecuado para proteger contraseñas. | `password` | `hashlib.md5(...)` |
| H5 | `NOTIFICATION_API_KEY` | 21 | Clave de API escrita en el código y presente en el historial Git. | Valor de la clave | Credencial expuesta en el repositorio |
| H6 | `SMTP_PASSWORD` | 22 | Contraseña SMTP escrita en el código y presente en el historial Git. | Valor de la contraseña | Credencial expuesta en el repositorio |

### Impacto en el negocio

- **H1:** un atacante podría consultar reportes de otros clientes o manipular la consulta a la base de datos.
- **H2:** un atacante podría intentar ejecutar comandos en el equipo que presta el servicio.
- **H3:** un YAML malicioso podría ejecutar código al cargar la configuración.
- **H4:** las contraseñas almacenadas con MD5 podrían recuperarse con relativa facilidad.
- **H5:** quien obtuviera la clave podría abusar del servicio de notificaciones asociado.
- **H6:** quien obtuviera la contraseña podría usar la cuenta SMTP para enviar mensajes no autorizados.

### Síntoma reproducido (Parte C.2)

- **URL:** `/reportes?cliente=o'brien_ltd`
- **Navegador:** `Internal Server Error`
- **Terminal:** `sqlite3.OperationalError: near "brien_ltd": syntax error`

El apóstrofo rompía la consulta porque el valor del cliente se concatenaba directamente en el SQL. El error confirma que la entrada llegaba a la consulta sin parametrizar.

---

## Partes D y E — Análisis con SonarQube for IDE

En el modo sin conexión, SonarQube for IDE señaló la inyección SQL, la inyección de comandos, el uso de MD5 y la posible contraseña codificada (`S2068`). En Connected Mode aparecieron hallazgos relacionados con SQL y comandos, además de los avisos sobre credenciales y hash.

Los resultados muestran que el análisis del IDE depende de las reglas disponibles y de la conexión configurada. Por eso se compararon con SonarQube Cloud, CodeQL y Semgrep.

---

## Parte F — Análisis en la nube

El workflow de GitHub Actions ejecuta SonarQube Cloud y CodeQL en los cambios enviados a `main` y en los Pull Requests.

Durante la configuración, SonarQube Cloud respondió `HTTP 403` al consultar los metadatos de JRE. Tras actualizar el secreto `SONAR_TOKEN` y repetir la ejecución, el análisis funcionó. CodeQL también se ejecutó en el pipeline.

Después de corregir el código, GitHub Code scanning mostró **0 alertas abiertas y 4 cerradas** en `main`. El desglose de esas cuatro alertas por hallazgo no quedó registrado aquí.

---

## Matriz de detección

✓ significa detectado; ✗, no detectado. Si el desglose por herramienta no quedó guardado, se indica expresamente en lugar de atribuirle una regla sin evidencia.

| Hallazgo | Manual (B) | SonarQube IDE sin conexión (D) | SonarQube IDE Connected Mode (E) | SonarQube Cloud (F) | CodeQL (F) | Semgrep (G/H) | Trivy (K) |
|---|---|---|---|---|---|---|---|
| H1 Inyección SQL | ✓ | ✓ SQL Injection via unsanitized user input | ✓ SQL Injection via unsanitized user input | ✗ según la matriz inicial | El análisis se ejecutó; no se conservó el desglose por hallazgo | ✗; no apareció en el análisis compartido | n/a |
| H2 Inyección de comandos | ✓ | ✓ Command Injection via unsanitized user input | ✓ Command Injection via unsanitized user input | ✓ Command Argument Injection via URL query parameter | El análisis se ejecutó; no se conservó el desglose por hallazgo | ✗; no apareció en el análisis compartido | n/a |
| H3 YAML inseguro | ✓ | ✗ | ✗ | No consta el resultado individual | El análisis se ejecutó; no se conservó el desglose por hallazgo | ✓ `python.lang.security.deserialization.avoid-pyyaml-load.avoid-pyyaml-load` | n/a |
| H4 MD5 | ✓ | ✓ S4790 | ✓ S4790 | No consta el resultado individual | El análisis se ejecutó; no se conservó el desglose por hallazgo | ✓ `python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5` y `python.lang.security.audit.md5-used-as-password.md5-used-as-password` | n/a |
| H5 Clave de API | ✓ | ✗ | ✗ | ✗ según la matriz inicial | ✗ según la matriz inicial | ✗; no apareció en el análisis compartido | No consta detección individual |
| H6 Contraseña SMTP | ✓ | ✓ S2068 y aviso de posible secreto SMTP | ✓ S2068 y aviso de posible secreto SMTP | ✗ según la matriz inicial | ✗ según la matriz inicial | ✗; no apareció en el análisis compartido | No consta detección individual |

**Conclusión:** ninguna herramienta detectó todos los hallazgos. Cada una usa reglas y métodos distintos. Combinar el análisis del editor, SAST, SCA y detección de secretos aumenta la probabilidad de encontrar problemas que una herramienta aislada no detecta.

> Los identificadores `python.lang.security...` pertenecen a Semgrep; por eso aparecen en su columna y no en SonarQube Cloud.

---

## Parte G — Defensa antes de integrar cambios

Se adoptó una plantilla internacional de Pull Request con secciones para enlazar el Issue, describir los cambios, registrar el impacto en la cadena de suministro y explicar cómo revisar y probar cada cambio.

La plantilla quedó en `.github/PULL_REQUEST_TEMPLATE.md` y se fusionó mediante el PR #14.

---

## Parte H — Semgrep como guardián local

Semgrep encontró **3 hallazgos bloqueantes** en `app/reporte_auditoria.py`:

- YAML inseguro: `python.lang.security.deserialization.avoid-pyyaml-load.avoid-pyyaml-load`.
- MD5: `python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5`.
- Hash de contraseña con MD5: `python.lang.security.audit.md5-used-as-password.md5-used-as-password`.

La configuración del hook se añadió mediante el PR #16. Al intentar confirmar un cambio de prueba en el archivo vulnerable, el hook bloqueó el commit. La línea de prueba se restauró y no se subió en el PR.

Semgrep sirve como barrera local antes del commit, pero no sustituye al pipeline: el hook puede no estar instalado o alguien podría saltárselo.

---

## Parte I — Dependencias vulnerables

El análisis inicial encontró alertas en Flask, Jinja2 y Werkzeug. Werkzeug 3.0.1 tenía una alerta High, CVE-2024-34069, corregida desde la versión 3.0.3.

En el PR #20 se actualizaron las dependencias vulnerables. Las versiones posteriores fueron Flask 3.1.3, Jinja2 3.1.6 y Werkzeug 3.1.9.

---

## Parte J — SBOM inicial

El SBOM inicial identificó 2 dependencias Python directas —Flask y PyYAML— y 7 transitivas. También incluyó 4 GitHub Actions.

| Tipo de componente | Recuento inicial |
|---|---:|
| Dependencias Python directas | 2 |
| Dependencias Python transitivas | 7 |
| Paquetes Python en total | 9 |
| GitHub Actions | 4 |
| Componentes en total | 13 |

Un SBOM ayuda a identificar qué componentes forman parte del producto; no demuestra por sí solo que esos componentes sean seguros.

---

## Parte K — Triage de vulnerabilidades con Grype

El análisis inicial de Grype encontró **13 coincidencias**: 1 High, 11 Medium y 1 Low.

| Paquete | Versión inicial | Relación | CVE / GHSA | Severidad | Corregida en | Evaluación para ReportAudit | Decisión |
|---|---|---|---|---|---|---|---|
| Werkzeug | 3.0.1 | Transitiva (`via flask`) | CVE-2024-34069 / GHSA-2g68-c3qc-8985 | High | 3.0.3 | El servicio usa `debug=False`; el debugger afectado no está activado en su configuración actual. | Actualizar y documentar la evaluación en el VEX. |
| Werkzeug | 3.0.1 | Transitiva (`via flask`) | CVE-2024-49767 / GHSA-q34m-jh98-gwm2 | Medium | 3.0.6 | No parece aplicable: la aplicación no procesa formularios multipart. | Actualizar. |
| Werkzeug | 3.0.1 | Transitiva (`via flask`) | CVE-2024-49766 / GHSA-f9vj-2wh5-fj8j | Medium | 3.0.6 | No parece aplicable: requiere condiciones de Windows y el uso de `safe_join`. | Actualizar. |
| Werkzeug | 3.0.1 | Transitiva (`via flask`) | CVE-2025-66221 / GHSA-hgf8-39gv-g3f2 | Medium | 3.1.4 | La aplicación no usa `safe_join` ni `send_from_directory`. | Actualizar. |
| Werkzeug | 3.0.1 | Transitiva (`via flask`) | CVE-2026-21860 / GHSA-87hc-h4r5-73f7 | Medium | 3.1.5 | Requiere Windows y el uso de `safe_join`, que no aparece en `app/`. | Actualizar. |
| Werkzeug | 3.0.1 | Transitiva (`via flask`) | CVE-2026-27199 / GHSA-29vq-49wr-vm6x | Medium | 3.1.6 | Requiere Windows y el uso de `safe_join`, que no aparece en `app/`. | Actualizar. |
| Werkzeug | 3.0.1 | Transitiva (`via flask`) | CVE-2026-102598 / GHSA-g6x2-hccm-hh4m | Medium | 3.1.9 | Requiere Windows/NTFS y el uso de `safe_join`, que no aparece en `app/`. | Actualizar. |
| Jinja2 | 3.1.2 | Transitiva (`via flask`) | CVE-2024-22195 / GHSA-h5c8-rqwp-cp95 | Medium | 3.1.3 | La aplicación no renderiza plantillas ni usa el filtro `xmlattr`. | Actualizar. |
| Jinja2 | 3.1.2 | Transitiva (`via flask`) | CVE-2024-34064 / GHSA-h75v-3vvj-5mfj | Medium | 3.1.4 | La aplicación no renderiza plantillas ni usa el filtro `xmlattr`. | Actualizar. |
| Jinja2 | 3.1.2 | Transitiva (`via flask`) | CVE-2024-56326 / GHSA-q2x7-8rv6-6q7h | Medium | 3.1.5 | ReportAudit no ejecuta plantillas controladas por usuarios. | Actualizar. |
| Jinja2 | 3.1.2 | Transitiva (`via flask`) | CVE-2025-27516 / GHSA-cpwx-vrp4-4pq7 | Medium | 3.1.6 | ReportAudit no ejecuta plantillas controladas por usuarios. | Actualizar. |
| Jinja2 | 3.1.2 | Transitiva (`via flask`) | CVE-2024-56201 / GHSA-gmj6-6f8f-6699 | Medium | 3.1.5 | ReportAudit no ejecuta plantillas controladas por usuarios. | Actualizar. |
| Flask | 3.0.0 | Directa (`requirements.in`) | CVE-2026-27205 / GHSA-68rp-wp8r-4726 | Low | 3.1.3 | La aplicación no accede a `session`; el aviso depende del uso de sesiones y de cómo la caché maneja cookies. | Actualizar. |

Que una vulnerabilidad no parezca explotable en este contexto no sustituye la actualización de la dependencia.

---

## Partes L y M — Antes y después

| Medida | Antes | Después |
|---|---|---|
| Hallazgos de Semgrep en `app/` | 3 hallazgos bloqueantes | 0; `pre-commit run --all-files` pasó |
| CodeQL en `main` | 4 alertas cerradas tras la remediación; no quedó registrado el número previo por separado | 0 abiertas y 4 cerradas |
| SonarQube Cloud: vulnerabilidades | Recuento no registrado en la bitácora | Recuento no registrado en la bitácora |
| SonarQube Cloud: hotspots | Recuento no registrado; se indicó que estaban revisados | Recuento no registrado en la bitácora |
| Grype sobre el SBOM | 13: 1 High, 11 Medium y 1 Low | 0 |
| Dependabot | GitHub informó de 13 vulnerabilidades antes de actualizar; no se guardó un recuento final | Recuento final no registrado en la bitácora |
| Trivy | 13 vulnerabilidades: 1 High, 11 Medium y 1 Low | 0 vulnerabilidades y 0 secretos |

Tras el PR #20, se actualizaron Flask a 3.1.3, Jinja2 a 3.1.6 y Werkzeug a 3.1.9. El SBOM posterior incluye 14 componentes. Grype no encontró vulnerabilidades y Trivy no encontró vulnerabilidades ni secretos.

Evidencias:

- `docs/evidencias/sbom.cyclonedx.json`
- `docs/evidencias/sbom-despues.cyclonedx.json`
- `docs/evidencias/grype-antes.txt`
- `docs/evidencias/grype-despues.txt`
- `docs/evidencias/trivy-antes.txt`
- `docs/evidencias/trivy-despues.txt`
- `docs/evidencias/reportaudit.openvex.json`

---

## Parte Q.3 — Simulacro de divulgación privada

Un colaborador probó el formulario privado de GitHub con un informe sintético. Se recibió de forma privada y se cerró como simulacro, sin publicar un advisory ni abrir un Issue público. No se incluyeron secretos ni detalles de una vulnerabilidad real.

---

## Parte R — Publicación y verificación de v1.0.0

La release [ReportAudit v1.0.0](https://github.com/jcheca-main/reportaudit-lab/releases/tag/v1.0.0) se generó desde la etiqueta anotada `v1.0.0` mediante `.github/workflows/publicar-version.yml`.

Incluye el paquete fuente, el SBOM CycloneDX, `SHA256SUMS` y las attestations de procedencia y del SBOM.

- `sha256sum -c SHA256SUMS` confirmó las huellas del paquete y del SBOM.
- `gh attestation verify` verificó la procedencia: repositorio `jcheca-main/reportaudit-lab`, workflow `.github/workflows/publicar-version.yml` y etiqueta `v1.0.0`.
- La verificación de la attestation CycloneDX terminó con `Verification succeeded!`.
- Al añadir `puerta trasera` a una copia del paquete, cambió el SHA-256. GitHub no encontró una attestation para ese digest y la verificación falló, como se esperaba.

No se adjuntan capturas de esta comprobación, a petición del autor.

---

## Parte S — OpenSSF Scorecard

Scorecard v5.5.0 obtuvo **6,9/10** para el commit `95b651d022e87169ca2878bdd3295762d28d88a4`, generado el 1 de diciembre de 2026.

| Check | Puntuación | Interpretación |
|---|---:|---|
| Maintained | 0/10 | El repositorio es reciente y todavía no acumula el historial de actividad que mide este check. |
| Pinned-Dependencies | 0/10 | Las acciones están fijadas mediante etiquetas de versión, no hashes completos de commit. La fijación por hash era el reto opcional S.3. |
| Fuzzing | 0/10 | El proyecto no tiene una configuración de fuzzing que Scorecard reconozca. |
| CII-Best-Practices | 0/10 | El proyecto no tiene la insignia OpenSSF Best Practices. |
| License | 0/10 | El repositorio no declara una licencia. |

`Branch-Protection` aparece como `?` (sin datos), no como cero. `Dangerous-Workflow` obtuvo 10/10; la etiqueta de riesgo `critical` no es la puntuación.

`Security-Policy` obtuvo 4/10 pese a que existe `SECURITY.md`. La puntuación parcial indica que Scorecard evalúa también el contenido y la información para reportar vulnerabilidades; no significa que el archivo falte.

---

## Parte T — Expediente de evidencias CRA

Se creó `docs/cra/expediente-evidencias.md` para relacionar doce requisitos con evidencias reales y explicar cómo las puede verificar un tercero.

Los cinco enlaces revisados en el navegador abrieron correctamente: release v1.0.0, SBOM posterior, informe de Grype posterior, `SECURITY.md` y workflow de Scorecard. El borrador del simulacro privado solo es visible para colaboradores.

El Issue #13, “Build the CRA evidence index”, está abierto mientras se prepara y revisa el PR de esta parte.

---

## Preguntas de comprobación (Sección 7 de la guía)

1. **¿Qué vive en Windows, qué vive en Ubuntu (WSL2) y qué vive en GitHub en este laboratorio? ¿Por qué el proyecto se trabaja en Ubuntu?**
   Windows aloja el equipo y la aplicación VS Code. Ubuntu en WSL2 aloja el entorno Linux de desarrollo, las herramientas y la copia local del repositorio. GitHub aloja el repositorio remoto, los Issues, los PR, los workflows y los resultados publicados. Se trabaja en Ubuntu para usar un entorno Linux reproducible y compatible con el pipeline que ejecuta Actions.

2. **Explica la diferencia entre una dependencia directa y una transitiva, con un ejemplo de tu SBOM y del `# via` de `requirements.txt`.**
   Una dependencia directa se declara expresamente en `requirements.in`; por ejemplo, Flask. Una transitiva se instala porque una dependencia directa la necesita; por ejemplo, Werkzeug aparece como dependencia de Flask (`via flask`). El SBOM muestra ambas clases de componentes.

3. **¿Qué son un source y un sink? Señala un ejemplo real que atraviese `servicio.py` y `reporte_auditoria.py`.**
   El *source* es el origen de un dato que puede controlar alguien externo; el *sink* es la operación sensible a la que llega. En este caso, `servicio.py` obtiene `cliente` de `request.args` y lo pasa a `buscar_reportes_cliente`; en `reporte_auditoria.py`, el valor termina concatenado en la consulta ejecutada por `cursor.execute`.

4. **¿Por qué `o'brien_ltd` hacía fallar la consulta original y por qué demuestra que existía una inyección SQL?**
   El apóstrofo cerraba antes de tiempo la cadena SQL que se había construido por concatenación, por eso SQLite devolvió un error de sintaxis. La entrada controlada por el cliente alteraba la consulta en vez de tratarse como un parámetro de datos. La corrección es usar consultas parametrizadas.

5. **¿Qué aporta el hook de Semgrep que no aportan SonarQube Cloud y CodeQL? ¿Por qué el hook solo no basta?**
   Semgrep se ejecuta localmente antes de crear el commit y puede bloquearlo. SonarQube Cloud y CodeQL analizan el código en el pipeline después de subirlo. El hook no basta porque alguien puede clonar sin instalarlo o saltárselo; el pipeline añade una barrera central.

6. **Las herramientas no detectaron exactamente lo mismo. ¿Es un error? Justifica con la matriz.**
   No necesariamente. Cada herramienta tiene reglas, cobertura y contexto distintos. En este laboratorio, el IDE señaló SQL y comandos, Semgrep reportó YAML inseguro y MD5, y SonarCloud señaló una inyección de argumentos en la conversión a PDF. La matriz también muestra hallazgos que no aparecieron en algunos escáneres.

7. **¿Por qué el PR de código no cerró las alertas de Dependabot, ni el PR de Dependabot cerró las de CodeQL?**
   Son alertas de categorías diferentes. Dependabot rastrea versiones de dependencias y sus avisos de seguridad; CodeQL analiza patrones vulnerables en el código fuente. Corregir una categoría no resuelve automáticamente la otra.

8. **¿Qué diferencia hay entre borrar un secreto del código y corregir de verdad el problema?**
   Borrarlo del archivo actual no lo elimina de los commits antiguos ni invalida la credencial. Si el secreto fuera real, habría que revocarlo o rotarlo, revisar el historial y activar controles para impedir nuevas filtraciones.

9. **¿Qué problema resuelve un VEX que “ignorar la alerta” no resuelve? Explica el VEX redactado.**
   Un VEX registra de forma estructurada si una vulnerabilidad afecta a un producto y por qué. El VEX de ReportAudit marca CVE-2024-34069 como `not_affected`: el servicio se inicia con `debug=False`, así que el debugger afectado no se activa en la configuración auditada. Ignorar una alerta no deja esa justificación verificable.

10. **¿Qué comprueba el instalador antes de ejecutar un binario y qué no puede garantizar, a la luz del caso Trivy de 2026?**
    El instalador compara el SHA-256 del archivo descargado con el checksum publicado. Eso detecta cambios en el archivo respecto a ese checksum; no demuestra por sí solo que el publicador o el canal del checksum sean confiables, ni que el binario sea inocuo. El incidente de Trivy sirve para recordar que la integridad y la procedencia deben verificarse con fuentes confiables.

11. **¿Por qué el código actual puede estar limpio para Gitleaks mientras el historial no lo estaba? ¿Qué medida cierra realmente el riesgo?**
    El código actual ya no contiene los valores detectados, pero los commits antiguos siguen formando parte del historial. Gitleaks encontró dos hallazgos históricos de reglas propias; la línea base los excluyó del escaneo posterior. Si fueran credenciales reales, la medida que cierra el riesgo es revocarlas y rotarlas; añadir una excepción al escáner no las invalida.

12. **¿Por qué no se exigió `pip-audit` desde la Parte G? Explica la idea de *ratchet*.**
    El conjunto inicial de dependencias tenía vulnerabilidades conocidas, así que exigir el check antes de corregirlas habría dejado el pipeline fallando desde el principio. Un *ratchet* fija una línea base y evita que aparezcan nuevos problemas mientras se corrigen los existentes; después se puede endurecer la puerta para exigir un resultado limpio.

13. **¿Qué diferencia hay entre una alerta de Dependabot y el check obligatorio SCA - pip-audit?**
    Dependabot vigila dependencias y avisos, y puede proponer actualizaciones. `pip-audit` es un análisis que corre en el pipeline de PR; al ser obligatorio, puede impedir la fusión si las dependencias examinadas incumplen la política.

14. **¿Qué demuestra `gh attestation verify` sobre el paquete y qué no demuestra? ¿Por qué no basta `SHA256SUMS`?**
    La verificación confirmó que el paquete coincide con el digest atestado y que la procedencia corresponde al repositorio, workflow y etiqueta esperados. No demuestra que el código sea seguro ni que no tenga defectos. `SHA256SUMS` detecta cambios solo si el archivo de sumas es confiable; un atacante que altere tanto el paquete como las sumas podría recalcularlas.

15. **¿Por qué se debe usar el canal privado y no un Issue público? ¿Qué papel cumple `SECURITY.md`?**
    Un Issue público puede revelar el fallo antes de que exista una corrección y facilitar su explotación. `SECURITY.md` explica cómo reportar de forma privada y qué versiones están soportadas.

16. **Scorecard da 0 en Maintained a ReportAudit. ¿Es necesariamente un problema de seguridad? ¿Qué enseña sobre las métricas?**
    No necesariamente. El repositorio es reciente y el check mide actividad a lo largo del tiempo; una puntuación baja puede reflejar falta de historial, no una vulnerabilidad concreta. Hay que leer la explicación de cada check y no interpretar el total como una garantía de seguridad.

17. **Compara el expediente CRA con tu respuesta B5 de la Práctica 2: ¿qué evidencia imaginaste que ahora existe y cuál sigue sin existir?**
    En la Práctica 2 relacioné requisitos con controles de forma teórica. En este expediente existen pruebas concretas como el pipeline, el SBOM, el VEX, la política de seguridad y las attestations de la release. Siguen sin formar parte de este laboratorio la evaluación de riesgos completa, toda la documentación técnica del Anexo VII, una declaración UE de conformidad y el marcado CE.

---

## Backlog del laboratorio

| Issue | Título | PR o evidencia de cierre |
|---|---|---|
| #1 | Adopt an international pull request template | PR #14 |
| #2 | Run SAST (SonarQube Cloud and CodeQL) on every pull request | PR #15 |
| #3 | Block insecure commits with a Semgrep pre-commit hook | PR #16 |
| #4 | Enable Dependabot alerts and security updates | PR #17 |
| #5 | Remediate the findings of the security audit | PR #21 |
| #6 | Upgrade the vulnerable dependencies | PR #20 |
| #7 | Publish the audit log and the before/after evidence | PR #22 |
| #8 | Detect ReportAudit credentials in the whole Git history | PR #23 |
| #9 | Make SCA and secret scanning required checks on main | PR #24 |
| #10 | Publish a security policy and a private vulnerability reporting channel | PR #25 y PR #26 |
| #11 | Release v1.0.0 with an SBOM and signed provenance | PR #27; release `v1.0.0`; verificación documentada en PR #28 |
| #12 | Measure supply-chain maturity with OpenSSF Scorecard | PR #29 |
| #13 | Build the CRA evidence index |  |