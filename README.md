# sys-orchestrator

Orquestador agéntico (bucle ReAct) ejecutado en el host que delega comandos no interactivos dentro de un contenedor Docker aislado para análisis DFIR, pericial, OT/ICS y laboratorio de ciberseguridad.

## Arquitectura y modelo de aislamiento

- **Host orquestador (`agent.py`):** Gestiona el bucle de razonamiento, la validación estricta de JSON, el resumen de salidas largas, la compactación del historial y el registro de sesiones (`logs/session_YYYYMMDD_HHMMSS.log`).
- **Aislamiento de credenciales:** Las claves API residen en `.env` (cargadas mediante `dotenv_values`) y nunca se inyectan ni se montan dentro del contenedor.
- **Sandbox (`sys-orchestrator-worker-1`):**
  - Diseñado para **Docker rootless** (el UID `0` interno se mapea al usuario sin privilegios del host).
  - Red deshabilitada por defecto (`network_mode: none`), sistema de archivos raíz en solo lectura (`read_only: true`), `/tmp` en memoria (`512m`), `cap_drop: [ALL]`, `no-new-privileges:true`, `init: true` y límites de CPU/RAM/PIDs.
  - Volúmenes: `./evidencias:/evidencias:ro` (solo lectura) y `./workspace:/workspace:rw` (área de trabajo temporal).

## Estructura del repositorio

```text
.
├── agent.py                   # Orquestador ReAct multimodelo
├── Dockerfile                 # Imagen reproducible (Python 3.11 + herramientas DFIR/red)
├── docker-compose.yml         # Contenedor worker endurecido (modo offline por defecto)
├── docker-compose.online.yml  # Override para habilitar salida a red + DNS
├── Makefile                   # Atajos de arranque, comprobación y limpieza
├── requirements.txt           # Dependencias Python del host
├── .env.example               # Plantilla de perfiles y claves API
└── LICENSE                    # MIT
```

## Puesta en marcha

Requisitos: **Docker (modo rootless)** con Docker Compose y **Python 3.11+** en el host.

> **Rootless obligatorio.** El contenedor no declara `user:`: en rootless su UID `0` es tu usuario sin privilegios en el host, lo que permite escribir en `./workspace` sin problemas de permisos. Con Docker en modo root, ese UID `0` sería root real del host, así que `make up-offline` y `make up-online` se niegan a arrancar si `docker info` no informa de `rootless`.

```bash
# 1. Crear entorno virtual e instalar dependencias del host
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

# 2. Configurar credenciales (mantener permisos restrictivos)
cp .env.example .env
chmod 600 .env
# Editar .env con las claves API y modelos deseados

# 3. Crear carpetas locales de montaje y construir la imagen
mkdir -p evidencias workspace
docker compose build
```

## Operación del contenedor (`Makefile`)

| Comando | Descripción |
| :--- | :--- |
| `make up-offline` | Levanta el contenedor sin acceso a red (modo recomendado para DFIR/forense). |
| `make up-online` | Recrea el contenedor habilitando salida a red (`bridge`) con DNS `1.1.1.1` / `9.9.9.9`. |
| `make check` | Verifica usuario, binarios instalados (`python3`, `tshark`, `fls`, `jq`, `rg`) y estado de red (`ONLINE` / `OFFLINE`). |
| `make stop` | Detiene y elimina el contenedor. |
| `make clean` | Vacía `./workspace/*` previa confirmación manual (no toca `./evidencias`). |

## Uso de `agent.py`

### Parámetros

| Flag | Por defecto | Descripción |
| :--- | :--- | :--- |
| `--task` | *(interactivo)* | Descripción inicial de la tarea o investigación. |
| `--profile` | `deepseek` | Perfil de proveedor definido en `.env` (ej. `deepseek`, `local`). |
| `--mode` | `dfir` | Prompt de sistema: `dfir` (forense/pericial/OT) o `sec` (laboratorio de ciberseguridad). |
| `--max-steps` | `60` | Límite máximo de iteraciones del bucle ReAct. |
| `--checkpoint` | `10` | Pausa interactiva cada N pasos para redirigir o detener (`0` para desactivar). |

### Ejemplos

```bash
# Análisis forense offline con DeepSeek (modelo razonador + flash para resúmenes)
make up-offline
.venv/bin/python agent.py --profile deepseek --mode dfir \
  --task "Inspecciona /evidencias, lista los artefactos disponibles y calcula sus hashes SHA-256."

# Laboratorio de ciberseguridad con un modelo local (las salidas no salen del equipo)
.venv/bin/python agent.py --profile local --mode sec --checkpoint 8 \
  --task "Analiza los scripts y volcados en /evidencias y resume hallazgos en /workspace/informe.md."
```

## Herramientas incluidas en el contenedor

- **Sistema y forense:** `sleuthkit` (`mmls`, `fls`, `istat`, `icat`), `tshark`, `sqlite3`, `openssl`, `jq`, `ripgrep`, `file`, `binutils`, `xxd`, `curl`.
- **Python 3.11:** `cryptography`, `scapy`, `openpyxl`, `pypdf`, `pycryptodome`.

## Confidencialidad de las evidencias

El contenedor no tiene red, pero **el orquestador envía al proveedor del perfil activo la tarea, los comandos y sus salidas** (incluidos fragmentos de las evidencias). Con un perfil de API externa (p. ej. `deepseek`) esos datos salen del equipo y quedan sujetos a las condiciones de ese proveedor.

- Evidencias reales, de clientes o bajo NDA: usa un modelo local (perfil `local`, servidor compatible con la API de OpenAI en `localhost`).
- Proveedores externos: solo para CTF, laboratorios y datos sintéticos o públicos.

## Notas operativas

- Nunca coloques `.env` dentro de `./workspace` ni `./evidencias`.
- Si eliminas y recreas la carpeta `./evidencias` en el host con el contenedor en marcha, ejecuta `make up-offline` (o `make up-online`) para reenlazar el volumen.
- Si el análisis requiere revisar grandes salidas de terminal (> 15 000 caracteres) o sesiones largas (> 80 000 caracteres de historial), el orquestador resume y compacta automáticamente usando el modelo rápido (`*_FLASH_MODEL`) del perfil activo.
