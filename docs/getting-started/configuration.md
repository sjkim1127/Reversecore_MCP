# Configuration

Reversecore MCP is configured using environment variables. When the server boots, it uses Pydantic Settings to load, validate, and type-convert these variables. You can also place them in a `.env` file in the directory where you start the server.

> **`.env` does not cover every variable.** The file is read by the settings loader (`reversecore_mcp/core/config.py`) and is not exported to the process environment. `ALLOWED_ORIGINS`, `REVERSECORE_RATE_LIMIT_STRICT`, `REVERSECORE_CAPA_RULES_PATH`, `REVERSECORE_CAPA_SIGNATURES_PATH` and the `REPORT_*` variables are read from the process environment only: export them, or set them in your MCP client's `env` block or with `docker run -e`.

---

## Environment Variables

### 📂 Workspace & File Security

| Environment Variable | Default | Description |
|----------------------|---------|-------------|
| `REVERSECORE_WORKSPACE` | Current directory | The path to the root folder where binaries can be read, written, and analyzed. |
| `REVERSECORE_READ_DIRS` | Empty | A comma-separated list of additional directories that the server is allowed to read from (read-only). |
| `REVERSECORE_STRICT_PATHS` | `false` | If enabled (`true`), the server will raise validation errors and refuse to startup if the workspace directory does not exist. |
| `FILE_RETENTION_MINUTES` | `1440` (24 hours) | The duration in minutes after which temporary uploads and session files will be automatically reaped. |
| `MAX_UPLOAD_SIZE` | `100000000` (100MB) | Maximum file size in bytes allowed for the `/upload` endpoint (HTTP mode). |
| `BINWALK_MAX_EXTRACTED_BYTES` | `500000000` (500MB) | Maximum total extracted bytes from one Binwalk run. |
| `BINWALK_MAX_EXTRACTED_FILES` | `10000` | Maximum number of extracted filesystem entries from one Binwalk run. |
| `REVERSECORE_FORENSICS_MAX_RECOVERED_BYTES` | `500000000` (500MB) | Maximum bytes recovered from one disk inode. |

### 📝 Server & Transport

| Environment Variable | Default | Description |
|----------------------|---------|-------------|
| `MCP_TRANSPORT` | `stdio` | `stdio` (standard input/output, for Cursor/Claude Desktop), `http` or its synonym `streamable-http` (Streamable HTTP server, endpoint `/mcp/`), or `sse` (legacy SSE server, endpoints `/mcp/sse` and `/mcp/messages`). Values are lower case; anything else stops the server at startup. |
| `MCP_HOST` | `0.0.0.0` | Bind IP interface for the HTTP server. |
| `MCP_PORT` | `8000` | Port on which the HTTP server listens. |
| `MCP_API_KEY` | *(unset)* | An API key used to protect HTTP endpoints. If set, clients must include `X-API-Key: <key>` or `Authorization: Bearer <key>`. |
| `MCP_ALLOWED_HOSTS` | Empty | Comma-separated host names, besides loopback and the bind address, accepted in the `Host` header when **no** `MCP_API_KEY` is set. Other names get `403` (protection against DNS rebinding). `*` disables the check. |
| `ALLOWED_ORIGINS` | `http://localhost:3000,http://127.0.0.1:3000` | Comma-separated browser origins allowed by CORS. |
| `REVERSECORE_RATE_LIMIT` | `60` | Maximum requests per minute per client address in HTTP transport mode, outside `/mcp`. |
| `REVERSECORE_MCP_RATE_LIMIT` | 10 x `REVERSECORE_RATE_LIMIT` | The separate budget for `/mcp`, because one analysis takes many calls. |
| `REVERSECORE_RATE_LIMIT_STRICT` | `false` | Rate limiting needs the `limits` package from the `http` extra (`pip install "reversecore-mcp[http]"`). Without it the server logs a warning and runs unlimited; set `true` to refuse to start instead. |

HTTP mode serves no Swagger (`/docs`) or ReDoc (`/redoc`) pages. The API schema is at `/openapi.json`, behind the same access rules as the other endpoints; only the health probes are public.

### 🔍 Logging & Error Handling

| Environment Variable | Default | Description |
|----------------------|---------|-------------|
| `LOG_LEVEL` | `INFO` | Output logging verbosity: `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`. |
| `LOG_FILE` | `<tempdir>/reversecore/app.log` | Location of the application log file. |
| `LOG_FORMAT` | `human` | Formatter style: `human` (console colorized log strings) or `json` (structured JSON logging for Elastic/Splunk ingestion). |
| `REVERSECORE_STRUCTURED_ERRORS` | `false` | If enabled (`true`), error responses will contain specific code identifiers (e.g. `RCMCP-E001`) and context detail structures. |

### ⚙️ Engine Settings

| Environment Variable | Default | Description |
|----------------------|---------|-------------|
| `REVERSECORE_DEFAULT_TOOL_TIMEOUT` | `120` | Default timeout in seconds for executing external CLI commands (e.g., `file`, `strings`, `yara`). |
| `REVERSECORE_R2_POOL_SIZE` | `3` | Number of concurrent Radare2 subprocess connections to keep open in the thread pool. |
| `REVERSECORE_R2_POOL_TIMEOUT` | `30` | Timeout in seconds to wait for acquiring an idle Radare2 connection from the pool. |
| `REVERSECORE_LIEF_MAX_FILE_SIZE` | `1000000000` (1GB) | Safety limit in bytes for files parsed by the LIEF parser. |
| `MAX_EMULATION_INSTRUCTIONS` | `1000` | Safety limit on instructions to execute during Radare2 ESIL emulation. |
| `REVERSECORE_GHIDRA_MAX_PROJECTS` | `3` | Maximum number of Ghidra projects to cache for multi-malware analysis. |

### CAPA Rules (`run_capa`, `run_capa_quick`)

The CAPA tools need a [capa-rules](https://github.com/mandiant/capa-rules) directory. Neither the `flare-capa` package nor the Docker image ships one, so until it is configured the tools fail with `CAPA_RULES_NOT_FOUND`.

| Environment Variable | Default | Description |
|----------------------|---------|-------------|
| `REVERSECORE_CAPA_RULES_PATH` | Unset | Directory of capa rules. Required in practice. |
| `REVERSECORE_CAPA_SIGNATURES_PATH` | Unset | Optional FLIRT signature file or directory (`.sig`, `.pat`) used to recognise statically linked library code, for example the `sigs/` directory of the capa repository. |

Check out the rules release that matches your installed capa version (`pip show flare-capa`):

```bash
git clone --depth 1 --branch v9.4.0 https://github.com/mandiant/capa-rules /opt/capa-rules
export REVERSECORE_CAPA_RULES_PATH=/opt/capa-rules
```

With Docker, mount the checkout and pass the variable:

```bash
docker run -i --rm \
  -v /path/to/your/samples:/app/workspace \
  -v /opt/capa-rules:/app/capa-rules:ro \
  -e REVERSECORE_WORKSPACE=/app/workspace \
  -e REVERSECORE_CAPA_RULES_PATH=/app/capa-rules \
  -e MCP_TRANSPORT=stdio \
  ghcr.io/sjkim1127/reversecore_mcp:latest
```

### 💾 Memory & Queue Infrastructure

| Environment Variable | Default | Description |
|----------------------|---------|-------------|
| `MEMORY_DB_PATH` | `~/.reversecore_mcp/memory.db` | The path to the SQLite database file where AI agent memory items are stored. |
| `REDIS_URL` | `redis://localhost:6379/0` | Connection URL for Redis, used for background task queues (arq) and result caching. |

### 🔌 Extension Plugins

| Environment Variable | Default | Description |
|----------------------|---------|-------------|
| `REVERSECORE_PLUGIN_DIRS` | Empty | A comma-separated list of directories to scan for local extension plugins. Each `.py` file is scanned for `R2ExtensionPoint`/`GhidraExtensionPoint` subclasses. |
| `REVERSECORE_SAST_RULES_PATH` | Empty | Path to a custom YAML file defining SAST rules for source auditing. |
| `REVERSECORE_R2_EXTENSIONS` | Empty | Comma-separated list of R2 extension classes in `module:ClassName` format. |
| `REVERSECORE_GHIDRA_EXTENSIONS` | Empty | Comma-separated list of Ghidra extension classes in `module:ClassName` format. |

---

## Example Configurations

### 1. Simple Cursor/Desktop Local Setup (`.env`)

For standard local usage integrated with Cursor or Claude Desktop (stdio mode):

```ini
REVERSECORE_WORKSPACE=/Users/yourname/security_analysis
LOG_LEVEL=INFO
LOG_FORMAT=human
MCP_TRANSPORT=stdio
```

### 2. Enterprise Remote Server Setup (`.env`)

For running a centralized HTTP service behind a reverse proxy:

```ini
REVERSECORE_WORKSPACE=/var/lib/reversecore/workspace
REVERSECORE_STRICT_PATHS=true
LOG_LEVEL=WARNING
LOG_FORMAT=json
MCP_TRANSPORT=http
MCP_HOST=127.0.0.1
MCP_PORT=8080
MCP_API_KEY=<output-of-openssl-rand-hex-32>
REVERSECORE_RATE_LIMIT=150
REDIS_URL=redis://redis-server:6379/1
```
