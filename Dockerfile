FROM python:3.11-slim

# --- Environment ---
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    DEBIAN_FRONTEND=noninteractive

# --- System dependencies ---
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl wget git build-essential nmap golang \
 && rm -rf /var/lib/apt/lists/*

# --- Go-based tools installed into /root/go/bin ---
RUN go install github.com/projectdiscovery/httpx/cmd/httpx@latest && \
    go install github.com/ffuf/ffuf@latest && \
    go install github.com/hahwul/dalfox/v2@latest && \
    go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest

# --- sqlmap (repo upstream) ---
RUN git clone --depth 1 https://github.com/sqlmapproject/sqlmap.git /opt/sqlmap

WORKDIR /app

# --- Python deps first (cache-friendly) ---
COPY requirements.txt ./
RUN python -m pip install --upgrade pip wheel && \
    pip install --no-cache-dir -r requirements.txt

# --- App source ---
COPY . .

# --- Normalize /app/toolsbin to contain real executables ---
#     - Remove any placeholders, then inject real binaries and nmap symlink
RUN set -eux; \
    mkdir -p /app/toolsbin; \
    # nmap: always point to system nmap
    rm -rf /app/toolsbin/nmap; \
    ln -s /usr/bin/nmap /app/toolsbin/nmap; \
    # Go binaries: httpx, ffuf, dalfox, subfinder
    for b in httpx ffuf dalfox subfinder; do \
        rm -f "/app/toolsbin/$b"; \
        if [ -f "/root/go/bin/$b" ]; then \
          cp -af "/root/go/bin/$b" "/app/toolsbin/$b"; \
          chmod +x "/app/toolsbin/$b"; \
        fi; \
    done

# --- PATH: prefer toolsbin ---
ENV PATH="/app/toolsbin:/usr/local/bin:/usr/bin:${PATH}"

# --- Default entrypoint (CLI) ---
ENTRYPOINT ["python", "main.py"]