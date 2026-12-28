# CyberChef-MCP needs Node 26. minusone publishes a Linux package for x86-64 only,
# so compose.yaml builds this image for linux/amd64.
FROM node:26-trixie-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-venv \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /lab

COPY requirements.txt ./
RUN python3 -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir -r requirements.txt

COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund \
 && npm cache clean --force

COPY --chmod=0755 *.py ./
COPY --chmod=0755 samples ./samples
COPY --chmod=0755 tests ./tests
RUN mkdir reports && chown node:node reports

ENV PATH=/opt/venv/bin:$PATH HOME=/tmp PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER node
ENTRYPOINT ["python3"]
CMD ["deobfuscation_lab.py"]
