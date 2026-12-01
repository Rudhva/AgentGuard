# BASE can be swapped for a locally built image when Docker Hub is unreachable.
ARG BASE=python:3.12-slim
FROM ${BASE}
WORKDIR /app
COPY requirements.txt .
RUN python -c "import openai" 2>/dev/null || pip install --no-cache-dir -r requirements.txt
COPY agentguard ./agentguard
COPY policies ./policies
# Code readable by the unprivileged user whatever the checkout's file modes
# were; an "agent" account (uid 1000) for every service. No shell tools needed.
RUN python -c "import os; os.makedirs('/runs', exist_ok=True); \
[os.chmod(os.path.join(r, n), 0o755 if os.path.isdir(os.path.join(r, n)) else 0o644) \
 for r, ds, fs in os.walk('/app') for n in ds + fs]; \
p = open('/etc/passwd').read(); \
open('/etc/passwd', 'a').write('' if 'agent:' in p else 'agent:x:1000:1000::/app:/bin/sh\n')"
USER 1000:1000
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
