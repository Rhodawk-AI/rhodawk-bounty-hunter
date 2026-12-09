# AgentScope lab target container — pinned SDK, official FastAPI service.
# The host-side loopback guarantee comes from docker-compose.yml's
# "127.0.0.1:3028:3028" mapping, not from this bind (inside the container
# the service must bind 0.0.0.0 to be reachable through the published port).
FROM python:3.12-slim

WORKDIR /lab

COPY requirements-pinned.txt ./
RUN pip install --no-cache-dir -r requirements-pinned.txt

COPY serve_lab.py ./

# AGENTSCOPE_LAB_CONTAINER=1 is the only opt-in that lets serve_lab.py bind
# 0.0.0.0 (in-container); every other path stays loopback-only.
ENV AGENTSCOPE_LAB_CONTAINER=1 \
    AGENTSCOPE_PORT=3028 \
    PYTHONUNBUFFERED=1

EXPOSE 3028

CMD ["python", "serve_lab.py", "--host", "0.0.0.0"]
