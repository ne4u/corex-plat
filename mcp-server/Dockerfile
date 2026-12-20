FROM python:3.15-alpine

WORKDIR /app/mcp-server

# The MCP server is a thin proxy: tools are discovered from the backend's
# OpenAPI spec and forwarded to the api service over internal HTTPS, so only
# its own slim requirements are needed (no backend dependency tree).
COPY mcp-server/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt \
    && pip uninstall -y pip setuptools \
    && adduser -D -H -u 10001 mcp \
    && chown -R mcp:mcp /app

COPY --chown=mcp:mcp mcp-server /app/mcp-server
# Wizard prompts share their defaults with the UI wizards.
COPY --chown=mcp:mcp frontend/src/wizards/presets.json /app/mcp-server/wizard_presets.json

USER mcp

EXPOSE 8082

HEALTHCHECK --interval=30s --timeout=3s --retries=10 \
    CMD wget -q -O /dev/null http://127.0.0.1:8082/healthz || exit 1

CMD ["uvicorn", "server:app", "--host", "0.0.0.0", "--port", "8082"]
