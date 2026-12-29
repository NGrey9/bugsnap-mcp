FROM node:24-alpine

LABEL io.modelcontextprotocol.server.name="io.github.NGrey9/bugsnap-mcp" \
      org.opencontainers.image.title="BugSnap MCP Server" \
      org.opencontainers.image.description="Local Chrome MV3 bug capture & stdio MCP server with 3-layer zero-leak secret/PII redaction." \
      org.opencontainers.image.url="https://ngrey9.github.io/bugsnap-mcp/" \
      org.opencontainers.image.source="https://github.com/NGrey9/bugsnap-mcp" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app
COPY package.json server.json ./
COPY core ./core
COPY mcp-server ./mcp-server

RUN addgroup -S bugsnap && adduser -S bugsnap -G bugsnap \
  && mkdir -p /data \
  && chown -R bugsnap:bugsnap /app /data

USER bugsnap
ENV NODE_ENV=production \
    BUGSNAP_DATA_DIR=/data

CMD ["node", "--no-warnings=ExperimentalWarning", "mcp-server/index.mjs"]
