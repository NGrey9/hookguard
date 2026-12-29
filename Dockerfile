FROM node:24-alpine

LABEL io.modelcontextprotocol.server.name="io.github.NGrey9/hookguard" \
      org.opencontainers.image.title="HookGuard MCP Server" \
      org.opencontainers.image.description="Local webhook signature verifier (7 schemes), static handler security auditor & chaos planner." \
      org.opencontainers.image.url="https://ngrey9.github.io/hookguard/" \
      org.opencontainers.image.source="https://github.com/NGrey9/hookguard" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app
COPY package.json tsconfig.json server.json ./
COPY src ./src
COPY profiles ./profiles
COPY fixtures ./fixtures

RUN addgroup -S hookguard && adduser -S hookguard -G hookguard \
  && chown -R hookguard:hookguard /app

USER hookguard
ENV NODE_ENV=production

CMD ["node", "src/mcp-server.ts"]
