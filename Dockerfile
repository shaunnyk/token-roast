FROM node:22-alpine

WORKDIR /app
COPY starters/roast-mcp-bridge.mjs /app/roast-mcp-bridge.mjs

ENV TOKENROAST_URL=https://api.thetokenroast.com/mcp
ENV TOKENROAST_KEY_FILE=/tmp/tokenroast-key.json
ENV TOKENROAST_HARNESS=glama-mcp

ENTRYPOINT ["node", "/app/roast-mcp-bridge.mjs"]
