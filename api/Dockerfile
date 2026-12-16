FROM node:22-alpine AS builder
WORKDIR /build
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY tsconfig.json ./
COPY src ./src
COPY test ./test
RUN npm run build && npm prune --omit=dev

FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production
COPY --from=builder /build/node_modules ./node_modules
COPY --from=builder /build/dist/src ./dist
COPY package.json ./

RUN addgroup -g 10001 -S roastapi \
    && adduser -u 10001 -S roastapi -G roastapi \
    && chown -R 10001:10001 /app

USER 10001:10001
EXPOSE 8080

CMD ["node", "/app/dist/server.js"]
