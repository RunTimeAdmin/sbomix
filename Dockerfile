FROM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS deps
WORKDIR /app
# CLI deps (published to npm)
COPY package*.json ./
RUN npm ci --omit=dev
# Server-only deps (never published to npm)
COPY src/api/package*.json ./src/api/
RUN npm ci --omit=dev --prefix ./src/api

FROM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f
RUN apk add --no-cache git
ENV NODE_ENV=production
WORKDIR /app
COPY --from=deps /app/node_modules        ./node_modules
COPY --from=deps /app/src/api/node_modules ./src/api/node_modules
COPY src/   ./src/
COPY bin/   ./bin/
COPY package.json ./
EXPOSE 3080
USER node
CMD ["node", "src/api/server.js"]
