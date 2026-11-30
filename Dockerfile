FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json tsconfig.json ./
RUN npm ci --ignore-scripts
COPY src ./src
# The container runs the server, so only the ESM build is needed here.
RUN npx tsc -p tsconfig.json

FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production \
    EASYPOT_CONFIG=/etc/easypot/easypot.config.json \
    EASYPOT_HOST=0.0.0.0 \
    EASYPOT_LOG_PATH=/var/lib/easypot/easypot-hits.jsonl \
    EASYPOT_HEALTH_HOST=0.0.0.0
COPY --from=build /app/dist ./dist
COPY package.json ./
RUN mkdir -p /etc/easypot /var/lib/easypot && chown -R node:node /var/lib/easypot
USER node
EXPOSE 8080 8081
VOLUME ["/var/lib/easypot"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO- "http://127.0.0.1:${EASYPOT_HEALTH_PORT:-8081}/" >/dev/null || exit 1
CMD ["node", "dist/index.js"]
