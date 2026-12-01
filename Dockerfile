FROM node:22-alpine

# Create app and persistent key directories owned by non-root 'node' user
WORKDIR /app
RUN mkdir -p /app/data && chown -R node:node /app

# Install production dependencies first (optimizes Docker layer caching)
COPY --chown=node:node package*.json ./
RUN npm ci --omit=dev

# Copy application source
COPY --chown=node:node keys.js server.js ./

# Run as non-root user for security
USER node

ENV NODE_ENV=production
ENV PORT=3000
ENV KEY_FILE=/app/data/keys.json

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD wget -qO- http://localhost:3000/health || exit 1

CMD ["node", "server.js"]
