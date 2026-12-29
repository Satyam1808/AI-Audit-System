FROM node:20-alpine

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev

# Runtime code only. .env and data/users.json must not be baked into images;
# Compose mounts the legacy data directory read-only for the explicit migration.
COPY organizations.js server.js seed_db.js ./
COPY config ./config
COPY middleware ./middleware
COPY models ./models
COPY routes ./routes
COPY utils ./utils

EXPOSE 5000

CMD ["node", "server.js"]

