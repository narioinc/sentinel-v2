FROM node:22-alpine AS build
WORKDIR /app
COPY package.json tsconfig.json vite.config.ts index.html ./
COPY src/ src/
RUN npm install && npm run build

FROM nginxinc/nginx-unprivileged:1.27-alpine-slim AS final
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 8080
