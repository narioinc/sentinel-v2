FROM --platform=$BUILDPLATFORM node:22-alpine AS build
WORKDIR /app
COPY package.json tsconfig.json vite.config.ts index.html ./
COPY src/ src/
RUN npm install && npm run build

FROM nginxinc/nginx-unprivileged:1.27-alpine-slim AS final
ENV PDP_API_URL="http://authz-pdp-api:8080"
ENV CONTROL_API_URL="http://authz-control-api:8080"
COPY --from=build /app/dist /usr/share/nginx/html
COPY nginx.conf.template /etc/nginx/templates/default.conf.template
USER 101
EXPOSE 8080
