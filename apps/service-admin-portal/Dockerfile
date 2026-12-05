FROM node:22-alpine AS build
WORKDIR /app
COPY package.json tsconfig.json vite.config.ts index.html ./
COPY src/ src/
RUN npm install && npm run build

FROM nginxinc/nginx-unprivileged:1.27-alpine
ENV CONTROL_API_URL=http://sentinel-rbac-v3-control-svc:8080
COPY --from=build /app/dist /usr/share/nginx/html
COPY nginx.conf.template /etc/nginx/templates/default.conf.template
EXPOSE 8080
