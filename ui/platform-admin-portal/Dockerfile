FROM node:22-alpine AS build
WORKDIR /ui
COPY package.json ./
COPY packages/cedar-monaco-lang/ packages/cedar-monaco-lang/
COPY platform-admin-portal/ platform-admin-portal/
COPY policy-playground/package.json policy-playground/package.json
RUN npm install
RUN npm run build --workspace=platform-admin-portal

FROM nginxinc/nginx-unprivileged:1.27-alpine-slim AS final
COPY --from=build /ui/platform-admin-portal/dist /usr/share/nginx/html
EXPOSE 8080
