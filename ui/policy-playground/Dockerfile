FROM node:22-alpine AS build
WORKDIR /ui
COPY package.json ./
COPY packages/cedar-monaco-lang/ packages/cedar-monaco-lang/
COPY platform-admin-portal/package.json platform-admin-portal/package.json
COPY policy-playground/ policy-playground/
RUN npm install
RUN npm run build --workspace=policy-playground

FROM nginxinc/nginx-unprivileged:1.27-alpine-slim AS final
COPY --from=build /ui/policy-playground/dist /usr/share/nginx/html
EXPOSE 8080
