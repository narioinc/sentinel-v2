FROM --platform=$BUILDPLATFORM node:22-alpine AS build
WORKDIR /docs
ENV NODE_OPTIONS="--localstorage-file=/tmp/docusaurus-ls.json"
COPY package.json tsconfig.json docusaurus.config.ts sidebars.ts ./
COPY docs/ docs/
COPY src/ src/
COPY static/ static/
RUN npm install && npm run build

FROM nginxinc/nginx-unprivileged:1.27-alpine-slim AS final
COPY --from=build /docs/build /usr/share/nginx/html
USER 101
EXPOSE 8080
