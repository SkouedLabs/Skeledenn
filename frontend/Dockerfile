# Frontend image: Vite build, served by unprivileged nginx (user 101, port 8443, TLS).
# The nginx configuration comes from the "nginx-config" build context (deploy/nginx, see docker-compose.yml).
FROM node:26-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
COPY .npmrc ./
RUN npm ci --no-fund --ignore-scripts && npm audit --omit=dev --audit-level=high
COPY . .
RUN npm run build

FROM nginxinc/nginx-unprivileged:1.30-alpine
COPY --from=nginx-config nginx.conf proxy_backend.conf static_headers.conf /etc/nginx/
COPY --from=build /app/dist /usr/share/nginx/html
USER 101:101
EXPOSE 8443
HEALTHCHECK --interval=15s --timeout=5s --retries=3 CMD ["wget", "-q", "--spider", "--no-check-certificate", "https://127.0.0.1:8443/"]
# No entrypoint scripts: the configuration is complete and the filesystem is read-only.
ENTRYPOINT ["nginx", "-g", "daemon off;"]
CMD []
