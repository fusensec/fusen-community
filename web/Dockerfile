# Stage 1: build
FROM node:22-alpine AS build

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY . .

ARG VITE_API_BASE=/api/v1
ENV VITE_API_BASE=$VITE_API_BASE

RUN npm run build


# Stage 2: serve
FROM nginx:1.31-alpine

RUN apk upgrade --no-cache && rm -f /etc/nginx/conf.d/default.conf
COPY nginx.conf /etc/nginx/conf.d/scanner.conf

COPY --from=build /app/dist /usr/share/nginx/html

EXPOSE 80

HEALTHCHECK --interval=15s --timeout=3s --retries=3 \
    CMD wget -qO- http://localhost/healthz || exit 1

RUN chown -R nginx:nginx /var/cache/nginx /run /var/log/nginx
USER nginx
CMD ["nginx", "-g", "daemon off;"]
