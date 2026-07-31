# Dockerfile para frontend Vite/React
FROM node:20-alpine AS builder
ARG VITE_TURNSTILE_SITE_KEY
ARG VITE_PUBLIC_REGISTRATION=false
ENV VITE_TURNSTILE_SITE_KEY=$VITE_TURNSTILE_SITE_KEY \
    VITE_PUBLIC_REGISTRATION=$VITE_PUBLIC_REGISTRATION
WORKDIR /app

COPY package*.json ./
RUN npm install

COPY . .
RUN npm run build

FROM nginx:1.27-alpine
#ENV CSP_CONNECT_SRC="'self' https://challenges.cloudflare.com"
COPY --from=builder /app/dist /usr/share/nginx/html
COPY nginx/default.conf.template /etc/nginx/templates/default.conf.template
EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
