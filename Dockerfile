FROM node:22-alpine

WORKDIR /app

RUN apk add --no-cache wget && \
    wget -O /app/server.js https://raw.githubusercontent.com/jdjdhdh82727/vpn-gateway/refs/heads/main/server.js && \
    npm init -y && \
    npm install --omit=dev --no-audit --no-fund express speakeasy qrcode

ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=8080

EXPOSE 8080

CMD ["node", "server.js"]
