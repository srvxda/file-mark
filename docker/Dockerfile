FROM node:20-alpine
ARG CORE=ws
ENV NODE_ENV=production PORT=3000
RUN apk add --no-cache ca-certificates curl openssl
WORKDIR /app
COPY --chown=node:node docker/${CORE}/index.js docker/${CORE}/package.json /app/
USER node
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 CMD wget -q -O /dev/null "http://127.0.0.1:${PORT:-3000}/" || exit 1
CMD ["node", "index.js"]
