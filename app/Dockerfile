FROM php:7.4-cli-alpine
RUN apk upgrade --no-cache
WORKDIR /app
COPY src ./src
USER www-data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:8080/ || exit 1
CMD ["php", "-S", "0.0.0.0:8080", "-t", "src"]
