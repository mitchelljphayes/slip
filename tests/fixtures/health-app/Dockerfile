FROM docker.io/library/nginx:alpine
RUN printf '%s\n' \
    'server {' \
    '    listen 3000;' \
    '    default_type text/plain;' \
    '    location = /health { return 200 "ok"; }' \
    '    location = /unhealthy { return 503 "unavailable"; }' \
    '    location = /disconnect { return 444; }' \
    '    location = / { return 200 "hello from slip test app"; }' \
    '}' > /etc/nginx/conf.d/default.conf
EXPOSE 3000
