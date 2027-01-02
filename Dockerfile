# Three runtime images from one file: targets "server", "qses" and "client".
ARG ALPINE_VERSION=3.25
ARG LIBOQS_PYTHON_VERSION=0.16.0.1

# ---- pip install the wrapper; the first import builds the matching liboqs ----
FROM alpine:${ALPINE_VERSION} AS liboqs
ARG LIBOQS_PYTHON_VERSION
RUN apk add --no-cache build-base cmake git linux-headers openssl-dev python3 py3-pip
RUN pip install --no-cache-dir --break-system-packages --no-deps --target=/deps \
    liboqs-python==${LIBOQS_PYTHON_VERSION}
RUN OQS_INSTALL_PATH=/usr/local PYTHONPATH=/deps python3 -c "import oqs" \
 && test -e /usr/local/lib/liboqs.so

# ---- compile the C client ----
FROM liboqs AS client-build
COPY src/client/client.c /tmp/client.c
RUN gcc -O2 -Wall /tmp/client.c -o /tmp/qses_client -loqs -lcrypto && strip /tmp/qses_client

# ---- shared base for the two Python services ----
FROM alpine:${ALPINE_VERSION} AS python-base
RUN apk add --no-cache python3 py3-cryptography libcrypto3
COPY --from=liboqs /usr/local/lib/ /usr/local/lib/
COPY --from=liboqs /deps /deps
WORKDIR /app
COPY src/ ./src/
ENV PYTHONPATH=/deps:/app OQS_INSTALL_PATH=/usr/local \
    PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER nobody

FROM python-base AS server
CMD ["python3", "-m", "src.services.run_medical_server"]

FROM python-base AS qses
CMD ["python3", "-m", "src.services.run_qses"]

# ---- the constrained device: no Python, no compiler ----
FROM alpine:${ALPINE_VERSION} AS client
RUN apk add --no-cache libcrypto3
COPY --from=liboqs /usr/local/lib/ /usr/local/lib/
COPY --from=client-build /tmp/qses_client /usr/local/bin/qses_client
USER nobody
CMD ["qses_client"]