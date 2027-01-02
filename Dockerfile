# Three runtime images from one file: targets "server", "qses" and "client".
ARG ALPINE_VERSION=3.25
ARG LIBOQS_PYTHON_VERSION=0.16.0.1

# ---- build liboqs 0.16.0 (only the two algorithms used) ----
FROM alpine:${ALPINE_VERSION} AS liboqs
RUN apk add --no-cache build-base cmake ninja linux-headers openssl-dev
ADD https://github.com/open-quantum-safe/liboqs/archive/refs/tags/0.16.0.tar.gz /tmp/liboqs.tar.gz
RUN mkdir /tmp/liboqs && tar -xzf /tmp/liboqs.tar.gz -C /tmp/liboqs --strip-components=1 \
 && cmake -GNinja -S /tmp/liboqs -B /tmp/build \
      -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON -DOQS_DIST_BUILD=ON \
      -DOQS_MINIMAL_BUILD="KEM_ml_kem_512;SIG_ml_dsa_44" \
      -DCMAKE_INSTALL_PREFIX=/usr/local -DCMAKE_INSTALL_LIBDIR=lib \
 && cmake --build /tmp/build && cmake --install /tmp/build

# ---- compile the C client ----
FROM liboqs AS client-build
COPY src/client/client.c /tmp/client.c
RUN gcc -O2 -Wall /tmp/client.c -o /tmp/qses_client -loqs -lcrypto && strip /tmp/qses_client

# ---- install the Python wrapper from PyPI ----
FROM alpine:${ALPINE_VERSION} AS python-deps
ARG LIBOQS_PYTHON_VERSION
RUN apk add --no-cache python3 py3-pip
RUN pip install --no-cache-dir --break-system-packages --no-deps --target=/deps \
    liboqs-python==${LIBOQS_PYTHON_VERSION}

# ---- shared base for the two Python services ----
FROM alpine:${ALPINE_VERSION} AS python-base
RUN apk add --no-cache python3 py3-cryptography libcrypto3
COPY --from=liboqs /usr/local/lib/ /usr/local/lib/
COPY --from=python-deps /deps /deps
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