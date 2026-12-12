# Backend image: non-root (10001), no shell and no package manager in the final image.
FROM python:3.14-slim AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv /opt/venv
COPY requirements.txt /tmp/requirements.txt
RUN /opt/venv/bin/pip install --no-compile -r /tmp/requirements.txt \
    && /opt/venv/bin/pip install --no-compile pip-audit \
    && /opt/venv/bin/pip-audit -r /tmp/requirements.txt --progress-spinner off

FROM python:3.14-slim
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    BACKEND_SECRETS_DIR=/run/app-secrets
COPY --from=build /opt/venv /opt/venv
WORKDIR /app
COPY alembic.ini ./
COPY migrations ./migrations
COPY app ./app
# The secrets volume inherits the owner and mode of this mount point on first use.
# Last RUN: remove shells, package managers and pip, so nothing can spawn a shell at runtime.
RUN groupadd --gid 10001 app && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin app \
    && install -d -o 10001 -g 10001 -m 0750 /run/app-secrets \
    && rm -rf /opt/venv/bin/pip* /usr/local/bin/pip* /usr/local/lib/python3.14/site-packages/pip \
       /usr/bin/apt* /usr/bin/dpkg* /usr/bin/perl* /bin/bash /bin/dash /bin/sh /usr/bin/sh /usr/bin/bash /usr/bin/dash
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --retries=3 CMD ["python", "-m", "app.cli", "healthcheck"]
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-server-header", "--no-access-log"]
