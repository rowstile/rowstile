# The file manager: the web app built, then the backend serving it. Build context: the repository root
FROM node:24-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS web
WORKDIR /web
COPY examples/filemanager/frontend/package.json examples/filemanager/frontend/package-lock.json ./
RUN npm ci
COPY examples/filemanager/frontend/ ./
RUN npm run build

FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
COPY --from=ghcr.io/astral-sh/uv:0.12.21@sha256:a7aed3216253ee804de3e2d8afa5073baa1a177335345d43845cd4165e43b711 /uv /usr/local/bin/uv
WORKDIR /fm/backend
COPY examples/filemanager/backend/pyproject.toml examples/filemanager/backend/uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY examples/filemanager/backend/ ./
COPY examples/filemanager/db/ /fm/db/
COPY --from=web /web/dist /fm/frontend/dist
ENV PATH=/fm/backend/.venv/bin:$PATH
# the app, as fm_app. The migrations and the policy run before it, as the database's admin, in a service of their
# own (docker-compose.yml: python /fm/db/migrate.py), so the app never holds the admin's password
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
