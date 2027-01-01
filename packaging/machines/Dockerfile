# The clean machines packaging/test.sh installs rowstile on, a stage each, pinned by digest as the other images are
# (Dependabot moves the digests: a red packaging job then comes from a change in git, not from a tag pushed again
# overnight). Never built: test.sh reads each stage's image by its name.
FROM node:24@sha256:94e2ee3f505eff24c7ce2b866a6df9285f9652c42c9beefd1070ec3effc13e1f AS node
# the lowest Node the package's engines state (packaging/npm/rowstile/package.json): no other Node 22.12 exists
FROM node:22.12.0-slim@sha256:35531c52ce27b6575d69755c73e65d4468dba93a25644eed56dc12879cae9213 AS node-floor
FROM node:24-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS node-slim
FROM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS node-alpine
FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f AS python
FROM python:3.11-slim@sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d AS python-3.11
