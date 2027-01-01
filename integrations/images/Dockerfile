# The services the conformance suites start beside Postgres (pooler.sh: PgBouncer), a stage each, pinned by digest
# as the other images are (Dependabot moves the digests). Never built: the scripts read each stage's image by its
# name.
FROM edoburu/pgbouncer:v1.26.2-p0@sha256:001ba8507c02529935f25116d7ca678b95a1112c7b1d8b682f6d986b8c76f28c AS pgbouncer
# Neon's WebSocket proxy, for its serverless driver in front of a plain Postgres (nextjs/test.sh); it is published
# as latest only
FROM ghcr.io/neondatabase/wsproxy:latest@sha256:7f2e2149aa6a57ba382a140102fba44f5053f3e44389ccc18adcecf896054efb AS wsproxy
# Redis, the queues' broker for the background jobs (fastapi/test.sh: Celery's and RQ's workers; nextjs/test.sh: BullMQ)
FROM redis:8.10.5-alpine@sha256:2a58d42216369bf49c5054fd0c6dd01586c1805f84af3ec93a3bcb88f8d119cd AS redis
# sqlc, which the Go suite runs to check the app's generated queries (integrations/go/test.sh)
FROM sqlc/sqlc:1.31.1@sha256:70f53171d27b2424e9358869975455a6e955a5aa8e58a998a270a6e34e525537 AS sqlc
# the Rails suite's Ruby (rails/test.sh builds rails/ruby.Dockerfile on it)
FROM ruby:4.0-slim@sha256:a8dbaa17068941812c9eeee3cfccf8ee4e46ca862eb70edf12659bc261b49f57 AS ruby
# ... and the oldest Ruby the gem claims, which the suite runs too (rails/test.sh with RUBY=ruby33)
FROM ruby:3.3-slim@sha256:235852a5d3529a82660db16a96a8fb0360674bda461c2a031ade70a390da2039 AS ruby33
# the Axum suite's Rust (axum/test.sh builds axum/rust.Dockerfile on it)
FROM rust:1.99-slim@sha256:f6c4a35d21dbb3c89d7a8d056c193e94fc09037f2b58dd858b09c39a47dd02d7 AS rust
# the Phoenix suite's Elixir (phoenix/test.sh builds phoenix/elixir.Dockerfile on it)
FROM elixir:1.20-slim@sha256:ab1405bf5e3d6402d2bb76e60ebb923118f00538fcb3570320d0743f3bc4ec90 AS elixir
# the Laravel suite's PHP and Composer (laravel/test.sh builds laravel/php.Dockerfile on them)
FROM php:8.4-cli-alpine@sha256:c9d55046ede7de592a7af08e95bad3d634c9872042ecc4dfc6c86309dc7a3f0e AS php
FROM composer:2.9@sha256:b09bccd91a78fe8a9ab4b33d707b862e8fe54fec17782e32683ad2a69c46867d AS composer
# Electric, the sync engine (electric/test.sh, a preview; examples/helpdesk/test.sh reads it too), and nginx, the
# shared cache it puts in front of the app
FROM electricsql/electric:1.8.1@sha256:efb6fa43859d67cb8c73439e0c8bc0f7a3daa467500fb06f2a924bcb2070c139 AS electric
FROM nginx:1.31.11-alpine-slim@sha256:16e1ee2677b0d3bd86f318c5d92e53e77fd84ee60a51313f712b805367059865 AS nginx
# zero-cache, the sync engine Zero's clients connect to (zero/test.sh, a preview)
FROM rocicorp/zero:1.11.6@sha256:bb71781089822124b4ca66de9979fbc99f1a9c884ed0a2587106ed4a1ebb7b36 AS zero
# the PowerSync service, which PowerSync's clients sync from (powersync/test.sh, a preview)
FROM journeyapps/powersync-service:1.27.2@sha256:d7a99817057a42dae9e6d8fe0c70b49d99105dcac8b8ab0e9ed3cf1ff0978b8b AS powersync
