#!/bin/sh
set -e

: "${SECRET_KEY:?SECRET_KEY must be supplied through an environment variable or secret}"
: "${ADMIN_PASSWORD:?ADMIN_PASSWORD must be supplied through an environment variable or secret}"

export SECRET_KEY ADMIN_PASSWORD
exec gunicorn -b 0.0.0.0:8000 --workers 2 app:app