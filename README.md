# Invoice Payment Tracker

Multi-user web app for tracking invoice-wise payments, pending bills and pending AIT/VDS deductions
from the daily "Invoice Wise Sales Detail" and "Cash Collection" Excel exports.

- Deploy on Railway: see `DEPLOY-CLOUD.txt` (Dockerfile included; mount a volume at `/data`, set `ADMIN_PASSWORD`).
- Run on an office PC: see `README.txt` (`node server.js`, Node.js 22.13+ / 24).

No external npm dependencies. Data is stored in SQLite (`/data/tracker.db`) with daily backups in `/data/backups`.
