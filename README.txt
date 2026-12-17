INVOICE PAYMENT TRACKER - multi-user version
============================================

FOR INTERNET (CLOUD) HOSTING SEE DEPLOY-CLOUD.txt

INSTALL ON AN OFFICE PC (alternative)
1. Install Node.js LTS (version 24 or newer) from https://nodejs.org  (default options).
2. Unzip this folder somewhere permanent, e.g.  D:\InvoiceTracker
3. Double-click start.bat. The window shows:
     - the first admin password (also saved in data\FIRST-ADMIN-PASSWORD.txt)
     - the address other PCs use, e.g. http://192.168.1.20:8080
   If Windows Firewall asks, click "Allow access" (Private networks).
4. Open http://localhost:8080 , log in as "admin", set your own password,
   then delete data\FIRST-ADMIN-PASSWORD.txt.
   Keep the black window open (minimise it) while people use the app.
   To start automatically: put a shortcut to start.bat in shell:startup.

DAILY USE (Admin / Accounts)
- Import tab (any user): drop the daily "Invoice Wise Sales Detail" and "Cash Collection" .xls files,
  or choose your download folder once and click "Sync now".
  Invoice No / Receipt No are unique, so re-importing never creates duplicates.
- Users tab: create one login per Level 1 (sales person) and Level 2 (manager).

ROLES
- Admin / Accounts : sees everything, imports files, settings, users, activity log.
- Level 1          : sees and edits ONLY invoices/receipts of their own Level 1 code
                     (match receipts to invoices, deducted AIT/VDS amounts, certificates, remarks).
                     Invoice and receipt data/amounts can never be edited - they come from the files.
- Level 2          : same as Level 1 for their whole team (Level 2 code).
- Anyone can import the daily files; duplicate Invoice No / Receipt No are ignored/updated.
- Viewer           : sees everything, read-only.
Every change is recorded with user name and time (Activity log, and History on each invoice).

DATA & BACKUP
- All data is in the data\ folder (tracker.db). A copy is made every day in data\backups
  (30 days kept). Copy data\backups to another drive or cloud folder regularly.
- To use a different port:  set PORT=9000 before "node server.js" in start.bat.
