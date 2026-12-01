# Fareed calculator app

Encrypted app shell. A daily job (`.github/workflows/sync.yml`) refreshes supplier prices:
- `prices.bin`: encrypted prices, readable only inside the calculator app.
- `catalog-prices.json`: public selling prices read by the catalog and website.
- `status.json`: when the job last checked.
