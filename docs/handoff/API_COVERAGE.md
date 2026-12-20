# API Coverage & Logistics Assistant Roadmap

Date: 2026-12-21 IST

## Covered in V1.3 (Official DelhiveryOne MCP)

All 22 tools exposed by `https://mcp-client.delhivery.com/mcp` are routed and guarded in V1.3:
- Wallet & account: `get-wallet-details`, `list-client-mappings`, `list-channels`
- Shipments & orders: `lrn-shipment-search`, `get-shipment-details-by-awb`, `get-awb-transit-history`, `shipment-search`, `get-sale-order`, `list-sale-orders-es`, `list-starfleet-orders`
- Rates: `bulk-rate-calculator`
- Pickups: `list-pickup-requests`, `get-pickup-request-details`, `list-pickup-locations`, `create-pickup-request`, `edit-pickup-add-awbs`
- Exceptions & support: `list-exceptions`, `update-exceptions`, `list-client-tickets`, `get-ticket-details`
- Order creation & manifest: `create-sale-order-b2c`, `manifest-order-b2c`

## Additional Roadmap Items (To Investigate Against Official Delhivery Docs)

Per project rules, **no undocumented endpoints are guessed or implemented here**. Each capability below should be validated against official Delhivery One / Client API documentation and account permissions before implementation:

| Capability | Status | Next Step |
|---|---|---|
| Wallet transaction history | Not in 22 MCP tools | Verify official billing/ledger REST API permissions |
| Freight invoices & shipping expenses | Not in 22 MCP tools | Verify official invoicing API or portal export API |
| COD remittance | Not in 22 MCP tools | Verify official COD remittance report endpoint |
| NDR & RTO reports | Partial (`list-exceptions`, `update-exceptions`) | Verify reporting endpoint for bulk NDR/RTO analytics |
| Shipment analytics | Aggregatable from `list-sale-orders-es` / `shipment-search` | Build read-only summary layer after live schema capture |
| Google Sheets reconciliation | Planned (separate integration) | Connect read-only MCP outputs via Apps Script or Sheets API |
| Automatic alerts | Planned (free-tier Cron Trigger) | Low-balance / NDR threshold alerts via Cloudflare Cron |
