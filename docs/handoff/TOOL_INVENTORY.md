# Tool Inventory — T-TRAXX Delhivery MCP V1.3

Date: 2026-12-21 IST  
Branch: `v1.3-full-tools` (branched from verified `v1.2-sdk` commit `2c24653` / `8b6a19f`)

## Summary

- **Total official DelhiveryOne MCP tools:** 22 (verified from live upstream Cloudflare logs)
- **Core read-only tools retained from V1.2:** 5
- **Additional read/calculation tools added in V1.3:** 12
- **Operational mutation tools (owner-confirmed) added in V1.3:** 5
- **Default policy for unknown/unlisted tools:** DENIED

## Core Read-Only Tools (5 — Retained from V1.2)

| # | Tool Name | Classification | Policy | Live Status |
|---|---|---|---|---|
| 1 | `get-wallet-details` | `read_only` | Allowed | Live-verified in V1.2 (INR 338.35) |
| 2 | `list-client-mappings` | `read_only` | Allowed | Upstream name verified; mocked in V1.3 |
| 3 | `lrn-shipment-search` | `read_only` | Allowed | Upstream name verified; mocked in V1.3 |
| 4 | `get-shipment-details-by-awb` | `read_only` | Allowed | Upstream name verified; mocked in V1.3 |
| 5 | `get-awb-transit-history` | `read_only` | Allowed | Upstream name verified; mocked in V1.3 |

## Expanded Read / Calculation Tools (12 — Added in V1.3)

| # | Tool Name | Classification | Policy | Live Status |
|---|---|---|---|---|
| 6 | `list-channels` | `read_only` | Allowed | Upstream name verified; mocked in V1.3 |
| 7 | `list-exceptions` | `read_only` | Allowed | Upstream name verified; mocked in V1.3 |
| 8 | `list-starfleet-orders` | `read_only` | Allowed | Upstream name verified; mocked in V1.3 |
| 9 | `bulk-rate-calculator` | `read_only` | Allowed | Upstream name verified; mocked in V1.3 |
| 10 | `list-pickup-requests` | `read_only` | Allowed | Upstream name verified; mocked in V1.3 |
| 11 | `get-pickup-request-details` | `read_only` | Allowed | Upstream name verified; mocked in V1.3 |
| 12 | `list-pickup-locations` | `read_only` | Allowed | Upstream name verified; mocked in V1.3 |
| 13 | `shipment-search` | `read_only` | Allowed | Upstream name verified; mocked in V1.3 |
| 14 | `get-sale-order` | `read_only` | Allowed | Upstream name verified; mocked in V1.3 |
| 15 | `list-sale-orders-es` | `read_only` | Allowed | Upstream name verified; mocked in V1.3 |
| 16 | `list-client-tickets` | `read_only` | Allowed | Upstream name verified; mocked in V1.3 |
| 17 | `get-ticket-details` | `read_only` | Allowed | Upstream name verified; mocked in V1.3 |

## Operational Mutation Tools (5 — Owner Confirmation Required)

| # | Tool Name | Classification | Guard | Live Execution Status |
|---|---|---|---|---|
| 18 | `create-sale-order-b2c` | `mutation` | HMAC confirmation + expiry + replay + dedup + audit log | **Not executed live** (mock-tested only) |
| 19 | `manifest-order-b2c` | `mutation` | HMAC confirmation + expiry + replay + dedup + audit log | **Not executed live** (mock-tested only) |
| 20 | `edit-pickup-add-awbs` | `mutation` | HMAC confirmation + expiry + replay + dedup + audit log | **Not executed live** (mock-tested only) |
| 21 | `create-pickup-request` | `mutation` | HMAC confirmation + expiry + replay + dedup + audit log | **Not executed live** (mock-tested only) |
| 22 | `update-exceptions` | `mutation` | HMAC confirmation + expiry + replay + dedup + audit log | **Not executed live** (mock-tested only) |
