---
id: ecommerce-marketplace-vendors
title: "E-Commerce & Marketplace: Multi-Vendor Isolation & Refund Limits"
sidebar_label: "E-Commerce & Marketplace"
---

# E-Commerce & Marketplace: Multi-Vendor Isolation & Refund Limits

## Business & Regulatory Need

Multi-vendor marketplaces (like Shopify/Amazon-style platforms) must isolate thousands of third-party sellers while empowering customer support agents safely:
1. **Strict Seller Isolation**: A `SellerAdmin` can manage products and fulfill orders **only where `resource.sellerId == principal.sellerId`** — never another merchant's orders.
2. **Tiered Refund Authority**:
   - `SupportAgent` can issue refunds up to **$100** (`amountCents <= 10000`).
   - `SupportLead` can issue refunds up to **$1,000** (`amountCents <= 100000`).
   - `FinanceAdmin` has no dollar cap.
3. **Order Integrity Guardrails (`forbid`)**:
   - No one (not even `SellerAdmin`) can edit or cancel an order once `resource.status == "shipped"` or under an active chargeback (`resource.hasChargebackDispute == true`).

## Entity & Hierarchy Model

```mermaid
flowchart TD
    Role["Role\n(SellerAdmin / SupportAgent / SupportLead / FinanceAdmin)"]
    User["User\n(sellerId)"] --> Role
    Store["Storefront\n(sellerId)"]
    Order["Order\n(sellerId, amountCents, status, hasChargebackDispute)"] --> Store
```

## Cedar Schema

```cedarschema
namespace Marketplace {
  entity Role;
  entity Storefront;
  entity User in [Role] {
    sellerId: String
  };
  entity Order in [Storefront] {
    sellerId: String,
    amountCents: Long,
    status: String,
    hasChargebackDispute: Bool
  };

  action "ViewOrder", "FulfillOrder", "CancelOrder", "IssueRefund" appliesTo {
    principal: [User],
    resource: [Order]
  };
}
```

## Complex Cedar Policies

```cedar
@id("seller-manage-own-orders")
permit (
  principal in Marketplace::Role::"SellerAdmin",
  action in [Marketplace::Action::"ViewOrder", Marketplace::Action::"FulfillOrder", Marketplace::Action::"CancelOrder"],
  resource is Marketplace::Order
)
when {
  resource.sellerId == principal.sellerId
};

@id("support-agent-refund-up-to-100")
permit (
  principal in Marketplace::Role::"SupportAgent",
  action in [Marketplace::Action::"ViewOrder", Marketplace::Action::"IssueRefund"],
  resource is Marketplace::Order
)
when {
  action == Marketplace::Action::"ViewOrder" || resource.amountCents <= 10000
};

@id("support-lead-refund-up-to-1000")
permit (
  principal in Marketplace::Role::"SupportLead",
  action in [Marketplace::Action::"ViewOrder", Marketplace::Action::"IssueRefund"],
  resource is Marketplace::Order
)
when {
  action == Marketplace::Action::"ViewOrder" || resource.amountCents <= 100000
};

@id("finance-admin-unlimited-refunds")
permit (
  principal in Marketplace::Role::"FinanceAdmin",
  action in [Marketplace::Action::"ViewOrder", Marketplace::Action::"IssueRefund"],
  resource is Marketplace::Order
);

@id("forbid-cancel-shipped-or-disputed")
forbid (
  principal,
  action == Marketplace::Action::"CancelOrder",
  resource is Marketplace::Order
)
when {
  resource.status == "shipped" || resource.hasChargebackDispute == true
};

@id("forbid-refund-under-chargeback-except-finance")
forbid (
  principal,
  action == Marketplace::Action::"IssueRefund",
  resource is Marketplace::Order
)
when {
  resource.hasChargebackDispute == true && !(principal in Marketplace::Role::"FinanceAdmin")
};
```

## How This Maps to the Need & How to Read the Policy

- **Multi-Tenant Merchant Isolation Without N Policies**: A single `seller-manage-own-orders` rule enforces strict isolation across 10,000+ sellers by comparing `resource.sellerId == principal.sellerId`.
- **Preventing Double-Refunds During Chargebacks**: When a customer opens a bank chargeback (`hasChargebackDispute == true`), `forbid-refund-under-chargeback-except-finance` immediately stops support agents from issuing a duplicate refund while still allowing `FinanceAdmin` to settle it.

## Sample `/authorize/can` Call (Cross-Seller Access Blocked)

```bash
curl -X POST https://sentinel.internal/api/v1/apps/app_marketplace/authorize/can \
  -H "X-API-Key: $APP_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "principal": {
      "type": "User",
      "id": "merchant-acme",
      "roles": ["SellerAdmin"],
      "attributes": { "sellerId": "seller_acme" }
    },
    "action": "FulfillOrder",
    "resource": {
      "type": "Order",
      "id": "ord-7712",
      "attributes": {
        "sellerId": "seller_globex",
        "amountCents": 4500,
        "status": "paid",
        "hasChargebackDispute": false
      }
    }
  }'
```

Response (`200 OK` — `Deny` because `seller_acme != seller_globex`):

```json
{
  "allowed": false,
  "decision": "Deny",
  "determiningPolicies": []
}
```
