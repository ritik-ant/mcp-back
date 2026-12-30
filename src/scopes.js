export const AGENT_SCOPES = {
  "products:read": { description: "Search and view products in the catalog.", sensitive: false },
  "products:write": { description: "Add products and edit the products you listed.", sensitive: true },
  "orders:read": { description: "See your orders and their payment status.", sensitive: false },
  "payments:create": {
    description: "Start a checkout for you. You still approve every payment on the payment provider's page.",
    sensitive: true,
  },
};

// Only the first-party website can hold this scope.
export const ACCOUNT_SCOPE = "account:manage";
export const DEFAULT_SCOPES = ["products:read"];
export const WEB_SCOPES = [...Object.keys(AGENT_SCOPES), ACCOUNT_SCOPE];
