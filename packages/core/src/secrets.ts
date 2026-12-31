// Classifies exposed secret KEY NAMES (never values) by direct financial blast
// radius, so a leaked .env can be prioritised by what it actually costs you.
// This reads only the key names the prober already returned, redacted.

export type MoneyCategory = "cloud" | "payment" | "metered-api" | "messaging";

export interface MoneySecret {
  key: string;
  category: MoneyCategory;
  risk: string;
}

interface Signature {
  re: RegExp;
  category: MoneyCategory;
  risk: string;
}

// Matched against whole key names, case-insensitive. Patterns, not values.
const SIGNATURES: Signature[] = [
  {
    re: /^AWS_(SECRET_ACCESS_KEY|ACCESS_KEY_ID|SESSION_TOKEN)$/i,
    category: "cloud",
    risk: "AWS resources spun up on your bill (crypto mining runs into thousands fast)",
  },
  {
    re: /^(GOOGLE_APPLICATION_CREDENTIALS|GCP_[A-Z_]*KEY|GCLOUD_[A-Z_]+)$/i,
    category: "cloud",
    risk: "Google Cloud resources charged to your account",
  },
  { re: /^AZURE_(CLIENT_SECRET|[A-Z_]*KEY)$/i, category: "cloud", risk: "Azure resources charged to your account" },
  {
    re: /^(DIGITALOCEAN_TOKEN|DO_API_TOKEN|HETZNER_[A-Z_]+|LINODE_[A-Z_]*TOKEN)$/i,
    category: "cloud",
    risk: "cloud servers created on your bill",
  },
  {
    re: /^STRIPE_(SECRET_KEY|API_KEY|SK|LIVE_[A-Z_]+)$/i,
    category: "payment",
    risk: "fraudulent charges and refunds through your Stripe account",
  },
  {
    re: /^(PAYPAL_(CLIENT_SECRET|SECRET)|BRAINTREE_[A-Z_]+|SQUARE_ACCESS_TOKEN)$/i,
    category: "payment",
    risk: "fraudulent payments through your account",
  },
  {
    re: /^(CONEKTA_[A-Z_]*KEY|MERCADOPAGO_[A-Z_]+|MP_ACCESS_TOKEN|OPENPAY_[A-Z_]+)$/i,
    category: "payment",
    risk: "fraudulent charges through your payment provider",
  },
  {
    re: /^(OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|REPLICATE_API_TOKEN|HUGGINGFACE_[A-Z_]*TOKEN)$/i,
    category: "metered-api",
    risk: "your paid API credit drained",
  },
  {
    re: /^(TWILIO_(AUTH_TOKEN|ACCOUNT_SID)|VONAGE_[A-Z_]+|NEXMO_[A-Z_]+)$/i,
    category: "messaging",
    risk: "paid SMS and calls sent on your account",
  },
  {
    re: /^(SENDGRID_API_KEY|MAILGUN_[A-Z_]*KEY|POSTMARK_[A-Z_]*TOKEN)$/i,
    category: "messaging",
    risk: "paid email sent, and your sending reputation burned",
  },
];

/** Returns the subset of key names that carry direct financial risk, deduped, worst categories first. */
export function classifySecrets(keyNames: string[]): MoneySecret[] {
  const order: MoneyCategory[] = ["payment", "cloud", "metered-api", "messaging"];
  const out: MoneySecret[] = [];
  const seen = new Set<string>();
  for (const key of keyNames) {
    if (seen.has(key)) continue;
    const sig = SIGNATURES.find((s) => s.re.test(key));
    if (sig) {
      seen.add(key);
      out.push({ key, category: sig.category, risk: sig.risk });
    }
  }
  return out.sort((a, b) => order.indexOf(a.category) - order.indexOf(b.category));
}
