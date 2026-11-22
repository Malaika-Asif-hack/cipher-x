"""Validated synthetic checkout; no payment processing or card storage."""

import re


def checkout_details(data):
    customer = data.get("customer")
    if not isinstance(customer, dict):
        raise ValueError("Enter customer and delivery details.")
    clean = {}
    for name in ("name", "email", "phone", "address", "city", "postal_code", "country"):
        value = customer.get(name)
        if not isinstance(value, str) or not 1 <= len(value.strip()) <= 160:
            raise ValueError(
                f"Enter a valid {name.replace('_', ' ')} (1–160 characters)."
            )
        clean[name] = value.strip()
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", clean["email"]):
        raise ValueError("Enter a valid email address.")
    if not re.fullmatch(r"[+0-9 ()-]{7,24}", clean["phone"]):
        raise ValueError("Enter a valid phone number.")
    payment = data.get("payment", {})
    if not isinstance(payment, dict) or payment.get("method") not in (
        "cod",
        "demo_card",
        "online_wallet",
    ):
        raise ValueError("Choose cash on delivery, demo card or online wallet.")
    result = {"method": payment["method"], "status": "demo_only_no_charge"}
    if payment["method"] == "demo_card":
        # Only this synthetic number is accepted. Never retain PAN or CVV.
        if (
            payment.get("card_number") != "4242 4242 4242 4242"
            or payment.get("expiry") != "12/30"
            or payment.get("cvv") != "123"
        ):
            raise ValueError(
                "Use test card 4242 4242 4242 4242, expiry 12/30, CVV 123 only."
            )
        holder = payment.get("cardholder", "")
        if not isinstance(holder, str) or not 1 <= len(holder.strip()) <= 160:
            raise ValueError("Enter a fictional cardholder name.")
        result.update(cardholder=holder.strip(), last4="4242")
    if payment["method"] == "online_wallet":
        provider = payment.get("provider")
        if provider not in ("jazzcash", "easypaisa"):
            raise ValueError("Choose JazzCash or Easypaisa.")
        transaction = payment.get("transaction_id", "")
        if not isinstance(transaction, str) or not re.fullmatch(
            r"[A-Za-z0-9-]{4,64}", transaction.strip()
        ):
            raise ValueError(
                "Enter a transaction reference (4–64 letters, digits or hyphens)."
            )
        sender = payment.get("sender_name", "")
        if not isinstance(sender, str) or not 1 <= len(sender.strip()) <= 160:
            raise ValueError("Enter the fictional wallet sender name.")
        if not isinstance(data.get("receipt"), dict):
            raise ValueError(
                "A payment receipt image is required for online wallet orders."
            )
        result.update(
            provider=provider,
            transaction_id=transaction.strip().upper(),
            sender_name=sender.strip(),
            status="pending_verification",
        )
    return clean, result
