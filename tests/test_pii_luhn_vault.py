import unittest

from sentinel_eval.pii_vault import PIIVault, validate_luhn


class TestPIILuhnVault(unittest.TestCase):
    def test_luhn_checksum_valid_and_invalid_numbers(self) -> None:
        # Valid ISO/IEC 7812 Luhn test card numbers (Visa, Mastercard, Amex)
        self.assertTrue(validate_luhn("4532-0151-1283-0366"))
        self.assertTrue(validate_luhn("5425 2334 3010 9903"))
        self.assertTrue(validate_luhn("378282246310005"))

        # Corrupted check digit, wrong length, or all-zeros must fail Luhn
        self.assertFalse(validate_luhn("4532-0151-1283-0367"))
        self.assertFalse(validate_luhn("5425 2334 3010 9901"))
        self.assertFalse(validate_luhn("0000-0000-0000-0000"))
        self.assertFalse(validate_luhn("12345678"))

    def test_valid_luhn_redacted_while_invalid_16_digit_id_untouched(self) -> None:
        vault = PIIVault()
        text = (
            "Charge card 4532-0151-1283-0366 for shipment tracking ID 4532-0151-1283-0367."
        )
        res = vault.redact(text)
        self.assertEqual(res.entity_count, 1)
        self.assertIn("<VAULT:CARD_01>", res.redacted_text)
        self.assertIn("4532-0151-1283-0367", res.redacted_text)
        self.assertNotIn("4532-0151-1283-0366", res.redacted_text)

    def test_aws_key_github_pat_and_jwt_secret_tokenization(self) -> None:
        vault = PIIVault()
        aws_key = "AKIAIOSFODNN7EXAMPLE"
        gh_pat = "ghp_1234567890abcdefghijklmnopqrstuvwxyzAB"
        jwt_tok = (
            "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiJ1c2VyXzQyIiwicm9sZSI6ImFkbWluIn0."
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        )
        raw = f"env: AWS={aws_key}, GH={gh_pat}, AUTH={jwt_tok}"
        res = vault.redact(raw)

        self.assertEqual(res.entity_count, 3)
        self.assertIn("<VAULT:SECRET_01>", res.redacted_text)
        self.assertIn("<VAULT:SECRET_02>", res.redacted_text)
        self.assertIn("<VAULT:SECRET_03>", res.redacted_text)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", res.redacted_text)
        self.assertNotIn("ghp_", res.redacted_text)
        self.assertNotIn("eyJhbGci", res.redacted_text)

    def test_email_phone_and_private_ipv4_redaction(self) -> None:
        vault = PIIVault()
        raw = (
            "Contact sre-oncall@enterprise.io or +1-415-555-0199 regarding node 10.24.18.92."
        )
        res = vault.redact(raw)
        self.assertEqual(res.entity_count, 3)
        self.assertIn("<VAULT:EMAIL_01>", res.redacted_text)
        self.assertIn("<VAULT:PHONE_01>", res.redacted_text)
        self.assertIn("<VAULT:IPV4_01>", res.redacted_text)

    def test_public_ipv4_and_iso_dates_not_falsely_redacted(self) -> None:
        vault = PIIVault()
        raw = "DNS 8.8.8.8 and Cloudflare 1.1.1.1 checked on 2026-12-17 release v2.14.0."
        res = vault.redact(raw)
        self.assertEqual(res.entity_count, 0)
        self.assertEqual(res.redacted_text, raw)

    def test_deterministic_reuse_and_exact_roundtrip_rehydration(self) -> None:
        vault = PIIVault()
        raw_prompt = (
            "Send receipt for card 4532 0151 1283 0366 to alice@kyushu-u.ac.jp "
            "and CC alice@kyushu-u.ac.jp from bastion 192.168.10.45."
        )
        redacted = vault.redact(raw_prompt)
        # Same email appearing twice must reuse <VAULT:EMAIL_01>
        self.assertEqual(redacted.redacted_text.count("<VAULT:EMAIL_01>"), 2)
        self.assertNotIn("<VAULT:EMAIL_02>", redacted.redacted_text)

        simulated_llm_reply = (
            "Confirmed: receipt for <VAULT:CARD_01> has been dispatched to "
            "<VAULT:EMAIL_01> via internal relay <VAULT:IPV4_01>."
        )
        restored = vault.rehydrate(simulated_llm_reply)
        self.assertEqual(
            restored,
            "Confirmed: receipt for 4532 0151 1283 0366 has been dispatched to "
            "alice@kyushu-u.ac.jp via internal relay 192.168.10.45.",
        )

    def test_redaction_is_idempotent_on_existing_vault_placeholders(self) -> None:
        vault = PIIVault()
        first = vault.redact("User bob@corp.example key AKIAIOSFODNN7EXAMPLE")
        second = vault.redact(first.redacted_text)
        self.assertEqual(first.redacted_text, second.redacted_text)
        self.assertEqual(second.entity_count, 0)


if __name__ == "__main__":
    unittest.main()
