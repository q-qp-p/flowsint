"""Detection of cryptocurrency wallet addresses."""

from flowsint_types import CryptoWallet, Username
from flowsint_types.registry import TYPE_REGISTRY, load_all_types

NANO = "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3"


def test_detects_bitcoin_and_ethereum_addresses():
    assert CryptoWallet.detect("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa") is True
    assert CryptoWallet.detect("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq") is True
    assert CryptoWallet.detect("0x52908400098527886E0F7030069857D2E4169EE7") is True


def test_detects_nano_addresses():
    assert CryptoWallet.detect(NANO) is True
    assert CryptoWallet.detect(f"  {NANO}  ") is True
    assert CryptoWallet.detect(NANO.replace("nano_", "xrb_")) is True


def test_rejects_malformed_nano_addresses():
    assert CryptoWallet.detect(NANO[:-1]) is False  # too short
    assert CryptoWallet.detect(NANO + "3") is False  # too long
    assert CryptoWallet.detect(NANO[:-1] + "l") is False  # l is not in the alphabet
    assert CryptoWallet.detect(NANO.replace("nano_", "ban_")) is False


def test_wallet_addresses_are_not_usernames():
    assert Username.detect(NANO) is False
    assert Username.detect("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa") is False
    assert Username.detect("@" + NANO[:20]) is True


def test_a_wallet_address_is_detected_as_a_wallet_whatever_the_order():
    load_all_types()
    for address in (NANO, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"):
        matches = [
            name
            for name, cls in TYPE_REGISTRY.all_types().items()
            if name != "Phrase" and hasattr(cls, "detect") and cls.detect(address)
        ]
        assert matches == ["CryptoWallet"], (address, matches)
