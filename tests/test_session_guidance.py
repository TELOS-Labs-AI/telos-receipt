"""An envelope check can direct a session holder to the right verifier."""
import pytest

from telos_receipt import build_receipt, verify_receipt


@pytest.mark.parametrize("as_wire", [str, str.encode], ids=["text", "bytes"])
def test_session_header_guidance_preserves_envelope_refusal(as_wire):
    header = "TES-SESSION-BUNDLE/2"
    assert verify_receipt(build_receipt("note", {}, "sample"))["match"] is True
    for ending in ("", "\nbody", "\r\nbody"):
        result = verify_receipt(as_wire(header + ending))
        assert result["match"] is False
        assert result["signature_verified"] is False
        assert "https://telos-labs.ai/TES/verify-steps" in result["reason"]

    for other in (header + "0\nbody", "prefix\n" + header, header + "\rbody", "TES-SESSION-BUNDLE/1\n"):
        result = verify_receipt(as_wire(other))
        assert result["match"] is False
        assert result["reason"] == "receipt is not a JSON object"


def test_session_guidance_preserves_exact_input_types():
    class Text(str):
        pass

    class Wire(bytes):
        pass

    for value in (Text("TES-SESSION-BUNDLE/2"), Wire(b"TES-SESSION-BUNDLE/2")):
        assert verify_receipt(value)["reason"] == "receipt is not a JSON object"
