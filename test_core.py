import tempfile
from pathlib import Path
import pytest
from osinthunter.core import normalize_domain, add_public_reference, save_case
from osinthunter.images import analyze_image
from PIL import Image

def test_normalize_domain():
    assert normalize_domain("HTTPS://Example.ORG/path") == "example.org"

def test_reject_invalid_domain():
    with pytest.raises(ValueError):
        normalize_domain("not a domain")

def test_public_reference_requires_http():
    with pytest.raises(ValueError):
        add_public_reference("javascript:alert(1)")

def test_image_metadata(tmp_path):
    image = tmp_path / "sample.png"
    Image.new("RGB", (32, 24), (10, 20, 30)).save(image)
    result = analyze_image(str(image))
    assert result["width"] == 32
    assert result["height"] == 24
    assert result["object_detection"]["status"] == "not_configured"

def test_save_case(tmp_path):
    path = save_case(tmp_path, {"kind":"test"})
    assert path.exists()
