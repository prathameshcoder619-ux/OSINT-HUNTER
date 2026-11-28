from __future__ import annotations
from pathlib import Path
from typing import Any
from PIL import Image, ExifTags, ImageStat
from .core import now_iso, sha256_file

def analyze_image(path: str, model_path: str | None = None, confidence: float = 0.35) -> dict[str, Any]:
    p = Path(path).expanduser().resolve()
    if not p.is_file():
        raise FileNotFoundError(p)
    with Image.open(p) as im:
        exif_raw = im.getexif()
        exif = {}
        for key, value in exif_raw.items():
            name = ExifTags.TAGS.get(key, str(key))
            # Avoid exposing GPS coordinates in the default report.
            if name == "GPSInfo":
                exif["GPSInfo"] = "Present (coordinates withheld; inspect locally if authorized)"
            elif isinstance(value, bytes):
                exif[name] = value.decode("utf-8", "replace")[:200]
            else:
                exif[name] = str(value)[:300]
        stat = ImageStat.Stat(im.convert("RGB").resize((64, 64)))
        result: dict[str, Any] = {
            "kind": "image_analysis", "filename": p.name, "collected_at": now_iso(),
            "sha256": sha256_file(p), "format": im.format, "mode": im.mode,
            "width": im.width, "height": im.height, "megapixels": round(im.width * im.height / 1_000_000, 2),
            "exif": exif, "average_rgb": [round(x, 1) for x in stat.mean],
            "object_detection": {"status": "not_configured", "objects": [],
                "message": "For object recognition, install the optional vision extra and supply a local YOLO model file."}
        }
    if model_path:
        try:
            from ultralytics import YOLO
            model_file = Path(model_path).expanduser()
            if not model_file.is_file():
                raise FileNotFoundError(f"Model file not found: {model_file}")
            model = YOLO(str(model_file))
            predictions = model(str(p), conf=confidence, verbose=False)
            objects = []
            for pred in predictions:
                names = pred.names
                for box in pred.boxes:
                    cls_id = int(box.cls[0])
                    objects.append({
                        "label": str(names.get(cls_id, cls_id)),
                        "confidence": round(float(box.conf[0]), 3),
                        "box_xyxy": [round(float(v), 1) for v in box.xyxy[0].tolist()]
                    })
            result["object_detection"] = {
                "status": "complete", "objects": objects,
                "message": "Non-identifying object labels only; no face recognition or person identification."
            }
        except ImportError:
            result["object_detection"]["status"] = "dependency_missing"
            result["object_detection"]["message"] = "Install with: pip install -e '.[vision]'"
        except Exception as e:
            result["object_detection"]["status"] = "error"
            result["object_detection"]["message"] = str(e)
    return result
