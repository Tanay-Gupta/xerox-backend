"""
Pillow 2-bit (4-shade) + 1200px WebP (quality 85) compression pipeline for Pawprint Club.

- Caps image width at 1200px (and height at 3000px) with EXIF auto-orientation.
- Converts to crisp 2-bit (4 shades of gray: 0, 85, 170, 255) with Floyd-Steinberg
  dithering for a sharp retro Game Boy / thermal Polaroid aesthetic.
- Encodes as WebP at quality 85 (method=6) for crisp rendering and low egress on
  Supabase's free plan.
"""

from __future__ import annotations

import base64
import io
import os
import re
from typing import Tuple

from fastapi import HTTPException
from PIL import Image, ImageOps

MAX_UPLOAD_MB = float(os.getenv("MAX_UPLOAD_MB", "6"))
MAX_UPLOAD_BYTES = int(MAX_UPLOAD_MB * 1024 * 1024)
MAX_IMAGE_WIDTH = int(os.getenv("MAX_IMAGE_WIDTH", "1200"))
MAX_IMAGE_HEIGHT = int(os.getenv("MAX_IMAGE_HEIGHT", "3000"))
WEBP_QUALITY = int(os.getenv("WEBP_QUALITY", "85"))
# "2bit" (default: 4 shades of gray) or "full" (full RGB 1200px WebP)
IMAGE_COLOR_MODE = os.getenv("IMAGE_COLOR_MODE", "2bit").strip().lower()

# Guard against decompression bombs
Image.MAX_IMAGE_PIXELS = 16_000_000

DATA_URL_RE = re.compile(
    r"^data:image/(png|jpeg|jpg|webp|gif);base64,([A-Za-z0-9+/=\s]+)$",
    re.IGNORECASE,
)

# Fixed 2-bit (4-shade) grayscale palette: 0 (black), 85 (dark gray), 170 (light gray), 255 (white)
_TWO_BIT_PALETTE_IMG = Image.new("P", (1, 1))
_TWO_BIT_PALETTE_IMG.putpalette(
    [0, 0, 0, 85, 85, 85, 170, 170, 170, 255, 255, 255] + [0] * (252 * 3)
)


def decode_data_url(data_url: str) -> bytes:
    """Validate and base64-decode an image data URL with strict size caps."""
    if len(data_url) > int(MAX_UPLOAD_BYTES * 1.45) + 128:
        raise HTTPException(
            status_code=413,
            detail=f"Image is too large. Please keep uploads under {MAX_UPLOAD_MB:.0f} MB.",
        )

    match = DATA_URL_RE.match(data_url.strip())
    if not match:
        raise HTTPException(
            status_code=400,
            detail="Invalid image format. Expected a base64 PNG, JPEG, WebP, or GIF data URL.",
        )

    try:
        raw_bytes = base64.b64decode(match.group(2), validate=True)
    except Exception:
        raise HTTPException(status_code=400, detail="Could not decode image data.")

    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"Image exceeds the {MAX_UPLOAD_MB:.0f} MB limit.",
        )
    if len(raw_bytes) < 32:
        raise HTTPException(status_code=400, detail="Image payload appears empty.")
    return raw_bytes


def compress_thermal_image(
    raw_bytes: bytes,
    target_width_px: int = MAX_IMAGE_WIDTH,
) -> Tuple[bytes, int, int]:
    """
    Resize up to 1200px wide, convert to 2-bit (4-shade) grayscale (unless
    IMAGE_COLOR_MODE=full), and encode as WebP (quality 85).

    Returns (webp_bytes, final_width, final_height).
    """
    max_width = min(MAX_IMAGE_WIDTH, max(384, int(target_width_px or MAX_IMAGE_WIDTH)))

    try:
        with Image.open(io.BytesIO(raw_bytes)) as img:
            img = ImageOps.exif_transpose(img)

            # Flatten transparency onto pure white thermal paper
            if img.mode in ("RGBA", "LA") or (
                img.mode == "P" and "transparency" in img.info
            ):
                rgba = img.convert("RGBA")
                white_bg = Image.new("RGBA", rgba.size, (255, 255, 255, 255))
                img = Image.alpha_composite(white_bg, rgba).convert("RGB")
            elif img.mode != "RGB":
                img = img.convert("RGB")

            w, h = img.size
            if w <= 0 or h <= 0:
                raise HTTPException(status_code=400, detail="Invalid image dimensions.")

            scale = min(1.0, max_width / float(w), MAX_IMAGE_HEIGHT / float(h))
            if scale < 1.0:
                new_w = max(1, int(round(w * scale)))
                new_h = max(1, int(round(h * scale)))
                img = img.resize((new_w, new_h), Image.Resampling.LANCZOS)

            if IMAGE_COLOR_MODE == "2bit":
                # Convert to grayscale, then quantize to 4 shades (2-bit) with Floyd-Steinberg dithering
                gray_rgb = img.convert("L").convert("RGB")
                two_bit = gray_rgb.quantize(
                    palette=_TWO_BIT_PALETTE_IMG,
                    dither=Image.Dither.FLOYDSTEINBERG,
                ).convert("RGB")
                final_img = two_bit
            else:
                final_img = img

            out = io.BytesIO()
            final_img.save(out, format="WEBP", quality=WEBP_QUALITY, method=6)
            return out.getvalue(), final_img.width, final_img.height
    except HTTPException:
        raise
    except Image.DecompressionBombError:
        raise HTTPException(
            status_code=413, detail="Image resolution is too high to process safely."
        )
    except Exception:
        raise HTTPException(
            status_code=400, detail="Could not read image file. Please try another image."
        )
