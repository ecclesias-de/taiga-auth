"""Avatar of a twin: the owner's photo (or initials on a colored background) with a robot badge.
Pillow is part of taiga-back."""
import hashlib
import io

SIZE = 256
COLORS = ["#4c6ef5", "#2b8a3e", "#c2255c", "#e67700", "#1098ad", "#7048e8", "#495057", "#a61e4d"]


def _hex(c):
    c = c.lstrip("#")
    return tuple(int(c[i:i + 2], 16) for i in (0, 2, 4))


def _base_from_photo(owner):
    from PIL import Image
    if not owner.photo:
        return None
    try:
        with owner.photo.open("rb") as fh:
            img = Image.open(io.BytesIO(fh.read()))
            img.load()
    except Exception:  # noqa: BLE001 - missing/invalid file: fall back to initials
        return None
    img = img.convert("RGBA")
    w, h = img.size
    s = min(w, h)
    img = img.crop(((w - s) // 2, (h - s) // 2, (w - s) // 2 + s, (h - s) // 2 + s))
    return img.resize((SIZE, SIZE))


def _initials(owner):
    name = (owner.get_full_name() or owner.username or "?").strip()
    parts = [p for p in name.replace("-", " ").split() if p]
    return "".join(p[0] for p in parts[:2]).upper() or "?"


def _font(size):
    from PIL import ImageFont
    for path in ("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
                 "/usr/share/fonts/dejavu/DejaVuSans-Bold.ttf"):
        try:
            return ImageFont.truetype(path, size)
        except OSError:
            continue
    try:
        return ImageFont.load_default(size=size)
    except TypeError:  # Pillow < 10.1
        return ImageFont.load_default()


def _base_from_initials(owner):
    from PIL import Image, ImageDraw
    color = COLORS[int(hashlib.sha256(owner.username.encode()).hexdigest(), 16) % len(COLORS)]
    img = Image.new("RGBA", (SIZE, SIZE), _hex(color) + (255,))
    d = ImageDraw.Draw(img)
    text = _initials(owner)
    font = _font(110)
    box = d.textbbox((0, 0), text, font=font)
    d.text(((SIZE - (box[2] - box[0])) / 2 - box[0], (SIZE - (box[3] - box[1])) / 2 - box[1] - 20), text,
           font=font, fill=(255, 255, 255, 255))
    return img


def _badge(img):
    """Robot head in a circle, bottom right."""
    from PIL import ImageDraw
    d = ImageDraw.Draw(img)
    r = 58
    cx, cy = SIZE - r - 6, SIZE - r - 6
    d.ellipse((cx - r - 6, cy - r - 6, cx + r + 6, cy + r + 6), fill=(255, 255, 255, 255))
    d.ellipse((cx - r, cy - r, cx + r, cy + r), fill=(33, 37, 41, 255))
    # head
    hw, hh = 34, 26
    d.rounded_rectangle((cx - hw, cy - hh + 8, cx + hw, cy + hh + 8), radius=10, fill=(255, 255, 255, 255))
    # antenna
    d.line((cx, cy - hh + 8, cx, cy - hh - 10), fill=(255, 255, 255, 255), width=5)
    d.ellipse((cx - 7, cy - hh - 18, cx + 7, cy - hh - 4), fill=(255, 255, 255, 255))
    # eyes and mouth
    d.ellipse((cx - 20, cy, cx - 6, cy + 14), fill=(33, 37, 41, 255))
    d.ellipse((cx + 6, cy, cx + 20, cy + 14), fill=(33, 37, 41, 255))
    d.rectangle((cx - 14, cy + 22, cx + 14, cy + 26), fill=(33, 37, 41, 255))
    return img


def make_avatar(owner) -> bytes:
    img = _base_from_photo(owner) or _base_from_initials(owner)
    img = _badge(img)
    out = io.BytesIO()
    img.convert("RGB").save(out, format="PNG")
    return out.getvalue()
