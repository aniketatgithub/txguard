"""Render the real demo output to docs/demo.gif + docs/demo.png.

Uses Pillow. The text is captured from txguard.demo.run_demo, not typed
by hand, so the GIF cannot claim output the code does not produce.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from PIL import Image, ImageDraw, ImageFont

from txguard.demo import run_demo

FONT_PATH = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
BG = (13, 17, 23)
FG = (201, 209, 217)
RED = (255, 123, 114)
GREEN = (63, 185, 80)
YELLOW = (210, 153, 34)
DIM = (139, 148, 158)


def color_for(line: str):
    if "BLOCKED" in line:
        return RED
    if line.startswith("verdict:") or "hash match" in line or "committed" in line:
        return GREEN
    if line.startswith("["):
        return YELLOW
    if line.startswith("txguard demo"):
        return DIM
    return FG


def main() -> None:
    result = run_demo(verbose=False)
    lines = ["$ python -m txguard demo", ""] + result["lines"]
    font = ImageFont.truetype(FONT_PATH, 15)
    char_w = font.getlength("M")
    width = int(max(len(line) for line in lines) * char_w) + 32
    line_h = 21
    height = line_h * len(lines) + 28

    def frame(upto: int) -> Image.Image:
        img = Image.new("RGB", (width, height), BG)
        draw = ImageDraw.Draw(img)
        for i, line in enumerate(lines[:upto]):
            draw.text((16, 14 + i * line_h), line, font=font, fill=color_for(line))
        return img

    frames = [frame(n) for n in range(2, len(lines) + 1, 2)]
    if len(lines) % 2:
        frames.append(frame(len(lines)))
    frames.append(frames[-1])  # hold on the verdict
    docs = Path(__file__).resolve().parent.parent / "docs"
    docs.mkdir(exist_ok=True)
    frames[0].save(
        docs / "demo.gif",
        save_all=True,
        append_images=frames[1:],
        duration=[260] * (len(frames) - 1) + [2600],
        loop=0,
    )
    frame(len(lines)).save(docs / "demo.png")
    print(f"wrote docs/demo.gif ({len(frames)} frames, {width}x{height}) and docs/demo.png")


if __name__ == "__main__":
    main()
