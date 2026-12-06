from pathlib import Path
from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parents[1] / "src" / "DeployZap.App" / "Assets"
ROOT.mkdir(parents=True, exist_ok=True)
SIZE = 1024
# Taskbar slots size the whole bitmap. A 120 px inset made the mark smaller than Explorer and Chrome.
MARGIN = 20
BOX = SIZE - 2 * MARGIN
OLD_ORIGIN = 120
OLD_BOX = 784
SCALE = BOX / OLD_BOX
image = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
draw = ImageDraw.Draw(image)
for y in range(MARGIN, MARGIN + BOX):
    t = (y - MARGIN) / BOX
    color = (int(72 + 36 * t), int(112 + 24 * t), int(238 - 24 * t), 255)
    draw.line((MARGIN, y, MARGIN + BOX, y), fill=color, width=1)
mask = Image.new("L", (SIZE, SIZE), 0)
ImageDraw.Draw(mask).rounded_rectangle(
    (MARGIN, MARGIN, MARGIN + BOX, MARGIN + BOX), radius=int(210 * SCALE), fill=255
)
image.putalpha(mask)
draw = ImageDraw.Draw(image)

def point(x: float, y: float) -> tuple[float, float]:
    return (MARGIN + (x - OLD_ORIGIN) * SCALE, MARGIN + (y - OLD_ORIGIN) * SCALE)

bolt = [point(x, y) for x, y in ((548, 220), (336, 558), (488, 558), (452, 804), (694, 442), (534, 442))]
draw.polygon(bolt, fill=(255, 255, 255, 255))
image.save(ROOT / "App.png")
image.save(ROOT / "App.ico", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])

def save_fit(name: str, width: int, height: int, padding: float = 0.08) -> None:
    canvas = Image.new("RGBA", (width, height), (0, 0, 0, 0))
    side = int(min(width, height) * (1 - 2 * padding))
    icon = image.resize((side, side), Image.Resampling.LANCZOS)
    canvas.alpha_composite(icon, ((width - side) // 2, (height - side) // 2))
    canvas.save(ROOT / name)

save_fit("StoreLogo.png", 50, 50)
save_fit("Square44x44Logo.png", 44, 44)
save_fit("Square150x150Logo.png", 150, 150)
save_fit("Wide310x150Logo.png", 310, 150)
save_fit("SplashScreen.png", 620, 300)
print(f"Generated assets in {ROOT}")
